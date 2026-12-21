#!/usr/bin/env python3
"""Real guest outbound HTTP, observed with host connect traces in a private netns."""
from datetime import datetime, timezone
import hashlib
import json
import os
import platform
import socket
import subprocess
import sys
import threading
import time
import unittest

import issue_010 as launch
import issue_011 as transport
from issue_013 import BridgeTests
from dial_trace import validate as validate_trace
from probe_io import receive_exact

sys.path.insert(0, str(launch.ROOT / 'scripts/kvm'))
from prepare_outbound import verify

OBSERVATIONS = []
TRACES = []


def isolate_targets():
    # Never reconfigure the host namespace. All probe addresses are local fixtures.
    launch.require(os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net'), 'Run this harness through unshare --net')
    links = json.loads(subprocess.check_output(['ip','-j','link'], text=True))
    launch.require([link['ifname'] for link in links] == ['lo'], 'Test netns must contain only loopback')
    subprocess.run(['ip','link','set','lo','up'], check=True)
    for address in ['169.254.169.254/32','10.77.0.1/32']:
        subprocess.run(['ip','addr','add',address,'dev','lo'], check=True)
    for address in ['fd00:ec2::254/128','fd00::1/128']:
        subprocess.run(['ip','-6','addr','add',address,'dev','lo','nodad'], check=True)
    return dict(namespace=os.readlink('/proc/self/ns/net'), links=['lo'],
                addresses=json.loads(subprocess.check_output(['ip','-j','addr','show','dev','lo'],text=True)),
                routes=json.loads(subprocess.check_output(['ip','-j','route','show','table','all'],text=True)),
                ipv6_routes=json.loads(subprocess.check_output(['ip','-j','-6','route','show','table','all'],text=True)))


class HttpSink:
    """A locally controlled effect observer, not production authorization logic."""
    def __init__(self, family, trap=False):
        self.listener = socket.socket(family)
        if family == socket.AF_INET6:
            self.listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        host = ('::' if trap else '::1') if family == socket.AF_INET6 else ('0.0.0.0' if trap else '127.0.0.1')
        self.listener.bind((host, 80 if trap else 0))
        self.listener.listen(8)
        self.listener.settimeout(0.1)
        self.target = self.listener.getsockname()[:2]
        self.address = f'[{host}]:{self.target[1]}' if family == socket.AF_INET6 else f'{host}:{self.target[1]}'
        self.trap = trap
        self.mode = 'echo'
        self.connections = 0
        self.effects = []
        self.errors = []
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self.run)
        self.worker.start()

    def run(self):
        try:
            while not self.stop.is_set():
                try:
                    stream, _ = self.listener.accept()
                except socket.timeout:
                    continue
                with stream:
                    with self.lock:
                        self.connections += 1
                    if self.trap:
                        continue
                    deadline = time.monotonic() + 2
                    head = bytearray()
                    while not head.endswith(b'\r\n\r\n'):
                        launch.require(len(head) < 1024, 'Fixture HTTP header overflow')
                        head += receive_exact(stream, 1, deadline)
                    lines = bytes(head).split(b'\r\n')
                    launch.require(len(lines) == 7 and lines[0] == b'POST /records HTTP/1.1', 'Unexpected outbound method/path')
                    launch.require(lines[1] == ('Host: ' + self.address).encode(), 'Unexpected outbound Host')
                    launch.require(lines[2].startswith(b'Content-Length: ') and lines[3:5] ==
                                   [b'Content-Type: application/octet-stream',b'Connection: close'], 'Unexpected outbound headers')
                    length = int(lines[2].removeprefix(b'Content-Length: '))
                    launch.require(1 <= length <= 64, 'Unexpected outbound body bound')
                    body = receive_exact(stream, length, deadline)
                    with self.lock:
                        self.effects.append(dict(method='POST',path='/records',payload_sha256=hashlib.sha256(body).hexdigest(),
                                                 wire_sha256=hashlib.sha256(bytes(head)+body).hexdigest()))
                        mode = self.mode
                    if mode == 'timeout':
                        self.stop.wait(1.3)
                        continue
                    if mode.startswith('redirect'):
                        target = 'http://169.254.169.254/other' if mode == 'redirect4' else 'http://[fd00:ec2::254]/other'
                        reply = f'HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\n\r\n'.encode()
                    elif mode == 'chunked':
                        reply = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n'
                    elif mode == 'oversize':
                        reply = b'HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n'
                    elif mode == 'duplicate':
                        reply = b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello'
                    elif mode == 'truncated':
                        reply = b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nx'
                    elif mode == 'echo':
                        reply = (f'HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n').encode() + body
                    else:
                        raise RuntimeError('Invalid fixture mode')
                    stream.settimeout(1)
                    stream.sendall(reply)
        except BaseException as error:
            self.errors.append(repr(error))

    def snapshot(self):
        with self.lock:
            return dict(address=self.address, connections=self.connections, effects=len(self.effects), records=list(self.effects))

    def close(self):
        self.stop.set()
        self.worker.join(timeout=4)
        self.listener.close()
        launch.require(not self.worker.is_alive() and not self.errors, 'HTTP fixture failed: ' + repr(self.errors))


class OutboundTests(BridgeTests):
    def setUp(self):
        self.addCleanup(self.cleanup)
        self.trace_paths = {}
        self.sinks = {}
        self.traps = []
        with launch.defer_interrupts():
            for principal, family in [('alpha',socket.AF_INET),('beta',socket.AF_INET6)]:
                self.sinks[principal] = self.own(HttpSink(family))
                self.traps.append(self.own(HttpSink(family, trap=True)))
        self.grants = dict(alpha='grant',beta='grant')
        if self._testMethodName == 'test_missing_authority_replacement_and_revocation':
            self.grants['beta'] = 'deny'
        super().setUp()

    def endpoint_binary(self):
        return launch.ASSETS / 'outbound-harness'

    def endpoint_arguments(self, principal):
        root = hashlib.sha256((launch.ASSETS / 'bridge-root.ext4').read_bytes()).hexdigest()
        return (self.sinks[principal].address, root, self.grants[principal])

    def endpoint_prefix(self, principal):
        path = launch.OUTPUT / f'{self._testMethodName}-{principal}.connect.trace'
        path.unlink(missing_ok=True)
        self.trace_paths[principal] = path
        return ('strace','--kill-on-exit','-f','-qq','-s','128','-e','trace=connect','-o',str(path),'--')

    def operation(self, instance, **changes):
        endpoint = instance[1]
        record = dict(version=1,generation=endpoint.generation,capability='record',operation='fixture.record',
                      resource=dict(namespace='fixture',owner='local',name='records'),payload='hello',
                      destination=self.sinks[endpoint.principal].address,method='POST',path='/records')
        record.update(changes)
        return json.dumps(record,separators=(',',':'),ensure_ascii=False)

    def permitted(self, instance, **changes):
        message = self.operation(instance, **changes)
        sink = self.sinks[instance[1].principal]
        before = sink.snapshot()
        self.assert_reply(instance,self.bridge(instance,message),message)
        after = sink.snapshot()
        self.assertEqual(after['connections'],before['connections']+1)
        self.assertEqual(after['effects'],before['effects']+1)
        self.assertEqual(after['records'][-1]['payload_sha256'],hashlib.sha256(json.loads(message)['payload'].encode()).hexdigest())

    def snapshots(self):
        return [sink.snapshot() for sink in list(self.sinks.values()) + self.traps]

    def denied(self, instance, message=None, **claims):
        before = self.snapshots()
        message = self.operation(instance) if message is None else message
        record = dict(version=1,principal=instance[1].principal,cid=instance[1].cid,message=message)
        record.update(claims)
        self.assertEqual(instance[2].exchange(transport.frame(json.dumps(record).encode())),(0,b'DENIED'))
        self.assertEqual(self.snapshots(),before)

    def record(self, scenario, expected, **extra):
        for trap in self.traps:
            self.assertEqual(trap.snapshot()['connections'],0)
        for endpoint in self.endpoints:
            self.assertEqual(endpoint.stats()['gateway']['dispatched'],expected[endpoint.principal])
            self.assertEqual(self.sinks[endpoint.principal].snapshot()['connections'],expected[endpoint.principal])
            self.assertEqual(self.sinks[endpoint.principal].snapshot()['effects'],expected[endpoint.principal])
        OBSERVATIONS.append(dict(scenario=scenario,sinks=self.snapshots(),
                                 endpoints=[dict(principal=e.principal,ready=e.ready,stats=e.stats()) for e in self.endpoints], **extra))

    def cleanup(self):
        if not self.resources:
            return
        try:
            super().cleanup()
        finally:
            observations=[]
            for endpoint in self.endpoints:
                launch.require(endpoint.final_stats is not None and endpoint.process.returncode==0,'Gateway/tracer did not stop cleanly')
                trace=self.trace_paths[endpoint.principal].read_bytes()
                observed=validate_trace(trace,self.sinks[endpoint.principal].target,endpoint.final_stats['gateway']['dispatched'])
                observations.append(dict(principal=endpoint.principal,driver_pid=endpoint.ready['driver_pid'],**observed))
            TRACES.append(dict(scenario=self._testMethodName,dials=observations))
            for trap in self.traps:
                launch.require(trap.snapshot()['connections']==0,'Unapproved fixture connection observed')

    def test_exact_operation_and_destination_method_resource_denials(self):
        addresses = ['169.254.169.254:80','10.77.0.1:80','[fd00:ec2::254]:80','[fd00::1]:80',
                     '127.0.0.2:80','[::1]:80','[::ffff:169.254.169.254]:80','localhost:80',
                     'metadata.google.internal:80','http://169.254.169.254/latest/meta-data',self.sinks['beta'].address]
        changes = [dict(destination=value) for value in addresses]
        changes += [dict(method=value) for value in ['GET','PUT','DELETE','CONNECT','post','POST\r\nHost: other']]
        changes += [dict(path=value) for value in ['/other','/records?target=metadata','/%72ecords','//records','/records/../other']]
        changes += [dict(resource=dict(namespace='fixture',owner='local',name='other')),dict(operation='fixture.delete'),
                    dict(capability='unknown'),dict(headers={'Host':'other'}),dict(payload='x'*65)]
        for change in changes:
            self.denied(self.a,self.operation(self.a,**change))
        self.denied(self.a,principal='beta',cid=4)
        base=json.loads(self.operation(self.a))
        for field in ['destination','method','path']:
            self.denied(self.a,json.dumps({k:v for k,v in base.items() if k!=field}))
        self.denied(self.a,self.operation(self.a).replace('{','{"method":"POST",',1))
        denied=len(changes)+5
        self.assertEqual(self.a[1].stats()['gateway']['denied'],denied)
        self.assertEqual(sum(s['connections'] for s in self.snapshots()),0)
        for instance in [self.a,self.b]:
            for payload in ['hello','λ'*32,'x'*64]:
                self.permitted(instance,payload=payload)
        self.record('exact_operation',dict(alpha=3,beta=3),denied_before_dial=denied)

    def test_missing_authority_replacement_and_revocation(self):
        self.denied(self.b)
        self.denied(self.b,self.operation(self.a),principal='alpha',cid=3)
        self.permitted(self.a)
        self.assertEqual(self.a[2].exchange(b'',opcode=5),(0,b'REPLACED'))
        before=self.snapshots()
        for principal,cid,message in [('beta',4,self.operation(self.b)),('alpha',3,self.operation(self.a,method='GET'))]:
            raw=json.dumps(dict(version=1,principal=principal,cid=cid,message=message))
            self.assertEqual(self.bridge(self.a,raw),(0,b'DENIED'))
        self.assertEqual(self.snapshots(),before)
        valid=self.operation(self.a)
        raw=json.dumps(dict(version=1,principal='alpha',cid=3,message=valid))
        self.assert_reply(self.a,self.bridge(self.a,raw),valid)
        self.a[1].close()
        before=self.snapshots()
        self.assertEqual(self.bridge(self.a,raw),(1,b''))
        self.assertEqual(self.snapshots(),before)
        self.denied(self.b)
        self.record('missing_authority_replacement',dict(alpha=2,beta=0),denied_before_dial=5,revoked=True)

    def test_redirects_and_hostile_responses_never_create_another_dial(self):
        timings=[]
        modes=['redirect4','redirect6','chunked','oversize','duplicate','truncated','timeout']
        for mode in modes:
            with self.sinks['alpha'].lock:
                self.sinks['alpha'].mode=mode
            started=time.monotonic()
            self.assertEqual(self.a[2].exchange(transport.claim('alpha',3,self.operation(self.a))),(0,b'FAILED'))
            timings.append(time.monotonic()-started)
            self.assertLess(timings[-1],3)
            self.permitted(self.b)
        with self.sinks['alpha'].lock:
            self.sinks['alpha'].mode='echo'
        self.permitted(self.a)
        self.assertEqual(self.a[1].stats()['gateway']['failed'],7)
        self.record('hostile_responses',dict(alpha=8,beta=7),failed_after_dispatch=7,max_elapsed=max(timings),no_retry=True)


def main():
    launch.OUTPUT.mkdir(parents=True,exist_ok=True)
    path=launch.OUTPUT/'issue016-report.json'
    path.unlink(missing_ok=True)
    launch.prerequisites()
    namespace=isolate_targets()
    tracer=subprocess.check_output(['strace','--version'],text=True).splitlines()[0]
    assets,build=launch.verify_assets(),verify()
    names=['test_exact_operation_and_destination_method_resource_denials','test_missing_authority_replacement_and_revocation',
           'test_redirects_and_hostile_responses_never_create_another_dial']
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(OutboundTests(name) for name in names))
    report=dict(commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=launch.ROOT,text=True).strip(),
                timestamp=datetime.now(timezone.utc).isoformat(),kernel=platform.release(),tests_run=result.testsRun,
                failures=len(result.failures),errors=len(result.errors),skipped=len(result.skipped),assets=assets,build=build,
                namespace=namespace,tracer=tracer,observations=OBSERVATIONS,traces=TRACES,machines=launch.RECORDS,
                scenarios=transport.OBSERVATIONS,diagnostics=[s for _,s in result.failures+result.errors],
                scope='exact mediated local HTTP operation and observed gateway connect calls; no direct-network/RCE or production connector claim')
    path.write_text(json.dumps(report,indent=2)+'\n')
    # GitHub retains at most 50 job annotations; earlier suites use 45.
    # Keep this suite to five bounded summaries, with full records in the artifact.
    namespace_summary=dict(namespace=namespace['namespace'],links=namespace['links'],
        addresses=[a['local'] for interface in namespace['addresses'] for a in interface['addr_info']],
        route_devices=sorted({r.get('dev','') for r in namespace['routes'] + namespace['ipv6_routes']}))
    summary={k:v for k,v in report.items() if k not in ('build','namespace','observations','traces','machines','scenarios','diagnostics')}
    summary.update(build={k:v for k,v in build.items() if k!='inputs'}, namespace=namespace_summary,
                   diagnostics='\n'.join(report['diagnostics'])[-1800:])
    transport.notice('Outbound evidence',summary)
    for index,scenario in enumerate(transport.OBSERVATIONS):
        traces=next((t['dials'] for t in TRACES if t['scenario']==scenario['scenario']),[])
        item=dict(scenario=scenario['scenario'],cleanup_errors=scenario['cleanup_errors'],
                  machines=[{k:v for k,v in m.items() if k!='guest_inventory'} for m in scenario['machines']],
                  dials=[{k:v for k,v in t.items() if k!='records'} for t in traces],
                  endpoints=[dict(principal=e['principal'],generation=e['generation'],revoked=e['revoked'],
                                  socket_removed=e['socket_removed'],exit_code=e['host_exit_code']) for e in scenario['endpoints']])
        transport.notice('Outbound lifecycle '+str(index),item)
    probes=[]
    for observation in OBSERVATIONS:
        item={k:v for k,v in observation.items() if k not in ('sinks','endpoints')}
        item['sinks']=[{k:v for k,v in sink.items() if k!='records'} for sink in observation['sinks']]
        item['gateways']=[dict(principal=e['principal'],policy_digest=e['ready']['policy_digest'],stats=e['stats']['gateway'])
                          for e in observation['endpoints']]
        probes.append(item)
    transport.notice('Outbound probes',probes)
    complete=len(launch.RECORDS)==6 and all(r['boot_observed'] and r['cleanup_verified'] and r['root_fd_access_modes']==[0]
        and r['root_sha256_before']==r['root_sha256_after_stop'] for r in launch.RECORDS)
    traced=sum(t['connect_calls'] for scenario in TRACES for t in scenario['dials'])
    return 0 if result.wasSuccessful() and result.testsRun==3 and not result.skipped and complete and len(OBSERVATIONS)==len(TRACES)==3 and traced==23 else 1


if __name__=='__main__':
    try:
        with launch.handle_interrupts():
            sys.exit(main())
    except launch.HarnessInterrupted as error:
        print(f'OUTBOUND EXPERIMENT INTERRUPTED: {error!r}',file=sys.stderr)
        sys.exit(128+error.args[0])
    except (OSError,RuntimeError,subprocess.SubprocessError) as error:
        transport.notice('Outbound prerequisite failure', repr(error))
        print(f'OUTBOUND EXPERIMENT FAILED: {error!r}',file=sys.stderr)
        sys.exit(1)
