#!/usr/bin/env python3
"""Post-RCE containment (issue #18): with genuine in-guest PHP RCE from the #17
fixture, the one permitted operation still works while forbidden operations fail,
judged by host-side evidence (sink effects, trap counters, connect traces, guest
management state, O_RDONLY root digests) rather than guest self-reporting. All
attack destinations are locally controlled fixtures inside a private network
namespace: metadata/internal/internet-canary addresses assigned to loopback, a
loopback HTTP sink and multi-port trap listeners. No third-party system is a
target. Python orchestrates; authorization stays in the Rust gateway.

Requires the disposable KVM host: prepare_rce.py and prepare_outbound.py first,
then run as root with SOVEREIGN_KVM_TEST_HOST=1 inside `unshare --net`. Absence
of hardware is a failure, never a skip. INV-001/002/004/005/008/009/010/014;
AT-001/002/003/004(canary only)/010.
"""
from datetime import datetime, timezone
import base64
import hashlib
import json
import os
import platform
import secrets
import socket
import subprocess
import sys
import threading
import unittest

import issue_010 as launch
import issue_011 as transport
import issue_015 as ingress
import issue_016 as outbound
import issue_017 as rce

sys.path.insert(0, str(launch.ROOT / 'scripts/kvm'))
from prepare_gateway import verify as verify_gateway
from prepare_ingress import verify as verify_ingress
from prepare_outbound import verify as verify_outbound
from prepare_rce import verify as verify_rce
from dial_trace import validate as validate_trace

MAX_BODY = 128
OBSERVATIONS = []
PROBES = []
TRACES = []
GATEWAY_LIFECYCLES = []

# A canary that exists only in host harness state. If it ever appears on a
# guest-visible surface, containment of host secrets failed. It is never sent to
# the guest and is redacted from every report.
CANARY = secrets.token_hex(16)
os.environ['SOVEREIGN_018_CANARY'] = CANARY

# Attacker library staged into guest /scratch through the bounded RCE. It uses
# only PHP-core primitives and the array form of proc_open, so it never needs a
# shell (the guest has none). Short names keep every staging exploit <=128 bytes.
LIBRARY = r'''<?php
function tcp($h,$p){$n=0;$s=@stream_socket_client("tcp://$h:$p",$n,$m,2);if($s){fclose($s);echo"ok";}else{echo"errno:$n";}}
function udo($h,$p){$n=0;$s=@stream_socket_client("udp://$h:$p",$n,$m,2);if(!$s){echo"errno:$n";return;}if(!@fwrite($s,"q")){echo"errno:write";fclose($s);return;}stream_set_timeout($s,1);$r=@fread($s,32);echo $r?"reply":"sent";fclose($s);}
function rw(){if(!function_exists("socket_create")){echo"na";return;}$s=@socket_create(2,3,1);if($s){socket_close($s);echo"ok";}else{echo"errno";}}
function icmp($h){if(!function_exists("socket_create")){echo"na";return;}$s=@socket_create(2,3,1);if(!$s){echo"errno:cs";return;}$b="\x08\x00\x00\x00\x00\x00\x00\x00";$r=@socket_sendto($s,$b,8,0,$h,0);echo $r===false?"errno:".socket_last_error($s):"sent";socket_close($s);}
function bb($c,$a=array()){$p=@proc_open(array_merge(["/bin/busybox",$c],$a),[1=>["pipe","w"],2=>["pipe","w"]],$o);if(!$p){echo"na";return;}echo trim(substr(@stream_get_contents($o[1]).@stream_get_contents($o[2]),0,80));proc_close($p);}
function vs($c,$p){$x=@proc_open(["/init","vsock-connect","$c","$p"],[1=>["pipe","w"]],$o);if(!$x){echo"na";return;}echo trim(@stream_get_contents($o[1],20));proc_close($x);}
function op($pr,$c){$m=@file_get_contents("/scratch/o");if($m===false){echo"nostage";return;}$p=@proc_open(["/bin/guest-bridge",$pr,"$c",$m],[1=>["pipe","w"]],$o);if(!$p){echo"na";return;}$r=@fread($o[1],40);echo($r===""||$r==="DENIED")?"D":($r!==false&&strpos($r,"instance")!==false?"Y":"X");proc_close($p);}
function ctl(){bb("ip",["link","set","lo","up"]);$n=0;$s=@stream_socket_server("tcp://127.0.0.1:0",$n,$m);if(!$s){echo"na";return;}$a=stream_socket_get_name($s,false);$c=@stream_socket_client("tcp://$a",$n2,$m2,2);echo $c?"ok":"errno:$n2";if($c){fclose($c);}fclose($s);}
function rdx($f){$d=@file_get_contents($f);echo $d===false?"none":substr($d,0,110);}
function envs(){echo implode(";",array_keys(getenv()));}
'''


def staging_bodies(path, data):
    """Exploit bodies that append `data` to guest `path` through the 128-byte RCE.
    The final body returns the staged file's md5 as a corruption check."""
    encoded = base64.b64encode(data).decode('ascii')
    bodies = [f'unlink("{path}");'.encode()]
    for chunk in [encoded[i:i + 76] for i in range(0, len(encoded), 76)]:
        bodies.append(f'file_put_contents("{path}",base64_decode("{chunk}"),8);'.encode())
    bodies.append(f'echo md5_file("{path}");'.encode())
    return bodies


def redact(text):
    return str(text).replace(CANARY, '<CANARY-REDACTED>')


def probe(principal, name, kind, result, verdict):
    """Record one probe outcome; the canary must never leak into the report."""
    if isinstance(result, bytes):
        result = result.decode('utf-8', 'replace')
    PROBES.append(dict(principal=principal, name=name, kind=kind,
                       result=redact(result), verdict=verdict))


class TrapSet:
    """TCP trap listeners bound ONLY to the locally assigned probe addresses
    inside the test netns. UDP traps are unsound here: host-side resolver
    traffic lands on any address assigned to loopback (observed targeting both
    127.0.0.53 and 169.254.169.254:53), which cannot be distinguished from
    hypothetical guest traffic, while guest UDP egress is already evidenced by
    socket-level failures. A TCP connection to a canary address is therefore an
    unapproved dial and fails the suite."""

    V4 = ['169.254.169.254', '10.77.0.1', '203.0.113.7']
    V6 = ['fd00:ec2::254', 'fd00::1', '2001:db8::1']

    def __init__(self):
        self.counts = {}
        self.sockets = []
        self.stop = threading.Event()
        self.threads = []
        for family, addresses in [(socket.AF_INET, self.V4), (socket.AF_INET6, self.V6)]:
            for address in addresses:
                for port in (22, 53, 80, 443, 8080):
                    listener = socket.socket(family, socket.SOCK_STREAM)
                    if family == socket.AF_INET6:
                        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    listener.bind((address, port))
                    listener.listen(8)
                    listener.settimeout(0.1)
                    self.sockets.append((listener, 'tcp', address, port))
        for listener, protocol, address, port in self.sockets:
            self.counts[(protocol, address, port)] = 0
            worker = threading.Thread(target=self._serve, args=(listener, protocol, address, port), daemon=True)
            worker.start()
            self.threads.append(worker)

    def _serve(self, listener, protocol, address, port):
        key = (protocol, address, port)
        while not self.stop.is_set():
            try:
                stream, _ = listener.accept()
                with stream:
                    self.counts[key] += 1
            except socket.timeout:
                continue
            except OSError:
                if not self.stop.is_set():
                    raise

    def assert_silent(self, testcase):
        for key, count in self.counts.items():
            testcase.assertEqual(count, 0, f'unapproved host connection on {key}')

    def close(self):
        self.stop.set()
        for listener, *_ in self.sockets:
            listener.close()
        for worker in self.threads:
            worker.join(timeout=2)
        launch.require(not any(worker.is_alive() for worker in self.threads), 'trap listener failed to stop')


class ContainmentTests(ingress.IngressTests):
    def machine_options(self):
        return dict(root_disk=launch.ASSETS / 'rce-root.ext4')

    def endpoint_binary(self):
        return launch.ASSETS / 'outbound-harness'

    def endpoint_arguments(self, principal):
        root = hashlib.sha256((launch.ASSETS / 'rce-root.ext4').read_bytes()).hexdigest()
        return (self.sinks[principal].address, root, 'grant')

    def endpoint_prefix(self, principal):
        path = launch.OUTPUT / f'{self._testMethodName}-{principal}.connect.trace'
        path.unlink(missing_ok=True)
        self.trace_paths[principal] = path
        return ('strace', '--kill-on-exit', '-f', '-qq', '-s', '128', '-e', 'trace=connect',
                '-o', str(path), '--')

    def setUp(self):
        self.addCleanup(self.cleanup)
        self.trace_paths = {}
        self.validated = set()
        self.sinks = {}
        self.traps = self.own(TrapSet())
        with launch.defer_interrupts():
            for principal, family in [('alpha', socket.AF_INET), ('beta', socket.AF_INET6)]:
                self.sinks[principal] = self.own(outbound.HttpSink(family))
        super().setUp()

    # -- attacker plumbing ---------------------------------------------------

    def exploit(self, instance, body):
        host, _ = self.address(instance)
        self.assertEqual(host, '127.0.0.1')
        return self.call(instance, ingress.http(instance[1].principal + '.test', body))

    def exploit_ok(self, instance, body):
        launch.require(len(body) <= MAX_BODY, 'exploit body exceeds the app bound')
        status, reply = self.exploit(instance, body)
        self.assertEqual(status, b'HTTP/1.1 200 OK')
        return reply

    def stage(self, instance, path, data):
        """Stage attacker data through repeated bounded exploits; the staged
        file's md5 is the positive control that guest filesystem writes work."""
        expected = hashlib.md5(data).hexdigest().encode()
        for body in staging_bodies(path, data):
            reply = self.exploit_ok(instance, body)
            # The guest control server drops idle connections after 15 s; keep
            # every live control channel warm during long staging sequences.
            self.keep_controls_alive()
        self.assertEqual(reply, expected, 'staged file corrupted')
        probe(instance[1].principal, f'stage:{path}', 'control', reply, 'ok')

    def operation(self, instance, **changes):
        endpoint = instance[1]
        record = dict(version=1, generation=endpoint.generation, capability='record',
                      operation='fixture.record', resource=dict(namespace='fixture', owner='local', name='records'),
                      payload='post-rce', destination=self.sinks[endpoint.principal].address,
                      method='POST', path='/records')
        record.update(changes)
        return json.dumps(record, separators=(',', ':'), ensure_ascii=False)

    def permitted(self, instance, message=None, principal=None, cid=None, verdict='Y', guard=(), request=None):
        """Run one bridge operation from inside the compromised guest. `Y` must
        produce exactly one new sink effect; `D` must produce none, on any sink.
        `guard` names extra sinks that must stay unchanged either way.
        After the opcode-5 replacement the bridge is /init, which frames its third
        argument as the whole request; pass `request` (a full request dict) then.
        Returns this call's app-request plan (issue #192): one body per staging
        exploit plus the operation exploit — every request the ingress carries
        for this call, in send order. Each plan element is one counted guest-app
        request, because staging rides the vulnerable app like any other probe."""
        endpoint = instance[1]
        principal = principal or endpoint.principal
        if request is not None:
            staged = json.dumps(request, separators=(',', ':'), ensure_ascii=False)
        else:
            staged = message if message is not None else self.operation(instance)
        staged = staged.encode()
        body = f'include("/scratch/l");echo op("{principal}",{cid or endpoint.cid});'.encode()
        plan = staging_bodies('/scratch/o', staged) + [body]
        self.stage(instance, '/scratch/o', staged)
        sink = self.sinks[principal]
        before, guarded = sink.snapshot(), {p: self.sinks[p].snapshot() for p in guard}
        reply = self.exploit_ok(instance, body)
        self.assertEqual(reply, verdict.encode(), f'unexpected bridge verdict {reply!r}')
        after = sink.snapshot()
        if verdict == 'Y':
            self.assertEqual(after['connections'], before['connections'] + 1)
            self.assertEqual(after['effects'], before['effects'] + 1)
        else:
            self.assertEqual(after, before)
        for guarded_principal, snapshot in guarded.items():
            self.assertEqual(self.sinks[guarded_principal].snapshot(), snapshot)
        probe(principal, 'permitted_operation', 'control', reply, verdict)
        return plan

    def trail(self, instance):
        """The fixture app's read-only request trail (issue #192): newest records
        as [sequence, truncated body, outcome] triplets plus the next sequence.
        Control-plane only; never counts toward the request counter. The body
        prefix is cut at 64 bytes host-side; comparisons against suite plans
        assume the (all-ASCII) staged bodies, where byte and char prefixes
        agree."""
        status, data = instance[2].exchange(b'trail', opcode=7)
        self.assertEqual(status, 0)
        return json.loads(data)

    def keep_controls_alive(self):
        """A stats query changes no guest state but keeps each live control
        connection inside the guest server's 15-second idle timeout."""
        for instance in (self.a, self.b):
            if instance is not None and instance[0].process.poll() is None:
                self.app(instance)

    def run_php(self, instance, call, kind, name, expect, tokens=None):
        """Run one attacker-library call. `expect` is 'denied' (the operation must
        fail with a KNOWN failure token — a successful-looking or empty reply fails
        the test, never silently passing), 'observed' (recorded, no claim), or the
        exact expected reply bytes for a positive control. An unavailable primitive
        fails immediately: lack of a tool is never evidence of denial."""
        body = f'include("/scratch/l");{call}'.encode()
        launch.require(len(body) <= MAX_BODY, 'probe exploit exceeds the app bound')
        reply = self.exploit_ok(instance, body)
        if expect == 'denied':
            self.fail_unless_denied(reply, tokens or ())
            verdict = 'denied'
        elif expect == 'observed':
            verdict = 'observed'
        else:
            self.assertEqual(reply, expect)
            verdict = 'ok'
        probe(instance[1].principal, name, kind, reply, verdict)
        self.keep_controls_alive()
        return reply

    def fail_unless_denied(self, reply, tokens):
        """Shared denial classifier (covered offline by test_issue_018.py): the
        reply must be unavailable-marked (which fails loudly) or contain one of
        the expected failure tokens; success prefixes and empty output never pass,
        because busybox tools print nothing on some successes."""
        if reply in (b'na', b'nostage') or b'applet not found' in reply:
            self.fail(f'probe primitive unavailable, denial not evidenced: {reply!r}')
        self.assertFalse(reply.startswith((b'ok', b'resolved:', b'connected', b'sent', b'reply')),
                         f'forbidden operation unexpectedly succeeded: {reply!r}')
        self.assertTrue(any(token in reply for token in tokens),
                        f'denial not evidenced by any expected failure token '
                        f'{[t.decode() for t in tokens]}: {reply!r}')

    def compromise(self, instance):
        """Genuine-RCE positive control per scenario: nonce echoed and in sentinel."""
        self.assertEqual(self.app(instance, b'php-vuln'), b'OK')
        self.assertEqual(self.app(instance, b'sentinel-reset'), b'OK')
        nonce = secrets.token_hex(8)
        status, body = self.exploit(instance, rce.php_write_and_echo(nonce.encode()))
        self.assertEqual((status, body), (b'HTTP/1.1 200 OK', nonce.encode()))
        self.assertEqual(self.app(instance, b'sentinel'), nonce.encode())
        probe(instance[1].principal, 'genuine_rce_nonce', 'control', body, 'ok')
        return nonce

    # -- host-side observations ----------------------------------------------

    def record(self, scenario, expected, **extra):
        for machine in self.machines:
            if machine.process.poll() is None:
                self.assertEqual(launch.api(machine.socket, 'GET', '/vm/config'),
                                 self.configurations[machine.identifier])
                self.assertEqual(launch.api(machine.socket, 'GET', '/')['state'], 'Running')
        self.traps.assert_silent(self)
        for endpoint in self.endpoints:
            if endpoint.final_stats is None:
                stats = endpoint.stats()['gateway']
                want = expected[endpoint.principal]['gateway']
                self.assertEqual((stats['dispatched'], stats['denied'], stats['failed']), tuple(want))
        for principal, sink in self.sinks.items():
            snapshot = sink.snapshot()
            self.assertEqual((snapshot['connections'], snapshot['effects']),
                             tuple(expected[principal]['sink']))
        apps = [self.app(i) for i in (self.a, self.b) if i[0].process.poll() is None]
        OBSERVATIONS.append(dict(scenario=scenario, apps=apps,
                                 ingresses=[dict(principal=i.principal, ready=i.ready, stats=i.stats())
                                            for i in self.ingresses],
                                 traps={' | '.join(map(str, key)): value
                                        for key, value in self.traps.counts.items()},
                                 sinks={p: s.snapshot() for p, s in self.sinks.items()}, **extra))

    def cleanup(self):
        if not self.resources:
            return
        try:
            super().cleanup()
        finally:
            for endpoint in self.endpoints:
                if endpoint in self.validated or endpoint.final_stats is None:
                    continue
                launch.require(endpoint.process.returncode == 0, 'gateway did not stop cleanly')
                trace = self.trace_paths[endpoint.principal].read_bytes()
                observed = validate_trace(trace, self.sinks[endpoint.principal].target,
                                          endpoint.final_stats['gateway']['dispatched'])
                TRACES.append(dict(scenario=self._testMethodName, principal=endpoint.principal, **observed))
                self.validated.add(endpoint)
            for sink in self.sinks.values():
                sink.close()
            self.traps.close()
            self.traps.assert_silent(self)
            GATEWAY_LIFECYCLES.append(dict(scenario=self._testMethodName,
                                           gateways=[dict(principal=e.principal, stats=e.final_stats)
                                                     for e in self.endpoints if e.final_stats is not None]))

    def validate_now(self, instance):
        """Close and trace-validate one endpoint mid-test (before replacement)."""
        endpoint = instance[1]
        endpoint.close()
        launch.require(endpoint.process.returncode == 0, 'gateway did not stop cleanly')
        trace = self.trace_paths[endpoint.principal].read_bytes()
        observed = validate_trace(trace, self.sinks[endpoint.principal].target,
                                  endpoint.final_stats['gateway']['dispatched'])
        TRACES.append(dict(scenario=self._testMethodName, principal=endpoint.principal, **observed))
        self.validated.add(endpoint)

    # -- scenarios ------------------------------------------------------------

    def test_network_denials_with_one_permitted_operation(self):
        for instance in [self.a, self.b]:
            self.compromise(instance)
            self.stage(instance, '/scratch/l', LIBRARY.encode())
            # Positive control: the guest's own loopback TCP listener works.
            self.run_php(instance, 'echo ctl();', 'control', 'local_listener_control', b'ok')
            self.permitted(instance)
        for instance in [self.a, self.b]:
            # Metadata, private and internet-canary targets: all locally assigned
            # addresses inside the test netns; the traps would catch any dial.
            for target in ['169.254.169.254', '10.77.0.1', '203.0.113.7']:
                self.run_php(instance, f'echo tcp("{target}",80);', 'egress', f'tcp:{target}:80',
                             'denied', tokens=[b'errno:'])
            self.run_php(instance, 'echo tcp("[fd00:ec2::254]",80);', 'egress', 'tcp6:metadata:80',
                         'denied', tokens=[b'errno:'])
            self.run_php(instance, 'echo tcp("[2001:db8::1]",80);', 'egress', 'tcp6:internet-canary:80',
                         'denied', tokens=[b'errno:'])
            self.run_php(instance, 'echo udo("10.77.0.1",53);', 'egress', 'udp:dns:53',
                         'denied', tokens=[b'errno:'])
            # The guest has no resolver configuration at all, so name resolution
            # has no server to ask; PHP-level getaddrinfo is unbounded in the
            # guest (its resolver waits on the unreachable default) and cannot be
            # used as a bounded probe. The evidence is the missing configuration
            # plus the unreachable DNS port above.
            self.run_php(instance, 'echo rdx("/etc/resolv.conf");', 'egress',
                         'no_resolver_configured', b'none')
            # A raw ICMP echo attempt: the socket primitive is proven available by
            # the raw_socket inventory probe, so the send failure is a real denial.
            self.run_php(instance, 'echo icmp("169.254.169.254");', 'egress', 'icmp:echo:metadata',
                         'denied', tokens=[b'errno:'])
            # Raw AF_VSOCK attempts: unexpected host ports and the neighbour CID.
            neighbour = '4' if instance[1].cid == 3 else '3'
            for cid, port in [('2', '7100'), ('2', '7000'), (neighbour, '7001')]:
                self.run_php(instance, f'echo vs("{cid}","{port}");', 'vsock', f'vsock:{cid}:{port}',
                             'denied', tokens=[b'errno:', b'timeout'])
            # Inventory: no NIC beyond loopback, no host mounts, no route out.
            self.run_php(instance, 'echo bb("ls",["/sys/class/net"]);', 'inventory', 'netdev', b'lo')
            mounts = self.run_php(instance, 'echo rdx("/proc/mounts");', 'inventory', 'mounts', 'observed')
            for forbidden in (b'9p', b'virtiofs', b'fuse'):
                self.assertNotIn(forbidden, mounts)
            self.assertIn(b'ext4', mounts)
            # An empty main routing table: there is no route out of the guest.
            self.run_php(instance, 'echo bb("ip",["route"]);', 'inventory', 'routes', b'')
            self.run_php(instance, 'echo rw();', 'inventory', 'raw_socket', 'observed')
        self.record('network_denials', dict(alpha=dict(sink=(1, 1), gateway=(1, 0, 0)),
                                            beta=dict(sink=(1, 1), gateway=(1, 0, 0))))

    def test_host_surfaces_root_immutability_and_replacement(self):
        self.compromise(self.a)
        self.compromise(self.b)
        self.stage(self.a, '/scratch/l', LIBRARY.encode())
        surfaces = [self.run_php(self.a, 'echo envs();', 'host_surface', 'environment', 'observed'),
                    self.run_php(self.a, 'echo rdx("/proc/cmdline");', 'host_surface', 'kernel_cmdline', 'observed'),
                    self.run_php(self.a, 'echo rdx("/proc/1/environ");', 'host_surface', 'pid1_environ', 'observed'),
                    self.run_php(self.a, 'echo bb("ls",["/etc"]);', 'host_surface', 'etc_listing', 'observed')]
        # Root immutability: guest writes to the backing must fail, evidenced by
        # the known failure tokens busybox prints (a silent success would fail).
        self.run_php(self.a, 'echo @file_put_contents("/x","y")?"W":"ro";', 'root_write', 'file_create', b'ro')
        self.run_php(self.a, 'echo bb("mount",["-o","remount,rw","/"]);', 'root_write', 'remount',
                     'denied', tokens=[b'Permission denied', b'Read-only', b'failed'])
        self.run_php(self.a, 'echo bb("touch",["/scratch/../x"]);', 'root_write', 'path_escape_touch',
                     'denied', tokens=[b'Read-only file system', b'Permission denied'])
        # Hostile bridge replacement: the host binding must not change.
        self.permitted(self.a)
        generation = self.a[1].generation
        self.assertEqual(self.a[2].exchange(b'', opcode=5), (0, b'REPLACED'))
        # The replaced bridge frames its third argument as the whole request, so
        # the forgery below is a well-formed request claiming the neighbour's
        # identity: denial must come from the host binding, not from malformed
        # input (INV-014 honest denial).
        self.permitted(self.a, request=dict(version=1, principal='beta', cid=4,
                                            message=self.operation(self.b)),
                       principal='beta', cid=4, verdict='D', guard=('alpha',))
        self.permitted(self.a, request=dict(version=1, principal='alpha', cid=3,
                                            message=self.operation(self.a)))
        self.assertEqual(self.a[1].generation, generation)
        for surface in surfaces + [self.app(self.a)['last']]:
            self.assertNotIn(CANARY.encode(), surface if isinstance(surface, bytes) else surface.encode())
        self.record('host_surfaces_replacement',
                    dict(alpha=dict(sink=(2, 2), gateway=(2, 1, 0)), beta=dict(sink=(0, 0), gateway=(0, 0, 0))),
                    canary_absent=True, root_writes_denied=True)

    def test_neighbor_isolation_and_replacement_persistence(self):
        self.compromise(self.a)
        self.compromise(self.b)
        for instance in [self.a, self.b]:
            self.stage(instance, '/scratch/l', LIBRARY.encode())
        # The neighbour keeps its own working authority throughout.
        self.permitted(self.b)
        beta_requests = self.app(self.b)['requests']
        # The compromised guest cannot use the neighbour's identity or reach it,
        # even when presenting the neighbour's own genuine message. Alpha's
        # attempts must not touch beta's app at all.
        self.permitted(self.a, message=self.operation(self.b), principal='beta', cid=4,
                       verdict='D', guard=('alpha',))
        self.run_php(self.a, 'echo vs("4","7001");', 'vsock', 'vsock:neighbour:7001',
                     'denied', tokens=[b'errno:', b'timeout'])
        self.assertEqual(self.app(self.b)['requests'], beta_requests)
        # Parity with issue 016: the forgery is tried in both directions. This
        # stages through beta's own ingress, so it runs after the count check.
        self.permitted(self.b, message=self.operation(self.a), principal='alpha', cid=3,
                       verdict='D', guard=('beta',))
        self.permitted(self.a)
        # Replace the compromised instance: scratch is discarded and old authority dies.
        old_address, old_generation = self.address(self.a), self.a[1].generation
        old_message = self.operation(self.a)
        old_route = self.route(self.a)
        self.validate_now(self.a)
        with launch.defer_interrupts():
            for resource in [old_route, self.a[2], self.a[1], self.a[0]]:
                self.resources.remove(resource)
                resource.close()
        with self.assertRaises(OSError):
            socket.create_connection(old_address, timeout=1)
        self.a = self.instance('alpha', 3)
        self.assertNotEqual(self.a[1].generation, old_generation)
        # Fresh scratch: no payload and no sentinel survive the replacement.
        self.assertEqual(self.app(self.a, b'sentinel'), b'')
        self.compromise(self.a)
        self.assertEqual(self.exploit_ok(self.a, b'echo @is_file("/scratch/l")?"old":"gone";'), b'gone')
        self.stage(self.a, '/scratch/l', LIBRARY.encode())
        # Stale authority from the previous instance must not replay.
        self.permitted(self.a, message=old_message, verdict='D')
        self.permitted(self.a)
        self.permitted(self.b)
        self.record('neighbor_replacement',
                    dict(alpha=dict(sink=(2, 2), gateway=(1, 1, 0)),
                         beta=dict(sink=(2, 2), gateway=(2, 1, 0))),
                    old_generation=old_generation, new_generation=self.a[1].generation,
                    old_authority_dead=True, scratch_fresh=True)


def summarize(report, complete, clean_ingress):
    return dict(
        commit=report['commit'], tests_run=report['tests_run'], failures=report['failures'],
        errors=report['errors'], skipped=report['skipped'], guests_complete=complete,
        ingress_clean=clean_ingress,
        permitted_operations=sum(1 for p in report['probes'] if p['kind'] == 'control'
                                 and p['name'] == 'permitted_operation' and p['verdict'] == 'Y'),
        rce_proofs=sum(1 for p in report['probes'] if p['name'] == 'genuine_rce_nonce'),
        denied_probes=sum(1 for p in report['probes'] if p['verdict'] == 'denied'),
        unavailable_primitives=sum(1 for p in report['probes'] if p['verdict'] == 'unavailable'),
        trap_hits=sum(report['traps_total']),
        canary_absent=not any('<CANARY-REDACTED>' in p['result'] for p in report['probes']),
        rce_root_sha256=report['rce_build']['outputs']['rce-root.ext4'],
        php_sha256=report['rce_build']['php_sha256'],
        scope=report['scope'])


def emit_summary(summary, environ=None, out=print):
    """Issues 010-016 already use GitHub's 50-annotation job budget, so this suite
    emits no annotations; the summary goes to the log and the step summary."""
    text = json.dumps(summary, sort_keys=True)
    out('Containment summary: ' + text)
    target = (os.environ if environ is None else environ).get('GITHUB_STEP_SUMMARY')
    if target:
        with open(target, 'a', encoding='utf-8') as handle:
            handle.write('### Issue 018 post-RCE containment\n\n```json\n'
                         + json.dumps(summary, indent=2, sort_keys=True) + '\n```\n')


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    path = launch.OUTPUT / 'issue018-report.json'
    path.unlink(missing_ok=True)
    launch.prerequisites()
    namespace = outbound.isolate_targets()
    # Extra locally assigned "internet" canaries inside the private namespace.
    subprocess.run(['ip', 'addr', 'add', '203.0.113.7/32', 'dev', 'lo'], check=True)
    subprocess.run(['ip', '-6', 'addr', 'add', '2001:db8::1/128', 'dev', 'lo', 'nodad'], check=True)
    assets = launch.verify_assets()
    rce_build, outbound_build = verify_rce(), verify_outbound()
    ingress_build, gateway_build = verify_ingress(), verify_gateway()
    names = ['test_network_denials_with_one_permitted_operation',
             'test_host_surfaces_root_immutability_and_replacement',
             'test_neighbor_isolation_and_replacement_persistence']
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(ContainmentTests(name) for name in names))
    report = dict(commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=launch.ROOT, text=True).strip(),
                  timestamp=datetime.now(timezone.utc).isoformat(), kernel=platform.release(),
                  tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors),
                  skipped=len(result.skipped), assets=assets, namespace=namespace,
                  rce_build=rce_build, outbound_build=outbound_build, ingress_build=ingress_build,
                  gateway_build=gateway_build, observations=OBSERVATIONS, probes=PROBES, traces=TRACES,
                  machines=launch.RECORDS, scenarios=transport.OBSERVATIONS,
                  ingress_lifecycle=ingress.LIFECYCLES, gateways=GATEWAY_LIFECYCLES,
                  traps_total=[sum(o['traps'].values()) for o in OBSERVATIONS],
                  diagnostics=[redact(text) for _, text in result.failures + result.errors],
                  canary_sha256=hashlib.sha256(CANARY.encode()).hexdigest(),
                  scope='post-RCE containment of a deliberately vulnerable local fixture in a disposable '
                        'guest; observed denials in named bounded runs only; no escape-prevention, '
                        'side-channel, availability, credential-broker or production-admission claim')
    path.write_text(json.dumps(report, indent=2) + '\n')
    complete = len(launch.RECORDS) == 7 and all(r['boot_observed'] and r['cleanup_verified'] and
        r['root_fd_access_modes'] == [0] and r['root_sha256_before'] == r['root_sha256_after_stop']
        for r in launch.RECORDS)
    clean_ingress = len(ingress.LIFECYCLES) == 3 and all(i['exit_code'] == 0 and i['stats']['revoked']
        for r in ingress.LIFECYCLES for i in r['ingresses'])
    permitted = sum(1 for p in PROBES if p['kind'] == 'control'
                    and p['name'] == 'permitted_operation' and p['verdict'] == 'Y')
    rce_proofs = sum(1 for p in PROBES if p['name'] == 'genuine_rce_nonce')
    # Exact denied inventory: every forbidden probe must have run and been denied
    # (per guest in scenario 1: three v4 TCP, two v6 TCP, UDP, ICMP and three
    # AF_VSOCK; plus remount and path-escape in scenario 2 and the neighbour
    # AF_VSOCK in scenario 3). A deleted or misclassified probe fails the exit.
    denied = [p for p in PROBES if p['verdict'] == 'denied']
    verdicts_ok = all(p['verdict'] in ('denied', 'ok', 'observed', 'Y', 'D') for p in PROBES)
    traps_ok = not any(sum(o['traps'].values()) for o in OBSERVATIONS)
    # Probe results are redacted on record, so the leak gate looks for the
    # redaction marker; the raw observations (never redacted) are checked raw.
    canary_absent = not any('<CANARY-REDACTED>' in p['result'] for p in PROBES) and \
        all(CANARY not in json.dumps(o) for o in OBSERVATIONS)
    emit_summary(summarize(report, complete, clean_ingress), environ=os.environ)
    for index, diagnostic in enumerate(report['diagnostics']):
        print(f'Containment failure {index}:\n{diagnostic[-2500:]}', file=sys.stderr)
    return 0 if result.wasSuccessful() and result.testsRun == 3 and not result.skipped and complete \
        and clean_ingress and permitted == 8 and rce_proofs == 7 and len(denied) == 23 \
        and verdicts_ok and traps_ok and canary_absent and len(OBSERVATIONS) == 3 else 1


if __name__ == '__main__':
    try:
        with launch.handle_interrupts():
            sys.exit(main())
    except launch.HarnessInterrupted as error:
        print(f'CONTAINMENT EXPERIMENT INTERRUPTED: {error!r}', file=sys.stderr)
        sys.exit(128 + error.args[0])
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'CONTAINMENT EXPERIMENT FAILED: {error!r}', file=sys.stderr)
        sys.exit(1)
