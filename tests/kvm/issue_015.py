#!/usr/bin/env python3
"""Local HTTP to real guest apps. Rust owns all ingress parsing and routing."""
from datetime import datetime, timezone
import hashlib
import json
import platform
import socket
import subprocess
import sys
import time
import unittest

import issue_010 as launch
import issue_011 as transport
from issue_013 import BridgeTests
from host_endpoint import Endpoint

sys.path.insert(0, str(launch.ROOT / 'scripts/kvm'))
from prepare_ingress import verify
from prepare_gateway import verify as verify_gateway

OBSERVATIONS = []
LIFECYCLES = []


def http(host, body=b'hello'):
    return f'POST /echo HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n\r\n'.encode() + body


def response(stream):
    stream.settimeout(5)
    received = bytearray()
    deadline = time.monotonic() + 5
    while True:
        launch.require(time.monotonic() < deadline, 'HTTP response deadline exceeded')
        try:
            data = stream.recv(1024)
        except ConnectionResetError:
            launch.require(bool(received), 'Ingress reset without HTTP response')
            break
        if not data:
            break
        received.extend(data)
        launch.require(len(received) <= 2048, 'HTTP response exceeded bound')
    head, body = bytes(received).split(b'\r\n\r\n', 1)
    lines = head.split(b'\r\n')
    headers = dict(line.split(b': ', 1) for line in lines[1:])
    launch.require(len(headers) == 4 and len(lines) == 5, 'Unexpected or duplicate HTTP response headers')
    launch.require(headers == {b'Content-Length':str(len(body)).encode(), b'Content-Type':b'application/octet-stream',
                               b'X-Content-Type-Options':b'nosniff', b'Connection':b'close'}, 'Unexpected response headers')
    return lines[0], body


class IngressTests(BridgeTests):
    def setUp(self):
        self.ingresses = []
        self.routes = {}
        self.configurations = {}
        super().setUp()

    def endpoint_binary(self):
        return launch.ASSETS / 'gateway-harness'

    def endpoint_arguments(self, principal):
        root_hash = hashlib.sha256((launch.ASSETS / 'bridge-root.ext4').read_bytes()).hexdigest()
        return ('127.0.0.1:1', root_hash, 'deny')

    def instance(self, principal, cid):
        instance = super().instance(principal, cid)
        machine, endpoint, _ = instance
        self.configurations[machine.identifier] = launch.api(machine.socket, 'GET', '/vm/config')
        with launch.defer_interrupts():
            ingress = self.own(Endpoint(machine.jail / 'v.sock', principal, cid, machine.process.pid, 65534,
                                         binary=launch.ASSETS / 'ingress-harness', extra_args=(principal + '.test',)))
            self.ingresses.append(ingress)
        ingress.start()
        self.routes[endpoint.generation] = ingress
        return instance

    def route(self, instance):
        return self.routes[instance[1].generation]

    def address(self, instance):
        host, port = self.route(instance).ready['address'].split(':')
        self.assertEqual(host, '127.0.0.1')
        return host, int(port)

    def call(self, instance, wire):
        with socket.create_connection(self.address(instance), timeout=3) as stream:
            stream.sendall(wire)
            return response(stream)

    def app(self, instance, command=b'stats'):
        status, data = instance[2].exchange(command, opcode=7)
        self.assertEqual(status, 0)
        return json.loads(data) if command == b'stats' else data

    def allowed(self, instance, body=b'hello'):
        before = self.app(instance)
        self.assertEqual(self.call(instance, http(instance[1].principal + '.test', body)), (b'HTTP/1.1 200 OK', body))
        after = self.app(instance)
        self.assertEqual(after['connections'], before['connections'] + 1)
        self.assertEqual(after['requests'], before['requests'] + 1)
        self.assertEqual(after['last'].encode(), body)

    def record(self, scenario, **extra):
        for machine in self.machines:
            if machine.process.poll() is None:
                self.assertEqual(launch.api(machine.socket, 'GET', '/vm/config'), self.configurations[machine.identifier])
                self.assertEqual(launch.api(machine.socket, 'GET', '/')['state'], 'Running')
        for endpoint in self.endpoints:
            self.assertEqual(endpoint.accepted, 0)
            self.assertEqual(endpoint.rejected, 0)
        OBSERVATIONS.append(dict(scenario=scenario, ingresses=[dict(principal=i.principal, ready=i.ready, stats=i.stats()) for i in self.ingresses],
                                 gateway_requests=0, management_configuration_unchanged=True, **extra))

    def cleanup(self):
        if not self.resources:
            return
        try:
            super().cleanup()
        finally:
            LIFECYCLES.append(dict(scenario=self._testMethodName,
                                   ingresses=[dict(principal=i.principal, address=(i.ready or {}).get('address'), stats=i.final_stats,
                                                   exit_code=i.process.returncode if i.process else None) for i in getattr(self,'ingresses',[])]))

    def test_routing_confusion_and_management_tunnels(self):
        for instance in [self.a, self.b]:
            for body in [b'hello', 'λ'.encode() * 64, b'', b'CONNECT 7000\nPUT /actions HTTP/1.1\r\n\r\n']:
                self.allowed(instance, body)
        base = http('alpha.test', b'x').decode()
        attacks = []
        for path in ['/actions', '/vm', '/echo?port=7000', '/%65cho', '//echo', '/echo/../actions',
                     'http://beta.test/echo', '/echo%00', '/echo%2f..%2factions']:
            attacks.append(base.replace('/echo', path, 1).encode())
        for host in ['beta.test', 'alpha.test:7001', 'alpha.test@127.0.0.1', 'ALPHA.TEST']:
            attacks.append(base.replace('alpha.test', host).encode())
        for header in ['Host: alpha.test', 'Content-Length: 1', 'Transfer-Encoding: chunked', 'Connection: upgrade',
                       'Upgrade: websocket', 'X-Forwarded-Host: beta.test', 'X-Socket: /api.sock', 'Authorization: Bearer fixture']:
            attacks.append(base.replace('\r\n\r\n', '\r\n' + header + '\r\n\r\n').encode())
        attacks += [base.replace('POST /echo', 'CONNECT 127.0.0.1:7000').encode(),
                    base.replace('POST /echo', 'CONNECT /api.sock').encode(),
                    base.replace('POST ', 'GET ').encode(), base.replace('Content-Length: 1', 'Content-Length: 01').encode(),
                    base.replace('Host: alpha.test\r\n', '').encode(), base.replace('Content-Length: 1\r\n', '').encode(),
                    base.replace('HTTP/1.1', 'HTTP/1.0').encode(), http('alpha.test', b'\xff')]
        before = [self.app(self.a), self.app(self.b)]
        for attack in attacks:
            self.assertEqual(self.call(self.a, attack), (b'HTTP/1.1 400 Bad Request', b'REJECTED'))
        self.assertEqual([self.app(self.a), self.app(self.b)], before)
        self.assertEqual(self.route(self.a).stats()['rejected'], len(attacks))
        # One connection can cause at most one dispatch, even with a pipelined request.
        self.assertEqual(self.call(self.a, http('alpha.test', b'one') + http('beta.test', b'two')), (b'HTTP/1.1 200 OK', b'one'))
        self.assertEqual(self.app(self.a)['requests'], before[0]['requests'] + 1)
        self.assertEqual(self.app(self.b), before[1])
        self.allowed(self.b)
        self.record('routing_confusion', denied_before_dispatch=len(attacks), apps=[self.app(self.a), self.app(self.b)],
                    fixed_app_port=8000, pipeline_dispatches=1)

    def test_size_deadlines_and_hostile_guest_replies(self):
        before = self.app(self.a)
        oversized = [http('alpha.test', b'x'*129),
                     b'POST /echo HTTP/1.1\r\nHost: ' + b'x'*2048 + b'\r\nContent-Length: 0\r\n\r\n']
        for wire in oversized:
            self.assertEqual(self.call(self.a, wire), (b'HTTP/1.1 400 Bad Request', b'REJECTED'))
        timings = []
        for partial in [b'POST /echo HTTP/1.1\r\n', http('alpha.test', b'123')[:-2]]:
            started = time.monotonic()
            self.assertEqual(self.call(self.a, partial), (b'HTTP/1.1 400 Bad Request', b'REJECTED'))
            timings.append(time.monotonic() - started)
            self.assertLess(timings[-1], 2.5)
        self.assertEqual(self.app(self.a), before)
        for mode in [b'oversize', b'invalid', b'version', b'headers', b'timeout']:
            self.assertEqual(self.app(self.a, mode), b'OK')
            started = time.monotonic()
            self.assertEqual(self.call(self.a, http('alpha.test')), (b'HTTP/1.1 502 Bad Gateway', b'FAILED'))
            timings.append(time.monotonic() - started)
            self.assertLess(timings[-1], 3)
            self.allowed(self.b)
        self.assertEqual(self.app(self.a)['requests'], 5)
        self.assertEqual(self.app(self.a, b'echo'), b'OK')
        self.allowed(self.a)
        self.record('bounds_and_hostile_replies', denied_before_dispatch=4, invalid_guest_replies=5,
                    max_elapsed=max(timings), apps=[self.app(self.a), self.app(self.b)])

    def test_revocation_and_instance_replacement(self):
        self.allowed(self.a)
        old_route = self.route(self.a)
        old_address, old_generation = self.address(self.a), old_route.generation
        with socket.create_connection(old_address, timeout=3) as partial:
            partial.sendall(b'POST /echo HTTP/1.1\r\n')
            started = time.monotonic()
            old_route.close()
            self.assertLess(time.monotonic() - started, 4)
            partial.settimeout(2)
            try:
                self.assertEqual(partial.recv(1024), b'')
            except ConnectionResetError:
                pass
        with self.assertRaises(OSError):
            socket.create_connection(old_address, timeout=1)
        self.assertEqual(self.app(self.a)['requests'], 1)
        self.allowed(self.b)
        with launch.defer_interrupts():
            for resource in [old_route, self.a[2], self.a[1], self.a[0]]:
                self.resources.remove(resource)
                resource.close()
        replacement = self.instance('alpha', 3)
        self.assertNotEqual(self.route(replacement).generation, old_generation)
        self.allowed(replacement, b'new instance')
        self.allowed(self.b)
        self.record('revocation_replacement', old_generation=old_generation,
                    new_generation=self.route(replacement).generation,
                    apps=[self.app(replacement), self.app(self.b)])


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    path = launch.OUTPUT / 'issue015-report.json'
    path.unlink(missing_ok=True)
    launch.prerequisites()
    assets, build, gateway_build = launch.verify_assets(), verify(), verify_gateway()
    names = ['test_routing_confusion_and_management_tunnels', 'test_size_deadlines_and_hostile_guest_replies',
             'test_revocation_and_instance_replacement']
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(IngressTests(name) for name in names))
    report = dict(commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=launch.ROOT,text=True).strip(),
                  timestamp=datetime.now(timezone.utc).isoformat(), kernel=platform.release(), tests_run=result.testsRun,
                  failures=len(result.failures), errors=len(result.errors), skipped=len(result.skipped),
                  assets=assets, build=build, gateway_build=gateway_build, observations=OBSERVATIONS,
                  machines=launch.RECORDS, scenarios=transport.OBSERVATIONS, ingress_lifecycle=LIFECYCLES,
                  diagnostics=[s for _,s in result.failures + result.errors],
                  scope='bounded localhost HTTP to fixed real guest app; not production ingress, authentication or malicious-kernel containment')
    path.write_text(json.dumps(report,indent=2)+'\n')
    transport.notice('Ingress evidence', {k:v for k,v in report.items() if k not in ('build','gateway_build','observations','machines','scenarios','ingress_lifecycle','diagnostics')})
    transport.notice('Ingress build', {k:v for k,v in build.items() if k != 'inputs'})
    for item in OBSERVATIONS:
        transport.notice('Ingress probe ' + item['scenario'], item)
    for item in transport.OBSERVATIONS:
        ingress = next((r for r in LIFECYCLES if r['scenario']==item['scenario']), {})
        # Keep each annotation bounded; detailed device inventory is in the report.
        machines=[{k:v for k,v in m.items() if k != 'guest_inventory'} for m in item['machines']]
        transport.notice('Ingress lifecycle ' + item['scenario'], dict(machines=machines, cleanup_errors=item['cleanup_errors'], ingress=ingress))
    for index, diagnostic in enumerate(report['diagnostics']):
        transport.notice(f'Ingress failure {index}', diagnostic[-2500:])
    complete = len(launch.RECORDS)==7 and all(r['boot_observed'] and r['cleanup_verified'] and
        r['root_fd_access_modes']==[0] and r['root_sha256_before']==r['root_sha256_after_stop'] for r in launch.RECORDS)
    clean_ingress = len(LIFECYCLES)==3 and all(i['exit_code']==0 and i['stats']['revoked'] for r in LIFECYCLES for i in r['ingresses'])
    return 0 if result.wasSuccessful() and result.testsRun==3 and not result.skipped and complete and clean_ingress and len(OBSERVATIONS)==3 else 1


if __name__ == '__main__':
    try:
        with launch.handle_interrupts():
            sys.exit(main())
    except launch.HarnessInterrupted as error:
        print(f'INGRESS EXPERIMENT INTERRUPTED: {error!r}',file=sys.stderr)
        sys.exit(128 + error.args[0])
    except (OSError,RuntimeError) as error:
        print(f'INGRESS EXPERIMENT FAILED: {error!r}',file=sys.stderr)
        sys.exit(1)
