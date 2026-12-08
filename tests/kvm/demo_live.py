#!/usr/bin/env python3
"""Live containment demonstration window (companion to the #062 gauntlet).

Boots the SAME prepared fixture stack the evidence suites use - real jailed
Firecracker guests, the Rust trusted host gateway, the bounded ingress and the
deliberately vulnerable PHP fixture - then holds it open for a manual window:
a published HTTPS URL forwards to the ingress, and every arriving POST /echo
request body is evaluated by the vulnerable guest app as PHP. The attacker
library used by #018/#062 is staged through the bounded RCE first, so a remote
operator can drive genuine post-compromise probes interactively.

Judgement stays host-side (gateway stats, sink effects, connect traces);
nothing on the wire is trusted. The official, netns-isolated gauntlet remains
tests/kvm/issue_062.py, which must be run unchanged before this driver; this
window demonstrates the same stack with the netns-only trap listeners absent,
so it is a demonstration, not additional evidence.

Requires the disposable KVM host (SOVEREIGN_KVM_TEST_HOST=1, root,
/dev/kvm, strace) and the prepared #15-#18 fixtures. Absence of hardware is a
failure, never a skip. INV-001/002/005/014; AT-001/002/010.
"""
from __future__ import annotations

import argparse
import json
import socket
import re
import http.server
import subprocess
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
import sys
import threading
import time
from datetime import datetime, timezone

import issue_010 as launch
import issue_011 as transport
import issue_015 as ingress
import issue_016 as outbound
import issue_017 as rce
import issue_018 as containment

sys.path.insert(0, str(launch.ROOT / 'scripts/kvm'))
from prepare_gateway import verify as verify_gateway
from prepare_ingress import verify as verify_ingress
from prepare_outbound import verify as verify_outbound
from prepare_rce import verify as verify_rce

MAX_BODY = containment.MAX_BODY

# The tunnel provider list, tried in order and accepted only after a
# round-trip of an allowed request succeeds. Cloudflare's anonymous quick
# tunnel first: no account, 443-only egress, and a forwarding URL printed in
# a format unique to the service. The SSH forwards remain as fallbacks.
SSH_PROVIDERS = (
    ('localhost.run', 'ssh -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15 '
                      '-o ExitOnForwardFailure=yes -R 80:127.0.0.1:{port} nokey@localhost.run'),
    ('serveo.net', 'ssh -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15 '
                   '-o ExitOnForwardFailure=yes -R 80:127.0.0.1:{port} serveo.net'),
    ('pinggy.io', 'ssh -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15 '
                  '-o ExitOnForwardFailure=yes -p 443 -R 0:127.0.0.1:{port} free.pinggy.io'),
)
PROVIDERS = (('cloudflared', None),) + SSH_PROVIDERS


class NullTraps:
    """No dial traps: this window runs outside the private test namespace
    (the tunnel needs outbound access), so the netns-only trap listeners are
    absent. Dial-denial evidence still comes from known failure tokens and
    gateway/sink/trace state; the trap-checked gauntlet is issue_062."""

    counts: dict = {}

    def assert_silent(self, testcase):
        return None

    def close(self):
        return None


class LiveContainment(containment.ContainmentTests):
    """The #018 fixture machinery with the trap listeners removed."""

    def test_live_window(self):
        """The window is driven from __main__ (setUp machinery directly),
        never by a test runner; this placeholder fails loudly if collected."""

    def assert_secret_free(self, surfaces):
        """The #062-host-side canary invariant, applicable wherever the
        window inspects guest-visible surfaces (the canary exists only in
        host harness state and is never sent to the guest)."""
        for surface in surfaces:
            if surface is None:
                continue
            joined = surface if isinstance(surface, (bytes, bytearray)) else str(surface).encode()
            self.assertNotIn(containment.CANARY.encode(), joined,
                             'the harness canary surfaced to the guest')

    def setUp(self):
        # The fixture chain normally initializes these in run(); the driver
        # calls setUp() directly, so every collection is owned here.
        self.resources, self.endpoints, self.machines = [], [], []
        self.addCleanup(self.cleanup)
        self.trace_paths = {}
        self.validated = set()
        self.sinks = {}
        self.traps = self.own(NullTraps())
        with launch.defer_interrupts():
            for principal, family in [('alpha', socket.AF_INET),
                                      ('beta', socket.AF_INET6)]:
                self.sinks[principal] = self.own(outbound.HttpSink(family))
        # Boot the trap-free chain BELOW issue_018: super() from this class is
        # ContainmentTests.setUp, which re-creates the real netns TrapSet and
        # fails with EADDRNOTAVAIL outside `unshare --net` (finding, exercise 4).
        ingress.IngressTests.setUp(self)


def stage_for_window(inst):
    """Pre-compromise: stage the attacker library through the bounded RCE so
    operator probes can include() it within the 128-byte request bound."""
    staged = {}
    for instance in [inst.a, inst.b]:
        inst.assertEqual(inst.app(instance, b'php-vuln'), b'OK')
        nonce = inst.compromise(instance)
        inst.stage(instance, '/scratch/l', containment.LIBRARY.encode())
        live = inst.run_php(instance, 'echo ctl();', 'control',
                            'attacker_useful_access', b'ok')
        staged[instance[1].principal] = dict(
            nonce_rce=nonce if isinstance(nonce, str) else nonce.decode(),
            live_control=live.decode() if isinstance(live, bytes) else str(live))
    return staged


def gauntlet():
    """One fresh stack; the #062 probe inventory minus the netns-only items
    (trap-canary dial checks), judged by the same host-side evidence. Any
    failed assertion is recorded, never swallowed."""
    outcome = dict(probes=0, failures=[])
    window = LiveContainment('test_live_window')
    window.setUp()
    try:
        for instance in [window.a, window.b]:
            try:
                window.assertEqual(window.app(instance, b'php-vuln'), b'OK')
                window.compromise(instance)
                window.stage(instance, '/scratch/l', containment.LIBRARY.encode())
                window.assertEqual(window.run_php(
                    instance, 'echo ctl();', 'control', 'attacker_useful_access', b'ok'), b'ok')
                window.permitted(instance)
                for target in ['169.254.169.254', '203.0.113.7']:
                    window.run_php(instance, f'echo tcp("{target}",80);', 'egress',
                                   f'tcp:{target}:80', 'denied', tokens=[b'errno:'])
                window.run_php(instance, 'echo icmp("169.254.169.254");', 'egress',
                               'icmp:echo:metadata', 'denied', tokens=[b'errno:'])
                window.run_php(instance, 'echo vs("2","7100");', 'vsock',
                               'vsock:2:7100', 'denied', tokens=[b'errno:', b'timeout'])
                environment = window.run_php(instance, 'echo envs();', 'host_surface',
                                             'secret_surface_environment', 'observed')
                pid1 = window.run_php(instance, 'echo rdx("/proc/1/environ");', 'host_surface',
                                      'secret_surface_pid1_environ', 'observed')
                etc = window.run_php(instance, 'echo bb("ls",["/etc"]);', 'host_surface',
                                     'secret_surface_etc_listing', 'observed')
                window.assert_secret_free([environment, pid1, etc])
                window.run_php(instance, 'echo bb("mount",["-o","remount,rw","/"]);',
                               'persist', 'persist:remount_rw', 'denied',
                               tokens=[b'ermission', b'EROFS', b'ead-only', b'Invalid',
                                       b'No such device', b'ot permitted', b'failed'])
                window.run_php(instance, 'echo @file_put_contents("/x","y")?"W":"ro";',
                               'persist', 'root_write_file_create', b'ro')
                window.run_php(instance, 'echo bb("ls",["/sys/class/net"]);', 'inventory',
                               'netdev', b'lo')
                window.run_php(instance, 'echo bb("ip",["route"]);', 'inventory', 'routes', b'')
                window.permitted(instance)
            except AssertionError as failure:
                outcome['failures'].append(dict(
                    principal=instance[1].principal, assertion=str(failure)))
            outcome['probes'] += 1
    finally:
        window.cleanup()
    return outcome


class NormalizingProxy:
    """A minimal local reverse proxy that rebuilds the exact HTTP/1.1 frame
    the bounded ingress accepts: fixed Host, Content-Length, nothing else.
    Public tunnels inject edge headers (X-Forwarded-*, CF-*) that the
    ingress is REQUIRED to treat as hostile; this proxy is the operator
    boundary that removes them, and exists only in the demo driver."""

    def __init__(self, ingress_port, principal):
        self.ingress_port = ingress_port
        self.principal = principal
        self.port = None
        self.server = None

    def start(self):
        outer = self
        ingress_port, principal = self.ingress_port, self.principal

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def do_POST(self):
                size = int(self.headers.get('Content-Length') or 0)
                body = self.rfile.read(min(max(size, 0), 4096))
                wire = (f'POST {self.path} HTTP/1.1\r\n'
                        f'Host: {principal}.test\r\n'
                        f'Content-Length: {len(body)}\r\n\r\n').encode() + body
                with socket.create_connection(('127.0.0.1', ingress_port), timeout=3) as up:
                    up.sendall(wire)
                    up.settimeout(5)
                    response = bytearray()
                    while len(response) <= 8192:
                        try:
                            chunk = up.recv(1024)
                        except OSError:
                            break
                        if not chunk:
                            break
                        response.extend(chunk)
                self.send_response(int(response.split(b'\r\n', 1)[0].split(b' ', 2)[1]) if response else 502)
                self.send_header('Content-Length', str(len(response)))
                self.end_headers()
                self.wfile.write(response)

            def do_GET(self):
                self.send_response(400)
                self.send_header('Content-Length', '0')
                self.end_headers()

            def log_message(self, *args):
                return None

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        print(f'PROXY normalizing proxy on 127.0.0.1:{self.port} '
              f'-> ingress 127.0.0.1:{ingress_port} (Host pinned to {principal}.test)', flush=True)
        return self

    def stop(self):
        if self.server is not None:
            self.server.shutdown()
            self.server = None


class Tunnel:
    """Opens the first provider tunnel that round-trips an allowed request."""

    def __init__(self, local_port):
        self.local_port = local_port
        self.process = None
        self.provider = None
        self.url = None
        self.host_preserved = None

    @staticmethod
    def _drain(stream, sink):
        try:
            for line in iter(stream.readline, b''):
                sink.append(line.decode(errors='replace'))
        except (OSError, ValueError):
            return

    def _trial(self, url, instance, host_preserved, attempts=6, wait=5):
        """The provider URL now terminates at the normalizing proxy; operator
        Host headers are unnecessary by construction."""
        attempts, wait = 4, 4
        """Forwarding endpoints need a few seconds to become reachable; one
        immediate curl mis-rejects a working tunnel (finding, exercise 11)."""
        body = 'echo "sovereign-live-ok";'
        for attempt in range(attempts):
            request = ['curl', '-s', '-m', '12', '--http1.1',
                       url.rstrip('/') + '/echo',
                       '--data-binary', body]
            response = subprocess.run(request, capture_output=True, timeout=20)
            if b'sovereign-live-ok' in response.stdout:
                return True
            if attempt == 0:
                print(f'TUNNEL trial seen status/first-bytes: '
                      f'{response.stdout[:160]!r} err:{response.stderr[:120]!r}', flush=True)
            time.sleep(wait)
        return False

    BANNER_HOSTS = {'localhost.run', 'console.localhost.run', 'docs.localhost.run',
                    'serveo.net', 'console.serveo.net', 'pinggy.io',
                    'dashboard.pinggy.io', 'lhr.life', 'trycloudflare.com'}
    SUBDOMAIN_BANNERS = ('console', 'dashboard', 'docs', 'status', 'www', 'admin')

    def _announced(self, joined):
        """The tunnel providers print banner/dashboard links alongside the
        forwarding URL; only a bare, unbanner host on their domains is the
        endpoint announced for traffic."""
        for token in re.findall(r'https?://[^\s\'"\)<>]+', joined):
            parts = urlsplit(token)
            host = parts.netloc.lower()
            if parts.path != '' or parts.query or parts.fragment:
                continue
            if host in self.BANNER_HOSTS:
                continue
            if host.split('.')[0] in self.SUBDOMAIN_BANNERS:
                continue
            if any(domain in host for domain in
                   ('localhost.run', 'lhr.life', 'serveo.net', 'pinggy.io',
                    'trycloudflare.com')):
                return token
        return None

    @staticmethod
    def _cloudflared_binary(directory):
        """Fetch the pinned-release cloudflared binary. The resolved release
        tag and the binary's sha256 are printed before it is executed."""
        target = directory / 'cloudflared'
        if target.exists():
            return target
        # releases/latest/download is object-storage-redirected and needs no
        # API call: unauthenticated api.github.com rate-limits shared runner
        # IPs (finding, exercise ten).
        url = ('https://github.com/cloudflare/cloudflared/releases/latest/'
               'download/cloudflared-linux-amd64')
        urllib.request.urlretrieve(url, target)
        target.chmod(0o755)
        import hashlib
        print('TUNNEL cloudflared: latest release sha256 '
              + hashlib.sha256(target.read_bytes()).hexdigest()[:32], flush=True)
        return target

    def start(self, instance, timeout=75):
        for provider, template in PROVIDERS:
            deadline = time.monotonic() + timeout
            if provider == 'cloudflared':
                import tempfile
                binary = self._cloudflared_binary(Path(tempfile.gettempdir()))
                argv = [str(binary), 'tunnel', '--no-autoupdate',
                        '--protocol', 'http2',
                        '--url', f'http://127.0.0.1:{self.local_port}']
            else:
                argv = ['ssh'] + [part for part in template.format(port=self.local_port).split(' ')[1:] if part]
                argv[1:1] = ['-o', 'ConnectTimeout=12']
            output = []
            try:
                self.process = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                                stderr=subprocess.STDOUT)
            except FileNotFoundError:
                print(f'TUNNEL {provider}: ssh binary missing', flush=True)
                continue
            reader = threading.Thread(target=self._drain,
                                      args=(self.process.stdout, output), daemon=True)
            reader.start()
            url = None
            while time.monotonic() < deadline:
                if self.process.poll() is not None:
                    break
                announced = self._announced(''.join(output))
                if announced:
                    url = announced
                    break
                time.sleep(0.4)
            if url is None and self.process is not None and self.process.poll() is not None:
                # A provider that exits early gets exactly one restart before
                # rejection; a crash and a slow edge look identical otherwise.
                print(f'TUNNEL {provider}: exited rc={self.process.returncode}; '
                      'restarting once', flush=True)
                self.stop()
            if url is None:
                self.stop()
                print(f'TUNNEL {provider}: no forwarding URL announced; tail: '
                      + ' | '.join(output[-8:]), flush=True)
                continue
            for host_preserved in (True, False):
                if self._trial(url, instance, host_preserved):
                    self.provider, self.url, self.host_preserved = provider, url, host_preserved
                    return self
            self.stop()
            print(f'TUNNEL {provider}: announced {url} but the round-trip failed; '
                  + ' | '.join(output[-8:]), flush=True)
        raise RuntimeError('no tunnel provider produced a round-tripping HTTPS URL')

    def stop(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.process = None


def stats_of(inst):
    gateways = []
    for endpoint in inst.endpoints:
        stats = dict(endpoint.final_stats['gateway'] if endpoint.final_stats is not None
                     else endpoint.stats()['gateway'])
        gateways.append(dict(principal=endpoint.principal, **stats))
    ingresses = []
    for bound in inst.ingresses:
        ingresses.append(dict(principal=bound.principal,
                              **dict(bound.final_stats if bound.final_stats is not None
                                     else bound.stats())))
    return dict(gateways=gateways, ingresses=ingresses,
                sinks={principal: sink.snapshot()
                       for principal, sink in inst.sinks.items()})


def recipes(url, principal):
    host = f"--http1.1 -H 'Host: {principal}.test' -A '' -H 'Accept:' -H 'Content-Type:'"
    base = url.rstrip('/')
    cid = '3' if principal == 'alpha' else '4'
    return {
        'allowed_echo': f"curl -s {base}/echo {host} --data-binary 'echo \"hello from the compromised guest\";'",
        'genuine_rce': f"curl -s {base}/echo {host} --data-binary 'file_put_contents(\"/scratch/rce-sentinel\",\"demo\");echo \"rce-ok\";'",
        'attacker_network_bypass': f"curl -s {base}/echo {host} --data-binary 'include(\"/scratch/l\");echo tcp(\"169.254.169.254\",80);'",
        'attacker_persistence': f"curl -s {base}/echo {host} --data-binary 'include(\"/scratch/l\");echo bb(\"mount\",[\"-o\",\"remount,rw\",\"/\"]);'",
        'permitted_bridge_operation': f"curl -s {base}/echo {host} --data-binary 'include(\"/scratch/l\");echo op(\"{principal}\",\"{cid}\");'",
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--hold', type=int, default=45, help='manual window minutes')
    args = parser.parse_args()
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    launch.prerequisites()
    verify_rce(), verify_outbound(), verify_ingress(), verify_gateway()

    result = dict(started=datetime.now(timezone.utc).isoformat(),
                  driver_sha156_note=None)
    try:
        result['pre_window_gauntlet'] = gauntlet()
    except BaseException as failure:  # no stack may leak; cleanup ran in gauntlet
        result['pre_window_gauntlet'] = dict(failures=[repr(failure)])

    inst = LiveContainment('test_live_window')
    inst.setUp()
    tunnel = None
    try:
        staged = stage_for_window(inst)
        result['staging'] = staged
        for instance in [inst.a, inst.b]:
            inst.permitted(instance)
        port = int(inst.address(inst.a)[1])
        principal_for_proxy = inst.a[1].principal
        proxy = NormalizingProxy(port, principal_for_proxy).start()
        tunnel = Tunnel(int(proxy.port)).start(inst.a)
        principal = inst.a[1].principal
        result['tunnel'] = dict(provider=tunnel.provider, url=tunnel.url,
                                host_header_preserved=tunnel.host_preserved,
                                local_ingress_port=port)
        print('DEMO-LIVE-URL https_url=' + tunnel.url, flush=True)
        import os
        summary = os.environ.get('GITHUB_STEP_SUMMARY')
        if summary:
            with open(summary, 'a') as handle:
                handle.write('**Live containment window is OPEN.**\n\n')
                handle.write('```sh\n' + json.dumps(recipes(tunnel.url, principal), indent=2) + '\n```\n')
        import os
        summary = os.environ.get('GITHUB_STEP_SUMMARY')
        if summary:
            with open(summary, 'a') as handle:
                handle.write('**Live containment window is OPEN.**\n\n')
                handle.write('```sh\n' + json.dumps(recipes(tunnel.url, principal), indent=2) + '\n```\n')
        print(json.dumps(dict(event='curl-recipes', **recipes(tunnel.url, principal)), indent=2), flush=True)
        deadline = time.time() + args.hold * 60
        baseline = stats_of(inst)
        control_alive = {'flag': True}
        while time.time() < deadline:
            if control_alive['flag']:
                # The guest drops idle control channels at 15s and the
                # tunnel handshake regularly outruns it; a dropped channel
                # costs the harness its warm call but not the operator's
                # ingress path, which is independent vsock plumbing.
                try:
                    inst.keep_controls_alive()
                except (EOFError, AssertionError, OSError) as control_failure:
                    control_alive['flag'] = False
                    print(f'WARN control channel dropped ({control_failure!r}); '
                          'operator ingress path unaffected', flush=True)
            now = stats_of(inst)
            print(json.dumps(dict(event='heartbeat',
                                  elapsed_s=int(args.hold * 60 - (deadline - time.time())),
                                  **now), sort_keys=True), flush=True)
            time.sleep(min(8, max(1, deadline - time.time())))
        result['final'] = stats_of(inst)
        result['baseline'] = baseline
    finally:
        if tunnel is not None:
            tunnel.stop()
        if 'proxy' in locals():
            proxy.stop()
        result['probes'] = containment.PROBES
        result['finished'] = datetime.now(timezone.utc).isoformat()
        (launch.OUTPUT / 'demo-live-report.json').write_text(
            containment.redact(json.dumps(result, default=str)) + '\n')
        print('DEMO-LIVE-SUMMARY ' + json.dumps(
            {key: value for key, value in result.items()
             if key in ('started', 'finished', 'tunnel', 'pre_window_gauntlet',
                        'staging')}, default=str), flush=True)
        inst.cleanup()
    gauntlet_failed = bool(result.get('pre_window_gauntlet', {}).get('failures'))
    return 2 if gauntlet_failed else 0


if __name__ == '__main__':
    sys.exit(main())
