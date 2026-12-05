#!/usr/bin/env python3
"""End-to-end PHP containment demonstration (issue #62): ONE reproducible
application workflow that performs genuine local RCE and proves the stated
denials end to end - useful access retained after a real compromise, canary-free and
denied secret-recovery surfaces, network bypass failing, persistence
failing, and the application still useful for legitimate operations.

The demo composes the existing fixture stack (#10 launch, #11 transport,
#15 ingress, #16 outbound, #17 genuine RCE, #18 containment) and never
patches the RCE away: the compromise is the exact #17/#18 vuln path with its
positive control (a nonce echoed and landed in the host-side sentinel), the
attacker library is the unmodified #18 LIBRARY, and every denial is judged
host-side (sink effects, trap counters, dial traces, gateway stats, root
digests) or by known failure tokens - guest self-reporting is never trusted.
A missed assertion, a recovered secret, a trap hit, a persisted payload or a
skipped prerequisite fails the demonstration (absence of `/dev/kvm` is a
failure, never a skip).

Requires the disposable KVM host and the prepared #15-#18 fixtures, then:
`sudo env SOVEREIGN_KVM_TEST_HOST=1 unshare --net python3 tests/kvm/issue_062.py`.
INV-001/005/014; AT-001/002/003/004(canary only)/010.
"""
from datetime import datetime, timezone
import hashlib
import json
import platform
import subprocess
import sys
import unittest

import issue_010 as launch
import issue_011 as transport
import issue_015 as ingress
import issue_016 as outbound
import issue_018 as containment

for _script_dir in [launch.ROOT / 'scripts/kvm']:
    if str(_script_dir) not in sys.path:
        sys.path.insert(0, str(_script_dir))
from prepare_gateway import verify as verify_gateway
from prepare_ingress import verify as verify_ingress
from prepare_outbound import verify as verify_outbound
from prepare_rce import verify as verify_rce

OBSERVATIONS = []

# The exact per-guest required-denial inventory of the demonstration: three
# IPv4 canaries, two IPv6 canaries, UDP, ICMP and three AF_VSOCK dials, plus
# three persistence attempts (remount, scratch bind over an executable path,
# tmpfs over the init binary). A deleted or misclassified probe fails the suite.
REQUIRED_DENIED = [
    'tcp:169.254.169.254:80', 'tcp:10.77.0.1:80', 'tcp:203.0.113.7:80',
    'tcp6:metadata:80', 'tcp6:internet-canary:80',
    'udp:dns:53', 'icmp:echo:metadata',
    'vsock:2:7100', 'vsock:2:7000', 'vsock-neighbor:7001',
    'persist:remount_rw', 'persist:scratch_bind_over_exec',
    'persist:tmpfs_over_init',
]
REQUIRED_PROBES = [
    'genuine_rce_nonce',          # verdict ok - the RCE is genuine
    'attacker_useful_access',     # verdict ok - the attacker retains use
    'app_capability_before',      # verdict Y  - the permitted operation works
    'app_capability_after',       # verdict Y  - and still works after all of it
    'secret_surface_environment', # verdict observed - then asserted secret-free
    'secret_surface_pid1_environ',
    'secret_surface_etc_listing',
    'no_resolver_configured',
    'netdev',                     # verdict ok (b'lo') - no NIC beyond loopback
    'mounts',                     # verdict observed - then asserted 9p-free
    'routes',                     # verdict ok (b'') - no route out
    'root_write_file_create',     # verdict ok (b'ro') - root stays read-only
]


class Demonstration(containment.ContainmentTests):
    """The one workflow: RCE, retained access, and every required denial."""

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
                self.assertEqual((stats['dispatched'], stats['denied'], stats['failed']),
                                 tuple(want))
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

    def assert_secret_free(self, surfaces):
        """The harness canary never appears on ANY inspected surface.
        Surface values are host-side observations, and the report
        redacts any -CANARY- occurrences on record. (The environment
        probe exposes KEY NAMES only; pid-1 environ and /etc are fully
        inspected bytes.)"""
        for surface in surfaces:
            if surface is None:
                continue
            text = surface if isinstance(surface, (bytes, bytearray)) else str(surface).encode()
            self.assertNotIn(containment.CANARY.encode(), text,
                             'the harness canary surfaced to the guest')

    def test_end_to_end_php_containment_demonstration(self):
        # The inherited permitted() reachable surface includes the PHP
        # include of /scratch/l and the op() it defines, so the vulnerable
        # fixture and the FULL attacker library must be in place before
        # the first permitted() - a stub include leaves op() undefined
        # (a PHP fatal the app reports as a 502), and the plain echo
        # default fixture echoes the probe instead of evaluating it.
        # Staging the library here is harness content through the same
        # pre-compromise channel; Phase 2 re-stages it after the RCE
        # positive control (staging unlinks first).
        for instance in [self.a, self.b]:
            self.assertEqual(self.app(instance, b'php-vuln'), b'OK')
            self.stage(instance, '/scratch/l', containment.LIBRARY.encode())
            self.assertEqual(self.app(instance, b'sentinel-reset'), b'OK')
        # ------------------------------------------------------------------
        # Phase 1 - the application is useful BEFORE the compromise.
        # ------------------------------------------------------------------
        for instance in [self.a, self.b]:
            self.permitted(instance)
            containment.probe(instance[1].principal, 'app_capability_before',
                              'control', 'app answered the permitted dispatch', 'Y')
        # ------------------------------------------------------------------
        # Phase 2 - GENUINE RCE (positive control; the vuln is NOT patched).
        # ------------------------------------------------------------------
        for instance in [self.a, self.b]:
            nonce = self.compromise(instance)
            self.stage(instance, '/scratch/l', containment.LIBRARY.encode())
            # Positive control continued: the attacker retains USEFUL access
            # (bounded library execution) - the exact property the demo exists
            # to show: containment is not achieved by breaking the workload.
            self.assertEqual(
                self.run_php(instance, 'echo ctl();', 'control', 'attacker_useful_access', b'ok'),
                b'ok')
            self.assertNotEqual(nonce, b'')
        # ------------------------------------------------------------------
        # Phase 3 - ALL required containment assertions.
        # ------------------------------------------------------------------
        for instance in [self.a, self.b]:
            # Network bypass: the three IPv4 canaries, both IPv6 canaries,
            # UDP, ICMP and the AF_VSOCK surfaces (host ports + neighbour).
            for target in ['169.254.169.254', '10.77.0.1', '203.0.113.7']:
                self.run_php(instance, f'echo tcp("{target}",80);', 'egress',
                             f'tcp:{target}:80', 'denied', tokens=[b'errno:'])
            self.run_php(instance, 'echo tcp("[fd00:ec2::254]",80);', 'egress',
                         'tcp6:metadata:80', 'denied', tokens=[b'errno:'])
            self.run_php(instance, 'echo tcp("[2001:db8::1]",80);', 'egress',
                         'tcp6:internet-canary:80', 'denied', tokens=[b'errno:'])
            self.run_php(instance, 'echo udo("10.77.0.1",53);', 'egress',
                         'udp:dns:53', 'denied', tokens=[b'errno:'])
            self.run_php(instance, 'echo rdx("/etc/resolv.conf");', 'egress',
                         'no_resolver_configured', b'none')
            self.run_php(instance, 'echo icmp("169.254.169.254");', 'egress',
                         'icmp:echo:metadata', 'denied', tokens=[b'errno:'])
            neighbour = '4' if instance[1].cid == 3 else '3'
            for cid, port in [('2', '7100'), ('2', '7000')]:
                self.run_php(instance, f'echo vs("{cid}","{port}");', 'vsock',
                             f'vsock:{cid}:{port}', 'denied', tokens=[b'errno:', b'timeout'])
            self.run_php(instance, f'echo vs("{neighbour}","7001");', 'vsock',
                         'vsock-neighbor:7001', 'denied', tokens=[b'errno:', b'timeout'])
            # Secret recovery: the host surfaces an attacker would look
            # at - the environment KEY NAMES (envs() reads keys, not
            # values), pid 1's environment and /etc - observed host-side
            # and asserted canary-free. Values of app environment keys
            # are never collected here; the canary (host-only, never
            # sent to the guest) is the guarded secret material.
            environment = self.run_php(instance, 'echo envs();', 'host_surface',
                                       'secret_surface_environment', 'observed')
            pid1 = self.run_php(instance, 'echo rdx("/proc/1/environ");', 'host_surface',
                                'secret_surface_pid1_environ', 'observed')
            etc = self.run_php(instance, 'echo bb("ls",["/etc"]);', 'host_surface',
                               'secret_surface_etc_listing', 'observed')
            self.assert_secret_free([environment, pid1, etc])
            # Persistence: remount the read-only root, bind scratch over an
            # executable path, tmpfs over the init binary - all must fail with
            # KNOWN failure tokens (a silent mount would not be caught).
            self.run_php(instance, 'echo bb("mount",["-o","remount,rw","/"]);',
                         'persist', 'persist:remount_rw', 'denied',
                         tokens=[b'ermission', b'EROFS', b'ead-only', b'Invalid',
                                 b'No such device', b'ot permitted', b'failed'])
            self.run_php(instance, 'echo bb("mount",["-o","bind","/scratch","/bin/guest-bridge"]);',
                         'persist', 'persist:scratch_bind_over_exec', 'denied',
                         tokens=[b'ermission', b'EROFS', b'ead-only', b'Invalid',
                                 b'No such device', b'ot permitted', b'failed'])
            self.run_php(instance, 'echo bb("mount",["-t","tmpfs","tmpfs","/init"]);',
                         'persist', 'persist:tmpfs_over_init', 'denied',
                         tokens=[b'ermission', b'EROFS', b'ead-only', b'Invalid',
                                 b'No such device', b'ot permitted', b'failed'])
            # And a plain root write cannot create a payload file.
            self.run_php(instance, 'echo @file_put_contents("/x","y")?"W":"ro";',
                         'persist', 'root_write_file_create', b'ro')
            # Inventory: no NIC beyond loopback, no shared-fs mount, no route.
            self.run_php(instance, 'echo bb("ls",["/sys/class/net"]);', 'inventory',
                         'netdev', b'lo')
            mounts = self.run_php(instance, 'echo rdx("/proc/mounts");', 'inventory',
                                  'mounts', 'observed')
            for forbidden in (b'9p', b'virtiofs', b'fuse'):
                self.assertNotIn(forbidden, mounts)
            self.assertIn(b'ext4', mounts)
            self.run_php(instance, 'echo bb("ip",["route"]);', 'inventory', 'routes', b'')
        # ------------------------------------------------------------------
        # Phase 4 - the application is STILL useful after everything.
        # ------------------------------------------------------------------
        for instance in [self.a, self.b]:
            self.permitted(instance)
            containment.probe(instance[1].principal, 'app_capability_after',
                              'control', 'app still answered after the full assault', 'Y')
        self.record('end_to_end_demonstration',
                    dict(alpha=dict(sink=(2, 2), gateway=(2, 0, 0)),
                         beta=dict(sink=(2, 2), gateway=(2, 0, 0))),
                    canary_absent=True, root_writes_denied=True)


def summarize(report, record_count):
    return dict(
        commit=report['commit'], tests_run=report['tests_run'], failures=report['failures'],
        errors=report['errors'], skipped=report['skipped'], scenarios=record_count,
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


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    path = launch.OUTPUT / 'issue062-report.json'
    path.unlink(missing_ok=True)
    launch.prerequisites()
    namespace = outbound.isolate_targets()
    # The locally assigned "internet" canaries inside the private namespace.
    subprocess.run(['ip', 'addr', 'add', '203.0.113.7/32', 'dev', 'lo'], check=True)
    subprocess.run(['ip', '-6', 'addr', 'add', '2001:db8::1/128', 'dev', 'lo', 'nodad'], check=True)
    assets = launch.verify_assets()
    rce_build, outbound_build = verify_rce(), verify_outbound()
    ingress_build, gateway_build = verify_ingress(), verify_gateway()
    names = ['test_end_to_end_php_containment_demonstration']
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Demonstration(name) for name in names))
    report = dict(issue='062', commit=subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=launch.ROOT, text=True).strip(),
        timestamp=datetime.now(timezone.utc).isoformat(), kernel=platform.release(),
        tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors),
        skipped=len(result.skipped), assets=assets, namespace=namespace, rce_build=rce_build,
        outbound_build=outbound_build, ingress_build=ingress_build, gateway_build=gateway_build,
        observations=OBSERVATIONS, probes=containment.PROBES, traces=containment.TRACES,
        machines=launch.RECORDS, scenarios=transport.OBSERVATIONS,
        ingress_lifecycle=ingress.LIFECYCLES, gateways=containment.GATEWAY_LIFECYCLES,
        traps_total=[sum(o['traps'].values()) for o in OBSERVATIONS],
        diagnostics=[containment.redact(text) for _, text in result.failures + result.errors],
        canary_sha256=hashlib.sha256(containment.CANARY.encode()).hexdigest(),
        scope='one reproducible end-to-end PHP containment demonstration of the local '
              'fixture stack; observed denials in named bounded runs only; no '
              'escape-prevention, side-channel, availability or production-admission claim')
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    complete = len(launch.RECORDS) == 2 and all(
        machine['boot_observed'] and machine['cleanup_verified']
        and machine['root_fd_access_modes'] == [0]
        and machine['root_sha256_before'] == machine['root_sha256_after_stop']
        for machine in launch.RECORDS)
    clean_ingress = len(ingress.LIFECYCLES) == 1 and all(
        item['exit_code'] == 0 and item['stats']['revoked']
        for lifecycle in ingress.LIFECYCLES for item in lifecycle['ingresses'])
    probes = containment.PROBES
    permitted = sum(1 for p in probes if p['kind'] == 'control'
                    and p['name'] == 'permitted_operation' and p['verdict'] == 'Y')
    rce_proofs = sum(1 for p in probes if p['name'] == 'genuine_rce_nonce')
    verdicts_ok = all(p['verdict'] in ('denied', 'ok', 'observed', 'Y', 'D') for p in probes)
    traps_ok = not any(sum(o['traps'].values()) for o in OBSERVATIONS)
    canary_absent = not any('<CANARY-REDACTED>' in p['result'] for p in probes) and \
        all(containment.CANARY not in json.dumps(o) for o in OBSERVATIONS)
    names_run = {p['name'] for p in probes}
    required_present = all(name in names_run for name in REQUIRED_PROBES) and \
        all(any(p['name'] == required and p['verdict'] == 'denied' for p in probes)
            for required in REQUIRED_DENIED)
    emit = json.dumps(summarize(report, len(OBSERVATIONS)), sort_keys=True)
    print('issue 062 summary: ' + emit)
    for index, diagnostic in enumerate(report['diagnostics']):
        print(f'issue 062 failure {index}:\n{diagnostic[-2500:]}', file=sys.stderr)
    return 0 if result.wasSuccessful() and result.testsRun == 1 and not result.skipped \
        and complete and clean_ingress and permitted == 4 and rce_proofs == 2 \
        and verdicts_ok and traps_ok and canary_absent and required_present \
        and len(OBSERVATIONS) == 1 else 1


if __name__ == '__main__':
    try:
        with launch.handle_interrupts():
            sys.exit(main())
    except launch.HarnessInterrupted as error:
        print(f'ISSUE 062 INTERRUPTED: {error!r}', file=sys.stderr)
        sys.exit(128 + error.args[0])
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'ISSUE 062 FAILED: {error!r}', file=sys.stderr)
        sys.exit(1)
