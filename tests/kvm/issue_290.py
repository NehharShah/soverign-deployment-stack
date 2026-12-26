#!/usr/bin/env python3
"""Issue #290: the HARDWARE limb of the composed operator deployment
path - a benign HTTP example deployed, observed, replaced, revoked and
destroyed on a disposable Linux/KVM host through the existing runtime
stack (the #10 jailed Firecracker launch, #11 vsock, #13 bridge, #15
trusted gateway + ingress and the digest-pinned fixture image), with
the Rust control-plane composition `tests/issue_290.rs` as the
PR-checked offline limb.

The operator narrative this lane proves on real hardware:

- PREPARE/APPROVE: the deployed image is a digest-bound artifact; the
  gateway harness is launched with the measured root-digest as its
  argument (an out-of-digest artifact is not a deployment target) and
  the acceptance binds the run to the measured sha256.
- DEPLOY, STATUS: a permitted request reaches the benign in-guest app
  and returns (positive M1-F2 serving control); the deployment record
  carries the guest's REAL device inventory as status evidence.
- NO-FALLBACK: the deployed guest has NO network device at all
  (inventory net == ['lo'], verified per boot); a gateway failure
  (hostile guest reply modes) answers 502 and nothing dials out -
  there is no wire a fallback could take.
- REPLACE/REVOKE/DESTROY: the granted route revokes, the replacement
  generation serves under a NEW generation while the neighbor stays
  healthy, the replacement carries the SAME pinned artifact digest,
  and the #10 lifecycle machinery's cleanup assertions hold for every
  launched machine.

Requires scripts/kvm/prepare*.py preparation and a disposable KVM host
(root + SOVEREIGN_KVM_TEST_HOST=1). Absence of hardware is a failure,
never a skip. INV-001/005/010/011/012/014/015.
"""
from harness_locator import harness; harness()
from datetime import datetime, timezone
import hashlib
import json
import platform
import socket
import subprocess
import sys
import unittest

import issue_010 as launch
import issue_011 as transport
import issue_015 as ingress
from prepare_bridge import verify as verify_bridge
from prepare_ingress import verify as verify_ingress
from prepare_gateway import verify as verify_gateway

# The observations land in issue_015's module list through the inherited
# record(); this lane reads that list back for the report.


def http(host, body=b'hello'):
    # The exact request shape the #15 ingress parses (origin-form path).
    return f'POST /echo HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n\r\n'.encode() + body


class DeployLifecycleTests(ingress.IngressTests):
    """The composed operator deployment path, on real hardware."""

    def deploy_digest(self, instance):
        """The digest the operator's deployment binds (the image bytes
        the VMM holds, measured from the artifact the approval used)."""
        machine = instance[0]
        return hashlib.sha256(machine.root_disk.read_bytes()).hexdigest()

    def observed_inventory(self, instance):
        # The live record, not launch.RECORDS: those append only when a
        # machine closes.
        machine_record = instance[0].record
        if 'guest_inventory' not in machine_record:
            raise RuntimeError('the launch inspection has no device inventory')
        return machine_record['guest_inventory']

    def test_digest_pinned_deployment_permits_the_approved_request(self):
        digests = []
        for instance in [self.a, self.b]:
            # The permitted request succeeds end to end through the
            # trusted gateway and the in-guest app.
            self.allowed(instance, b'healthy')
            # The deployed guest has NO network device: the inventory
            # the launch machinery observed per boot is the status.
            inventory = self.observed_inventory(instance)
            self.assertEqual(inventory['net'], ['lo'],
                             'a deployed guest carries no direct network path')
            digests.append(dict(principal=instance[1].principal,
                                artifact_sha256=self.deploy_digest(instance)))
        self.record('digest_pinned_deployment_permitted', deployments=digests)

    def test_gateway_failure_denies_without_direct_network_fallback(self):
        before = self.app(self.a)
        # The guest app is driven into failure modes the ingress
        # answers as a failed gateway, from the documented set.
        for mode in [b'oversize', b'invalid', b'timeout']:
            self.assertEqual(self.app(self.a, mode), b'OK')
            self.assertEqual(
                self.call(self.a, http(self.a[1].principal + '.test', b'x')),
                (b'HTTP/1.1 502 Bad Gateway', b'FAILED'))
        self.assertEqual(self.app(self.a, b'echo'), b'OK')
        self.allowed(self.a, b'recovery')
        # No failed request found any other egress: the guest still has
        # no network device and the ingress statistics carry the
        # failures (nothing was silently retried around the gateway).
        self.assertEqual(self.observed_inventory(self.a)['net'], ['lo'])
        self.record('gateway_failure_denies_without_fallback', failed_modes=3,
                    post_failure_recovery=True, app_after=self.app(self.a),
                    app_before=before)
        # The neighbor instance stayed healthy throughout.
        self.allowed(self.b, b'neighbor')
        self.record('neighbor_healthy_during_gateway_failure', neighbor_served=True)

    def test_replace_revoke_and_destroy_under_the_operator_controls(self):
        self.allowed(self.a)
        old_route = self.route(self.a)
        old_generation = old_route.generation
        # REVOKE: the granted route stops.
        old_route.close()
        with self.assertRaises(OSError):
            socket.create_connection(self.address(self.a), timeout=1)
        # REPLACE: a fresh instance mounts the SAME digest-pinned
        # artifact under a new generation; the neighbor stays healthy.
        replacement = self.instance('alpha', 5)
        self.assertNotEqual(self.route(replacement).generation, old_generation)
        self.allowed(replacement, b'replacement generation')
        self.allowed(self.b, b'neighbor stable')
        replaced_digest = self.deploy_digest(replacement)
        self.assertEqual(replaced_digest, hashlib.sha256(
            (launch.ASSETS / 'bridge-root.ext4').read_bytes()).hexdigest(),
            'the replacement generation carries the SAME pinned artifact')
        # DESTROY: the replaced-away instance's resources go back; the
        # cleanup assertions run against every record at report time.
        with launch.defer_interrupts():
            for resource in [self.a[2], self.a[1], self.a[0]]:
                self.resources.remove(resource)
                resource.close()
        self.record('replace_revoke_destroy', old_generation=old_generation,
                    new_generation=self.route(replacement).generation,
                    replacement_artifact_sha256=replaced_digest)


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    path = launch.OUTPUT / 'issue290-report.json'
    path.unlink(missing_ok=True)
    launch.prerequisites()
    assets, build = launch.verify_assets(), verify_bridge()
    ingress_build = verify_ingress()
    gateway_build = verify_gateway()
    names = ['test_digest_pinned_deployment_permits_the_approved_request',
             'test_gateway_failure_denies_without_direct_network_fallback',
             'test_replace_revoke_and_destroy_under_the_operator_controls']
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(DeployLifecycleTests(name) for name in names))
    report = dict(commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'],
                                                 cwd=launch.ROOT, text=True).strip(),
                  timestamp=datetime.now(timezone.utc).isoformat(),
                  kernel=platform.release(), tests_run=result.testsRun,
                  failures=len(result.failures), errors=len(result.errors),
                  skipped=len(result.skipped), assets=assets, bridge_build=build,
                  ingress_build=ingress_build, gateway_build=gateway_build,
                  observations=issue_015.OBSERVATIONS, machines=launch.RECORDS,
                  scenarios=transport.OBSERVATIONS,
                  diagnostics=[text for _, text in result.failures + result.errors],
                  scope='single-node composed deployment of a benign HTTP example on '
                        'disposable KVM hardware; not production release or multi-node '
                        'grant ownership')
    path.write_text(json.dumps(report, indent=2) + '\n')
    transport.notice('Issue 290 deployment evidence',
                     {key: value for key, value in report.items()
                      if key not in ('bridge_build', 'ingress_build', 'gateway_build',
                                     'observations', 'machines', 'scenarios',
                                     'diagnostics')})
    for index, diagnostic in enumerate(report['diagnostics']):
        transport.notice(f'Deployment failure {index}', diagnostic[-2500:])
    complete = (len(launch.RECORDS) >= 3 and
                all(record['boot_observed'] and record['cleanup_verified'] and
                    record['root_fd_access_modes'] == [0] and
                    record['root_sha256_before'] == record['root_sha256_after_stop']
                    for record in launch.RECORDS))
    isolated = all(record['guest_inventory']['net'] == ['lo']
                   for record in launch.RECORDS)
    return (0 if result.wasSuccessful() and result.testsRun == 3 and not result.skipped
            and complete and isolated
            and len(issue_015.OBSERVATIONS) == 4 else 1)


if __name__ == '__main__':
    try:
        with launch.handle_interrupts():
            sys.exit(main())
    except launch.HarnessInterrupted as error:
        print(f'DEPLOYMENT LANE INTERRUPTED: {error!r}', file=sys.stderr)
        sys.exit(128 + error.args[0])
    except (OSError, RuntimeError) as error:
        print(f'DEPLOYMENT LANE FAILED: {error!r}', file=sys.stderr)
        sys.exit(1)
