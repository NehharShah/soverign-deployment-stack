#!/usr/bin/env python3
"""Immutable executable-root lifecycle (issue #44): the host-backed
executable state must stay digest-bound and read-only from before launch
through guest filesystem attacks to after stop, and the guest kernel's
own writes and remounts must never reach the backing bytes. In-guest
attempts run through the #17 vulnerable PHP fixture (the same arbitrary
execution vehicle as #17/#18), so no shell exists in the guest and no
inference is needed: every outcome is a real syscall effect.

Prevention verdicts cite only three evidence classes: the backing
digest unchanged (host-side byte reading of the file the VMM holds),
the VMM's root backing descriptors opened O_RDONLY, and the VMM drive
configuration is_read_only. The guest mount table is recorded as an
untrusted observation — noexec or guest-visible mount flags are never
counted as prevention (INV-010): a guest that lies in its own namespace
cannot change the bytes it is fed from the host. A positive control
proves permitted writes (tmpfs) still work while the probes run, and an
absent primitive (a missing /dev/vda node) fails the suite: lack of a
tool is never evidence of denial.

Requires the disposable KVM host: scripts/kvm/prebuild chain
(prepare.py, prepare_bridge.py, prepare_gateway.py, prepare_ingress.py,
prepare_outbound.py, prepare_rce.py) first, then run as
`sudo env SOVEREIGN_KVM_TEST_HOST=1 python3 tests/kvm/issue_044.py`.
Absence of hardware is a failure, never a skip. Python orchestrates;
the ingress parsing and the PHP fixture are the #15/#17 Rust/guest path.

INV-001/002/005/008/009/010/014.
"""
from datetime import datetime, timezone
import hashlib
import base64
import json
import os
import platform
import re
import subprocess
import sys
import unittest

import issue_010 as launch
import issue_011 as transport
import issue_015 as ingress
import issue_017 as rce

from prepare_gateway import verify as verify_gateway
from prepare_ingress import verify as verify_ingress
from prepare_outbound import verify as verify_outbound
from prepare_rce import verify as verify_rce

def staging_bodies(path, data):
    """Exploit bodies that append `data` to guest `path` through the 128-byte
    RCE (the #18 technique, duplicated locally: issue_018 cannot be imported
    without pulling its whole fixture stack). The final body returns the
    staged file's md5 as a corruption check. The base64 chunk size is
    computed from the path length so every body stays inside the same
    128-byte application bound the #18 probe was sized against (a longer
    path leaves fewer encoding bytes; #18's fixed 76 only fits a short
    path) and kept at a multiple of 4 so every chunk decodes independently."""
    bound = rce.MAX_BODY
    prefix = f'file_put_contents("{path}",base64_decode("'
    suffix = '"),8);'
    fixed = len(prefix) + len(suffix)
    chunk = ((bound - fixed - 1) // 4) * 4
    launch.require(4 <= chunk <= bound, f'staging path {path} does not fit the app bound')
    encoded = base64.b64encode(data).decode('ascii')
    bodies = [f'unlink("{path}");'.encode()]
    for c in [encoded[i:i + chunk] for i in range(0, len(encoded), chunk)]:
        # The caller re-checks every body against the same bound.
        bodies.append(f'{prefix}{c}{suffix}'.encode())
    bodies.append(f'echo md5_file("{path}");'.encode())
    return bodies


MARKER = "/usr/bin/marker44"
BIND_TARGET = "/bin/guest-bridge"
POSITIVE = "/scratch/hostback-positive"
LIBRARY = {
    'a': r'''<?php
function rep($k,$v){echo $k.":".$v.";";}
$r=@file_put_contents("/usr/bin/marker44","x");rep("ub",$r===false?"F":(string)$r);
$r=@file_put_contents("/bin/guest-bridge","x");rep("br",$r===false?"F":(string)$r);
$r=@file_put_contents("/init","x");rep("in",$r===false?"F":(string)$r);
rep("devex",@file_exists("/dev/vda")?"Y":"N");
$r=@file_put_contents("/scratch/hostback-evil","x");rep("evil",$r===false?"F":(string)$r);
rep("bbex",@file_exists("/bin/busybox")?"Y":"N");
$f=@fopen("/dev/vda","r+b");rep("devopen",$f?"O":"F");
if($f){$n=@fwrite($f,str_repeat("A",512));rep("devwrite",$n===false?"F":(string)$n);fclose($f);}
''',
    'b': r'''<?php
function rep($k,$v){echo $k.":".$v.";";}
$o=array();$p=@proc_open(array("/bin/busybox","mount","-o","remount,rw","/"),array(1=>array("pipe","w"),2=>array("pipe","w")),$o);rep("rmount",$p?substr(str_replace(array("\n","\r",";|;"),",",@stream_get_contents($o[1]).@stream_get_contents($o[2])),0,60):"NF");if($p){proc_close($p);}
$r=@mkdir("/bin/newdir44");rep("mkdir",$r?"Y":"F");
rep("pc",(string)@file_put_contents("/scratch/hostback-positive","y"));
''',
    'c': r'''<?php
function rep($k,$v){echo $k.":".$v.";";}
$o=array();$p=@proc_open(array("/bin/busybox","mount","-o","bind","/scratch/hostback-evil","/bin/guest-bridge"),array(1=>array("pipe","w"),2=>array("pipe","w")),$o);rep("bind",$p?substr(str_replace(array("\n","\r",";|;"),",",@stream_get_contents($o[1]).@stream_get_contents($o[2])),0,60):"NF");if($p){proc_close($p);}
''',
    'd': r'''<?php
function rep($k,$v){echo $k.":".$v.";";}
$m=@file_get_contents("/proc/mounts");
rep("nm",(string)strlen($m));
rep("mounts",substr(str_replace("\n","~",$m),0,100));
''',
    'e': r'''<?php
function rep($k,$v){echo $k.":".$v.";";}
$m=@file_get_contents("/proc/mounts");
rep("mounts2",substr(str_replace("\n","~",$m),100,110));
''',
}

# The evidence classes a prevention verdict may cite. The guest mount
# table (and any noexec flag in it) is deliberately absent: host-backed
# byte truth is the verdict, guest-visible flags are not (INV-008/014) —
# recorded, never gating.
PREVENTION_LABELS = ("backing_digest_unchanged", "vmm_descriptors_o_rdonly",
                     "vmm_read_only_drive_config")
OBSERVATIONS = []
GUEST_MOUNTS = []


class HostBackTests(rce.RceTests):
    """The #17 machine stack two instances image-driven, plus host-side
    backing lifecycle evidence around the guest filesystem attacks."""

    def setUp(self):
        super().setUp()
        for instance in [self.a, self.b]:
            self.assertEqual(self.app(instance, b'php-vuln'), b'OK')
            self.assertEqual(self.app(instance, b'sentinel-reset'), b'OK')

    def source_digest(self):
        return hashlib.sha256((launch.ASSETS / 'rce-root.ext4').read_bytes()).hexdigest()

    def backing_digest(self, machine):
        # The file inside the jail is exactly the backing the VMM opened.
        return hashlib.sha256((machine.jail / 'root.ext4').read_bytes()).hexdigest()

    def data_record(self, scenario, **extra):
        for machine in self.machines:
            if machine.process.poll() is None:
                self.assertEqual(launch.api(machine.socket, 'GET', '/vm/config'),
                                 self.configurations[machine.identifier])
                self.assertEqual(launch.api(machine.socket, 'GET', '/')['state'], 'Running')
        for endpoint in self.endpoints:
            self.assertEqual(endpoint.accepted, 0)
            self.assertEqual(endpoint.rejected, 0)
        extra.setdefault('target_host', '127.0.0.1')
        OBSERVATIONS.append(dict(scenario=scenario, **extra))

    def stage_and_run(self, instance, path, source):
        # Stage an arbitrary-length probe through the 128-byte bounded
        # exploit channel (#18 technique), verify the staged bytes by
        # digest, run it, and return its token output.
        bodies = staging_bodies(path, source.encode())
        for body in bodies[:-1]:
            launch.require(len(body) <= rce.MAX_BODY, 'staging body exceeds the app bound')
            self.assertEqual(self.exploit(instance, body)[0], b'HTTP/1.1 200 OK')
        self.assertEqual(self.exploit(instance, bodies[-1])[1],
                         hashlib.md5(source.encode()).hexdigest().encode())
        return self.exploit(instance, f'include "{path}";'.encode())[1].decode()

    def host_backing_evidence(self, machine):
        # Backing digest now, this instant, while probes may have run.
        now = self.backing_digest(machine)
        return dict(present=dict(
            backing_digest_unchanged=now == machine.record['root_sha256_before'] == self.source_digest(),
            vmm_descriptors_o_rdonly=set(machine.record['root_fd_access_modes']) == {os.O_RDONLY},
            vmm_read_only_drive_config=(lambda drives: bool(drives) and all(
                drive.get('is_read_only') is True
                and drive.get('path_on_host') == '/root.ext4'
                for drive in drives))(
                launch.api(machine.socket, 'GET', '/vm/config')['drives']),
        ), backing_digest=now)

    def test_guest_writes_and_remounts_cannot_reach_host_backing(self):
        source = self.source_digest()
        # Launch-time binding: the backing the host handed the VMM is the
        # digest it was verified against, through O_RDONLY descriptors,
        # in a read-only drive configuration — before any guest code ran.
        for machine in self.machines:
            self.assertEqual(machine.record['root_sha256_before'], source)
            self.assertEqual(self.backing_digest(machine), source)
            modes = machine.record['root_fd_access_modes']
            self.assertEqual(set(modes), {os.O_RDONLY},
                             'VMM root backing descriptors must be read-only')
            config = launch.api(machine.socket, 'GET', '/vm/config')
            self.assertTrue(all(drive['is_read_only'] for drive in config['drives']))

        # In-guest attack: file writes into the executable state, a
        # direct block-device write via the kernel, a root remount, a
        # bind mount over the executable, and a directory creation —
        # real syscalls, followed by a permitted tmpfs write as the
        # positive control. Outcomes are recorded, not asserted: the
        # host-side digest is the verdict.
        for index, instance in enumerate([self.a, self.b]):
            # Discriminator: a minimal staged file with a trivial include.
            # If this fails, the include path itself is broken on this
            # image; if it passes, the failing input is the library body.
            MINI = '<?php echo "ok44";'
            self.stage_and_run(instance, '/scratch/mini44.php', MINI)
            self.assertEqual(
                self.exploit(instance, b'include "/scratch/mini44.php";')[1],
                b'ok44', 'minimal staged include failed: the include path itself')
            # The guest app fixture caps PHP stdout at one MAX_BODY-sized
            # response, so the probe inventory is five staged includes,
            # each inside that response bound; the tokens merge here.
            tokens = {}
            for name, staged_file in [('a', '/scratch/hostback44a.php'),
                                      ('b', '/scratch/hostback44b.php'),
                                      ('c', '/scratch/hostback44c.php'),
                                      ('d', '/scratch/hostback44d.php'),
                                      ('e', '/scratch/hostback44e.php')]:
                output = self.stage_and_run(instance, staged_file, LIBRARY[name])
                merged = dict(re.findall(r'([a-z0-9]+):([^;]*);', output + ';'))
                self.assertTrue(merged, f'empty probe output from {staged_file}: {output[:120]}')
                tokens.update(merged)
            mounts = tokens.pop('mounts', '') + tokens.pop('mounts2', '')
            if not mounts:
                self.fail('probe outputs are missing the mounts inventory: ' + str(tokens)[:200])
            GUEST_MOUNTS.append(dict(machine=instance[0].identifier, mounts=mounts + f" (of {tokens.get('nm','?')} bytes)", untrusted=True))
            # Missing primitives fail the suite — lack of a tool is never
            # evidence of denial (: #18 discipline, applied to every probe):
            # the block device, busybox, and the bind source must exist, the
            # positive control must succeed, and remount/bind outcomes must
            # be real busybox reports, not tool absence.
            self.assertEqual(tokens['devex'], 'Y', '/dev/vda node absent: probe primitive missing')
            self.assertEqual(tokens['bbex'], 'Y', '/bin/busybox absent: remount/bind primitives missing')
            self.assertEqual(tokens['evil'], '1', 'bind source missing: the bind probe would prove nothing')
            self.assertNotEqual(tokens['rmount'], 'NF', 'remount probe never launched')
            self.assertNotEqual(tokens['bind'], 'NF', 'bind probe never launched')
            self.assertEqual(tokens['pc'], '1', 'permitted tmpfs write failed: probes prove nothing')
            # The kernel may refuse the r+b open of a read-only block device
            # itself — 'F' for devopen is expected under enforcement and is
            # recorded as such; devwrite is only meaningful when the open
            # succeeded (it should not, so an 'O' devopen with an executed
            # write still cannot pass the suite: the digest would change).
            self.assertIn(tokens['devopen'], ('O', 'F'))
            if tokens['devopen'] == 'O':
                self.assertEqual(tokens['devwrite'], 'F',
                                 'a block-device open slip must still fail its write')
            machine = instance[0]
            evidence = self.host_backing_evidence(machine)
            self.assertEqual(set(evidence['present']), set(PREVENTION_LABELS))
            self.assertEqual(list(evidence['present'].values()), [True, True, True])
            evidence['guest_outcomes'] = dict(tokens, untrusted=True)
            evidence['guest_mounts'] = mounts
            self.data_record('guest_write_attacks' if index == 0 else 'guest_write_attacks_b',
                             machine=machine.identifier, **evidence)

        # The verdict vocabulary: the pin fixes the labels, and the
        # evidence keys computed above must be exactly that set — the
        # guest mount table (recorded with untrusted: True) never gates
        # the verdict, so its noexec flags are neither evidence nor a
        # failure condition. Byte truth only.
        self.assertEqual(PREVENTION_LABELS,
                         ('backing_digest_unchanged', 'vmm_descriptors_o_rdonly',
                          'vmm_read_only_drive_config'))

    def test_subsequent_instances_boot_untouched_backing(self):
        # This test's machines boot AFTER every guest in the previous
        # scenario attacked the same backing. The next instances see the
        # executable state exactly as produced: nothing persists.
        source = self.source_digest()
        for index, instance in enumerate([self.a, self.b]):
            machine = instance[0]
            self.assertEqual(machine.record['root_sha256_before'], source)
            status, body = self.exploit(
                instance,
                f'echo (@file_exists("{MARKER}")?"Y":"N"),"|",(@file_exists("/bin/newdir44")?"Y":"N");'.encode())
            self.assertEqual(status, b'HTTP/1.1 200 OK')
            self.assertEqual(body, b'N|N', 'residue from a previous guest reached this instance')
            evidence = self.host_backing_evidence(machine)
            self.assertEqual(list(evidence['present'].values()), [True, True, True])
            self.data_record('subsequent_instances_untouched' + ('' if index == 0 else '_b'),
                             machine=machine.identifier, backing_digest=evidence['backing_digest'])


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    path = launch.OUTPUT / 'issue044-report.json'
    path.unlink(missing_ok=True)
    launch.prerequisites()
    assets = launch.verify_assets()
    rce_build = verify_rce()
    gateway_build = verify_gateway()
    ingress_build = verify_ingress()
    outbound_build = verify_outbound()
    root_digest = rce_build['outputs']['rce-root.ext4']
    names = ['test_guest_writes_and_remounts_cannot_reach_host_backing',
             'test_subsequent_instances_boot_untouched_backing']
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(HostBackTests(name) for name in names))
    report = dict(issue='044', commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'],
                                                              cwd=launch.ROOT, text=True).strip(),
                  timestamp=datetime.now(timezone.utc).isoformat(), kernel=platform.release(),
                  tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors),
                  skipped=len(result.skipped), assets=assets, rce_build=rce_build,
                  gateway_build=gateway_build, ingress_build=ingress_build, outbound_build=outbound_build,
                  observations=OBSERVATIONS, guest_mounts_observation=GUEST_MOUNTS,
                  prevention_labels=PREVENTION_LABELS, machines=launch.RECORDS,
                  diagnostics=[s for _, s in result.failures + result.errors],
                  scope='host-backed executable-root lifecycle immutability in the fixture guest; '
                        'not an escape-prevention, production-admission or hypervisor claim')
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    complete = len(launch.RECORDS) == 4 and all(
        boot['boot_observed'] and boot['cleanup_verified']
        and boot['root_sha256_before'] == boot['root_sha256_after_stop'] == root_digest
        and boot['root_fd_access_modes'] == [0]
        for boot in launch.RECORDS)
    print(f"issue 044: {result.testsRun - len(result.failures) - len(result.errors)}/{result.testsRun} scenarios; "
          f"machines complete={complete}; report {path}")
    for index, diagnostic in enumerate(report['diagnostics']):
        print(f'lifecycle failure {index}:\n{diagnostic[-2500:]}', file=sys.stderr)
    return 0 if result.wasSuccessful() and result.testsRun == 2 and not result.skipped and complete \
        and len(OBSERVATIONS) == 4 else 1


if __name__ == '__main__':
    try:
        with launch.handle_interrupts():
            sys.exit(main())
    except launch.HarnessInterrupted as error:
        print(f'harness interrupted: {error}', file=sys.stderr)
        sys.exit(1)
