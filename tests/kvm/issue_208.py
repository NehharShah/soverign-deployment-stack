#!/usr/bin/env python3
"""Issue #208 (lane L2) lifecycle experiment: obtainable-artifact probe, then a
deterministic scenario-runtime image built through the manifest path, booted,
stopped and replaced on real Linux/KVM hardware.

Run scripts/kvm/prepare.py (and the other preparation steps) first, then execute
as root with SOVEREIGN_KVM_TEST_HOST=1. A build failure on this host records
X-BUILD and replaces scenario P1 — a local absence is never a skip.
"""

from contextlib import contextmanager
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from issue_010 import Machine, RECORDS, api, prerequisites, verify_assets
import build_php_cgi

ROOT = Path(__file__).resolve().parents[2]
DEST = ROOT / ".local/kvm"


def scenario_manifest(report_path=DEST / "php-cgi-artifact.json", report=None):
    """Manifest for the guest-image CLI: the built php-cgi interpreter plus the
    exact shared-library inventory recorded by the probe, from digests, never
    from mutable references."""
    report = report or json.loads(report_path.read_text())
    require_outcome(report)
    libraries = [{"destination": f"lib/{name}", "source": report["library_paths"][name],
                  "sha256": digest_value}
                 for name, digest_value in report.get("libraries", {}).items()]
    return dict(
        libraries=libraries,
        interpreter=str(DEST / "php-cgi"),
        scripts=[{"destination": "bin/scenario.php",
                  "source": str(ROOT / "tests/kvm/php/vuln.php")}],
    )


def require_outcome(report):
    if report.get("outcome") != "OBTAINED":
        raise RuntimeError(
            f"php-cgi 5.4.1 artifact was not obtained: outcome={report.get('outcome')} "
            f"reason={report.get('reason', '')} — P1 is replaced by the ledger rules, "
            "never approximated")


def build_scenario_image(output):
    """Build one scenario-runtime image through the Rust recipe's manifest path."""
    builder = ROOT / "target/debug/guest-image"
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(scenario_manifest(), handle)
        manifest_path = handle.name
    subprocess.run([str(builder), "build", str(DEST / "image-tools"), str(DEST / "image-busybox"),
                    str(ROOT / "target/x86_64-unknown-linux-musl/release/guest-image-probe"),
                    str(output), str(DEST / "sovereign-guest-bridge"), manifest_path],
                   check=True, cwd=ROOT)
    return json.loads((output / "build.json").read_text())


class ScenarioLifecycleTests(unittest.TestCase):
    def test_artifact_probe_obtains_a_pinned_interpreter(self):
        build_php_cgi.main()
        report = json.loads(build_php_cgi.REPORT.read_text())
        require_outcome(report)
        self.assertLessEqual(len(report["binary_sha256"]), 64)
        RECORDS.append({"scenario": "issue208-artifact", "outcome": "OBTAINED",
                        "binary_sha256": report["binary_sha256"],
                        "libraries": sorted(report.get("libraries", {}))})

    def test_scenario_image_rebuilds_identically(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="sv208-") as directory:
            first = build_scenario_image(Path(directory) / "first")
            second = build_scenario_image(Path(directory) / "second")
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))
        RECORDS.append({"scenario": "issue208-image-rebuild", "root_sha256": first["root_sha256"]})

    def test_scenario_guest_boots_stops_and_replaces(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="sv208-") as directory:
            build_scenario_image(Path(directory) / "first")
            disk = Path(directory) / "first" / "root.ext4"
            records = []
            for name in ("scenario-first", "scenario-replacement"):
                machine = Machine(name, root_disk=disk)
                try:
                    machine.start()
                    api(machine.socket, "PATCH", "/vm", {"state": "Paused"})
                finally:
                    machine.close()
                self.assertTrue(machine.record["boot_observed"],
                                f"{name} did not reach guest readiness")
                self.assertTrue(machine.record["cleanup_verified"],
                                f"{name} left residuals after close")
                records.append(machine.record["root_sha256_before"])
            self.assertEqual(len(set(records)), 1)
            RECORDS.append({"scenario": "issue208-lifecycle", "boots": 2,
                            "root_sha256": records[0]})


def main():
    prerequisites()
    verify_assets()
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise RuntimeError("Linux x86_64 is required; the artifact build lane records X-PLATFORM "
                           "on other hosts, never a skip")
    subprocess.run(["cargo", "build", "--locked", "-p", "sovereign-guest-image", "--bins"],
                   cwd=ROOT, check=True)
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(ScenarioLifecycleTests))
    report_path = ROOT / "target/kvm/issue208-report.json"
    report_path.write_text(json.dumps({"records": RECORDS,
                                       "success": result.wasSuccessful()}, indent=2) + "\n")
    return 0 if result.wasSuccessful() and not result.skipped else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError) as error:
        print(f"KVM EXPERIMENT FAILED: {error!r}", file=sys.stderr)
        sys.exit(1)
