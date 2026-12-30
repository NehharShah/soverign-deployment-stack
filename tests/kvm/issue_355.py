#!/usr/bin/env python3
"""Issue #355: the HARDWARE limb of the HTTP-triggered sandbox service.

The offline limb (tests/issue_355.rs, PR-checked) covers the request
contract, policy gate and stream construction. THIS lane drives the
real launch helper scripts/kvm/sandbox_launch.py end to end on a
disposable Linux/x86_64 KVM host (root + SOVEREIGN_KVM_TEST_HOST=1 + a
real /dev/kvm) and lands the observations the issue's hardware limb
demands:

- LIVE LAUNCH: the jailed microVM (jailer + unshare --net + cgroup v2
  limits + read-only boot, idiom of the #10 harness) actually boots the
  generated pinned-busybox initramfs, executes the snippet and streams
  its output back as NDJSON console events.
- TERMINAL MARKING: the stream ends with exactly one typed exit event
  (reason "done"); its code is the code the guest attests via the
  in-band SOVEREIGN_SANDBOX_DONE control token, not a host-verified
  value (the guest is untrusted per INV-001).
- BOUNDED RELAY: a wall deadline terminates an endless snippet (reason
  "deadline") and the console cap terminates an overflowing one (reason
  "cap"); the guest's output beyond the cap is discarded, never
  unbounded.
- CONTROL NAMESPACE: harness SOVEREIGN_SANDBOX_* marker lines never
  surface in client-visible console events.
- HONEST REFUSAL without a launch: a malformed policy produces a single
  typed refused event and NO VMM is started (no accepted event, no
  leftover jailer/firecracker process or scratch directory).

Absence of hardware is a failure, never a skip. The snippet is never
echoed: helper messages are static and the lane's assertion set checks
that no console or event text carries the snippet marker.

INV-001/005/010/011/012/014/015.
"""
from harness_locator import harness; harness()
from pathlib import Path
from datetime import datetime, timezone
import glob
import json
import os
import platform
import subprocess
import sys
import time
import unittest

import sandbox_launch

HELPER = sandbox_launch.__file__


def run_helper(snippet_body, policy, timeout=120):
    """Run the launch helper exactly as the service binary does (the
    documented argv) and return (proc, events, seconds, work)."""
    import tempfile
    work = tempfile.mkdtemp(prefix="sv355-lane-")
    snippet_path = os.path.join(work, "snippet")
    with open(snippet_path, "w") as handle:
        handle.write(snippet_body)
    policy_path = os.path.join(work, "policy.json")
    with open(policy_path, "w") as handle:
        json.dump(policy, handle)
    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, HELPER, "--snippet", snippet_path,
         "--policy", policy_path, "--work", work],
        capture_output=True, timeout=timeout, text=True)
    events = []
    for line in proc.stdout.splitlines():
        if line.strip():
            try:
                events.append(json.loads(line))
            except ValueError:
                events.append({"type": "unparsable", "line": line[:400]})
    return (proc, events, time.monotonic() - started, work)


class HelperMismatch(AssertionError):
    """Carries the helper's full event stream, stdout and stderr so a
    remote failure is diagnosable from the CI log (the events are static
    messages, never snippet material)."""


def console_tail(work, limit=3000):
    """The guest console tail for diagnostics. Never snippet material in
    a healthy guest; redact defensively anyway."""
    path = os.path.join(work, "console.log")
    try:
        data = Path(path).read_bytes()[-limit:]
    except OSError as error:
        return f"<console unavailable: {error!r}>"
    return data.decode("utf-8", errors="replace").replace("six-times-seven", "[snippet-output]")


def assert_helper_success(case, proc, events, seconds, work):
    context = "".join(
        f"\nstdout: {proc.stdout[-1500:]}\nstderr: {proc.stderr[-1500:]}"
        f"\nconsole tail:\n{console_tail(work)}"
        if proc.returncode != 0 else
        f"\nlast events: {json.dumps(events[-3:])}"
    )
    why = f"helper returncode {proc.returncode} in {seconds:.1f}s{context}"
    case.assertEqual(proc.returncode, 0, why)
    for ev in events:
        case.assertIn(ev.get("type"),
                      ["accepted", "console", "truncated", "exit", "refused"])


def vmm_threads():
    """Leftover jailer/firecracker processes keyed on the helper's
    identifier prefix (the cleanup assertion)."""
    out = subprocess.check_output(["ps", "-eo", "args"], text=True)
    return [line for line in out.splitlines() if "sovereign-355-" in line]


def scratch_dirs():
    """The helper's VMM scratch bases (sv355-<random>), excluding the
    lane's own sv355-lane-* work dirs."""
    return [d for d in glob.glob("/tmp/sv355-*") if "lane" not in d]


class SandboxLiveLaunchTests(unittest.TestCase):

    def test_live_snippet_streams_stdout_with_a_terminal_done_exit(self):
        snippet = "echo six-times-seven=$(( 6 * 7 ))\nexit 0\n"
        proc, events, seconds, work = run_helper(snippet, {
            "max_snippet_bytes": 4096, "max_seconds": 60,
            "max_console_bytes": 65536})
        assert_helper_success(self, proc, events, seconds, work)
        accepted = events[0]
        self.assertEqual(accepted["type"], "accepted")
        self.assertEqual(len(accepted["run_id"]), 32)
        self.assertRegex(accepted["initramfs_sha256"], r"^[0-9a-f]{64}$")
        console = [ev["line"] for ev in events[1:] if ev["type"] == "console"]
        self.assertIn("six-times-seven=42", console)
        for line in console:
            self.assertNotIn("SOVEREIGN_SANDBOX_", line,
                             "a control marker leaked to the client stream")
        exits = [ev for ev in events if ev["type"] == "exit"]
        self.assertEqual(len(exits), 1, "exactly one terminal exit event")
        self.assertEqual(exits[0], {"type": "exit", "code": 0, "reason": "done"})
        # The boot is REAL and fast: the pinned kernel reaches /init in
        # ~0.5s of guest time (run 52728099144), so a too-strict lower
        # bound is wrong; the streamed console + the typed done exit are
        # the boot evidence.
        self.assertGreater(seconds, 0.5, "the guest really booted")
        self.record("live_snippet_streams_and_terminates",
                    initramfs_sha256=accepted["initramfs_sha256"],
                    console_lines=len(console), seconds=round(seconds, 2))

    def test_wall_deadline_terminates_an_endless_snippet(self):
        proc, events, seconds, work = run_helper(
            "while :; do /bin/busybox sleep 3600; done\n", {
                "max_snippet_bytes": 4096, "max_seconds": 1,
                "max_console_bytes": 65536}, timeout=300)
        assert_helper_success(self, proc, events, seconds, work)
        exits = [ev for ev in events if ev["type"] == "exit"]
        self.assertEqual(len(exits), 1)
        self.assertEqual(exits[0]["reason"], "deadline")
        self.assertEqual(exits[0]["code"], -1)
        # Deadline-bounded: the helper did not run one second past the
        # policy ceiling plus launch/teardown overhead (~60s).
        self.assertLess(seconds, 61, "the wall deadline bound the run")
        self.assertGreaterEqual(seconds, 1)
        self.record("livewall_deadline_bounded", seconds=round(seconds, 2))

    def test_console_cap_terminates_an_overflowing_snippet(self):
        proc, events, seconds, work = run_helper(
            "for i in $(seq 1 200); do echo overflow-line-$i; done;", {
                "max_snippet_bytes": 4096, "max_seconds": 30,
                "max_console_bytes": 1})
        assert_helper_success(self, proc, events, seconds, work)
        exits = [ev for ev in events if ev["type"] == "exit"]
        self.assertEqual(len(exits), 1)
        self.assertEqual(exits[0]["reason"], "cap")
        truncations = [ev for ev in events if ev.get("reason") == "console_cap"]
        self.assertEqual(len(truncations), 1, "one typed truncation event")
        consoles = [ev for ev in events if ev["type"] == "console"]
        # The cap holds: at most one (one-byte) console line.
        self.assertLessEqual(len(consoles), 1)
        self.record("live_console_cap_bounded", console_lines=len(consoles))

    def test_malformed_policy_is_a_typed_refusal_with_no_launch(self):
        procs_before = vmm_threads()
        dirs_before = scratch_dirs()
        proc, events, seconds, work = run_helper(
            "echo never-runs\n",
            {"max_snippet_bytes": 0, "max_seconds": 60, "max_console_bytes": 65536})
        self.assertEqual(proc.returncode, 2, proc.stderr[-2000:])
        self.assertEqual(len(events), 1, "only the refused event emitted")
        self.assertEqual(events[0]["type"], "refused")
        self.assertEqual(events[0]["class"], "launch-failed")
        self.assertEqual(events[0]["message"], "policy max_snippet_bytes out of range")
        self.assertNotIn("never-runs", json.dumps(events))
        # No VMM was instantiated and no scratch base appeared.
        leftover_pending = [p for p in vmm_threads() if p not in procs_before]
        self.assertEqual(leftover_pending, [])
        self.assertEqual(set(scratch_dirs()) - set(dirs_before), set())
        self.record("malformed_policy_refused_without_launch")


def main():
    import issue_010 as launch_010
    launch_010.OUTPUT.mkdir(parents=True, exist_ok=True)
    path = launch_010.OUTPUT / "issue355-report.json"
    path.unlink(missing_ok=True)
    launch_010.prerequisites()
    assets = launch_010.verify_assets()
    OBSERVATIONS = []
    SandboxLiveLaunchTests.record = \
        staticmethod(lambda name, **fields: OBSERVATIONS.append(dict(
            observation=name, timestamp=datetime.now(timezone.utc).isoformat(),
            **fields)))
    names = ["test_live_snippet_streams_stdout_with_a_terminal_done_exit",
             "test_wall_deadline_terminates_an_endless_snippet",
             "test_console_cap_terminates_an_overflowing_snippet",
             "test_malformed_policy_is_a_typed_refusal_with_no_launch"]
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(SandboxLiveLaunchTests(name) for name in names))
    report = dict(
        commit=subprocess.check_output(["git", "rev-parse", "HEAD"],
                                       cwd=launch_010.ROOT, text=True).strip(),
        timestamp=datetime.now(timezone.utc).isoformat(),
        kernel=platform.release(), tests_run=result.testsRun,
        failures=len(result.failures), errors=len(result.errors),
        skipped=len(result.skipped), assets=assets,
        observations=OBSERVATIONS,
        leftovers=dict(vmm_processes=len(vmm_threads()),
                       scratch_dirs=len(scratch_dirs())),
        diagnostics=[text for _, text in result.failures + result.errors],
        scope="single live jailed-launch limb of the HTTP-triggered sandbox "
              "service on disposable KVM hardware; the HTTP service relay "
              "(sandboxd) and the enforcement-widening engine limbs of "
              "issues #357/#358 remain offline-VERIFIED, not live-OBSERVED")
    path.write_text(json.dumps(report, indent=2) + "\n")
    return (0 if result.wasSuccessful() and result.testsRun == 4
            and not result.skipped
            and report["leftovers"] == {"vmm_processes": 0,
                                        "scratch_dirs": 0} else 1)


if __name__ == "__main__":
    sys.exit(main())
