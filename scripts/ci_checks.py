#!/usr/bin/env python3
"""The CI checks aggregate (issue #258).

The `CI checks` job in .github/workflows/ci.yml runs this evaluator
against the toJSON(needs) payload instead of the former inline accept-
any-skip filter. The same module is the offline self-test target
(`--self-test`), so the event x job semantics below are exercised by
CI and on any clean checkout.

Expected results are made explicit per event (INV-014 / ADR-0005 /
the CONTRIBUTING evidence discipline):

- every event requires the unconditional jobs to have succeeded;
- pull_request runs do not schedule the guarded jobs (kvm,
  policy-engines, t-model) nor delivery, so their absence or a
  `skipped` result is expected there;
- workflow_dispatch and push groups require the guarded jobs;
- a push to refs/heads/main additionally requires the delivery check;
- a missing, cancelled, failed or unexpectedly skipped required result
  is rejected — a `skipped` required check is exactly the blind spot
  the former inline filter carried.
"""

import json
import os
import sys

# Unconditional on every event: the unprivileged import check gates the
# hardware scheduling behind importable entry points (issue #259).
CORE_JOBS = ["harness-import", "rust-lint", "repository-lint", "test", "dependencies"]
# Jobs the PR trigger does not run (observed on real PR runs: skipped).
GUARDED_JOBS = ["kvm", "policy-engines", "t-model", "test-platforms"]
# The delivery (cd.yml) check: scheduled only for pushes to main.
DELIVERY_JOB = "delivery"


def required_jobs(event, ref):
    """The result set that demands success for this event/ref."""
    main_push = event == "push" and ref == "refs/heads/main"
    required = list(CORE_JOBS)
    if event != "pull_request":
        required += GUARDED_JOBS
    if main_push:
        required.append(DELIVERY_JOB)
    return required


def evaluate(results, event, ref):
    """problems for a {job: result} payload (result = the needs JSON
    result value, or absent for a missing dependency). [] = pass."""
    problems = []
    def result_of(name):
        result = results.get(name)
        # toJSON(needs) yields {result, outputs} objects per job
        if isinstance(result, dict):
            result = result.get("result")
        return result

    for name in required_jobs(event, ref):
        result = result_of(name)
        if result is None:
            problems.append(f"{name}: missing result")
        elif result == "skipped":
            problems.append(f"{name}: skipped")
        elif result != "success":
            problems.append(f"{name}: {result}")
    return problems


def _workflow_needs(text):
    """needs lists parsed from the ci.yml text (per top-level job), for
    the drift check. A tiny fixed-format section parser: the workflow
    is kept dependency-free (no PyYAML requirement) on purpose."""
    jobs = {}
    current = None
    import re
    job_re = re.compile(r"^  ([a-z0-9-]+):\s*$")
    needs_re = re.compile(r"^    needs:\s*\[([^\]]*)\]")
    for line in text.splitlines():
        job = job_re.match(line)
        if job:
            current = job.group(1)
            jobs.setdefault(current, None)
            continue
        needs = needs_re.match(line)
        if needs and current is not None:
            jobs[current] = [n.strip() for n in needs.group(1).split(",")
                             if n.strip()]
    return jobs


def check_workflow_drift(ci_path):
    """problems for the workflow's needs lists — drift in either
    direction (a required dependency omitted; a silent addition)."""
    with open(ci_path) as stream:
        jobs = _workflow_needs(stream.read())
    expected_checks = CORE_JOBS + GUARDED_JOBS + [DELIVERY_JOB]
    problems = []
    actual = jobs.get("checks")
    if not actual:
        return ["checks: needs list not found for the drift check"]
    for name in expected_checks:
        if name not in actual:
            problems.append(f"checks: needs list omits {name}")
    for name in actual:
        if name not in expected_checks:
            problems.append(f"checks: needs list carries unexpected {name}")
    for job in ("kvm", "policy-engines", "t-model"):
        # root jobs legitimately carry no needs list; their existence is
        # what the checks list is audited against
        if job not in jobs:
            problems.append(f"ci.yml: job {job} not found")
    if "delivery" not in jobs:
        problems.append("ci.yml: job delivery not found")
    return problems


def self_test(ci_path):
    core_ok = {name: "success" for name in CORE_JOBS}
    guarded_ok = {name: "success" for name in GUARDED_JOBS}
    pr_results = {**core_ok, **{name: "skipped" for name in GUARDED_JOBS},
                  DELIVERY_JOB: "skipped"}

    cases = [
        ("normal PR: core green, guarded jobs skipped",
         pr_results, "pull_request", "refs/heads/topic", True),
        ("dispatch: guarded jobs green",
         {**core_ok, **guarded_ok}, "workflow_dispatch",
         "refs/heads/main", True),
        ("main push: everything green incl. delivery",
         {**core_ok, **guarded_ok, DELIVERY_JOB: "success"},
         "push", "refs/heads/main", True),
        ("failed model job on a main push",
         {**core_ok, **guarded_ok, DELIVERY_JOB: "success",
          "t-model": "failure"}, "push", "refs/heads/main", False),
        ("unexpectedly skipped model on a main push",
         {**core_ok, **guarded_ok, DELIVERY_JOB: "success",
          "t-model": "skipped"}, "push", "refs/heads/main", False),
        ("missing model result (t-model absent from the payload)",
         {**core_ok, "kvm": "success", "policy-engines": "success",
          DELIVERY_JOB: "success"}, "push", "refs/heads/main", False),
        ("unexpected skip: KVM skipped on a dispatch",
         {**core_ok, "kvm": "skipped", "policy-engines": "success",
          "t-model": "success"}, "workflow_dispatch",
         "refs/heads/main", False),
        ("cancelled delivery on a main push",
         {**core_ok, **guarded_ok, DELIVERY_JOB: "cancelled"},
         "push", "refs/heads/main", False),
        ("dispatch with a failed platform test",
         {**core_ok, **guarded_ok, "test-platforms": "failure"},
         "workflow_dispatch", "refs/heads/main", False),
    ]
    failures = []
    for label, results, event, ref, expect_pass in cases:
        problems = evaluate(results, event, ref)
        if expect_pass and problems:
            failures.append(f"{label}: unexpected problems {problems}")
        if not expect_pass and not problems:
            failures.append(f"{label}: accepted a rejected payload")

    drift = check_workflow_drift(ci_path)
    if drift:
        failures.extend(f"drift: {p}" for p in drift)
    return failures


def main(argv):
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ci_path = os.path.join(repo_root, ".github", "workflows", "ci.yml")
    if "--self-test" in argv:
        failures = self_test(ci_path)
        for f in failures:
            print(f"FAIL {f}", file=sys.stderr)
        print("ci_checks self-test: " +
              ("PASS" if not failures else f"{len(failures)} failure(s)"))
        return 1 if failures else 0
    payload = json.loads(os.environ.get("RESULTS", "{}"))
    problems = evaluate(payload, os.environ.get("EVENT", ""),
                        os.environ.get("REF", ""))
    for p in problems:
        print(p, file=sys.stderr)
    if problems:
        raise SystemExit("Rejected results: " + ", ".join(problems))
    print("CI checks: required results all succeeded for "
          f"{os.environ.get('EVENT', '?')} on {os.environ.get('REF', '?')}")


if __name__ == "__main__":
    main(sys.argv[1:])
