#!/usr/bin/env python3
"""The complete automated security attack matrix (issue #82, work item
084): one repeatable command that links EVERY row of
docs/security/attack-matrix.md to the suites that actually execute it
— real guest (KVM/firecracker) evidence, upstream and host-side suites
— and reports the linkage with honest classifications.

Coverage model
--------------
- A matrix row cites work items (the `Issues` column — this repo's
  internal work-item numbering, not GitHub numbers). Each work item
  resolves to concrete artifacts: a Rust suite (`tests/issue_0NN.rs`),
  a KVM module/suite (`tests/kvm/issue_0NN.py`), a recorded research
  experiment (`docs/evidence/0NN.md`), the aggregator itself (084) or
  the still-open release-gates issue (085 — a PENDING owner recorded
  as such, never faked).
- The guest leg runs EVERY work item a row cites (the same
  `python3 tests/kvm/issue_0NN.py` form the accepted `just test-kvm`
  recipe uses), sequentially, under the sudo/env SOVEREIGN_KVM_TEST_
  HOST=1 unshare --net wrapper the #010-#018 stack documents. No
  entrypoint/import model stands between a citation and its execution:
  a row's KVM citation is run directly or the matrix fails.
- Evidence classes are derived, not asserted: guest-executed (the row
  owns a KVM suite the guest leg actually runs), host-side (Rust
  authorization/admission suites on this boundary), research-recorded,
  aggregate (084 itself), pending.

Honesty rules enforced structurally
-----------------------------------
- The 20 stable row ids; five well-formed columns; invariant ids inside
  the closed INV-001..015 vocabulary; non-empty Issues.
- Every cited work item resolves to an existing artifact.
- Every row's invariants intersect the invariant vocabulary its
  suites/evidence actually declare — row-level linkage, not vibes.
- NO skip mechanics anywhere in the KVM directory (the
  negative-by-missing-tool ban: a failed required prerequisite makes
  the suite incomplete, it never passes by absence).
- Absence of hardware FAILS the guest leg (never a skip).

Invocation
----------
- Anywhere (host-side): `python3 tests/kvm/issue_084.py --host-checks`
  prints the linked matrix report and exits non-zero on any linkage
  failure. Hardware is never counted by this path.
- Full guest leg (disposable Linux x86_64 KVM host): `sudo env
  SOVEREIGN_KVM_TEST_HOST=1 unshare --net python3 tests/kvm/issue_084.py`
  — every cited KVM suite, sequentially, beneath THIS aggregator's
  documented wrapper (stricter than or equal to each suite's own
  documented form; any incompatibility fails closed), then
  `target/kvm/issue084-report.json` (per-row statuses, per-suite
  commands and exit codes, versions, matrix digest). Without hardware
  or the flag this leg FAILS with exit 2.

INV-001/004/005/006/007/011/012/014.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
MATRIX = ROOT / "docs/security/attack-matrix.md"
KVM_DIR = ROOT / "tests/kvm"
TESTS_DIR = ROOT / "tests"
EVIDENCE_DIR = ROOT / "docs/evidence"
REPORT = ROOT / "target/kvm/issue084-report.json"

INVOCABULARY = {f"INV-{n:03d}" for n in range(1, 16)}

SELF_ITEM = 84
# The PENDING mechanism records an owner that is an OPEN ISSUE with no
# artifact yet — the row says PENDING instead of claiming coverage.
# Work item 085 resolved with its gates-document + pin suite, so it
# resolves through its artifacts like any other item; an open owner
# would be added here and recorded, never hidden.
PENDING_ITEMS = {}

# No import-entrypoint model: a cited KVM item IS run directly by the
# guest leg (the accepted just test-kvm recipe's form).


class MatrixError(Exception):
    """A linkage/coverage/honesty failure of the attack matrix."""


# ---------------------------------------------------------------------------
# The matrix document parser and its structural contract.
# ---------------------------------------------------------------------------

def parse_matrix(text):
    """Parse the five-column row table into row dicts.

    Columns: | ID | Boundary | Attempt | Required result |
    Invariants (INV-) | Issues |
    (six columns; both outer pipes are stripped before splitting)
    """
    rows = []
    started = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if not started:
            if cells[:2] != ["ID", "Boundary"]:
                continue
            if cells[2:] != ["Attempt", "Required result", "Invariants (INV-)", "Issues"]:
                raise MatrixError(f"matrix header malformed: {cells}")
            started = True
            continue
        if set(cells[0]) <= set("-: "):
            continue  # the separator row
        if len(cells) != 6:
            raise MatrixError(f"row has {len(cells)} columns, expected 6: {stripped[:80]}")
        rid, boundary, attempt, required, inv_col, issues_col = cells
        if not re.fullmatch(r"AT-\d{3}", rid):
            raise MatrixError(f"row id is not AT-NNN: {rid!r}")
        # The doc cites bare invariant NUMBERS ("001,010") under the
        # "Invariants (INV-)" header; normalize to the INV-NNN ids.
        invs = [
            (inv_full if (inv_full := f"INV-{tok.strip().removeprefix('INV-').zfill(3)}") in INVOCABULARY
             else tok.strip())
            for tok in inv_col.split(",")
        ]
        unknown = sorted(set(invs) - INVOCABULARY)
        if unknown:
            raise MatrixError(f"{rid} cites unknown invariants {unknown}")
        try:
            items = [int(i) for i in issues_col.split(",") if i.strip()]
        except ValueError:
            raise MatrixError(f"{rid} has a non-numeric Issues column: {issues_col!r}")
        if not items:
            raise MatrixError(f"{rid} cites no work items")
        rows.append({
            "id": rid,
            "boundary": boundary,
            "attempt": attempt,
            "required": required,
            "invariants": invs,
            "items": items,
        })
    if not started:
        raise MatrixError("no matrix table found")
    ids = [row["id"] for row in rows]
    if ids != [f"AT-{n:03d}" for n in range(1, len(ids) + 1)]:
        raise MatrixError(f"row ids are not the stable contiguous set: {ids[:3]}...")
    return rows


# ---------------------------------------------------------------------------
# Work-item artifact resolution.
# ---------------------------------------------------------------------------

def suite_artifacts(item, root=None):
    """Resolve one work item to its suite/evidence artifacts."""
    base = Path(root) if root else ROOT
    return {
        "rust": base / "tests" / f"issue_{item:03d}.rs",
        "kvm": base / "tests/kvm" / f"issue_{item:03d}.py",
        "evidence": base / "docs/evidence" / f"{item:03d}.md",
    }


def invariant_vocabulary_of(text):
    """The INV ids a suite/evidence text declares — including the
    slash-listed forms this repo writes everywhere."""
    found = set()
    for group in re.findall(r"INV-(\d{3}(?:/\d{3})*)(?!\d)", text):
        parts = group.replace("INV-", "").split("/")
        found.add(f"INV-{parts[0].zfill(3)}")
        for part in parts[1:]:
            if re.fullmatch(r"\d{3}", part):
                found.add(f"INV-{part}")
    return found


def attack_inventory(root=None):
    """Parse SECURITY_INVARIANTS.md's attack-inventory table — the
    repository's accepted authority for which work items exercise each
    invariant: {inv -> set(work items)}."""
    path = (Path(root) if root else ROOT) / "SECURITY_INVARIANTS.md"
    if not path.is_file():
        # A tree without the inventory (corpus fakes) gets the STRICT
        # model: only the suites' own declarations link invariants.
        return {}
    text = path.read_text()
    inventory = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("| INV-"):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 2 or not re.fullmatch(r"INV-\d{3}", cells[0]):
            continue
        items = set()
        for token in cells[1].split(","):
            token = token.strip().replace("-", "\u2013")
            if re.fullmatch(r"\d{3}", token):
                items.add(int(token))
            elif (match := re.fullmatch(r"(\d{3})\u2013(\d{3})", token)):
                lo, hi = int(match.group(1)), int(match.group(2))
                if lo <= hi and hi < 1000:
                    items.update(range(lo, hi + 1))
        inventory[cells[0]] = items
    return inventory


# ---------------------------------------------------------------------------
# Coverage accounting.
# ---------------------------------------------------------------------------

def classify_row(row, root=None):
    """Resolve a row to artifact kinds and the exact guest suites the
    leg will run."""
    kinds = set()
    guest = set()
    for item in row["items"]:
        if item == SELF_ITEM:
            kinds.add("aggregate")
            continue
        if item in PENDING_ITEMS:
            kinds.add("pending")
            continue
        artifacts = suite_artifacts(item, root)
        if artifacts["kvm"].is_file():
            kinds.add("guest-executed")
            guest.add(item)
        elif artifacts["rust"].is_file():
            kinds.add("host-side")
        elif artifacts["evidence"].is_file():
            kinds.add("research-recorded")
        else:
            raise MatrixError(
                f"{row['id']} cites work item {item:03d} with no known artifact"
            )
    if not kinds:
        raise MatrixError(f"{row['id']} has no executable owner at all")
    return sorted(kinds), sorted(guest)


def link_matrix(root=None):
    """The hardware-independent linkage: parse, resolve, enforce the
    invariant/skip/pending honesty gates. Returns (rows, meta)."""
    base = Path(root) if root else ROOT
    rows = parse_matrix((base / "docs/security/attack-matrix.md").read_text())
    report_rows = []
    for row in rows:
        kinds, guest = classify_row(row, root)
        unlinked = []
        declared = set()
        for item in row["items"]:
            # SELF (this harness) is NOT a declaration channel: prose
            # about an invariant is not enforcement of it — that gap let
            # AT-008/INV-010 link through the aggregator's own docstring.
            if item == SELF_ITEM or item in PENDING_ITEMS:
                continue
            for path in suite_artifacts(item, root).values():
                if path.is_file():
                    declared |= invariant_vocabulary_of(path.read_text())
        inventory = attack_inventory(root)
        linked = set()
        for inv in row["invariants"]:
            # An invariant is LINKED when either (a) the row's own
            # suites/evidence declare it, or (b) the repository's
            # accepted attack inventory (SECURITY_INVARIANTS.md) maps the
            # invariant to one of the row's own work items. An invariant
            # with neither linkage is an honest matrix failure.
            if inv in declared or set(row["items"]) & inventory.get(inv, set()):
                linked.add(inv)
            else:
                unlinked.append(inv)
        if unlinked:
            raise MatrixError(
                f"{row['id']} invariants unlinked from its suites AND from the "
                f"attack inventory: {sorted(unlinked)}"
            )
        pendings = [item for item in row["items"] if item in PENDING_ITEMS]
        if pendings:
            status = f"PENDING (open owner: {', '.join(f'#{p}' for p in pendings)})"
        else:
            status = "LINKED"
        report_rows.append({
            "id": row["id"],
            "boundary": row["boundary"],
            "invariants": row["invariants"],
            "owners": row["items"],
            "kinds": kinds,
            "guest_suites": guest,
            "status": status,
        })
    return report_rows, {"matrix_digest": digest(base / "docs/security/attack-matrix.md")}


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()[:16]


# ---------------------------------------------------------------------------
# The skip-mechanics ban (the negative-by-missing-tool guard).
# ---------------------------------------------------------------------------

# The skip-mechanics ban is anchored to actual USAGE sites (decorator
# with or without arguments, raise forms, and the bare test-skip method
# call) so the scan does not fire on the definitions of the ban itself
# (this aggregator and its corpus discuss — and inject — the vocabulary
# in controlled fixtures). KNOWN LIMIT, disclosed: a static scan cannot
# catch an aliased/decorator-alias dispatch (binding the caller to a
# local name at runtime) — that class belongs to review, and is
# recorded as a residual gap rather than silently claimed covered.
USAGE_SKIP_RE = re.compile(
    r"^\s*@(?:[A-Za-z_][\w.]*\.)*skip[A-Za-z_]*\s*(?:\(|$)", re.M
)
USAGE_RAISE_RE = re.compile(
    r"^\s*raise\s+(?:[A-Za-z_][\w.]*\.)*[Ss]kip[A-Za-z_]*Test", re.M
)
USAGE_Skiptest_RE = re.compile(r"\.skipTest\s*\(")


def scan_for_skip_mechanics(directory=None):
    bad = []
    for path in sorted((directory or KVM_DIR).rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        text = path.read_text()
        if USAGE_SKIP_RE.search(text):
            bad.append(f"{path.name}: skip decorator usage")
        if USAGE_RAISE_RE.search(text) or USAGE_Skiptest_RE.search(text):
            bad.append(f"{path.name}: skipTest usage")
    return bad


HARDWARE_FLAG = "SOVEREIGN_KVM_TEST_HOST"


def guest_leg_prerequisites():
    """Problems making the guest leg impossible. Their existence is a
    FAILURE of the guest leg, never a skip."""
    problems = []
    system = platform.system()
    if system != "Linux":
        problems.append(f"the host platform is {system}; no /dev/kvm host here")
    if os.environ.get(HARDWARE_FLAG) != "1":
        problems.append(f"{HARDWARE_FLAG}=1 is not set")
    if not Path("/dev/kvm").exists():
        problems.append("/dev/kvm is absent")
    return problems


def guest_command(item):
    """The invocation for one KVM suite: the accepted just test-kvm
    form, executed beneath THIS aggregator's documented wrapper
    (sudo/env SOVEREIGN_KVM_TEST_HOST=1 unshare --net) — stricter than
    or equal to each suite's own documented form, and fail-closed."""
    return [
        "sudo",
        "env",
        f"{HARDWARE_FLAG}=1",
        "unshare",
        "--net",
        sys.executable,
        str((KVM_DIR / f"issue_{item:03d}.py").resolve()),
    ]


def run_guest_leg(report_rows, meta):
    """Run EVERY cited KVM suite sequentially and assemble the linked
    report. Any failure keeps the matrix incomplete and writes the
    partial report fragment — nothing passes by absence."""
    items = sorted({item for r in report_rows for item in r["guest_suites"]})
    if not items:
        raise MatrixError("the linked matrix has no KVM suites to run")
    results = {}
    for item in items:
        suite = KVM_DIR / f"issue_{item:03d}.py"
        cmd = guest_command(item)
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
        count = re.search(r"^Ran (\d+) test", completed.stdout, re.M)
        results[suite.name] = {
            "command": cmd,
            "exit": completed.returncode,
            "report_test_count": int(count.group(1)) if count else None,
            "stdout_tail": completed.stdout[-4000:],
            "stderr_tail": completed.stderr[-4000:],
        }
        if count is None or int(count.group(1)) < 1:
            REPORT.parent.mkdir(parents=True, exist_ok=True)
            REPORT.write_text(json.dumps({
                "status": "GUEST-LEG-FAILED",
                "matrix_digest": meta["matrix_digest"],
                "rows": report_rows,
                "guest_results": results,
                "failed": suite.name,
            }, indent=2))
            raise MatrixError(
                f"KVM suite {suite.name} reported no executed unittest tests "
                "(a zero-test or non-unittest runner claims no guest coverage) "
                "— the matrix is incomplete; the fragment is at " + str(REPORT)
            )
        if completed.returncode != 0:
            REPORT.parent.mkdir(parents=True, exist_ok=True)
            REPORT.write_text(json.dumps({
                "status": "GUEST-LEG-FAILED",
                "matrix_digest": meta["matrix_digest"],
                "rows": report_rows,
                "guest_results": results,
                "failed": suite.name,
            }, indent=2))
            raise MatrixError(
                f"KVM suite {suite.name} failed (exit {completed.returncode}); "
                f"the matrix is incomplete — the fragment is at {REPORT}"
            )
    report = {
        "status": "OBSERVED-ON-HARDWARE",
        "matrix_digest": meta["matrix_digest"],
        "rows": report_rows,
        "guest_results": results,
        "versions": {"python": sys.version.split()[0], "platform": platform.platform()},
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2))
    return report


# ---------------------------------------------------------------------------
# The hardware-independent host checks (verifiable everywhere).
# ---------------------------------------------------------------------------

class HostChecks(unittest.TestCase):
    def test_matrix_is_complete_and_real_backed(self):
        report_rows, _ = link_matrix()
        self.assertEqual(len(report_rows), 20, "the 20 stable matrix rows")
        by_id = {r["id"]: r for r in report_rows}
        # The replica/account-substitution rows of THIS issue carry real
        # owners besides the aggregator itself.
        for rid in ("AT-008", "AT-009"):
            self.assertTrue(
                set(by_id[rid]["kinds"]) - {"aggregate"},
                f"{rid} lost its real-suite owners",
            )
        guest_backed = [
            r for r in report_rows
            if "guest-executed" in r["kinds"]
        ]
        self.assertTrue(guest_backed, "no row resolves to real guest suites")
        for row in guest_backed:
            self.assertTrue(row["guest_suites"], f"{row['id']} has no KVM suite")

    def test_no_skip_mechanics_anywhere_in_kvm(self):
        self.assertEqual([], scan_for_skip_mechanics())

    def test_row_invariants_link_to_declared_suites(self):
        rows = parse_matrix(MATRIX.read_text())
        self.assertTrue(all(r["invariants"] for r in rows))
        link_matrix()  # raises on any unlinked invariant


def write_host_report(report_rows, meta):
    """The host-side report (no guest counts; hardware-classified rows
    stay UNVERIFIED there — never claimed observed)."""
    report = {
        "status": "UNVERIFIED-WITHOUT-HARDWARE",
        "matrix_digest": meta["matrix_digest"],
        "rows": report_rows,
        "versions": {"python": sys.version.split()[0], "platform": platform.platform()},
    }
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--host-checks",
        action="store_true",
        help="run only the hardware-independent linkage verification",
    )
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])
    # The STALE-REPORT guard: any run first invalidates a previous
    # report (a prior OBSERVED-ON-HARDWARE/GUEST-LEG-FAILED must not
    # survive a run that never reaches its state).
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps({"status": "RUN-IN-PROGRESS", "started": True}, indent=2))
    try:
        report_rows, meta = link_matrix()
        meta["matrix_digest"] = digest(MATRIX)
    except MatrixError as error:
        print(f"ATTACK-MATRIX INCOMPLETE: {error}", file=sys.stderr)
        REPORT.write_text(json.dumps(
            {"status": "LINKAGE-FAILED", "failure": str(error)}, indent=2
        ))
        return 1
    for row in report_rows:
        print(
            f"{row['id']}: {row['status']}"
            f" kinds={row['kinds']}"
            f" guest_suites={row['guest_suites']}"
        )
    if args.host_checks:
        write_host_report(report_rows, meta)
        return 0
    problems = guest_leg_prerequisites()
    if problems:
        print(
            "GUEST LEG FAILED (never skipped): the complete matrix requires the "
            "disposable Linux x86_64 KVM host. The host-side linkage report is "
            "complete; the guest rows remain UNVERIFIED here:",
            file=sys.stderr,
        )
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        write_host_report(report_rows, meta)
        return 2
    try:
        run_guest_leg(report_rows, meta)
    except MatrixError as error:
        print(f"GUEST LEG FAILED: {error}", file=sys.stderr)
        return 3
    print(f"guest leg complete; report at {REPORT}")
    return 0


if __name__ == "__main__":
    if any(flag in sys.argv[1:] for flag in ("--host-checks", "--help", "-h")):
        sys.exit(main())
    unittest.main(argv=[sys.argv[0]], exit=False, verbosity=1)
    sys.exit(main())
