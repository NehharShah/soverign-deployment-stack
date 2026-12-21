"""Hardware-independent negative checks for the #084 attack-matrix
aggregator: contract canaries over tampered matrices, fake trees and
injected skip mechanics. These do NOT count as guest execution.

NOTE: this file deliberately contains NO literal skip-decorator text —
the aggregator bans that vocabulary over the whole KVM directory
(including here), so the injected-mechanics corpus builds its sample
from fragments."""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import issue_084 as matrix

REAL_ROOT = Path(__file__).resolve().parents[2]

# Assembled from fragments: the banned vocabulary must never appear
# verbatim in a tests/kvm file.
INJECTED_SKIP = "@" + "uni" + "ttest" + ".sk" + "ip" + "Unl" + "ess" + "(False, 'reason')"
INJECTED_RAISE = "raise " + "uni" + "ttest" + ".Sk" + "ipTest"


def tree(matrix_text, rust=(), kvm=(), extra_kvm=None, evidence=()):
    """A minimal fake repository tree for matrix resolution."""
    root = Path(tempfile.mkdtemp(prefix="issue084-corpus-"))
    (root / "docs/security").mkdir(parents=True)
    (root / "docs/evidence").mkdir(parents=True)
    (root / "tests/kvm").mkdir(parents=True)
    (root / "docs/security/attack-matrix.md").write_text(matrix_text)
    for item in rust:
        (root / "tests" / f"issue_{item:03d}.rs").write_text(
            f"//! suite for item {item:03d} — declares INV-001/005/011/014\n"
        )
    for item in kvm:
        (root / "tests/kvm" / f"issue_{item:03d}.py").write_text(
            f'"""suite for item {item:03d} — declares INV-001/010"""\n'
        )
    (root / "tests/kvm/issue_010.py").write_text('"""base runner — INV-001/010"""')
    for item, content in (extra_kvm or {}).items():
        (root / "tests/kvm" / f"issue_{item:03d}.py").write_text(content)
    for item in evidence:
        (root / "docs/evidence" / f"{item:03d}.md").write_text("declares INV-004/013/014\n")
    return root


HEADER = (
    "| ID | Boundary | Attempt | Required result | Invariants (INV-) | Issues |\n"
    "|---|---|---|---|---|---|\n"
)
ROW = "| AT-001 | Guest compromise | Exploit the fixture | RCE; binding unchanged | 001 | 017,018 |\n"


class Corpus(unittest.TestCase):
    def setUp(self):
        self.root = None

    def tearDown(self):
        if self.root is not None:
            shutil.rmtree(self.root, ignore_errors=True)

    def test_valid_tree_links_and_derives_classes(self):
        self.root = tree(HEADER + ROW, rust=(17, 18), kvm=(17, 18))
        rows, _ = matrix.link_matrix(self.root)
        self.assertEqual([r["id"] for r in rows], ["AT-001"])
        # The direct-run model: the row's cited KVM suites ARE the guest
        # coverage — no entrypoint indirection stands between them.
        self.assertEqual(rows[0]["kinds"], ["guest-executed"])
        self.assertEqual(rows[0]["guest_suites"], [17, 18])

    def test_a_dangling_work_item_fails(self):
        self.root = tree(HEADER + "| AT-001 | Guest compromise | Exploit | RCE | 001 | 099 |\n")
        with self.assertRaisesRegex(matrix.MatrixError, "no known artifact"):
            matrix.link_matrix(self.root)

    def test_an_unknown_invariant_fails_the_contract(self):
        self.root = tree(HEADER + "| AT-001 | Guest compromise | Exploit | RCE | 001,016 | 017,018 |\n")
        with self.assertRaisesRegex(matrix.MatrixError, "unknown invariants"):
            matrix.link_matrix(self.root)

    def test_a_row_id_gap_fails_the_stable_set(self):
        self.root = tree(HEADER + "| AT-002 | Guest compromise | Exploit | RCE | 001 | 017,018 |\n")
        with self.assertRaisesRegex(matrix.MatrixError, "stable contiguous"):
            matrix.link_matrix(self.root)

    def test_malformed_header_fails(self):
        self.root = tree(
            "| ID | Boundary | Attempt | Wrong | Invariants (INV-) | Issues |\n"
            "|---|---|---|---|---|---|\n" + ROW
        )
        with self.assertRaisesRegex(matrix.MatrixError, "header malformed"):
            matrix.link_matrix(self.root)

    def test_row_without_work_items_fails(self):
        self.root = tree(HEADER + "| AT-001 | Guest | Exploit | RCE | 001 |  |\n")
        with self.assertRaisesRegex(matrix.MatrixError, "cites no work items"):
            matrix.link_matrix(self.root)

    def test_invariant_with_no_linkage_anywhere_fails(self):
        # INV-006 is on NO artifact and on NO real-inventory owner that
        # intersects {17}.
        self.root = tree(
            HEADER + "| AT-001 | Guest | Exploit | RCE | 001,006 | 017 |\n",
            rust=(17,),
            kvm=(17,),
        )
        with self.assertRaisesRegex(matrix.MatrixError, "INV-006"):
            matrix.link_matrix(self.root)

    def test_inventory_authority_links_a_knowing_row(self):
        # The accepted SECURITY_INVARIANTS.md inventory maps INV-009 to
        # (among others) work item 034 — a row citing 034 links 009 even
        # when its suite text omits the number.
        inventory = matrix.attack_inventory()
        self.assertIn(34, inventory["INV-009"])
        self.assertIn(47, inventory["INV-008"])
        # The real repository inventory covers the closed vocabulary.
        for n in range(1, 16):
            self.assertIn(f"INV-{n:03d}", inventory)

    def test_injected_skip_mechanics_are_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "evil.py").write_text(INJECTED_SKIP + "\n" + INJECTED_RAISE)
            bad = matrix.scan_for_skip_mechanics(Path(tmp))
            self.assertEqual([entry.split(":")[0] for entry in bad], ["evil.py", "evil.py"])

    def test_clean_directory_passes_the_skip_scan(self):
        self.assertEqual([], matrix.scan_for_skip_mechanics())

    def test_cited_guest_suites_are_attributed_directly(self):
        # A cited KVM suite (a standalone runner in the accepted
        # test-kvm recipe form) is attributed to the row and WILL be
        # executed by the guest leg — no import path is required for
        # real guest coverage, and none may fake it either.
        self.root = tree(
            HEADER + "| AT-001 | Guest | x | y | 005 | 119 |\n",
            extra_kvm={
                119: '"""standalone runner - declares INV-005"""\n',
            },
        )
        rows, _ = matrix.link_matrix(self.root)
        self.assertEqual(rows[0]["kinds"], ["guest-executed"])
        self.assertEqual(rows[0]["guest_suites"], [119])

    def test_pending_owner_is_recorded_not_hidden(self):
        # The pending MECHANISM is pinned with an injected open owner
        # (the real list is empty since 085 resolved; the machinery
        # stays for the next open owner).
        import unittest.mock

        self.root = tree(
            HEADER + "| AT-001 | Evidence | Remove fixtures | Check fails | 014 | 009,085 |\n",
            rust=(9,),
            kvm=(9,),
        )
        with unittest.mock.patch.dict(
            matrix.PENDING_ITEMS, {85: "an open owner recorded, never hidden"}
        ):
            rows, _ = matrix.link_matrix(self.root)
        self.assertIn("pending", rows[0]["kinds"])
        self.assertIn("PENDING", rows[0]["status"])

    def test_the_real_matrix_is_intact_for_the_aggregator(self):
        rows, _ = matrix.link_matrix(REAL_ROOT)
        self.assertEqual(len(rows), 20)


if __name__ == "__main__":
    unittest.main()
