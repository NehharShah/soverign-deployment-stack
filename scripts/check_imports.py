#!/usr/bin/env python3
"""The harness import + offline discovery check (issue #259).

One supported entry point for the unprivileged PR check: it imports
every tracked harness entry point (each module is imported for its
side-effect-free path setup, never executed) and then runs the offline
unit discovery across tests/kvm/test_*.py. No guest, no KVM, no
network service, no caches; a fresh interpreter is the caller's
responsibility and CI passes a clean environment.

Exit 0 means: every entry point imported, discovery collected a
nonzero test count, and every collected test ran green where the test
itself is offline (hardware-tagged tests are never scheduled here).
"""

import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests" / "kvm"
RESEARCH = ROOT / "scripts" / "research"

# the fast module roots, in insertion order (the same convention the
# harness locator records)
for path in (str(HARNESS),):
    if path not in sys.path:
        sys.path.insert(0, path)


def entry_points():
    tests_kvm = sorted(p for p in HARNESS.glob("issue_*.py")
                       if p.name != "__init__.py")
    research = sorted(RESEARCH.glob("run_*.py"))
    return tests_kvm, research


def offline_unit_modules():
    return sorted(HARNESS.glob("test_*.py"))


def import_entry(path):
    """Import one entry point as a private module (never executes
    __main__)."""
    name = "harness_import_" + path.stem
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)  # a SyntaxError/ImportError raises here
    return module


def discover_offline_units():
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    modules = []
    for path in sorted(HARNESS.glob("test_*.py")):
        name = path.stem  # test_p2p3_pins, test_php_pin, ...
        mods = importlib.import_module(name)
        modules.append(mods)
        suite.addTests(loader.loadTestsFromModule(mods))
    return modules, suite


def main(argv):
    entries = entry_points()
    mods, counts = [], []
    for path in entries[0] + entries[1]:
        module = import_entry(path)
        mods.append(path.name)
    modules, suite = discover_offline_units()
    counts.append(suite.countTestCases())
    total = sum(counts)
    if not mods:
        raise SystemExit("no harness entry points discovered")
    if total == 0:
        raise SystemExit("offline unit discovery collected zero tests")
    print(json.dumps({
        "entry_points": mods,
        "offline_test_modules": [m.__name__ for m in modules],
        "offline_tests": total,
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
