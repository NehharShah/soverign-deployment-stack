#!/usr/bin/env python3
"""The harness module-resolution entry (issue #259).

One supported locator for the KVM python tree: imported FIRST by every
tests/kvm module, it resolves the repo root from this file's own
location (stable from any working directory, with or without inherited
PYTHONPATH) and registers the harness import roots exactly once. The
former per-file `sys.path.insert` sets and E402 suppressions are
replaced by a single call; scripts/research uses the same mechanism
through `register_research` for its own root.
"""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
_REGISTERED = False


def register(*roots):
    """Put the given directories on sys.path exactly once (idempotent):
    importing the same module twice through two resolutions would
    otherwise shadow one another with divergent module identities."""
    global _REGISTERED
    fresh = [str(Path(r).resolve()) for r in roots]
    for path in fresh:
        if path not in sys.path:
            sys.path.insert(0, path)
    if not _REGISTERED:
        _REGISTERED = True
    return fresh


def harness():
    """The KVM harness roots: this tests directory, scripts/kvm, and the
    scripts root (benchmark_083 and other top-level script modules are
    imported by name from it — issue_210's Gate-2 profile legs)."""
    return register(ROOT / "tests" / "kvm", ROOT / "scripts" / "kvm",
                    ROOT / "scripts")


def research():
    """The scripts/research root for the research helpers."""
    return register(ROOT / "scripts" / "research")
