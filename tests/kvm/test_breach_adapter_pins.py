"""Host-side refusal tests for the breach-atlas adapter pins (issue #208).

Negative tests for the obtainable-artifact probe's pin schema: a mutable-tag
reference, a truncated digest, or a missing sha256 refuses with a named
error — the probe never falls back to an unverified reference. Runs on any
host with Python 3.11+; no hardware and no downloads (the network is never
touched: the validator sees literal dicts only).
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "kvm"))

from probe_php_cgi import validate_pins  # noqa: E402

HEX64 = "c76914ab105c30eb9722159d7cf1703d2b15b0409c2e0441f157141d186a2965"


class PinsScopeTests(unittest.TestCase):
    def anchored_source(self, **overrides):
        source = {
            "version": "php-5.4.1",
            "url": "https://museum.php.net/php5/php-5.4.1.tar.gz",
            "sha256": HEX64,
        }
        source.update(overrides)
        return {"source": source}

    def test_version_pinned_https_sources_pass(self):
        validate_pins(self.anchored_source())

    def test_mutable_tag_reference_refuses(self):
        for url in [
            "https://museum.php.net/php5/latest/php-5.4.1.tar.gz",
            "https://museum.php.net/php5/snapshot/php-5.4.1.tar.gz",
            "https://example.com/nightly/php-5.4.1.tar.gz",
            "https://registry.local/php:latest",
            "https://example.com/branch/master/php-5.4.1.tar.gz",
        ]:
            with self.assertRaisesRegex(RuntimeError, "mutable-tag"):
                validate_pins(self.anchored_source(url=url))

    def test_missing_or_off_meter_digest_refuses(self):
        for sha in [None, "abc", HEX64.upper(), HEX64[:-1], "0x" + HEX64]:
            with self.assertRaisesRegex(RuntimeError, "sha256 pin"):
                validate_pins(self.anchored_source(**({"sha256": sha} if sha is not None else {"sha256": None})))


if __name__ == "__main__":
    unittest.main()
