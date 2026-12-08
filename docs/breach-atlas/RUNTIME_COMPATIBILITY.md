# Breach Atlas — runtime compatibility analysis (M0)

This is the engineering analysis of the general-purpose execution gate —
the primary technical gate (mandate section 7). Conclusion first, then
the evidence.

## The blocker, precisely

The Sovereign guest root is a byte-reproducible, **exact closed
inventory** ext4 image (corrected from review: "BusyBox-only"
overstated it — the recipe's `with_app()` mechanism already carries a
pinned, statically-linked **PHP 8.3.32 CLI** interpreter plus
`vuln.php`/`safe.php` scripts into the guest today;
`crates/guest-image/src/recipe.rs`, `tests/kvm/artifacts.json` "php"
entry, `docs/evidence/012.md` rebuild agreement). That mechanism
matters: a pinned third-party static binary and scripts cross the guest
boundary with digest pinning and inventory validation ALREADY working.

What the guest still lacks for historical CVE work:

- no **CGI-SAPI or distro binary import** lane: the existing PHP pin is
  a static-php-cli 8.3.32 CLI build whose own provenance comment
  records it needs independent maintainer verification, and CLI-SAPI
  does not reproduce CGI argument injection (P1 needs php-cgi 5.4.1);
- no multi-process application manager; no database, queue or
  authentication sidecar;
- no docker/compose execution path inside the guest.

Vulhub environments are docker-compose applications (a service image +
adjacent services). They do not run inside this guest, and treating
docker-compose availability as deployment feasibility was the failure
mode the mandate warns about. This is not a bug in the existing harness
— it is a deliberate design for exact-inventory guests — but it means
**no historical CVE application runs on Sovereign today.**

## What an adapter must actually do (mandate section 7, ten requirements mapped)

1. import/construct the pinned vulnerable app — new: per-scenario recipe
   inputs to the existing `guest-image` recipe pattern (pinned sources
   or binary artifacts + digests in `tests/kvm/artifacts.json` style);
2. preserve runtime/deps — build static where possible (musl/CGI
   binaries), or include a pinned minimal interpreter layer;
3. compatible Firecracker guest artifact — extend the ext4 root recipe
   with the scenario file set (the single-file inventory is a validation
   policy, not an anti-extension policy; the recipe can carry more files
   as long as the inventory is pinned and reproducible);
4. declared services only — reuse the default-deny gateway + connector
   policy from `docs/evidence/014.md`/`016.md`; declare exactly the
   app's documented backing services;
5. deterministic launch/stop — reuse `tests/kvm/issue_010.py`-style
   controller; replacement/age-bound suites already prove lifecycle;
6. controlled ingress — reuse the bounded #15 ingress;
7. private-lab exploitation — reuse the isolated network namespace model
   from `tests/kvm/issue_016.py` / the KVM jobs;
8. trustworthy host-side effects — reuse per-gateway strace accounting,
   canaries, destination listeners (the #16 pattern);
9. destroy disposable state — the controller's bounded cleanup +
   harness rejection of residual processes/directories;
10. prove clean start — the harness already fails on stale sockets and
    residual paths; the adapter must add scenario-scoped state cleaning.

## Adapter lanes (candidate designs, narrowest first)

| Lane | What it is | First scenarios | Cost/risk |
|---|---|---|---|
| L1 static single-binary | build the vulnerable app with musl/static CRT, import as one file + config into the ext4 root; app runs from init via the existing app-port plumbing | CVE-2012-1823 needs PHP-CGI (interpreter at build time, but the fixture can install a cgi binary statically?) — realistically unlocks Go/curl/static-C cases | low; extends recipe inventory |
| L2 pinned interpreter runtime | bundle one pinned runtime (e.g. php-cgi + its shared libs, or a static redis) as a closed file set in the root, launched by a small init script added to the inventory | CVE-2012-1823 (PHP 5.4.1 php-cgi), CVE-2022-0543 (Debian redis amd64 binary + liblua) | medium; shared-lib inventory must be pinned (ldd-digest per #12 style) |
| L3 multi-service topology | the scenario needs dependent services (db, auth) | later corpus (e.g. SQLi/SSRF families) | high; defer until Gate 1 passes, do NOT silently strip deps (mandate) |
| L4 JVM artifact | JVM inside the guest | CVE-2021-44228 family | highest cost; deferred, recorded not rejected |

Explicit honesty note (mandate: do not silently clone the app): when a
scenario cannot be faithfully reproduced in a lane, the ledger records
`X-BUILD`/`X-SCALE` and the scenario stays unsupported; the CVE count
never includes approximation.

## Gate 1 (verbatim intent)

Demonstrate ONE genuine historical vulnerability end-to-end on actual
Linux/KVM hardware in Sovereign — exploit succeeds, post-compromise
probes record host-observed effects. "Actual Linux/KVM hardware" here =
the repository's existing disposable GitHub-hosted Ubuntu runner path
(`.github/workflows/ci.yml` KVM job, `workflow_dispatch`, non-PR
events; the demo-live driver `tests/kvm/demo_live.py` already proves
the full fixture stack boots there — run 47492644500 green). No corpus
expansion before that run exists with a per-scenario evidence bundle.

## Decision for M1

Start with lane L2 for the PHP-CGI candidate: the import mechanism it
needs (pinned static binary + scripts in the exact inventory) is the
one the fixture already exercises — without understating the gap
(corrected from review): the pinned precedent interpreter is a PHP
8.3.32 CLI, twelve SAPI/version years from php-cgi 5.4.1, and
static-php-cli does not produce CGI SAPI builds for 5.4.1, so the
obtainable-artifact probe is the FIRST M1 adapter task: obtain/verify a
pinned php-cgi 5.4.1 binary + shared-lib inventory with `X-BUILD` as
the named failure path. Lane L1 is validated by a cheap static-binary
probe (curl/Go) in the same milestone. Redis (Debian package
binaries plus liblua import) follows the #12 ldd-digest pattern as the second L2
case after Gate 1 passes.
