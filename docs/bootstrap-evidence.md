# Bootstrap evidence

Date: 2026-10-24. Repository began empty on branch `work`, with no local commits and no remote refs. Native HTTPS Git read succeeded. GitHub API access returned proxy CONNECT 403; GH_TOKEN is present but no value was inspected. API credentials/permissions are therefore not established. No GitHub issue, label or milestone has been claimed created.

Host: Debian 13, Linux x86_64, C linker available, five reported CPUs, about 33 GiB RAM. `/dev/kvm` is absent. Rust was absent initially. Rustup 1.29.2 was fetched via TLS from the official archive and checked against its official SHA-256; it installed pinned Rust 1.99.1 with normal component verification. just 1.59.0, cargo-deny 0.20.2 and cargo-audit 0.22.2 were installed with locked registry dependencies and three build jobs. Cloud caches/tooling live outside the checkout at `/workspace/sovereign-tools`.

## Completed bootstrap issues

| Issue | Evidence |
|---|---|
| 001 | landscape: MODIFY, 85 comparison rows, dated source retrieval ledger, composition counterexample, kill gates and explicit unavailable sources |
| 002 | THREAT_MODEL attacker/TCB/residual-trust analysis |
| 003 | INV-001–015 retained with exact IDs, evidence definitions and attack traceability |
| 004 | architecture/ADR-0001/0004; fresh review closed two HIGH design gaps |
| 005 | ADR-0002 runtime comparison and explicit KVM prerequisite; no runtime validated |
| 006 | ADR-0003, enterprise trust/authority/failure/TCB matrix, optional-provider model |
| 007 | one dependency-free Rust CLI package, pinned toolchain/helpers, local/CI health scripts, agent handoff and tests |

These are completed bootstrap artifacts; broader production hypotheses are still open. Fresh review is recorded in docs/reviews/bootstrap.md. High-risk future implementation requires its own fresh review.

## Checks

The results below record the original bootstrap. The temporary ticket files and publication/validation helpers were subsequently removed after all 93 issues were created in GitHub. Current supported commands are listed in [verification.md](verification.md); `just check` now runs the six Rust tests, formatting and Clippy.

Initial Rust run: **2 unit + 4 CLI process tests passed**, zero failures/ignored/filtered tests. Non-UTF-8 arguments and unsupported runtime commands fail without pretending to deploy or prove anything.

Final outcomes follow. No KVM, application containment, connector, performance, model-checking or upstream project test ran. No actual GitHub Actions run or fresh-task snapshot restoration is established by local checks.

## Final validation results

- `./scripts/setup.sh` executed twice successfully against the installed toolchain/helpers; it retained the pinned versions and Cargo.lock. The complete cloud install script was also exercised successfully.
- `just check` / `./scripts/check.sh`: formatting and Clippy passed; **6 Rust tests** (2 unit, 4 CLI integration) passed, zero skipped/ignored/filtered; **12 Python tooling tests** passed. Python publication tests use an in-memory fake API, not GitHub.
- The retired backlog validator: all **93** issue bodies, exact IDs, acyclic dependencies, labels/milestones, completion references and local Markdown targets passed; **008** is uniquely unblocked. This is structural validation, not completion evidence for future issues.
- `just deps`: cargo-deny advisories/bans/licenses/sources passed; cargo-audit loaded 1,352 RustSec advisories and reported no vulnerability in the dependency-free workspace lockfile on this date. Unused license allowances were removed.
- `cargo run --locked -- --help`: actual binary returns documented bootstrap-only usage. Unknown deploy/prove/dev/build commands return exit 2 in process tests.
- `just test-kvm`, `just test-security`, `just demo`, `just benchmark`: each **exit 2 as intentionally unavailable**. No product security test, demo or benchmark ran. These are unimplemented outcomes, not passing runtime suites.
- The retired issue publisher dry run: 93 issues, 33 labels, 9 milestones with topological order; no network/writes. Actual `--publish` stopped at read-only repository API preflight with denial. **0 remote GitHub issues/labels/milestones created**. Native Git read works; `curl --head https://api.github.com` independently returned proxy CONNECT 403.
- Pinned checkout action commit was verified by `git ls-remote` against `v4.2.2`. GitHub Actions itself has not run.
- Fresh review corrected two HIGH and three MEDIUM findings, including a reproduced stale-snapshot publishing overwrite. Final create-only publishing preserves existing remote content, with same-checkout locking and documented cross-host serialization. No residual HIGH/CRITICAL bootstrap finding.

## Reusable cloud configuration

Saved `install_script` and `start_skill`, plus custom allowed-domain addition `api.github.com`, in the environment draft. Existing package-manager preset was preserved. Save does not execute/apply/publish the draft; current API access remains denied. No secret requirement or value was added. Review and save these settings, then publish the prepared environment in the product. Installation is tested on the current Linux x86_64 machine; process and fresh-task snapshot restoration are not verified.

The bootstrap is committed locally only; no push was requested or performed. A local-only commit may not restore reliably from a repository ref in a future machine. Preserve the prepared snapshot/local commit; remote reproducibility requires separately publishing that commit. This is a restoration limitation, not a reason to reset the checkout.
