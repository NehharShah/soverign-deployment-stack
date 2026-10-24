# Verification taxonomy

| Category | Current command | Bootstrap meaning |
|---|---|---|
| UNIT | `just test-unit` | CLI argument parsing; 2 tests |
| INTEGRATION | `just test-integration` | CLI processes, authority primitives and scoped evidence; 27 tests on Unix (26 on other platforms) |
| API BOUNDARIES | `cargo test --locked --workspace --doc` | 10 compile-fail checks: distinct types, private fields, positive limits, mandatory claim scope and no assurance ordering/boolean conversion |
| DEPENDENCIES | `just deps` | cargo-deny source/license/bans and RustSec scan; not runtime security |
| KVM | `just test-kvm` | Intentionally exits 2 until issue 010; KVM unavailable here |
| SECURITY / ATTACK | `just test-security` | Intentionally exits 2 until actual issue 018 suite exists |
| SLOW | per-issue future harness | KVM/fuzz/model/benchmark results require named hardware, duration and bounds |
| DEMO / BENCHMARK | `just demo`, `just benchmark` | Intentionally exit 2 until 062/083 |

`just check` runs formatting, Clippy, Rust tests, rustdoc compile-fail checks and documentation builds with warnings denied. CI runs the same Cargo commands and the `just deps` script. Run `./scripts/setup.sh` from any directory; it resolves the checkout and uses locked pinned tools. No live service is required for bootstrap; snapshot restoration never implies a process is running.

## CI and build delivery

`.github/workflows/ci.yml` runs on every pull request, pushes to main, merge queues, manual dispatch and a weekly advisory refresh. There are no path filters: documentation and workflow changes receive the full checks. The jobs cover:

- Rust formatting, Clippy on all workspace targets/features, and API documentation with warnings denied.
- Debug and release tests on Linux, macOS and Windows, plus doctests. The Unix-only invalid-UTF-8 argv test is excluded on Windows; this is CLI portability coverage, not runtime platform support.
- Actionlint for workflows, ShellCheck for every tracked shell script, rumdl for Markdown, and syntax parsing for every tracked JSON/TOML file and Cargo.lock. `just setup-ci` installs checksum-pinned Linux x86_64 linters; `just lint-repository` runs them and requires Python 3.11 or newer. Markdown line length is unrestricted for prose/tables; GitHub templates do not require a page heading.
- Cargo-deny licenses, sources and dependency bans, plus a freshly fetched RustSec advisory database. Only pinned helper binaries are cached; advisory results are never cached.
- A release build and smoke tests of the binary extracted from its delivery archive, including help/version and rejection of the unimplemented deploy command.

The stable `CI checks` status fails when any required job fails, is skipped or is cancelled. Maintainers can select this status in branch protection; adding the workflow does not configure repository protection rules.

`.github/workflows/cd.yml` is reusable only and runs after the quality jobs succeed on the same commit. It verifies packaging on pull requests as well as main. Successful pushes to main retain a commit-named Linux x86_64 development artifact for 30 days under the Actions run. The archive contains the CLI, README, license and build metadata, with a SHA-256 checksum alongside it. Run `just package` on Linux x86_64 to reproduce packaging and smoke checks. These dynamically linked binaries target the build runner's Linux environment; they are not portable Linux release packages.

Both workflows use read-only repository tokens, pinned action commits and hosted runners without deployment credentials. They do not publish a GitHub Release, deploy infrastructure or grant runtime authority (INV-007, INV-014; ADR-0005). The real release gates remain unmet. Artifact checksums detect corruption; they do not provide signing, provenance or production approval. A future deployment workflow needs an implemented target and separately approved authority.

`cargo test --locked --workspace --test issue_008 -- --nocapture` runs the authority primitive acceptance tests. `cargo test --locked --workspace --test issue_009 -- --nocapture` runs the scoped claim/evidence acceptance tests. These validate metadata structure and API boundaries, not the truth of a claim or referenced evidence. Future commands such as `python3 tests/kvm/issue_018.py` name required deliverables that do not exist yet. Their absence must fail. Record executed test counts; passing an empty filter is not evidence. Explicitly distinguish pass, fail, expected-failure assertions, skipped, disabled and unrun tests.

KVM CI must be separately provisioned; no untrusted pull request may run with production secrets or unrestricted self-hosted-runner authority. Do not add a fake KVM workflow on the generic hosted runner. Local policy work remains possible without Linux/KVM. Product runtime benchmarks are absent, not zero.
