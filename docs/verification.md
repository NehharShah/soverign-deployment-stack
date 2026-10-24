# Verification taxonomy

| Category | Current command | Bootstrap meaning |
|---|---|---|
| UNIT | `just test-unit` | CLI argument parsing; 2 tests |
| INTEGRATION | `just test-integration` | CLI processes plus authority primitives; 15 tests on Unix (14 on other platforms) |
| API BOUNDARIES | `cargo test --locked --workspace --doc` | 4 compile-fail checks: distinct types, private fields, positive limits and no assurance ranking |
| DEPENDENCIES | `just deps` | cargo-deny source/license/bans and RustSec scan; not runtime security |
| KVM | `just test-kvm` | Intentionally exits 2 until issue 010; KVM unavailable here |
| SECURITY / ATTACK | `just test-security` | Intentionally exits 2 until actual issue 018 suite exists |
| SLOW | per-issue future harness | KVM/fuzz/model/benchmark results require named hardware, duration and bounds |
| DEMO / BENCHMARK | `just demo`, `just benchmark` | Intentionally exit 2 until 062/083 |

`just check` runs formatting, Clippy, Rust tests and rustdoc compile-fail checks. CI calls the same scripts plus `just deps`' script. Run `./scripts/setup.sh` from any directory; it resolves the checkout and uses locked pinned tools. No live service is required for bootstrap; snapshot restoration never implies a process is running.

`cargo test --locked --workspace --test issue_008 -- --nocapture` runs the authority primitive acceptance tests. Future commands such as `python3 tests/kvm/issue_018.py` name required deliverables that do not exist yet. Their absence must fail. Record executed test counts; passing an empty filter is not evidence. Explicitly distinguish pass, fail, expected-failure assertions, skipped, disabled and unrun tests.

KVM CI must be separately provisioned; no untrusted pull request may run with production secrets or unrestricted self-hosted-runner authority. Do not add a fake KVM workflow on the generic hosted runner. Local policy work remains possible without Linux/KVM. Product runtime benchmarks are absent, not zero.
