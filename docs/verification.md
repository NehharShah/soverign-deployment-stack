# Verification taxonomy

| Category | Current command | Bootstrap meaning |
|---|---|---|
| UNIT | `just test-unit` | CLI argument parsing and the `init` argv shape; 3 tests |
| INTEGRATION | `just test-integration` | CLI processes, authority primitives, scoped evidence, the strict versioned manifest, the normalised authority graph, the subset-verified graph compiler, the trusted identity registry, the deployment-grant ceiling, gateway enforcement before side effects, the restricted HTTP capability connector, the fail-closed external decider adapter, the host-side secret-provider boundary, the scoped Vault credential-lease broker, the explicit approved-location credential injection gate, the HTTP confused-deputy adversarial harness and the host-side AWS SigV4 signing adapter (official-vector-verified), the S3 bucket/prefix/operation capability gate, the AWS credential-exposure suite, the PostgreSQL compatibility connector, the effective-role-enforcement verifier, the database authority-report classifier, the static bounded authority-graph analyzer and report renderer, the human sovereign prove report, the versioned JSON authority report, the declared-versus-enforced comparison and the reviewable policy-candidate generation (sovereign init); 348 tests on Unix (347 on other platforms) |
| API BOUNDARIES | `cargo test --locked --workspace --doc` | 39 compile-fail checks: distinct types, private fields, positive limits, mandatory claim scope, no assurance ordering/boolean conversion, no manifest, graph, compiled policy, instance record, registry, deployment grant, enforcement gateway, secret allocation, Vault lease broker/role config, forged authorization lease, retargeted AWS signing plan, retargeted S3 capability, retargeted role envelope, self-assembled authority report, self-assembled analyzer/prove/JSON report, a malformed declared authority constructed outside its constructor, or a self-claiming candidate constructed outside generation and strict reading |
| DEPENDENCIES | `just deps` | cargo-deny source/license/bans and RustSec scan; not runtime security |
| KVM | `just test-kvm` | 4 real jailed guest lifecycle scenarios, 6 vsock transport/cancellation scenarios, 3 image checks (including 2 real guest lifetimes), 3 bridge/replacement scenarios (6 real guest lifetimes), 4 gateway scenarios (9 real guest lifetimes), 3 ingress scenarios (7 real guest lifetimes), 3 traced outbound scenarios (6 real guest lifetimes), 3 local PHP RCE-fixture scenarios (6 real guest lifetimes), and 3 post-RCE containment scenarios (7 real guest lifetimes) on an isolated Linux x86_64 KVM host; missing prerequisites fail |
| RUST TRANSPORT | `cargo test --locked -p sovereign-transport` | 10 Linux-only transport checks 9 gateway/outbound authorization/dispatch checks and 6 ingress routing/parser/lifecycle checks; no guest execution |
| POLICY ENGINES | `python3 scripts/research/compare_policy_engines.py` | Issue-021 Cedar/OPA comparison: 15 shared corpus cases with identical final decisions AND per-case expected classifications (taxonomy tripwires), corpus count and id-set equality gates, 3 determinism passes per engine, fail-closed mapping, restricted capabilities enforced at check AND eval time, causal forbidden-IO rejection, undefined-arm probe, Cedar validation gate with the resolved (locked) crate version, WASM bundle build; offline harness gates in `tests/research/test_compare_harness.py`; research evidence, never runtime enforcement |
| GUEST IMAGE | `cargo test --locked -p sovereign-guest-image` | 9 Linux inventory/pin checks; no guest execution |
| PROTOCOL | `cargo test --locked -p sovereign-protocol` | 3 schema/version/encoded-bound checks plus 1 Unix EOF check and 1 bounded application-record check; no guest execution |
| GUEST BRIDGE | `cargo test --locked -p sovereign-guest-bridge` | 5 Unix socket request/response/deadline checks; no guest execution |
| KVM HARNESS | `just test-kvm-harness` | 44 hardware-independent failure/fixture/trace/pin/containment checks; not guest execution evidence |
| SECURITY / ATTACK | `just test-security` | The issue-018 post-RCE containment suite (3 scenarios, 7 real guest lifetimes) in an isolated network namespace; fails without the disposable KVM host |
| SLOW | per-issue future harness | KVM/fuzz/model/benchmark results require named hardware, duration and bounds |
| DEMO / BENCHMARK | `just demo`, `just benchmark` | Intentionally exit 2 until 062/083 |

`just check` runs formatting, Clippy, Rust tests, rustdoc compile-fail checks and documentation builds with warnings denied. On Linux it also lints the separate vsock fixture and builds the Rust transport driver and runs Python harness/process regressions. CI runs the same Cargo commands and the `just deps` script. Run `./scripts/setup.sh` from any directory; it resolves the checkout and uses locked pinned tools. No live service is required for bootstrap; snapshot restoration never implies a process is running.

## CI and build delivery

`.github/workflows/ci.yml` runs on pushes to main, merge queues, pull requests and manual dispatch. It runs the full security-evidence suite on non-PR events (push to main, merge_group, workflow_dispatch); pull requests run a focused subset to reduce Actions minutes. There are no path filters: documentation and workflow changes receive the same checks as code changes. The jobs cover:

- Rust formatting, Clippy on all workspace targets/features, and API documentation with warnings denied.
- Ubuntu (ubuntu-24.04) debug and release tests plus doctests on every event.
- macOS (macos-15) and Windows (windows-2025) debug and release tests plus doctests on non-PR events only. The Unix-only invalid-UTF-8 argv test is excluded on Windows; this is CLI portability coverage, not runtime platform support.
- Actionlint for workflows, ShellCheck for every tracked shell script, rumdl for Markdown, and syntax parsing for every tracked JSON/TOML file and Cargo.lock. `just setup-ci` installs checksum-pinned Linux x86_64 linters; `just lint-repository` runs them and requires Python 3.11 or newer. Markdown line length is unrestricted for prose/tables; GitHub templates do not require a page heading.
- Cargo-deny licenses, sources and dependency bans, plus a freshly fetched RustSec advisory database. The product, vsock-fixture and cedar-eval research lockfiles are all checked, each with its own deny config; research-only exceptions are recorded with rationale in that config. Only pinned helper binaries are cached; advisory results are never cached.
- A required Firecracker/KVM job on disposable hosted Ubuntu, on non-PR events only: real KVM preflight, checksum-pinned preparation, harness regression tests, and actual jailed guest launch/cleanup and cross-instance vsock probes. Availability is checked on every run; it is not inferred from the runner label. Seven-day Actions artifacts retain the machine-readable report and console logs, and check annotations retain the escaped summary and individual scenarios for issues 010 to 016 (which use the whole 50-annotation job budget). The issue 017 suite emits no annotations; its summary is in the log and step summary, and its full records are in the report artifact.
- The Cedar versus OPA comparison job (issues 021), on non-PR events only: offline harness gates and the executable comparison, with the evaluation report retained as an artifact.
- `delivery` (Verify delivery), on pushes to `main` only after all quality jobs succeed: a release build and smoke tests of the binary extracted from its delivery archive, including help/version and rejection of the unimplemented deploy command.

The stable `CI checks` status fails when any required job fails or is cancelled. Jobs intentionally gated to non-PR events or to pushes to main are skipped on pull requests and do not fail the gate, so they cannot block PR merges; a real failure in an executed job still blocks. Maintainers can select this status in branch protection; adding the workflow does not configure repository protection rules.

`.github/workflows/cd.yml` is reusable only and runs after the quality jobs succeed on the same commit, on pushes to `main`. It verifies packaging only on main (it is not called by pull request runs). Successful pushes to main retain a commit-named Linux x86_64 development artifact for 30 days under the Actions run. The archive contains the CLI, README, license and build metadata, with a SHA-256 checksum alongside it. Run `just package` on Linux x86_64 to reproduce packaging and smoke checks. These dynamically linked binaries target the build runner's Linux environment; they are not portable Linux release packages.

Both workflows use read-only repository tokens, pinned action commits and hosted runners without deployment credentials. They do not publish a GitHub Release, deploy infrastructure or grant runtime authority (INV-007, INV-014; ADR-0005). The real release gates remain unmet. Artifact checksums detect corruption; they do not provide signing, provenance or production approval. A future deployment workflow needs an implemented target and separately approved authority.

`cargo test --locked --workspace --test issue_008 -- --nocapture` runs the authority primitive acceptance tests. `cargo test --locked --workspace --test issue_009 -- --nocapture` runs the scoped claim/evidence acceptance tests. These validate metadata structure and API boundaries, not the truth of a claim or referenced evidence. Commands that name required deliverables must exist and fail on absence. Record executed test counts; passing an empty filter is not evidence. Explicitly distinguish pass, fail, expected-failure assertions, skipped, disabled and unrun tests.

The KVM job uses disposable GitHub-hosted runners with read-only repository tokens, no persisted checkout credentials and no production secrets. A real KVM_CREATE_VM and jailed guest boot were observed on `ubuntu-24.04`; a future runner without those capabilities must fail. No persistent privileged self-hosted runner is used. Local policy work remains possible without Linux/KVM. Product runtime benchmarks are absent, not zero.

## Reproduce the KVM launch experiment

Use a disposable Linux x86_64 test host with readable/writable `/dev/kvm`, cgroup v2 with memory/pids/CPU controllers available at its root, Python 3.11+, util-linux `unshare`/`setpriv`, `dpkg-deb`, the pinned Rust toolchain with its musl target, root privileges for the jailer, and iproute2/strace (with `--kill-on-exit`) plus IPv6 loopback for the isolated outbound experiment. Do not use a production host. No cloud credentials or guest network connection are needed.

```sh
python3 scripts/kvm/prepare.py
rustup target add x86_64-unknown-linux-musl
python3 scripts/kvm/prepare_vsock.py
python3 -m unittest discover -s tests/kvm -p 'test_*.py' -v
sudo env SOVEREIGN_KVM_TEST_HOST=1 python3 tests/kvm/issue_010.py
sudo env SOVEREIGN_KVM_TEST_HOST=1 python3 tests/kvm/issue_011.py
python3 scripts/kvm/prepare_image.py
sudo env SOVEREIGN_KVM_TEST_HOST=1 python3 tests/kvm/issue_012.py
python3 scripts/kvm/prepare_bridge.py
sudo env SOVEREIGN_KVM_TEST_HOST=1 python3 tests/kvm/issue_013.py
python3 scripts/kvm/prepare_gateway.py
sudo env SOVEREIGN_KVM_TEST_HOST=1 python3 tests/kvm/issue_014.py
python3 scripts/kvm/prepare_ingress.py
sudo env SOVEREIGN_KVM_TEST_HOST=1 python3 tests/kvm/issue_015.py
python3 scripts/kvm/prepare_outbound.py
sudo env SOVEREIGN_KVM_TEST_HOST=1 unshare --net python3 tests/kvm/issue_016.py
```

Preparation verifies the fixed upstream hashes in `tests/kvm/artifacts.json` and generates an uncompressed initramfs with fixed entry order, owners, modes, inodes and timestamps. Its digest is committed too. The kernel, BusyBox and Firecracker binaries are upstream builds, not locally reproducible compiler builds. The boot-only initramfs is an experiment fixture, separate from the disk-root image experiment in #12; it has no persistent root or scratch disk. Issue #11 builds a separate static Rust vsock fixture with a locked dependency graph, recorded source/toolchain/output hashes and the same pinned kernel/BusyBox. Preparation also builds the Rust host transport driver and records/verifies its source and binary hashes. It adds only a vsock device. The original #10 fixture remains unchanged.

Four scenarios boot the real guest and verify normal pause/stop, cleanup after an injected exception, and SIGTERM both before and during cleanup. The controller handles SIGINT/SIGTERM through bounded cleanup; SIGKILL, a host crash or forced runner destruction cannot run Python cleanup and rely on disposal of the runner. The harness has no daemon mode and uses private jail, socket and cgroup paths. It rejects premature VMM exits, stop timeouts, surviving processes, stale sockets or residual directories. Caller timestamps and guest console inventory are observations corroborated by host/API checks, not attestation.

See [issue #10 evidence](evidence/010.md) for the exact measured scope, source pins, run identifiers and review findings. Runtime attack suites, host-escape resistance and production isolation are not established by booting this fixture.

The [issue #11 evidence](evidence/011.md) records the separate transport experiment. `target/kvm/issue011-report.json` contains six scenarios with thirteen guest lifetimes, including two concurrent guests and one same-CID replacement and SIGTERM both during active operation and during nested teardown. The host endpoint uses the `sovereign-transport` Rust library through a thin Rust fixture driver. Python is VM/process orchestration and probe code only. The echo experiment does not implement a production gateway or identity provider.

The [issue #12 evidence](evidence/012.md) covers a separately built minimal ext4 root. Preparation compares two independent offline rebuilds; the Rust recipe validates a closed file inventory and pinned tool inputs. `issue_012.py` requires three checks: recorded rebuild agreement, rejection of an injected synthetic credential file, and a real two-lifetime root/scratch scenario. It records root backing digests before/after VMM stop and rejects successful filesystem/raw-block writes. The image experiment adds a test-only unmounted read-only alias of the same backing file to avoid Linux’s mounted-block write guard; both live VMM descriptors must be read-only. Python orchestrates; Rust owns image validation and guest mount/probe logic. `ldd` records the host libraries used by the pinned builder tools. The earlier initramfs fixtures remain unchanged.

The [issue #13 evidence](evidence/013.md) covers the Rust guest bridge and shared version-1 framing. Three scenarios use six real guest lifetimes to test normal exchanges/revocation, invalid records and replacement of the bridge executable with a hostile sender. Host identity binding and read-only backing remain independently checked. The current #11 echo driver and probes also use the versioned schema; old unversioned requests are rejected. Bridge preparation rebuilds the host driver and image builder, records their provenance and preserves the earlier fixture artifacts. The bridge does not implement gateway authorization or an external-service connector.

The [issue #14 evidence](evidence/014.md) covers an explicit default-deny gateway mode with an immutable host-accepted local fixture policy. Four scenarios require nine real guest lifetimes, zero upstream connections for denied requests, real permitted effects, hostile bridge replacement, stale-generation rejection and accurate accounting when a reply fails after an effect. Authorization and dispatch are Rust; Python controls VMs and an observation sink. This is not a production connector, signed policy approval or durable effect budget.

The [issue #15 evidence](evidence/015.md) covers bounded localhost HTTP ingress to one fixed guest application port. Three scenarios require seven real guest lifetimes, correct two-guest routing, rejected Host/path/framing/tunnel probes without app dispatch, bounded hostile replies, revocation and replacement. HTTP parsing/routing and app framing are Rust; Python sends probes and inspects lifecycle/configuration. This narrow route is not general HTTP compatibility, authentication or production ingress.

The [issue #16 evidence](evidence/016.md) covers one exact local HTTP outbound operation. Three scenarios require six guests, real IPv4/IPv6 fixture effects, denial of other destinations/methods/resources, and no redirect or retry. Per-gateway strace observations must contain exactly the approved connect calls. Metadata/internal trap addresses live only in a fresh loopback-only network namespace. No production connector or direct guest-network/RCE containment claim is made.
