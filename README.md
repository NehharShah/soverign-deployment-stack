# Sovereign

Sovereign explores **host-enforced external authority** for workloads whose
entire guest OS may already be compromised. After compromise, the interesting
question is not “can the guest escape?” alone, but “what exact outside
operations can it still perform, and can we prove that bound?”

Research status: early vertical slice on Firecracker. Not a production runtime,
package, or hosted service. Claims distinguish DECLARED, UNKNOWN, DEGRADED, and
executed evidence ([INV-014](SECURITY_INVARIANTS.md)). Read the
[MODIFY research verdict](docs/research/landscape.md#verdict) before building
on this.

## Why

Containers and VMs still inherit broad ambient authority (network, credentials,
metadata). A unikernel or smaller image does not make allowed APIs safe after
RCE. Sovereign’s hypothesis is **MODIFY**: compose Firecracker, an immutable
guest, no general external NIC, vsock, and a trusted host gateway so declared
capabilities are explicit, deny-by-default, and testable—before inventing a new
platform.

## V0 data path

```text
client → host ingress → per-instance vsock → hostile guest app/bridge
                                              ↓ capability requests
external service ← connector / temp credentials ← trusted host gateway
```

One minimal Linux guest, read-only root backing, fresh scratch. No general
external NIC, host filesystem passthrough, or credential-bearing metadata
service in the intended production shape.

## What exists today

| Area | Status |
| --- | --- |
| Authority / evidence types (`sovereign::authority`, `sovereign::evidence`) | Structural validation only; not enforcement or attestation |
| CLI | Help and version |
| Guest image recipe, bridge, host transport | Real KVM fixtures |
| Host gateway (default-deny) + local HTTP ingress + one outbound HTTP op | Executed fixture evidence |
| Deliberate local PHP RCE fixture + patched control | Executed in-guest RCE proof ([017](docs/evidence/017.md)); **not** containment |
| Production runtime, connectors, manifests, `prove`, admission | Not built |

Allowed operations remain available to an attacker who owns the guest. A VM
does not make application logic trustworthy.

## What this is not

- Not production isolation, escape prevention, or multi-tenant admission
- Not a generic policy language or full HTTP/SQL/AWS product surface
- Not a claim that the PHP RCE fixture is contained (that is later work, e.g. #18)

## Getting started

Requires a C linker, Rustup, and network access to crates.io. Toolchain versions
are pinned.

```sh
./scripts/setup.sh
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
just check
just deps
cargo run --locked -- --help
```

`just check` runs formatting, Clippy, workspace tests, and docs builds.
`just deps` runs license/source and advisory checks. Missing security test
categories exit nonzero; they are not silent passes. Details:
[verification](docs/verification.md), [bootstrap evidence](docs/bootstrap-evidence.md).

### KVM experiments (optional)

Real guest boot and containment fixtures need a disposable Linux x86_64 host
with `/dev/kvm`, cgroup v2, and root for the jailer—not a laptop without KVM
and not a production machine. See
[reproduce the KVM experiment](docs/verification.md#reproduce-the-kvm-launch-experiment).

```sh
just prepare-kvm
sudo env SOVEREIGN_KVM_TEST_HOST=1 just test-kvm
```

## Evidence

Executed fixture reports (not production certification):

| Issue | Topic | Evidence |
| --- | --- | --- |
| 010 | Firecracker launch / cleanup | [010](docs/evidence/010.md) |
| 011 | Bounded vsock transport | [011](docs/evidence/011.md) |
| 012 | Minimal ext4 image, read-only root | [012](docs/evidence/012.md) |
| 013 | Guest bridge framing | [013](docs/evidence/013.md) |
| 014 | Default-deny host gateway | [014](docs/evidence/014.md) |
| 015 | Bounded HTTP ingress | [015](docs/evidence/015.md) |
| 016 | One controlled outbound HTTP op | [016](docs/evidence/016.md) |
| 017 | Local PHP RCE fixture + patched control | [017](docs/evidence/017.md) |

## Design and security

- [Threat model](THREAT_MODEL.md), [invariants](SECURITY_INVARIANTS.md),
  [architecture](ARCHITECTURE.md), [ADRs](docs/adr/README.md)
- [Enterprise integrations](docs/enterprise/integrations.md),
  [attack matrix](docs/security/attack-matrix.md)
- [Contributing](CONTRIBUTING.md), [security reporting](SECURITY.md)

Backlog and milestones live only in
[GitHub Issues](https://github.com/NehharShah/soverign-deployment-stack/issues).
Active agent work follows [AGENTS.md](AGENTS.md) and
[.agent/NEXT.md](.agent/NEXT.md).

Licensed under [Apache-2.0](LICENSE).
