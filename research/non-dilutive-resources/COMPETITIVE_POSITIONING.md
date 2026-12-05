# Competitive positioning

Grounded in the recorded landscape review (docs/research/landscape.md), the
release-gates table, and the threat model; no vendor marketing numbers are
quoted beyond what the sources here state.

## The technical claim, honestly stated

Runs a workload in a microVM whose entire guest (kernel included) is
attacker-controlled, and demonstrates with executed evidence exactly which
outside operations survive: a default-deny host gateway that refuses the
request before DNS or credential work unless an independently approved,
subset-verified policy admits it, host-side credential custody with no
guest-visible secret path, and effect budgets that survive restart and
clone. The differentiation is architectural, not implementation maturity:
the landscape review's own falsification list is the limitation section.

## Against named existing infrastructures (their records, not ours)

- E2B/Daytona-class agent sandboxes: solve
  run-headless-agent-against-tools-on-a-host and are the closest products.
  The comparison study (R2) exists exactly to measure where the
  host-enforced-credential boundary differs from an isolated sandbox.
- Firecracker/gVisor/Kata: isolation primitives, not authority systems.
  gVisor/Kata isolate the kernel boundary more leniently-differently than
  Firecracker; neither decides which business operation a compromised
  workload may still perform, and the record already names that.
- Secretless/srt-proxy-class brokers: adjacent. The landscape record
  commits to reusing them where their documented contract fits, and the
  provider-semantic-core work (INV-012/INV-015 conformance) is the
  concrete mechanism.

## Enterprise-team relevance and what it still lacks

An enterprise team evaluating the recorded evidence would see:
a working vsock/gateway identity and policy pipeline, a budget ledger with
a TLA+ model, a 20-class attack matrix, and full evidence discipline.
They would also rightly see: no multi-node budget ownership, no complete
production deployment path, a trusted-host-gateway consolidation risk the
threat model names itself, and a limited external-review track record.
That last gap is exactly what the NLnet/OTF/E2B external-validation venues
would change (R5 above).

## What a venture-scale thesis would need beyond this cycle

Recorded honestly, because the future-facing constraints require it: real
adoption (external deployments or integrated-connector users), a sustained
maintenance record, a multi-node trust-compartment design that closes the
single-gateway ATO gap, an independently maintained audit, and a first
production workload. Credits and research papers do not substitute for
those; they only make the evidence denser, which is their value here.
