# AWS BYOC reference architecture

Work item **074** (per `docs/enterprise/integrations.md` BYOC mode:
"execution and credentials stay in customer nodes. Prefer
node-initiated management; no default public SSH/API.").

Status (INV-014): the architecture is DECLARED as the operating
model; the enforcement points are the modules cross-referenced below
(VERIFIED at their own acceptance level); a live AWS deployment is
UNKNOWN until a consumer implements it. CITATION KEY: `#0NN` names the
WORK ITEM (tests/issue_NNN.rs carries the work item in its header);
work-item numbers and issue numbers diverge at work item 063 and
later.

## Ownership model

| Plane | Owner | Surface |
|---|---|---|
| Nodes, VPC, registry | THE CUSTOMER | Customer AWS account, customer IAM |
| Control API + approvals | Sovereign | The canonical deployment API (#058 admission, #061 approval ledger, #066 provider) |
| Guest workloads | THE CUSTOMER | The customer's images, the node runtime |
| Identity providers | THE CUSTOMER | Operator OIDC (#070) and connector federation (#071) issuers on the customer's IdP |

The control plane holds NO customer IAM principal and NO long-lived
customer credential. Conversely, customer infrastructure holds no
Sovereign approval authority: the approval ledger is Sovereign-side
(#61) and the deployment gate is the node's own registry (#58).

## Connectivity: node-initiated management, private services

1. **Node-initiated management.** Nodes CONNECT OUT to the control
   API over the customer's chosen route; the control plane NEVER
   dials in. There is no default public SSH and no public management
   endpoint: a management listener, when enabled, is ClusterIP-scoped
   (#073) behind the operator's namespace scope.
2. **Private services (#068/#069).** The gateway reaches EXACTLY the
   approved private service per the Host route policy — Tailscale-
   class (#068) or native-VPC (#069) at the customer's choice, with
   parity enforced by the derived core (#063). Guest membership in
   any provider tailnet is structurally absent.
3. **Guest boundaries (INV-001/002 — DECLARED in this model: the
   runtime isolation itself is the runtime stack's work, and the
   bootstrap implements no runtime guarantees, so host-metadata
   REACHABILITY is a runtime rule not claimed as implemented here).**
   The DECLARED boundary facts every module DOES enforce: guests
   receive no credential surface (the #071 guest surface denies by
   construction), no federation path, and no ambient network grant
   through this layer.

## Approval separation (INV-006/007)

- The BUILD plane signs and SBOMs but grants no runtime authority
  (#057, #067's CI contract).
- THE APPROVAL is the operator's independent act keyed to the change
  digest (#61/#066) — NOT the scheduler, NOT the build, NOT an IdP
  role: operational OIDC roles (#070) carry `no-approval-authority-
  carryable` by vocabulary, and a Terraform plan without a recorded
  digest applies nothing (#066).
- The node re-checks every tuple at admission (#58): replicas,
  provider mapping, replay and digest — a control-plane proposal
  cannot silently broaden anything.

## IAM: federated, temporary, host-side

- Host CONNECTORS exchange web identities for short-lived roles under
  the customer's federation policy (#071): wrong
  issuer/audience/subject and foreign role ARNs deny; token replay
  denies; the credential surface is host-side only.
- Guest workloads NEVER receive IAM credentials (INV-003): the
  broker's guest surface denies by construction and no metadata
  fallback exists.
- Least privilege per connector: the role map is explicit and
  bounded; wildcard ARNs refuse.

## Failure recovery (INV-005 fail-closed)

| Failure | Behavior |
|---|---|
| Control API unreachable | DECLARED (bootstrap gap): no runtime continuity is implemented — last-known-good workload retention is the future runtime-table's concern, and what the deploy record guarantees TODAY is only that it never claims the workload runs (INV-014); NEW management actions deny until reachability returns |
| Registry unreachable | Artifact pulls fail closed; no mutable-tag fallback (#050) |
| Provisioner ACL/grant expiry | The route refuses until renewal (#068/#069) |
| IdP outage | New operator logins deny; existing sessions run out their bound (#070) |
| STS/federation outage | New connector credential exchanges deny; guests are unaffected (INV-003) |

Every outage FAILS CLOSED in the control plane: no outage ever
widens authority, falls back to a public path, or softens a denial
(INV-005). Workload-continuity on infrastructure outages is a
RUNTIME-TABLE concern (DECLARED, bootstrap gap): the control-plane
floor is that outages never soften the approval and admission rules
(#61/#58), whatever the workload layer does.

## What never happens (INV-014: UNSUPPORTED)

- A public management endpoint or SSH surface by default.
- Guests receiving credentials, membership, or ambient network.
- An approval minted by CI, Terraform, or an operator role.
- A route widening after the configured approval.
- Control-plane access to customer IAM principals.
