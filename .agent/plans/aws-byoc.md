# AWS BYOC reference architecture plan

## Purpose

Issue #74 / work item **074**: a concrete OWNERSHIP and CONNECTIVITY
model with independent approval and NO unnecessary public management
access: node-initiated management, private services, approval
separation, IAM federation and failure recovery.
INV-001/005/006/007/011/012/014. Blockers #71/#68/#63 closed. Per
the integrations doc's BYOC mode: execution and credentials stay in
customer nodes; node-initiated management; no default public SSH/API.

## Decisions

- `docs/enterprise/aws-byoc.md`: the reference architecture document —
  the ownership model (customer-owned nodes/VPC/registry; Sovereign
  provides the canonical API and approval surfaces), the
  connectivity table (068/069 Host routes, 071 federation, guest
  boundaries), the approval separation (operator OIDC auth ≠
  policy-approval authority; the #61 ledger), the IAM section (071
  federation roles; no long-lived keys; no metadata fallback), and
  failure recovery (control-plane/registry/ACL outages fail closed;
  nodes keep last-known-good, fail-closed semantics).
- Every architectural claim cross-references the concrete module that
  ENFORCES or DECLARES it (058 admission, 068/069 routes, 071
  federation, 061 approval, 066 Terraform) — the doc declares, the
  modules carry the enforcement.
- `tests/issue_074.rs`: static structural pins over the document —
  the section structure, the node-initiated/no-public-SSH rules,
  approval separation, IAM federation, failure recovery, and INV-014
  classification.
- No code change.

## Verification

`cargo test --locked --workspace --test issue_074 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

The BYOC operating model documented with the module-level enforcement
cross-refs; no public management surface, approvals independent.

## Rollback

Remove the doc and test suite.
