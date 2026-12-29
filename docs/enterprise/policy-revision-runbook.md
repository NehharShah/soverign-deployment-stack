# Policy revision, revocation and rollback - operator runbook

Companion to ADR-0004 (approval separation), the #19 revision diff and
the #294 policy-revision lifecycle (`src/policy_revision.rs`). This is
an operator procedure, not an authority grant: every step below
preserves independent approval; nothing here creates or widens authority
by executing.

## 1. Preview (no authority moves)

```text
diff  = RevisionDiff.between(earlier_manifest, later_manifest)
counts = diff.counts()
```

Read the counts before approving: a nonzero `unordered` count (a
resource retarget or an operation exchange) can NEVER be activated - it
must be resolved into an explicit, orderable change in the revision
itself. A nonzero `widenings` count means the approval you record
callback must carry the widening-reviewed flag. Zero changes means
"nothing visible at this layer", never a safe verdict.

## 2. Activate (approval bound to the exact semantic tuple)

Record the approval for the exact tuple (manifest, policy, schema,
adapter, identity digests), then present that same tuple. The activation
dies closed unless the tuple matches field-for-field, the nonce is
fresh, widening deltas carry their review, and the adapter is exact or
forward (a downgrade refuses). The activation record's DECLARED
propagation accounting gives the switch tick and the fence horizon:
in-flight requests of previous epochs settle until the horizon, then
dead - plan drain time at least as long as the in-flight lease horizon.

Revoked authority is never reachable through activation; tightening
needs no widening review, but a ROLLBACK to looser limits is a widening
and must be reviewed as one.

## 3. Roll back

A rollback is a NORMAL activation of a previous epoch's exact semantic
tuple: record a fresh approval for that tuple (the old approval was
consumed by its activation), preview is optional but its widening counts
apply. Rollback never resets budget accounting - replica ceilings and
durable budgets belong to the grant (ADR-0004) and only the grant
registry's renewal moves them.

## 4. Drift

Compare the observed active manifest digest against the gate:
`FRESH` or `FAILED-DRIFT`, named, never silently converged and never
self-healing. A FAILED-DRIFT means someone changed handlers outside the
gate; resolve by an explicitly approved activation, never by re-presenting
the drift.

## 5. Recovery

If the revision surface is lost: fail-closed (nothing activates until
the operator re-establishes the surface from durable records; there is
no self-appointment and no ambient re-derivation - ADR-0007's
discipline). Re-establish, then re-approving the last known-good tuple
is an activation like any other. Committed external operations are
never reversible by any step in this runbook; recovery restores policy
authority, not data-plane history.

## 6. Revocation

Terminal. No activation, no rollback, no fresh renewal resurrects a
revoked policy authority within this surface; in-flight effects deny
rather than settle. Revocation of the GRANT is the separate terminal
path in the grant registry.
