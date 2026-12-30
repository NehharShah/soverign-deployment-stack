# ExecPlan — issue #355 live (hardware) limb: KVM lane

## Goal

Convert issue #355's hardware limb from DECLARED/UNKNOWN to OBSERVED: drive
`scripts/kvm/sandbox_launch.py` end to end on the hosted disposable
Linux/x86_64 KVM runner inside the existing `kvm` job, capture the NDJSON
event contract on real booted guests, and record the evidence in
`docs/evidence/355.md`.

## Design

- New lane `tests/kvm/issue_355.py` (auto-discovered by the `#259` import
  check) drives the helper **exactly as `src/bin/sandboxd.rs` does** — same
  argv (`--snippet`/`--policy`/`--work`), helper output parsed as NDJSON.
- Four scenarios:
  1. `live_snippet_streams_stdout_with_a_terminal_done_exit` — real boot,
     streamed console, exactly one `exit` event with the snippet's true exit
     code (`done`/0); SOVEREIGN_SANDBOX_* markers never leak into client
     events; the accepted event carries `run_id` + deterministic
     `initramfs_sha256`.
  2. `wall_deadline_terminates_an_endless_snippet` — `max_seconds: 1` ends an
     infinite snippet with reason `deadline`, bounded total duration.
  3. `console_cap_terminates_an_overflowing_snippet` — `max_console_bytes: 1`
     yields the typed `truncated` (reason `console_cap`) and one `exit`
     (reason `cap`); at most one client-visible console line.
  4. `malformed_policy_is_a_typed_refusal_with_no_launch` — out-of-range
     policy is a single `refused` (class `launch-failed`) event, exit 2, no
     `accepted`, and NO leftover VMM process or `/tmp/sv355-*` scratch.
- Cleanup assertion at report time: zero leftover VMM threads and zero
  scratch dirs; the report lands in `target/kvm/issue355-report.json`, in the
  retained KVM artifact.
- CI: one step added to the `kvm` job (`sudo env SOVEREIGN_KVM_TEST_HOST=1
  python3 tests/kvm/issue_355.py`); hardware absence is a failure, never a
  skip. PR CI does not run `kvm`; evidence comes from a dispatch on the
  candidate commit.

## Verification

1. `just check`, `just deps`, workspace tests offline-green on the branch.
2. `gh workflow run ci.yml --ref <branch>`; watch the `kvm` job at the exact
   candidate SHA; exit 0 with `tests_run == 4`, zero skipped.
3. `docs/evidence/355.md` gains an OBSERVED row set with the run id, SHA and
   artifact digest; the scope statement names what stays
   offline-VERIFIED-only (the sandboxd/inferend HTTP relay).

## Scope / non-goals

- Single lane for #355's limb; #357/#358's engine-specific live demonstrations
  are separate lanes (next iterations), not silently claimed here.
- No production path; nothing auto-deployed or published.
