# Next issue

- Completed 2026-12-14: issue #211 (M1 seven-lens adversarial review)
  — three fresh reviewer contexts (lenses 1–2 / 3–4 / 5–7; isolation
  at group level, disclosed exactly) found 2 CRITICAL + 6 HIGH
  findings on the #210 Gate-2 bundle: the identical-authority
  precondition compared the wrong corpus and its ABORT never existed;
  profile B's application never ran while its rows said DENIED
  (INV-014); A/B exploit probes could not succeed by construction;
  cross-profile binary digests differ per build; profile A's egress
  row was a compiled-in string; the Gate-2 numbers existed only as a
  7-day CI artifact (now committed raw under runs/ with errata); and
  demo-live.yml (public executing RCE recipes behind a quick tunnel,
  M0-F2 policed only by doc wording) is removed. PUBLICATION_POLICY
  refusal recorded; Gate 2 remains NOT PASSED with binding re-run
  conditions in ADVERSARIAL_REVIEW.md. Gate 1 re-confirmed.
- Active 2026-12-16: issue #212 resumption step 1 (branch
  issue-212-pcre-ldd) — both 2026-12-15 dispatch root causes fixed:
  (a) P2 now pins PCRE1 pcre-8.45 and passes `--with-pcre=…
    /pcre-config` (httpd 2.4.49/2.4.51 predate PCRE2; regression tests
    pin the rule); (b) P3 imports and stages the daemons' full
    buster/runtime closure (libc6 2.28-10 loader+libc+libm+libpthread
    +libdl+libcrypt+librt; libatomic1, libgcc1, libstdc++6,
    libhiredis0.14, libjemalloc2, lua-bitop, lua-cjson — redis-tools
    5.0.7-2 Depends are the record); both P3 legs re-verify OBTAINED
    with the 16-digest closure and both daemons run through the staged
    loader. Next: hosted-KVM dispatch of the P2/P3 scenario legs;
    flip P2's X-BUILD to OBTAINED; then steps may re-enter the KVM
    job; bundles, fresh review, generality statement.
- Remaining backlog: #212 (M2 scenario runs + runner generality —
  inherits the Gate-2 re-run conditions as binding prerequisites),
  #213 (M3).
- Standing conditions carried forward: KVM/TLC/cross-platform legs run
  only on CI dispatch for non-PR branches; ordinary PR CI intentionally
  skips them. The maintainer-owned release blockers remain in
  docs/release/oss-readiness.md.
