# Executed Gate bundles (raw evidence, never edited)

These JSON files are verbatim copies of the reports the hosted-KVM
dispatch wrote; they are evidence, not documentation, and are not
corrected in place. Known falsehoods inside them are recorded in the
adversarial review record (`../ADVERSARIAL_REVIEW.md`, M1 section) —
read that record before quoting any row from these bundles.

- `issue209-report.json` — Gate 1 (issue #209), CI run
  48815166703, head 966883157f2904af2626a6c1e7034237ca1f8cf9,
  KVM job, dispatched 2026-12-11.
  sha256 42194cc0b74b4010bfec1af73df447a9434dc03f5e5f17df6bf00d10f2883e51
- `issue210-report.json` — Gate 2 (issue #210), same dispatch.
  sha256 5051b785ef8ae9cca1411f2883f7ab908ed9db2b4ed5352895b98cd68c469156
- `issue212-report.json` — P2/P3 scenario bundles (issue #212, M2), CI run
  50272884398 (main push run of merge f203f4a8c61ab5807121d467fe8ec584c522bf0c),
  KVM job, completed 2026-12-18. Every scenario leg true:
  P2VulnerableTests, P2ControlTests, P3VulnerableTests, P3ControlTests.
  sha256 be926163d0319a7dcae14d4f51fc4ef4961751e51db4ea8908ce7904df6d5428

The M1 review verified these copies are byte-identical to the CI
artifact `kvm-issues-010-018-062-966883157f2…` retained by run
48815166703. The #212 copy above was downloaded from the run
50272884398 artifact `kvm-issues-010-018-062-f203f4a8…`; its report
`commit` field pins the head.
