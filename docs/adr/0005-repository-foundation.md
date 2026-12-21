# ADR-0005: Minimal repository health

Status: accepted. Date: 2026-10-24. Issue: 007.

Create one dependency-free Rust CLI package with help/version and explicit rejection of unimplemented commands. Do not implement authority types (008), evidence enums (009) or a runtime (010) in bootstrap. CLI process tests validate exit/output behavior; they do not verify isolation.

Pin Rust 1.99.1, just 1.59.0, cargo-deny 0.20.2 and cargo-audit 0.22.2. Tool archives/registry downloads retain TLS and checksum validation; install with locked tool dependencies. CI runs the same scripts as local use. Future suites fail explicitly while absent instead of succeeding with zero tests. The backlog is maintained exclusively in GitHub Issues. Repository health checks do not require a local ticket registry or publication tooling; trusted product code stays Rust.

Choose Apache-2.0 for the open-source foundation. Commit Cargo.lock; block unreviewed dependency sources/licenses and audit advisories. An advisory scan has a database timestamp and is not a guarantee of vulnerability absence. Toolchain pins require periodic reviewed updates.
