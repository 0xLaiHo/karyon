# Karyon

Rust 2024 single-binary Linux AI agent runtime (`crates/*`, `sdks/{rust,go,typescript,python}`).

- Run `bash scripts/ci_lint.sh` (Linux/WSL2) for Clippy (`-D warnings`), repo invariants, and LF/shell checks.
- Non-test crate code forbids `clippy::unwrap_used`.
- Linux kernel containment tests run on native ext4/XFS as root (never under `/mnt/c`).
