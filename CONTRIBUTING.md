# Contributing to AzezDefender

Thank you for helping make Windows AI agent execution safe, fast, and zero-bloat!

## Development Prerequisites

- Windows 10 (1903+) or Windows 11
- Rust stable toolchain (`rustup`, `cargo`, `clippy`, `rustfmt`)

## Workspace Layout

- `crates/azez-core` — Kernel AppContainer, DACL transactional journal, CoW staging, Job Objects, Honeypot IDS, COM `.lnk`, and `HKCU` Registry integration.
- `crates/azez-firewall` — Network modes, temporary Windows Firewall rules, and `GetExtendedTcpTable` PID telemetry.
- `crates/azez-cli` — `azez.exe` CLI binary.
- `crates/azez-gui` — `azez-ui.exe` dark-mode `egui`/`eframe` desktop app.

## Before Opening a Pull Request

```powershell
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

All security-critical changes (DACL, AppContainer, Job Object, Firewall) must include unit or integration tests verifying clean rollback and isolation invariants.
