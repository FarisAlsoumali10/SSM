# SSM (Smart System Manager)

SSM detects sustained post-update CPU regressions by comparing current process
behavior against a frozen pre-update baseline and emitting explainable
decisions (**Shadow Mode**).

## Phase 1 Scope

Phase 1 implements only the platform-independent `controlplane` crate in pure,
zero-dependency Rust (`std` only):

- No Windows APIs, `DISM`, service control, `ETW`, `EcoQoS`, `Job Objects`,
  `Named Pipes`, `SQLite`, or UI code.
- No automatic remediation. `Action::ThrottleTestProcess` is only a decision
  label in Phase 1.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/RULES.md](docs/RULES.md), and [docs/SECURITY.md](docs/SECURITY.md) for
the architecture, coding rules, and SE 3221-aligned security standard.

## Verification Commands

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
