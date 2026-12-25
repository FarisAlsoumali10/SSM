# SSM Coding, Safety, KISS & Scope Rules

## Scope Boundaries (Phase 1)

- Phase 1 is strictly platform-independent (`src/controlplane/` only).
- Do not add Windows APIs, `DISM`, service control, `ETW`, `EcoQoS`,
  `Job Objects`, `Named Pipes`, `SQLite`, or UI code.
- Do not add external dependencies (`std` only).
- Do not perform automatic remediation (killing/throttling processes, stopping
  services, uninstalling updates). `Action::ThrottleTestProcess` is only a
  decision label in Phase 1.

## Memory & Runtime Safety

- `unsafe_code = "deny"` in `Cargo.toml` and `#![forbid(unsafe_code)]` in
  `src/controlplane/mod.rs`.
- `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::panic` are denied
  in `Cargo.toml`.
- Production code must use `Option`, `Result`, `?`, and `let ... else` rather
  than panicking.
- `#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` is allowed
  only inside `#[cfg(test)] mod tests`.
- Guard floating-point baseline updates so non-finite values are never stored.
- Use `saturating_add` for tick and sample counters.
- Use `duration_since(...).unwrap_or(Duration::ZERO)` for wall-clock deltas so
  clock rollbacks never panic.

## State & Type Modeling

- Make invalid states unrepresentable using data-carrying `enum` types (no
  parallel boolean flags or mode-specific fields stored side by side).
- Use derived typed structs for `HashMap` / `HashSet` keys
  (`#[derive(Debug, Clone, PartialEq, Eq, Hash)]`); do not concatenate strings
  with delimiters.

## KISS

- No `async`/`tokio`, no `Arc<Mutex<...>>`, no complex lifetimes (`'a`), no
  speculative traits or `Box<dyn ...>`.
- Prefer owned `String` for process/event IDs, `Copy` for small enums/stats,
  `HashMap::entry`, `HashMap::retain`, and early returns (`let ... else`).
- Keep functions small, clear, and readable.

## Determinism

- Never read the system clock directly inside `controlplane`. Pass all
  timestamps via `UpdateEvent` and `TickBatch`.

## Security Standard

See [SECURITY.md](SECURITY.md) for the SE 3221-aligned security standard,
Phase 1 traceability matrix, known gaps, and phase gate checklist.
