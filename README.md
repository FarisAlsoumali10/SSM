# SSM (Smart System Manager)

SSM detects sustained post-update CPU regressions by comparing process CPU
usage against a frozen pre-update baseline and emitting explainable Shadow Mode
decisions (no remediation).

See [docs/SPEC.md](docs/SPEC.md) for the v1 specification and SE 3221
traceability table.

## Verification

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
