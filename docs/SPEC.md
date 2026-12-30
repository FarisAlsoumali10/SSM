# SSM v1 Specification (`controlplane`)

- **Author:** Faris Abdulrahman
- **Date:** 2026-12-25
- **Status:** Final

## 1. Overview & Scope

SSM v1 detects sustained post-update CPU regressions in **Shadow Mode**: it compares caller-supplied process telemetry against a frozen pre-update EWMA baseline and emits explainable `Decision` values without taking system actions.

- **In scope:** Platform-independent, synchronous, zero-dependency (`std` only) Rust library crate. Normalized total system CPU percentage (`0.0..=100.0`) only. Deterministic time via caller-injected `SystemTime`.
- **Non-goals:** OS APIs (Windows/Android), `DISM`, `ETW`, `EcoQoS`, `Job Objects`, IPC, storage/SQLite, UI, `async`, `Arc<Mutex<_>>`, `memory_mb`/`disk_io_bytes`, automatic remediation, and external crates. `Action::ThrottleTestProcess` is a decision label only; `is_test_owned` is an untrusted hint that future `dataplane` code must re-verify alongside `(pid, created_at_token)`.

## 2. Data Model & Configuration

- **Contexts & metrics:** `PowerContext { Ac, Battery }`, `ActivityContext { Idle, Active, Unknown }`, `MetricValue { Value(f64), Unsupported, Invalid }` (`usable_cpu()` returns `Some(v)` only when `v.is_finite() && (0.0..=100.0).contains(&v)`).
- **Inputs:** `ProcessSample { process_name, pid, created_at_token, is_test_owned, cpu }`, `TickBatch { tick_seq, timestamp, power, activity, samples }`, `UpdateEvent { event_id, update_id, timestamp }`.
- **Keys & stats (private to `engine.rs`):** `BaselineKey { process_name, power, activity }`, `InstanceKey { process_name, pid, created_at_token, power, activity }`, `BaselineStats { mean_cpu, variance_cpu, sample_count }`, `BreachTracker { consecutive_count, first_breach_at, last_breach_at }` (all `HashMap` keys are derived typed structs; no delimiter-joined keys).
- **Outputs:** `Action { None, ObserveOnly, AlertAndRecommend, ThrottleTestProcess }`, `SystemState { Steady, Probation }`, `DecisionReason` (`Copy` enum, zero hot-path `format!()`): `BatchOversized`, `InvalidProcessName`, `UnsupportedCpu`, `InvalidCpu`, `SteadyBaselineInitialized`, `SteadyBaselineUpdated`, `SteadyBaselineOutlierRejected`, `SteadyBaselineCapacityReached`, `InsufficientBaseline`, `WithinBaseline`, `TrackerCapacityReached`, `ObserveBreach { count: u32, threshold: u32 }`, `SustainedRegressionAlert`, `SustainedRegressionThrottleTest`. `Decision { timestamp, state, action, process_name, pid, created_at_token, related_updates, observed_cpu, baseline_cpu, threshold_cpu, first_breach_at, last_breach_at, breach_duration, dropped_updates, reason }` (`created_at_token` is `0` for `BatchOversized` and `InvalidProcessName`).
- **`related_updates` & `dropped_updates`:** Populated from active `Probation` state **only** on the 4 breach-related `Probation` decisions (`TrackerCapacityReached`, `ObserveBreach`, `SustainedRegressionAlert`, `SustainedRegressionThrottleTest`). Empty `Vec` and `0` on `Steady`, `BatchOversized`, `InvalidProcessName`, `UnsupportedCpu`, `InvalidCpu`, `InsufficientBaseline`, and `WithinBaseline`.
- **`EngineConfig` defaults & `try_new`:** `ControlPlaneEngine::try_new(config) -> Result<Self, ConfigError>` validates: `alpha` finite in `(0.0, 1.0]` (`0.2`), `min_warmup_samples >= 1` (`12`), `breach_threshold >= 1` (`3`), `probation_duration` (`48h`, experimental project policy), `min_probation_ticks >= 1` (`1000`), `max_tick_gap > 0` (`15s`), `max_tracked_events >= 1` (`1024`), `max_samples_per_tick >= 1` (`2048`), `max_baselines >= 1` (`4096`), `max_breach_trackers >= 1` (`4096`), `max_active_updates >= 1` (`64`), `max_string_len >= 1` (`256` bytes).
- **Text validation:** `is_valid_text(s, max_len, allow_empty)` checks `s.len() <= max_len`, no `char::is_control`, and `!s.trim().is_empty()` when `!allow_empty`. Normal executable names (spaces, dots, hyphens, underscores, Unicode) are allowed.
- **Typed event dedup:** `enum EventDedupKey { Explicit(String), Fallback { update_id: String, timestamp: SystemTime } }` stored in a bounded FIFO `ProcessedEvents` (`VecDeque` + `HashSet`, cap `max_tracked_events`). `event_id` and `update_id` are trimmed with `.trim()` before dedup and storage. Whitespace-only `event_id` falls back to `Fallback`; if both `event_id` and `update_id` are blank, fail closed. A valid non-blank `event_id` with a blank `update_id` is accepted and deduplicated by `Explicit(trimmed_event_id)`: it enters/resets `Probation` without appending to `updates` or incrementing `dropped_updates`.

## 3. State Machine & Algorithms

Internal state is a single data-carrying `enum Mode` so invalid combinations are unrepresentable:

- `Mode::Steady` — holds no frozen baselines, updates, ticks, dropped count, or breach trackers.
- `Mode::Probation { started_at, ticks, updates, dropped_updates, frozen, breach_trackers }`.

**EWMA & threshold:** First sample initializes `(mean_cpu = cpu, variance_cpu = 0.0, sample_count = 1)`. Subsequent updates compute `delta = cpu - mean`, `new_mean = mean + alpha * delta`, `new_var = (1.0 - alpha) * (var + alpha * delta * delta)`, applied only if finite and `new_var >= 0.0`. `upper_threshold(s) = s.mean_cpu + (3.0 * s.variance_cpu.max(0.0).sqrt()).max(5.0)`.

**`on_update_detected(&mut self, ev) -> bool`:**
1. Validate `event_id` and `update_id` (`allow_empty = true`). Fail closed (`false`) if invalid or both are blank after `.trim()`.
2. Trim `event_id` and `update_id`; deduplicate via `EventDedupKey` in `ProcessedEvents`; return `false` if already seen.
3. In `Steady`: transition to `Probation` with `started_at = ev.timestamp`, `ticks = 0`, `frozen = live_baselines.clone()`, `updates = [trimmed_update_id]` (empty `Vec` if blank), `dropped_updates = 0`.
4. In `Probation`: keep original `frozen`; if `trimmed_update_id` is non-blank and distinct, append if `updates.len() < max_active_updates`, else increment `dropped_updates` (saturating); set `started_at = started_at.max(ev.timestamp)` (backdated events cannot shorten probation); reset `ticks = 0`; clear `breach_trackers`.

**`evaluate_tick(&mut self, batch) -> Vec<Decision>`:**
1. If `batch.tick_seq <= prev_seq`, return empty `Vec`. Else set `last_tick_seq = Some(batch.tick_seq)`.
2. If `batch.samples.len() > max_samples_per_tick`, clear `breach_trackers` in `Probation`, leave `ticks`, `live_baselines`, and `last_tick_timestamp` unchanged, and return one `Decision` (`Action::None`, `DecisionReason::BatchOversized`, `created_at_token: 0`).
3. If `last_tick_timestamp` exists and elapsed fails (clock rollback) or exceeds `max_tick_gap`, clear `breach_trackers` in `Probation`. Set `last_tick_timestamp = Some(batch.timestamp)`.
4. For each `sample` in `batch.samples`:
   - Invalid `process_name`: emit `Action::None`, empty `process_name`, `DecisionReason::InvalidProcessName` (do not echo raw input or count as valid).
   - Duplicate `InstanceKey` within this tick: skip.
   - Unusable CPU: emit `Action::None` (`UnsupportedCpu` or `InvalidCpu`); do not count as valid (breaks active breach streak).
   - Valid CPU: mark `valid_instances`, increment `valid_samples_in_tick`.
     - `Steady`: update `live_baselines` (cap `max_baselines`, else `SteadyBaselineCapacityReached`; first sample `SteadyBaselineInitialized`; post-warmup outliers where `cpu > upper_threshold` rejected with `SteadyBaselineOutlierRejected`; otherwise `SteadyBaselineUpdated`).
     - `Probation`: missing/under-warmed `frozen` baseline -> `ObserveOnly` (`InsufficientBaseline`); `cpu <= threshold` -> remove tracker, emit `None` (`WithinBaseline`); `cpu > threshold` -> if new key and `breach_trackers.len() >= max_breach_trackers`, emit `ObserveOnly` (`TrackerCapacityReached`); else increment `BreachTracker` (saturating) and emit `ObserveOnly` (`ObserveBreach { count, threshold }`) below `breach_threshold` or `ThrottleTestProcess` (`SustainedRegressionThrottleTest`) / `AlertAndRecommend` (`SustainedRegressionAlert`) at/above it.
5. In `Probation`: `breach_trackers.retain(|k, _| valid_instances.contains(k))`; if `valid_samples_in_tick > 0`, `ticks = ticks.saturating_add(1)`; exit to `Steady` only when `elapsed >= probation_duration && ticks >= min_probation_ticks`. Forward NTP jumps cannot exit probation early; backward jumps clamp durations to `Duration::ZERO`.

## 4. SE 3221 Traceability (Proportional v1)

| Threat / Misuse | Req ID | Requirement | Test |
| --- | --- | --- | --- |
| Invalid config / divide-by-zero / zero caps | R1 | `try_new` rejects invalid alpha / zero limits (`EngineConfig`) | `try_new_rejects_invalid_config` |
| Baseline poisoning in `Steady` | R2 | Reject post-warmup outliers above `upper_threshold` | `steady_outlier_rejected` |
| Replayed / backdated / colliding `UpdateEvent` | R3 | Typed `EventDedupKey`, blank-both rejected, `started_at.max(ev.timestamp)` | `update_dedup_and_backdate_guard` |
| Second update overwriting frozen baseline | R4 | Keep original `frozen`, track both IDs, reset ticks/streaks | `second_update_keeps_frozen_baseline` |
| Replayed `tick_seq` or duplicate instance in tick | R5 | Drop `tick_seq <= prev` and duplicate `InstanceKey` | `seq_and_instance_dedup` |
| Unusable CPU (`NaN`/`Inf`/`<0`/`>100`/missing) | R6 | Emit `Action::None`, do not update baseline or keep streak | `unusable_cpu_breaks_streak` |
| PID reuse or context confusion | R7 | Track breaches by `InstanceKey`, baselines by `BaselineKey` | `instance_and_context_isolation` |
| Clock rollback, gap `> 15s`, missing sample, NTP jump | R8 | Clear streaks; require both elapsed time and `min_probation_ticks` | `gap_rollback_and_probation_exit` |
| Flood / unbounded maps / control-char injection | R9 | Enforce all caps fail-closed; reject invalid `process_name` without echoing raw input | `caps_and_input_validation` |
| Probation tick inflation | R10 | 200-sample batch counts as 1 probation tick; `valid_samples_in_tick == 0` does not bump `ticks` | `batch_counts_as_one_tick` |
| Unsafe / panic crash | R11 | `#![forbid(unsafe_code)]`; deny `unwrap`/`expect`/`panic` outside tests | `rustc + clippy` (`cargo clippy --all-targets -- -D warnings`) |
| Sustained regression escalation | R12 | 3-tick sustained breach escalates to `AlertAndRecommend` / `ThrottleTestProcess` with `breach_duration == 10s` | `sustained_breach_escalates` |

## 5. Detailed Implementation Plan

Only after EGM review approval of this spec, implement:

- [src/lib.rs](../src/lib.rs): `pub mod controlplane;` (1 line).
- [src/controlplane/mod.rs](../src/controlplane/mod.rs): `#![forbid(unsafe_code)]`, `mod engine;`, explicit public re-exports (no unused getters or types), and `#[cfg(test)] #[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] mod engine_tests;`.
- [src/controlplane/engine.rs](../src/controlplane/engine.rs): single file, `669` lines under `cargo fmt` (`340` lines types/config/helpers + `329` lines `impl ControlPlaneEngine`), zero hot-path `format!()`, single `Decision` builder helper, and `try_new` validation.
- [src/controlplane/engine_tests.rs](../src/controlplane/engine_tests.rs): covers R1–R10 and R12 (sustained 3-tick `AlertAndRecommend` / `ThrottleTestProcess` escalation with `breach_duration == 10s`).
- Verify with `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`.

*Drafted with EGM*
