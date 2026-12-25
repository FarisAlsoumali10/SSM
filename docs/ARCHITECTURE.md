# SSM Architecture (Phase 1: `controlplane`)

## Overview

Phase 1 implements a deterministic, platform-independent control plane in
Shadow Mode. Callers supply timestamps, OS update events, and process telemetry
batches; the engine tracks per-context EWMA CPU baselines and emits explainable
`Decision` records without executing any remediation.

Target platforms for later phases: Windows first, then potentially Android.

## Metric Contract

- CPU values use **normalized total system CPU percentage** in `0.0..=100.0`.
- `MetricValue::usable_cpu` returns `Some(v)` only when
  `v.is_finite() && (0.0..=100.0).contains(&v)`.
- `memory_mb` and `disk_io_bytes` are reserved for future versions and are not
  evaluated in v1.
- `is_test_owned` is an informational hint only; any future `dataplane` must
  independently verify ownership before acting.
- `Action::ThrottleTestProcess` is strictly a decision label in Phase 1.

## State Machine

Internal state uses a data-carrying `Mode` enum so invalid combinations are
unrepresentable:

- `Mode::Steady`: No frozen baselines, no update list, no probation tick
  counter, and no breach trackers can exist.
- `Mode::Probation { started_at, ticks, updates, frozen, breach_trackers }`:
  Entered when a new (non-duplicate) `UpdateEvent` is recorded.

Public snapshots expose `SystemState::Steady` and `SystemState::Probation`.

### Defaults

- `alpha`: `0.2` (EWMA smoothing factor)
- `min_warmup_samples`: `12` (1 minute at a 5-second interval)
- `breach_threshold`: `3` (consecutive breaching ticks)
- `probation_duration`: `48 hours` (experimental project policy, not a Microsoft
  policy or guideline)
- `min_probation_ticks`: `1000` (active valid collection cycles required in
  addition to elapsed wall-clock time)
- `max_tick_gap`: `15 seconds` (gaps longer than this, or backward clock jumps,
  reset `breach_trackers`)
- `max_tracked_events`: `1024` (bounded FIFO `VecDeque` + `HashSet` for
  `processed_events`)

## EWMA Baseline & Threshold

- Initial sample sets `mean_cpu = cpu`, `variance_cpu = 0.0`,
  `sample_count = 1`.
- Subsequent updates use:
  - `delta = cpu - stats.mean_cpu`
  - `new_mean = stats.mean_cpu + alpha * delta`
  - `new_variance = (1.0 - alpha) * (stats.variance_cpu + alpha * delta * delta)`
- Non-finite results and negative variances are rejected and never written to
  `BaselineStats`.
- Upper threshold:
  - `std_dev = stats.variance_cpu.max(0.0).sqrt()`
  - `upper_threshold(stats) = stats.mean_cpu + (3.0 * std_dev).max(5.0)`

## Event Handling & Tick Evaluation

### `on_update_detected`

1. Deduplicate by `event_id` in the bounded `processed_events` store. When
   `event_id` is empty, derive a deterministic fallback key from `update_id` and
   the event's Unix timestamp. Return `false` if already seen.
2. In `Mode::Steady`: transition to `Mode::Probation`, clone `live_baselines`
   into `frozen`, record `update_id` (if non-empty), set `ticks = 0`,
   `started_at = ev.timestamp`, and clear `breach_trackers`.
3. In `Mode::Probation`: keep the original `frozen` baselines from the first
   update, append `update_id` if non-empty and not already present, reset
   `ticks = 0`, update `started_at = ev.timestamp`, and clear `breach_trackers`.
4. Return `true`.

### `evaluate_tick`

1. Ignore duplicate or out-of-order batches where `batch.tick_seq <= prev`.
   Otherwise record `last_tick_seq = Some(batch.tick_seq)`.
2. Check gap/rollback against `last_tick_timestamp`: if clock moved backward or
   elapsed time exceeds `max_tick_gap`, clear `breach_trackers` in `Probation`.
   Update `last_tick_timestamp = Some(batch.timestamp)`.
3. Track `seen_instances` and `valid_instances` for this tick:
   - Duplicate `InstanceKey` entries within the same batch are skipped.
   - Unusable CPU values (`Unsupported`, `Invalid`, non-finite, or outside
     `0.0..=100.0`) emit `Action::None` with a distinguishing reason and do not
     count as valid (breaking any active breach streak for that instance).
   - Valid CPU values increment `valid_samples_in_tick` and are added to
     `valid_instances`.
   - In `Mode::Steady`, update `live_baselines`, rejecting samples when
     `sample_count >= min_warmup_samples && cpu > upper_threshold(*stats)`.
   - In `Mode::Probation`:
     - Missing `frozen` baseline or `sample_count < min_warmup_samples` emits
       `Action::ObserveOnly`.
     - `cpu <= upper_threshold(baseline)` clears the instance's breach tracker
       and emits `Action::None`.
     - `cpu > upper_threshold(baseline)` increments the instance's
       `BreachTracker` and emits `Action::ObserveOnly` until
       `consecutive_count >= breach_threshold`, then emits
       `Action::ThrottleTestProcess` (if `is_test_owned`) or
       `Action::AlertAndRecommend` with full context.
4. In `Mode::Probation`, after iterating samples:
   - `breach_trackers.retain(|k, _| valid_instances.contains(k))` so missing or
     invalid instances reset their streak.
   - Increment `ticks` by **1** (never by sample count) when
     `valid_samples_in_tick > 0`.
   - Exit to `Mode::Steady` only when both
     `elapsed >= probation_duration` and `ticks >= min_probation_ticks`.

## Time Model

`SystemTime` is used for persistence compatibility and deterministic testing
(timestamps are always injected by callers; `controlplane` never reads the
system clock). Forward NTP jumps cannot prematurely exit `Probation` because
`ticks >= min_probation_ticks` is also required. Backward clock jumps reset
`breach_trackers` and clamp durations to `Duration::ZERO`.
