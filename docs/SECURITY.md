# SSM Security Standard (Aligned to SE 3221)

SSM follows SE 3221 (*Software Security Engineering*) as its engineering and
security standard, sized proportionally to each phase's risk.

## 1. Program & Frameworks (Lectures 01–02)

- **Prescriptive baseline:** NIST SP 800-218 (SSDF) — organize practices around
  preparing, protecting, producing well-secured software, and responding to
  vulnerabilities.
- **Maturity tracking:** OWASP SAMM self-assessment (use BSIMM only as an
  industry benchmark, never as a checklist).
- **Local/regulatory check:** Document applicability before each phase:
  - **PDPL / SDAIA:** Applicable if any personal data or user-identifying paths
    are stored or transmitted.
  - **NCA ECC:** Applicable only if deployed in government or critical-sector
    environments.
- **Rhythm:** Agile iterative phases with DevSecOps automation on every push
  and explicit human release gates before enabling any system-modifying
  capability.
- **Honest metrics:** Measure simulation false-positive rate, missed
  regressions, recovery from corrupt state, and agent resource overhead — never
  optimize for raw alert counts.
- **Lifecycle end:** Document safe decommissioning (clean removal of state
  files, logs, and future service registrations) before installing as a
  background service.

## 2. Requirements, Data Classification & Architecture (Lectures 03–04)

- Maintain **use cases**, **misuse cases**, and **testable security
  requirements** (no vague statements like "must be secure").
- Maintain a **traceability matrix**:
  `Threat/Misuse Case -> Requirement ID -> Verification Test`. No orphan
  requirements; no unmet threats.
- Classify all stored data (process names, PIDs, update IDs, timestamps, file
  paths).
- Apply the 5-step architecture review before adding any new subsystem:
  `Business Context -> Trust Boundaries -> Architecture Style -> Place Controls -> Design Review`.
- Treat every crossing between OS APIs, `dataplane`, `controlplane`, disk
  `storage`, and future IPC/UI as a **trust boundary**.

## 3. Interfaces, State & Secure Coding (Lectures 05, 07–08)

- **Interface contracts:** Every boundary must define identity, permission,
  allowed format, safe error handling, and rate/size limits.
- **Distrust boundary input:** Treat OS outputs, update history entries, and
  persisted state files on disk as hostile input.
  - Validate with **allow-lists** (never block-lists).
  - **Canonicalize before validating** any file path (prevent path traversal /
    symlink escapes).
- **Keep data and code separate:** Use parameterized queries if SQLite is
  introduced; never assemble shell commands from untrusted strings.
- **Bounds & fail-closed:** Enforce strict caps on file sizes, batch sizes,
  queue lengths, and log growth. Fail closed on malformed/corrupt input and
  avoid leaking sensitive details in error messages or logs.
- **TOCTOU & state integrity:** Use atomic writes (write temp file + fsync/flush
  + rename) for state snapshots. Before any future process action, independently
  re-verify process identity (`PID` + creation token) and ownership — never
  trust a boolean flag like `is_test_owned` alone.
- **Crypto & secrets:** Never invent custom crypto; use vetted libraries with
  safe defaults matched to the job (encryption, hashing, signatures, MACs). Keep
  secrets out of source control.
- **Access control & isolation:** Deny by default, restrict OS permissions on
  state/log files, check authorization on every sensitive action, and keep
  `controlplane`/UI unprivileged.

## 4. Build Pipeline & Supply Chain (Lectures 09 & 12)

- Keep `src/controlplane` `#![forbid(unsafe_code)]` and zero-dependency
  (`std` only).
- **Every PR / push gate:**
  - `cargo fmt --check`
  - `cargo clippy --all-targets -- -D warnings`
  - `cargo test`
  - Manual security review checklist before merging.
- **Triggered when the first external crate is added (Phase 2+):**
  - Dependency vulnerability scanning (**SCA**) on every CI run.
  - **License allow-list** check to avoid incompatible copyleft/terms mixing.
  - **SBOM** generation (minimum elements tracked for rapid CVE impact checks).
  - Static analysis (**SAST**) tuned to Rust.
- **Before releasing binaries externally:**
  - Build provenance, artifact signing, and update integrity checks
    (SLSA / Sigstore / TUF principles).

## Phase Gate Checklist (Required Before Merging Any New Phase)

1. Are new threats/misuse cases and testable requirements added to the
   traceability matrix?
2. Are all new trust boundaries, size limits, and failure modes documented and
   unit-tested?
3. Are any new dependencies justified, license-checked, audited (SCA), and
   captured in the SBOM?
4. Do `fmt`, `clippy -D warnings`, and `test` pass with no weakened lint rules?

---

## Phase 1 Assessment (`controlplane`, Shadow Mode)

### Regulatory & Decommissioning Applicability

- **PDPL / SDAIA:** Not triggered in Phase 1 — the crate is an in-memory,
  platform-independent library with zero disk storage, zero network I/O, and no
  file paths, usernames, or host identifiers. Re-assess before Phase 2 adds OS
  collection or persistence.
- **NCA ECC:** Not triggered in Phase 1 (development library only; no
  government or critical-sector deployment). Re-assess before target-environment
  deployment.
- **Decommissioning:** Not applicable in Phase 1 because no files, logs, or
  services are installed. Safe removal procedures must be documented before any
  background service installation.

### 5-Step Architecture Review (Phase 1)

1. **Business Context:** Detect sustained post-update CPU regressions against a
   frozen pre-update baseline and emit explainable Shadow Mode decisions with no
   automatic remediation.
2. **Trust Boundaries:** Caller-provided `UpdateEvent` and `TickBatch` inputs
   entering `ControlPlaneEngine` (`src/controlplane/engine.rs`). No OS, disk,
   network, or IPC boundaries exist yet.
3. **Architecture Style:** Pure, synchronous, zero-dependency Rust library with
   explicit data-carrying `enum` state (`Mode::Steady` / `Mode::Probation`) and
   injected timestamps for deterministic testing.
4. **Place Controls:** `#![forbid(unsafe_code)]`, denied `unwrap`/`expect`/`panic`
   in production code, CPU range/finiteness allow-check (`0.0..=100.0`), EWMA
   finiteness guard, `tick_seq` dedup, bounded FIFO `processed_events` (`1024`),
   `saturating_add` counters, rollback-safe `duration_since`, context-scoped
   typed `HashMap` keys, instance identity (`pid` + `created_at_token`), and
   shadow-only `Action` labels.
5. **Design Review:** All 10 Phase 1 behavioral tests pass with zero warnings.
   Remaining hardening items for the Phase 2 boundary are listed under
   **Phase 1 Known Gaps** below.

### Data Classification (Phase 1, In-Memory Only)

| Data Field | Classification | Personal Data? | Notes |
| --- | --- | --- | --- |
| `process_name` | Internal / Operational | Potentially indirect (if future collector uses full paths or user-named binaries) | Keep to basename in future collectors; re-check PDPL in Phase 2 |
| `pid`, `created_at_token` | Internal / Operational | No | Used to distinguish process instances against PID reuse |
| `event_id`, `update_id` | Internal / Operational | No | Deduplication and correlation IDs |
| `timestamp` (`SystemTime`) | Internal / Operational | No | Injected by caller; never read from system clock inside `controlplane` |
| `cpu`, `memory_mb`, `disk_io_bytes` | Internal / Operational | No | `memory_mb` and `disk_io_bytes` reserved, not evaluated in v1 |
| `file_path` (future phases) | Internal / Potentially Sensitive | Yes (if under user profile directories) | Must canonicalize before validation; avoid storing raw user paths |

### Phase 1 Use Cases & Misuse Cases

- **UC-1:** Build a stable per-context EWMA CPU baseline during steady-state
  operation without false alerts.
- **UC-2:** Freeze pre-update baselines on update detection and emit explainable
  decisions for sustained post-update CPU regressions.
- **UC-3:** Track multiple overlapping updates without losing the original
  pre-update baseline.
- **MC-1 (Baseline poisoning):** Outlier CPU spikes during `Steady` mode shift
  the live baseline upward to hide future regressions.
- **MC-2 (Alert suppression / timer reset via replay):** Replayed `UpdateEvent`
  resets probation ticks and breach streaks indefinitely.
- **MC-3 (Double-counting / replay via telemetry):** Replayed `tick_seq` or
  duplicate `InstanceKey` within a single batch artificially accelerates
  breaches or baseline counts.
- **MC-4 (Memory exhaustion via event flood):** Unbounded distinct `event_id`
  values grow `processed_events` without limit.
- **MC-5 (NaN / Inf / out-of-range metric injection):** Non-finite or invalid
  CPU values corrupt EWMA stats, trigger panics, or sustain false breaches.
- **MC-6 (PID reuse / cross-instance confusion):** Short-lived processes sharing
  `process_name` or recycled `pid` merge breach streaks across instances.
- **MC-7 (Context confusion):** High CPU under `Battery + Active` is falsely
  flagged against an `Ac + Idle` baseline.
- **MC-8 (Clock skew / gap abuse):** Forward NTP jumps exit probation early;
  backward jumps panic or keep stale streaks alive; large gaps keep stale
  streaks alive.
- **MC-9 (Memory safety / DoS panic):** Unsafe code or `unwrap`/`expect`/`panic`
  crashes the control plane on unexpected inputs.
- **MC-10 (Probation inflation):** A single tick with 200 processes advances
  `probation_ticks` by 200 to exit probation prematurely.

### Phase 1 Traceability Matrix

| Threat / Misuse Case | Req ID | Testable Requirement | Verification Test / Control |
| --- | --- | --- | --- |
| MC-1 | REQ-CP-01 | Reject `Steady` samples where `sample_count >= min_warmup_samples && cpu > upper_threshold` | `steady_outlier_does_not_poison_live_baseline`, `warmup_builds_stable_baseline_without_alerts` |
| MC-2 | REQ-CP-02 | Duplicate `event_id` returns `false` and leaves `ticks`, `started_at`, and `breach_trackers` unchanged | `duplicate_event_id_is_ignored_without_resetting_probation` |
| MC-2 / UC-3 | REQ-CP-03 | Subsequent distinct update during `Probation` keeps original `frozen` baseline, records both `update_id`s, and resets `ticks` and `breach_trackers` | `second_update_keeps_frozen_baseline_and_resets_ticks_and_trackers` |
| MC-3 | REQ-CP-04 | Ignore ticks where `tick_seq <= last_tick_seq`; skip duplicate `InstanceKey` inside a single batch | `edge_cases_dedup_seq_unusable_cpu_and_bounded_events` |
| MC-4 | REQ-CP-05 | Bound `processed_events` FIFO store at `max_tracked_events` (`1024`) | `edge_cases_dedup_seq_unusable_cpu_and_bounded_events` |
| MC-5 | REQ-CP-06 | Accept CPU only when `v.is_finite() && (0.0..=100.0).contains(&v)`; unusable values emit `Action::None` and reset breach streaks | `edge_cases_dedup_seq_unusable_cpu_and_bounded_events`, `gap_rollback_missing_invalid_reset_streak_and_time_alone_does_not_exit` |
| MC-6 | REQ-CP-07 | Track breaches by `(process_name, pid, created_at_token, power, activity)`; require `breach_threshold` consecutive ticks on the same instance | `breaches_do_not_cross_distinct_process_instances`, `sustained_breach_escalates_on_third_tick_with_exact_duration` |
| MC-7 | REQ-CP-08 | Scope baselines by `(process_name, power, activity)`; missing or under-warmed context emits `Action::ObserveOnly` | `context_isolation_does_not_compare_ac_idle_with_battery_active` |
| MC-8 | REQ-CP-09 | Gaps `> max_tick_gap`, backward clock jumps, and missing samples clear affected `breach_trackers`; exiting `Probation` requires both `probation_duration` and `min_probation_ticks` | `gap_rollback_missing_invalid_reset_streak_and_time_alone_does_not_exit` |
| MC-9 | REQ-CP-10 | Forbid `unsafe` and deny `unwrap_used`, `expect_used`, `panic` in production code | `Cargo.toml` lints, `#![forbid(unsafe_code)]` in `src/controlplane/mod.rs`, `cargo clippy --all-targets -- -D warnings` |
| MC-10 | REQ-CP-11 | Increment `probation_ticks` by at most `1` per tick regardless of sample count | `batch_of_200_processes_counts_as_one_probation_tick` |

### Phase 1 Known Gaps (To Track Before / In Phase 2)

- **Boundary caps not yet enforced on all collections:** `TickBatch.samples`,
  `live_baselines`, `frozen`, `breach_trackers`, `updates`, and string field
  lengths (`process_name`, `event_id`, `update_id`) do not yet have explicit
  max-size caps or allow-list character validation.
- **Fallback dedup key delimiter:** `event_dedup_key` formats
  `"fallback:{update_id}:+{nanos}"` when `event_id` is empty. Replace with a
  typed enum key or length-prefixed encoding before accepting untrusted external
  event sources.
- **No CI workflow yet:** Add automated push/PR gates (`cargo fmt --check`,
  `cargo clippy --all-targets -- -D warnings`, `cargo test`) before Phase 2.
- **No external crates yet:** SCA, license allow-list, SBOM, and Rust SAST are
  deferred until Phase 2 introduces the first external dependency.
