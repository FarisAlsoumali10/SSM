use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_ALPHA: f64 = 0.2;
const DEFAULT_MIN_WARMUP_SAMPLES: usize = 12;
const DEFAULT_BREACH_THRESHOLD: usize = 3;
const DEFAULT_PROBATION_SECS: u64 = 48 * 60 * 60;
const DEFAULT_MIN_PROBATION_TICKS: usize = 1000;
const DEFAULT_MAX_TICK_GAP_SECS: u64 = 15;
const DEFAULT_MAX_TRACKED_EVENTS: usize = 1024;
const MIN_THRESHOLD_MARGIN_PCT: f64 = 5.0;
const STD_DEV_MULTIPLIER: f64 = 3.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PowerContext {
    Ac,
    Battery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActivityContext {
    Idle,
    Active,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MetricValue {
    Value(f64),
    Unsupported,
    Invalid,
}

impl MetricValue {
    /// Returns `Some(cpu)` only for finite normalized total-system CPU values in `0.0..=100.0`.
    pub fn usable_cpu(self) -> Option<f64> {
        match self {
            Self::Value(v) if v.is_finite() && (0.0..=100.0).contains(&v) => Some(v),
            Self::Value(_) | Self::Unsupported | Self::Invalid => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProcessSample {
    pub process_name: String,
    pub pid: u32,
    pub created_at_token: u64,
    pub is_test_owned: bool,
    pub cpu: MetricValue,
    pub memory_mb: MetricValue,
    pub disk_io_bytes: MetricValue,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TickBatch {
    pub tick_seq: u64,
    pub timestamp: SystemTime,
    pub power: PowerContext,
    pub activity: ActivityContext,
    pub samples: Vec<ProcessSample>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateEvent {
    pub event_id: String,
    pub update_id: String,
    pub timestamp: SystemTime,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BaselineStats {
    pub mean_cpu: f64,
    pub variance_cpu: f64,
    pub sample_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BaselineKey {
    pub process_name: String,
    pub power: PowerContext,
    pub activity: ActivityContext,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InstanceKey {
    pub process_name: String,
    pub pid: u32,
    pub created_at_token: u64,
    pub power: PowerContext,
    pub activity: ActivityContext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreachTracker {
    pub consecutive_count: usize,
    pub first_breach_at: SystemTime,
    pub last_breach_at: SystemTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    None,
    ObserveOnly,
    AlertAndRecommend,
    ThrottleTestProcess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemState {
    Steady,
    Probation,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub timestamp: SystemTime,
    pub state: SystemState,
    pub action: Action,
    pub process_name: String,
    pub pid: u32,
    pub related_updates: Vec<String>,
    pub observed_cpu: Option<f64>,
    pub baseline_cpu: Option<f64>,
    pub first_breach_at: Option<SystemTime>,
    pub last_breach_at: Option<SystemTime>,
    pub breach_duration: Option<Duration>,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EngineConfig {
    pub alpha: f64,
    pub min_warmup_samples: usize,
    pub breach_threshold: usize,
    pub probation_duration: Duration,
    pub min_probation_ticks: usize,
    pub max_tick_gap: Duration,
    pub max_tracked_events: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            alpha: DEFAULT_ALPHA,
            min_warmup_samples: DEFAULT_MIN_WARMUP_SAMPLES,
            breach_threshold: DEFAULT_BREACH_THRESHOLD,
            probation_duration: Duration::from_secs(DEFAULT_PROBATION_SECS),
            min_probation_ticks: DEFAULT_MIN_PROBATION_TICKS,
            max_tick_gap: Duration::from_secs(DEFAULT_MAX_TICK_GAP_SECS),
            max_tracked_events: DEFAULT_MAX_TRACKED_EVENTS,
        }
    }
}

#[derive(Debug)]
enum Mode {
    Steady,
    Probation {
        started_at: SystemTime,
        ticks: usize,
        updates: Vec<String>,
        frozen: HashMap<BaselineKey, BaselineStats>,
        breach_trackers: HashMap<InstanceKey, BreachTracker>,
    },
}

#[derive(Debug)]
struct ProcessedEvents {
    max_events: usize,
    order: VecDeque<String>,
    seen: HashSet<String>,
}

impl ProcessedEvents {
    fn new(max_events: usize) -> Self {
        Self {
            max_events,
            order: VecDeque::new(),
            seen: HashSet::new(),
        }
    }

    fn insert(&mut self, key: String) -> bool {
        if self.max_events == 0 {
            return true;
        }
        if self.seen.contains(&key) {
            return false;
        }
        while self.order.len() >= self.max_events {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.seen.remove(&oldest);
        }
        self.seen.insert(key.clone());
        self.order.push_back(key);
        true
    }

    fn len(&self) -> usize {
        self.seen.len()
    }
}

/// Computes the EWMA upper CPU threshold for a baseline snapshot.
pub fn upper_threshold(stats: BaselineStats) -> f64 {
    let std_dev = stats.variance_cpu.max(0.0).sqrt();
    stats.mean_cpu + (STD_DEV_MULTIPLIER * std_dev).max(MIN_THRESHOLD_MARGIN_PCT)
}

#[derive(Debug)]
pub struct ControlPlaneEngine {
    config: EngineConfig,
    mode: Mode,
    live_baselines: HashMap<BaselineKey, BaselineStats>,
    processed_events: ProcessedEvents,
    last_tick_seq: Option<u64>,
    last_tick_timestamp: Option<SystemTime>,
}

impl Default for ControlPlaneEngine {
    fn default() -> Self {
        Self::new(EngineConfig::default())
    }
}

impl ControlPlaneEngine {
    pub fn new(config: EngineConfig) -> Self {
        let max_events = config.max_tracked_events;
        Self {
            config,
            mode: Mode::Steady,
            live_baselines: HashMap::new(),
            processed_events: ProcessedEvents::new(max_events),
            last_tick_seq: None,
            last_tick_timestamp: None,
        }
    }

    pub fn state(&self) -> SystemState {
        match self.mode {
            Mode::Steady => SystemState::Steady,
            Mode::Probation { .. } => SystemState::Probation,
        }
    }

    pub fn baseline(&self, key: &BaselineKey) -> Option<BaselineStats> {
        self.live_baselines.get(key).copied()
    }

    pub fn frozen_baseline(&self, key: &BaselineKey) -> Option<BaselineStats> {
        match &self.mode {
            Mode::Steady => None,
            Mode::Probation { frozen, .. } => frozen.get(key).copied(),
        }
    }

    pub fn probation_ticks(&self) -> Option<usize> {
        match &self.mode {
            Mode::Steady => None,
            Mode::Probation { ticks, .. } => Some(*ticks),
        }
    }

    pub fn related_updates(&self) -> &[String] {
        match &self.mode {
            Mode::Steady => &[],
            Mode::Probation { updates, .. } => updates.as_slice(),
        }
    }

    pub fn tracked_events_len(&self) -> usize {
        self.processed_events.len()
    }

    pub fn on_update_detected(&mut self, ev: UpdateEvent) -> bool {
        let dedup_key = event_dedup_key(&ev);
        if !self.processed_events.insert(dedup_key) {
            return false;
        }

        match &mut self.mode {
            Mode::Steady => {
                let mut updates = Vec::new();
                if !ev.update_id.is_empty() {
                    updates.push(ev.update_id);
                }
                self.mode = Mode::Probation {
                    started_at: ev.timestamp,
                    ticks: 0,
                    updates,
                    frozen: self.live_baselines.clone(),
                    breach_trackers: HashMap::new(),
                };
            }
            Mode::Probation {
                started_at,
                ticks,
                updates,
                breach_trackers,
                ..
            } => {
                if !ev.update_id.is_empty() && !updates.contains(&ev.update_id) {
                    updates.push(ev.update_id);
                }
                *ticks = 0;
                *started_at = ev.timestamp;
                breach_trackers.clear();
            }
        }

        true
    }

    pub fn evaluate_tick(&mut self, batch: TickBatch) -> Vec<Decision> {
        if let Some(prev_seq) = self.last_tick_seq {
            if batch.tick_seq <= prev_seq {
                return Vec::new();
            }
        }
        self.last_tick_seq = Some(batch.tick_seq);

        if let Some(prev_ts) = self.last_tick_timestamp {
            let should_reset_streaks = match batch.timestamp.duration_since(prev_ts) {
                Ok(elapsed) => elapsed > self.config.max_tick_gap,
                Err(_) => true,
            };
            if should_reset_streaks {
                if let Mode::Probation {
                    breach_trackers, ..
                } = &mut self.mode
                {
                    breach_trackers.clear();
                }
            }
        }
        self.last_tick_timestamp = Some(batch.timestamp);

        let state = self.state();
        let mut seen_instances: HashSet<InstanceKey> = HashSet::new();
        let mut valid_instances: HashSet<InstanceKey> = HashSet::new();
        let mut valid_samples_in_tick: usize = 0;
        let mut decisions: Vec<Decision> = Vec::with_capacity(batch.samples.len());

        for sample in batch.samples {
            let inst_key = InstanceKey {
                process_name: sample.process_name.clone(),
                pid: sample.pid,
                created_at_token: sample.created_at_token,
                power: batch.power,
                activity: batch.activity,
            };
            if !seen_instances.insert(inst_key.clone()) {
                continue;
            }

            let Some(cpu) = sample.cpu.usable_cpu() else {
                decisions.push(Decision {
                    timestamp: batch.timestamp,
                    state,
                    action: Action::None,
                    process_name: sample.process_name,
                    pid: sample.pid,
                    related_updates: Vec::new(),
                    observed_cpu: None,
                    baseline_cpu: None,
                    first_breach_at: None,
                    last_breach_at: None,
                    breach_duration: None,
                    reason: unusable_cpu_reason(sample.cpu),
                });
                continue;
            };

            valid_samples_in_tick = valid_samples_in_tick.saturating_add(1);
            valid_instances.insert(inst_key.clone());

            let baseline_key = BaselineKey {
                process_name: sample.process_name.clone(),
                power: batch.power,
                activity: batch.activity,
            };

            let decision = match &mut self.mode {
                Mode::Steady => {
                    let (baseline_cpu, reason) = update_steady_baseline(
                        &mut self.live_baselines,
                        baseline_key,
                        cpu,
                        &self.config,
                    );
                    Decision {
                        timestamp: batch.timestamp,
                        state: SystemState::Steady,
                        action: Action::None,
                        process_name: sample.process_name,
                        pid: sample.pid,
                        related_updates: Vec::new(),
                        observed_cpu: Some(cpu),
                        baseline_cpu,
                        first_breach_at: None,
                        last_breach_at: None,
                        breach_duration: None,
                        reason,
                    }
                }
                Mode::Probation {
                    updates,
                    frozen,
                    breach_trackers,
                    ..
                } => match frozen.get(&baseline_key).copied() {
                    Some(baseline) if baseline.sample_count >= self.config.min_warmup_samples => {
                        let threshold = upper_threshold(baseline);
                        if cpu <= threshold {
                            breach_trackers.remove(&inst_key);
                            Decision {
                                timestamp: batch.timestamp,
                                state: SystemState::Probation,
                                action: Action::None,
                                process_name: sample.process_name,
                                pid: sample.pid,
                                related_updates: Vec::new(),
                                observed_cpu: Some(cpu),
                                baseline_cpu: Some(baseline.mean_cpu),
                                first_breach_at: None,
                                last_breach_at: None,
                                breach_duration: None,
                                reason: format!(
                                    "CPU within frozen baseline threshold: observed {cpu:.2}% <= {threshold:.2}% (baseline {:.2}%)",
                                    baseline.mean_cpu
                                ),
                            }
                        } else {
                            let (count, first_at, last_at, duration) =
                                record_breach(breach_trackers, inst_key, batch.timestamp);
                            let action = if count < self.config.breach_threshold {
                                Action::ObserveOnly
                            } else if sample.is_test_owned {
                                Action::ThrottleTestProcess
                            } else {
                                Action::AlertAndRecommend
                            };
                            let reason = format!(
                                "CPU breach {count}/{}: observed {cpu:.2}% > threshold {threshold:.2}% (baseline {:.2}%, duration {}s)",
                                self.config.breach_threshold,
                                baseline.mean_cpu,
                                duration.as_secs()
                            );
                            Decision {
                                timestamp: batch.timestamp,
                                state: SystemState::Probation,
                                action,
                                process_name: sample.process_name,
                                pid: sample.pid,
                                related_updates: updates.clone(),
                                observed_cpu: Some(cpu),
                                baseline_cpu: Some(baseline.mean_cpu),
                                first_breach_at: Some(first_at),
                                last_breach_at: Some(last_at),
                                breach_duration: Some(duration),
                                reason,
                            }
                        }
                    }
                    maybe_baseline => Decision {
                        timestamp: batch.timestamp,
                        state: SystemState::Probation,
                        action: Action::ObserveOnly,
                        process_name: sample.process_name,
                        pid: sample.pid,
                        related_updates: updates.clone(),
                        observed_cpu: Some(cpu),
                        baseline_cpu: maybe_baseline.map(|b| b.mean_cpu),
                        first_breach_at: None,
                        last_breach_at: None,
                        breach_duration: None,
                        reason: "insufficient matching baseline".to_string(),
                    },
                },
            };

            decisions.push(decision);
        }

        let should_exit_probation = match &mut self.mode {
            Mode::Steady => false,
            Mode::Probation {
                started_at,
                ticks,
                breach_trackers,
                ..
            } => {
                breach_trackers.retain(|k, _| valid_instances.contains(k));
                if valid_samples_in_tick > 0 {
                    *ticks = ticks.saturating_add(1);
                }
                let elapsed = batch
                    .timestamp
                    .duration_since(*started_at)
                    .unwrap_or(Duration::ZERO);
                elapsed >= self.config.probation_duration
                    && *ticks >= self.config.min_probation_ticks
            }
        };

        if should_exit_probation {
            self.mode = Mode::Steady;
        }

        decisions
    }
}

fn event_dedup_key(ev: &UpdateEvent) -> String {
    if !ev.event_id.is_empty() {
        return ev.event_id.clone();
    }
    match ev.timestamp.duration_since(UNIX_EPOCH) {
        Ok(d) => format!("fallback:{}:+{}", ev.update_id, d.as_nanos()),
        Err(e) => format!("fallback:{}:-{}", ev.update_id, e.duration().as_nanos()),
    }
}

fn unusable_cpu_reason(metric: MetricValue) -> String {
    match metric {
        MetricValue::Unsupported => "CPU metric unsupported for this sample".to_string(),
        MetricValue::Invalid => "CPU metric invalid for this sample".to_string(),
        MetricValue::Value(v) => {
            format!("CPU metric invalid (non-finite or outside 0.0..=100.0): {v}")
        }
    }
}

fn update_ewma(stats: &mut BaselineStats, cpu: f64, alpha: f64) -> bool {
    if !(alpha.is_finite() && (0.0..=1.0).contains(&alpha)) {
        return false;
    }
    let delta = cpu - stats.mean_cpu;
    let new_mean = stats.mean_cpu + alpha * delta;
    let new_variance = (1.0 - alpha) * (stats.variance_cpu + alpha * delta * delta);
    let new_count = stats.sample_count.saturating_add(1);
    if new_mean.is_finite() && new_variance.is_finite() && new_variance >= 0.0 {
        stats.mean_cpu = new_mean;
        stats.variance_cpu = new_variance;
        stats.sample_count = new_count;
        true
    } else {
        false
    }
}

fn update_steady_baseline(
    baselines: &mut HashMap<BaselineKey, BaselineStats>,
    key: BaselineKey,
    cpu: f64,
    config: &EngineConfig,
) -> (Option<f64>, String) {
    use std::collections::hash_map::Entry;

    match baselines.entry(key) {
        Entry::Vacant(entry) => {
            entry.insert(BaselineStats {
                mean_cpu: cpu,
                variance_cpu: 0.0,
                sample_count: 1,
            });
            (
                Some(cpu),
                format!("Live baseline initialized with {cpu:.2}% (sample 1)"),
            )
        }
        Entry::Occupied(mut entry) => {
            let current = *entry.get();
            let threshold = upper_threshold(current);
            if current.sample_count >= config.min_warmup_samples && cpu > threshold {
                return (
                    Some(current.mean_cpu),
                    format!(
                        "Outlier rejected from steady baseline: observed {cpu:.2}% > threshold {threshold:.2}%"
                    ),
                );
            }
            let updated = update_ewma(entry.get_mut(), cpu, config.alpha);
            let after = *entry.get();
            let reason = if updated {
                format!(
                    "Live baseline updated: mean {:.2}% (sample {})",
                    after.mean_cpu, after.sample_count
                )
            } else {
                "Live baseline update skipped due to non-finite result or invalid alpha".to_string()
            };
            (Some(after.mean_cpu), reason)
        }
    }
}

fn record_breach(
    trackers: &mut HashMap<InstanceKey, BreachTracker>,
    inst_key: InstanceKey,
    timestamp: SystemTime,
) -> (usize, SystemTime, SystemTime, Duration) {
    let tracker = trackers
        .entry(inst_key)
        .and_modify(|t| {
            t.consecutive_count = t.consecutive_count.saturating_add(1);
            t.last_breach_at = timestamp;
        })
        .or_insert(BreachTracker {
            consecutive_count: 1,
            first_breach_at: timestamp,
            last_breach_at: timestamp,
        });
    let duration = tracker
        .last_breach_at
        .duration_since(tracker.first_breach_at)
        .unwrap_or(Duration::ZERO);
    (
        tracker.consecutive_count,
        tracker.first_breach_at,
        tracker.last_breach_at,
        duration,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn t0() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    fn at(secs_offset: u64) -> SystemTime {
        t0() + Duration::from_secs(secs_offset)
    }

    fn sample(name: &str, pid: u32, token: u64, cpu: f64, is_test_owned: bool) -> ProcessSample {
        ProcessSample {
            process_name: name.to_string(),
            pid,
            created_at_token: token,
            is_test_owned,
            cpu: MetricValue::Value(cpu),
            memory_mb: MetricValue::Unsupported,
            disk_io_bytes: MetricValue::Unsupported,
        }
    }

    fn batch(
        tick_seq: u64,
        timestamp: SystemTime,
        power: PowerContext,
        activity: ActivityContext,
        samples: Vec<ProcessSample>,
    ) -> TickBatch {
        TickBatch {
            tick_seq,
            timestamp,
            power,
            activity,
            samples,
        }
    }

    fn warmup_engine(process_name: &str, pid: u32, token: u64, cpu: f64) -> ControlPlaneEngine {
        let mut engine = ControlPlaneEngine::default();
        for seq in 1..=12 {
            let decisions = engine.evaluate_tick(batch(
                seq,
                at((seq - 1) * 5),
                PowerContext::Ac,
                ActivityContext::Idle,
                vec![sample(process_name, pid, token, cpu, false)],
            ));
            assert_eq!(decisions.len(), 1);
            assert_eq!(decisions[0].action, Action::None);
            assert_eq!(decisions[0].state, SystemState::Steady);
        }
        engine
    }

    fn key(name: &str, power: PowerContext, activity: ActivityContext) -> BaselineKey {
        BaselineKey {
            process_name: name.to_string(),
            power,
            activity,
        }
    }

    fn assert_approx(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() < 1e-9,
            "expected {expected}, got {actual}"
        );
    }

    #[test]
    fn warmup_builds_stable_baseline_without_alerts() {
        let engine = warmup_engine("worker.exe", 100, 1, 2.0);
        assert_eq!(engine.state(), SystemState::Steady);
        let stats = engine
            .baseline(&key("worker.exe", PowerContext::Ac, ActivityContext::Idle))
            .unwrap();
        assert_eq!(stats.sample_count, 12);
        assert_approx(stats.mean_cpu, 2.0);
        assert_approx(stats.variance_cpu, 0.0);
        assert_approx(upper_threshold(stats), 7.0);
    }

    #[test]
    fn duplicate_event_id_is_ignored_without_resetting_probation() {
        let mut engine = warmup_engine("worker.exe", 100, 1, 2.0);
        let ev = UpdateEvent {
            event_id: "evt-1".to_string(),
            update_id: "KB5034441".to_string(),
            timestamp: at(60),
        };
        assert!(engine.on_update_detected(ev.clone()));
        assert_eq!(engine.state(), SystemState::Probation);
        let frozen = engine
            .frozen_baseline(&key("worker.exe", PowerContext::Ac, ActivityContext::Idle))
            .unwrap();
        assert_approx(frozen.mean_cpu, 2.0);

        let _ = engine.evaluate_tick(batch(
            13,
            at(60),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 2.0, false)],
        ));
        assert_eq!(engine.probation_ticks(), Some(1));

        let dup = UpdateEvent {
            timestamp: at(120),
            ..ev
        };
        assert!(!engine.on_update_detected(dup));
        assert_eq!(engine.probation_ticks(), Some(1));
        assert_eq!(engine.related_updates(), &["KB5034441".to_string()]);
    }

    #[test]
    fn sustained_breach_escalates_on_third_tick_with_exact_duration() {
        let mut engine = warmup_engine("worker.exe", 100, 1, 2.0);
        assert!(engine.on_update_detected(UpdateEvent {
            event_id: "evt-1".to_string(),
            update_id: "KB5034441".to_string(),
            timestamp: at(60),
        }));

        let d1 = engine.evaluate_tick(batch(
            13,
            at(60),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 15.0, false)],
        ));
        assert_eq!(d1[0].action, Action::ObserveOnly);
        assert_eq!(d1[0].breach_duration, Some(Duration::from_secs(0)));

        let d2 = engine.evaluate_tick(batch(
            14,
            at(65),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 15.0, false)],
        ));
        assert_eq!(d2[0].action, Action::ObserveOnly);
        assert_eq!(d2[0].breach_duration, Some(Duration::from_secs(5)));

        let d3 = engine.evaluate_tick(batch(
            15,
            at(70),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 15.0, false)],
        ));
        assert_eq!(d3[0].action, Action::AlertAndRecommend);
        assert_eq!(d3[0].first_breach_at, Some(at(60)));
        assert_eq!(d3[0].last_breach_at, Some(at(70)));
        assert_eq!(d3[0].breach_duration, Some(Duration::from_secs(10)));
        assert_eq!(d3[0].related_updates, vec!["KB5034441".to_string()]);
        assert_eq!(d3[0].observed_cpu, Some(15.0));
        assert_eq!(d3[0].baseline_cpu, Some(2.0));

        // Test-owned process emits ThrottleTestProcess label on 3/3.
        let mut test_engine = warmup_engine("test.exe", 200, 7, 2.0);
        assert!(test_engine.on_update_detected(UpdateEvent {
            event_id: "evt-t".to_string(),
            update_id: "KB5000001".to_string(),
            timestamp: at(60),
        }));
        for (i, offset) in [60_u64, 65, 70].iter().enumerate() {
            let decisions = test_engine.evaluate_tick(batch(
                13 + i as u64,
                at(*offset),
                PowerContext::Ac,
                ActivityContext::Idle,
                vec![sample("test.exe", 200, 7, 20.0, true)],
            ));
            if i < 2 {
                assert_eq!(decisions[0].action, Action::ObserveOnly);
            } else {
                assert_eq!(decisions[0].action, Action::ThrottleTestProcess);
                assert_eq!(decisions[0].breach_duration, Some(Duration::from_secs(10)));
            }
        }
    }

    #[test]
    fn breaches_do_not_cross_distinct_process_instances() {
        let mut engine = warmup_engine("worker.exe", 100, 1, 2.0);
        assert!(engine.on_update_detected(UpdateEvent {
            event_id: "evt-1".to_string(),
            update_id: "KB5034441".to_string(),
            timestamp: at(60),
        }));

        // Different PID on tick 2, different created_at_token on tick 3.
        let d1 = engine.evaluate_tick(batch(
            13,
            at(60),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 15.0, false)],
        ));
        let d2 = engine.evaluate_tick(batch(
            14,
            at(65),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 101, 1, 15.0, false)],
        ));
        let d3 = engine.evaluate_tick(batch(
            15,
            at(70),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 101, 2, 15.0, false)],
        ));

        assert_eq!(d1[0].action, Action::ObserveOnly);
        assert_eq!(d2[0].action, Action::ObserveOnly);
        assert_eq!(d3[0].action, Action::ObserveOnly);
        assert_eq!(d1[0].breach_duration, Some(Duration::from_secs(0)));
        assert_eq!(d2[0].breach_duration, Some(Duration::from_secs(0)));
        assert_eq!(d3[0].breach_duration, Some(Duration::from_secs(0)));
    }

    #[test]
    fn steady_outlier_does_not_poison_live_baseline() {
        let mut engine = warmup_engine("worker.exe", 100, 1, 2.0);
        let d = engine.evaluate_tick(batch(
            13,
            at(60),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 9.0, false)],
        ));
        assert_eq!(d[0].action, Action::None);
        let stats = engine
            .baseline(&key("worker.exe", PowerContext::Ac, ActivityContext::Idle))
            .unwrap();
        assert_eq!(stats.sample_count, 12);
        assert_approx(stats.mean_cpu, 2.0);
        assert_approx(stats.variance_cpu, 0.0);
    }

    #[test]
    fn second_update_keeps_frozen_baseline_and_resets_ticks_and_trackers() {
        let mut engine = warmup_engine("worker.exe", 100, 1, 2.0);
        assert!(engine.on_update_detected(UpdateEvent {
            event_id: "evt-1".to_string(),
            update_id: "KB111".to_string(),
            timestamp: at(60),
        }));

        // Two breach ticks before second update.
        let _ = engine.evaluate_tick(batch(
            13,
            at(60),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 15.0, false)],
        ));
        let _ = engine.evaluate_tick(batch(
            14,
            at(65),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 15.0, false)],
        ));
        assert_eq!(engine.probation_ticks(), Some(2));

        // Second distinct update during probation.
        assert!(engine.on_update_detected(UpdateEvent {
            event_id: "evt-2".to_string(),
            update_id: "KB222".to_string(),
            timestamp: at(70),
        }));
        assert_eq!(engine.probation_ticks(), Some(0));
        assert_eq!(
            engine.related_updates(),
            &["KB111".to_string(), "KB222".to_string()]
        );
        let frozen = engine
            .frozen_baseline(&key("worker.exe", PowerContext::Ac, ActivityContext::Idle))
            .unwrap();
        assert_approx(frozen.mean_cpu, 2.0);

        // Next breach starts fresh at 1/3 and carries both update IDs.
        let d = engine.evaluate_tick(batch(
            15,
            at(70),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 15.0, false)],
        ));
        assert_eq!(d[0].action, Action::ObserveOnly);
        assert_eq!(d[0].breach_duration, Some(Duration::from_secs(0)));
        assert_eq!(
            d[0].related_updates,
            vec!["KB111".to_string(), "KB222".to_string()]
        );
    }

    #[test]
    fn context_isolation_does_not_compare_ac_idle_with_battery_active() {
        let mut engine = warmup_engine("worker.exe", 100, 1, 2.0);
        assert!(engine.on_update_detected(UpdateEvent {
            event_id: "evt-1".to_string(),
            update_id: "KB5034441".to_string(),
            timestamp: at(60),
        }));

        for i in 0..4_u64 {
            let d = engine.evaluate_tick(batch(
                13 + i,
                at(60 + i * 5),
                PowerContext::Battery,
                ActivityContext::Active,
                vec![sample("worker.exe", 100, 1, 50.0, false)],
            ));
            assert_eq!(d[0].action, Action::ObserveOnly);
            assert_eq!(d[0].baseline_cpu, None);
            assert_eq!(d[0].reason, "insufficient matching baseline");
        }
    }

    #[test]
    fn batch_of_200_processes_counts_as_one_probation_tick() {
        let mut engine = ControlPlaneEngine::default();
        assert!(engine.on_update_detected(UpdateEvent {
            event_id: "evt-1".to_string(),
            update_id: "KB5034441".to_string(),
            timestamp: at(0),
        }));

        let samples: Vec<ProcessSample> = (0..200_u32)
            .map(|pid| sample("proc.exe", pid, u64::from(pid), 1.5, false))
            .collect();
        let decisions = engine.evaluate_tick(batch(
            1,
            at(5),
            PowerContext::Ac,
            ActivityContext::Idle,
            samples,
        ));
        assert_eq!(decisions.len(), 200);
        assert_eq!(engine.probation_ticks(), Some(1));
    }

    #[test]
    fn gap_rollback_missing_invalid_reset_streak_and_time_alone_does_not_exit() {
        // 1. Gap > 15s resets breach streak.
        let mut engine = warmup_engine("worker.exe", 100, 1, 2.0);
        assert!(engine.on_update_detected(UpdateEvent {
            event_id: "evt-gap".to_string(),
            update_id: "KB1".to_string(),
            timestamp: at(60),
        }));
        let _ = engine.evaluate_tick(batch(
            13,
            at(60),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 20.0, false)],
        ));
        let _ = engine.evaluate_tick(batch(
            14,
            at(65),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 20.0, false)],
        ));
        let after_gap = engine.evaluate_tick(batch(
            15,
            at(81),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 20.0, false)],
        ));
        assert_eq!(after_gap[0].action, Action::ObserveOnly);
        assert_eq!(after_gap[0].breach_duration, Some(Duration::from_secs(0)));

        // 2. Backward clock jump resets breach streak.
        let _ = engine.evaluate_tick(batch(
            16,
            at(86),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 20.0, false)],
        ));
        let after_rollback = engine.evaluate_tick(batch(
            17,
            at(80),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 20.0, false)],
        ));
        assert_eq!(after_rollback[0].action, Action::ObserveOnly);
        assert_eq!(
            after_rollback[0].breach_duration,
            Some(Duration::from_secs(0))
        );

        // 3. Missing sample resets breach streak.
        let _ = engine.evaluate_tick(batch(
            18,
            at(85),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 20.0, false)],
        ));
        let _ = engine.evaluate_tick(batch(
            19,
            at(90),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![],
        ));
        let after_missing = engine.evaluate_tick(batch(
            20,
            at(95),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 20.0, false)],
        ));
        assert_eq!(after_missing[0].action, Action::ObserveOnly);
        assert_eq!(
            after_missing[0].breach_duration,
            Some(Duration::from_secs(0))
        );

        // 4. Invalid sample resets breach streak.
        let _ = engine.evaluate_tick(batch(
            21,
            at(100),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 20.0, false)],
        ));
        let invalid_tick = engine.evaluate_tick(batch(
            22,
            at(105),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![ProcessSample {
                cpu: MetricValue::Invalid,
                ..sample("worker.exe", 100, 1, 0.0, false)
            }],
        ));
        assert_eq!(invalid_tick[0].action, Action::None);
        let after_invalid = engine.evaluate_tick(batch(
            23,
            at(110),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 20.0, false)],
        ));
        assert_eq!(after_invalid[0].action, Action::ObserveOnly);
        assert_eq!(
            after_invalid[0].breach_duration,
            Some(Duration::from_secs(0))
        );

        // 5. Passing 48+ hours with fewer than min_probation_ticks does NOT exit Probation.
        let _ = engine.evaluate_tick(batch(
            24,
            at(60 + 49 * 60 * 60),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 2.0, false)],
        ));
        assert_eq!(engine.state(), SystemState::Probation);
        assert!(engine.probation_ticks().unwrap() < 1000);

        // 6. Reaching min_probation_ticks AND >= 48 hours exits Probation.
        let mut exit_engine = ControlPlaneEngine::default();
        assert!(exit_engine.on_update_detected(UpdateEvent {
            event_id: "evt-exit".to_string(),
            update_id: "KB9".to_string(),
            timestamp: at(0),
        }));
        for seq in 1..=999_u64 {
            let _ = exit_engine.evaluate_tick(batch(
                seq,
                at(seq * 5),
                PowerContext::Ac,
                ActivityContext::Idle,
                vec![sample("worker.exe", 100, 1, 2.0, false)],
            ));
        }
        assert_eq!(exit_engine.state(), SystemState::Probation);
        let _ = exit_engine.evaluate_tick(batch(
            1000,
            at(48 * 60 * 60),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("worker.exe", 100, 1, 2.0, false)],
        ));
        assert_eq!(exit_engine.state(), SystemState::Steady);
        assert_eq!(exit_engine.probation_ticks(), None);
        assert!(exit_engine.related_updates().is_empty());
    }

    #[test]
    fn edge_cases_dedup_seq_unusable_cpu_and_bounded_events() {
        // Duplicate InstanceKey inside a single TickBatch is not double-counted.
        let mut engine = warmup_engine("worker.exe", 100, 1, 2.0);
        assert!(engine.on_update_detected(UpdateEvent {
            event_id: "evt-1".to_string(),
            update_id: "KB5034441".to_string(),
            timestamp: at(60),
        }));
        let dup_batch = engine.evaluate_tick(batch(
            13,
            at(60),
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![
                sample("worker.exe", 100, 1, 20.0, false),
                sample("worker.exe", 100, 1, 20.0, false),
                sample("worker.exe", 100, 1, 20.0, false),
            ],
        ));
        assert_eq!(dup_batch.len(), 1);
        assert_eq!(dup_batch[0].action, Action::ObserveOnly);

        // Duplicate and out-of-order tick_seq are ignored.
        assert!(engine
            .evaluate_tick(batch(
                13,
                at(65),
                PowerContext::Ac,
                ActivityContext::Idle,
                vec![sample("worker.exe", 100, 1, 20.0, false)],
            ))
            .is_empty());
        assert!(engine
            .evaluate_tick(batch(
                12,
                at(70),
                PowerContext::Ac,
                ActivityContext::Idle,
                vec![sample("worker.exe", 100, 1, 20.0, false)],
            ))
            .is_empty());

        // Unusable CPU values are rejected.
        let bad_values = [
            MetricValue::Value(f64::NAN),
            MetricValue::Value(f64::INFINITY),
            MetricValue::Value(f64::NEG_INFINITY),
            MetricValue::Value(-0.1),
            MetricValue::Value(100.1),
            MetricValue::Unsupported,
            MetricValue::Invalid,
        ];
        for (idx, metric) in bad_values.into_iter().enumerate() {
            assert_eq!(metric.usable_cpu(), None);
            let decisions = engine.evaluate_tick(batch(
                14 + idx as u64,
                at(65 + idx as u64 * 5),
                PowerContext::Ac,
                ActivityContext::Idle,
                vec![ProcessSample {
                    cpu: metric,
                    ..sample("worker.exe", 100, 1, 0.0, false)
                }],
            ));
            assert_eq!(decisions[0].action, Action::None);
            assert_eq!(decisions[0].observed_cpu, None);
        }

        // Empty event_id uses deterministic fallback deduplication.
        assert!(engine.on_update_detected(UpdateEvent {
            event_id: String::new(),
            update_id: "KB-FALLBACK".to_string(),
            timestamp: at(1000),
        }));
        assert!(!engine.on_update_detected(UpdateEvent {
            event_id: String::new(),
            update_id: "KB-FALLBACK".to_string(),
            timestamp: at(1000),
        }));

        // processed_events stays bounded at max_tracked_events (1024).
        let mut bounded_engine = ControlPlaneEngine::default();
        for i in 0..1500_u64 {
            let _ = bounded_engine.on_update_detected(UpdateEvent {
                event_id: format!("evt-{i}"),
                update_id: format!("KB-{i}"),
                timestamp: at(i),
            });
        }
        assert_eq!(bounded_engine.tracked_events_len(), 1024);
        // Most recent event is still deduplicated; evicted oldest event is accepted again.
        assert!(!bounded_engine.on_update_detected(UpdateEvent {
            event_id: "evt-1499".to_string(),
            update_id: "KB-1499".to_string(),
            timestamp: at(1499),
        }));
        assert!(bounded_engine.on_update_detected(UpdateEvent {
            event_id: "evt-0".to_string(),
            update_id: "KB-0".to_string(),
            timestamp: at(0),
        }));
        assert_eq!(bounded_engine.tracked_events_len(), 1024);
    }
}
