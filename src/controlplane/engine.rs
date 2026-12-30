use std::collections::{HashMap, HashSet, VecDeque};
use std::error::Error;
use std::fmt;
use std::time::{Duration, SystemTime};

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
    pub fn usable_cpu(&self) -> Option<f64> {
        match *self {
            Self::Value(v) if v.is_finite() && (0.0..=100.0).contains(&v) => Some(v),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProcessSample {
    pub process_name: String,
    pub pid: u32,
    pub created_at_token: u64,
    pub is_test_owned: bool,
    pub cpu: MetricValue,
}

#[derive(Debug, Clone)]
pub struct TickBatch {
    pub tick_seq: u64,
    pub timestamp: SystemTime,
    pub power: PowerContext,
    pub activity: ActivityContext,
    pub samples: Vec<ProcessSample>,
}

#[derive(Debug, Clone)]
pub struct UpdateEvent {
    pub event_id: String,
    pub update_id: String,
    pub timestamp: SystemTime,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionReason {
    BatchOversized,
    InvalidProcessName,
    UnsupportedCpu,
    InvalidCpu,
    SteadyBaselineInitialized,
    SteadyBaselineUpdated,
    SteadyBaselineOutlierRejected,
    SteadyBaselineCapacityReached,
    InsufficientBaseline,
    WithinBaseline,
    TrackerCapacityReached,
    ObserveBreach { count: u32, threshold: u32 },
    SustainedRegressionAlert,
    SustainedRegressionThrottleTest,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub timestamp: SystemTime,
    pub state: SystemState,
    pub action: Action,
    pub process_name: String,
    pub pid: u32,
    pub created_at_token: u64,
    pub related_updates: Vec<String>,
    pub observed_cpu: Option<f64>,
    pub baseline_cpu: Option<f64>,
    pub threshold_cpu: Option<f64>,
    pub first_breach_at: Option<SystemTime>,
    pub last_breach_at: Option<SystemTime>,
    pub breach_duration: Option<Duration>,
    pub dropped_updates: usize,
    pub reason: DecisionReason,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EngineConfig {
    pub alpha: f64,
    pub min_warmup_samples: u64,
    pub breach_threshold: u32,
    pub probation_duration: Duration,
    pub min_probation_ticks: u64,
    pub max_tick_gap: Duration,
    pub max_tracked_events: usize,
    pub max_samples_per_tick: usize,
    pub max_baselines: usize,
    pub max_breach_trackers: usize,
    pub max_active_updates: usize,
    pub max_string_len: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            alpha: 0.2,
            min_warmup_samples: 12,
            breach_threshold: 3,
            probation_duration: Duration::from_secs(48 * 60 * 60),
            min_probation_ticks: 1000,
            max_tick_gap: Duration::from_secs(15),
            max_tracked_events: 1024,
            max_samples_per_tick: 2048,
            max_baselines: 4096,
            max_breach_trackers: 4096,
            max_active_updates: 64,
            max_string_len: 256,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    InvalidAlpha,
    ZeroLimit(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAlpha => write!(f, "alpha must be finite and in (0.0, 1.0]"),
            Self::ZeroLimit(field) => write!(f, "{field} must be greater than zero"),
        }
    }
}

impl Error for ConfigError {}

#[derive(Clone, PartialEq, Eq, Hash)]
struct BaselineKey {
    process_name: String,
    power: PowerContext,
    activity: ActivityContext,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct InstanceKey {
    process_name: String,
    pid: u32,
    created_at_token: u64,
    power: PowerContext,
    activity: ActivityContext,
}

#[derive(Clone)]
struct BaselineStats {
    mean_cpu: f64,
    variance_cpu: f64,
    sample_count: u64,
}

impl BaselineStats {
    fn new(cpu: f64) -> Self {
        Self {
            mean_cpu: cpu,
            variance_cpu: 0.0,
            sample_count: 1,
        }
    }

    fn update(&mut self, cpu: f64, alpha: f64) {
        let delta = cpu - self.mean_cpu;
        let new_mean = self.mean_cpu + alpha * delta;
        let new_var = (1.0 - alpha) * (self.variance_cpu + alpha * delta * delta);
        if new_mean.is_finite() && new_var.is_finite() && new_var >= 0.0 {
            self.mean_cpu = new_mean;
            self.variance_cpu = new_var;
            self.sample_count = self.sample_count.saturating_add(1);
        }
    }

    fn upper_threshold(&self) -> f64 {
        self.mean_cpu + (3.0 * self.variance_cpu.max(0.0).sqrt()).max(5.0)
    }
}

struct BreachTracker {
    consecutive_count: u32,
    first_breach_at: SystemTime,
    last_breach_at: SystemTime,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum EventDedupKey {
    Explicit(String),
    Fallback {
        update_id: String,
        timestamp: SystemTime,
    },
}

struct ProcessedEvents {
    order: VecDeque<EventDedupKey>,
    set: HashSet<EventDedupKey>,
    cap: usize,
}

impl ProcessedEvents {
    fn insert(&mut self, key: EventDedupKey) -> bool {
        if self.set.contains(&key) {
            return false;
        }
        if self.order.len() >= self.cap {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
        self.order.push_back(key.clone());
        self.set.insert(key);
        true
    }
}

enum Mode {
    Steady,
    Probation {
        started_at: SystemTime,
        ticks: u64,
        updates: Vec<String>,
        dropped_updates: usize,
        frozen: HashMap<BaselineKey, BaselineStats>,
        breach_trackers: HashMap<InstanceKey, BreachTracker>,
    },
}

impl Mode {
    fn state(&self) -> SystemState {
        match self {
            Self::Steady => SystemState::Steady,
            Self::Probation { .. } => SystemState::Probation,
        }
    }

    fn clear_breaches(&mut self) {
        if let Self::Probation {
            breach_trackers, ..
        } = self
        {
            breach_trackers.clear();
        }
    }
}

fn make_decision(
    timestamp: SystemTime,
    state: SystemState,
    action: Action,
    sample: Option<&ProcessSample>,
    reason: DecisionReason,
) -> Decision {
    Decision {
        timestamp,
        state,
        action,
        process_name: sample.map_or_else(String::new, |s| s.process_name.clone()),
        pid: sample.map_or(0, |s| s.pid),
        created_at_token: sample.map_or(0, |s| s.created_at_token),
        related_updates: Vec::new(),
        observed_cpu: None,
        baseline_cpu: None,
        threshold_cpu: None,
        first_breach_at: None,
        last_breach_at: None,
        breach_duration: None,
        dropped_updates: 0,
        reason,
    }
}

fn is_valid_text(s: &str, max_len: usize, allow_empty: bool) -> bool {
    s.len() <= max_len && !s.chars().any(char::is_control) && (allow_empty || !s.trim().is_empty())
}

fn validate_config(cfg: &EngineConfig) -> Result<(), ConfigError> {
    if !cfg.alpha.is_finite() || cfg.alpha <= 0.0 || cfg.alpha > 1.0 {
        return Err(ConfigError::InvalidAlpha);
    }
    let checks = [
        (cfg.min_warmup_samples > 0, "min_warmup_samples"),
        (cfg.breach_threshold > 0, "breach_threshold"),
        (cfg.min_probation_ticks > 0, "min_probation_ticks"),
        (!cfg.max_tick_gap.is_zero(), "max_tick_gap"),
        (cfg.max_tracked_events > 0, "max_tracked_events"),
        (cfg.max_samples_per_tick > 0, "max_samples_per_tick"),
        (cfg.max_baselines > 0, "max_baselines"),
        (cfg.max_breach_trackers > 0, "max_breach_trackers"),
        (cfg.max_active_updates > 0, "max_active_updates"),
        (cfg.max_string_len > 0, "max_string_len"),
    ];
    for (ok, field) in checks {
        if !ok {
            return Err(ConfigError::ZeroLimit(field));
        }
    }
    Ok(())
}

pub struct ControlPlaneEngine {
    config: EngineConfig,
    live_baselines: HashMap<BaselineKey, BaselineStats>,
    processed_events: ProcessedEvents,
    last_tick_seq: Option<u64>,
    last_tick_timestamp: Option<SystemTime>,
    mode: Mode,
}

impl ControlPlaneEngine {
    pub fn try_new(config: EngineConfig) -> Result<Self, ConfigError> {
        validate_config(&config)?;
        let cap = config.max_tracked_events;
        Ok(Self {
            config,
            live_baselines: HashMap::new(),
            processed_events: ProcessedEvents {
                order: VecDeque::new(),
                set: HashSet::new(),
                cap,
            },
            last_tick_seq: None,
            last_tick_timestamp: None,
            mode: Mode::Steady,
        })
    }

    pub fn on_update_detected(&mut self, ev: &UpdateEvent) -> bool {
        let max_len = self.config.max_string_len;
        if !is_valid_text(&ev.event_id, max_len, true)
            || !is_valid_text(&ev.update_id, max_len, true)
        {
            return false;
        }
        let (event_id, update_id) = (ev.event_id.trim(), ev.update_id.trim());
        if event_id.is_empty() && update_id.is_empty() {
            return false;
        }
        let key = if !event_id.is_empty() {
            EventDedupKey::Explicit(event_id.to_owned())
        } else {
            EventDedupKey::Fallback {
                update_id: update_id.to_owned(),
                timestamp: ev.timestamp,
            }
        };
        if !self.processed_events.insert(key) {
            return false;
        }
        match &mut self.mode {
            Mode::Steady => {
                let updates = if update_id.is_empty() {
                    Vec::new()
                } else {
                    vec![update_id.to_owned()]
                };
                self.mode = Mode::Probation {
                    started_at: ev.timestamp,
                    ticks: 0,
                    updates,
                    dropped_updates: 0,
                    frozen: self.live_baselines.clone(),
                    breach_trackers: HashMap::new(),
                };
            }
            Mode::Probation {
                started_at,
                ticks,
                updates,
                dropped_updates,
                breach_trackers,
                ..
            } => {
                if !update_id.is_empty() && !updates.iter().any(|u| u == update_id) {
                    if updates.len() < self.config.max_active_updates {
                        updates.push(update_id.to_owned());
                    } else {
                        *dropped_updates = dropped_updates.saturating_add(1);
                    }
                }
                *started_at = (*started_at).max(ev.timestamp);
                *ticks = 0;
                breach_trackers.clear();
            }
        }
        true
    }

    pub fn evaluate_tick(&mut self, batch: TickBatch) -> Vec<Decision> {
        let prev_seq = self.last_tick_seq;
        if prev_seq.is_some_and(|prev| batch.tick_seq <= prev) {
            return Vec::new();
        }
        self.last_tick_seq = Some(batch.tick_seq);
        let ts = batch.timestamp;
        if batch.samples.len() > self.config.max_samples_per_tick {
            self.mode.clear_breaches();
            return vec![make_decision(
                ts,
                self.mode.state(),
                Action::None,
                None,
                DecisionReason::BatchOversized,
            )];
        }
        if let Some(prev_ts) = self.last_tick_timestamp {
            let bad_gap = match ts.duration_since(prev_ts) {
                Err(_) => true,
                Ok(gap) => gap > self.config.max_tick_gap,
            };
            if bad_gap {
                self.mode.clear_breaches();
            }
        }
        self.last_tick_timestamp = Some(ts);

        let state = self.mode.state();
        let mut seen = HashSet::new();
        let mut valid_instances = match self.mode {
            Mode::Steady => None,
            Mode::Probation { .. } => Some(HashSet::new()),
        };
        let mut valid_samples = 0usize;
        let mut decisions = Vec::with_capacity(batch.samples.len());

        for sample in &batch.samples {
            if !is_valid_text(&sample.process_name, self.config.max_string_len, false) {
                decisions.push(make_decision(
                    ts,
                    state,
                    Action::None,
                    None,
                    DecisionReason::InvalidProcessName,
                ));
                continue;
            }
            let id_key = (
                sample.process_name.as_str(),
                sample.pid,
                sample.created_at_token,
            );
            if !seen.insert(id_key) {
                continue;
            }
            let Some(cpu) = sample.cpu.usable_cpu() else {
                let reason = if matches!(sample.cpu, MetricValue::Unsupported) {
                    DecisionReason::UnsupportedCpu
                } else {
                    DecisionReason::InvalidCpu
                };
                decisions.push(make_decision(ts, state, Action::None, Some(sample), reason));
                continue;
            };
            valid_samples = valid_samples.saturating_add(1);
            let bk = BaselineKey {
                process_name: sample.process_name.clone(),
                power: batch.power,
                activity: batch.activity,
            };
            let mut d = make_decision(
                ts,
                state,
                Action::None,
                Some(sample),
                DecisionReason::WithinBaseline,
            );
            d.observed_cpu = Some(cpu);
            match &mut self.mode {
                Mode::Steady => {
                    Self::apply_steady(&self.config, &mut self.live_baselines, bk, cpu, &mut d)
                }
                Mode::Probation {
                    updates,
                    dropped_updates,
                    frozen,
                    breach_trackers,
                    ..
                } => {
                    if let Some(valid) = &mut valid_instances {
                        valid.insert(id_key);
                    }
                    let ik = InstanceKey {
                        process_name: sample.process_name.clone(),
                        pid: sample.pid,
                        created_at_token: sample.created_at_token,
                        power: batch.power,
                        activity: batch.activity,
                    };
                    Self::apply_probation(
                        &self.config,
                        frozen,
                        breach_trackers,
                        (updates.as_slice(), *dropped_updates),
                        (bk, ik, cpu, sample.is_test_owned, ts),
                        &mut d,
                    );
                }
            }
            decisions.push(d);
        }

        if let (
            Mode::Probation {
                started_at,
                ticks,
                breach_trackers,
                ..
            },
            Some(valid),
        ) = (&mut self.mode, &valid_instances)
        {
            breach_trackers.retain(|k, _| {
                k.power == batch.power
                    && k.activity == batch.activity
                    && valid.contains(&(k.process_name.as_str(), k.pid, k.created_at_token))
            });
            if valid_samples > 0 {
                *ticks = ticks.saturating_add(1);
            }
            let elapsed = ts.duration_since(*started_at).unwrap_or(Duration::ZERO);
            if elapsed >= self.config.probation_duration
                && *ticks >= self.config.min_probation_ticks
            {
                self.mode = Mode::Steady;
            }
        }
        decisions
    }

    fn apply_steady(
        cfg: &EngineConfig,
        baselines: &mut HashMap<BaselineKey, BaselineStats>,
        key: BaselineKey,
        cpu: f64,
        d: &mut Decision,
    ) {
        let is_full = baselines.len() >= cfg.max_baselines;
        d.reason = match baselines.get_mut(&key) {
            None if is_full => DecisionReason::SteadyBaselineCapacityReached,
            None => {
                let stats = BaselineStats::new(cpu);
                d.baseline_cpu = Some(cpu);
                d.threshold_cpu = Some(stats.upper_threshold());
                baselines.insert(key, stats);
                DecisionReason::SteadyBaselineInitialized
            }
            Some(stats) => {
                let threshold = stats.upper_threshold();
                if stats.sample_count >= cfg.min_warmup_samples && cpu > threshold {
                    d.baseline_cpu = Some(stats.mean_cpu);
                    d.threshold_cpu = Some(threshold);
                    DecisionReason::SteadyBaselineOutlierRejected
                } else {
                    stats.update(cpu, cfg.alpha);
                    d.baseline_cpu = Some(stats.mean_cpu);
                    d.threshold_cpu = Some(stats.upper_threshold());
                    DecisionReason::SteadyBaselineUpdated
                }
            }
        };
    }

    fn apply_probation(
        cfg: &EngineConfig,
        frozen: &HashMap<BaselineKey, BaselineStats>,
        trackers: &mut HashMap<InstanceKey, BreachTracker>,
        meta: (&[String], usize),
        ctx: (BaselineKey, InstanceKey, f64, bool, SystemTime),
        d: &mut Decision,
    ) {
        let (bk, ik, cpu, is_test_owned, ts) = ctx;
        let Some(stats) = frozen
            .get(&bk)
            .filter(|s| s.sample_count >= cfg.min_warmup_samples)
        else {
            d.action = Action::ObserveOnly;
            d.reason = DecisionReason::InsufficientBaseline;
            return;
        };
        let threshold = stats.upper_threshold();
        d.baseline_cpu = Some(stats.mean_cpu);
        d.threshold_cpu = Some(threshold);
        if cpu <= threshold {
            trackers.remove(&ik);
            return;
        }
        let is_full = trackers.len() >= cfg.max_breach_trackers;
        let (count, first_breach_at, last_breach_at) = match trackers.get_mut(&ik) {
            None if is_full => {
                d.action = Action::ObserveOnly;
                d.reason = DecisionReason::TrackerCapacityReached;
                d.related_updates = meta.0.to_vec();
                d.dropped_updates = meta.1;
                return;
            }
            None => {
                trackers.insert(
                    ik,
                    BreachTracker {
                        consecutive_count: 1,
                        first_breach_at: ts,
                        last_breach_at: ts,
                    },
                );
                (1, ts, ts)
            }
            Some(tracker) => {
                tracker.consecutive_count = tracker.consecutive_count.saturating_add(1);
                tracker.last_breach_at = ts;
                (
                    tracker.consecutive_count,
                    tracker.first_breach_at,
                    tracker.last_breach_at,
                )
            }
        };
        d.related_updates = meta.0.to_vec();
        d.dropped_updates = meta.1;
        d.first_breach_at = Some(first_breach_at);
        d.last_breach_at = Some(last_breach_at);
        d.breach_duration = Some(
            last_breach_at
                .duration_since(first_breach_at)
                .unwrap_or(Duration::ZERO),
        );
        if count < cfg.breach_threshold {
            d.action = Action::ObserveOnly;
            d.reason = DecisionReason::ObserveBreach {
                count,
                threshold: cfg.breach_threshold,
            };
        } else if is_test_owned {
            d.action = Action::ThrottleTestProcess;
            d.reason = DecisionReason::SustainedRegressionThrottleTest;
        } else {
            d.action = Action::AlertAndRecommend;
            d.reason = DecisionReason::SustainedRegressionAlert;
        }
    }
}
