use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{
    Action, ActivityContext, ConfigError, ControlPlaneEngine, DecisionReason, EngineConfig,
    MetricValue, PowerContext, ProcessSample, SystemState, TickBatch, UpdateEvent,
};

fn ts(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn sample(name: &str, pid: u32, token: u64, is_test_owned: bool, cpu: f64) -> ProcessSample {
    ProcessSample {
        process_name: name.to_owned(),
        pid,
        created_at_token: token,
        is_test_owned,
        cpu: MetricValue::Value(cpu),
    }
}

fn tick(
    seq: u64,
    secs: u64,
    power: PowerContext,
    activity: ActivityContext,
    samples: Vec<ProcessSample>,
) -> TickBatch {
    TickBatch {
        tick_seq: seq,
        timestamp: ts(secs),
        power,
        activity,
        samples,
    }
}

fn update(event_id: &str, update_id: &str, secs: u64) -> UpdateEvent {
    UpdateEvent {
        event_id: event_id.to_owned(),
        update_id: update_id.to_owned(),
        timestamp: ts(secs),
    }
}

fn small_cfg() -> EngineConfig {
    EngineConfig {
        alpha: 0.2,
        min_warmup_samples: 3,
        breach_threshold: 3,
        probation_duration: Duration::from_secs(100),
        min_probation_ticks: 3,
        max_tick_gap: Duration::from_secs(15),
        max_tracked_events: 4,
        max_samples_per_tick: 200,
        max_baselines: 4,
        max_breach_trackers: 4,
        max_active_updates: 2,
        max_string_len: 32,
    }
}

fn warmup_engine(cfg: EngineConfig, name: &str, pid: u32, token: u64) -> ControlPlaneEngine {
    let mut engine = ControlPlaneEngine::try_new(cfg).unwrap();
    for i in 0..3 {
        let d = engine.evaluate_tick(tick(
            i,
            i * 5,
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample(name, pid, token, false, 10.0)],
        ));
        assert_eq!(d.len(), 1);
    }
    engine
}

#[test]
fn try_new_rejects_invalid_config() {
    for bad_alpha in [f64::NAN, f64::INFINITY, 0.0, -0.1, 1.01] {
        let cfg = EngineConfig {
            alpha: bad_alpha,
            ..small_cfg()
        };
        assert_eq!(
            ControlPlaneEngine::try_new(cfg).err(),
            Some(ConfigError::InvalidAlpha)
        );
    }
    type Mutator = fn(&mut EngineConfig);
    let cases: [(&str, Mutator); 10] = [
        ("min_warmup_samples", |c| c.min_warmup_samples = 0),
        ("breach_threshold", |c| c.breach_threshold = 0),
        ("min_probation_ticks", |c| c.min_probation_ticks = 0),
        ("max_tick_gap", |c| c.max_tick_gap = Duration::ZERO),
        ("max_tracked_events", |c| c.max_tracked_events = 0),
        ("max_samples_per_tick", |c| c.max_samples_per_tick = 0),
        ("max_baselines", |c| c.max_baselines = 0),
        ("max_breach_trackers", |c| c.max_breach_trackers = 0),
        ("max_active_updates", |c| c.max_active_updates = 0),
        ("max_string_len", |c| c.max_string_len = 0),
    ];
    for (field, mutate) in cases {
        let mut cfg = small_cfg();
        mutate(&mut cfg);
        assert_eq!(
            ControlPlaneEngine::try_new(cfg).err(),
            Some(ConfigError::ZeroLimit(field))
        );
    }
}

#[test]
fn steady_outlier_rejected() {
    let mut engine = warmup_engine(small_cfg(), "svc.exe", 10, 1);
    let outlier = engine.evaluate_tick(tick(
        3,
        15,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 80.0)],
    ));
    assert_eq!(outlier[0].state, SystemState::Steady);
    assert_eq!(outlier[0].action, Action::None);
    assert_eq!(
        outlier[0].reason,
        DecisionReason::SteadyBaselineOutlierRejected
    );
    assert_eq!(outlier[0].baseline_cpu, Some(10.0));
    assert!(outlier[0].related_updates.is_empty());
    assert_eq!(outlier[0].dropped_updates, 0);

    let normal = engine.evaluate_tick(tick(
        4,
        20,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 12.0)],
    ));
    assert_eq!(normal[0].reason, DecisionReason::SteadyBaselineUpdated);
    assert!((normal[0].baseline_cpu.unwrap() - 10.4).abs() < 1e-9);
}

#[test]
fn update_dedup_and_backdate_guard() {
    let mut engine = warmup_engine(small_cfg(), "svc.exe", 10, 1);
    assert!(!engine.on_update_detected(&update("   ", "  ", 20)));
    assert!(!engine.on_update_detected(&update("bad\nid", "KB1", 20)));
    assert!(engine.on_update_detected(&update("  ev1  ", "  KB1  ", 200)));
    assert!(!engine.on_update_detected(&update("ev1", "KB1", 205)));
    assert!(engine.on_update_detected(&update("  ", "  KB2  ", 150)));
    assert!(!engine.on_update_detected(&update("", "KB2", 150)));
    // Valid event_id with blank update_id is accepted without adding blank entry.
    assert!(engine.on_update_detected(&update("ev-blank-upd", "   ", 100)));

    let d1 = engine.evaluate_tick(tick(
        3,
        250,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 10.0)],
    ));
    assert_eq!(d1[0].state, SystemState::Probation);
    assert_eq!(d1[0].reason, DecisionReason::WithinBaseline);
    assert!(d1[0].related_updates.is_empty());
    assert_eq!(d1[0].dropped_updates, 0);
    let b = engine.evaluate_tick(tick(
        4,
        255,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 40.0)],
    ));
    assert_eq!(b[0].related_updates, vec!["KB1", "KB2"]);
    assert_eq!(b[0].dropped_updates, 0);
    // Still in probation because backdated updates could not lower started_at from 200.
    let mut engine2 = warmup_engine(small_cfg(), "svc.exe", 10, 1);
    assert!(engine2.on_update_detected(&update("e1", "KB1", 200)));
    assert!(engine2.on_update_detected(&update("e2", "KB2", 50)));
    for seq in 3..6 {
        let d = engine2.evaluate_tick(tick(
            seq,
            200 + seq * 5,
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("svc.exe", 10, 1, false, 10.0)],
        ));
        assert_eq!(d[0].state, SystemState::Probation);
    }
    let still = engine2.evaluate_tick(tick(
        6,
        299,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 10.0)],
    ));
    assert_eq!(still[0].state, SystemState::Probation);
}

#[test]
fn second_update_keeps_frozen_baseline() {
    let mut engine = warmup_engine(small_cfg(), "svc.exe", 10, 1);
    assert!(engine.on_update_detected(&update("e1", "KB1", 20)));
    let b1 = engine.evaluate_tick(tick(
        3,
        25,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 40.0)],
    ));
    assert_eq!(b1[0].baseline_cpu, Some(10.0));
    assert_eq!(
        b1[0].reason,
        DecisionReason::ObserveBreach {
            count: 1,
            threshold: 3
        }
    );

    assert!(engine.on_update_detected(&update("e2", "KB2", 30)));
    let b2 = engine.evaluate_tick(tick(
        4,
        30,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 40.0)],
    ));
    assert_eq!(b2[0].baseline_cpu, Some(10.0));
    assert_eq!(b2[0].related_updates, vec!["KB1", "KB2"]);
    assert_eq!(
        b2[0].reason,
        DecisionReason::ObserveBreach {
            count: 1,
            threshold: 3
        }
    );
}

#[test]
fn seq_and_instance_dedup() {
    let mut engine = ControlPlaneEngine::try_new(small_cfg()).unwrap();
    let d0 = engine.evaluate_tick(tick(
        0,
        0,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![
            sample("svc.exe", 10, 1, false, 10.0),
            sample("svc.exe", 10, 1, false, 99.0),
        ],
    ));
    assert_eq!(d0.len(), 1);
    assert_eq!(d0[0].reason, DecisionReason::SteadyBaselineInitialized);
    assert!(engine
        .evaluate_tick(tick(
            0,
            5,
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("svc.exe", 10, 1, false, 10.0)],
        ))
        .is_empty());
}

#[test]
fn unusable_cpu_breaks_streak() {
    let mut engine = warmup_engine(small_cfg(), "svc.exe", 10, 1);
    assert!(engine.on_update_detected(&update("e1", "KB1", 15)));
    let _ = engine.evaluate_tick(tick(
        3,
        15,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 40.0)],
    ));
    let bad = engine.evaluate_tick(tick(
        4,
        20,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![ProcessSample {
            process_name: "svc.exe".to_owned(),
            pid: 10,
            created_at_token: 1,
            is_test_owned: false,
            cpu: MetricValue::Value(f64::NAN),
        }],
    ));
    assert_eq!(bad[0].action, Action::None);
    assert_eq!(bad[0].reason, DecisionReason::InvalidCpu);
    assert!(bad[0].related_updates.is_empty());
    assert_eq!(bad[0].dropped_updates, 0);

    let unsup = engine.evaluate_tick(tick(
        5,
        25,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![ProcessSample {
            process_name: "svc.exe".to_owned(),
            pid: 10,
            created_at_token: 1,
            is_test_owned: false,
            cpu: MetricValue::Unsupported,
        }],
    ));
    assert_eq!(unsup[0].reason, DecisionReason::UnsupportedCpu);
    assert!(unsup[0].related_updates.is_empty());
    assert_eq!(unsup[0].dropped_updates, 0);

    for (seq, secs, bad_cpu) in [(6, 30, f64::INFINITY), (7, 35, -1.0), (8, 40, 100.1)] {
        let d = engine.evaluate_tick(tick(
            seq,
            secs,
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("svc.exe", 10, 1, false, bad_cpu)],
        ));
        assert_eq!(d[0].reason, DecisionReason::InvalidCpu);
    }

    let restart = engine.evaluate_tick(tick(
        9,
        45,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 40.0)],
    ));
    assert_eq!(
        restart[0].reason,
        DecisionReason::ObserveBreach {
            count: 1,
            threshold: 3
        }
    );
}

#[test]
fn instance_and_context_isolation() {
    let mut engine = warmup_engine(small_cfg(), "svc.exe", 10, 1);
    assert!(engine.on_update_detected(&update("e1", "KB1", 15)));
    let _ = engine.evaluate_tick(tick(
        3,
        15,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 40.0)],
    ));
    // PID reuse with new created_at_token starts at count 1.
    let reused = engine.evaluate_tick(tick(
        4,
        20,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 2, false, 40.0)],
    ));
    assert_eq!(reused[0].created_at_token, 2);
    assert_eq!(
        reused[0].reason,
        DecisionReason::ObserveBreach {
            count: 1,
            threshold: 3
        }
    );
    // Different power context lacks frozen baseline.
    let batt = engine.evaluate_tick(tick(
        5,
        25,
        PowerContext::Battery,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 2, false, 40.0)],
    ));
    assert_eq!(batt[0].reason, DecisionReason::InsufficientBaseline);
    assert!(batt[0].related_updates.is_empty());
    assert_eq!(batt[0].dropped_updates, 0);
}

#[test]
fn gap_rollback_and_probation_exit() {
    let mut engine = warmup_engine(small_cfg(), "svc.exe", 10, 1);
    assert!(engine.on_update_detected(&update("e1", "KB1", 15)));
    let _ = engine.evaluate_tick(tick(
        3,
        20,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 40.0)],
    ));
    // Gap > 15s clears streak.
    let after_gap = engine.evaluate_tick(tick(
        4,
        40,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 40.0)],
    ));
    assert_eq!(
        after_gap[0].reason,
        DecisionReason::ObserveBreach {
            count: 1,
            threshold: 3
        }
    );
    // Clock rollback clears streak and clamps breach_duration.
    let rollback = engine.evaluate_tick(tick(
        5,
        30,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 40.0)],
    ));
    assert_eq!(
        rollback[0].reason,
        DecisionReason::ObserveBreach {
            count: 1,
            threshold: 3
        }
    );
    assert_eq!(rollback[0].breach_duration, Some(Duration::ZERO));
    // Forward NTP jump alone does not exit without min_probation_ticks.
    let mut eng2 = warmup_engine(small_cfg(), "svc.exe", 10, 1);
    assert!(eng2.on_update_detected(&update("e2", "KB1", 15)));
    let d1 = eng2.evaluate_tick(tick(
        3,
        10_000,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 10.0)],
    ));
    assert_eq!(d1[0].state, SystemState::Probation);
    let d2 = eng2.evaluate_tick(tick(
        4,
        10_005,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 10.0)],
    ));
    assert_eq!(d2[0].state, SystemState::Probation);
    let d3 = eng2.evaluate_tick(tick(
        5,
        10_010,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 10.0)],
    ));
    assert_eq!(d3[0].state, SystemState::Probation);
    let exited = eng2.evaluate_tick(tick(
        6,
        10_015,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 10.0)],
    ));
    assert_eq!(exited[0].state, SystemState::Steady);
}

#[test]
fn caps_and_input_validation() {
    let cfg = EngineConfig {
        max_samples_per_tick: 2,
        max_baselines: 1,
        max_breach_trackers: 1,
        max_active_updates: 1,
        max_tracked_events: 2,
        ..small_cfg()
    };
    let mut engine = warmup_engine(cfg, "a.exe", 1, 1);
    // Baseline cap reached.
    let cap = engine.evaluate_tick(tick(
        3,
        15,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("b.exe", 2, 1, false, 10.0)],
    ));
    assert_eq!(cap[0].reason, DecisionReason::SteadyBaselineCapacityReached);

    // Invalid process name not echoed.
    let bad = engine.evaluate_tick(tick(
        4,
        20,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("secret\x07name", 3, 1, false, 10.0)],
    ));
    assert_eq!(bad[0].reason, DecisionReason::InvalidProcessName);
    assert!(bad[0].process_name.is_empty());
    assert_eq!(bad[0].created_at_token, 0);

    // Active updates cap tracks dropped_updates; tracked_events FIFO evicts e1.
    assert!(engine.on_update_detected(&update("e1", "KB1", 20)));
    assert!(engine.on_update_detected(&update("e2", "KB2", 25)));
    assert!(engine.on_update_detected(&update("e3", "KB3", 30)));
    assert!(engine.on_update_detected(&update("e1", "KB4", 35)));

    let d = engine.evaluate_tick(tick(
        5,
        35,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![
            sample("a.exe", 1, 1, false, 40.0),
            sample("a.exe", 2, 9, false, 40.0),
        ],
    ));
    assert_eq!(d[0].dropped_updates, 3);
    assert_eq!(d[0].related_updates, vec!["KB1"]);
    assert_eq!(d[1].reason, DecisionReason::TrackerCapacityReached);
    assert_eq!(d[1].related_updates, vec!["KB1"]);
    assert_eq!(d[1].dropped_updates, 3);

    // Oversized batch clears streaks and does not update last_tick_timestamp.
    let big = engine.evaluate_tick(tick(
        6,
        500,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![
            sample("a.exe", 1, 1, false, 40.0),
            sample("a.exe", 2, 2, false, 40.0),
            sample("a.exe", 3, 3, false, 40.0),
        ],
    ));
    assert_eq!(big.len(), 1);
    assert_eq!(big[0].reason, DecisionReason::BatchOversized);
    assert_eq!(big[0].created_at_token, 0);
    assert!(big[0].related_updates.is_empty());
    assert_eq!(big[0].dropped_updates, 0);

    // Next tick at t=40 (gap from t=35 is 5s, not rollback from t=500) starts streak at 1.
    let next = engine.evaluate_tick(tick(
        7,
        40,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("a.exe", 1, 1, false, 40.0)],
    ));
    assert_eq!(
        next[0].reason,
        DecisionReason::ObserveBreach {
            count: 1,
            threshold: 3
        }
    );
}

#[test]
fn batch_counts_as_one_tick() {
    let mut engine = warmup_engine(small_cfg(), "svc.exe", 10, 1);
    assert!(engine.on_update_detected(&update("e1", "KB1", 15)));
    let samples: Vec<ProcessSample> = (0..200)
        .map(|i| sample("svc.exe", 100 + i, 1, false, 10.0))
        .collect();
    let d1 = engine.evaluate_tick(tick(
        3,
        120,
        PowerContext::Ac,
        ActivityContext::Idle,
        samples,
    ));
    assert_eq!(d1.len(), 200);
    assert_eq!(d1[0].state, SystemState::Probation);
    // Batch with valid_samples_in_tick == 0 does not bump ticks.
    for (seq, secs) in [(4, 125), (5, 130), (6, 135)] {
        let bad = engine.evaluate_tick(tick(
            seq,
            secs,
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("svc.exe", 10, 1, false, f64::NAN)],
        ));
        assert_eq!(bad[0].state, SystemState::Probation);
    }
    let d2 = engine.evaluate_tick(tick(
        7,
        140,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 10.0)],
    ));
    assert_eq!(d2[0].state, SystemState::Probation);
    let d3 = engine.evaluate_tick(tick(
        8,
        145,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 10.0)],
    ));
    assert_eq!(d3[0].state, SystemState::Probation);
    let exited = engine.evaluate_tick(tick(
        9,
        150,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![sample("svc.exe", 10, 1, false, 10.0)],
    ));
    assert_eq!(exited[0].state, SystemState::Steady);
}

#[test]
fn sustained_breach_escalates() {
    let mut engine = warmup_engine(small_cfg(), "prod.exe", 10, 77);
    for i in 0..3 {
        let _ = engine.evaluate_tick(tick(
            3 + i,
            15 + i * 5,
            PowerContext::Ac,
            ActivityContext::Idle,
            vec![sample("test.exe", 20, 88, true, 10.0)],
        ));
    }
    assert!(engine.on_update_detected(&update("e1", "KB-99", 30)));

    let t1 = engine.evaluate_tick(tick(
        6,
        30,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![
            sample("prod.exe", 10, 77, false, 40.0),
            sample("test.exe", 20, 88, true, 40.0),
        ],
    ));
    assert_eq!(t1[0].action, Action::ObserveOnly);
    assert_eq!(
        t1[0].reason,
        DecisionReason::ObserveBreach {
            count: 1,
            threshold: 3
        }
    );

    let t2 = engine.evaluate_tick(tick(
        7,
        35,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![
            sample("prod.exe", 10, 77, false, 40.0),
            sample("test.exe", 20, 88, true, 40.0),
        ],
    ));
    assert_eq!(
        t2[0].reason,
        DecisionReason::ObserveBreach {
            count: 2,
            threshold: 3
        }
    );

    let t3 = engine.evaluate_tick(tick(
        8,
        40,
        PowerContext::Ac,
        ActivityContext::Idle,
        vec![
            sample("prod.exe", 10, 77, false, 40.0),
            sample("test.exe", 20, 88, true, 40.0),
        ],
    ));
    assert_eq!(t3[0].action, Action::AlertAndRecommend);
    assert_eq!(t3[0].reason, DecisionReason::SustainedRegressionAlert);
    assert_eq!(t3[0].created_at_token, 77);
    assert_eq!(t3[0].breach_duration, Some(Duration::from_secs(10)));
    assert_eq!(t3[0].related_updates, vec!["KB-99"]);

    assert_eq!(t3[1].action, Action::ThrottleTestProcess);
    assert_eq!(
        t3[1].reason,
        DecisionReason::SustainedRegressionThrottleTest
    );
    assert_eq!(t3[1].created_at_token, 88);
    assert_eq!(t3[1].breach_duration, Some(Duration::from_secs(10)));
    assert_eq!(t3[1].related_updates, vec!["KB-99"]);
    assert_eq!(t3[1].dropped_updates, 0);
}
