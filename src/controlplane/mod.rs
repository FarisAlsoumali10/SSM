#![forbid(unsafe_code)]

pub mod engine;

pub use engine::{
    upper_threshold, Action, ActivityContext, BaselineKey, BaselineStats, BreachTracker,
    ControlPlaneEngine, Decision, EngineConfig, InstanceKey, MetricValue, PowerContext,
    ProcessSample, SystemState, TickBatch, UpdateEvent,
};
