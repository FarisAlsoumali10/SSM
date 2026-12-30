#![forbid(unsafe_code)]

mod engine;

pub use engine::{
    Action, ActivityContext, ConfigError, ControlPlaneEngine, Decision, DecisionReason,
    EngineConfig, MetricValue, PowerContext, ProcessSample, SystemState, TickBatch, UpdateEvent,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod engine_tests;
