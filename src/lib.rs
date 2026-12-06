#![forbid(unsafe_code)]
//! AI-domain orchestration boundaries over the approved generic Architect SDK.
//! No transport server, provider, worker runtime or semantic planner.
mod catalogue;
mod data;
mod execution;
mod metrics;
pub use catalogue::*;
pub use data::*;
pub use execution::*;
pub use loxi_ai_contracts as ai;
pub use loxi_architect_sdk as sdk;
pub use loxi_core as core;
pub use metrics::*;
pub use sdk::{Error, Result};

fn nonzero(d: core::Digest) -> bool {
    d.0 != [0; 32]
}
