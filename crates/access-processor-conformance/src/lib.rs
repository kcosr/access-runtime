//! Deterministic, product-neutral processor exercisers for the unified
//! processor protocol.
//!
//! The crate scripts a receiver from a declarative [`Scenario`] and binds it
//! to a managed child process over
//! framed standard input/output ([`stdio`]) and a receiver-owned Unix domain
//! socket ([`uds`]). Both bindings run the same [`ScriptedProcessor`] on the
//! `access-processor-sdk` receiver role, so a caller can prove semantic
//! invariance across transports against the shared golden corpus.
//! The [`jsonl`] exerciser handles sequential request-only stdio separately.
//!
//! Scripted actions cover continue, replace, outputs, deny, terminal allow,
//! synthesis, prepared/finalization, observation acknowledgements, delays,
//! durable sections, never-respond, disconnect, and deliberate protocol
//! violations (malformed frames and results, stale revisions, capability
//! elevation) injected below the SDK by [`FaultStream`]. No vendor payload,
//! application policy, or model behavior exists here.
//!
//! Diagnostics are metadata-only records.

pub mod diagnostics;
pub mod faults;
pub mod jsonl;
pub mod processor;
pub mod scenario;
pub mod signal;
pub mod stdio;
#[cfg(unix)]
pub mod uds;

pub use diagnostics::{Diagnostics, Record};
pub use faults::{ArmedMutation, FaultController, FaultStream};
pub use processor::{ProcessorCounters, ScriptedProcessor};
pub use scenario::{
    Action, Admission, ClassPolicy, Content, EffectOptions, FinalizeMode, FinalizeOverride,
    FinalizePlan, FrameSelector, Literal, MatchFacts, Matcher, OutputSpec, Rule, Scenario,
    ScenarioError, SyntheticMessageSpec, WireEffect, WireFault, WireFrameKind,
};
pub use signal::ShutdownSignal;

use std::path::Path;

/// Loads and validates a scenario file.
///
/// # Errors
///
/// Returns a sanitized load, parse, or validation failure.
pub fn load_scenario(path: &Path) -> Result<Scenario, LoadError> {
    let text = std::fs::read(path).map_err(|_| LoadError::Read)?;
    let scenario: Scenario = serde_json::from_slice(&text).map_err(|_| LoadError::Parse)?;
    scenario.validate().map_err(LoadError::Invalid)?;
    Ok(scenario)
}

/// Scenario load failure without file content or parser text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoadError {
    /// The file could not be read.
    Read,
    /// The file is not a scenario document.
    Parse,
    /// The scenario failed validation.
    Invalid(ScenarioError),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read => formatter.write_str("scenario file could not be read"),
            Self::Parse => formatter.write_str("scenario file is not a scenario document"),
            Self::Invalid(error) => write!(formatter, "scenario is invalid: {error}"),
        }
    }
}

impl std::error::Error for LoadError {}
