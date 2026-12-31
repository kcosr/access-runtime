//! Connector-generic transparent TCP to AW Access Flow relay.
//!
//! Portable modules own semantic validation, connector contracts, resource
//! projection, and typed observations. Transparent source listeners require Linux
//! for both preparation and execution.
//!
//! This crate owns no Unix endpoint, product configuration, HTTP, ACL, DNS,
//! credential, signal, firewall, or process-exit behavior.

mod engine;
mod model;
mod original_destination;

#[cfg(test)]
mod tests;

pub use access_flow::AccessFlowPortPolicy;
pub use engine::{AccessFlowRelay, PreparedAccessFlowRelay, RunningAccessFlowRelay};
pub use model::{
    AccessFlowChannelFailure, AccessFlowChannelResourceCost, AccessFlowConnectContext,
    AccessFlowConnector, AccessFlowRelayEvent, AccessFlowRelayEventKind, AccessFlowRelayFailure,
    AccessFlowRelayFailureKind, AccessFlowRelayObserver, AccessFlowRelayPlan,
    AccessFlowRelayPlanError, AccessFlowRelayResourceBudget, AccessFlowRelayResourceProjection,
    AccessFlowRelayShutdown, AccessFlowRoute, AccessFlowRouteName, AccessFlowStreamFailure,
    ConnectionCloseCategory, NoopAccessFlowRelayObserver,
};
pub use original_destination::{OriginalDestinationFailure, original_destination};
