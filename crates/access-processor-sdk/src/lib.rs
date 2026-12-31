//! Receiver and caller roles of the unified processor protocol over
//! caller-owned byte streams.
//!
//! The crate owns the session handshake, concurrent bounded dispatch,
//! non-destructive cancellation, operation-keyed finalization, keyed
//! observation ordering, liveness, graceful shutdown, and sanitized protocol
//! error reporting for both peers of a processor session:
//!
//! - [`serve`] runs the **receiver** role (a processor such as the usage
//!   receiver or a conformance exerciser) over any `AsyncRead + AsyncWrite`
//!   stream, dispatching [`ProcessorHandler`] callbacks concurrently up to the
//!   negotiated in-flight count and byte budgets with header-first charged
//!   frame admission.
//! - [`connect`] runs the **caller** role (the proxy) and returns a cloneable
//!   [`CallerSession`] that invokes, cancels, finalizes, observes, pings, and
//!   shuts down against one negotiated physical session.
//!
//! Observation ordering and sequence integrity are independent per negotiated
//! binding subscription. Source keys retain the real exchange, source attempt,
//! and direction; projection keys retain the real exchange and observation
//! stream. Both include the binding identifier. A sibling binding's completion,
//! local omission, or blocked handler cannot close, taint, or serialize another
//! subscription. Repeated and skipped sequence values remain checked within
//! each binding; source and projection identifiers occupy separate namespaces.
//!
//! It deliberately owns no listener, socket path, subprocess, executor handle,
//! product configuration, or policy. Applications admit a connected stream and
//! hand it to one of the two roles. Session framing is
//! [`access_rpc_session`] framing v2; every metadata body is a strict
//! [`access_processor_protocol`] v2 message.
//!
//! # Diagnostics
//!
//! No error, counter, or `Debug` output in this crate carries payloads,
//! replacements, outputs, header or identity values, prompts, or raw parser
//! text. Failures are fixed classifications; protocol violations are reported
//! to the peer as a bounded registered [`ProtocolErrorCode`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use access_processor_protocol::{ProtocolError, ProtocolErrorCode, SessionClass, SessionLimits};
use access_rpc_session::{CorrelationError, Lane, SessionError, SessionLimits as FrameLimits};

mod admission;
mod caller;
mod control;
mod metrics;
mod receiver;
mod results;
mod writer;

pub use caller::{
    CallerConfig, CallerSession, CounterSnapshot, FinalizeError, InvocationReply, InvokeError,
    ObservationAck, ObservationReceipt, ObserveDisposition, PendingCall, PingError, SessionOutcome,
    ShutdownError, connect,
};
pub use control::{DurableSectionRefused, InvocationContext};
pub use metrics::{
    LATENCY_BUCKET_UPPER_BOUNDS, LatencyMetric, LatencyOutcome, LatencyOutcomeCounts,
    LatencySnapshot, LatencyTimer, ReceiverLatencySnapshot, ReceiverMetrics,
    ReceiverMetricsSnapshot, ReceiverPhase, ReceiverPoolKind, ReceiverPoolSnapshot,
    ReceiverRegistryFailureSnapshot,
};
pub use receiver::{
    ActiveOutput, FamilyRegistry, FinalizeDisposition, HandlerFailure, ObservationOutcome,
    ProcessorHandler, ReceiverConfig, SessionAdmission, SessionRejection, serve,
};
pub use results::{effects, failure, needs_content, outside_scope, supported, unknown};

/// Registered failure code the receiver answers when an invocation's
/// remaining budget expires (`failure { code: deadline }`).
pub const DEADLINE_FAILURE_CODE: &str = "deadline";
/// Registered failure code the receiver answers when a durable section
/// exceeds its granted ceiling and is detached.
pub const DURABLE_TIMEOUT_FAILURE_CODE: &str = "durable_timeout";
/// Registered failure code substituted for an invalid handler result.
pub const INTERNAL_ERROR_CODE: &str = "internal_error";
/// Registered failure code the receiver answers immediately when an
/// invocation arrives while its admission pool is at capacity
/// (`failure { code: receiver_overloaded, retryable: true }`, or the
/// retryable observation rejection of the same code).
pub const RECEIVER_OVERLOADED_CODE: &str = "receiver_overloaded";

/// Normal terminal condition of a served receiver session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionEnd {
    /// The caller completed the explicit shutdown exchange.
    Shutdown,
    /// The application requested bounded local shutdown.
    LocalShutdown,
    /// The stream reached a clean frame boundary EOF.
    Disconnected,
}

/// Sanitized session failure shared by both roles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SdkError {
    /// Configuration is internally invalid.
    InvalidConfig,
    /// The stream ended before the handshake completed.
    HandshakeIo,
    /// The handshake did not complete within its bounded time.
    HandshakeTimeout,
    /// Session framing failed.
    Session(SessionError),
    /// Semantic decoding, negotiation, or cross-validation failed.
    Protocol(ProtocolError),
    /// Bounded correlation lifecycle management failed.
    Correlation(CorrelationError),
    /// A frame kind was not legal in the current state.
    UnexpectedFrame,
    /// The semantic session class does not match the framing lane.
    WrongLane,
    /// The peer reported a fatal protocol violation.
    PeerProtocolError(ProtocolErrorCode),
    /// The peer stopped answering liveness probes.
    PeerWedged,
    /// The receiver application rejected the session.
    SessionRejected,
    /// A required binding was not accepted by the receiver.
    MissingBinding,
    /// A spawned task failed unexpectedly.
    Task,
    /// The session is closed.
    Closed,
}

impl Display for SdkError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidConfig => "invalid processor SDK configuration",
            Self::HandshakeIo => "processor session handshake could not be read",
            Self::HandshakeTimeout => "processor session handshake timed out",
            Self::Session(_) => "processor session framing failed",
            Self::Protocol(_) => "processor semantic protocol failed",
            Self::Correlation(_) => "processor correlation lifecycle failed",
            Self::UnexpectedFrame => "unexpected processor session frame",
            Self::WrongLane => "processor session class does not match its lane",
            Self::PeerProtocolError(_) => "peer reported a fatal protocol error",
            Self::PeerWedged => "peer stopped answering liveness probes",
            Self::SessionRejected => "processor session was rejected",
            Self::MissingBinding => "a required binding was not accepted",
            Self::Task => "processor session task failed",
            Self::Closed => "processor session is closed",
        })
    }
}

impl Error for SdkError {}

impl From<SessionError> for SdkError {
    fn from(value: SessionError) -> Self {
        Self::Session(value)
    }
}

impl From<ProtocolError> for SdkError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

impl From<CorrelationError> for SdkError {
    fn from(value: CorrelationError) -> Self {
        Self::Correlation(value)
    }
}

/// Derives the framing v2 byte ceilings both peers apply to one session from
/// its semantic limits.
///
/// Invocation metadata is bounded by `metadata_bytes`, concatenated
/// attachments by `attachment_bytes_total`, the aggregate body by their sum,
/// and every control kind by `metadata_bytes`.
///
/// # Errors
///
/// Returns [`SdkError::InvalidConfig`] when a ceiling is not representable
/// in a frame header.
pub fn frame_limits(limits: &SessionLimits) -> Result<FrameLimits, SdkError> {
    let metadata = u32::try_from(limits.metadata_bytes).map_err(|_| SdkError::InvalidConfig)?;
    let attachments =
        u32::try_from(limits.attachment_bytes_total).map_err(|_| SdkError::InvalidConfig)?;
    let body = metadata
        .checked_add(attachments)
        .ok_or(SdkError::InvalidConfig)?;
    FrameLimits::new(metadata, attachments, body, metadata).map_err(|_| SdkError::InvalidConfig)
}

/// Checks that the aggregate in-flight byte budget is representable exactly
/// and can admit at least one otherwise maximum-sized invocation body.
///
/// # Errors
///
/// Returns [`SdkError::InvalidConfig`] when `in_flight_bytes` exceeds the
/// pool's exact `u32` range or is smaller than one maximum frame body.
pub fn pool_limits(limits: &SessionLimits) -> Result<(), SdkError> {
    let in_flight_bytes =
        u32::try_from(limits.in_flight_bytes).map_err(|_| SdkError::InvalidConfig)?;
    let maximum_body = limits
        .metadata_bytes
        .checked_add(limits.attachment_bytes_total)
        .ok_or(SdkError::InvalidConfig)?;
    if u64::from(in_flight_bytes) < maximum_body {
        return Err(SdkError::InvalidConfig);
    }
    Ok(())
}

/// Returns the framing lane of a session class.
#[must_use]
pub const fn lane_for(class: SessionClass) -> Lane {
    match class {
        SessionClass::Active => Lane::Authorize,
        SessionClass::Observe => Lane::Observe,
    }
}

/// Returns the session class of a framing lane.
#[must_use]
pub const fn class_for(lane: Lane) -> SessionClass {
    match lane {
        Lane::Authorize => SessionClass::Active,
        Lane::Observe => SessionClass::Observe,
    }
}

#[cfg(test)]
mod tests;
