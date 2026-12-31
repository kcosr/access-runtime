//! Caller role: session initiation and negotiation, charged invocation,
//! best-effort cancellation, idempotent finalization, bounded nonblocking
//! observation delivery with gap tracking, liveness, shutdown, and
//! sanitized protocol-error handling.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use access_processor_protocol::{
    Binding, Cancel, CancelReason, Direction, Finalize, FinalizeAck, FinalizeState, Hello,
    HelloAck, Invocation, NegotiatedSession, ObservationIntegrity, ProtocolError,
    ProtocolErrorCode, ProtocolErrorMessage, ProtocolLimits, ResultMessage, SensitiveAttachments,
    SequenceError, SequenceKey, SequenceTracker, Shutdown, ShutdownAck, ShutdownMode, bounds,
    decode, encode, negotiate, validate_invocation, validate_reconnect, validate_result,
    validate_result_attachment_region,
};
use access_rpc_session::{
    AdmissionDenied, CorrelationError, CorrelationId, CorrelationRegistry, Frame, FrameAdmission,
    FrameHeader, FrameKind, Lane, ReplyDisposition, SessionError, SessionLimits as FrameLimits,
    UnchargedAdmission, read_frame, write_frame,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until, timeout, timeout_at};
use zeroize::Zeroizing;

use crate::admission::{Charge, Pool, SharedCharge};
use crate::writer::{FrameWriter, WriterFailure, writer_failed};
use crate::{SdkError, frame_limits, lane_for, pool_limits};

const DEFAULT_RETIRED_LIMIT: usize = 4096;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_LIVENESS_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_WRITER_PROGRESS_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_OBSERVATION_ACK_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_TERMINAL_RESERVE: usize = 64;
const DEFAULT_DEADLINE_HEADROOM: Duration = Duration::from_millis(100);
const DEFAULT_MAX_TRACKED_STREAMS: usize = 65_536;
const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

/// Caller session policy.
#[derive(Clone, Debug)]
pub struct CallerConfig {
    hello: Hello,
    required_bindings: Vec<String>,
    activated: Option<NegotiatedSession>,
    retired_limit: usize,
    handshake_timeout: Duration,
    liveness_interval: Option<Duration>,
    liveness_timeout: Duration,
    observation_ack_timeout: Duration,
    terminal_reserve: usize,
    max_tracked_streams: usize,
    deadline_headroom: Duration,
    writer_progress_timeout: Duration,
}

impl CallerConfig {
    /// Creates a policy that requires every offered binding to be accepted.
    ///
    /// # Errors
    ///
    /// Rejects a hello that does not validate or whose aggregate byte
    /// budgets the admission pools cannot represent exactly.
    pub fn new(hello: Hello) -> Result<Self, SdkError> {
        access_processor_protocol::Message::validate(&hello)?;
        frame_limits(&hello.limits)?;
        pool_limits(&hello.limits)?;
        for binding in &hello.bindings {
            if let Binding::TrafficObserve(observer) = binding {
                u32::try_from(observer.limits.bytes).map_err(|_| SdkError::InvalidConfig)?;
            }
        }
        let required_bindings = hello
            .bindings
            .iter()
            .map(|binding| binding.id().to_owned())
            .collect();
        Ok(Self {
            hello,
            required_bindings,
            activated: None,
            retired_limit: DEFAULT_RETIRED_LIMIT,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            liveness_interval: None,
            liveness_timeout: DEFAULT_LIVENESS_TIMEOUT,
            observation_ack_timeout: DEFAULT_OBSERVATION_ACK_TIMEOUT,
            terminal_reserve: DEFAULT_TERMINAL_RESERVE,
            max_tracked_streams: DEFAULT_MAX_TRACKED_STREAMS,
            deadline_headroom: DEFAULT_DEADLINE_HEADROOM,
            writer_progress_timeout: DEFAULT_WRITER_PROGRESS_TIMEOUT,
        })
    }

    /// Limits the wait for write progress and for the final flush. Each
    /// successful write resets the timer. A timeout declares
    /// the receiver wedged and forcibly closes the
    /// session ([`SessionOutcome::PeerWedged`]).
    #[must_use]
    pub const fn with_writer_progress_timeout(mut self, timeout: Duration) -> Self {
        self.writer_progress_timeout = timeout;
        self
    }

    /// Names the bindings whose rejection fails activation; the others are
    /// optional.
    #[must_use]
    pub fn with_required_bindings(mut self, required: Vec<String>) -> Self {
        self.required_bindings = required;
        self
    }

    /// Requires the negotiated contract to reproduce a previously activated
    /// contract of the same family (reconnect).
    #[must_use]
    pub fn with_activated(mut self, activated: NegotiatedSession) -> Self {
        self.activated = Some(activated);
        self
    }

    /// Sets the detailed correlation-retirement history size.
    ///
    /// # Errors
    ///
    /// Rejects zero.
    pub fn with_retired_limit(mut self, retired_limit: usize) -> Result<Self, SdkError> {
        if retired_limit == 0 {
            return Err(SdkError::InvalidConfig);
        }
        self.retired_limit = retired_limit;
        Ok(self)
    }

    /// Bounds independently tracked observation sequence spaces and recently
    /// completed-key tombstones.
    ///
    /// # Errors
    ///
    /// Rejects zero.
    pub fn with_max_tracked_streams(
        mut self,
        max_tracked_streams: usize,
    ) -> Result<Self, SdkError> {
        if max_tracked_streams == 0 {
            return Err(SdkError::InvalidConfig);
        }
        self.max_tracked_streams = max_tracked_streams;
        Ok(self)
    }

    /// Bounds the hello exchange.
    #[must_use]
    pub const fn with_handshake_timeout(mut self, handshake_timeout: Duration) -> Self {
        self.handshake_timeout = handshake_timeout;
        self
    }

    /// Enables periodic liveness probes: a `ping` every `interval` whose
    /// `pong` must arrive within `timeout`, otherwise the peer is declared
    /// wedged and the session is forcibly closed.
    #[must_use]
    pub const fn with_liveness(mut self, interval: Duration, timeout: Duration) -> Self {
        self.liveness_interval = Some(interval);
        self.liveness_timeout = timeout;
        self
    }

    /// Bounds how long an observation waits for its acknowledgement before
    /// its admission is released and it is counted as lost.
    #[must_use]
    pub const fn with_observation_ack_timeout(mut self, timeout: Duration) -> Self {
        self.observation_ack_timeout = timeout;
        self
    }

    /// Sets the number of terminal observation markers that can be delivered
    /// while the regular observation budget is saturated.
    #[must_use]
    pub const fn with_terminal_reserve(mut self, reserve: usize) -> Self {
        self.terminal_reserve = reserve;
        self
    }

    /// Sets how long after an invocation's `remaining_budget_ms` the caller
    /// keeps waiting for the receiver's own deadline failure before it
    /// cancels and tombstones the correlation locally.
    #[must_use]
    pub const fn with_deadline_headroom(mut self, headroom: Duration) -> Self {
        self.deadline_headroom = headroom;
        self
    }

    /// Returns the hello this caller offers.
    #[must_use]
    pub const fn hello(&self) -> &Hello {
        &self.hello
    }
}

/// Why a caller session ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionOutcome {
    /// The shutdown exchange completed.
    Shutdown,
    /// The receiver closed the stream.
    Disconnected,
    /// Framing failed.
    Session(SessionError),
    /// The receiver violated the protocol; a fatal report was sent.
    Protocol(ProtocolError),
    /// The receiver reported a fatal protocol error.
    PeerProtocolError(ProtocolErrorCode),
    /// A liveness deadline expired and the session was forcibly closed.
    PeerWedged,
    /// The caller closed the session locally.
    Closed,
}

/// Failure of one active invocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvokeError {
    /// The session's invocation or retained-result budget is exhausted.
    AtCapacity(AdmissionDenied),
    /// The invocation does not fit the negotiated contract or bounds.
    Invalid(ProtocolError),
    /// The invocation's budget expired; a `cancel` was sent and the
    /// correlation tombstoned.
    Deadline,
    /// The invocation was cancelled locally.
    Cancelled,
    /// The receiver's result violated the protocol; the session is closing.
    Protocol(ProtocolError),
    /// The session ended before a result arrived.
    Closed(SessionOutcome),
}

impl Display for InvokeError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::AtCapacity(_) => "invocation admission is at capacity",
            Self::Invalid(_) => "invocation does not fit the negotiated contract",
            Self::Deadline => "invocation deadline expired",
            Self::Cancelled => "invocation was cancelled",
            Self::Protocol(_) => "receiver result violated the protocol",
            Self::Closed(_) => "session ended before the result arrived",
        })
    }
}

impl Error for InvokeError {}

/// Failure of one finalization attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FinalizeError {
    /// The finalize message is invalid.
    Invalid(ProtocolError),
    /// The dedicated finalize budget stayed exhausted for the whole timeout.
    AtCapacity,
    /// No acknowledgement arrived in time; retry with the same message.
    Timeout,
    /// The receiver's acknowledgement violated the protocol.
    Protocol(ProtocolError),
    /// The session ended before an acknowledgement arrived.
    Closed(SessionOutcome),
}

impl Display for FinalizeError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Invalid(_) => "finalize message is invalid",
            Self::AtCapacity => "finalize budget is exhausted",
            Self::Timeout => "finalize acknowledgement timed out",
            Self::Protocol(_) => "receiver finalize acknowledgement violated the protocol",
            Self::Closed(_) => "session ended before the finalize acknowledgement arrived",
        })
    }
}

impl Error for FinalizeError {}

/// Failure of one liveness probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PingError {
    /// No `pong` arrived in time; the session was forcibly closed.
    Timeout,
    /// The session ended first.
    Closed(SessionOutcome),
}

impl Display for PingError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Timeout => "liveness probe timed out",
            Self::Closed(_) => "session ended before the probe was answered",
        })
    }
}

impl Error for PingError {}

/// Failure of the shutdown exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownError {
    /// The shutdown message is invalid.
    Invalid(ProtocolError),
    /// No acknowledgement arrived within the budget; the session was
    /// forcibly closed.
    Timeout,
    /// The receiver's acknowledgement violated the protocol.
    Protocol(ProtocolError),
    /// The session ended first.
    Closed(SessionOutcome),
}

impl Display for ShutdownError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Invalid(_) => "shutdown message is invalid",
            Self::Timeout => "shutdown acknowledgement timed out",
            Self::Protocol(_) => "receiver shutdown acknowledgement violated the protocol",
            Self::Closed(_) => "session ended before the shutdown acknowledgement arrived",
        })
    }
}

impl Error for ShutdownError {}

/// A validated result together with its attachments.
#[derive(Debug)]
pub struct InvocationReply {
    /// The result, validated against the pending invocation and contract.
    pub result: ResultMessage,
    /// The result's attachments split exactly by its descriptors.
    pub attachments: SensitiveAttachments,
    /// Holds the exact inbound result admission until the reply is dropped.
    _charge: SharedCharge,
}

/// How an observation delivery was admitted.
#[derive(Debug)]
pub enum ObserveDisposition {
    /// The record was written; the receipt resolves with its acknowledgement.
    Admitted(ObservationReceipt),
    /// Admission was saturated; the record was dropped and its stream marked
    /// `gap`.
    Dropped(AdmissionDenied),
    /// The invocation does not fit the negotiated contract.
    Invalid(ProtocolError),
    /// The session is closed.
    Closed,
}

/// Acknowledgement of one delivered observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObservationAck {
    /// The receiver processed (or durably committed) the record.
    Processed {
        /// Bounded reason code, if any.
        reason_code: Option<String>,
    },
    /// The receiver rejected the record retryably.
    RejectedRetryable {
        /// Bounded code.
        code: String,
        /// Retry hint in milliseconds.
        retry_after_ms: Option<u64>,
    },
    /// The receiver rejected the record permanently.
    RejectedPermanent {
        /// Bounded code.
        code: String,
    },
    /// No acknowledgement arrived before the session closed or the
    /// acknowledgement timeout expired.
    Lost,
}

/// Resolves with the receiver's acknowledgement of one observation.
///
/// An acknowledgement must be an observation-class result that repeats the
/// observation's event and operation identity exactly; any other reply is a
/// fatal protocol violation that ends the session, and the receipt then
/// resolves [`ObservationAck::Lost`].
#[derive(Debug)]
pub struct ObservationReceipt {
    receiver: oneshot::Receiver<ObservationAck>,
}

impl ObservationReceipt {
    /// Waits for the acknowledgement.
    pub async fn acknowledged(self) -> ObservationAck {
        self.receiver.await.unwrap_or(ObservationAck::Lost)
    }
}

/// Snapshot of the session's exposed counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CounterSnapshot {
    /// Results accepted for pending invocations.
    pub results_accepted: u64,
    /// `result` frames for retired or tombstoned correlations, ignored.
    pub late_results: u64,
    /// `finalize_ack` frames for retired correlations, ignored.
    pub late_finalize_acks: u64,
    /// `cancel` frames sent.
    pub cancels_sent: u64,
    /// Invocations whose deadline expired.
    pub deadlines: u64,
    /// Observations dropped at admission (each marks a stream gap).
    pub observation_gaps: u64,
    /// Terminal observation markers dropped even from the reserve.
    pub terminal_marker_drops: u64,
    /// Observations written.
    pub observations_delivered: u64,
    /// Observations acknowledged `processed`.
    pub observations_processed: u64,
    /// Observations acknowledged `rejected_retryable`.
    pub observations_rejected_retryable: u64,
    /// Observations acknowledged `rejected_permanent`.
    pub observations_rejected_permanent: u64,
    /// Observations whose acknowledgement never arrived.
    pub observations_lost: u64,
    /// Sessions forcibly closed for a wedged peer.
    pub forced_closures: u64,
    /// Fatal protocol errors received from the receiver.
    pub protocol_errors_received: u64,
    /// Fatal protocol errors sent to the receiver.
    pub protocol_errors_sent: u64,
    /// Finalization acknowledgements by state, indexed as
    /// [`FinalizeState::ALL`].
    pub finalize_states: [u64; 8],
}

impl CounterSnapshot {
    /// Returns the number of acknowledgements with `state`.
    #[must_use]
    pub fn finalize_state(&self, state: FinalizeState) -> u64 {
        FinalizeState::ALL
            .iter()
            .position(|candidate| *candidate == state)
            .map_or(0, |index| self.finalize_states[index])
    }
}

#[derive(Default)]
struct Counters {
    results_accepted: AtomicU64,
    late_results: AtomicU64,
    late_finalize_acks: AtomicU64,
    cancels_sent: AtomicU64,
    deadlines: AtomicU64,
    observation_gaps: AtomicU64,
    terminal_marker_drops: AtomicU64,
    observations_delivered: AtomicU64,
    observations_processed: AtomicU64,
    observations_rejected_retryable: AtomicU64,
    observations_rejected_permanent: AtomicU64,
    observations_lost: AtomicU64,
    forced_closures: AtomicU64,
    protocol_errors_received: AtomicU64,
    protocol_errors_sent: AtomicU64,
    finalize_states: [AtomicU64; 8],
}

impl Counters {
    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::AcqRel);
    }

    fn finalize_state(&self, state: FinalizeState) {
        if let Some(index) = FinalizeState::ALL
            .iter()
            .position(|candidate| *candidate == state)
        {
            Self::bump(&self.finalize_states[index]);
        }
    }

    fn snapshot(&self) -> CounterSnapshot {
        let load = |counter: &AtomicU64| counter.load(Ordering::Acquire);
        let mut finalize_states = [0; 8];
        for (slot, counter) in finalize_states.iter_mut().zip(&self.finalize_states) {
            *slot = load(counter);
        }
        CounterSnapshot {
            results_accepted: load(&self.results_accepted),
            late_results: load(&self.late_results),
            late_finalize_acks: load(&self.late_finalize_acks),
            cancels_sent: load(&self.cancels_sent),
            deadlines: load(&self.deadlines),
            observation_gaps: load(&self.observation_gaps),
            terminal_marker_drops: load(&self.terminal_marker_drops),
            observations_delivered: load(&self.observations_delivered),
            observations_processed: load(&self.observations_processed),
            observations_rejected_retryable: load(&self.observations_rejected_retryable),
            observations_rejected_permanent: load(&self.observations_rejected_permanent),
            observations_lost: load(&self.observations_lost),
            forced_closures: load(&self.forced_closures),
            protocol_errors_received: load(&self.protocol_errors_received),
            protocol_errors_sent: load(&self.protocol_errors_sent),
            finalize_states,
        }
    }
}

// ---- commands and driver

enum Reply {
    Validated(Box<InvocationReply>),
    AtCapacity(AdmissionDenied),
    Protocol(ProtocolError),
    Cancelled,
    Closed(SessionOutcome),
}

enum FinalizeReply {
    Validated(FinalizeAck),
    Protocol(ProtocolError),
    TimedOut,
    Closed(SessionOutcome),
}

enum Command {
    Invoke {
        correlation: CorrelationId,
        frame: Frame,
        invocation: Invocation,
        reply: oneshot::Sender<Reply>,
    },
    Observe {
        correlation: CorrelationId,
        frame: Frame,
        charges: Vec<Charge>,
        invocation: Invocation,
        identity: ObservationIdentity,
        reply: oneshot::Sender<ObservationAck>,
        deadline: Instant,
    },
    Cancel {
        correlation: CorrelationId,
        reason: CancelReason,
    },
    Finalize {
        correlation: CorrelationId,
        frame: Frame,
        finalize: Finalize,
        reply: oneshot::Sender<FinalizeReply>,
        deadline: Instant,
    },
    ExpireFinalize {
        correlation: CorrelationId,
    },
    Ping {
        registered: oneshot::Sender<u64>,
    },
    Shutdown {
        frame: Frame,
        reply: oneshot::Sender<Result<ShutdownAck, ShutdownError>>,
        deadline: Instant,
    },
    Close,
}

/// The identity an acknowledgement must repeat exactly.
struct ObservationIdentity {
    event_id: String,
    operation_id: String,
}

struct PreparedObservation {
    metadata: Vec<u8>,
    projected: u32,
    key: Option<SequenceKey>,
    sequence: Option<u64>,
    terminal: bool,
}

struct CallerPoolPlan {
    ordinary_count: usize,
    ordinary_bytes: u64,
    terminal_count: usize,
    terminal_bytes: u64,
}

struct PendingObservation {
    _charges: Vec<Charge>,
    identity: ObservationIdentity,
    invocation: Invocation,
    reply: oneshot::Sender<ObservationAck>,
    deadline: Instant,
}

struct PendingFinalize {
    reply: oneshot::Sender<FinalizeReply>,
    finalize: Finalize,
    deadline: Instant,
}

/// Cancellation-safe ownership of one finalization correlation and permit.
/// The correlation is retired synchronously if the caller future disappears.
struct FinalizeAttempt {
    shared: Arc<Shared>,
    commands: mpsc::Sender<Command>,
    correlation: CorrelationId,
    _permit: OwnedSemaphorePermit,
    settled: bool,
}

impl Drop for FinalizeAttempt {
    fn drop(&mut self) {
        if !self.settled {
            let _ = self
                .shared
                .registry(|registry| registry.complete_finalize(self.correlation));
            let _ = self.commands.try_send(Command::ExpireFinalize {
                correlation: self.correlation,
            });
        }
    }
}

enum ReaderEvent {
    Frame(Box<Frame>, SharedCharge),
    Eof,
    Failed(SessionError),
}

struct Shared {
    session: NegotiatedSession,
    lane: Lane,
    limits: FrameLimits,
    protocol_limits: ProtocolLimits,
    registry: Mutex<CorrelationRegistry>,
    invoke_pool: Pool,
    terminal_pool: Pool,
    binding_pools: HashMap<String, Pool>,
    result_pool: Pool,
    finalize_budget: Arc<Semaphore>,
    tracker: Mutex<SequenceTracker>,
    counters: Counters,
    outcome: watch::Sender<Option<SessionOutcome>>,
    closing: AtomicBool,
    ping_generation: watch::Sender<u64>,
    observation_ack_timeout: Duration,
    deadline_headroom: Duration,
}

impl Shared {
    fn metadata_bound(&self) -> usize {
        self.protocol_limits.metadata_bytes
    }

    fn frame(
        &self,
        kind: FrameKind,
        correlation: Option<CorrelationId>,
        metadata: Vec<u8>,
        attachments: Vec<u8>,
    ) -> Result<Frame, SessionError> {
        Frame::new(
            kind,
            self.lane,
            correlation,
            metadata,
            attachments,
            self.limits,
        )
    }

    fn outcome(&self) -> Option<SessionOutcome> {
        *self.outcome.borrow()
    }

    fn registry<T>(&self, operation: impl FnOnce(&mut CorrelationRegistry) -> T) -> T {
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        operation(&mut registry)
    }

    fn tracker<T>(&self, operation: impl FnOnce(&mut SequenceTracker) -> T) -> T {
        let mut tracker = self
            .tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        operation(&mut tracker)
    }
}

/// A cloneable handle to one negotiated caller session.
#[derive(Clone)]
pub struct CallerSession {
    shared: Arc<Shared>,
    commands: mpsc::Sender<Command>,
}

impl fmt::Debug for CallerSession {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallerSession")
            .field("class", &self.shared.session.class())
            .field("outcome", &self.shared.outcome())
            .finish_non_exhaustive()
    }
}

/// One dispatched active invocation awaiting its result.
///
/// Dropping the call before it settles sends a best-effort `cancel` with
/// reason `caller_cancelled` and tombstones the correlation.
pub struct PendingCall {
    session: CallerSession,
    correlation: CorrelationId,
    receiver: oneshot::Receiver<Reply>,
    deadline: Instant,
    _charge: Charge,
    settled: bool,
}

impl fmt::Debug for PendingCall {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingCall")
            .field("correlation", &self.correlation)
            .field("settled", &self.settled)
            .finish_non_exhaustive()
    }
}

impl PendingCall {
    /// Returns the wire correlation, usable with [`CallerSession::cancel`].
    #[must_use]
    pub const fn correlation(&self) -> CorrelationId {
        self.correlation
    }

    /// Waits for the validated result, the deadline, cancellation, or session
    /// end.
    ///
    /// # Errors
    ///
    /// Returns the sanitized failure; on a deadline a `cancel` with reason
    /// `deadline` is sent first.
    pub async fn wait(mut self) -> Result<InvocationReply, InvokeError> {
        let outcome = {
            let expiry = sleep_until(self.deadline);
            tokio::pin!(expiry);
            tokio::select! {
                biased;
                reply = &mut self.receiver => match reply {
                    Ok(reply) => reply,
                    Err(_) => Reply::Closed(self.session.shared.outcome().unwrap_or(SessionOutcome::Closed)),
                },
                () = &mut expiry => {
                    self.settled = true;
                    Counters::bump(&self.session.shared.counters.deadlines);
                    self.session
                        .send_cancel_best_effort(self.correlation, CancelReason::Deadline);
                    return Err(InvokeError::Deadline);
                }
            }
        };
        self.settled = true;
        match outcome {
            Reply::Validated(reply) => Ok(*reply),
            Reply::AtCapacity(denied) => Err(InvokeError::AtCapacity(denied)),
            Reply::Protocol(error) => Err(InvokeError::Protocol(error)),
            Reply::Cancelled => Err(InvokeError::Cancelled),
            Reply::Closed(outcome) => Err(InvokeError::Closed(outcome)),
        }
    }
}

impl Drop for PendingCall {
    fn drop(&mut self) {
        if !self.settled {
            // Tombstone synchronously so a late result is ignored even when
            // the best-effort cancel frame cannot be queued.
            let pending = self
                .session
                .shared
                .registry(|registry| registry.cancel(self.correlation));
            if pending == Ok(true) {
                let _ = self.session.commands.try_send(Command::Cancel {
                    correlation: self.correlation,
                    reason: CancelReason::CallerCancelled,
                });
            }
        }
    }
}

impl CallerSession {
    /// Returns the activated effective contract.
    #[must_use]
    pub fn contract(&self) -> &NegotiatedSession {
        &self.shared.session
    }

    /// Returns a counter snapshot.
    #[must_use]
    pub fn counters(&self) -> CounterSnapshot {
        self.shared.counters.snapshot()
    }

    /// Returns why the session ended, if it has.
    #[must_use]
    pub fn outcome(&self) -> Option<SessionOutcome> {
        self.shared.outcome()
    }

    /// Reports whether closing has begun and new operation admission is closed.
    ///
    /// This reads an atomic flag without acquiring the outcome notification
    /// lock. It can become true before a final [`SessionOutcome`] is available,
    /// including while graceful shutdown is still in progress. False is a
    /// momentary observation, not a reservation for a subsequent operation.
    #[must_use]
    pub fn is_closing(&self) -> bool {
        self.shared.closing.load(Ordering::Acquire)
    }

    /// Resolves when the session has ended.
    pub async fn ended(&self) -> SessionOutcome {
        let mut watcher = self.shared.outcome.subscribe();
        loop {
            if let Some(outcome) = *watcher.borrow_and_update() {
                return outcome;
            }
            if watcher.changed().await.is_err() {
                return self.shared.outcome().unwrap_or(SessionOutcome::Closed);
            }
        }
    }

    /// Reports the integrity the terminal record of an observation stream
    /// must carry.
    #[must_use]
    pub fn stream_integrity(&self, key: &SequenceKey) -> ObservationIntegrity {
        self.shared.tracker(|tracker| tracker.integrity(key))
    }

    /// Dispatches one active invocation with charged admission: one
    /// in-flight count permit, then exactly the projected metadata plus
    /// attachment bytes, are reserved before the frame is built.
    ///
    /// The metadata is encoded before the charge so the projected byte
    /// permit is exact; that transient encoding is bounded by the negotiated
    /// `metadata_bytes` and is released immediately when admission is
    /// refused. Only the attachment copy waits for the charge.
    ///
    /// `attachments` is the raw attachment region in descriptor order. The
    /// returned call resolves with the validated result or fails after
    /// `invocation.remaining_budget_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`InvokeError::Invalid`] when the invocation does not fit the
    /// contract, [`InvokeError::AtCapacity`] immediately when admission is
    /// exhausted, and [`InvokeError::Closed`] when the session has ended.
    pub fn invoke(
        &self,
        invocation: &Invocation,
        attachments: &[u8],
    ) -> Result<PendingCall, InvokeError> {
        if let Some(outcome) = self.shared.outcome() {
            return Err(InvokeError::Closed(outcome));
        }
        if self.shared.closing.load(Ordering::Acquire) {
            return Err(InvokeError::Closed(SessionOutcome::Closed));
        }
        if !invocation.is_active() {
            return Err(InvokeError::Invalid(ProtocolError::WrongResultClass));
        }
        let shared = &self.shared;
        validate_invocation(invocation, &shared.session, shared.protocol_limits)
            .map_err(InvokeError::Invalid)?;
        let declared = declared_length(invocation).ok_or(InvokeError::Invalid(
            ProtocolError::AttachmentLengthMismatch,
        ))?;
        if declared != attachments.len() {
            return Err(InvokeError::Invalid(
                ProtocolError::AttachmentLengthMismatch,
            ));
        }
        let metadata = encode(invocation, shared.metadata_bound()).map_err(InvokeError::Invalid)?;
        let projected = projected_bytes(metadata.len(), attachments.len())
            .ok_or(InvokeError::Invalid(ProtocolError::LimitExceeded))?;
        let charge = shared
            .invoke_pool
            .try_acquire(projected)
            .map_err(InvokeError::AtCapacity)?;
        let correlation =
            shared
                .registry(CorrelationRegistry::begin)
                .map_err(|error| match error {
                    CorrelationError::AtCapacity => {
                        InvokeError::AtCapacity(AdmissionDenied::CountExhausted)
                    }
                    _ => InvokeError::Closed(SessionOutcome::Closed),
                })?;
        let frame = shared
            .frame(
                FrameKind::Invoke,
                Some(correlation),
                metadata,
                attachments.to_vec(),
            )
            .map_err(|_| InvokeError::Invalid(ProtocolError::LimitExceeded))?;
        let budget = invocation.remaining_budget_ms.unwrap_or(0);
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(budget))
            .and_then(|deadline| deadline.checked_add(shared.deadline_headroom))
            .unwrap_or_else(Instant::now);
        let (sender, receiver) = oneshot::channel();
        if self
            .commands
            .try_send(Command::Invoke {
                correlation,
                frame,
                invocation: invocation.clone(),
                reply: sender,
            })
            .is_err()
        {
            let _ = shared.registry(|registry| registry.cancel(correlation));
            return Err(shared.outcome().map_or(
                InvokeError::AtCapacity(AdmissionDenied::Refused),
                InvokeError::Closed,
            ));
        }
        Ok(PendingCall {
            session: self.clone(),
            correlation,
            receiver,
            deadline,
            _charge: charge,
            settled: false,
        })
    }

    /// Sends a best-effort `cancel` for a pending invocation and tombstones
    /// its correlation; late results are ignored and counted.
    pub async fn cancel(&self, correlation: CorrelationId, reason: CancelReason) {
        let pending = self
            .shared
            .registry(|registry| registry.cancel(correlation));
        if pending == Ok(true) {
            let _ = self
                .commands
                .send(Command::Cancel {
                    correlation,
                    reason,
                })
                .await;
        }
    }

    fn send_cancel_best_effort(&self, correlation: CorrelationId, reason: CancelReason) {
        let pending = self
            .shared
            .registry(|registry| registry.cancel(correlation));
        if pending == Ok(true) {
            let _ = self.commands.try_send(Command::Cancel {
                correlation,
                reason,
            });
        }
    }

    /// Sends one finalization attempt on a fresh correlation and waits at
    /// most `timeout` for its acknowledgement.
    ///
    /// Retrying after [`FinalizeError::Timeout`] with the same message is
    /// idempotent by operation identifier.
    ///
    /// # Errors
    ///
    /// Returns the sanitized failure.
    pub async fn finalize(
        &self,
        finalize: &Finalize,
        timeout: Duration,
    ) -> Result<FinalizeState, FinalizeError> {
        if let Some(outcome) = self.shared.outcome() {
            return Err(FinalizeError::Closed(outcome));
        }
        if self.shared.closing.load(Ordering::Acquire) {
            return Err(FinalizeError::Closed(SessionOutcome::Closed));
        }
        let shared = &self.shared;
        let metadata = encode(finalize, shared.metadata_bound()).map_err(FinalizeError::Invalid)?;
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        let permit = tokio::time::timeout_at(
            deadline,
            Arc::clone(&shared.finalize_budget).acquire_owned(),
        )
        .await
        .map_err(|_| FinalizeError::AtCapacity)?
        .map_err(|_| FinalizeError::Closed(SessionOutcome::Closed))?;
        let correlation = shared
            .registry(CorrelationRegistry::begin_finalize)
            .map_err(|_| FinalizeError::AtCapacity)?;
        let mut attempt = FinalizeAttempt {
            shared: Arc::clone(shared),
            commands: self.commands.clone(),
            correlation,
            _permit: permit,
            settled: false,
        };
        let frame = shared
            .frame(FrameKind::Finalize, Some(correlation), metadata, Vec::new())
            .map_err(|_| FinalizeError::Invalid(ProtocolError::LimitExceeded))?;
        let (sender, receiver) = oneshot::channel();
        if tokio::time::timeout_at(
            deadline,
            self.commands.send(Command::Finalize {
                correlation,
                frame,
                finalize: finalize.clone(),
                reply: sender,
                deadline,
            }),
        )
        .await
        .map_err(|_| FinalizeError::Timeout)?
        .is_err()
        {
            return Err(FinalizeError::Closed(
                shared.outcome().unwrap_or(SessionOutcome::Closed),
            ));
        }
        let reply = match tokio::time::timeout_at(deadline, receiver).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(_)) => {
                return Err(FinalizeError::Closed(
                    shared.outcome().unwrap_or(SessionOutcome::Closed),
                ));
            }
            Err(_) => return Err(FinalizeError::Timeout),
        };
        attempt.settled = true;
        match reply {
            FinalizeReply::Validated(ack) => {
                shared.counters.finalize_state(ack.state);
                Ok(ack.state)
            }
            FinalizeReply::TimedOut => Err(FinalizeError::Timeout),
            FinalizeReply::Protocol(error) => Err(FinalizeError::Protocol(error)),
            FinalizeReply::Closed(outcome) => Err(FinalizeError::Closed(outcome)),
        }
    }

    /// Delivers one observation record without blocking.
    ///
    /// Admission charges the binding's event and byte limits and the
    /// session's in-flight budgets; a saturated budget drops the record and
    /// marks its stream `gap`, except that terminal markers (source, view,
    /// and delivery completion) may draw on the configured reserve so the
    /// tainted terminal state gets a bounded delivery attempt. Records of one
    /// stream are written in submission order.
    #[must_use]
    pub fn observe(&self, invocation: &Invocation, attachments: &[u8]) -> ObserveDisposition {
        if self.shared.outcome().is_some() {
            return ObserveDisposition::Closed;
        }
        if self.shared.closing.load(Ordering::Acquire) {
            return ObserveDisposition::Closed;
        }
        if invocation.is_active() {
            return ObserveDisposition::Invalid(ProtocolError::WrongResultClass);
        }
        let shared = &self.shared;
        if let Err(error) = validate_invocation(invocation, &shared.session, shared.protocol_limits)
        {
            return ObserveDisposition::Invalid(error);
        }
        let Some(declared) = declared_length(invocation) else {
            return ObserveDisposition::Invalid(ProtocolError::AttachmentLengthMismatch);
        };
        if declared != attachments.len() {
            return ObserveDisposition::Invalid(ProtocolError::AttachmentLengthMismatch);
        }
        let metadata = match encode(invocation, shared.metadata_bound()) {
            Ok(metadata) => metadata,
            Err(error) => return ObserveDisposition::Invalid(error),
        };
        let Some(projected) = projected_bytes(metadata.len(), attachments.len()) else {
            return ObserveDisposition::Invalid(ProtocolError::LimitExceeded);
        };
        let key = sequence_key(invocation);
        let sequence = invocation.sequence;
        let terminal = invocation.event.is_lifecycle() || invocation.event.is_view_complete();
        if let (Some(key), Some(sequence)) = (key.as_ref(), sequence) {
            let checked = shared.tracker(|tracker| tracker.check_record(key, sequence));
            if let Err(error) = checked
                && let Some(error) = sequence_protocol_error(error)
            {
                return ObserveDisposition::Invalid(error);
            }
        }
        self.dispatch_observation(
            invocation,
            attachments,
            PreparedObservation {
                metadata,
                projected,
                key,
                sequence,
                terminal,
            },
        )
    }

    fn dispatch_observation(
        &self,
        invocation: &Invocation,
        attachments: &[u8],
        prepared: PreparedObservation,
    ) -> ObserveDisposition {
        let shared = &self.shared;
        let PreparedObservation {
            metadata,
            projected,
            key,
            sequence,
            terminal,
        } = prepared;
        let charges = match self.admit_observation(&invocation.binding_id, projected, terminal) {
            Ok(charges) => charges,
            Err(denied) => {
                if let Err(error) = self.mark_dropped(key.as_ref(), sequence, terminal) {
                    return ObserveDisposition::Invalid(error);
                }
                return ObserveDisposition::Dropped(denied);
            }
        };
        let Ok(correlation) = shared.registry(CorrelationRegistry::begin) else {
            if let Err(error) = self.mark_dropped(key.as_ref(), sequence, terminal) {
                return ObserveDisposition::Invalid(error);
            }
            return ObserveDisposition::Dropped(AdmissionDenied::CountExhausted);
        };
        let Ok(frame) = shared.frame(
            FrameKind::Invoke,
            Some(correlation),
            metadata,
            attachments.to_vec(),
        ) else {
            let _ = shared.registry(|registry| registry.cancel(correlation));
            if let Err(error) = self.mark_dropped(key.as_ref(), sequence, terminal) {
                return ObserveDisposition::Invalid(error);
            }
            return ObserveDisposition::Invalid(ProtocolError::LimitExceeded);
        };
        let (sender, receiver) = oneshot::channel();
        let deadline = Instant::now()
            .checked_add(shared.observation_ack_timeout)
            .unwrap_or_else(Instant::now);
        let command = Command::Observe {
            correlation,
            frame,
            charges,
            invocation: invocation.clone(),
            identity: ObservationIdentity {
                event_id: invocation.event_id.clone(),
                operation_id: invocation.operation_id.clone(),
            },
            reply: sender,
            deadline,
        };
        let mut tracker = shared
            .tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let (Some(key), Some(sequence)) = (key.as_ref(), sequence)
            && let Err(error) = tracker.check_record(key, sequence)
            && let Some(error) = sequence_protocol_error(error)
        {
            drop(tracker);
            let _ = shared.registry(|registry| registry.cancel(correlation));
            return ObserveDisposition::Invalid(error);
        }
        if self.commands.try_send(command).is_err() {
            if let (Some(key), Some(sequence)) = (key.as_ref(), sequence)
                && let Err(error) = tracker.record_dropped(key, sequence)
                && let Some(error) = sequence_protocol_error(error)
            {
                drop(tracker);
                let _ = shared.registry(|registry| registry.cancel(correlation));
                return ObserveDisposition::Invalid(error);
            }
            drop(tracker);
            let _ = shared.registry(|registry| registry.cancel(correlation));
            self.bump_dropped(terminal);
            return ObserveDisposition::Dropped(AdmissionDenied::Refused);
        }
        if let (Some(key), Some(sequence)) = (key, sequence) {
            if terminal {
                let _ = tracker.complete(&key, sequence);
            } else {
                let _ = tracker.record(key, sequence);
            }
        }
        drop(tracker);
        Counters::bump(&shared.counters.observations_delivered);
        ObserveDisposition::Admitted(ObservationReceipt { receiver })
    }

    fn admit_observation(
        &self,
        binding_id: &str,
        projected: u32,
        terminal: bool,
    ) -> Result<Vec<Charge>, AdmissionDenied> {
        let shared = &self.shared;
        let ordinary = || {
            let mut charges = Vec::with_capacity(2);
            if let Some(pool) = shared.binding_pools.get(binding_id) {
                charges.push(pool.try_acquire(projected)?);
            }
            charges.push(shared.invoke_pool.try_acquire(projected)?);
            Ok(charges)
        };
        match ordinary() {
            Ok(charges) => Ok(charges),
            Err(denied) if terminal => shared
                .terminal_pool
                .try_acquire(projected)
                .map(|charge| vec![charge])
                .map_err(|_| denied),
            Err(denied) => Err(denied),
        }
    }

    fn mark_dropped(
        &self,
        key: Option<&SequenceKey>,
        sequence: Option<u64>,
        terminal: bool,
    ) -> Result<(), ProtocolError> {
        if let (Some(key), Some(sequence)) = (key, sequence) {
            let result = self
                .shared
                .tracker(|tracker| tracker.record_dropped(key, sequence));
            if let Err(error) = result
                && let Some(error) = sequence_protocol_error(error)
            {
                return Err(error);
            }
        }
        self.bump_dropped(terminal);
        Ok(())
    }

    fn bump_dropped(&self, terminal: bool) {
        Counters::bump(&self.shared.counters.observation_gaps);
        if terminal {
            Counters::bump(&self.shared.counters.terminal_marker_drops);
        }
    }

    /// Sends one liveness probe and waits at most `timeout` for its `pong`;
    /// a timeout forcibly closes the session.
    ///
    /// # Errors
    ///
    /// Returns [`PingError::Timeout`] or [`PingError::Closed`].
    pub async fn ping(&self, timeout: Duration) -> Result<(), PingError> {
        let mut ended = self.shared.outcome.subscribe();
        if let Some(outcome) = *ended.borrow() {
            return Err(PingError::Closed(outcome));
        }
        if self.shared.closing.load(Ordering::Acquire) {
            return Err(PingError::Closed(SessionOutcome::Closed));
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        let mut completed = self.shared.ping_generation.subscribe();
        let (registered, registration) = oneshot::channel();
        let probe = async {
            if self
                .commands
                .send(Command::Ping { registered })
                .await
                .is_err()
            {
                return Err(self.shared.outcome().unwrap_or(SessionOutcome::Closed));
            }
            let Ok(target) = registration.await else {
                return Err(self.shared.outcome().unwrap_or(SessionOutcome::Closed));
            };
            loop {
                if *completed.borrow_and_update() >= target {
                    return Ok(());
                }
                if let Some(outcome) = *ended.borrow_and_update() {
                    return Err(outcome);
                }
                tokio::select! {
                    biased;
                    changed = ended.changed() => {
                        if changed.is_err() {
                            return Err(self.shared.outcome().unwrap_or(SessionOutcome::Closed));
                        }
                    }
                    changed = completed.changed() => {
                        if changed.is_err() {
                            return Err(self.shared.outcome().unwrap_or(SessionOutcome::Closed));
                        }
                    }
                }
            }
        };
        match timeout_at(deadline, probe).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(outcome)) => Err(PingError::Closed(outcome)),
            Err(_) => {
                self.force_close(SessionOutcome::PeerWedged);
                Err(PingError::Timeout)
            }
        }
    }

    /// Performs the shutdown exchange and returns the receiver's counts.
    ///
    /// # Errors
    ///
    /// Returns the sanitized failure; a missing acknowledgement within the
    /// budget plus a fixed grace forcibly closes the session.
    pub async fn shutdown(
        &self,
        mode: ShutdownMode,
        budget: Duration,
        reason: &str,
    ) -> Result<ShutdownAck, ShutdownError> {
        if let Some(outcome) = self.shared.outcome() {
            return Err(ShutdownError::Closed(outcome));
        }
        let budget_ms = u64::try_from(budget.as_millis()).unwrap_or(u64::MAX).max(1);
        let message = Shutdown::new(mode, budget_ms, reason);
        let metadata =
            encode(&message, self.shared.metadata_bound()).map_err(ShutdownError::Invalid)?;
        let frame = self
            .shared
            .frame(FrameKind::Shutdown, None, metadata, Vec::new())
            .map_err(|_| ShutdownError::Invalid(ProtocolError::LimitExceeded))?;
        let deadline = Instant::now()
            .checked_add(budget)
            .and_then(|deadline| deadline.checked_add(SHUTDOWN_GRACE))
            .unwrap_or_else(Instant::now);
        if self
            .shared
            .closing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(ShutdownError::Closed(SessionOutcome::Closed));
        }
        let (sender, receiver) = oneshot::channel();
        if timeout_at(
            deadline,
            self.commands.send(Command::Shutdown {
                frame,
                reply: sender,
                deadline,
            }),
        )
        .await
        .map_err(|_| ShutdownError::Timeout)?
        .is_err()
        {
            return Err(ShutdownError::Closed(
                self.shared.outcome().unwrap_or(SessionOutcome::Closed),
            ));
        }
        match receiver.await {
            Ok(outcome) => outcome,
            Err(_) => Err(ShutdownError::Closed(
                self.shared.outcome().unwrap_or(SessionOutcome::Closed),
            )),
        }
    }

    /// Closes the session without a shutdown exchange.
    pub async fn close(&self) {
        self.shared.closing.store(true, Ordering::Release);
        let _ = self.shared.outcome.send_if_modified(|current| {
            if current.is_none() {
                *current = Some(SessionOutcome::Closed);
                true
            } else {
                false
            }
        });
        let _ = self.commands.send(Command::Close).await;
    }

    fn force_close(&self, outcome: SessionOutcome) {
        if outcome == SessionOutcome::PeerWedged {
            Counters::bump(&self.shared.counters.forced_closures);
        }
        self.shared.closing.store(true, Ordering::Release);
        let _ = self.shared.outcome.send_if_modified(|current| {
            if current.is_none() {
                *current = Some(outcome);
                true
            } else {
                false
            }
        });
        let _ = self.commands.try_send(Command::Close);
    }
}

fn decode_reply(
    shared: &Shared,
    invocation: &Invocation,
    frame: &Frame,
) -> Result<ResultMessage, ProtocolError> {
    let result = frame
        .expose_metadata(|metadata| decode::<ResultMessage>(metadata, shared.metadata_bound()))?;
    let pending = validate_invocation(invocation, &shared.session, shared.protocol_limits)?;
    let validated = validate_result(&result, pending, shared.protocol_limits)?;
    frame.expose_attachments(|raw| validate_result_attachment_region(&validated, pending, raw))?;
    Ok(result)
}

fn retain_reply(
    result: ResultMessage,
    frame: &Frame,
    charge: SharedCharge,
) -> Result<InvocationReply, ProtocolError> {
    let raw = frame.expose_attachments(|bytes| Zeroizing::new(bytes.to_vec()));
    let attachments = SensitiveAttachments::split(result.attachments(), raw)?;
    Ok(InvocationReply {
        result,
        attachments,
        _charge: charge,
    })
}

/// Returns the exact declared attachment region length.
fn declared_length(invocation: &Invocation) -> Option<usize> {
    let mut total: u64 = 0;
    for descriptor in &invocation.attachments {
        total = total.checked_add(descriptor.length)?;
    }
    usize::try_from(total).ok()
}

fn projected_bytes(metadata: usize, attachments: usize) -> Option<u32> {
    let total = metadata.checked_add(attachments)?;
    u32::try_from(total).ok()
}

fn sequence_protocol_error(error: SequenceError) -> Option<ProtocolError> {
    match error {
        SequenceError::Gap => None,
        SequenceError::Regression | SequenceError::Completed => Some(ProtocolError::InvalidValue),
        SequenceError::AtCapacity => Some(ProtocolError::LimitExceeded),
    }
}

fn caller_pool_plan(
    lane: Lane,
    configured_terminal_reserve: usize,
    in_flight: usize,
    in_flight_bytes: u64,
    limits: FrameLimits,
) -> Result<CallerPoolPlan, SdkError> {
    let terminal_count = if lane == Lane::Observe {
        configured_terminal_reserve
    } else {
        0
    };
    if terminal_count >= in_flight {
        return Err(SdkError::InvalidConfig);
    }
    let terminal_bytes = u64::try_from(terminal_count)
        .unwrap_or(u64::MAX)
        .saturating_mul(u64::from(limits.metadata_bytes()));
    let ordinary_bytes = in_flight_bytes
        .checked_sub(terminal_bytes)
        .filter(|bytes| *bytes >= u64::from(limits.frame_body_bytes()))
        .ok_or(SdkError::InvalidConfig)?;
    Ok(CallerPoolPlan {
        ordinary_count: in_flight.saturating_sub(terminal_count),
        ordinary_bytes,
        terminal_count,
        terminal_bytes,
    })
}

fn driver_capacity(in_flight: usize, finalize_in_flight: usize, terminal: usize) -> usize {
    in_flight
        .saturating_mul(2)
        .saturating_add(finalize_in_flight)
        .saturating_add(terminal)
        .saturating_add(64)
}

/// Derives the observation sequence key of an invocation, if it belongs to
/// a sequenced stream.
fn sequence_key(invocation: &Invocation) -> Option<SequenceKey> {
    if let Some(observation_stream_id) = &invocation.observation_stream_id {
        return Some(SequenceKey::Projection {
            binding_id: invocation.binding_id.clone(),
            exchange_id: invocation.exchange_id.clone(),
            observation_stream_id: observation_stream_id.clone(),
        });
    }
    if let Some(source_attempt_id) = &invocation.source_attempt_id {
        let direction = invocation.event.direction()?;
        return Some(SequenceKey::Source {
            binding_id: invocation.binding_id.clone(),
            exchange_id: invocation.exchange_id.clone(),
            source_attempt_id: source_attempt_id.clone(),
            direction: match direction {
                Direction::Request => Direction::Request,
                Direction::Response => Direction::Response,
            },
        });
    }
    None
}

// ---- driver

struct ReaderTask(JoinHandle<()>);

impl Drop for ReaderTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Liveness {
    interval: Duration,
    timeout: Duration,
    next_ping: Instant,
    outstanding: Option<Instant>,
}

enum Step {
    Command(Option<Box<Command>>),
    Event(Option<ReaderEvent>),
    WriterFailed(WriterFailure),
    BacklogMoved,
    Timer,
}

struct Driver {
    shared: Arc<Shared>,
    writer: Option<FrameWriter>,
    writer_failed: watch::Receiver<Option<WriterFailure>>,
    writer_grace: Duration,
    commands: mpsc::Receiver<Command>,
    frames: mpsc::Receiver<ReaderEvent>,
    pending_invokes: HashMap<CorrelationId, PendingInvoke>,
    pending_observations: HashMap<CorrelationId, PendingObservation>,
    observation_deadlines: BinaryHeap<Reverse<(Instant, CorrelationId)>>,
    pending_finalizes: HashMap<CorrelationId, PendingFinalize>,
    finalize_deadlines: BinaryHeap<Reverse<(Instant, CorrelationId)>>,
    manual_probe_outstanding: bool,
    liveness: Option<Liveness>,
    shutdown: Option<(oneshot::Sender<Result<ShutdownAck, ShutdownError>>, Instant)>,
    _reader: ReaderTask,
}

struct PendingInvoke {
    invocation: Invocation,
    reply: oneshot::Sender<Reply>,
}

impl Driver {
    fn next_timer(&self) -> Option<Instant> {
        let mut next = self
            .observation_deadlines
            .peek()
            .map(|Reverse((deadline, _))| *deadline);
        if let Some(Reverse((deadline, _))) = self.finalize_deadlines.peek() {
            next = Some(next.map_or(*deadline, |next| next.min(*deadline)));
        }
        if let Some(liveness) = &self.liveness {
            let due = liveness.outstanding.unwrap_or(liveness.next_ping);
            next = Some(next.map_or(due, |next| next.min(due)));
        }
        if let Some((_, deadline)) = &self.shutdown {
            next = Some(next.map_or(*deadline, |next| next.min(*deadline)));
        }
        next
    }

    async fn run(mut self) -> SessionOutcome {
        loop {
            if let Some(outcome) = self.shared.outcome() {
                return self.finish(outcome).await;
            }
            self.prune_abandoned();
            let timer = crate::control::sleep_opt(self.next_timer());
            tokio::pin!(timer);
            let has_backlog = self.writer.as_ref().is_some_and(FrameWriter::has_backlog);
            let step = {
                let failure_watch = &mut self.writer_failed;
                let writer = self.writer.as_mut();
                tokio::select! {
                    failure = writer_failed(failure_watch) => Step::WriterFailed(failure),
                    command = self.commands.recv() => Step::Command(command.map(Box::new)),
                    event = self.frames.recv() => Step::Event(event),
                    () = push_backlog(writer), if has_backlog => Step::BacklogMoved,
                    () = &mut timer => Step::Timer,
                }
            };
            let outcome = match step {
                Step::BacklogMoved => None,
                Step::WriterFailed(WriterFailure::Io(error)) => {
                    Some(SessionOutcome::Session(error))
                }
                Step::WriterFailed(WriterFailure::Stalled | WriterFailure::Overflowed) => {
                    Counters::bump(&self.shared.counters.forced_closures);
                    Some(SessionOutcome::PeerWedged)
                }
                Step::Command(Some(command)) => self.on_command(*command),
                Step::Command(None) => Some(SessionOutcome::Closed),
                Step::Event(Some(ReaderEvent::Frame(frame, charge))) => {
                    self.on_frame(&frame, charge)
                }
                Step::Event(Some(ReaderEvent::Eof) | None) => Some(SessionOutcome::Disconnected),
                Step::Event(Some(ReaderEvent::Failed(error))) => {
                    let code = match error {
                        SessionError::MetadataTooLarge
                        | SessionError::ControlFrameTooLarge
                        | SessionError::AttachmentsTooLarge
                        | SessionError::FrameTooLarge => ProtocolErrorCode::FrameTooLarge,
                        SessionError::InvalidCorrelation => ProtocolErrorCode::InvalidCorrelation,
                        _ => ProtocolErrorCode::Other,
                    };
                    if matches!(error, SessionError::Io(_) | SessionError::EarlyEof(_)) {
                        Some(SessionOutcome::Session(error))
                    } else {
                        self.report(code);
                        Some(SessionOutcome::Session(error))
                    }
                }
                Step::Timer => self.on_timer(),
            };
            if let Some(outcome) = outcome {
                return self.finish(outcome).await;
            }
        }
    }

    /// Reclaims driver state even when a best-effort cleanup command could
    /// not enter the saturated command queue. Closed one-shot receivers are a
    /// synchronous, allocation-free cancellation signal.
    fn prune_abandoned(&mut self) {
        let abandoned: Vec<_> = self
            .pending_invokes
            .iter()
            .filter_map(|(correlation, pending)| pending.reply.is_closed().then_some(*correlation))
            .collect();
        for correlation in abandoned {
            self.pending_invokes.remove(&correlation);
            Counters::bump(&self.shared.counters.cancels_sent);
            if let Ok(metadata) = encode(
                &Cancel::new(CancelReason::CallerCancelled),
                self.shared.metadata_bound(),
            ) && let Ok(frame) =
                self.shared
                    .frame(FrameKind::Cancel, Some(correlation), metadata, Vec::new())
            {
                let _ = self.write(frame);
            }
        }
        self.pending_finalizes
            .retain(|_, pending| !pending.reply.is_closed());
        self.compact_finalize_deadlines();
    }

    /// Enqueues one frame on the dedicated writer without blocking the
    /// driver; the writer's own progress deadline reports a stalled peer.
    fn write(&mut self, frame: Frame) -> Option<SessionOutcome> {
        if let Some(writer) = self.writer.as_mut() {
            writer.enqueue(frame);
        }
        None
    }

    fn report(&mut self, code: ProtocolErrorCode) {
        Counters::bump(&self.shared.counters.protocol_errors_sent);
        let message = ProtocolErrorMessage::new(code, true);
        if let Ok(metadata) = encode(&message, self.shared.metadata_bound())
            && let Ok(frame) =
                self.shared
                    .frame(FrameKind::ProtocolError, None, metadata, Vec::new())
        {
            let _ = self.write(frame);
        }
    }

    fn violation(&mut self, error: ProtocolError) -> SessionOutcome {
        self.report(error.into());
        SessionOutcome::Protocol(error)
    }

    #[allow(clippy::too_many_lines)]
    fn on_command(&mut self, command: Command) -> Option<SessionOutcome> {
        match command {
            Command::Invoke {
                correlation,
                frame,
                invocation,
                reply,
            } => {
                if self.shutdown.is_some() {
                    let _ = self
                        .shared
                        .registry(|registry| registry.cancel(correlation));
                    let _ = reply.send(Reply::Closed(SessionOutcome::Closed));
                    return None;
                }
                self.pending_invokes
                    .insert(correlation, PendingInvoke { invocation, reply });
                self.write(frame)
            }
            Command::Observe {
                correlation,
                frame,
                charges,
                invocation,
                identity,
                reply,
                deadline,
            } => {
                if self.shutdown.is_some() {
                    let _ = self
                        .shared
                        .registry(|registry| registry.cancel(correlation));
                    let _ = reply.send(ObservationAck::Lost);
                    return None;
                }
                self.pending_observations.insert(
                    correlation,
                    PendingObservation {
                        _charges: charges,
                        identity,
                        invocation,
                        reply,
                        deadline,
                    },
                );
                self.observation_deadlines
                    .push(Reverse((deadline, correlation)));
                self.write(frame)
            }
            Command::Cancel {
                correlation,
                reason,
            } => {
                let pending = self.pending_invokes.remove(&correlation);
                // A dropped call already tombstoned its correlation before
                // queueing this command; every other cancel tombstones here.
                // Either way the frame is sent only for a correlation this
                // session issued and that was still pending or was just
                // tombstoned by its own drop.
                let tombstoned = self
                    .shared
                    .registry(|registry| registry.cancel(correlation));
                if tombstoned != Ok(true) && pending.is_none() {
                    return None;
                }
                if let Some(pending) = pending {
                    let _ = pending.reply.send(Reply::Cancelled);
                }
                Counters::bump(&self.shared.counters.cancels_sent);
                let metadata = encode(&Cancel::new(reason), self.shared.metadata_bound()).ok()?;
                let frame = self
                    .shared
                    .frame(FrameKind::Cancel, Some(correlation), metadata, Vec::new())
                    .ok()?;
                self.write(frame)
            }
            Command::Finalize {
                correlation,
                frame,
                finalize,
                reply,
                deadline,
            } => {
                if self.shutdown.is_some() {
                    let _ = self
                        .shared
                        .registry(|registry| registry.complete_finalize(correlation));
                    let _ = reply.send(FinalizeReply::Closed(SessionOutcome::Closed));
                    return None;
                }
                self.pending_finalizes.insert(
                    correlation,
                    PendingFinalize {
                        reply,
                        finalize,
                        deadline,
                    },
                );
                self.finalize_deadlines
                    .push(Reverse((deadline, correlation)));
                self.write(frame)
            }
            Command::ExpireFinalize { correlation } => {
                self.pending_finalizes.remove(&correlation);
                self.compact_finalize_deadlines();
                None
            }
            Command::Ping { registered } => {
                if self.shutdown.is_some() {
                    return None;
                }
                let target = self.shared.ping_generation.borrow().saturating_add(1);
                let _ = registered.send(target);
                if self.manual_probe_outstanding
                    || self
                        .liveness
                        .as_ref()
                        .is_some_and(|liveness| liveness.outstanding.is_some())
                {
                    return None;
                }
                self.manual_probe_outstanding = true;
                let frame = self
                    .shared
                    .frame(FrameKind::Ping, None, Vec::new(), Vec::new())
                    .ok()?;
                self.write(frame)
            }
            Command::Shutdown {
                frame,
                reply,
                deadline,
            } => {
                if let Some((previous, _)) = self.shutdown.replace((reply, deadline)) {
                    let _ = previous.send(Err(ShutdownError::Closed(SessionOutcome::Closed)));
                }
                self.write(frame)
            }
            Command::Close => Some(self.shared.outcome().unwrap_or(SessionOutcome::Closed)),
        }
    }

    fn on_frame(&mut self, frame: &Frame, charge: SharedCharge) -> Option<SessionOutcome> {
        match frame.header().kind() {
            FrameKind::Result => self.on_result(frame, charge),
            FrameKind::FinalizeAck => self.on_finalize_ack(frame),
            FrameKind::Pong => {
                let had_probe = self.manual_probe_outstanding
                    || self
                        .liveness
                        .as_ref()
                        .is_some_and(|liveness| liveness.outstanding.is_some());
                if !had_probe {
                    return Some(self.violation(ProtocolError::WrongMessageType));
                }
                self.manual_probe_outstanding = false;
                if let Some(liveness) = &mut self.liveness {
                    liveness.outstanding = None;
                }
                self.shared
                    .ping_generation
                    .send_modify(|generation| *generation = generation.saturating_add(1));
                None
            }
            FrameKind::ShutdownAck => {
                let decoded = frame.expose_metadata(|metadata| {
                    decode::<ShutdownAck>(metadata, self.shared.metadata_bound())
                });
                let ack = match decoded {
                    Ok(ack) => ack,
                    Err(error) => return Some(self.violation(error)),
                };
                let Some((reply, _)) = self.shutdown.take() else {
                    return Some(self.violation(ProtocolError::WrongMessageType));
                };
                let _ = reply.send(Ok(ack));
                Some(SessionOutcome::Shutdown)
            }
            FrameKind::ProtocolError => {
                let decoded = frame.expose_metadata(|metadata| {
                    decode::<ProtocolErrorMessage>(metadata, self.shared.metadata_bound())
                });
                match decoded {
                    Ok(report) if report.fatal => {
                        Counters::bump(&self.shared.counters.protocol_errors_received);
                        Some(SessionOutcome::PeerProtocolError(report.code))
                    }
                    Ok(_) => None,
                    Err(error) => Some(self.violation(error)),
                }
            }
            FrameKind::Hello
            | FrameKind::HelloAck
            | FrameKind::Invoke
            | FrameKind::Cancel
            | FrameKind::Shutdown
            | FrameKind::Ping
            | FrameKind::Finalize => Some(self.violation(ProtocolError::WrongMessageType)),
        }
    }

    fn on_result(&mut self, frame: &Frame, _read_charge: SharedCharge) -> Option<SessionOutcome> {
        let correlation = frame.header().correlation_id()?;
        let disposition = self
            .shared
            .registry(|registry| registry.complete(correlation));
        match disposition {
            Ok(ReplyDisposition::Accepted) => {
                if let Some(pending) = self.pending_invokes.remove(&correlation) {
                    let result = match decode_reply(&self.shared, &pending.invocation, frame) {
                        Ok(result) => result,
                        Err(error) => {
                            let _ = pending.reply.send(Reply::Protocol(error));
                            return Some(self.violation(error));
                        }
                    };
                    Counters::bump(&self.shared.counters.results_accepted);
                    let charge = match self
                        .shared
                        .result_pool
                        .try_acquire(frame.header().body_len())
                    {
                        Ok(charge) => Arc::new(charge),
                        Err(denied) => {
                            let _ = pending.reply.send(Reply::AtCapacity(denied));
                            return None;
                        }
                    };
                    let reply = match retain_reply(result, frame, charge) {
                        Ok(reply) => reply,
                        Err(error) => {
                            let _ = pending.reply.send(Reply::Protocol(error));
                            return Some(self.violation(error));
                        }
                    };
                    if pending
                        .reply
                        .send(Reply::Validated(Box::new(reply)))
                        .is_err()
                    {
                        Counters::bump(&self.shared.counters.late_results);
                    }
                    return None;
                }
                if let Some(pending) = self.pending_observations.remove(&correlation) {
                    let result = match decode_reply(&self.shared, &pending.invocation, frame) {
                        Ok(result) => result,
                        Err(error) => return Some(self.violation(error)),
                    };
                    Counters::bump(&self.shared.counters.results_accepted);
                    let outcome = self.acknowledge(pending, result);
                    self.compact_observation_deadlines();
                    return outcome;
                }
                Counters::bump(&self.shared.counters.late_results);
                None
            }
            Ok(ReplyDisposition::Ignored(_)) => {
                if let Some(pending) = self.pending_invokes.remove(&correlation) {
                    let _ = pending.reply.send(Reply::Cancelled);
                }
                if let Some(pending) = self.pending_observations.remove(&correlation) {
                    Counters::bump(&self.shared.counters.observations_lost);
                    let _ = pending.reply.send(ObservationAck::Lost);
                    self.compact_observation_deadlines();
                }
                Counters::bump(&self.shared.counters.late_results);
                None
            }
            Err(_) => {
                self.report(ProtocolErrorCode::InvalidCorrelation);
                Some(SessionOutcome::Protocol(ProtocolError::InvalidValue))
            }
        }
    }

    fn on_finalize_ack(&mut self, frame: &Frame) -> Option<SessionOutcome> {
        let correlation = frame.header().correlation_id()?;
        let Some(pending) = self.pending_finalizes.get(&correlation) else {
            let disposition = self
                .shared
                .registry(|registry| registry.complete_finalize(correlation));
            return match disposition {
                Ok(ReplyDisposition::Ignored(_)) => {
                    Counters::bump(&self.shared.counters.late_finalize_acks);
                    None
                }
                Ok(ReplyDisposition::Accepted) | Err(_) => {
                    Some(self.violation(ProtocolError::InvalidValue))
                }
            };
        };
        let decoded = frame.expose_metadata(|metadata| {
            decode::<FinalizeAck>(metadata, self.shared.metadata_bound())
        });
        let ack =
            match decoded.and_then(|ack| ack.validate_against(&pending.finalize).map(|()| ack)) {
                Ok(ack) => ack,
                Err(error) => {
                    if let Some(pending) = self.pending_finalizes.remove(&correlation) {
                        let _ = pending.reply.send(FinalizeReply::Protocol(error));
                    }
                    return Some(self.violation(error));
                }
            };
        let disposition = self
            .shared
            .registry(|registry| registry.complete_finalize(correlation));
        match disposition {
            Ok(ReplyDisposition::Accepted) => {
                let delivered =
                    self.pending_finalizes
                        .remove(&correlation)
                        .is_some_and(|pending| {
                            pending.reply.send(FinalizeReply::Validated(ack)).is_ok()
                        });
                if !delivered {
                    Counters::bump(&self.shared.counters.late_finalize_acks);
                }
                self.compact_finalize_deadlines();
                None
            }
            Ok(ReplyDisposition::Ignored(_)) => {
                self.pending_finalizes.remove(&correlation);
                self.compact_finalize_deadlines();
                Counters::bump(&self.shared.counters.late_finalize_acks);
                None
            }
            Err(_) => {
                self.report(ProtocolErrorCode::InvalidCorrelation);
                Some(SessionOutcome::Protocol(ProtocolError::InvalidValue))
            }
        }
    }

    fn acknowledge(
        &mut self,
        pending: PendingObservation,
        result: ResultMessage,
    ) -> Option<SessionOutcome> {
        if result.event_id() != pending.identity.event_id
            || result.operation_id() != pending.identity.operation_id
        {
            return Some(self.violation(ProtocolError::IdentityMismatch));
        }
        let counters = &self.shared.counters;
        let ack = match result {
            ResultMessage::Processed { reason_code, .. } => {
                Counters::bump(&counters.observations_processed);
                ObservationAck::Processed {
                    reason_code: reason_code.0,
                }
            }
            ResultMessage::RejectedRetryable { error, .. } => {
                Counters::bump(&counters.observations_rejected_retryable);
                ObservationAck::RejectedRetryable {
                    code: error.code,
                    retry_after_ms: error.retry_after_ms,
                }
            }
            ResultMessage::RejectedPermanent { error, .. } => {
                Counters::bump(&counters.observations_rejected_permanent);
                ObservationAck::RejectedPermanent { code: error.code }
            }
            ResultMessage::Effects { .. } | ResultMessage::Failure { .. } => {
                return Some(self.violation(ProtocolError::WrongResultClass));
            }
        };
        let _ = pending.reply.send(ack);
        None
    }

    fn compact_observation_deadlines(&mut self) {
        let ceiling = self
            .pending_observations
            .len()
            .saturating_mul(2)
            .saturating_add(64);
        if self.observation_deadlines.len() <= ceiling {
            return;
        }
        self.observation_deadlines = self
            .pending_observations
            .iter()
            .map(|(correlation, pending)| Reverse((pending.deadline, *correlation)))
            .collect();
    }

    fn compact_finalize_deadlines(&mut self) {
        let ceiling = self
            .pending_finalizes
            .len()
            .saturating_mul(2)
            .saturating_add(64);
        if self.finalize_deadlines.len() <= ceiling {
            return;
        }
        self.finalize_deadlines = self
            .pending_finalizes
            .iter()
            .map(|(correlation, pending)| Reverse((pending.deadline, *correlation)))
            .collect();
    }

    fn on_timer(&mut self) -> Option<SessionOutcome> {
        let now = Instant::now();
        while let Some(Reverse((deadline, correlation))) = self.observation_deadlines.peek() {
            if *deadline > now {
                break;
            }
            let correlation = *correlation;
            self.observation_deadlines.pop();
            if let Some(pending) = self.pending_observations.remove(&correlation) {
                let cancelled = self
                    .shared
                    .registry(|registry| registry.cancel(correlation));
                if cancelled == Ok(true) {
                    Counters::bump(&self.shared.counters.cancels_sent);
                    if let Ok(metadata) = encode(
                        &Cancel::new(CancelReason::Deadline),
                        self.shared.metadata_bound(),
                    ) && let Ok(frame) = self.shared.frame(
                        FrameKind::Cancel,
                        Some(correlation),
                        metadata,
                        Vec::new(),
                    ) {
                        let _ = self.write(frame);
                    }
                }
                Counters::bump(&self.shared.counters.observations_lost);
                let _ = pending.reply.send(ObservationAck::Lost);
            }
        }
        while let Some(Reverse((deadline, correlation))) = self.finalize_deadlines.peek() {
            if *deadline > now {
                break;
            }
            let correlation = *correlation;
            self.finalize_deadlines.pop();
            if let Some(pending) = self.pending_finalizes.remove(&correlation) {
                let _ = self
                    .shared
                    .registry(|registry| registry.complete_finalize(correlation));
                let _ = pending.reply.send(FinalizeReply::TimedOut);
            }
        }
        if let Some((_, deadline)) = &self.shutdown
            && *deadline <= now
        {
            if let Some((reply, _)) = self.shutdown.take() {
                let _ = reply.send(Err(ShutdownError::Timeout));
            }
            Counters::bump(&self.shared.counters.forced_closures);
            return Some(SessionOutcome::PeerWedged);
        }
        let Some(liveness) = &mut self.liveness else {
            return None;
        };
        if liveness.outstanding.is_some_and(|deadline| deadline <= now) {
            Counters::bump(&self.shared.counters.forced_closures);
            return Some(SessionOutcome::PeerWedged);
        }
        if liveness.outstanding.is_none() && liveness.next_ping <= now {
            liveness.outstanding = now.checked_add(liveness.timeout);
            liveness.next_ping = now.checked_add(liveness.interval).unwrap_or(now);
            if self.manual_probe_outstanding {
                return None;
            }
            let frame = self
                .shared
                .frame(FrameKind::Ping, None, Vec::new(), Vec::new())
                .ok()?;
            return self.write(frame);
        }
        None
    }

    async fn finish(mut self, outcome: SessionOutcome) -> SessionOutcome {
        self.shared.closing.store(true, Ordering::Release);
        let outcome = self.shared.outcome().unwrap_or(outcome);
        let _ = self.shared.outcome.send_if_modified(|current| {
            if current.is_none() {
                *current = Some(outcome);
                true
            } else {
                false
            }
        });
        self.shared.registry(CorrelationRegistry::disconnect);
        for (_, pending) in self.pending_invokes.drain() {
            let _ = pending.reply.send(Reply::Closed(outcome));
        }
        for (_, pending) in self.pending_observations.drain() {
            Counters::bump(&self.shared.counters.observations_lost);
            let _ = pending.reply.send(ObservationAck::Lost);
        }
        for (_, pending) in self.pending_finalizes.drain() {
            let _ = pending.reply.send(FinalizeReply::Closed(outcome));
        }
        if let Some((reply, _)) = self.shutdown.take() {
            let _ = reply.send(Err(ShutdownError::Closed(outcome)));
        }
        self.commands.close();
        // Flush queued frames (a final cancel or protocol error) within the
        // progress grace, then release the stream even if the peer is
        // write-blocked.
        if let Some(writer) = self.writer.take() {
            writer.finish(self.writer_grace).await;
        }
        outcome
    }
}

/// Moves one backlog frame when the writer has capacity; pending without a
/// writer.
async fn push_backlog(writer: Option<&mut FrameWriter>) {
    match writer {
        Some(writer) => writer.push_backlog().await,
        None => std::future::pending().await,
    }
}

fn spawn_reader<R>(
    mut reader: R,
    lane: Lane,
    limits: FrameLimits,
    read_pool: Pool,
) -> (ReaderTask, mpsc::Receiver<ReaderEvent>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let (sender, receiver) = mpsc::channel(1);
    let task = tokio::spawn(async move {
        let mut admission = CallerReadAdmission {
            read_pool,
            charge: None,
        };
        loop {
            let event = match read_frame(&mut reader, lane, limits, &mut admission).await {
                Ok(Some(frame)) => ReaderEvent::Frame(
                    Box::new(frame),
                    admission
                        .charge
                        .take()
                        .unwrap_or_else(|| Arc::new(Charge::none())),
                ),
                Ok(None) => ReaderEvent::Eof,
                Err(error) => ReaderEvent::Failed(error),
            };
            let terminal = !matches!(event, ReaderEvent::Frame(_, _));
            if sender.send(event).await.is_err() || terminal {
                return;
            }
        }
    });
    (ReaderTask(task), receiver)
}

fn result_read_pool(limits: FrameLimits) -> Pool {
    // The capacity-one event channel can own one result while the driver owns
    // one and the reader assembles one more. This staging pool is independent
    // of replies retained by API callers, so local retention pressure never
    // turns a valid peer frame into a fatal read failure.
    const READ_SLOTS: usize = 3;
    let bytes = u64::from(limits.frame_body_bytes()).saturating_mul(READ_SLOTS as u64);
    Pool::new(READ_SLOTS, bytes)
}

struct CallerReadAdmission {
    read_pool: Pool,
    charge: Option<SharedCharge>,
}

impl FrameAdmission for CallerReadAdmission {
    type Permit = SharedCharge;

    fn admit(&mut self, header: FrameHeader) -> Result<Self::Permit, AdmissionDenied> {
        let charge = if header.kind() == FrameKind::Result {
            Arc::new(self.read_pool.try_acquire(header.body_len())?)
        } else {
            Arc::new(Charge::none())
        };
        self.charge = Some(Arc::clone(&charge));
        Ok(charge)
    }
}

async fn handshake_error<S>(
    stream: &mut S,
    lane: Lane,
    limits: FrameLimits,
    code: ProtocolErrorCode,
) where
    S: AsyncWrite + Unpin,
{
    let message = ProtocolErrorMessage::new(code, true);
    if let Ok(metadata) = encode(&message, bounds::MAX_METADATA_BYTES)
        && let Ok(frame) = Frame::new(
            FrameKind::ProtocolError,
            lane,
            None,
            metadata,
            Vec::new(),
            limits,
        )
    {
        let _ = write_frame(stream, &frame, limits).await;
    }
}

async fn perform_handshake<S>(
    stream: &mut S,
    config: &CallerConfig,
) -> Result<NegotiatedSession, SdkError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let hello = &config.hello;
    let lane = lane_for(hello.session.class);
    let limits = frame_limits(&hello.limits)?;
    let metadata_bound = usize::try_from(hello.limits.metadata_bytes).unwrap_or(usize::MAX);
    let metadata = encode(hello, metadata_bound)?;
    let frame = Frame::new(FrameKind::Hello, lane, None, metadata, Vec::new(), limits)?;
    write_frame(stream, &frame, limits).await?;
    let frame = read_frame(stream, lane, limits, &mut UnchargedAdmission)
        .await?
        .ok_or(SdkError::HandshakeIo)?;
    let ack = match frame.header().kind() {
        FrameKind::HelloAck => frame
            .expose_metadata(|metadata| decode::<HelloAck>(metadata, metadata_bound))
            .map_err(SdkError::Protocol),
        FrameKind::ProtocolError => {
            let report = frame.expose_metadata(|metadata| {
                decode::<ProtocolErrorMessage>(metadata, metadata_bound)
            })?;
            return Err(SdkError::PeerProtocolError(report.code));
        }
        _ => Err(SdkError::UnexpectedFrame),
    };
    let ack = match ack {
        Ok(ack) => ack,
        Err(error) => {
            handshake_error(stream, lane, limits, ProtocolErrorCode::InvalidHandshake).await;
            return Err(error);
        }
    };
    let session = match negotiate(hello, &ack) {
        Ok(session) => session,
        Err(error) => {
            handshake_error(stream, lane, limits, ProtocolErrorCode::InvalidHandshake).await;
            return Err(SdkError::Protocol(error));
        }
    };
    let missing = config
        .required_bindings
        .iter()
        .any(|required| session.binding(required).is_none());
    if missing {
        return Err(SdkError::MissingBinding);
    }
    if let Some(activated) = &config.activated
        && let Err(error) = validate_reconnect(activated, &session)
    {
        handshake_error(stream, lane, limits, ProtocolErrorCode::InvalidHandshake).await;
        return Err(SdkError::Protocol(error));
    }
    Ok(session)
}

/// Initiates one processor session over a caller-owned stream.
///
/// The hello is written, the acknowledgement validated against the offered
/// contract (exact feature echo, limits that only lower and still cover every
/// accepted binding, matching family and physical identifiers, and the
/// reconnect contract when one is configured), and every required binding
/// must be accepted. The returned handle drives the session from a
/// background task until shutdown, disconnect, a fatal protocol error, or a
/// liveness failure.
///
/// # Errors
///
/// Returns a sanitized handshake failure; the stream is dropped.
pub async fn connect<S>(mut stream: S, config: CallerConfig) -> Result<CallerSession, SdkError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let session = timeout(
        config.handshake_timeout,
        perform_handshake(&mut stream, &config),
    )
    .await
    .map_err(|_| SdkError::HandshakeTimeout)??;
    let lane = lane_for(session.class());
    let limits = frame_limits(&session.limits)?;
    let protocol_limits = ProtocolLimits::from_session(session.limits);
    let in_flight = usize::try_from(session.limits.in_flight).unwrap_or(usize::MAX);
    let finalize_in_flight =
        usize::try_from(session.limits.finalize_in_flight).unwrap_or(usize::MAX);
    let in_flight_bytes = session.limits.in_flight_bytes;
    let pools = caller_pool_plan(
        lane,
        config.terminal_reserve,
        in_flight,
        in_flight_bytes,
        limits,
    )?;
    let registry = CorrelationRegistry::new(in_flight, finalize_in_flight, config.retired_limit)?;
    let binding_pools = session
        .bindings
        .iter()
        .filter_map(|binding| match binding {
            Binding::TrafficObserve(observer) => Some((
                observer.id.clone(),
                Pool::new(
                    usize::try_from(observer.limits.events).unwrap_or(usize::MAX),
                    observer.limits.bytes,
                ),
            )),
            Binding::ContentProcess(_) => None,
        })
        .collect();
    let (outcome, _) = watch::channel(None);
    let (ping_generation, _) = watch::channel(0_u64);
    // Retained replies are bounded by their exact body bytes, independently
    // of the registry's concurrently pending invocation count. Coupling the
    // two counts lets N retained replies close an otherwise healthy session
    // when the result for a newly admitted invocation arrives.
    let result_pool = Pool::new(Semaphore::MAX_PERMITS, session.limits.in_flight_bytes);
    let shared = Arc::new(Shared {
        lane,
        limits,
        protocol_limits,
        registry: Mutex::new(registry),
        invoke_pool: Pool::new(pools.ordinary_count, pools.ordinary_bytes),
        terminal_pool: Pool::new(pools.terminal_count, pools.terminal_bytes),
        binding_pools,
        result_pool,
        finalize_budget: Arc::new(Semaphore::new(
            finalize_in_flight.min(Semaphore::MAX_PERMITS),
        )),
        tracker: Mutex::new(SequenceTracker::new(config.max_tracked_streams)),
        counters: Counters::default(),
        outcome,
        closing: AtomicBool::new(false),
        ping_generation,
        observation_ack_timeout: config.observation_ack_timeout,
        deadline_headroom: config.deadline_headroom,
        session,
    });
    let (reader, writer) = tokio::io::split(stream);
    let (reader_task, frames) = spawn_reader(reader, lane, limits, result_read_pool(limits));
    let capacity = driver_capacity(in_flight, finalize_in_flight, pools.terminal_count);
    let (commands, command_receiver) = mpsc::channel(capacity);
    let (writer, writer_failed) = FrameWriter::spawn(
        writer,
        limits,
        capacity,
        capacity,
        in_flight_bytes,
        config.writer_progress_timeout,
        None,
    );
    let now = Instant::now();
    let liveness = config.liveness_interval.map(|interval| Liveness {
        interval,
        timeout: config.liveness_timeout,
        next_ping: now.checked_add(interval).unwrap_or(now),
        outstanding: None,
    });
    let driver = Driver {
        shared: Arc::clone(&shared),
        writer: Some(writer),
        writer_failed,
        writer_grace: config.writer_progress_timeout,
        commands: command_receiver,
        frames,
        pending_invokes: HashMap::new(),
        pending_observations: HashMap::new(),
        observation_deadlines: BinaryHeap::new(),
        pending_finalizes: HashMap::new(),
        finalize_deadlines: BinaryHeap::new(),
        manual_probe_outstanding: false,
        liveness,
        shutdown: None,
        _reader: reader_task,
    };
    tokio::spawn(driver.run());
    Ok(CallerSession { shared, commands })
}

#[cfg(test)]
mod monitoring_tests {
    use super::*;

    async fn session_pair() -> (CallerSession, tokio::io::DuplexStream) {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../fixtures/access-processor-protocol/vectors/invoke/active-http-request-unit-finalization.json"
        )).unwrap();
        let hello: Hello = serde_json::from_value(fixture["context"]["hello"].clone()).unwrap();
        let config = CallerConfig::new(hello.clone()).unwrap();
        let (caller_stream, mut peer_stream) = tokio::io::duplex(64 * 1024);
        let peer = tokio::spawn(async move {
            let limits = frame_limits(&hello.limits).unwrap();
            let lane = lane_for(hello.session.class);
            let received = read_frame(&mut peer_stream, lane, limits, &mut UnchargedAdmission)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(received.header().kind(), FrameKind::Hello);
            let acknowledgement = HelloAck::accept_all(&hello, "monitoring-test");
            let frame = Frame::new(
                FrameKind::HelloAck,
                lane,
                None,
                encode(&acknowledgement, bounds::MAX_METADATA_BYTES).unwrap(),
                Vec::new(),
                limits,
            )
            .unwrap();
            write_frame(&mut peer_stream, &frame, limits).await.unwrap();
            peer_stream
        });
        let caller = connect(caller_stream, config).await.unwrap();
        (caller, peer.await.unwrap())
    }

    #[tokio::test]
    async fn closing_observation_does_not_wait_for_outcome_lock_or_final_outcome() {
        let (caller, peer) = session_pair().await;
        assert!(!caller.is_closing());
        let (locked, lock_acquired) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        let shared = Arc::clone(&caller.shared);
        let writer = std::thread::spawn(move || {
            shared.outcome.send_modify(|_| {
                locked.send(()).unwrap();
                released.recv().unwrap();
            });
        });
        lock_acquired.recv_timeout(Duration::from_secs(5)).unwrap();
        let reader_session = caller.clone();
        let (observed, observation) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            observed.send(reader_session.is_closing()).unwrap();
        });
        let result = observation.recv_timeout(Duration::from_secs(5));
        // Release before asserting so a regression cannot strand blocked threads.
        release.send(()).unwrap();
        writer.join().unwrap();
        reader.join().unwrap();
        assert!(!result.unwrap());

        let outcome = caller.shared.outcome.borrow();
        let closing_session = caller.clone();
        let closer =
            std::thread::spawn(move || closing_session.force_close(SessionOutcome::Closed));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !caller.is_closing() && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
        let is_closing = caller.is_closing();
        let before_publication = *outcome;
        drop(outcome);
        closer.join().unwrap();
        assert!(is_closing);
        assert_eq!(before_publication, None);
        assert_eq!(caller.outcome(), Some(SessionOutcome::Closed));
        drop(peer);
        assert_eq!(caller.ended().await, SessionOutcome::Closed);
    }

    #[tokio::test(start_paused = true)]
    async fn closing_observation_tracks_local_close_and_peer_disconnect() {
        let (caller, peer) = session_pair().await;
        assert!(!caller.is_closing());
        caller.close().await;
        assert!(caller.is_closing());
        drop(peer);
        assert_eq!(caller.ended().await, SessionOutcome::Closed);

        let (caller, peer) = session_pair().await;
        assert!(!caller.is_closing());
        drop(peer);
        assert_eq!(caller.ended().await, SessionOutcome::Disconnected);
        assert!(caller.is_closing());
    }

    #[tokio::test(start_paused = true)]
    async fn closing_observation_precedes_graceful_shutdown_outcome() {
        let (caller, peer) = session_pair().await;
        let mut shutdown =
            Box::pin(caller.shutdown(ShutdownMode::Drain, Duration::from_secs(1), "test"));
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(shutdown.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(caller.is_closing());
        assert!(caller.outcome().is_none());
        drop(shutdown);
        drop(peer);
        let _ = caller.ended().await;
        assert!(caller.is_closing());
    }
}
