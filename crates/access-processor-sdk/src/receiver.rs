//! Receiver role: session acceptance, negotiation, concurrent dispatch,
//! non-destructive cancellation, keyed observation ordering, operation-keyed
//! finalization, liveness, shutdown, and sanitized protocol errors.

use std::collections::{HashMap, HashSet, VecDeque};
use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use access_processor_protocol::{
    CallerIdentity, Cancel, Direction, FinalizationGrant, Finalize, FinalizeAck, FinalizeState,
    Hello, HelloAck, Invocation, NegotiatedSession, Nullable, ObservationRejection,
    OperationCounts, PROCESSING_PROTOCOL_VERSION, ProtocolError, ProtocolErrorCode,
    ProtocolErrorMessage, ProtocolLimits, ResultMessage, ResultTag, SensitiveAttachments,
    SessionClass, SessionLimits, Shutdown, ShutdownAck, ShutdownMode, bounds, decode, encode,
    negotiate, validate_invocation, validate_reconnect, validate_result,
    validate_result_attachment_region,
};
use access_rpc_session::{
    AdmissionDenied, CorrelationError, CorrelationFamily, CorrelationId, CorrelationRegistry,
    Frame, FrameKind, Lane, ReplyDisposition, SessionError, SessionLimits as FrameLimits,
    UnchargedAdmission, read_hello_frame, write_frame,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};
use zeroize::Zeroizing;

use crate::admission::{Pool, ReadOutcome, ReadPools, SharedCharge, read_charged_frame};
use crate::control::{CancellationState, DurableState, InvocationContext, sleep_opt};
use crate::metrics::{
    LatencyOutcome, LatencyTimer, ReceiverMetrics, ReceiverPhase, ReceiverPoolKind,
};
use crate::writer::{FrameWriter, WriterFailure, writer_failed};
use crate::{
    DEADLINE_FAILURE_CODE, DURABLE_TIMEOUT_FAILURE_CODE, INTERNAL_ERROR_CODE,
    RECEIVER_OVERLOADED_CODE, SdkError, SessionEnd, class_for, frame_limits, pool_limits, results,
};

/// Bounded time the receiver waits for handlers to observe cancellation
/// before acknowledging a shutdown or ending a session.
const SETTLE_BUDGET: Duration = Duration::from_millis(250);
/// Default detailed-retirement history size.
const DEFAULT_RETIRED_LIMIT: usize = 4096;
/// Default bound on the handshake.
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default bound on one frame write making progress.
const DEFAULT_WRITER_PROGRESS_TIMEOUT: Duration = Duration::from_secs(10);

/// Validated receiver ceilings and timing policy.
#[derive(Clone)]
pub struct ReceiverConfig {
    receiver_instance_id: String,
    limits: SessionLimits,
    retired_limit: usize,
    shutdown_grace: Duration,
    handshake_timeout: Duration,
    writer_progress_timeout: Duration,
    families: Option<Arc<FamilyRegistry>>,
    audit_enforcement_support: bool,
    metrics: Option<ReceiverMetrics>,
}

impl Debug for ReceiverConfig {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReceiverConfig")
            .field("limits", &self.limits)
            .field("retired_limit", &self.retired_limit)
            .field("shutdown_grace", &self.shutdown_grace)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("writer_progress_timeout", &self.writer_progress_timeout)
            .field("shared_family_registry", &self.families.is_some())
            .finish_non_exhaustive()
    }
}

impl ReceiverConfig {
    /// Creates a receiver policy.
    ///
    /// `limits` are the receiver's own ceilings; every acknowledged limit is
    /// the minimum of the offered and configured values. `shutdown_grace`
    /// bounds the drain of a locally requested shutdown.
    ///
    /// # Errors
    ///
    /// Rejects an invalid instance identifier, incoherent limits, or an
    /// aggregate byte budget the admission pools cannot represent exactly.
    pub fn new(
        receiver_instance_id: impl Into<String>,
        limits: SessionLimits,
        shutdown_grace: Duration,
    ) -> Result<Self, SdkError> {
        let receiver_instance_id = receiver_instance_id.into();
        bounds::check_identifier(&receiver_instance_id).map_err(|_| SdkError::InvalidConfig)?;
        limits.validate().map_err(|_| SdkError::InvalidConfig)?;
        frame_limits(&limits)?;
        pool_limits(&limits)?;
        Ok(Self {
            receiver_instance_id,
            limits,
            retired_limit: DEFAULT_RETIRED_LIMIT,
            shutdown_grace,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            writer_progress_timeout: DEFAULT_WRITER_PROGRESS_TIMEOUT,
            families: None,
            audit_enforcement_support: false,
            metrics: None,
        })
    }

    fn supports_enforcement(&self, hello: &Hello) -> bool {
        self.audit_enforcement_support
            || !hello
                .required_features
                .contains(&access_processor_protocol::Feature::AuditEnforcement)
    }

    /// Explicitly declares product support for active audit bindings.
    ///
    /// Disabled by default: receivers with decision-dependent durable state must
    /// prepare that state even for audit denials before enabling this capability.
    #[must_use]
    pub const fn with_audit_enforcement_support(mut self, supported: bool) -> Self {
        self.audit_enforcement_support = supported;
        self
    }

    /// Limits the wait for write progress and for the final flush. Each
    /// successful write resets the timer. A timeout declares
    /// the caller wedged and ends the session.
    #[must_use]
    pub const fn with_writer_progress_timeout(mut self, timeout: Duration) -> Self {
        self.writer_progress_timeout = timeout;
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

    /// Bounds the time between stream admission and the acknowledged hello.
    #[must_use]
    pub const fn with_handshake_timeout(mut self, handshake_timeout: Duration) -> Self {
        self.handshake_timeout = handshake_timeout;
        self
    }

    /// Shares a family registry so reconnects in a live family reproduce the
    /// activated contract and duplicate live classes are rejected.
    #[must_use]
    pub fn with_family_registry(mut self, families: Arc<FamilyRegistry>) -> Self {
        self.families = Some(families);
        self
    }

    /// Attaches a process-owned, payload-free telemetry collector.
    ///
    /// Share the same collector with every configuration using a family registry.
    /// Omitting it leaves admission, dispatch and writing uninstrumented.
    #[must_use]
    pub fn with_metrics(mut self, metrics: ReceiverMetrics) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Returns the receiver instance identifier.
    #[must_use]
    pub fn receiver_instance_id(&self) -> &str {
        &self.receiver_instance_id
    }

    /// Returns the receiver ceilings.
    #[must_use]
    pub const fn limits(&self) -> SessionLimits {
        self.limits
    }
}

/// Opaque application-owned session admission retained until the session
/// ends, with optional binding selection and limit reduction.
pub struct SessionAdmission {
    accepted: Option<Vec<String>>,
    scope_contracts: Vec<access_processor_protocol::AcceptedScopeContract>,
    limits: Option<SessionLimits>,
    guard: Option<Box<dyn Send>>,
}

impl SessionAdmission {
    /// Accepts every offered binding at the configured ceilings.
    #[must_use]
    pub const fn accept_all() -> Self {
        Self {
            accepted: None,
            scope_contracts: Vec::new(),
            limits: None,
            guard: None,
        }
    }

    /// Accepts only the named bindings; unknown names are ignored.
    #[must_use]
    pub fn accept(bindings: Vec<String>) -> Self {
        Self {
            accepted: Some(bindings),
            scope_contracts: Vec::new(),
            limits: None,
            guard: None,
        }
    }

    /// Lowers the acknowledged limits further; a binding the reduced limits
    /// no longer cover is rejected.
    #[must_use]
    pub const fn with_limits(mut self, limits: SessionLimits) -> Self {
        self.limits = Some(limits);
        self
    }

    /// Publishes receiver-owned applicability contracts for this physical session.
    ///
    /// Contracts must come from immutable receiver configuration. The SDK checks
    /// their bounds here and checks every parser against the caller's complete
    /// scope and transport grants during negotiation. Default admission does not
    /// manufacture a contract for a caller-offered scope.
    ///
    /// # Errors
    ///
    /// Returns a protocol error for an invalid, oversized, or duplicate contract.
    pub fn with_scope_contracts(
        mut self,
        contracts: Vec<access_processor_protocol::AcceptedScopeContract>,
    ) -> Result<Self, SdkError> {
        bounds::check_list_len(&contracts)?;
        for (index, contract) in contracts.iter().enumerate() {
            contract.validate()?;
            if contracts[..index]
                .iter()
                .any(|previous| previous.scope_binding_id == contract.scope_binding_id)
            {
                return Err(ProtocolError::DuplicateEntry.into());
            }
        }
        self.scope_contracts = contracts;
        Ok(self)
    }

    /// Retains an application guard until disconnect.
    #[must_use]
    pub fn with_guard<T>(mut self, guard: T) -> Self
    where
        T: Send + 'static,
    {
        self.guard = Some(Box::new(guard));
        self
    }
}

impl Debug for SessionAdmission {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SessionAdmission")
            .field("accepted", &self.accepted)
            .field("limits", &self.limits)
            .field("scope_contract_count", &self.scope_contracts.len())
            .finish_non_exhaustive()
    }
}

/// The application refused a session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionRejection;

impl Display for SessionRejection {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("processor session rejected by the application")
    }
}

impl Error for SessionRejection {}

/// Receiver-declared application failure with a registered code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandlerFailure {
    code: String,
    retryable: bool,
}

impl HandlerFailure {
    /// Creates a failure; a code outside the registered grammar is replaced
    /// by `internal_error`.
    #[must_use]
    pub fn new(code: &str, retryable: bool) -> Self {
        let code = if bounds::is_code(code) {
            code.to_owned()
        } else {
            INTERNAL_ERROR_CODE.to_owned()
        };
        Self { code, retryable }
    }

    /// Returns the bounded code.
    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Returns the advisory retry hint.
    #[must_use]
    pub const fn retryable(&self) -> bool {
        self.retryable
    }
}

impl Display for HandlerFailure {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(formatter, "receiver handler failure: {}", self.code)
    }
}

impl Error for HandlerFailure {}

/// Active result together with the raw attachment region it references.
pub struct ActiveOutput {
    result: ResultMessage,
    raw: Zeroizing<Vec<u8>>,
}

impl Debug for ActiveOutput {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let result_kind = match self.result {
            ResultMessage::Effects { .. } => "effects",
            ResultMessage::Failure { .. } => "failure",
            ResultMessage::Processed { .. } => "processed",
            ResultMessage::RejectedRetryable { .. } => "rejected_retryable",
            ResultMessage::RejectedPermanent { .. } => "rejected_permanent",
        };
        formatter
            .debug_struct("ActiveOutput")
            .field("result_kind", &result_kind)
            .field("attachment_count", &self.result.attachments().len())
            .field("attachment_bytes", &self.raw.len())
            .finish_non_exhaustive()
    }
}

impl ActiveOutput {
    /// Wraps a result without attachments.
    #[must_use]
    pub fn new(result: ResultMessage) -> Self {
        Self {
            result,
            raw: Zeroizing::new(Vec::new()),
        }
    }

    /// Appends one attachment: its descriptor is added to the result in raw
    /// order and its bytes to the raw region.
    #[must_use]
    pub fn with_attachment(
        self,
        id: impl Into<String>,
        kind: access_processor_protocol::AttachmentKind,
        bytes: Vec<u8>,
    ) -> Self {
        self.with_sensitive_attachment(id, kind, Zeroizing::new(bytes))
    }

    /// Appends one already-sensitive attachment without copying its owned
    /// allocation when it is the first raw attachment region.
    ///
    /// Later attachments are concatenated into one exact successor region as
    /// required by the wire format. Both the prior and supplied allocations
    /// remain zeroizing through that copy.
    #[must_use]
    pub fn with_sensitive_attachment(
        mut self,
        id: impl Into<String>,
        kind: access_processor_protocol::AttachmentKind,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Self {
        result_attachments_mut(&mut self.result).push(
            access_processor_protocol::AttachmentDescriptor {
                id: id.into(),
                kind,
                length: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            },
        );
        if self.raw.is_empty() {
            self.raw = bytes;
            return self;
        }
        // Allocate the exact successor region before copying so growth never
        // frees an allocation containing an unwiped sensitive prefix.
        let new_len = self.raw.len().saturating_add(bytes.len());
        let mut raw = Zeroizing::new(Vec::with_capacity(new_len));
        raw.extend_from_slice(&self.raw);
        raw.extend_from_slice(&bytes);
        self.raw = raw;
        self
    }

    /// Returns the result message.
    #[must_use]
    pub const fn result(&self) -> &ResultMessage {
        &self.result
    }

    #[cfg(test)]
    pub(crate) fn raw_attachment_region(&self) -> &[u8] {
        &self.raw
    }
}

fn result_attachments_mut(
    result: &mut ResultMessage,
) -> &mut Vec<access_processor_protocol::AttachmentDescriptor> {
    match result {
        ResultMessage::Effects { attachments, .. }
        | ResultMessage::Failure { attachments, .. }
        | ResultMessage::Processed { attachments, .. }
        | ResultMessage::RejectedRetryable { attachments, .. }
        | ResultMessage::RejectedPermanent { attachments, .. } => attachments,
    }
}

/// Observation outcome reported by the application.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObservationOutcome {
    /// The record was processed (or durably committed, per the binding's
    /// acknowledgement capability).
    Processed {
        /// Optional bounded reason code.
        reason_code: Option<String>,
    },
    /// The record was rejected but a future durable delivery could succeed.
    RejectedRetryable {
        /// Bounded registered code.
        code: String,
        /// Optional retry hint in milliseconds.
        retry_after_ms: Option<u64>,
    },
    /// The record was rejected permanently.
    RejectedPermanent {
        /// Bounded registered code.
        code: String,
    },
}

/// Application disposition for one operation finalization attempt.
///
/// A retryable disposition deliberately produces no wire acknowledgement. The
/// caller's bounded attempt therefore times out and may retry the same
/// operation with a fresh correlation while the physical session stays live.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FinalizeDisposition {
    /// Acknowledge the attempt with the receiver's durable state.
    Acknowledge(FinalizeState),
    /// No durable answer is currently available; let the caller retry.
    Retryable,
}

/// Application callbacks of a processor.
///
/// Every method has a refusing default so an application implements only the
/// operation families its bindings advertise.
pub trait ProcessorHandler: Send + Sync {
    /// Admits the caller's session before its acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns [`SessionRejection`] to refuse the session.
    fn admit_session(&self, _hello: &Hello) -> Result<SessionAdmission, SessionRejection> {
        Ok(SessionAdmission::accept_all())
    }

    /// Processes one active unit.
    fn process<'a>(
        &'a self,
        _context: InvocationContext,
        _invocation: &'a Invocation,
        _attachments: &'a SensitiveAttachments,
    ) -> BoxAccessFuture<'a, Result<ActiveOutput, HandlerFailure>> {
        Box::pin(async { Err(HandlerFailure::new("adapter_unsupported", false)) })
    }

    /// Observes one traffic record.
    fn observe<'a>(
        &'a self,
        _context: InvocationContext,
        _invocation: &'a Invocation,
        _attachments: &'a SensitiveAttachments,
    ) -> BoxAccessFuture<'a, ObservationOutcome> {
        Box::pin(async {
            ObservationOutcome::RejectedPermanent {
                code: "adapter_unsupported".to_owned(),
            }
        })
    }

    /// Finalizes one operation-keyed provisional state.
    ///
    /// An acknowledged state must be idempotent by operation identifier.
    /// [`FinalizeDisposition::Retryable`] sends no `finalize_ack`, releasing
    /// receiver-side admission while the caller's bounded attempt times out.
    fn on_finalize<'a>(
        &'a self,
        _session_family_id: &'a str,
        _finalize: &'a Finalize,
    ) -> BoxAccessFuture<'a, FinalizeDisposition> {
        Box::pin(async { FinalizeDisposition::Acknowledge(FinalizeState::UnknownOperation) })
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct FamilyKey {
    family_id: String,
    class: SessionClass,
}

#[derive(Debug)]
struct FamilyEntry {
    contract: NegotiatedSession,
    live_generation: Option<u64>,
    next_generation: u64,
    pools: FamilyPools,
}

#[derive(Clone, Debug)]
struct FamilyPools {
    invoke: Pool,
    finalize: Option<Pool>,
}

impl FamilyPools {
    fn new(limits: SessionLimits, metrics: Option<&ReceiverMetrics>, class: SessionClass) -> Self {
        let in_flight = usize::try_from(limits.in_flight).unwrap_or(usize::MAX);
        let finalize_in_flight = usize::try_from(limits.finalize_in_flight).unwrap_or(usize::MAX);
        let pool = |count, bytes, kind| {
            let pool = Pool::new(count, bytes);
            match metrics {
                Some(metrics) => {
                    pool.with_metrics(metrics.resource(class, kind, count as u64, bytes))
                }
                None => pool,
            }
        };
        Self {
            invoke: pool(in_flight, limits.in_flight_bytes, ReceiverPoolKind::Invoke),
            finalize: (finalize_in_flight > 0)
                .then(|| pool(finalize_in_flight, 0, ReceiverPoolKind::Finalize)),
        }
    }

    fn read_pools(&self) -> ReadPools {
        ReadPools {
            invoke: Some(self.invoke.clone()),
            finalize: self.finalize.clone(),
        }
    }
}

#[derive(Debug)]
struct FamilyState {
    entries: HashMap<FamilyKey, FamilyEntry>,
    callers: HashMap<String, CallerIdentity>,
}

/// Activated contracts of live processor families shared across sessions.
///
/// A hello in a known family must reproduce the activated effective contract
/// with a new physical identifier; a second live session of the same class in
/// one family is rejected.
pub struct FamilyRegistry {
    state: Mutex<FamilyState>,
    family_limit: usize,
}

impl Debug for FamilyRegistry {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let family_count = self
            .state
            .lock()
            .map_or(self.family_limit, |state| state.callers.len());
        formatter
            .debug_struct("FamilyRegistry")
            .field("family_count", &family_count)
            .field("family_limit", &self.family_limit)
            .finish_non_exhaustive()
    }
}

impl Default for FamilyRegistry {
    fn default() -> Self {
        Self {
            state: Mutex::new(FamilyState {
                entries: HashMap::new(),
                callers: HashMap::new(),
            }),
            family_limit: DEFAULT_RETIRED_LIMIT,
        }
    }
}

impl FamilyRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the activated contract of a family class, if any.
    #[must_use]
    pub fn activated(&self, family_id: &str, class: SessionClass) -> Option<NegotiatedSession> {
        self.state
            .lock()
            .ok()?
            .entries
            .get(&FamilyKey {
                family_id: family_id.to_owned(),
                class,
            })
            .map(|entry| entry.contract.clone())
    }

    /// Reports whether a session of `class` is live in the family.
    #[must_use]
    pub fn is_live(&self, family_id: &str, class: SessionClass) -> bool {
        self.state.lock().is_ok_and(|state| {
            state
                .entries
                .get(&FamilyKey {
                    family_id: family_id.to_owned(),
                    class,
                })
                .is_some_and(|entry| entry.live_generation.is_some())
        })
    }

    /// Forgets a family class so its next hello negotiates afresh; returns
    /// whether an inactive entry existed. A live generation cannot be
    /// retired out from under its lease.
    pub fn retire(&self, family_id: &str, class: SessionClass) -> bool {
        self.state.lock().is_ok_and(|mut state| {
            let key = FamilyKey {
                family_id: family_id.to_owned(),
                class,
            };
            if state
                .entries
                .get(&key)
                .is_none_or(|entry| entry.live_generation.is_some())
            {
                return false;
            }
            state.entries.remove(&key);
            if !state
                .entries
                .keys()
                .any(|entry| entry.family_id == family_id)
            {
                state.callers.remove(family_id);
            }
            true
        })
    }

    fn begin(
        &self,
        key: FamilyKey,
        contract: &NegotiatedSession,
        metrics: Option<&ReceiverMetrics>,
    ) -> Result<(u64, FamilyPools), SdkError> {
        let mut state = self.state.lock().map_err(|_| SdkError::Task)?;
        match state.callers.get(&key.family_id) {
            Some(caller) if caller != &contract.caller => {
                return Err(SdkError::Protocol(ProtocolError::ContractMismatch));
            }
            Some(_) => {}
            None if state.callers.len() >= self.family_limit => {
                return Err(SdkError::InvalidConfig);
            }
            None => {
                state
                    .callers
                    .insert(key.family_id.clone(), contract.caller.clone());
            }
        }
        match state.entries.get_mut(&key) {
            Some(entry) if entry.live_generation.is_some() => {
                Err(SdkError::Protocol(ProtocolError::ContractMismatch))
            }
            Some(entry) => {
                validate_reconnect(&entry.contract, contract)?;
                entry.contract = contract.clone();
                let generation = entry.next_generation.checked_add(1).ok_or(SdkError::Task)?;
                entry.next_generation = generation;
                entry.live_generation = Some(generation);
                Ok((generation, entry.pools.clone()))
            }
            None => {
                let pools = FamilyPools::new(contract.limits, metrics, contract.class());
                state.entries.insert(
                    key,
                    FamilyEntry {
                        contract: contract.clone(),
                        live_generation: Some(1),
                        next_generation: 1,
                        pools: pools.clone(),
                    },
                );
                Ok((1, pools))
            }
        }
    }

    fn release(&self, key: &FamilyKey, generation: u64) {
        if let Ok(mut state) = self.state.lock()
            && let Some(entry) = state.entries.get_mut(key)
            && entry.live_generation == Some(generation)
        {
            entry.live_generation = None;
        }
    }
}

struct FamilyLease {
    registry: Arc<FamilyRegistry>,
    key: FamilyKey,
    generation: u64,
    pools: FamilyPools,
}

impl Drop for FamilyLease {
    fn drop(&mut self) {
        self.registry.release(&self.key, self.generation);
    }
}

// ---- observation ordering

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ObservationKey {
    binding_id: String,
    exchange_id: String,
    stream: Option<ObservationStream>,
    direction: Option<Direction>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum ObservationStream {
    Source(String),
    Projection(String),
}

impl ObservationKey {
    fn of(invocation: &Invocation) -> Self {
        Self {
            binding_id: invocation.binding_id.clone(),
            exchange_id: invocation.exchange_id.clone(),
            stream: invocation
                .observation_stream_id
                .clone()
                .map(ObservationStream::Projection)
                .or_else(|| {
                    invocation
                        .source_attempt_id
                        .clone()
                        .map(ObservationStream::Source)
                }),
            direction: invocation.event.direction(),
        }
    }
}

type KeyQueue = VecDeque<(CorrelationId, Option<oneshot::Sender<()>>)>;

#[derive(Default)]
struct KeyedOrder {
    queues: HashMap<ObservationKey, KeyQueue>,
}

impl KeyedOrder {
    fn admit(&mut self, key: ObservationKey, correlation: CorrelationId) -> oneshot::Receiver<()> {
        let (grant, receiver) = oneshot::channel();
        let queue = self.queues.entry(key).or_default();
        if queue.is_empty() {
            let _ = grant.send(());
            queue.push_back((correlation, None));
        } else {
            queue.push_back((correlation, Some(grant)));
        }
        receiver
    }

    fn complete(&mut self, key: &ObservationKey, correlation: CorrelationId) {
        let Some(queue) = self.queues.get_mut(key) else {
            return;
        };
        let was_front = queue.front().is_some_and(|(id, _)| *id == correlation);
        queue.retain(|(id, _)| *id != correlation);
        if was_front {
            while let Some((_, grant)) = queue.front_mut() {
                let Some(grant) = grant.take() else {
                    break;
                };
                if grant.send(()).is_ok() {
                    break;
                }
                queue.pop_front();
            }
        }
        if queue.is_empty() {
            self.queues.remove(key);
        }
    }
}

// ---- dispatch

enum Completion {
    Reply {
        correlation: CorrelationId,
        family: CorrelationFamily,
        frame: Frame,
        queued: Option<LatencyTimer>,
    },
    Cancelled {
        correlation: CorrelationId,
    },
    FinalizeRetryable {
        correlation: CorrelationId,
    },
}

struct Pending {
    cancellation: Arc<CancellationState>,
    durable: Arc<DurableState>,
    key: Option<ObservationKey>,
    cancelled: bool,
}

enum ReaderEvent {
    Frame(Frame, SharedCharge),
    Refused {
        frame: Frame,
        attachment_len: u32,
        denied: AdmissionDenied,
    },
    Eof,
    Failed(SessionError),
}

struct ReaderTask(JoinHandle<()>);

impl Drop for ReaderTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone)]
struct Shared {
    handler: Arc<dyn ProcessorHandler>,
    session: Arc<NegotiatedSession>,
    protocol_limits: ProtocolLimits,
    lane: Lane,
    limits: FrameLimits,
    completions: mpsc::Sender<Completion>,
    detached: Arc<AtomicU64>,
    metrics: Option<ReceiverMetrics>,
}

impl Shared {
    fn timer(&self, phase: ReceiverPhase) -> Option<LatencyTimer> {
        self.metrics
            .as_ref()
            .map(|metrics| metrics.timer(self.session.class(), phase))
    }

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

    fn active_reply(
        &self,
        correlation: CorrelationId,
        invocation: &Invocation,
        output: Result<ActiveOutput, HandlerFailure>,
    ) -> Option<Frame> {
        let (message, raw) = match output {
            Ok(output) => (output.result, output.raw),
            Err(failure) => (
                results::failure(invocation, &failure.code, failure.retryable),
                Zeroizing::new(Vec::new()),
            ),
        };
        match self.checked_active_frame(correlation, invocation, &message, raw) {
            Ok(frame) => Some(frame),
            Err(_) => self.failure_frame(correlation, invocation, INTERNAL_ERROR_CODE, false),
        }
    }

    fn checked_active_frame(
        &self,
        correlation: CorrelationId,
        invocation: &Invocation,
        message: &ResultMessage,
        mut raw: Zeroizing<Vec<u8>>,
    ) -> Result<Frame, SdkError> {
        let validated = validate_invocation(invocation, &self.session, self.protocol_limits)?;
        let result = validate_result(message, validated, self.protocol_limits)?;
        validate_result_attachment_region(&result, validated, &raw)?;
        let metadata = encode(message, self.metadata_bound())?;
        Ok(self.frame(
            FrameKind::Result,
            Some(correlation),
            metadata,
            std::mem::take(&mut *raw),
        )?)
    }

    fn failure_frame(
        &self,
        correlation: CorrelationId,
        invocation: &Invocation,
        code: &str,
        retryable: bool,
    ) -> Option<Frame> {
        let message = results::failure(invocation, code, retryable);
        let metadata = encode(&message, self.metadata_bound()).ok()?;
        self.frame(FrameKind::Result, Some(correlation), metadata, Vec::new())
            .ok()
    }

    fn observation_reply(
        &self,
        correlation: CorrelationId,
        invocation: &Invocation,
        outcome: ObservationOutcome,
    ) -> Option<Frame> {
        let message = observation_message(invocation, outcome);
        let metadata = match encode(&message, self.metadata_bound()) {
            Ok(metadata) => metadata,
            Err(_) => encode(
                &observation_message(
                    invocation,
                    ObservationOutcome::RejectedPermanent {
                        code: INTERNAL_ERROR_CODE.to_owned(),
                    },
                ),
                self.metadata_bound(),
            )
            .ok()?,
        };
        self.frame(FrameKind::Result, Some(correlation), metadata, Vec::new())
            .ok()
    }
}

fn observation_message(invocation: &Invocation, outcome: ObservationOutcome) -> ResultMessage {
    let event_id = invocation.event_id.clone();
    let operation_id = invocation.operation_id.clone();
    match outcome {
        ObservationOutcome::Processed { reason_code } => ResultMessage::Processed {
            tag: ResultTag::Result,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            event_id,
            operation_id,
            reason_code: Nullable(reason_code),
            attachments: Vec::new(),
        },
        ObservationOutcome::RejectedRetryable {
            code,
            retry_after_ms,
        } => ResultMessage::RejectedRetryable {
            tag: ResultTag::Result,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            event_id,
            operation_id,
            error: ObservationRejection {
                code,
                retry_after_ms,
            },
            attachments: Vec::new(),
        },
        ObservationOutcome::RejectedPermanent { code } => ResultMessage::RejectedPermanent {
            tag: ResultTag::Result,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            event_id,
            operation_id,
            error: ObservationRejection {
                code,
                retry_after_ms: None,
            },
            attachments: Vec::new(),
        },
    }
}

async fn send_completion(shared: &Shared, completion: Completion) {
    let _ = shared.completions.send(completion).await;
}

async fn send_reply(
    shared: &Shared,
    correlation: CorrelationId,
    family: CorrelationFamily,
    frame: Option<Frame>,
    queued: Option<LatencyTimer>,
) {
    let completion = match frame {
        Some(frame) => Completion::Reply {
            correlation,
            family,
            frame,
            queued,
        },
        None => Completion::Cancelled { correlation },
    };
    send_completion(shared, completion).await;
}

fn finish_timer(timer: Option<LatencyTimer>, outcome: LatencyOutcome) {
    if let Some(timer) = timer {
        timer.finish(outcome);
    }
}

fn active_outcome(
    output: &Result<ActiveOutput, HandlerFailure>,
    timed_out: bool,
) -> LatencyOutcome {
    if timed_out {
        return LatencyOutcome::Timeout;
    }
    match output {
        Err(_) => LatencyOutcome::Failure,
        Ok(output) if matches!(output.result(), ResultMessage::Failure { .. }) => {
            LatencyOutcome::Failure
        }
        Ok(_) => LatencyOutcome::Success,
    }
}

enum PhaseOne<T> {
    Finished(T),
    Cancelled,
    Deadline,
    Durable,
}

async fn run_active(
    shared: Shared,
    correlation: CorrelationId,
    invocation: Invocation,
    attachments: SensitiveAttachments,
    context: InvocationContext,
    durable: Arc<DurableState>,
    _charge: SharedCharge,
) {
    let handler = Arc::clone(&shared.handler);
    let mut timing = shared.timer(ReceiverPhase::ActiveHandler);
    let mut future = handler.process(context.clone(), &invocation, &attachments);
    let deadline = context.deadline();
    let phase_one = {
        let cancelled = context.cancelled();
        let entered = durable.wait_entered();
        let expiry = sleep_opt(deadline);
        tokio::pin!(cancelled, entered, expiry);
        tokio::select! {
            biased;
            output = &mut future => PhaseOne::Finished(output),
            () = &mut entered => PhaseOne::Durable,
            () = &mut cancelled => PhaseOne::Cancelled,
            () = &mut expiry => PhaseOne::Deadline,
        }
    };
    match phase_one {
        PhaseOne::Finished(output) => {
            finish_timer(timing.take(), active_outcome(&output, false));
            let queued = shared.timer(ReceiverPhase::ReplyQueue);
            let frame = shared.active_reply(correlation, &invocation, output);
            send_reply(
                &shared,
                correlation,
                CorrelationFamily::Invoke,
                frame,
                queued,
            )
            .await;
        }
        PhaseOne::Cancelled => {
            finish_timer(timing.take(), LatencyOutcome::Cancelled);
            drop(future);
            send_completion(&shared, Completion::Cancelled { correlation }).await;
        }
        PhaseOne::Deadline => {
            finish_timer(timing.take(), LatencyOutcome::Timeout);
            drop(future);
            let queued = shared.timer(ReceiverPhase::ReplyQueue);
            let frame =
                shared.failure_frame(correlation, &invocation, DEADLINE_FAILURE_CODE, false);
            send_reply(
                &shared,
                correlation,
                CorrelationFamily::Invoke,
                frame,
                queued,
            )
            .await;
        }
        PhaseOne::Durable => {
            let ceiling = durable
                .ceiling()
                .map(|ceiling| Instant::now().checked_add(ceiling));
            let ceiling = ceiling.flatten();
            let expiry = sleep_opt(deadline);
            let detach = sleep_opt(ceiling);
            tokio::pin!(expiry, detach);
            let mut answered = false;
            loop {
                tokio::select! {
                    biased;
                    output = &mut future => {
                        finish_timer(timing.take(), active_outcome(&output, answered));
                        if !answered {
                            let queued = shared.timer(ReceiverPhase::ReplyQueue);
                            let frame = shared.active_reply(correlation, &invocation, output);
                            send_reply(&shared, correlation, CorrelationFamily::Invoke, frame, queued).await;
                        }
                        break;
                    }
                    () = &mut expiry, if !answered => {
                        answered = true;
                        shared.detached.fetch_add(1, Ordering::AcqRel);
                        let queued = shared.timer(ReceiverPhase::ReplyQueue);
                        let frame = shared.failure_frame(correlation, &invocation, DEADLINE_FAILURE_CODE, false);
                        send_reply(&shared, correlation, CorrelationFamily::Invoke, frame, queued).await;
                    }
                    () = &mut detach, if !answered => {
                        answered = true;
                        shared.detached.fetch_add(1, Ordering::AcqRel);
                        let queued = shared.timer(ReceiverPhase::ReplyQueue);
                        let frame = shared.failure_frame(correlation, &invocation, DURABLE_TIMEOUT_FAILURE_CODE, false);
                        send_reply(&shared, correlation, CorrelationFamily::Invoke, frame, queued).await;
                    }
                }
            }
            if answered {
                shared.detached.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }
}

async fn run_observation(
    shared: Shared,
    correlation: CorrelationId,
    invocation: Invocation,
    attachments: SensitiveAttachments,
    context: InvocationContext,
    ordering: (oneshot::Receiver<()>, Option<LatencyTimer>),
    _charge: SharedCharge,
) {
    let (grant, timing) = ordering;
    let deadline = context.deadline();
    let granted = {
        let cancelled = context.cancelled();
        let expiry = sleep_opt(deadline);
        tokio::pin!(cancelled, expiry);
        tokio::select! {
            biased;
            granted = grant => if granted.is_ok() { LatencyOutcome::Success } else { LatencyOutcome::Cancelled },
            () = &mut cancelled => LatencyOutcome::Cancelled,
            () = &mut expiry => LatencyOutcome::Timeout,
        }
    };
    finish_timer(timing, granted);
    if granted != LatencyOutcome::Success {
        send_completion(&shared, Completion::Cancelled { correlation }).await;
        return;
    }
    let handler = Arc::clone(&shared.handler);
    let timing = shared.timer(ReceiverPhase::ObservationHandler);
    let mut future = handler.observe(context.clone(), &invocation, &attachments);
    let cancelled = context.cancelled();
    let expiry = sleep_opt(deadline);
    tokio::pin!(cancelled, expiry);
    let outcome = tokio::select! {
        biased;
        outcome = &mut future => Ok(outcome),
        () = &mut cancelled => Err(LatencyOutcome::Cancelled),
        () = &mut expiry => Err(LatencyOutcome::Timeout),
    };
    let measured = match &outcome {
        Ok(ObservationOutcome::Processed { .. }) => LatencyOutcome::Success,
        Ok(_) => LatencyOutcome::Failure,
        Err(outcome) => *outcome,
    };
    finish_timer(timing, measured);
    if let Ok(outcome) = outcome {
        let queued = shared.timer(ReceiverPhase::ReplyQueue);
        let frame = shared.observation_reply(correlation, &invocation, outcome);
        send_reply(
            &shared,
            correlation,
            CorrelationFamily::Invoke,
            frame,
            queued,
        )
        .await;
    } else {
        drop(future);
        send_completion(&shared, Completion::Cancelled { correlation }).await;
    }
}

async fn run_finalize(
    shared: Shared,
    correlation: CorrelationId,
    finalize: Finalize,
    _charge: SharedCharge,
) {
    let handler = Arc::clone(&shared.handler);
    let timing = shared.timer(ReceiverPhase::FinalizeHandler);
    let disposition = handler
        .on_finalize(&shared.session.session.family_id, &finalize)
        .await;
    finish_timer(
        timing,
        if matches!(disposition, FinalizeDisposition::Acknowledge(_)) {
            LatencyOutcome::Success
        } else {
            LatencyOutcome::Failure
        },
    );
    let FinalizeDisposition::Acknowledge(state) = disposition else {
        send_completion(&shared, Completion::FinalizeRetryable { correlation }).await;
        return;
    };
    let queued = shared.timer(ReceiverPhase::ReplyQueue);
    let mut acknowledgement = FinalizeAck::new(finalize.operation_id(), finalize.action(), state);
    if acknowledgement.validate_against(&finalize).is_err() {
        acknowledgement.state = FinalizeState::Conflict;
    }
    let frame = encode(&acknowledgement, shared.metadata_bound())
        .ok()
        .and_then(|metadata| {
            shared
                .frame(
                    FrameKind::FinalizeAck,
                    Some(correlation),
                    metadata,
                    Vec::new(),
                )
                .ok()
        });
    send_reply(
        &shared,
        correlation,
        CorrelationFamily::Finalize,
        frame,
        queued,
    )
    .await;
}

// ---- session

#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    completed: u64,
    cancelled: u64,
    finalizations_completed: u64,
}

#[derive(Clone, Copy)]
enum WorkAdmission {
    Open,
    Quiescing,
}

#[derive(Clone, Copy)]
struct RunMode {
    stop_when_drained: bool,
    stop_when_settled: bool,
    watch_shutdown: bool,
    work_admission: WorkAdmission,
    deadline: Option<Instant>,
}

impl RunMode {
    const SERVE: Self = Self {
        stop_when_drained: false,
        stop_when_settled: false,
        watch_shutdown: true,
        work_admission: WorkAdmission::Open,
        deadline: None,
    };

    const fn drain(deadline: Option<Instant>) -> Self {
        Self {
            stop_when_drained: true,
            stop_when_settled: false,
            watch_shutdown: false,
            work_admission: WorkAdmission::Quiescing,
            deadline,
        }
    }

    const fn settle(deadline: Option<Instant>) -> Self {
        Self {
            stop_when_drained: false,
            stop_when_settled: true,
            watch_shutdown: false,
            work_admission: WorkAdmission::Quiescing,
            deadline,
        }
    }
}

enum Step {
    LocalShutdown,
    Expired,
    Completion(Option<Completion>),
    Event(Option<ReaderEvent>),
    WriterFailed(WriterFailure),
    BacklogMoved,
}

enum LoopExit {
    Shutdown(Shutdown),
    LocalShutdown,
    Disconnected,
    Settled,
    Expired,
}

struct Session<'a> {
    shared: Shared,
    writer: Option<FrameWriter>,
    writer_failed: watch::Receiver<Option<WriterFailure>>,
    writer_grace: Duration,
    frames: mpsc::Receiver<ReaderEvent>,
    completions: mpsc::Receiver<Completion>,
    shutdown: &'a dyn AccessCancellation,
    correlations: CorrelationRegistry,
    pending: HashMap<CorrelationId, Pending>,
    pending_finalizes: HashSet<CorrelationId>,
    order: KeyedOrder,
    counts: Counts,
    _reader: ReaderTask,
}

/// Cancellation is unconditional on session exit: whichever path ends the
/// session (a clean exit, a failed write, a reader failure, or the future
/// being dropped), every in-flight handler observes cancellation and every
/// pending correlation is retired so no task, permit, or correlation leaks.
impl Drop for Session<'_> {
    fn drop(&mut self) {
        self.cancel_all();
        self.correlations.disconnect();
    }
}

impl Session<'_> {
    fn live_pending(&self) -> usize {
        self.pending
            .values()
            .filter(|entry| !entry.cancelled)
            .count()
    }

    fn settled(&self) -> bool {
        self.pending
            .values()
            .all(|entry| entry.cancelled && entry.durable.entered())
            && self.pending_finalizes.is_empty()
    }

    fn drained(&self) -> bool {
        self.live_pending() == 0 && self.pending_finalizes.is_empty()
    }

    /// Enqueues one frame on the dedicated writer without blocking.
    fn write(&mut self, frame: Frame) {
        if let Some(writer) = self.writer.as_mut() {
            writer.enqueue(frame);
        }
    }

    fn write_reply(&mut self, frame: Frame, queued: Option<LatencyTimer>) {
        if let Some(writer) = self.writer.as_mut() {
            writer.enqueue_reply(frame, queued);
        }
    }

    fn fail(&mut self, code: ProtocolErrorCode, error: SdkError) -> SdkError {
        if let (Some(metrics), SdkError::Correlation(failure)) = (&self.shared.metrics, error) {
            metrics.registry_failure(self.shared.session.class(), failure);
        }
        let message = ProtocolErrorMessage::new(code, true);
        if let Ok(metadata) = encode(&message, self.shared.metadata_bound())
            && let Ok(frame) =
                self.shared
                    .frame(FrameKind::ProtocolError, None, metadata, Vec::new())
        {
            self.write(frame);
        }
        self.cancel_all();
        self.correlations.disconnect();
        error
    }

    fn cancel_all(&mut self) {
        for entry in self.pending.values_mut() {
            if !entry.cancelled {
                entry.cancelled = true;
                entry.cancellation.cancel();
                self.counts.cancelled += 1;
            }
        }
        let live: Vec<CorrelationId> = self.pending.keys().copied().collect();
        for correlation in live {
            let _ = self.correlations.cancel(correlation);
        }
    }

    /// Ends the session: cancels every handler, retires every correlation,
    /// and gives the writer a bounded grace to flush queued frames.
    async fn finish(&mut self) {
        self.cancel_all();
        self.correlations.disconnect();
        if let Some(writer) = self.writer.take() {
            writer.finish(self.writer_grace).await;
        }
    }

    async fn run_until(&mut self, mode: RunMode) -> Result<LoopExit, SdkError> {
        loop {
            if mode.stop_when_drained && self.drained() {
                return Ok(LoopExit::Settled);
            }
            if mode.stop_when_settled && self.settled() {
                return Ok(LoopExit::Settled);
            }
            let shutdown = self.shutdown;
            let watch_shutdown = mode.watch_shutdown;
            let expiry = sleep_opt(mode.deadline);
            tokio::pin!(expiry);
            let has_backlog = self.writer.as_ref().is_some_and(FrameWriter::has_backlog);
            let step = {
                let failure_watch = &mut self.writer_failed;
                let writer = self.writer.as_mut();
                tokio::select! {
                    biased;
                    () = shutdown.cancelled(), if watch_shutdown => Step::LocalShutdown,
                    () = &mut expiry => Step::Expired,
                    failure = writer_failed(failure_watch) => Step::WriterFailed(failure),
                    completion = self.completions.recv() => Step::Completion(completion),
                    event = self.frames.recv() => Step::Event(event),
                    () = push_backlog(writer), if has_backlog => Step::BacklogMoved,
                }
            };
            match step {
                Step::LocalShutdown => return Ok(LoopExit::LocalShutdown),
                Step::Expired => return Ok(LoopExit::Expired),
                Step::BacklogMoved => {}
                Step::WriterFailed(WriterFailure::Io(error)) => {
                    return Err(SdkError::Session(error));
                }
                Step::WriterFailed(WriterFailure::Stalled | WriterFailure::Overflowed) => {
                    return Err(SdkError::PeerWedged);
                }
                Step::Completion(Some(completion)) => self.on_completion(completion)?,
                Step::Completion(None) => return Err(SdkError::Task),
                Step::Event(Some(ReaderEvent::Frame(frame, charge))) => {
                    if let Some(exit) = self.on_frame(frame, charge, mode.work_admission)? {
                        return Ok(exit);
                    }
                }
                Step::Event(Some(ReaderEvent::Refused {
                    frame,
                    attachment_len,
                    denied,
                })) => {
                    self.on_refused(frame, attachment_len, denied)?;
                }
                Step::Event(Some(ReaderEvent::Eof) | None) => return Ok(LoopExit::Disconnected),
                Step::Event(Some(ReaderEvent::Failed(error))) => {
                    let code = match error {
                        SessionError::AdmissionDenied(_)
                        | SessionError::MetadataTooLarge
                        | SessionError::ControlFrameTooLarge
                        | SessionError::AttachmentsTooLarge
                        | SessionError::FrameTooLarge => ProtocolErrorCode::FrameTooLarge,
                        SessionError::InvalidCorrelation => ProtocolErrorCode::InvalidCorrelation,
                        _ => ProtocolErrorCode::Other,
                    };
                    return Err(self.fail(code, SdkError::Session(error)));
                }
            }
        }
    }

    fn on_completion(&mut self, completion: Completion) -> Result<(), SdkError> {
        match completion {
            Completion::Reply {
                correlation,
                family: CorrelationFamily::Finalize,
                frame,
                queued,
            } => {
                self.pending_finalizes.remove(&correlation);
                match self.correlations.complete_finalize(correlation) {
                    Ok(ReplyDisposition::Accepted) => {
                        self.write_reply(frame, queued);
                        self.counts.finalizations_completed += 1;
                    }
                    Ok(ReplyDisposition::Ignored(_)) => {}
                    Err(error) => {
                        return Err(self.fail(
                            ProtocolErrorCode::InvalidCorrelation,
                            SdkError::Correlation(error),
                        ));
                    }
                }
            }
            Completion::Reply {
                correlation,
                family: CorrelationFamily::Invoke,
                frame,
                queued,
            } => {
                let Some(entry) = self.pending.remove(&correlation) else {
                    return Ok(());
                };
                if let Some(key) = &entry.key {
                    self.order.complete(key, correlation);
                }
                if entry.cancelled {
                    return Ok(());
                }
                match self.correlations.complete(correlation) {
                    Ok(ReplyDisposition::Accepted) => {
                        self.write_reply(frame, queued);
                        self.counts.completed += 1;
                    }
                    Ok(ReplyDisposition::Ignored(_)) => {}
                    Err(error) => {
                        return Err(self.fail(
                            ProtocolErrorCode::InvalidCorrelation,
                            SdkError::Correlation(error),
                        ));
                    }
                }
            }
            Completion::Cancelled { correlation } => {
                if let Some(entry) = self.pending.remove(&correlation) {
                    if let Some(key) = &entry.key {
                        self.order.complete(key, correlation);
                    }
                    if !entry.cancelled {
                        self.counts.cancelled += 1;
                    }
                    let _ = self.correlations.cancel(correlation);
                }
            }
            Completion::FinalizeRetryable { correlation } => {
                self.pending_finalizes.remove(&correlation);
                match self.correlations.complete_finalize(correlation) {
                    Ok(ReplyDisposition::Accepted | ReplyDisposition::Ignored(_)) => {}
                    Err(error) => {
                        return Err(self.fail(
                            ProtocolErrorCode::InvalidCorrelation,
                            SdkError::Correlation(error),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn on_frame(
        &mut self,
        frame: Frame,
        charge: SharedCharge,
        work_admission: WorkAdmission,
    ) -> Result<Option<LoopExit>, SdkError> {
        let header = frame.header();
        match header.kind() {
            FrameKind::Invoke if matches!(work_admission, WorkAdmission::Open) => {
                self.on_invoke(frame, charge)?;
            }
            FrameKind::Invoke => {
                let attachment_len = frame.header().attachment_len();
                self.on_refused(frame, attachment_len, AdmissionDenied::Refused)?;
            }
            FrameKind::Finalize => {
                self.on_finalize(frame, charge)?;
            }
            FrameKind::Cancel => {
                self.on_cancel(&frame)?;
            }
            FrameKind::Ping => {
                let pong = self
                    .shared
                    .frame(FrameKind::Pong, None, Vec::new(), Vec::new())?;
                self.write(pong);
            }
            FrameKind::Shutdown => {
                let shutdown = match frame.expose_metadata(|metadata| {
                    decode::<Shutdown>(metadata, self.shared.metadata_bound())
                }) {
                    Ok(shutdown) => shutdown,
                    Err(error) => {
                        return Err(self.fail(error.into(), SdkError::Protocol(error)));
                    }
                };
                return Ok(Some(LoopExit::Shutdown(shutdown)));
            }
            FrameKind::ProtocolError => {
                let report = frame.expose_metadata(|metadata| {
                    decode::<ProtocolErrorMessage>(metadata, self.shared.metadata_bound())
                });
                match report {
                    Ok(report) if report.fatal => {
                        self.cancel_all();
                        self.correlations.disconnect();
                        return Err(SdkError::PeerProtocolError(report.code));
                    }
                    Ok(_) => {}
                    Err(error) => {
                        return Err(self.fail(error.into(), SdkError::Protocol(error)));
                    }
                }
            }
            FrameKind::Hello
            | FrameKind::HelloAck
            | FrameKind::Result
            | FrameKind::Pong
            | FrameKind::FinalizeAck
            | FrameKind::ShutdownAck => {
                return Err(self.fail(ProtocolErrorCode::Other, SdkError::UnexpectedFrame));
            }
        }
        Ok(None)
    }

    fn on_invoke(&mut self, frame: Frame, charge: SharedCharge) -> Result<(), SdkError> {
        let Some(correlation) = frame.header().correlation_id() else {
            return Err(self.fail(
                ProtocolErrorCode::InvalidCorrelation,
                SdkError::UnexpectedFrame,
            ));
        };
        if let Err(error) = self.correlations.admit(correlation) {
            let code = match error {
                CorrelationError::AtCapacity | CorrelationError::AllocationFailed => {
                    ProtocolErrorCode::Other
                }
                _ => ProtocolErrorCode::InvalidCorrelation,
            };
            return Err(self.fail(code, SdkError::Correlation(error)));
        }
        let decoded = frame.expose_metadata(|metadata| {
            decode::<Invocation>(metadata, self.shared.metadata_bound())
        });
        let invocation = match decoded {
            Ok(invocation) => invocation,
            Err(error) => return Err(self.fail(error.into(), SdkError::Protocol(error))),
        };
        if let Err(error) = validate_invocation(
            &invocation,
            &self.shared.session,
            self.shared.protocol_limits,
        ) {
            return Err(self.fail(error.into(), SdkError::Protocol(error)));
        }
        // Move the attachment region out of the frame instead of copying it
        // so the charged body exists once.
        let raw = frame.into_attachments();
        let attachments = match SensitiveAttachments::split(&invocation.attachments, raw) {
            Ok(attachments) => attachments,
            Err(error) => return Err(self.fail(error.into(), SdkError::Protocol(error))),
        };
        let cancellation = Arc::new(CancellationState::default());
        let ceiling =
            invocation
                .allowed
                .as_ref()
                .and_then(|allowed| match allowed.finalization() {
                    FinalizationGrant::Required {
                        max_durable_section_ms,
                    } => Some(Duration::from_millis(max_durable_section_ms)),
                    FinalizationGrant::None => None,
                });
        let durable = Arc::new(DurableState::new(ceiling));
        let deadline = invocation
            .remaining_budget_ms
            .and_then(|budget| Instant::now().checked_add(Duration::from_millis(budget)));
        let context = InvocationContext::new(
            Arc::clone(&self.shared.session),
            &invocation,
            deadline,
            Arc::clone(&cancellation),
            Arc::clone(&durable),
        );
        let key = (!invocation.is_active()).then(|| ObservationKey::of(&invocation));
        self.pending.insert(
            correlation,
            Pending {
                cancellation,
                durable: Arc::clone(&durable),
                key: key.clone(),
                cancelled: false,
            },
        );
        match key {
            Some(key) => {
                let grant = self.order.admit(key, correlation);
                tokio::spawn(run_observation(
                    self.shared.clone(),
                    correlation,
                    invocation,
                    attachments,
                    context,
                    (grant, self.shared.timer(ReceiverPhase::OrderingWait)),
                    charge,
                ));
            }
            None => {
                tokio::spawn(run_active(
                    self.shared.clone(),
                    correlation,
                    invocation,
                    attachments,
                    context,
                    durable,
                    charge,
                ));
            }
        }
        Ok(())
    }

    fn on_finalize(&mut self, frame: Frame, charge: SharedCharge) -> Result<(), SdkError> {
        let Some(correlation) = frame.header().correlation_id() else {
            return Err(self.fail(
                ProtocolErrorCode::InvalidCorrelation,
                SdkError::UnexpectedFrame,
            ));
        };
        if let Err(error) = self.correlations.admit_finalize(correlation) {
            let code = match error {
                CorrelationError::FinalizeAtCapacity | CorrelationError::AllocationFailed => {
                    ProtocolErrorCode::Other
                }
                _ => ProtocolErrorCode::InvalidCorrelation,
            };
            return Err(self.fail(code, SdkError::Correlation(error)));
        }
        let decoded = frame
            .expose_metadata(|metadata| decode::<Finalize>(metadata, self.shared.metadata_bound()));
        let finalize = match decoded {
            Ok(finalize) => finalize,
            Err(error) => return Err(self.fail(error.into(), SdkError::Protocol(error))),
        };
        drop(frame);
        self.pending_finalizes.insert(correlation);
        tokio::spawn(run_finalize(
            self.shared.clone(),
            correlation,
            finalize,
            charge,
        ));
        Ok(())
    }

    fn on_cancel(&mut self, frame: &Frame) -> Result<(), SdkError> {
        let Some(correlation) = frame.header().correlation_id() else {
            return Err(self.fail(
                ProtocolErrorCode::InvalidCorrelation,
                SdkError::UnexpectedFrame,
            ));
        };
        let decoded = frame
            .expose_metadata(|metadata| decode::<Cancel>(metadata, self.shared.metadata_bound()));
        if let Err(error) = decoded {
            return Err(self.fail(error.into(), SdkError::Protocol(error)));
        }
        // The registry distinguishes a benign late cancel (the invocation
        // was retired by a racing result: ignored) from a cancel naming a
        // finalization or a never-issued correlation (fatal, 24.1).
        match self.correlations.cancel(correlation) {
            Ok(true) => {
                if let Some(entry) = self.pending.get_mut(&correlation)
                    && !entry.cancelled
                {
                    entry.cancelled = true;
                    entry.cancellation.cancel();
                    self.counts.cancelled += 1;
                }
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(error) => Err(self.fail(
                ProtocolErrorCode::InvalidCorrelation,
                SdkError::Correlation(error),
            )),
        }
    }

    /// Answers an invoke refused at admission without dispatching it: the
    /// correlation is admitted into the registry's refusal slot and retired
    /// at once so reuse detection stays exact, and the caller receives
    /// `failure { receiver_overloaded }` or a retryable observation rejection
    /// immediately. Only a correlation-rule violation (reuse, or a
    /// registry that cannot grow) is fatal.
    fn on_refused(
        &mut self,
        frame: Frame,
        attachment_len: u32,
        _denied: AdmissionDenied,
    ) -> Result<(), SdkError> {
        let Some(correlation) = frame.header().correlation_id() else {
            return Err(self.fail(
                ProtocolErrorCode::InvalidCorrelation,
                SdkError::UnexpectedFrame,
            ));
        };
        if let Err(error) = self.correlations.admit(correlation) {
            let code = match error {
                CorrelationError::AtCapacity | CorrelationError::AllocationFailed => {
                    ProtocolErrorCode::Other
                }
                _ => ProtocolErrorCode::InvalidCorrelation,
            };
            return Err(self.fail(code, SdkError::Correlation(error)));
        }
        let decoded = frame.expose_metadata(|metadata| {
            decode::<Invocation>(metadata, self.shared.metadata_bound())
        });
        let invocation = match decoded {
            Ok(invocation) => invocation,
            Err(error) => return Err(self.fail(error.into(), SdkError::Protocol(error))),
        };
        drop(frame);
        if let Err(error) = validate_invocation(
            &invocation,
            &self.shared.session,
            self.shared.protocol_limits,
        ) {
            return Err(self.fail(error.into(), SdkError::Protocol(error)));
        }
        let declared_len = invocation
            .attachments
            .iter()
            .try_fold(0_u64, |total, descriptor| {
                total.checked_add(descriptor.length)
            });
        if declared_len != Some(u64::from(attachment_len)) {
            return Err(self.fail(
                ProtocolErrorCode::InvalidAttachment,
                SdkError::Protocol(ProtocolError::AttachmentLengthMismatch),
            ));
        }
        let reply = if invocation.is_active() {
            self.shared
                .failure_frame(correlation, &invocation, RECEIVER_OVERLOADED_CODE, true)
        } else {
            self.shared.observation_reply(
                correlation,
                &invocation,
                ObservationOutcome::RejectedRetryable {
                    code: RECEIVER_OVERLOADED_CODE.to_owned(),
                    retry_after_ms: None,
                },
            )
        };
        let _ = self.correlations.complete(correlation);
        if let Some(reply) = reply {
            self.write(reply);
            self.counts.completed += 1;
        }
        Ok(())
    }

    async fn finish_shutdown(&mut self, shutdown: &Shutdown) -> Result<(), SdkError> {
        if shutdown.mode == ShutdownMode::Drain {
            let deadline =
                Instant::now().checked_add(Duration::from_millis(shutdown.remaining_budget_ms));
            match self.run_until(RunMode::drain(deadline)).await? {
                LoopExit::Disconnected => return Ok(()),
                LoopExit::Shutdown(_)
                | LoopExit::LocalShutdown
                | LoopExit::Settled
                | LoopExit::Expired => {}
            }
        }
        self.cancel_all();
        self.settle().await?;
        let detached = self.shared.detached.load(Ordering::Acquire);
        let ack = ShutdownAck::new(
            OperationCounts {
                completed: self.counts.completed,
                cancelled: self.counts.cancelled,
                pending: u64::try_from(self.pending.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(detached),
            },
            OperationCounts {
                completed: self.counts.finalizations_completed,
                cancelled: 0,
                pending: u64::try_from(self.pending_finalizes.len()).unwrap_or(u64::MAX),
            },
        );
        let metadata = encode(&ack, self.shared.metadata_bound())?;
        let frame = self
            .shared
            .frame(FrameKind::ShutdownAck, None, metadata, Vec::new())?;
        self.write(frame);
        Ok(())
    }

    async fn settle(&mut self) -> Result<(), SdkError> {
        let deadline = Instant::now().checked_add(SETTLE_BUDGET);
        match self.run_until(RunMode::settle(deadline)).await? {
            LoopExit::Disconnected
            | LoopExit::Shutdown(_)
            | LoopExit::LocalShutdown
            | LoopExit::Settled
            | LoopExit::Expired => Ok(()),
        }
    }

    async fn local_shutdown(&mut self, grace: Duration) -> Result<(), SdkError> {
        let deadline = Instant::now().checked_add(grace);
        match self.run_until(RunMode::drain(deadline)).await? {
            LoopExit::Disconnected => return Ok(()),
            LoopExit::Shutdown(_)
            | LoopExit::LocalShutdown
            | LoopExit::Settled
            | LoopExit::Expired => {}
        }
        self.cancel_all();
        self.settle().await
    }
}

// ---- handshake

struct Handshake {
    lane: Lane,
    session: NegotiatedSession,
    admission: SessionAdmission,
    family: Option<FamilyLease>,
}

fn min_limits(left: SessionLimits, right: SessionLimits) -> SessionLimits {
    SessionLimits {
        metadata_bytes: left.metadata_bytes.min(right.metadata_bytes),
        attachment_count: left.attachment_count.min(right.attachment_count),
        attachment_bytes_each: left.attachment_bytes_each.min(right.attachment_bytes_each),
        attachment_bytes_total: left
            .attachment_bytes_total
            .min(right.attachment_bytes_total),
        in_flight: left.in_flight.min(right.in_flight),
        finalize_in_flight: left.finalize_in_flight.min(right.finalize_in_flight),
        in_flight_bytes: left.in_flight_bytes.min(right.in_flight_bytes),
    }
}

fn build_ack(
    hello: &Hello,
    config: &ReceiverConfig,
    admission: &SessionAdmission,
    activated: Option<&NegotiatedSession>,
) -> HelloAck {
    let mut ack = HelloAck::accept_all(hello, config.receiver_instance_id.clone());
    ack.accepted_scope_contracts
        .clone_from(&admission.scope_contracts);
    if let Some(activated) = activated {
        ack.limits = activated.limits;
        ack.accepted_bindings = activated
            .bindings
            .iter()
            .map(|binding| binding.id().to_owned())
            .collect();
        ack.accepted_scope_contracts
            .clone_from(&activated.accepted_scope_contracts);
        return ack;
    }
    let mut limits = min_limits(hello.limits, config.limits);
    if let Some(reduced) = admission.limits {
        limits = min_limits(limits, reduced);
    }
    ack.limits = limits;
    ack.accepted_bindings = hello
        .bindings
        .iter()
        .filter(|binding| {
            admission
                .accepted
                .as_ref()
                .is_none_or(|accepted| accepted.iter().any(|id| id == binding.id()))
        })
        .filter(|binding| limits.covers(binding))
        .map(|binding| binding.id().to_owned())
        .collect();
    ack
}

fn admission_covers_activated(
    hello: &Hello,
    config: &ReceiverConfig,
    admission: &SessionAdmission,
    activated: &NegotiatedSession,
) -> bool {
    let mut ceiling = min_limits(hello.limits, config.limits);
    if let Some(reduced) = admission.limits {
        ceiling = min_limits(ceiling, reduced);
    }
    activated.limits.within(ceiling)
        && admission.scope_contracts.len() == activated.accepted_scope_contracts.len()
        && admission
            .scope_contracts
            .iter()
            .all(|contract| activated.scope_contract(&contract.scope_binding_id) == Some(contract))
        && activated.bindings.iter().all(|binding| {
            admission
                .accepted
                .as_ref()
                .is_none_or(|accepted| accepted.iter().any(|id| id == binding.id()))
        })
}

async fn write_handshake_error<S>(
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

async fn check_enforcement_support<S>(
    stream: &mut S,
    lane: Lane,
    limits: FrameLimits,
    config: &ReceiverConfig,
    hello: &Hello,
) -> Result<(), SdkError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !config.supports_enforcement(hello) {
        write_handshake_error(stream, lane, limits, ProtocolErrorCode::InvalidHandshake).await;
        return Err(SdkError::SessionRejected);
    }
    Ok(())
}

async fn perform_handshake<S>(
    stream: &mut S,
    handler: &dyn ProcessorHandler,
    config: &ReceiverConfig,
) -> Result<Handshake, SdkError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let limits = frame_limits(&config.limits)?;
    let frame = read_hello_frame(stream, limits, &mut UnchargedAdmission)
        .await?
        .ok_or(SdkError::HandshakeIo)?;
    let lane = frame.header().lane();
    let metadata_bound = usize::try_from(config.limits.metadata_bytes).unwrap_or(usize::MAX);
    let hello = match frame.expose_metadata(|metadata| decode::<Hello>(metadata, metadata_bound)) {
        Ok(hello) => hello,
        Err(error) => {
            write_handshake_error(stream, lane, limits, ProtocolErrorCode::InvalidHandshake).await;
            return Err(SdkError::Protocol(error));
        }
    };
    drop(frame);
    if hello.session.class != class_for(lane) {
        write_handshake_error(stream, lane, limits, ProtocolErrorCode::InvalidHandshake).await;
        return Err(SdkError::WrongLane);
    }
    if !hello
        .processing_protocol_versions
        .contains(&PROCESSING_PROTOCOL_VERSION)
    {
        write_handshake_error(stream, lane, limits, ProtocolErrorCode::UnsupportedVersion).await;
        return Err(SdkError::Protocol(ProtocolError::UnsupportedVersion));
    }
    check_enforcement_support(stream, lane, limits, config, &hello).await?;
    let Ok(admission) = handler.admit_session(&hello) else {
        write_handshake_error(stream, lane, limits, ProtocolErrorCode::Other).await;
        return Err(SdkError::SessionRejected);
    };
    let key = FamilyKey {
        family_id: hello.session.family_id.clone(),
        class: hello.session.class,
    };
    let activated = config
        .families
        .as_ref()
        .and_then(|families| families.activated(&key.family_id, key.class));
    if activated
        .as_ref()
        .is_some_and(|activated| !admission_covers_activated(&hello, config, &admission, activated))
    {
        write_handshake_error(stream, lane, limits, ProtocolErrorCode::InvalidHandshake).await;
        return Err(SdkError::SessionRejected);
    }
    let ack = build_ack(&hello, config, &admission, activated.as_ref());
    let session = match negotiate(&hello, &ack) {
        Ok(session) => session,
        Err(error) => {
            write_handshake_error(stream, lane, limits, ProtocolErrorCode::InvalidHandshake).await;
            return Err(SdkError::Protocol(error));
        }
    };
    if frame_limits(&session.limits).is_err() || pool_limits(&session.limits).is_err() {
        write_handshake_error(stream, lane, limits, ProtocolErrorCode::InvalidHandshake).await;
        return Err(SdkError::InvalidConfig);
    }
    let family = match &config.families {
        Some(families) => {
            let (generation, pools) =
                match families.begin(key.clone(), &session, config.metrics.as_ref()) {
                    Ok(started) => started,
                    Err(error) => {
                        write_handshake_error(
                            stream,
                            lane,
                            limits,
                            ProtocolErrorCode::InvalidHandshake,
                        )
                        .await;
                        return Err(error);
                    }
                };
            Some(FamilyLease {
                registry: Arc::clone(families),
                key,
                generation,
                pools,
            })
        }
        None => None,
    };
    let metadata = encode(&ack, metadata_bound)?;
    let frame = Frame::new(
        FrameKind::HelloAck,
        lane,
        None,
        metadata,
        Vec::new(),
        limits,
    )?;
    write_frame(stream, &frame, limits).await?;
    Ok(Handshake {
        lane,
        session,
        admission,
        family,
    })
}

fn spawn_reader<R>(
    mut reader: R,
    lane: Lane,
    limits: FrameLimits,
    pools: ReadPools,
) -> (ReaderTask, mpsc::Receiver<ReaderEvent>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let (sender, receiver) = mpsc::channel(1);
    let task = tokio::spawn(async move {
        loop {
            let event = match read_charged_frame(&mut reader, lane, limits, &pools).await {
                Ok(ReadOutcome::Frame(frame, charge)) => ReaderEvent::Frame(frame, charge),
                Ok(ReadOutcome::Refused {
                    frame,
                    attachment_len,
                    denied,
                }) => ReaderEvent::Refused {
                    frame,
                    attachment_len,
                    denied,
                },
                Ok(ReadOutcome::Eof) => ReaderEvent::Eof,
                Err(error) => ReaderEvent::Failed(error),
            };
            let terminal = !matches!(event, ReaderEvent::Frame(..) | ReaderEvent::Refused { .. });
            if sender.send(event).await.is_err() || terminal {
                return;
            }
        }
    });
    (ReaderTask(task), receiver)
}

/// Serves one caller-initiated processor session over a caller-owned
/// stream.
///
/// The first frame fixes the lane; the hello is negotiated with the handler's
/// admission and the configured ceilings. Active invocations dispatch
/// concurrently up to the negotiated `in_flight` and `in_flight_bytes`
/// budgets with header-first charged admission; observations preserve order
/// per `{exchange, source attempt or observation stream, direction}` key while
/// different keys run concurrently; finalizations are served from the
/// dedicated `finalize_in_flight` budget. Cancellation tombstones the
/// correlation and signals the handler without tearing down the session.
///
/// # Errors
///
/// Returns a sanitized framing, semantic, correlation, or state-machine
/// failure after reporting a fatal `protocol_error` to the peer where the
/// violation was the peer's.
pub async fn serve<S>(
    mut stream: S,
    handler: Arc<dyn ProcessorHandler>,
    shutdown: &dyn AccessCancellation,
    config: ReceiverConfig,
) -> Result<SessionEnd, SdkError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let handshake = timeout(
        config.handshake_timeout,
        perform_handshake(&mut stream, handler.as_ref(), &config),
    );
    let handshake = tokio::select! {
        biased;
        () = shutdown.cancelled() => return Ok(SessionEnd::LocalShutdown),
        outcome = handshake => outcome.map_err(|_| SdkError::HandshakeTimeout)??,
    };
    let session = Arc::new(handshake.session);
    let limits = frame_limits(&session.limits)?;
    let protocol_limits = ProtocolLimits::from_session(session.limits);
    let in_flight = usize::try_from(session.limits.in_flight).unwrap_or(usize::MAX);
    let finalize_in_flight =
        usize::try_from(session.limits.finalize_in_flight).unwrap_or(usize::MAX);
    let pools = handshake.family.as_ref().map_or_else(
        || FamilyPools::new(session.limits, config.metrics.as_ref(), session.class()).read_pools(),
        |family| family.pools.read_pools(),
    );
    let _pool_connections = (
        pools.invoke.as_ref().and_then(Pool::connect_metrics),
        pools.finalize.as_ref().and_then(Pool::connect_metrics),
    );
    let _session_metrics = config.metrics.as_ref().map(ReceiverMetrics::session);
    // The registry holds one slot beyond the admission pool: a live handler
    // holds both its pool permit and its registry slot until it settles, so
    // an invoke refused at count capacity still needs a slot to be admitted
    // and retired at once (exact reuse detection) while it is answered with
    // `receiver_overloaded` instead of a fatal at-capacity error.
    let correlations = CorrelationRegistry::new(
        in_flight.saturating_add(1),
        finalize_in_flight,
        config.retired_limit,
    )
    .inspect_err(|error| {
        if let Some(metrics) = &config.metrics {
            metrics.registry_failure(session.class(), *error);
        }
    })?;
    let (reader, writer) = tokio::io::split(stream);
    let (reader_task, frames) = spawn_reader(reader, handshake.lane, limits, pools);
    let queue_capacity = in_flight
        .saturating_add(finalize_in_flight)
        .saturating_add(1);
    let (completion_sender, completions) = mpsc::channel(queue_capacity);
    // One reply per in-flight invoke and finalize plus a control-frame
    // reserve fits the queue; the backlog behind it is the same size, so the
    // writer can hold at most two full reply sets before saturation is
    // declared.
    let writer_capacity = queue_capacity.saturating_add(64);
    let (writer, writer_failed) = FrameWriter::spawn(
        writer,
        limits,
        writer_capacity,
        writer_capacity,
        session.limits.in_flight_bytes,
        config.writer_progress_timeout,
        config
            .metrics
            .clone()
            .map(|metrics| (metrics, session.class())),
    );
    let shared = Shared {
        handler,
        session,
        protocol_limits,
        lane: handshake.lane,
        limits,
        completions: completion_sender,
        detached: Arc::new(AtomicU64::new(0)),
        metrics: config.metrics.clone(),
    };
    let mut session = Session {
        shared,
        writer: Some(writer),
        writer_failed,
        writer_grace: config.writer_progress_timeout,
        frames,
        completions,
        shutdown,
        correlations,
        pending: HashMap::new(),
        pending_finalizes: HashSet::new(),
        order: KeyedOrder::default(),
        counts: Counts::default(),
        _reader: reader_task,
    };
    let _admission = handshake.admission;
    let _family = handshake.family;
    let result = session.serve(config.shutdown_grace).await;
    session.finish().await;
    result
}

impl Session<'_> {
    async fn serve(&mut self, shutdown_grace: Duration) -> Result<SessionEnd, SdkError> {
        let exit = self.run_until(RunMode::SERVE).await?;
        match exit {
            LoopExit::Shutdown(shutdown) => {
                self.finish_shutdown(&shutdown).await?;
                Ok(SessionEnd::Shutdown)
            }
            LoopExit::LocalShutdown => {
                self.local_shutdown(shutdown_grace).await?;
                Ok(SessionEnd::LocalShutdown)
            }
            LoopExit::Disconnected => Ok(SessionEnd::Disconnected),
            LoopExit::Settled | LoopExit::Expired => Err(SdkError::Task),
        }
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
