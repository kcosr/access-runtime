//! Bounded Server-Sent Events response decoding and active event processing.
//!
//! The relay turns one HTTP response-body byte stream into complete unpublished
//! SSE events. It implements the generic SSE field grammar and exposes only an
//! event's logical data to replacement. Event type, identifier, retry, comments,
//! line serialization, and the terminating blank line remain runtime-owned.
//! This seam maps to `stream.message.server` with the processor protocol's
//! `FramingProfile::Sse`; it does not parse vendor payloads or claim that one
//! event is a complete application/model output.

use crate::cancellation::{recv_until_cancelled, until_cancelled};
use crate::payload_budget::PayloadBudget;
use crate::payload_buffer::StorageCharge;
use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use access_async_contracts::AccessCancellation;
use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use zeroize::Zeroizing;

mod bounded_writer;
mod content_decoding;
mod storage;
use content_decoding::{PassiveSseCoding, PassiveSseContentDecoder};

use crate::publication_fence::SharedPublicationFence;
use crate::{
    BoxFuture, ForwardingCancellation, ForwardingResponseBody, MAX_OBSERVATION_DROPPED_COUNT,
    ObservationDelivery, ObservationIntegrity, PublicationFence, RuntimeError, SourceAttemptId,
};
use http_access_types::HeaderField;

const UTF8_BOM: &[u8] = b"\xef\xbb\xbf";
const DATA_PREFIX_BYTES: usize = 5;
const MAX_CONSECUTIVE_EMPTY_SOURCE_CHUNKS: usize = 64;
const MAX_PROCESSING_BUDGET: Duration = Duration::from_hours(24);

/// Checked byte bounds for one SSE response relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SseResponseLimits {
    source_chunk_limit: usize,
    line_ceiling: usize,
    event_maximum: usize,
}

impl SseResponseLimits {
    /// Creates positive source-chunk, line, and event bounds.
    ///
    /// `max_event_bytes` must cover at least one maximum-sized line and its
    /// two-byte CRLF terminator.
    ///
    /// # Errors
    ///
    /// Rejects zero or inconsistent bounds and unaddressable payload buffers.
    pub fn new(
        max_source_chunk_bytes: usize,
        max_line_bytes: usize,
        max_event_bytes: usize,
    ) -> Result<Self, RuntimeError> {
        if max_source_chunk_bytes == 0
            || max_line_bytes == 0
            || max_event_bytes < max_line_bytes.saturating_add(2)
            || max_source_chunk_bytes
                .checked_add(max_event_bytes)
                .is_none_or(|bytes| bytes > isize::MAX as usize)
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            source_chunk_limit: max_source_chunk_bytes,
            line_ceiling: max_line_bytes,
            event_maximum: max_event_bytes,
        })
    }

    /// Returns the maximum admitted upstream body chunk.
    #[must_use]
    pub const fn max_source_chunk_bytes(self) -> usize {
        self.source_chunk_limit
    }

    /// Returns the maximum line size, excluding CR/LF termination.
    #[must_use]
    pub const fn max_line_bytes(self) -> usize {
        self.line_ceiling
    }

    /// Returns the maximum complete source or reconstructed event size.
    #[must_use]
    pub const fn max_event_bytes(self) -> usize {
        self.event_maximum
    }

    fn passive_queue_capacity(self) -> usize {
        // Round up to absorb one event's source chunks, with fixed burst bounds.
        self.event_maximum
            .div_ceil(self.source_chunk_limit)
            .clamp(16, 256)
    }

    fn passive_state_projection(self) -> Option<usize> {
        // Operational allowance for task/channel state and bounded queue,
        // contribution, publication, and buffer-owner bookkeeping. This is not
        // an estimate of allocator or Tokio internals, nor a process RSS bound.
        // At most one queue and one contribution window coexist with the
        // current chunk; extracted publications come from that same window.
        const STREAM_OVERHEAD_BYTES: usize = 64 * 1024;
        const QUEUE_SLOT_OVERHEAD_BYTES: usize = 16 * 1024;
        self.passive_queue_capacity()
            .checked_mul(QUEUE_SLOT_OVERHEAD_BYTES)?
            .checked_add(STREAM_OVERHEAD_BYTES)
    }
}

/// Shared nonblocking count/byte admission for SSE response relays.
#[derive(Clone)]
pub struct SseResponseAdmission {
    count: Arc<Semaphore>,
    bytes: Arc<PayloadBudget>,
}

impl SseResponseAdmission {
    /// Creates positive aggregate relay-count and active-byte ceilings.
    ///
    /// # Errors
    ///
    /// Rejects zero or semaphore-unrepresentable capacities.
    pub fn new(max_relays: usize, max_active_bytes: usize) -> Result<Self, RuntimeError> {
        Self::from_budget(max_relays, PayloadBudget::new(max_active_bytes)?)
    }

    /// Creates count admission sharing an existing byte budget.
    ///
    /// # Errors
    /// Rejects a zero or semaphore-unrepresentable relay count.
    pub fn from_budget(max_relays: usize, bytes: Arc<PayloadBudget>) -> Result<Self, RuntimeError> {
        if max_relays == 0 || max_relays > Semaphore::MAX_PERMITS {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            count: Arc::new(Semaphore::new(max_relays)),
            bytes,
        })
    }

    fn try_acquire(&self) -> Result<OwnedSemaphorePermit, SseResponseRelayErrorKind> {
        Arc::clone(&self.count)
            .try_acquire_owned()
            .map_err(|_| SseResponseRelayErrorKind::AtCapacity)
    }
}

/// Sanitized failure declared by an SSE event hook.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SseResponseHookFailure {
    /// Shared native screening storage exhausted its global or subject budget.
    ScreeningCapacity(crate::BodyStorageChargeError),
    /// The proposed decision could not allocate its publication before current
    /// message bytes were published. The binding's failure action applies.
    PublicationCapacity(crate::BodyStorageChargeError),
    /// The processor is unavailable.
    Unavailable,
    /// The processor has no bounded capacity.
    AtCapacity,
    /// Processing failed without returning a decision.
    Failed,
}

/// Configured handling of a hook failure, deadline, or invalid result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SseResponseFailureAction {
    /// Publish the source event unchanged.
    Continue,
    /// Suppress the current event and terminate the response stream as denied.
    Deny,
    /// Suppress the current event and terminate with an integration failure.
    Error,
}

/// Binding construction inputs.
#[derive(Clone, Copy)]
pub struct SseResponseBindingInput {
    /// Replacement authority, or `None` for retain/deny only.
    pub max_replacement_bytes: Option<usize>,
    /// Per-event processor budget.
    pub decision_budget: Duration,
    /// Failure, timeout, and invalid-result action.
    pub on_failure: SseResponseFailureAction,
    /// Handling of shared screening count or payload-budget exhaustion.
    pub on_capacity: crate::CapacityAction,
}

/// SSE binding validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum SseResponseBindingError {
    /// The decision budget is zero.
    #[error("SSE response decision budget is zero")]
    ZeroDecisionBudget,
    /// The decision budget exceeds the bounded runtime maximum.
    #[error("SSE response decision budget is too large")]
    DecisionBudgetTooLarge,
    /// The replacement bound is zero or above the event ceiling.
    #[error("SSE response replacement bound is invalid")]
    InvalidReplacementBound,
}

/// Checked SSE event-processing authority and failure policy.
pub struct SseResponseBinding {
    max_replacement_bytes: Option<usize>,
    decision_budget: Duration,
    on_failure: SseResponseFailureAction,
    on_capacity: crate::CapacityAction,
}

impl SseResponseBinding {
    pub(crate) fn failure_action(
        &self,
        error: SseResponseRelayErrorKind,
    ) -> SseResponseFailureAction {
        if matches!(
            error,
            SseResponseRelayErrorKind::AtCapacity
                | SseResponseRelayErrorKind::QuotaSubjectAtCapacity
                | SseResponseRelayErrorKind::RequestAtCapacity
        ) {
            match self.on_capacity {
                crate::CapacityAction::Error => SseResponseFailureAction::Error,
                crate::CapacityAction::Continue => SseResponseFailureAction::Continue,
            }
        } else {
            self.on_failure
        }
    }

    /// Returns the shared screening capacity policy.
    #[must_use]
    pub const fn on_capacity(&self) -> crate::CapacityAction {
        self.on_capacity
    }

    /// Validates one binding against its immutable decoder limits.
    ///
    /// # Errors
    ///
    /// Rejects invalid time/replacement bounds or an unchargeable projection.
    pub fn new(
        input: SseResponseBindingInput,
        limits: SseResponseLimits,
    ) -> Result<Self, SseResponseBindingError> {
        if input.decision_budget.is_zero() {
            return Err(SseResponseBindingError::ZeroDecisionBudget);
        }
        if input.decision_budget > MAX_PROCESSING_BUDGET {
            return Err(SseResponseBindingError::DecisionBudgetTooLarge);
        }
        if input
            .max_replacement_bytes
            .is_some_and(|bytes| bytes == 0 || bytes > limits.max_event_bytes())
        {
            return Err(SseResponseBindingError::InvalidReplacementBound);
        }
        Ok(Self {
            max_replacement_bytes: input.max_replacement_bytes,
            decision_budget: input.decision_budget,
            on_failure: input.on_failure,
            on_capacity: input.on_capacity,
        })
    }

    /// Returns the granted logical-data replacement ceiling.
    #[must_use]
    pub const fn max_replacement_bytes(&self) -> Option<usize> {
        self.max_replacement_bytes
    }

    /// Returns the per-event decision budget.
    #[must_use]
    pub const fn decision_budget(&self) -> Duration {
        self.decision_budget
    }

    /// Returns the failure mapping.
    #[must_use]
    pub const fn on_failure(&self) -> SseResponseFailureAction {
        self.on_failure
    }
}

/// One complete logical-data replacement.
pub struct SseResponseReplacement {
    basis_revision: u64,
    data: crate::ProcessingPayload,
}

impl SseResponseReplacement {
    /// Creates a replacement based on the named event revision.
    #[must_use]
    pub fn new(basis_revision: u64, data: crate::ProcessingPayload) -> Self {
        Self {
            basis_revision,
            data,
        }
    }

    /// Returns the revision observed by the replacing processor.
    #[must_use]
    pub const fn basis_revision(&self) -> u64 {
        self.basis_revision
    }
}

impl fmt::Debug for SseResponseReplacement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SseResponseReplacement")
            .field("basis_revision", &self.basis_revision)
            .field("length", &self.data.len())
            .finish()
    }
}

/// Content selected by a continue decision.
pub enum SseResponseContent {
    /// Retain the presented logical data.
    Retain,
    /// Replace only the complete logical data.
    Replace(SseResponseReplacement),
}

/// Continued content and its optional exactly-once publication callback.
pub struct SseResponseContinuation {
    content: SseResponseContent,
    publication_fence: Option<SharedPublicationFence>,
}

impl SseResponseContinuation {
    /// Creates a move-only continuation with an optional active-operation fence.
    #[must_use]
    pub fn new(
        content: SseResponseContent,
        publication_fence: Option<Box<dyn PublicationFence>>,
    ) -> Self {
        Self {
            content,
            publication_fence: publication_fence.map(SharedPublicationFence::new),
        }
    }

    fn into_parts(self) -> (SseResponseContent, Option<SharedPublicationFence>) {
        (self.content, self.publication_fence)
    }
}

/// Chain-neutral decision for one complete unpublished server event.
pub enum SseResponseDecision {
    /// Publish retained or replaced logical data.
    Continue(SseResponseContinuation),
    /// Suppress the event and terminate the SSE stream as denied.
    Deny,
    /// Apply the binding's failure action.
    Error(SseResponseHookFailure),
}

/// Borrowed complete server SSE event presented at revision zero.
///
/// The data follows SSE dispatch rules: multiple `data` fields are joined by
/// LF and the final LF is removed. The view is non-cloneable and deliberately
/// has no revealing `Debug` implementation.
pub struct SseResponseEvent<'a> {
    source_attempt: SourceAttemptId,
    sequence: u64,
    revision: u64,
    data: &'a str,
    event_type: Option<&'a str>,
    id: Option<&'a str>,
    retry: Option<&'a str>,
    comments: &'a [String],
}

impl SseResponseEvent<'_> {
    /// Returns the upstream response-attempt identifier.
    #[must_use]
    pub const fn source_attempt_id(&self) -> SourceAttemptId {
        self.source_attempt
    }

    /// Returns the contiguous sequence within the upstream response attempt.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the presented revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns complete logical event data.
    #[must_use]
    pub const fn data(&self) -> &str {
        self.data
    }

    /// Returns the last `event` field in this source event, when present.
    #[must_use]
    pub const fn event_type(&self) -> Option<&str> {
        self.event_type
    }

    /// Returns the last NUL-free `id` field in this source event, when present.
    #[must_use]
    pub const fn id(&self) -> Option<&str> {
        self.id
    }

    /// Returns the last syntactically valid decimal `retry` field, when present.
    #[must_use]
    pub const fn retry(&self) -> Option<&str> {
        self.retry
    }

    /// Iterates source comments without their leading colon.
    pub fn comments(&self) -> impl ExactSizeIterator<Item = &str> {
        self.comments.iter().map(String::as_str)
    }
}

/// Borrowed final selected event projected before publication.
pub struct SseResponseEffectiveEvent<'a> {
    source_sequence: u64,
    revision: u64,
    data: Option<&'a str>,
    event_type: Option<&'a str>,
    id: Option<&'a str>,
    retry: Option<&'a str>,
}

impl SseResponseEffectiveEvent<'_> {
    /// Returns the source event that produced this projection.
    #[must_use]
    pub const fn source_sequence(&self) -> u64 {
        self.source_sequence
    }
    /// Returns the final selected revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }
    /// Returns content for a full projection, or `None` for metadata-only.
    #[must_use]
    pub const fn data(&self) -> Option<&str> {
        self.data
    }
    /// Returns the runtime-owned event type.
    #[must_use]
    pub const fn event_type(&self) -> Option<&str> {
        self.event_type
    }
    /// Returns the runtime-owned local identifier field.
    #[must_use]
    pub const fn id(&self) -> Option<&str> {
        self.id
    }
    /// Returns the runtime-owned local retry field.
    #[must_use]
    pub const fn retry(&self) -> Option<&str> {
        self.retry
    }
}

/// Per-event deadline and sticky cancellation.
pub struct SseResponseEventControl<'a> {
    block: &'a EventBlock,
    limits: SseResponseLimits,
    max_replacement_bytes: Option<usize>,
    accounting: Arc<dyn crate::BodyStorageAccounting>,
    budget: Duration,
    cancellation: &'a ForwardingCancellation,
}

impl SseResponseEventControl<'_> {
    /// Validates a proposed replacement against this event's pinned grant and
    /// exact serialized line/event bounds, including retained event metadata.
    /// Does not publish or allocate replacement bytes.
    ///
    /// # Errors
    /// Returns an invalid-input error for an unauthorized or invalid replacement.
    pub fn validate_replacement_bytes(
        &self,
        basis_revision: u64,
        data: &[u8],
    ) -> Result<(), RuntimeError> {
        self.block.validate_replacement(
            basis_revision,
            data,
            self.max_replacement_bytes,
            self.limits,
        )
    }

    /// Returns the shared retained-payload accounting owner for hook allocations.
    #[must_use]
    pub fn storage_accounting(&self) -> Arc<dyn crate::BodyStorageAccounting> {
        self.accounting.clone()
    }

    /// Returns the full decision budget at dispatch.
    #[must_use]
    pub const fn budget(&self) -> Duration {
        self.budget
    }
    /// Returns cancellation for timeout, exchange cancellation, and teardown.
    #[must_use]
    pub const fn cancellation(&self) -> &dyn AccessCancellation {
        self.cancellation
    }
    /// Returns an owned sticky handle suitable for a detached processor call.
    #[must_use]
    pub fn cancellation_handle(&self) -> ForwardingCancellation {
        self.cancellation.clone()
    }
}

/// Object-safe complete-event processing hook.
pub trait SseResponseHook: Send + Sync {
    /// Reports expiry of Runtime's processing decision budget. This callback
    /// cannot change the configured failure action and must not block or panic.
    fn decision_timed_out(&self) {}

    /// Reports a shared-capacity skip without revealing source content.
    /// `None` identifies an unread whole-response skip before unit sequencing.
    fn capacity_skipped(
        &self,
        _sequence: Option<u64>,
        _revision: u64,
        _reason: crate::BodyStorageChargeError,
    ) {
    }

    /// Decides one server event before any byte of that event is published.
    fn process<'a>(
        &'a self,
        control: SseResponseEventControl<'a>,
        event: SseResponseEvent<'a>,
    ) -> BoxFuture<'a, SseResponseDecision>;
}

/// Pull source for already-admitted upstream response-body chunks.
pub trait SseResponseSource: Send {
    /// Returns the next byte chunk or clean upstream end-of-stream.
    ///
    /// Implementations must not return a chunk above `max_bytes` or poll ahead.
    fn next_chunk(
        &mut self,
        max_bytes: usize,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, RuntimeError>>;

    /// Finishes the HTTP body after data EOF and returns sanitized trailers.
    ///
    /// The relay calls this exactly once after `next_chunk` returns `None`.
    fn finish(&mut self) -> BoxFuture<'_, Result<Option<Vec<HeaderField>>, RuntimeError>>;
}

/// Concrete selected-SSE adapter over the Runtime's upstream response body.
///
/// A product constructs this adapter only after its compiled response plan
/// selects SSE processing. Unselected responses retain the ordinary
/// `ForwardingResponseBody` streaming path. The adapter translates real body
/// chunks, data EOF, and sanitized trailers without exposing Hyper types.
pub struct SseForwardingResponseSource {
    body: ForwardingResponseBody,
    pending: Option<(Arc<crate::ForwardingResponseChunk>, usize)>,
    data_eof: bool,
    final_delivery: Option<crate::forwarding_response::ForwardingResponseFinalDisposition>,
}

impl SseForwardingResponseSource {
    /// Binds a selected SSE relay to one actual forwarding response body.
    #[must_use]
    pub fn new(body: ForwardingResponseBody) -> Self {
        Self {
            body,
            pending: None,
            data_eof: false,
            final_delivery: None,
        }
    }

    fn pending_slice(&mut self, max_bytes: usize) -> Option<Vec<u8>> {
        let (chunk, offset) = self.pending.as_mut()?;
        let end = offset.saturating_add(max_bytes).min(chunk.len());
        let bytes = chunk.as_bytes()[*offset..end].to_vec();
        *offset = end;
        if *offset == chunk.len() {
            self.pending = None;
        }
        Some(bytes)
    }

    pub(crate) fn take_final_delivery(
        &mut self,
    ) -> Option<crate::forwarding_response::ForwardingResponseFinalDisposition> {
        self.final_delivery.take()
    }

    pub(crate) fn fail_delivery(&mut self) {
        if let Some(delivery) = self.final_delivery.as_mut() {
            delivery.failed();
        } else {
            self.body.fail_delivery();
        }
    }
}

impl SseResponseSource for SseForwardingResponseSource {
    fn next_chunk(
        &mut self,
        max_bytes: usize,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, RuntimeError>> {
        Box::pin(async move {
            if max_bytes == 0 {
                return Err(RuntimeError::InvalidInput);
            }
            if let Some(bytes) = self.pending_slice(max_bytes) {
                return Ok(Some(bytes));
            }
            if self.data_eof {
                return Ok(None);
            }
            let chunk = std::future::poll_fn(|context| self.body.poll_data(context)).await?;
            let Some(chunk) = chunk else {
                self.data_eof = true;
                return Ok(None);
            };
            self.pending = Some((Arc::new(chunk), 0));
            self.pending_slice(max_bytes)
                .map(Some)
                .ok_or(RuntimeError::ServiceFailure)
        })
    }

    fn finish(&mut self) -> BoxFuture<'_, Result<Option<Vec<HeaderField>>, RuntimeError>> {
        Box::pin(async move {
            if !self.data_eof {
                return Err(RuntimeError::InvalidInput);
            }
            let (trailers, delivery) =
                std::future::poll_fn(|context| self.body.poll_complete_for_response_gate(context))
                    .await?;
            self.final_delivery = Some(delivery);
            Ok((!trailers.is_empty()).then_some(trailers))
        })
    }
}

/// Exact first-byte marker for one runtime-reconstructed SSE block.
///
/// A sink must call [`Self::first_byte_written`] immediately after its first
/// successful downstream write of `bytes`. This lets cancellation and errors
/// distinguish an unpublished event from an irreversible delivery failure.
pub struct SseResponseEventPublication {
    started: Arc<AtomicBool>,
    fences: Vec<SharedPublicationFence>,
}

impl SseResponseEventPublication {
    fn new(fences: Vec<SharedPublicationFence>) -> Self {
        Self {
            started: Arc::new(AtomicBool::new(false)),
            fences,
        }
    }

    /// Marks the first successfully written byte exactly once.
    pub fn first_byte_written(&self) {
        if !self.started.swap(true, Ordering::AcqRel) {
            for fence in &self.fences {
                fence.cross();
            }
        }
    }

    /// Reports whether the first reconstructed byte was written.
    #[must_use]
    pub fn publication_started(&self) -> bool {
        self.started.load(Ordering::Acquire)
    }

    fn transfer_complete(&self) {
        for fence in &self.fences {
            fence.transfer_complete();
        }
    }

    fn transfer_failed(&self) {
        for fence in &self.fences {
            fence.transfer_failed();
        }
    }

    pub(crate) fn downstream_first_byte(
        &self,
    ) -> crate::downstream_publication::DownstreamFirstByte {
        let started = Arc::clone(&self.started);
        let fences = self.fences.clone();
        crate::downstream_publication::DownstreamFirstByte::new(Arc::new(move || {
            if !started.swap(true, Ordering::AcqRel) {
                for fence in &fences {
                    fence.cross();
                }
            }
        }))
    }
}

/// Ordered downstream SSE response sink.
pub trait SseResponseSink: Send {
    /// Writes an ordered portion of one runtime-serialized SSE block.
    /// Multiple calls may share the same publication marker when Runtime emits
    /// an accepted event using its bounded writer.
    ///
    /// The sink must apply backpressure until these bytes are accepted and use
    /// `publication` to identify the exact first successful byte write.
    fn publish_event<'a>(
        &'a mut self,
        bytes: &'a [u8],
        publication: &'a SseResponseEventPublication,
    ) -> BoxFuture<'a, Result<(), RuntimeError>>;

    /// Writes source bytes unchanged after configured fail-open recovery from
    /// malformed or over-limit SSE framing.
    fn publish_unprocessed<'a>(
        &'a mut self,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<(), RuntimeError>>;

    /// Publishes clean downstream end-of-stream after all complete blocks.
    fn finish(
        &mut self,
        trailers: Option<Vec<HeaderField>>,
    ) -> BoxFuture<'_, Result<(), RuntimeError>>;

    /// Terminates a streaming response without blocking.
    fn terminate(&mut self, reason: SseResponseRelayErrorKind);
}

/// Payload coverage requested by the effective-response observer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SseResponseEffectiveMode {
    /// Deliver the complete final logical data.
    Content,
    /// Deliver event linkage and revision metadata only.
    MetadataOnly,
}

/// Outcome of one effective event projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SseResponseViewOutcome {
    /// At least the first reconstructed event byte was published.
    Published,
    /// No reconstructed event byte was published.
    NotPublished,
}

/// Terminal marker for one effective event projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SseResponseViewCompletion {
    source_sequence: u64,
    outcome: SseResponseViewOutcome,
    integrity: ObservationIntegrity,
    final_revision: u64,
}

impl SseResponseViewCompletion {
    /// Returns the producing source-event sequence.
    #[must_use]
    pub const fn source_sequence(self) -> u64 {
        self.source_sequence
    }
    /// Returns whether any reconstructed event byte was published.
    #[must_use]
    pub const fn outcome(self) -> SseResponseViewOutcome {
        self.outcome
    }
    /// Returns effective-observation admission integrity.
    #[must_use]
    pub const fn integrity(self) -> ObservationIntegrity {
        self.integrity
    }
    /// Returns the final selected revision.
    #[must_use]
    pub const fn final_revision(self) -> u64 {
        self.final_revision
    }
}

/// Upstream SSE source-consumption outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SseResponseSourceOutcome {
    /// Clean HTTP response end-of-stream was observed.
    Complete,
    /// Upstream source transport failed or violated its chunk contract.
    TransportFailure,
    /// A line or event exceeded its configured byte bound.
    Truncated,
    /// Active policy, deadline, or cancellation stopped source consumption.
    PolicyCancelled,
}

/// Exactly-once upstream SSE source terminal record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SseResponseSourceCompletion {
    source_attempt: SourceAttemptId,
    sequence: u64,
    outcome: SseResponseSourceOutcome,
    integrity: ObservationIntegrity,
    last_sequence: Option<u64>,
    dropped_count: u64,
    incomplete_event_discarded: bool,
}

impl SseResponseSourceCompletion {
    /// Returns the upstream response-attempt identifier.
    #[must_use]
    pub const fn source_attempt_id(self) -> SourceAttemptId {
        self.source_attempt
    }
    /// Returns this terminal record's contiguous attempt-local sequence.
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }
    /// Returns how upstream source consumption ended.
    #[must_use]
    pub const fn outcome(self) -> SseResponseSourceOutcome {
        self.outcome
    }
    /// Returns source-observation admission integrity.
    #[must_use]
    pub const fn integrity(self) -> ObservationIntegrity {
        self.integrity
    }
    /// Returns the last complete processable source-event sequence.
    #[must_use]
    pub const fn last_sequence(self) -> Option<u64> {
        self.last_sequence
    }
    /// Returns the bounded count of dropped source observations.
    #[must_use]
    pub const fn dropped_count(self) -> u64 {
        self.dropped_count
    }
    /// Reports that a valid but unterminated final event was discarded at EOF.
    #[must_use]
    pub const fn incomplete_event_discarded(self) -> bool {
        self.incomplete_event_discarded
    }
}

/// Downstream fate of one SSE response stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SseResponseDeliveryOutcome {
    /// Every complete block and downstream end-of-stream was delivered.
    Delivered,
    /// The exchange owner cancelled the relay.
    Cancelled,
    /// Active policy denied an event.
    PolicyDenied,
    /// Framing, processing, or downstream delivery failed.
    Failed,
}

/// Exactly-once downstream response-delivery terminal record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SseResponseDeliveryCompletion {
    outcome: SseResponseDeliveryOutcome,
    published_events: u64,
}

impl SseResponseDeliveryCompletion {
    /// Returns the final downstream delivery outcome.
    #[must_use]
    pub const fn outcome(self) -> SseResponseDeliveryOutcome {
        self.outcome
    }
    /// Returns the number of processable SSE events whose fence crossed.
    #[must_use]
    pub const fn published_events(self) -> u64 {
        self.published_events
    }
}

/// Best-effort event views and exactly-once terminal reporting.
pub trait SseResponseObservation: Send {
    /// Tries to admit one complete original upstream event without blocking.
    fn try_source_event(&mut self, event: SseResponseEvent<'_>) -> ObservationDelivery;

    /// Selects content or metadata-only effective-response projections.
    fn effective_mode(&self) -> Option<SseResponseEffectiveMode>;

    /// Tries to admit one final selected event without blocking.
    ///
    /// The returned callback is crossed on the same exact first byte as the
    /// active continuation callback.
    fn try_effective_event(
        &mut self,
        event: SseResponseEffectiveEvent<'_>,
    ) -> (ObservationDelivery, Option<Box<dyn PublicationFence>>);

    /// Receives one terminal marker for every configured effective projection.
    fn view_complete(&mut self, completion: SseResponseViewCompletion);

    /// Receives exactly one upstream source terminal record.
    fn source_complete(&mut self, completion: SseResponseSourceCompletion);

    /// Receives exactly one downstream delivery terminal record.
    fn delivery_complete(&mut self, completion: SseResponseDeliveryCompletion);
}

/// Sanitized SSE relay failure category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SseResponseRelayErrorKind {
    /// Request-local screening storage capacity was exhausted.
    RequestAtCapacity,
    /// A completed terminal decision failed publication storage admission.
    PublicationCapacity(crate::BodyStorageChargeError),
    /// The authenticated subject exhausted its native screening payload budget.
    QuotaSubjectAtCapacity,
    /// Shared count/byte admission was exhausted.
    AtCapacity,
    /// The exchange owner cancelled the relay.
    Cancelled,
    /// The upstream response source failed.
    SourceFailed,
    /// The downstream response sink failed.
    SinkFailed,
    /// The source returned an empty or over-limit chunk repeatedly.
    InvalidSourceChunk,
    /// The source event stream is not strict UTF-8.
    MalformedUtf8,
    /// One source or reconstructed line exceeded its ceiling.
    LineTooLarge,
    /// One source or reconstructed event exceeded its ceiling.
    EventTooLarge,
    /// The per-event decision budget elapsed.
    DecisionDeadlineExceeded,
    /// The hook failed without a usable decision.
    HookFailed,
    /// The hook returned content outside its granted authority.
    InvalidDecision,
    /// Policy denied one event.
    Denied,
    /// The sink returned success without marking its first byte.
    SinkContractViolation,
}

/// Relay error and the current event's publication state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SseResponseRelayError {
    kind: SseResponseRelayErrorKind,
    current_event_publication_started: bool,
}

impl SseResponseRelayError {
    /// Returns the sanitized failure category.
    #[must_use]
    pub const fn kind(self) -> SseResponseRelayErrorKind {
        self.kind
    }
    /// Reports whether the current event's first reconstructed byte was written.
    #[must_use]
    pub const fn current_event_publication_started(self) -> bool {
        self.current_event_publication_started
    }
}

impl fmt::Display for SseResponseRelayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SSE response relay failed: {:?}", self.kind)
    }
}

impl std::error::Error for SseResponseRelayError {}

/// Successful SSE relay summary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SseResponseRelayReport {
    published_events: u64,
}

impl SseResponseRelayReport {
    /// Returns the number of processable events published downstream.
    #[must_use]
    pub const fn published_events(self) -> u64 {
        self.published_events
    }
}

/// Cloneable response-attempt sequence allocator positioned after the head.
///
/// The HTTP adapter assigns the response-head sequence and constructs this
/// allocator with [`Self::after_head`]. The SSE relay then assigns every
/// dispatchable source event and the source-completion terminal from the same
/// contiguous attempt-local sequence space.
#[derive(Clone)]
pub struct SseResponseSequence(Arc<AtomicU64>);

impl SseResponseSequence {
    /// Creates an allocator immediately after the response-head sequence.
    ///
    /// # Errors
    ///
    /// Rejects a head sequence that cannot leave room for a source terminal.
    pub fn after_head(head_sequence: u64) -> Result<Self, RuntimeError> {
        if head_sequence >= u64::MAX - 1 {
            return Err(RuntimeError::LimitExceeded);
        }
        Ok(Self(Arc::new(AtomicU64::new(head_sequence + 1))))
    }

    /// Allocates the next contiguous response-attempt sequence.
    ///
    /// # Errors
    ///
    /// Rejects an exhausted sequence space without wrapping.
    pub fn next(&self) -> Result<u64, RuntimeError> {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .map_err(|_| RuntimeError::LimitExceeded)
    }

    fn next_before_completion(&self) -> Result<u64, RuntimeError> {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                (value < u64::MAX - 1).then(|| value + 1)
            })
            .map_err(|_| RuntimeError::LimitExceeded)
    }
}

/// Request-owned selection and policy for one server SSE response.
///
/// The attachment is activated only for a checked `text/event-stream`
/// response. Runtime retains generic SSE framing while the hook sees logical
/// event data; it never interprets provider payload semantics.
///
/// An observer supplied to this active attachment follows this processor chain.
/// Once a response matches, setup rejection or abandonment reports a negative
/// source completion. This includes `Continue` fallback: the active chain's
/// source outcome is `PolicyCancelled` even though ordinary forwarding continues.
/// This source outcome does not report downstream delivery failure. To observe
/// the continuing response independently, supply the corresponding passive
/// observation attachment in [`crate::ForwardingResponseProcessing`].
pub struct SseResponseProcessing {
    limits: SseResponseLimits,
    binding: SseResponseBinding,
    hook: Arc<dyn SseResponseHook>,
    admission: SseResponseAdmission,
    observation: Option<Box<dyn SseResponseObservation>>,
}

/// Passive-only observation of one server SSE response.
///
/// This capability has no active hook, replacement authority, or failure
/// action. Runtime forwards source bytes unchanged and parsing/admission loss
/// affects only observation integrity.
pub struct SseResponseObservationProcessing {
    limits: SseResponseLimits,
    admission: Arc<dyn crate::PassiveObservationAdmission>,
    observation: Option<Box<dyn SseResponseObservation>>,
    source_attempt: Option<SourceAttemptId>,
}

impl SseResponseObservationProcessing {
    /// Binds immutable normalization limits and an independent drop-only
    /// observer admission pool.
    #[must_use]
    pub fn new(
        limits: SseResponseLimits,
        admission: Arc<dyn crate::PassiveObservationAdmission>,
        observation: Box<dyn SseResponseObservation>,
    ) -> Self {
        Self {
            limits,
            admission,
            observation: Some(observation),
            source_attempt: None,
        }
    }

    pub(crate) fn bind_source(mut self, source_attempt: SourceAttemptId) -> Self {
        self.source_attempt = Some(source_attempt);
        self
    }

    pub(crate) fn attach(
        mut self,
        headers: &[HeaderField],
        source_attempt: SourceAttemptId,
        sequence: SseResponseSequence,
        cancellation: ForwardingCancellation,
    ) -> SseResponsePassiveTap {
        let observation = self
            .observation
            .take()
            .expect("one SSE observer attachment");
        let coding = PassiveSseCoding::from_headers(headers);
        let admitted = (|| {
            let slot = self.admission.try_acquire_slot()?;
            let accounting = self.admission.byte_accounting();
            let fixed = storage::Charge::new(
                Some(Arc::clone(&accounting)),
                self.limits.passive_state_projection()?,
            )
            .ok()?;
            let decoder = Decoder::new_passive(self.limits, Arc::clone(&accounting));
            let content_decoder =
                PassiveSseContentDecoder::new(coding?, self.limits, Arc::clone(&accounting))
                    .ok()?;
            Some((slot, accounting, fixed, decoder, content_decoder))
        })();
        let Some((slot, accounting, fixed, decoder, content_decoder)) = admitted else {
            return SseResponsePassiveTap {
                source_chunk_limit: self.limits.source_chunk_limit,
                chunks: None,
                source: None,
                delivery: None,
                dropped: None,
                accounting: None,
                live: None,
                _state: None,
                rejected: Some(RejectedSseObservation {
                    observation,
                    source_attempt,
                    sequence,
                }),
                cancellation,
                source_completed: false,
                delivery_completed: false,
            };
        };
        // Charge fixed control state before any channel, Arc or task is built.
        let state = Arc::new(PassiveSseStateLease {
            _fixed: fixed,
            slot: std::sync::Mutex::new(Some(slot)),
        });
        let (chunks, receiver) = mpsc::channel(self.limits.passive_queue_capacity());
        let (source, source_receiver) = watch::channel(None);
        let (delivery, delivery_receiver) = watch::channel(None);
        let dropped = Arc::new(AtomicU64::new(0));
        let live = Arc::new(AtomicBool::new(true));
        drop(tokio::spawn(run_passive_sse_observation(
            self.limits,
            source_attempt,
            sequence,
            observation,
            Arc::clone(&state),
            decoder,
            content_decoder,
            receiver,
            source_receiver,
            delivery_receiver,
            Arc::clone(&dropped),
            Arc::clone(&live),
            cancellation.clone(),
        )));
        SseResponsePassiveTap {
            chunks: Some(chunks),
            source_chunk_limit: self.limits.source_chunk_limit,
            source: Some(source),
            delivery: Some(delivery),
            dropped: Some(dropped),
            accounting: Some(accounting),
            live: Some(live),
            _state: Some(state),
            rejected: None,
            cancellation,
            source_completed: false,
            delivery_completed: false,
        }
    }

    fn into_active_observation(mut self) -> Box<dyn SseResponseObservation> {
        // Active processing already owns its event storage. This adapter only
        // borrows event fields; fixed wrapper metadata is bounded by slots.
        let observation: Box<dyn SseResponseObservation> = Box::new(AdmittedSseObservation {
            observation: self
                .observation
                .take()
                .expect("one SSE observer attachment"),
            permit: self.admission.try_acquire_slot(),
        });
        match self.source_attempt {
            // The guard wraps admission so rejected records remain visible in
            // its cancellation accounting as well as normal relay completion.
            Some(source_attempt) => {
                Box::new(SseSourceCompletionOwner::new(observation, source_attempt))
            }
            None => observation,
        }
    }
}

impl Drop for SseResponseObservationProcessing {
    fn drop(&mut self) {
        if let (Some(observation), Some(source_attempt)) =
            (self.observation.take(), self.source_attempt)
        {
            drop(SseSourceCompletionOwner::new(observation, source_attempt));
        }
    }
}

struct SseSourceCompletionOwner {
    observation: Box<dyn SseResponseObservation>,
    source_attempt: SourceAttemptId,
    last_sequence: Option<u64>,
    dropped_count: u64,
    completed: bool,
}

impl SseSourceCompletionOwner {
    fn new(observation: Box<dyn SseResponseObservation>, source_attempt: SourceAttemptId) -> Self {
        Self {
            observation,
            source_attempt,
            last_sequence: None,
            dropped_count: 0,
            completed: false,
        }
    }
}

impl Drop for SseSourceCompletionOwner {
    fn drop(&mut self) {
        if !self.completed {
            self.source_complete(SseResponseSourceCompletion {
                source_attempt: self.source_attempt,
                sequence: self
                    .last_sequence
                    .map_or(1, |sequence| sequence.saturating_add(1)),
                outcome: SseResponseSourceOutcome::PolicyCancelled,
                integrity: if self.dropped_count == 0 {
                    ObservationIntegrity::Complete
                } else {
                    ObservationIntegrity::Gap
                },
                last_sequence: self.last_sequence,
                dropped_count: self.dropped_count,
                incomplete_event_discarded: false,
            });
        }
    }
}

impl SseResponseObservation for SseSourceCompletionOwner {
    fn try_source_event(&mut self, event: SseResponseEvent<'_>) -> ObservationDelivery {
        self.last_sequence = Some(event.sequence());
        let delivery = self.observation.try_source_event(event);
        if delivery == ObservationDelivery::Dropped {
            self.dropped_count = self
                .dropped_count
                .saturating_add(1)
                .min(MAX_OBSERVATION_DROPPED_COUNT);
        }
        delivery
    }

    fn effective_mode(&self) -> Option<SseResponseEffectiveMode> {
        self.observation.effective_mode()
    }

    fn try_effective_event(
        &mut self,
        event: SseResponseEffectiveEvent<'_>,
    ) -> (ObservationDelivery, Option<Box<dyn PublicationFence>>) {
        self.observation.try_effective_event(event)
    }

    fn view_complete(&mut self, completion: SseResponseViewCompletion) {
        self.observation.view_complete(completion);
    }

    fn source_complete(&mut self, completion: SseResponseSourceCompletion) {
        if !self.completed {
            self.completed = true;
            self.observation.source_complete(completion);
        }
    }

    fn delivery_complete(&mut self, completion: SseResponseDeliveryCompletion) {
        self.observation.delivery_complete(completion);
    }
}

struct AdmittedSseObservation {
    observation: Box<dyn SseResponseObservation>,
    permit: Option<Box<dyn Send>>,
}

impl SseResponseObservation for AdmittedSseObservation {
    fn try_source_event(&mut self, event: SseResponseEvent<'_>) -> ObservationDelivery {
        if self.permit.is_some() {
            self.observation.try_source_event(event)
        } else {
            ObservationDelivery::Dropped
        }
    }

    fn effective_mode(&self) -> Option<SseResponseEffectiveMode> {
        self.observation.effective_mode()
    }

    fn try_effective_event(
        &mut self,
        event: SseResponseEffectiveEvent<'_>,
    ) -> (ObservationDelivery, Option<Box<dyn PublicationFence>>) {
        if self.permit.is_some() {
            self.observation.try_effective_event(event)
        } else {
            (ObservationDelivery::Dropped, None)
        }
    }

    fn view_complete(&mut self, completion: SseResponseViewCompletion) {
        self.observation.view_complete(completion);
    }

    fn source_complete(&mut self, completion: SseResponseSourceCompletion) {
        self.observation.source_complete(completion);
    }

    fn delivery_complete(&mut self, completion: SseResponseDeliveryCompletion) {
        self.observation.delivery_complete(completion);
    }
}

struct FanoutSseObservation {
    first: Box<dyn SseResponseObservation>,
    second: Box<dyn SseResponseObservation>,
    first_source_drops: u64,
    second_source_drops: u64,
    first_effective_drop: Option<u64>,
    second_effective_drop: Option<u64>,
}

impl FanoutSseObservation {
    fn new(
        first: Box<dyn SseResponseObservation>,
        second: Box<dyn SseResponseObservation>,
    ) -> Self {
        Self {
            first,
            second,
            first_source_drops: 0,
            second_source_drops: 0,
            first_effective_drop: None,
            second_effective_drop: None,
        }
    }
}

impl SseResponseObservation for FanoutSseObservation {
    fn try_source_event(&mut self, event: SseResponseEvent<'_>) -> ObservationDelivery {
        let duplicate = SseResponseEvent {
            source_attempt: event.source_attempt,
            sequence: event.sequence,
            revision: event.revision,
            data: event.data,
            event_type: event.event_type,
            id: event.id,
            retry: event.retry,
            comments: event.comments,
        };
        if self.first.try_source_event(event) == ObservationDelivery::Dropped {
            self.first_source_drops = self.first_source_drops.saturating_add(1);
        }
        if self.second.try_source_event(duplicate) == ObservationDelivery::Dropped {
            self.second_source_drops = self.second_source_drops.saturating_add(1);
        }
        ObservationDelivery::Accepted
    }

    fn effective_mode(&self) -> Option<SseResponseEffectiveMode> {
        match (self.first.effective_mode(), self.second.effective_mode()) {
            (Some(SseResponseEffectiveMode::Content), _)
            | (_, Some(SseResponseEffectiveMode::Content)) => {
                Some(SseResponseEffectiveMode::Content)
            }
            (Some(SseResponseEffectiveMode::MetadataOnly), _)
            | (_, Some(SseResponseEffectiveMode::MetadataOnly)) => {
                Some(SseResponseEffectiveMode::MetadataOnly)
            }
            (None, None) => None,
        }
    }

    fn try_effective_event(
        &mut self,
        event: SseResponseEffectiveEvent<'_>,
    ) -> (ObservationDelivery, Option<Box<dyn PublicationFence>>) {
        let first_event = SseResponseEffectiveEvent {
            source_sequence: event.source_sequence,
            revision: event.revision,
            data: (self.first.effective_mode() == Some(SseResponseEffectiveMode::Content))
                .then_some(event.data)
                .flatten(),
            event_type: event.event_type,
            id: event.id,
            retry: event.retry,
        };
        let second_event = SseResponseEffectiveEvent {
            source_sequence: event.source_sequence,
            revision: event.revision,
            data: (self.second.effective_mode() == Some(SseResponseEffectiveMode::Content))
                .then_some(event.data)
                .flatten(),
            event_type: event.event_type,
            id: event.id,
            retry: event.retry,
        };
        let (first_delivery, first_fence) = if self.first.effective_mode().is_some() {
            self.first.try_effective_event(first_event)
        } else {
            (ObservationDelivery::Accepted, None)
        };
        let (second_delivery, second_fence) = if self.second.effective_mode().is_some() {
            self.second.try_effective_event(second_event)
        } else {
            (ObservationDelivery::Accepted, None)
        };
        if first_delivery == ObservationDelivery::Dropped {
            self.first_effective_drop = Some(event.source_sequence);
        }
        if second_delivery == ObservationDelivery::Dropped {
            self.second_effective_drop = Some(event.source_sequence);
        }
        let fences = [first_fence, second_fence]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        (
            ObservationDelivery::Accepted,
            (!fences.is_empty())
                .then(|| Box::new(FanoutPublicationFence(fences)) as Box<dyn PublicationFence>),
        )
    }

    fn view_complete(&mut self, completion: SseResponseViewCompletion) {
        if self.first.effective_mode().is_some() {
            let mut first = completion;
            if self.first_effective_drop.take() == Some(completion.source_sequence) {
                first.integrity = ObservationIntegrity::Gap;
            }
            self.first.view_complete(first);
        }
        if self.second.effective_mode().is_some() {
            let mut second = completion;
            if self.second_effective_drop.take() == Some(completion.source_sequence) {
                second.integrity = ObservationIntegrity::Gap;
            }
            self.second.view_complete(second);
        }
    }

    fn source_complete(&mut self, completion: SseResponseSourceCompletion) {
        let mut first = completion;
        first.dropped_count = first
            .dropped_count
            .saturating_add(self.first_source_drops)
            .min(MAX_OBSERVATION_DROPPED_COUNT);
        if self.first_source_drops != 0 {
            first.integrity = ObservationIntegrity::Gap;
        }
        self.first.source_complete(first);
        let mut second = completion;
        second.dropped_count = second
            .dropped_count
            .saturating_add(self.second_source_drops)
            .min(MAX_OBSERVATION_DROPPED_COUNT);
        if self.second_source_drops != 0 {
            second.integrity = ObservationIntegrity::Gap;
        }
        self.second.source_complete(second);
    }

    fn delivery_complete(&mut self, completion: SseResponseDeliveryCompletion) {
        self.first.delivery_complete(completion);
        self.second.delivery_complete(completion);
    }
}

struct FanoutPublicationFence(Vec<Box<dyn PublicationFence>>);

impl PublicationFence for FanoutPublicationFence {
    fn publication_outcome(self: Box<Self>, outcome: crate::PublicationFenceOutcome) {
        for fence in self.0 {
            fence.publication_outcome(outcome);
        }
    }
}

struct PassiveSseChunk {
    bytes: Bytes,
    publication: crate::response_observation::PassiveResponsePublication,
}

struct PassiveSseContribution {
    remaining: usize,
    publication: PassiveSsePublication,
}

#[derive(Clone)]
enum PassiveSsePublication {
    Encoded(crate::response_observation::PassiveResponsePublication),
    Decoded(crate::response_observation::PassiveResponsePublicationOutcome),
}

impl PassiveSsePublication {
    async fn outcome_until_cancelled(
        self,
        cancellation: &ForwardingCancellation,
    ) -> crate::response_observation::PassiveResponsePublicationOutcome {
        match self {
            Self::Encoded(publication) => publication.outcome_until_cancelled(cancellation).await,
            Self::Decoded(outcome) => outcome,
        }
    }
}

fn combine_sse_publication(
    previous: Option<crate::response_observation::PassiveResponsePublicationOutcome>,
    next: crate::response_observation::PassiveResponsePublicationOutcome,
) -> crate::response_observation::PassiveResponsePublicationOutcome {
    match previous {
        None => next,
        Some(previous) if previous == next => next,
        _ => crate::response_observation::PassiveResponsePublicationOutcome::DeliveryFailed,
    }
}

struct PassiveSseStateLease {
    _fixed: storage::Charge,
    slot: std::sync::Mutex<Option<Box<dyn Send>>>,
}

struct RejectedSseObservation {
    observation: Box<dyn SseResponseObservation>,
    source_attempt: SourceAttemptId,
    sequence: SseResponseSequence,
}

pub(crate) struct SseResponsePassiveTap {
    source_chunk_limit: usize,
    chunks: Option<mpsc::Sender<PassiveSseChunk>>,
    source: Option<watch::Sender<Option<SseResponseSourceOutcome>>>,
    delivery: Option<watch::Sender<Option<SseResponseDeliveryOutcome>>>,
    dropped: Option<Arc<AtomicU64>>,
    accounting: Option<Arc<dyn crate::BodyStorageAccounting>>,
    live: Option<Arc<AtomicBool>>,
    _state: Option<Arc<PassiveSseStateLease>>,
    rejected: Option<RejectedSseObservation>,
    cancellation: ForwardingCancellation,
    source_completed: bool,
    delivery_completed: bool,
}

impl SseResponsePassiveTap {
    /// Returns the response scope this tap's observer follows.
    ///
    /// The pump that feeds the tap takes its own scope from here, so the
    /// observer, the pump, and downstream abandonment share one token.
    pub(crate) const fn cancellation(&self) -> &ForwardingCancellation {
        &self.cancellation
    }

    pub(crate) fn try_chunk(
        &mut self,
        bytes: Bytes,
        publication: crate::response_observation::PassiveResponsePublication,
    ) {
        let Some(chunks) = self.chunks.as_ref() else {
            return;
        };
        if !self
            .live
            .as_ref()
            .is_some_and(|live| live.load(Ordering::Acquire))
        {
            self.chunks.take();
            return;
        }
        let copied = (bytes.len() <= self.source_chunk_limit)
            .then(|| storage::copy_bytes(bytes.as_ref(), self.accounting.clone()))
            .and_then(Result::ok);
        drop(bytes);
        let accepted = copied.is_some_and(|owned| {
            chunks
                .try_send(PassiveSseChunk {
                    bytes: Bytes::from_owner(owned),
                    publication,
                })
                .is_ok()
        });
        if !accepted {
            if let Some(dropped) = &self.dropped {
                increment_passive_drop(dropped);
            }
            if let Some(live) = &self.live {
                live.store(false, Ordering::Release);
            }
            self.chunks.take();
        }
    }

    pub(crate) fn source_complete(&mut self, outcome: SseResponseSourceOutcome) {
        if self.source_completed {
            return;
        }
        self.source_completed = true;
        self.chunks.take();
        if let Some(source) = &self.source {
            source.send_replace(Some(outcome));
        }
        if let Some(rejected) = &mut self.rejected {
            rejected
                .observation
                .source_complete(SseResponseSourceCompletion {
                    source_attempt: rejected.source_attempt,
                    sequence: rejected.sequence.next().unwrap_or(u64::MAX),
                    outcome,
                    integrity: ObservationIntegrity::Gap,
                    last_sequence: None,
                    dropped_count: 1,
                    incomplete_event_discarded: false,
                });
        }
    }

    pub(crate) fn delivery_complete(&mut self, outcome: SseResponseDeliveryOutcome) {
        if self.delivery_completed {
            return;
        }
        self.delivery_completed = true;
        if let Some(delivery) = &self.delivery {
            delivery.send_replace(Some(outcome));
        }
        if let Some(rejected) = &mut self.rejected {
            rejected
                .observation
                .delivery_complete(SseResponseDeliveryCompletion {
                    outcome,
                    published_events: 0,
                });
        }
    }
}

impl Drop for SseResponsePassiveTap {
    fn drop(&mut self) {
        self.source_complete(SseResponseSourceOutcome::PolicyCancelled);
        self.delivery_complete(SseResponseDeliveryOutcome::Cancelled);
    }
}

impl SseResponseProcessing {
    /// Pins an SSE event processor to one forwarding exchange.
    #[must_use]
    pub fn new(
        limits: SseResponseLimits,
        binding: SseResponseBinding,
        hook: Arc<dyn SseResponseHook>,
        admission: SseResponseAdmission,
        observation: Option<Box<dyn SseResponseObservation>>,
    ) -> Self {
        Self {
            limits,
            binding,
            hook,
            admission,
            observation,
        }
    }

    pub(crate) fn capacity_failure_action(&self) -> SseResponseFailureAction {
        self.binding
            .failure_action(SseResponseRelayErrorKind::AtCapacity)
    }

    pub(crate) const fn on_failure(&self) -> SseResponseFailureAction {
        self.binding.on_failure()
    }

    pub(crate) fn bind_source(mut self, source_attempt: SourceAttemptId) -> Self {
        self.observation = self.observation.take().map(|observation| {
            Box::new(SseSourceCompletionOwner::new(observation, source_attempt))
                as Box<dyn SseResponseObservation>
        });
        self
    }

    pub(crate) fn into_parts(
        self,
        cancellation: ForwardingCancellation,
        source_attempt: SourceAttemptId,
    ) -> SseResponseProcessingParts {
        SseResponseProcessingParts {
            relay: SseResponseRelay::new(
                self.limits,
                self.binding,
                self.hook,
                cancellation,
                self.admission,
                source_attempt,
                SseResponseSequence::after_head(0)
                    .expect("a response head leaves SSE sequence capacity"),
            ),
            observation: self.observation,
        }
    }
}

pub(crate) struct SseResponseProcessingParts {
    pub(crate) relay: SseResponseRelay,
    pub(crate) observation: Option<Box<dyn SseResponseObservation>>,
}

impl SseResponseProcessingParts {
    pub(crate) fn attach_independent_observation(
        &mut self,
        processing: SseResponseObservationProcessing,
    ) {
        let second = processing.into_active_observation();
        self.observation = Some(match self.observation.take() {
            Some(first) => Box::new(FanoutSseObservation::new(first, second)),
            None => second,
        });
    }
}

/// Single-use bounded SSE server response relay.
pub struct SseResponseRelay {
    limits: SseResponseLimits,
    binding: SseResponseBinding,
    hook: Arc<dyn SseResponseHook>,
    cancellation: ForwardingCancellation,
    admission: SseResponseAdmission,
    source_attempt: SourceAttemptId,
    sequence: SseResponseSequence,
    permit: Option<OwnedSemaphorePermit>,
}

impl SseResponseRelay {
    /// Binds immutable decoding limits, processing, cancellation, and admission.
    #[must_use]
    pub fn new(
        limits: SseResponseLimits,
        binding: SseResponseBinding,
        hook: Arc<dyn SseResponseHook>,
        cancellation: ForwardingCancellation,
        admission: SseResponseAdmission,
        source_attempt: SourceAttemptId,
        sequence: SseResponseSequence,
    ) -> Self {
        Self {
            limits,
            binding,
            hook,
            cancellation,
            admission,
            source_attempt,
            sequence,
            permit: None,
        }
    }

    pub(crate) fn try_admit(&mut self) -> Result<(), SseResponseRelayErrorKind> {
        self.permit = Some(self.admission.try_acquire()?);
        Ok(())
    }

    pub(crate) fn notify_capacity_skipped(&self) {
        self.hook.capacity_skipped(
            None,
            0,
            crate::BodyStorageChargeError::GlobalCapacityExceeded,
        );
    }

    /// Decodes, processes, reconstructs, and publishes one SSE response stream.
    ///
    /// The source is never polled while a complete event is awaiting a hook or
    /// sink. Valid but unterminated final event bytes are discarded at EOF, as
    /// required by SSE dispatch behavior; malformed trailing UTF-8 still fails.
    ///
    /// # Errors
    ///
    /// Returns a sanitized admission, source, decoding, processing, policy, or
    /// downstream delivery error.
    #[allow(clippy::too_many_lines)]
    pub async fn run<S, K>(
        mut self,
        source: &mut S,
        sink: &mut K,
        observation: Option<&mut dyn SseResponseObservation>,
    ) -> Result<SseResponseRelayReport, SseResponseRelayError>
    where
        S: SseResponseSource + ?Sized,
        K: SseResponseSink + ?Sized,
    {
        let mut observation = OptionalObservation(observation);
        let mut state = RelayState::new(
            self.source_attempt,
            self.sequence.clone(),
            observation.effective_mode(),
        );
        let admission = self
            .permit
            .take()
            .map_or_else(|| self.admission.try_acquire(), Ok);
        let mut decoder = Decoder::new_accounted(self.limits, self.admission.bytes.clone());
        let mut permit = admission.ok();
        let mut capacity_bypass_failed = false;
        let result = loop {
            let result = if permit.is_some() {
                self.drive(source, sink, &mut observation, &mut state, &mut decoder)
                    .await
            } else {
                Err((SseResponseRelayErrorKind::AtCapacity, false))
            };
            if matches!(result, Err((SseResponseRelayErrorKind::AtCapacity, false)))
                && self.binding.on_capacity == crate::CapacityAction::Continue
            {
                match self
                    .bypass_one(source, sink, &mut decoder, &mut state)
                    .await
                {
                    Ok(true) => {
                        if permit.is_none() {
                            permit = self.admission.try_acquire().ok();
                        }
                        continue;
                    }
                    Ok(false) => {
                        break await_cancelled(&self.cancellation, source.finish())
                            .await
                            .map_err(|()| (SseResponseRelayErrorKind::Cancelled, false))
                            .and_then(|result| {
                                result.map_err(|_| (SseResponseRelayErrorKind::SourceFailed, false))
                            });
                    }
                    Err(error) => {
                        capacity_bypass_failed = true;
                        break Err(error);
                    }
                }
            }
            break result;
        };
        let _permit = permit;
        match result {
            Ok(trailers) => {
                state.complete_source(&mut observation, SseResponseSourceOutcome::Complete);
                let finish = await_cancelled(&self.cancellation, sink.finish(trailers)).await;
                match finish {
                    Ok(Ok(())) => {
                        state.complete_delivery_success(&mut observation);
                        Ok(SseResponseRelayReport {
                            published_events: state.published_events,
                        })
                    }
                    result => {
                        let kind = if result.is_err() {
                            SseResponseRelayErrorKind::Cancelled
                        } else {
                            SseResponseRelayErrorKind::SinkFailed
                        };
                        sink.terminate(kind);
                        state.complete_delivery(&mut observation, kind);
                        Err(RelayState::error(kind, false))
                    }
                }
            }
            Err((kind, publication_started)) => {
                if !publication_started
                    && !capacity_bypass_failed
                    && self.binding.failure_action(kind) == SseResponseFailureAction::Continue
                    && matches!(
                        kind,
                        SseResponseRelayErrorKind::AtCapacity
                            | SseResponseRelayErrorKind::SourceFailed
                            | SseResponseRelayErrorKind::InvalidSourceChunk
                            | SseResponseRelayErrorKind::LineTooLarge
                            | SseResponseRelayErrorKind::EventTooLarge
                            | SseResponseRelayErrorKind::MalformedUtf8
                    )
                {
                    let trailers = match self
                        .continue_unprocessed(source, sink, &mut decoder, kind)
                        .await
                    {
                        Ok(trailers) => trailers,
                        Err((failed, published)) => {
                            state.complete_source(
                                &mut observation,
                                if failed == SseResponseRelayErrorKind::SourceFailed {
                                    SseResponseSourceOutcome::TransportFailure
                                } else {
                                    SseResponseSourceOutcome::PolicyCancelled
                                },
                            );
                            sink.terminate(failed);
                            state.complete_delivery(&mut observation, failed);
                            return Err(RelayState::error(failed, published));
                        }
                    };
                    state.complete_source(&mut observation, SseResponseSourceOutcome::Complete);
                    let finish = await_cancelled(&self.cancellation, sink.finish(trailers)).await;
                    return match finish {
                        Ok(Ok(())) => {
                            state.complete_delivery_success(&mut observation);
                            Ok(SseResponseRelayReport {
                                published_events: state.published_events,
                            })
                        }
                        result => {
                            let failed = if result.is_err() {
                                SseResponseRelayErrorKind::Cancelled
                            } else {
                                SseResponseRelayErrorKind::SinkFailed
                            };
                            sink.terminate(failed);
                            state.complete_delivery(&mut observation, failed);
                            Err(RelayState::error(failed, false))
                        }
                    };
                }
                let source_outcome = match kind {
                    SseResponseRelayErrorKind::SourceFailed
                    | SseResponseRelayErrorKind::InvalidSourceChunk
                    | SseResponseRelayErrorKind::MalformedUtf8 => {
                        SseResponseSourceOutcome::TransportFailure
                    }
                    SseResponseRelayErrorKind::LineTooLarge
                    | SseResponseRelayErrorKind::EventTooLarge => {
                        SseResponseSourceOutcome::Truncated
                    }
                    _ => SseResponseSourceOutcome::PolicyCancelled,
                };
                state.complete_source(&mut observation, source_outcome);
                sink.terminate(kind);
                state.complete_delivery(&mut observation, kind);
                Err(RelayState::error(kind, publication_started))
            }
        }
    }

    async fn bypass_one<S: SseResponseSource + ?Sized, K: SseResponseSink + ?Sized>(
        &self,
        source: &mut S,
        sink: &mut K,
        decoder: &mut Decoder,
        state: &mut RelayState,
    ) -> Result<bool, (SseResponseRelayErrorKind, bool)> {
        decoder.event = BuildingEvent::new(decoder.buffer_charge.accounting());
        let allow_bom = !decoder.bom_checked || decoder.unpublished_bom;
        decoder.unpublished_bom = false;
        decoder.bom_checked = true;
        let mut scanner = CapacityEventScanner {
            allow_bom,
            ..CapacityEventScanner::default()
        };
        let mut offsets = CapacityEventOffsets::default();
        let mut scratch = Zeroizing::new([0_u8; 8192]);
        let mut published = false;
        loop {
            let n = self
                .capacity_peek(source, decoder, &mut offsets, &mut scratch[..])
                .await
                .map_err(|kind| (kind, published))?;
            if n == 0 {
                scanner.finish().map_err(|kind| (kind, published))?;
                if published {
                    let sequence = state.next_sequence()?;
                    self.hook.capacity_skipped(
                        Some(sequence),
                        0,
                        crate::BodyStorageChargeError::GlobalCapacityExceeded,
                    );
                    if scanner.pending_cr == CarriageReturn::Event {
                        state.published_events = state
                            .published_events
                            .saturating_add(u64::from(scanner.has_data));
                    } else {
                        state.incomplete_event_discarded = scanner.event_bytes != 0;
                    }
                    state.source_integrity = ObservationIntegrity::Gap;
                    state.dropped_count = state
                        .dropped_count
                        .saturating_add(1)
                        .min(MAX_OBSERVATION_DROPPED_COUNT);
                }
                return Ok(false);
            }
            let (consumed, boundary) = scanner
                .scan(&scratch[..n], self.limits)
                .map_err(|kind| (kind, published))?;
            if consumed != 0 {
                await_cancelled(
                    &self.cancellation,
                    sink.publish_unprocessed(&scratch[..consumed]),
                )
                .await
                .map_err(|()| (SseResponseRelayErrorKind::Cancelled, published))?
                .map_err(|_| (SseResponseRelayErrorKind::SinkFailed, published))?;
                published = true;
                decoder.capacity_consume(consumed, &mut offsets);
            }
            if boundary {
                decoder.capacity_compact(&offsets);
                let sequence = state.next_sequence()?;
                self.hook.capacity_skipped(
                    Some(sequence),
                    0,
                    crate::BodyStorageChargeError::GlobalCapacityExceeded,
                );
                state.source_integrity = ObservationIntegrity::Gap;
                state.dropped_count = state
                    .dropped_count
                    .saturating_add(1)
                    .min(MAX_OBSERVATION_DROPPED_COUNT);
                state.published_events = state
                    .published_events
                    .saturating_add(u64::from(scanner.has_data));
                return Ok(true);
            }
        }
    }

    async fn capacity_peek<S: SseResponseSource + ?Sized>(
        &self,
        source: &mut S,
        decoder: &mut Decoder,
        offsets: &mut CapacityEventOffsets,
        output: &mut [u8],
    ) -> Result<usize, SseResponseRelayErrorKind> {
        loop {
            let bytes: &[u8] = if !decoder.unpublished_wire.is_empty() {
                &decoder.unpublished_wire[offsets.wire..]
            } else if !decoder.buffer.is_empty() {
                &decoder.buffer[offsets.buffer..]
            } else if let Some(bytes) = decoder.failed_chunk.as_ref() {
                &bytes[offsets.failed..]
            } else {
                &[]
            };
            if !bytes.is_empty() {
                let n = output.len().min(bytes.len());
                output[..n].copy_from_slice(&bytes[..n]);
                return Ok(n);
            }
            decoder.capacity_consume(0, offsets);
            if decoder.source_eof {
                return Ok(0);
            }
            let next = await_cancelled(
                &self.cancellation,
                source.next_chunk(self.limits.max_source_chunk_bytes()),
            )
            .await
            .map_err(|()| SseResponseRelayErrorKind::Cancelled)?
            .map_err(|_| SseResponseRelayErrorKind::SourceFailed)?;
            match next {
                Some(bytes) if bytes.len() > self.limits.max_source_chunk_bytes() => {
                    return Err(SseResponseRelayErrorKind::InvalidSourceChunk);
                }
                Some(bytes) if bytes.is_empty() => decoder.empty_chunk()?,
                Some(bytes) => {
                    decoder.consecutive_empty_chunks = 0;
                    decoder.retain_failed_chunk(bytes);
                }
                None => {
                    decoder.source_eof = true;
                    return Ok(0);
                }
            }
        }
    }

    async fn continue_unprocessed<S, K>(
        &self,
        source: &mut S,
        sink: &mut K,
        decoder: &mut Decoder,
        initial: SseResponseRelayErrorKind,
    ) -> Result<Option<Vec<HeaderField>>, (SseResponseRelayErrorKind, bool)>
    where
        S: SseResponseSource + ?Sized,
        K: SseResponseSink + ?Sized,
    {
        let mut published = false;
        for bytes in decoder.take_unpublished_chunks() {
            for portion in bytes.chunks(8192) {
                await_cancelled(&self.cancellation, sink.publish_unprocessed(portion))
                    .await
                    .map_err(|()| (SseResponseRelayErrorKind::Cancelled, published))?
                    .map_err(|_| (SseResponseRelayErrorKind::SinkFailed, published))?;
                published = true;
            }
        }
        if initial == SseResponseRelayErrorKind::SourceFailed {
            return Err((SseResponseRelayErrorKind::SourceFailed, published));
        }
        if decoder.source_eof {
            return await_cancelled(&self.cancellation, source.finish())
                .await
                .map_err(|()| (SseResponseRelayErrorKind::Cancelled, published))?
                .map_err(|_| (SseResponseRelayErrorKind::SourceFailed, published));
        }
        loop {
            let next = await_cancelled(
                &self.cancellation,
                source.next_chunk(self.limits.max_source_chunk_bytes()),
            )
            .await
            .map_err(|()| (SseResponseRelayErrorKind::Cancelled, published))?
            .map_err(|_| (SseResponseRelayErrorKind::SourceFailed, published))?;
            match next {
                Some(bytes) if bytes.is_empty() => {}
                Some(bytes) => {
                    for portion in bytes.chunks(8192) {
                        await_cancelled(&self.cancellation, sink.publish_unprocessed(portion))
                            .await
                            .map_err(|()| (SseResponseRelayErrorKind::Cancelled, published))?
                            .map_err(|_| (SseResponseRelayErrorKind::SinkFailed, published))?;
                        published = true;
                    }
                }
                None => {
                    return await_cancelled(&self.cancellation, source.finish())
                        .await
                        .map_err(|()| (SseResponseRelayErrorKind::Cancelled, published))?
                        .map_err(|_| (SseResponseRelayErrorKind::SourceFailed, published));
                }
            }
        }
    }

    async fn drive<S, K>(
        &self,
        source: &mut S,
        sink: &mut K,
        observation: &mut OptionalObservation<'_>,
        state: &mut RelayState,
        decoder: &mut Decoder,
    ) -> Result<Option<Vec<HeaderField>>, (SseResponseRelayErrorKind, bool)>
    where
        S: SseResponseSource + ?Sized,
        K: SseResponseSink + ?Sized,
    {
        loop {
            while let Some(block) = decoder.next_block(false).map_err(|kind| (kind, false))? {
                self.handle_block(block, sink, observation, state).await?;
                decoder.unpublished_wire.clear();
                decoder.unpublished_bom = false;
            }
            let next = if let Some(mut bytes) = decoder.failed_chunk.take() {
                Some(std::mem::take(&mut *bytes))
            } else {
                await_cancelled(
                    &self.cancellation,
                    source.next_chunk(self.limits.max_source_chunk_bytes()),
                )
                .await
                .map_err(|()| (SseResponseRelayErrorKind::Cancelled, false))?
                .map_err(|_| (SseResponseRelayErrorKind::SourceFailed, false))?
            };
            match next {
                Some(chunk) if chunk.len() > self.limits.max_source_chunk_bytes() => {
                    decoder.retain_failed_chunk(chunk);
                    return Err((SseResponseRelayErrorKind::InvalidSourceChunk, false));
                }
                Some(chunk) if chunk.is_empty() => {
                    decoder.empty_chunk().map_err(|kind| (kind, false))?;
                }
                Some(chunk) => {
                    let Ok(_source_charge) =
                        StorageCharge::new(self.admission.bytes.clone(), chunk.capacity())
                    else {
                        decoder.retain_failed_chunk(chunk);
                        return Err((SseResponseRelayErrorKind::AtCapacity, false));
                    };
                    if let Err(kind) = decoder.append(&chunk) {
                        decoder.retain_failed_chunk(chunk);
                        return Err((kind, false));
                    }
                    drop(chunk);
                }
                None => {
                    decoder.source_eof = true;
                    while let Some(block) =
                        decoder.next_block(true).map_err(|kind| (kind, false))?
                    {
                        self.handle_block(block, sink, observation, state).await?;
                        decoder.unpublished_wire.clear();
                        decoder.unpublished_bom = false;
                    }
                    state.incomplete_event_discarded =
                        decoder.finish().map_err(|kind| (kind, false))?;
                    let trailers = await_cancelled(&self.cancellation, source.finish())
                        .await
                        .map_err(|()| (SseResponseRelayErrorKind::Cancelled, false))?
                        .map_err(|_| (SseResponseRelayErrorKind::SourceFailed, false))?;
                    return Ok(trailers);
                }
            }
        }
    }

    async fn handle_block<K>(
        &self,
        block: EventBlock,
        sink: &mut K,
        observation: &mut OptionalObservation<'_>,
        state: &mut RelayState,
    ) -> Result<(), (SseResponseRelayErrorKind, bool)>
    where
        K: SseResponseSink + ?Sized,
    {
        if !block.has_data {
            block
                .validate_serialized(None, self.limits)
                .map_err(|kind| (kind, false))?;
            return bounded_writer::publish(
                &block,
                None,
                &self.cancellation,
                sink,
                SseResponseEventPublication::new(Vec::new()),
            )
            .await
            .map(|_| ());
        }
        let sequence = state.next_sequence()?;
        state.observe_source(observation, block.view(self.source_attempt, sequence, 0));
        let decision = match self.process_event(&block, sequence).await {
            Ok(decision) => decision,
            Err(error) => {
                state.complete_view(
                    observation,
                    sequence,
                    SseResponseViewOutcome::NotPublished,
                    ObservationIntegrity::Complete,
                    0,
                );
                return Err(error);
            }
        };
        let (selected, active_fence) = match self.select(&block, decision) {
            Ok(selected) => selected,
            Err(error) => {
                state.complete_view(
                    observation,
                    sequence,
                    SseResponseViewOutcome::NotPublished,
                    ObservationIntegrity::Complete,
                    0,
                );
                return Err(error);
            }
        };
        block
            .validate_serialized(selected.replacement_data(), self.limits)
            .map_err(|kind| (kind, false))?;
        let effective_data = selected.data(&block);
        let mut fences = active_fence.into_iter().collect::<Vec<_>>();
        let effective_integrity = state.observe_effective(
            observation,
            &block,
            sequence,
            selected.revision(),
            effective_data,
            &mut fences,
        );
        let publication = SseResponseEventPublication::new(fences);
        let result = bounded_writer::publish(
            &block,
            selected.replacement_data(),
            &self.cancellation,
            sink,
            publication,
        )
        .await;
        let (outcome, started) = match &result {
            Ok(started) => (SseResponseViewOutcome::Published, *started),
            Err((_, started)) if *started => (SseResponseViewOutcome::Published, true),
            Err(_) => (SseResponseViewOutcome::NotPublished, false),
        };
        state.complete_view(
            observation,
            sequence,
            outcome,
            effective_integrity,
            selected.revision(),
        );
        if started {
            state.published_events = state
                .published_events
                .checked_add(1)
                .ok_or((SseResponseRelayErrorKind::EventTooLarge, true))?;
        }
        result.map(|_| ())
    }

    async fn process_event(
        &self,
        block: &EventBlock,
        sequence: u64,
    ) -> Result<SseResponseDecision, (SseResponseRelayErrorKind, bool)> {
        let invocation_cancellation = ForwardingCancellation::new();
        let control = SseResponseEventControl {
            block,
            limits: self.limits,
            max_replacement_bytes: self.binding.max_replacement_bytes,
            accounting: self.admission.bytes.clone(),
            budget: self.binding.decision_budget,
            cancellation: &invocation_cancellation,
        };
        let hook = self
            .hook
            .process(control, block.view(self.source_attempt, sequence, 0));
        tokio::pin!(hook);
        // Declared after the hook future so cancellation precedes its drop.
        let _invocation = crate::cancellation::CancelOnDrop::new(invocation_cancellation.clone());
        let decision = tokio::select! {
            biased;
            () = self.cancellation.cancelled() => {
                invocation_cancellation.cancel();
                return Err((SseResponseRelayErrorKind::Cancelled, false));
            }
            () = tokio::time::sleep(self.binding.decision_budget) => {
                invocation_cancellation.cancel();
                self.hook.decision_timed_out();
                return self.failure_decision(SseResponseRelayErrorKind::DecisionDeadlineExceeded);
            }
            decision = &mut hook => decision,
        };
        invocation_cancellation.cancel();
        match decision {
            SseResponseDecision::Error(SseResponseHookFailure::PublicationCapacity(reason)) => {
                self.failure_decision(SseResponseRelayErrorKind::PublicationCapacity(reason))
            }
            SseResponseDecision::Error(SseResponseHookFailure::ScreeningCapacity(reason)) => {
                if self.binding.on_capacity == crate::CapacityAction::Continue
                    && reason != crate::BodyStorageChargeError::Unavailable
                {
                    self.hook.capacity_skipped(Some(sequence), 0, reason);
                }
                self.failure_decision(match reason {
                    crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded => {
                        SseResponseRelayErrorKind::QuotaSubjectAtCapacity
                    }
                    crate::BodyStorageChargeError::RequestCapacityExceeded => {
                        SseResponseRelayErrorKind::RequestAtCapacity
                    }
                    crate::BodyStorageChargeError::GlobalCapacityExceeded => {
                        SseResponseRelayErrorKind::AtCapacity
                    }
                    crate::BodyStorageChargeError::Unavailable => {
                        SseResponseRelayErrorKind::HookFailed
                    }
                })
            }
            SseResponseDecision::Error(_) => {
                self.failure_decision(SseResponseRelayErrorKind::HookFailed)
            }
            decision => Ok(decision),
        }
    }

    fn failure_decision(
        &self,
        kind: SseResponseRelayErrorKind,
    ) -> Result<SseResponseDecision, (SseResponseRelayErrorKind, bool)> {
        match self.binding.failure_action(kind) {
            SseResponseFailureAction::Continue => Ok(SseResponseDecision::Continue(
                SseResponseContinuation::new(SseResponseContent::Retain, None),
            )),
            SseResponseFailureAction::Deny => Err((SseResponseRelayErrorKind::Denied, false)),
            SseResponseFailureAction::Error => Err((kind, false)),
        }
    }

    fn select(
        &self,
        block: &EventBlock,
        decision: SseResponseDecision,
    ) -> Result<(SelectedData, Option<SharedPublicationFence>), (SseResponseRelayErrorKind, bool)>
    {
        match decision {
            SseResponseDecision::Continue(continuation) => {
                let (content, fence) = continuation.into_parts();
                match content {
                    SseResponseContent::Retain => Ok((SelectedData::Retained, fence)),
                    SseResponseContent::Replace(replacement) => {
                        let valid = block
                            .validate_replacement(
                                replacement.basis_revision,
                                &replacement.data,
                                self.binding.max_replacement_bytes,
                                self.limits,
                            )
                            .is_ok();
                        if valid {
                            Ok((SelectedData::Replacement(replacement.data), fence))
                        } else {
                            drop(fence);
                            self.invalid_decision()
                        }
                    }
                }
            }
            SseResponseDecision::Deny => Err((SseResponseRelayErrorKind::Denied, false)),
            SseResponseDecision::Error(_) => {
                unreachable!("hook errors are mapped before selection")
            }
        }
    }

    fn invalid_decision(
        &self,
    ) -> Result<(SelectedData, Option<SharedPublicationFence>), (SseResponseRelayErrorKind, bool)>
    {
        match self.binding.on_failure {
            SseResponseFailureAction::Continue => Ok((SelectedData::Retained, None)),
            SseResponseFailureAction::Deny => Err((SseResponseRelayErrorKind::Denied, false)),
            SseResponseFailureAction::Error => {
                Err((SseResponseRelayErrorKind::InvalidDecision, false))
            }
        }
    }
}

enum SelectedData {
    Retained,
    Replacement(crate::ProcessingPayload),
}

impl SelectedData {
    const fn revision(&self) -> u64 {
        if matches!(self, Self::Retained) { 0 } else { 1 }
    }

    fn replacement_data(&self) -> Option<&[u8]> {
        match self {
            Self::Retained => None,
            Self::Replacement(data) => Some(data),
        }
    }

    fn data<'a>(&'a self, source: &'a EventBlock) -> &'a str {
        match self {
            Self::Retained => &source.data,
            Self::Replacement(data) => {
                std::str::from_utf8(data).expect("replacement was validated")
            }
        }
    }
}

struct EventBlock {
    data: String,
    has_data: bool,
    event_type: Option<String>,
    id: Option<String>,
    retry: Option<String>,
    comments: Vec<String>,
    has_recognized_line: bool,
    source_wire_bytes: usize,
    storage: EventStorage,
}

impl EventBlock {
    fn validate_replacement(
        &self,
        basis_revision: u64,
        data: &[u8],
        grant: Option<usize>,
        limits: SseResponseLimits,
    ) -> Result<(), RuntimeError> {
        if !grant.is_some_and(|limit| basis_revision == 0 && data.len() <= limit)
            || std::str::from_utf8(data).is_err()
            || data.contains(&b'\r')
            || self.validate_serialized(Some(data), limits).is_err()
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(())
    }

    fn view(
        &self,
        source_attempt: SourceAttemptId,
        sequence: u64,
        revision: u64,
    ) -> SseResponseEvent<'_> {
        SseResponseEvent {
            source_attempt,
            sequence,
            revision,
            data: &self.data,
            event_type: self.event_type.as_deref(),
            id: self.id.as_deref(),
            retry: self.retry.as_deref(),
            comments: &self.comments,
        }
    }

    fn validate_serialized(
        &self,
        replacement: Option<&[u8]>,
        limits: SseResponseLimits,
    ) -> Result<usize, SseResponseRelayErrorKind> {
        let data = replacement.map_or(self.data.as_bytes(), |data| data);
        let mut total = 1_usize; // final blank-line LF
        for comment in &self.comments {
            total = add_line(total, 1, comment.len(), limits)?;
        }
        for (prefix, value) in [
            (6_usize, self.event_type.as_deref()),
            (3_usize, self.id.as_deref()),
            (6_usize, self.retry.as_deref()),
        ] {
            if let Some(value) = value {
                total = add_line(total, prefix, value.len(), limits)?;
            }
        }
        if self.has_data {
            for line in data.split(|byte| *byte == b'\n') {
                total = add_line(total, DATA_PREFIX_BYTES, line.len(), limits)?;
            }
        }
        if total > limits.max_event_bytes() {
            return Err(SseResponseRelayErrorKind::EventTooLarge);
        }
        Ok(total)
    }
}

fn add_line(
    total: usize,
    prefix: usize,
    value: usize,
    limits: SseResponseLimits,
) -> Result<usize, SseResponseRelayErrorKind> {
    let line = prefix
        .checked_add(value)
        .ok_or(SseResponseRelayErrorKind::EventTooLarge)?;
    if line > limits.max_line_bytes() {
        return Err(SseResponseRelayErrorKind::LineTooLarge);
    }
    total
        .checked_add(line)
        .and_then(|value| value.checked_add(1))
        .ok_or(SseResponseRelayErrorKind::EventTooLarge)
}

struct EventStorage {
    data: storage::Charge,
    event_type: storage::Charge,
    id: storage::Charge,
    retry: storage::Charge,
    comments_metadata: storage::Charge,
    comments_text: storage::Charge,
}

impl EventStorage {
    fn new(accounting: Option<Arc<dyn crate::BodyStorageAccounting>>) -> Self {
        Self {
            data: storage::Charge::empty(accounting.clone()),
            event_type: storage::Charge::empty(accounting.clone()),
            id: storage::Charge::empty(accounting.clone()),
            retry: storage::Charge::empty(accounting.clone()),
            comments_metadata: storage::Charge::empty(accounting.clone()),
            comments_text: storage::Charge::empty(accounting),
        }
    }
}

struct BuildingEvent {
    block: EventBlock,
    source_bytes: usize,
}

impl BuildingEvent {
    fn new(accounting: Option<Arc<dyn crate::BodyStorageAccounting>>) -> Self {
        let storage = EventStorage::new(accounting);
        Self {
            block: EventBlock {
                data: String::new(),
                has_data: false,
                event_type: None,
                id: None,
                retry: None,
                comments: Vec::new(),
                has_recognized_line: false,
                source_wire_bytes: 0,
                storage,
            },
            source_bytes: 0,
        }
    }

    fn parse_line(&mut self, line: &str) -> Result<(), SseResponseRelayErrorKind> {
        if let Some(comment) = line.strip_prefix(':') {
            storage::append_comment(
                &mut self.block.comments,
                &mut self.block.storage.comments_metadata,
                &mut self.block.storage.comments_text,
                comment,
            )
            .map_err(|()| SseResponseRelayErrorKind::AtCapacity)?;
            self.block.has_recognized_line = true;
            return Ok(());
        }
        let (field, mut value) = line.split_once(':').unwrap_or((line, ""));
        if let Some(stripped) = value.strip_prefix(' ') {
            value = stripped;
        }
        match field {
            "data" => {
                storage::append_string(
                    &mut self.block.data,
                    &mut self.block.storage.data,
                    value,
                    true,
                )
                .map_err(|()| SseResponseRelayErrorKind::AtCapacity)?;
                self.block.has_data = true;
                self.block.has_recognized_line = true;
            }
            "event" => {
                let (value, charge) =
                    storage::copy_string(value, self.block.storage.event_type.accounting())
                        .map_err(|()| SseResponseRelayErrorKind::AtCapacity)?;
                self.block.event_type = Some(value);
                self.block.storage.event_type = charge;
                self.block.has_recognized_line = true;
            }
            "id" if !value.contains('\0') => {
                let (value, charge) =
                    storage::copy_string(value, self.block.storage.id.accounting())
                        .map_err(|()| SseResponseRelayErrorKind::AtCapacity)?;
                self.block.id = Some(value);
                self.block.storage.id = charge;
                self.block.has_recognized_line = true;
            }
            "retry" if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) => {
                let (value, charge) =
                    storage::copy_string(value, self.block.storage.retry.accounting())
                        .map_err(|()| SseResponseRelayErrorKind::AtCapacity)?;
                self.block.retry = Some(value);
                self.block.storage.retry = charge;
                self.block.has_recognized_line = true;
            }
            _ => {}
        }
        Ok(())
    }

    fn finish(mut self) -> EventBlock {
        if self.block.has_data {
            let trailing = self.block.data.pop();
            debug_assert_eq!(trailing, Some('\n'));
        }
        self.block
    }
}

#[derive(Default)]
struct CapacityEventOffsets {
    wire: usize,
    buffer: usize,
    failed: usize,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum CarriageReturn {
    #[default]
    None,
    Line,
    Event,
}

#[derive(Default)]
struct CapacityEventScanner {
    allow_bom: bool,
    has_data: bool,
    line_prefix: [u8; 5],
    line_bytes: usize,
    event_bytes: usize,
    pending_cr: CarriageReturn,
    utf8: [u8; 4],
    utf8_len: usize,
    utf8_needed: usize,
}

impl CapacityEventScanner {
    fn scan(
        &mut self,
        bytes: &[u8],
        limits: SseResponseLimits,
    ) -> Result<(usize, bool), SseResponseRelayErrorKind> {
        for (index, byte) in bytes.iter().copied().enumerate() {
            let pending_cr = std::mem::take(&mut self.pending_cr);
            if pending_cr != CarriageReturn::None {
                if byte == b'\n' {
                    self.event_bytes += 1;
                    if self.event_bytes > limits.max_event_bytes() {
                        return Err(SseResponseRelayErrorKind::EventTooLarge);
                    }
                    if pending_cr == CarriageReturn::Event {
                        return Ok((index + 1, true));
                    }
                    continue;
                }
                if pending_cr == CarriageReturn::Event {
                    return Ok((index, true));
                }
            }
            self.event_bytes += 1;
            let possible_bom = self.allow_bom
                && self.event_bytes <= UTF8_BOM.len()
                && byte == UTF8_BOM[self.event_bytes - 1];
            if self.event_bytes > limits.max_event_bytes() && !possible_bom {
                return Err(SseResponseRelayErrorKind::EventTooLarge);
            }
            if byte == b'\r' || byte == b'\n' {
                if self.utf8_len != 0 {
                    return Err(SseResponseRelayErrorKind::MalformedUtf8);
                }
                if (self.line_bytes == 4 && &self.line_prefix[..4] == b"data")
                    || (self.line_bytes >= 5 && &self.line_prefix == b"data:")
                {
                    self.has_data = true;
                }
                let boundary = self.line_bytes == 0;
                self.line_bytes = 0;
                if byte == b'\r' {
                    self.pending_cr = if boundary {
                        CarriageReturn::Event
                    } else {
                        CarriageReturn::Line
                    };
                } else if boundary {
                    return Ok((index + 1, true));
                }
            } else {
                self.line_bytes += 1;
                if self.line_bytes <= self.line_prefix.len() {
                    self.line_prefix[self.line_bytes - 1] = byte;
                }
                if self.line_bytes > limits.max_line_bytes() && !possible_bom {
                    return Err(SseResponseRelayErrorKind::LineTooLarge);
                }
                if self.utf8_len == 0 {
                    if byte < 128 {
                        continue;
                    }
                    self.utf8_needed = match byte {
                        0xc2..=0xdf => 2,
                        0xe0..=0xef => 3,
                        0xf0..=0xf4 => 4,
                        _ => return Err(SseResponseRelayErrorKind::MalformedUtf8),
                    };
                }
                self.utf8[self.utf8_len] = byte;
                self.utf8_len += 1;
                if self.utf8_len == self.utf8_needed {
                    std::str::from_utf8(&self.utf8[..self.utf8_len])
                        .map_err(|_| SseResponseRelayErrorKind::MalformedUtf8)?;
                    if self.allow_bom
                        && self.event_bytes == UTF8_BOM.len()
                        && &self.utf8[..self.utf8_len] == UTF8_BOM
                    {
                        self.line_bytes = 0;
                        self.event_bytes = 0;
                    }
                    self.allow_bom = false;
                    self.utf8_len = 0;
                }
            }
        }
        Ok((bytes.len(), false))
    }

    fn finish(&self) -> Result<(), SseResponseRelayErrorKind> {
        if self.utf8_len == 0 {
            Ok(())
        } else {
            Err(SseResponseRelayErrorKind::MalformedUtf8)
        }
    }
}

struct Decoder {
    source_eof: bool,
    limits: SseResponseLimits,
    buffer: Zeroizing<Vec<u8>>,
    event: BuildingEvent,
    bom_checked: bool,
    consecutive_empty_chunks: usize,
    unpublished_wire: Zeroizing<Vec<u8>>,
    unpublished_bom: bool,
    failed_chunk: Option<Zeroizing<Vec<u8>>>,
    passive_wire_bytes: Option<usize>,
    buffer_charge: storage::Charge,
    unpublished_wire_charge: storage::Charge,
}

impl Decoder {
    fn new(limits: SseResponseLimits) -> Self {
        Self {
            source_eof: false,
            limits,
            buffer: Zeroizing::new(Vec::new()),
            event: BuildingEvent::new(None),
            bom_checked: false,
            consecutive_empty_chunks: 0,
            unpublished_wire: Zeroizing::new(Vec::new()),
            unpublished_bom: false,
            failed_chunk: None,
            passive_wire_bytes: None,
            buffer_charge: storage::Charge::empty(None),
            unpublished_wire_charge: storage::Charge::empty(None),
        }
    }

    fn new_accounted(
        limits: SseResponseLimits,
        accounting: Arc<dyn crate::BodyStorageAccounting>,
    ) -> Self {
        let mut decoder = Self::new(limits);
        decoder.event = BuildingEvent::new(Some(accounting.clone()));
        decoder.buffer_charge = storage::Charge::empty(Some(accounting.clone()));
        decoder.unpublished_wire_charge = storage::Charge::empty(Some(accounting));
        decoder
    }

    fn new_passive(
        limits: SseResponseLimits,
        accounting: Arc<dyn crate::BodyStorageAccounting>,
    ) -> Self {
        let event = BuildingEvent::new(Some(accounting.clone()));
        Self {
            source_eof: false,
            limits,
            buffer: Zeroizing::new(Vec::new()),
            event,
            bom_checked: false,
            consecutive_empty_chunks: 0,
            unpublished_wire: Zeroizing::new(Vec::new()),
            unpublished_bom: false,
            failed_chunk: None,
            passive_wire_bytes: Some(0),
            buffer_charge: storage::Charge::empty(Some(accounting)),
            unpublished_wire_charge: storage::Charge::empty(None),
        }
    }

    fn append(&mut self, chunk: &[u8]) -> Result<(), SseResponseRelayErrorKind> {
        self.consecutive_empty_chunks = 0;
        let capacity = self
            .buffer
            .len()
            .checked_add(chunk.len())
            .ok_or(SseResponseRelayErrorKind::EventTooLarge)?;
        let maximum = self
            .limits
            .max_source_chunk_bytes()
            .checked_add(self.limits.max_event_bytes())
            .ok_or(SseResponseRelayErrorKind::EventTooLarge)?;
        if capacity > maximum {
            return Err(SseResponseRelayErrorKind::EventTooLarge);
        }
        let allocation_capacity =
            storage::bounded_growth(self.buffer.capacity(), capacity, maximum)
                .ok_or(SseResponseRelayErrorKind::EventTooLarge)?;
        storage::reserve_vec(
            &mut self.buffer,
            &mut self.buffer_charge,
            allocation_capacity,
        )
        .map_err(|()| SseResponseRelayErrorKind::AtCapacity)?;
        self.buffer.extend_from_slice(chunk);
        Ok(())
    }

    fn empty_chunk(&mut self) -> Result<(), SseResponseRelayErrorKind> {
        self.consecutive_empty_chunks = self
            .consecutive_empty_chunks
            .checked_add(1)
            .ok_or(SseResponseRelayErrorKind::InvalidSourceChunk)?;
        if self.consecutive_empty_chunks > MAX_CONSECUTIVE_EMPTY_SOURCE_CHUNKS {
            return Err(SseResponseRelayErrorKind::InvalidSourceChunk);
        }
        Ok(())
    }

    fn strip_bom(&mut self, eof: bool) -> Result<bool, SseResponseRelayErrorKind> {
        if self.bom_checked {
            return Ok(true);
        }
        if self.buffer.len() < UTF8_BOM.len()
            && !eof
            && UTF8_BOM.starts_with(self.buffer.as_slice())
        {
            return Ok(false);
        }
        if self.buffer.starts_with(UTF8_BOM) {
            if let Some(bytes) = &mut self.passive_wire_bytes {
                *bytes += UTF8_BOM.len();
            } else {
                storage::reserve_vec(
                    &mut self.unpublished_wire,
                    &mut self.unpublished_wire_charge,
                    UTF8_BOM.len(),
                )
                .map_err(|()| SseResponseRelayErrorKind::AtCapacity)?;
                self.unpublished_wire.extend_from_slice(UTF8_BOM);
                self.unpublished_bom = true;
            }
            self.buffer.drain(..UTF8_BOM.len());
        }
        self.bom_checked = true;
        Ok(true)
    }

    fn next_block(&mut self, eof: bool) -> Result<Option<EventBlock>, SseResponseRelayErrorKind> {
        if !self.strip_bom(eof)? {
            return Ok(None);
        }
        loop {
            let Some((line_bytes, consumed)) = find_line(&self.buffer, eof) else {
                if self.buffer.len() > self.limits.max_line_bytes() {
                    return Err(SseResponseRelayErrorKind::LineTooLarge);
                }
                return Ok(None);
            };
            if line_bytes > self.limits.max_line_bytes() {
                return Err(SseResponseRelayErrorKind::LineTooLarge);
            }
            let next_event_bytes = self
                .event
                .source_bytes
                .checked_add(consumed)
                .ok_or(SseResponseRelayErrorKind::EventTooLarge)?;
            if next_event_bytes > self.limits.max_event_bytes() {
                return Err(SseResponseRelayErrorKind::EventTooLarge);
            }
            // Parse directly from the buffered line; no temporary owned string is needed.
            let line = std::str::from_utf8(&self.buffer[..line_bytes])
                .map_err(|_| SseResponseRelayErrorKind::MalformedUtf8)?;
            let empty = line.is_empty();
            if !empty {
                self.event.parse_line(line)?;
            }
            if let Some(bytes) = &mut self.passive_wire_bytes {
                *bytes = bytes
                    .checked_add(consumed)
                    .ok_or(SseResponseRelayErrorKind::EventTooLarge)?;
            } else {
                let required = self
                    .unpublished_wire
                    .len()
                    .checked_add(consumed)
                    .ok_or(SseResponseRelayErrorKind::EventTooLarge)?;
                let capacity = storage::bounded_growth(
                    self.unpublished_wire.capacity(),
                    required,
                    self.limits.max_event_bytes(),
                )
                .ok_or(SseResponseRelayErrorKind::EventTooLarge)?;
                storage::reserve_vec(
                    &mut self.unpublished_wire,
                    &mut self.unpublished_wire_charge,
                    capacity,
                )
                .map_err(|()| SseResponseRelayErrorKind::AtCapacity)?;
                self.unpublished_wire
                    .extend_from_slice(&self.buffer[..consumed]);
            }
            self.buffer.drain(..consumed);
            self.event.source_bytes = next_event_bytes;
            if empty {
                let replacement = BuildingEvent::new(self.buffer_charge.accounting());
                let mut complete = std::mem::replace(&mut self.event, replacement).finish();
                complete.source_wire_bytes = self
                    .passive_wire_bytes
                    .unwrap_or(self.unpublished_wire.len());
                if let Some(bytes) = &mut self.passive_wire_bytes {
                    *bytes = 0;
                }
                return Ok(Some(complete));
            }
        }
    }

    fn finish(&mut self) -> Result<bool, SseResponseRelayErrorKind> {
        std::str::from_utf8(&self.buffer).map_err(|_| SseResponseRelayErrorKind::MalformedUtf8)?;
        let incomplete = !self.buffer.is_empty()
            || self.event.source_bytes != 0
            || self.event.block.has_recognized_line;
        self.buffer.clear();
        self.event = BuildingEvent::new(self.buffer_charge.accounting());
        Ok(incomplete)
    }

    fn capacity_consume(&mut self, count: usize, offsets: &mut CapacityEventOffsets) {
        if !self.unpublished_wire.is_empty() {
            offsets.wire += count;
        } else if !self.buffer.is_empty() {
            offsets.buffer += count;
        } else if self.failed_chunk.is_some() {
            offsets.failed += count;
        }
        if offsets.wire == self.unpublished_wire.len() {
            self.unpublished_wire = Zeroizing::new(Vec::new());
            self.unpublished_wire_charge =
                storage::Charge::empty(self.unpublished_wire_charge.accounting());
            offsets.wire = 0;
        }
        if offsets.buffer == self.buffer.len() {
            self.buffer = Zeroizing::new(Vec::new());
            self.buffer_charge = storage::Charge::empty(self.buffer_charge.accounting());
            offsets.buffer = 0;
        }
        if self
            .failed_chunk
            .as_ref()
            .is_some_and(|bytes| offsets.failed == bytes.len())
        {
            self.failed_chunk = None;
            offsets.failed = 0;
        }
    }

    fn capacity_compact(&mut self, offsets: &CapacityEventOffsets) {
        self.unpublished_wire.drain(..offsets.wire);
        self.buffer.drain(..offsets.buffer);
        if let Some(bytes) = self.failed_chunk.as_mut() {
            bytes.drain(..offsets.failed);
        }
    }

    fn retain_failed_chunk(&mut self, chunk: Vec<u8>) {
        self.failed_chunk = Some(Zeroizing::new(chunk));
    }

    fn take_unpublished_chunks(&mut self) -> [storage::ChargedBytes; 3] {
        self.event = BuildingEvent::new(self.buffer_charge.accounting());
        [
            storage::ChargedBytes::new(
                std::mem::take(&mut *self.unpublished_wire),
                self.unpublished_wire_charge.take(),
            ),
            storage::ChargedBytes::new(
                std::mem::take(&mut *self.buffer),
                self.buffer_charge.take(),
            ),
            // Already-read fallback source storage belongs to the bounded
            // forwarding lane when screening admission is unavailable.
            storage::ChargedBytes::new(
                self.failed_chunk
                    .take()
                    .map_or_else(Vec::new, |mut bytes| std::mem::take(&mut *bytes)),
                storage::Charge::empty(None),
            ),
        ]
    }
}

fn increment_passive_drop(dropped: &AtomicU64) {
    dropped
        .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
            Some(value.saturating_add(1).min(MAX_OBSERVATION_DROPPED_COUNT))
        })
        .ok();
}

fn push_sse_contribution(
    contributions: &mut VecDeque<PassiveSseContribution>,
    remaining: usize,
    publication: &PassiveSsePublication,
    limit: usize,
) -> Option<()> {
    if let Some(previous) = contributions.back_mut()
        && matches!((&previous.publication, publication),
            (PassiveSsePublication::Decoded(left), PassiveSsePublication::Decoded(right)) if left == right)
    {
        previous.remaining = previous.remaining.checked_add(remaining)?;
        return Some(());
    }
    if contributions.len() == limit {
        return None;
    }
    contributions.try_reserve_exact(1).ok()?;
    contributions.push_back(PassiveSseContribution {
        remaining,
        publication: publication.clone(),
    });
    Some(())
}

fn take_sse_publications(
    contributions: &mut VecDeque<PassiveSseContribution>,
    mut bytes: usize,
) -> Option<Vec<PassiveSsePublication>> {
    let mut publications = Vec::new();
    while bytes != 0 {
        let contribution = contributions.front_mut()?;
        if publications.try_reserve_exact(1).is_err() {
            return None;
        }
        publications.push(contribution.publication.clone());
        let consumed = bytes.min(contribution.remaining);
        contribution.remaining -= consumed;
        bytes -= consumed;
        if contribution.remaining == 0 {
            contributions.pop_front();
        }
    }
    Some(publications)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_passive_sse_observation(
    limits: SseResponseLimits,
    source_attempt: SourceAttemptId,
    sequence: SseResponseSequence,
    mut observer: Box<dyn SseResponseObservation>,
    state: Arc<PassiveSseStateLease>,
    decoder: Decoder,
    content_decoder: PassiveSseContentDecoder,
    chunks: mpsc::Receiver<PassiveSseChunk>,
    mut source: watch::Receiver<Option<SseResponseSourceOutcome>>,
    mut delivery: watch::Receiver<Option<SseResponseDeliveryOutcome>>,
    externally_dropped: Arc<AtomicU64>,
    live: Arc<AtomicBool>,
    cancellation: ForwardingCancellation,
) {
    // Payload and queue owners are released before fixed state and slot leases.
    let state_lease = state;
    let mut chunks = chunks;
    let mut decoder = Some(decoder);
    let mut content_decoder = Some(content_decoder);
    let mut semantic_live = true;
    let mut pending_publication = None;
    let effective_mode = observer.effective_mode();
    let mut contributions = VecDeque::new();
    let mut last_sequence = None;
    let mut local_dropped = u64::from(!semantic_live);
    let mut incomplete_event_discarded = false;
    let mut published_events = 0_u64;

    while let Some(chunk) = recv_until_cancelled(&cancellation, &mut chunks).await {
        if !semantic_live {
            continue;
        }
        let Ok(expansion) = content_decoder
            .as_mut()
            .expect("admitted content decoder")
            .decode(&chunk.bytes)
        else {
            semantic_live = false;
            local_dropped = local_dropped.saturating_add(1);
            break;
        };
        let publication = if expansion.is_some() {
            let outcome = chunk
                .publication
                .outcome_until_cancelled(&cancellation)
                .await;
            pending_publication = Some(combine_sse_publication(pending_publication, outcome));
            PassiveSsePublication::Decoded(pending_publication.expect("publication is present"))
        } else {
            PassiveSsePublication::Encoded(chunk.publication)
        };
        let normalized = expansion
            .as_ref()
            .map_or(chunk.bytes.as_ref(), AsRef::as_ref);
        if normalized.is_empty() {
            continue;
        }
        pending_publication = None;
        // Expansion is staged under a charged ceiling, then fed through the
        // original source-chunk ceiling so many small events cannot require a
        // single oversized SSE reassembly allocation.
        for normalized in normalized.chunks(limits.max_source_chunk_bytes()) {
            if push_sse_contribution(
                &mut contributions,
                normalized.len(),
                &publication,
                limits.passive_queue_capacity(),
            )
            .is_none()
                || decoder
                    .as_mut()
                    .expect("live decoder")
                    .append(normalized)
                    .is_err()
            {
                semantic_live = false;
                local_dropped = local_dropped.saturating_add(1);
                break;
            }
            loop {
                let block = match decoder.as_mut().expect("live decoder").next_block(false) {
                    Ok(Some(block)) => block,
                    Ok(None) => break,
                    Err(_) => {
                        semantic_live = false;
                        local_dropped = local_dropped.saturating_add(1);
                        break;
                    }
                };
                let Some(publications) =
                    take_sse_publications(&mut contributions, block.source_wire_bytes)
                else {
                    semantic_live = false;
                    local_dropped = local_dropped.saturating_add(1);
                    break;
                };
                if !block.has_data {
                    continue;
                }
                let Ok(record_sequence) = sequence.next_before_completion() else {
                    semantic_live = false;
                    local_dropped = local_dropped.saturating_add(1);
                    break;
                };
                last_sequence = Some(record_sequence);
                if observer.try_source_event(block.view(source_attempt, record_sequence, 0))
                    == ObservationDelivery::Dropped
                {
                    local_dropped = local_dropped.saturating_add(1);
                }
                let (effective_delivery, fence) = match effective_mode {
                    Some(mode) => observer.try_effective_event(SseResponseEffectiveEvent {
                        source_sequence: record_sequence,
                        revision: 0,
                        data: (mode == SseResponseEffectiveMode::Content).then_some(&block.data),
                        event_type: block.event_type.as_deref(),
                        id: block.id.as_deref(),
                        retry: block.retry.as_deref(),
                    }),
                    None => (ObservationDelivery::Accepted, None),
                };
                let mut published = false;
                let mut all_delivered = true;
                for publication in publications {
                    match publication.outcome_until_cancelled(&cancellation).await {
                    crate::response_observation::PassiveResponsePublicationOutcome::Delivered => {
                        published = true;
                    }
                    crate::response_observation::PassiveResponsePublicationOutcome::DeliveryFailed => {
                        published = true;
                        all_delivered = false;
                    }
                    crate::response_observation::PassiveResponsePublicationOutcome::NotPublished => {
                        all_delivered = false;
                    }
                }
                }
                if let Some(fence) = fence {
                    let fence = SharedPublicationFence::new(fence);
                    if published {
                        fence.cross();
                        if all_delivered {
                            fence.transfer_complete();
                        } else {
                            fence.transfer_failed();
                        }
                    }
                }
                if published {
                    published_events = published_events.saturating_add(1);
                }
                if effective_mode.is_some() {
                    observer.view_complete(SseResponseViewCompletion {
                        source_sequence: record_sequence,
                        outcome: if published {
                            SseResponseViewOutcome::Published
                        } else {
                            SseResponseViewOutcome::NotPublished
                        },
                        integrity: if effective_delivery == ObservationDelivery::Accepted {
                            ObservationIntegrity::Complete
                        } else {
                            ObservationIntegrity::Gap
                        },
                        final_revision: 0,
                    });
                }
            }
            if !semantic_live {
                break;
            }
        }
        if !semantic_live {
            break;
        }
    }
    if !semantic_live {
        live.store(false, Ordering::Release);
        chunks.close();
        while chunks.try_recv().is_ok() {}
        decoder.take();
        content_decoder.take();
        contributions.clear();
    }

    while source.borrow().is_none()
        && matches!(
            until_cancelled(&cancellation, source.changed()).await,
            Some(Ok(()))
        )
    {}
    let source_outcome = (*source.borrow()).unwrap_or(SseResponseSourceOutcome::PolicyCancelled);
    if semantic_live
        && source_outcome == SseResponseSourceOutcome::Complete
        && content_decoder
            .as_mut()
            .expect("admitted content decoder")
            .finish()
            .is_err()
    {
        semantic_live = false;
        local_dropped = local_dropped.saturating_add(1);
    }
    if semantic_live && source_outcome == SseResponseSourceOutcome::Complete {
        match decoder.as_mut().expect("live decoder").finish() {
            Ok(incomplete) => incomplete_event_discarded = incomplete,
            Err(_) => local_dropped = local_dropped.saturating_add(1),
        }
    }
    // Source parsing is finished; retain only bounded terminal/control state.
    decoder.take();
    content_decoder.take();
    contributions.clear();
    drop(chunks);
    let external = externally_dropped.load(Ordering::Acquire);
    let dropped_count = local_dropped
        .saturating_add(external)
        .min(MAX_OBSERVATION_DROPPED_COUNT);
    let terminal_sequence = sequence.next().unwrap_or(u64::MAX);
    observer.source_complete(SseResponseSourceCompletion {
        source_attempt,
        sequence: terminal_sequence,
        outcome: source_outcome,
        integrity: if dropped_count == 0 && terminal_sequence != u64::MAX {
            ObservationIntegrity::Complete
        } else {
            ObservationIntegrity::Gap
        },
        last_sequence,
        dropped_count,
        incomplete_event_discarded,
    });
    while delivery.borrow().is_none()
        && matches!(
            until_cancelled(&cancellation, delivery.changed()).await,
            Some(Ok(()))
        )
    {}
    observer.delivery_complete(SseResponseDeliveryCompletion {
        outcome: (*delivery.borrow()).unwrap_or(SseResponseDeliveryOutcome::Cancelled),
        published_events,
    });
    if cancellation.is_cancelled() {
        live.store(false, Ordering::Release);
        // The tap still owns charged fixed metadata, but no live observer slot.
        let slot = state_lease
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        drop(slot);
    }
}

fn find_line(bytes: &[u8], eof: bool) -> Option<(usize, usize)> {
    for (index, byte) in bytes.iter().copied().enumerate() {
        match byte {
            b'\n' => return Some((index, index + 1)),
            b'\r' if index + 1 < bytes.len() => {
                let consumed = if bytes[index + 1] == b'\n' {
                    index + 2
                } else {
                    index + 1
                };
                return Some((index, consumed));
            }
            b'\r' if eof => return Some((index, index + 1)),
            _ => {}
        }
    }
    None
}

struct OptionalObservation<'a>(Option<&'a mut dyn SseResponseObservation>);

impl OptionalObservation<'_> {
    fn effective_mode(&self) -> Option<SseResponseEffectiveMode> {
        self.0
            .as_deref()
            .and_then(SseResponseObservation::effective_mode)
    }

    fn try_source_event(&mut self, event: SseResponseEvent<'_>) -> ObservationDelivery {
        self.0
            .as_deref_mut()
            .map_or(ObservationDelivery::Accepted, |observer| {
                observer.try_source_event(event)
            })
    }

    fn try_effective_event(
        &mut self,
        event: SseResponseEffectiveEvent<'_>,
    ) -> (ObservationDelivery, Option<Box<dyn PublicationFence>>) {
        self.0
            .as_deref_mut()
            .map_or((ObservationDelivery::Accepted, None), |observer| {
                observer.try_effective_event(event)
            })
    }

    fn view_complete(&mut self, completion: SseResponseViewCompletion) {
        if let Some(observer) = self.0.as_deref_mut() {
            observer.view_complete(completion);
        }
    }

    fn source_complete(&mut self, completion: SseResponseSourceCompletion) {
        if let Some(observer) = self.0.as_deref_mut() {
            observer.source_complete(completion);
        }
    }

    fn delivery_complete(&mut self, completion: SseResponseDeliveryCompletion) {
        if let Some(observer) = self.0.as_deref_mut() {
            observer.delivery_complete(completion);
        }
    }
}

struct RelayState {
    source_attempt: SourceAttemptId,
    sequence: SseResponseSequence,
    last_sequence: Option<u64>,
    source_integrity: ObservationIntegrity,
    dropped_count: u64,
    effective_mode: Option<SseResponseEffectiveMode>,
    published_events: u64,
    incomplete_event_discarded: bool,
    source_completed: bool,
    delivery_completed: bool,
}

impl RelayState {
    fn new(
        source_attempt: SourceAttemptId,
        sequence: SseResponseSequence,
        effective_mode: Option<SseResponseEffectiveMode>,
    ) -> Self {
        Self {
            source_attempt,
            sequence,
            last_sequence: None,
            source_integrity: ObservationIntegrity::Complete,
            dropped_count: 0,
            effective_mode,
            published_events: 0,
            incomplete_event_discarded: false,
            source_completed: false,
            delivery_completed: false,
        }
    }

    fn next_sequence(&mut self) -> Result<u64, (SseResponseRelayErrorKind, bool)> {
        let sequence = self
            .sequence
            .next_before_completion()
            .map_err(|_| (SseResponseRelayErrorKind::AtCapacity, false))?;
        self.last_sequence = Some(sequence);
        Ok(sequence)
    }

    fn observe_source(
        &mut self,
        observation: &mut OptionalObservation<'_>,
        event: SseResponseEvent<'_>,
    ) {
        if observation.try_source_event(event) == ObservationDelivery::Dropped {
            self.source_integrity = ObservationIntegrity::Gap;
            self.dropped_count = self
                .dropped_count
                .saturating_add(1)
                .min(MAX_OBSERVATION_DROPPED_COUNT);
        }
    }

    fn observe_effective(
        &self,
        observation: &mut OptionalObservation<'_>,
        block: &EventBlock,
        sequence: u64,
        revision: u64,
        data: &str,
        fences: &mut Vec<SharedPublicationFence>,
    ) -> ObservationIntegrity {
        let Some(mode) = self.effective_mode else {
            return ObservationIntegrity::Complete;
        };
        let (delivery, fence) = observation.try_effective_event(SseResponseEffectiveEvent {
            source_sequence: sequence,
            revision,
            data: (mode == SseResponseEffectiveMode::Content).then_some(data),
            event_type: block.event_type.as_deref(),
            id: block.id.as_deref(),
            retry: block.retry.as_deref(),
        });
        if let Some(fence) = fence {
            fences.push(SharedPublicationFence::new(fence));
        }
        if delivery == ObservationDelivery::Accepted {
            ObservationIntegrity::Complete
        } else {
            ObservationIntegrity::Gap
        }
    }

    fn complete_view(
        &self,
        observation: &mut OptionalObservation<'_>,
        source_sequence: u64,
        outcome: SseResponseViewOutcome,
        integrity: ObservationIntegrity,
        final_revision: u64,
    ) {
        if self.effective_mode.is_some() {
            observation.view_complete(SseResponseViewCompletion {
                source_sequence,
                outcome,
                integrity,
                final_revision,
            });
        }
    }

    fn complete_source(
        &mut self,
        observation: &mut OptionalObservation<'_>,
        outcome: SseResponseSourceOutcome,
    ) {
        if self.source_completed {
            return;
        }
        self.source_completed = true;
        let sequence = self.sequence.next();
        let sequence_gap = sequence.is_err();
        observation.source_complete(SseResponseSourceCompletion {
            source_attempt: self.source_attempt,
            sequence: sequence.unwrap_or(u64::MAX),
            outcome,
            integrity: if self.source_integrity == ObservationIntegrity::Complete && !sequence_gap {
                ObservationIntegrity::Complete
            } else {
                ObservationIntegrity::Gap
            },
            last_sequence: self.last_sequence,
            dropped_count: self.dropped_count,
            incomplete_event_discarded: self.incomplete_event_discarded,
        });
    }

    fn complete_delivery_success(&mut self, observation: &mut OptionalObservation<'_>) {
        if self.delivery_completed {
            return;
        }
        self.delivery_completed = true;
        observation.delivery_complete(SseResponseDeliveryCompletion {
            outcome: SseResponseDeliveryOutcome::Delivered,
            published_events: self.published_events,
        });
    }

    fn complete_delivery(
        &mut self,
        observation: &mut OptionalObservation<'_>,
        kind: SseResponseRelayErrorKind,
    ) {
        if self.delivery_completed {
            return;
        }
        self.delivery_completed = true;
        let outcome = match kind {
            SseResponseRelayErrorKind::Cancelled => SseResponseDeliveryOutcome::Cancelled,
            SseResponseRelayErrorKind::Denied => SseResponseDeliveryOutcome::PolicyDenied,
            _ => SseResponseDeliveryOutcome::Failed,
        };
        observation.delivery_complete(SseResponseDeliveryCompletion {
            outcome,
            published_events: self.published_events,
        });
    }

    const fn error(
        kind: SseResponseRelayErrorKind,
        current_event_publication_started: bool,
    ) -> SseResponseRelayError {
        SseResponseRelayError {
            kind,
            current_event_publication_started,
        }
    }
}

async fn await_cancelled<T>(
    cancellation: &ForwardingCancellation,
    future: impl std::future::Future<Output = T>,
) -> Result<T, ()> {
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(()),
        output = future => Ok(output),
    }
}

#[cfg(test)]
mod tests;
