//! Product-neutral Connect/gRPC server-response message processing.
//!
//! The downstream response head is already committed before this relay starts.
//! The relay incrementally retains one complete five-byte envelope, validates
//! and decodes its generic message coding, invokes the server-message hook, and
//! publishes only the accepted envelope. Data payloads remain opaque; Runtime
//! parses only Connect's generic JSON `EndStreamResponse` framing and never
//! interprets protobuf or product-specific content.

use crate::cancellation::{recv_until_cancelled, until_cancelled};
use crate::payload_budget::PayloadBudget;
use crate::payload_buffer::{PayloadBuffer, StorageCharge};
use std::collections::VecDeque;
use std::fmt;
use std::future::poll_fn;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use access_async_contracts::AccessCancellation;
use flate2::read::MultiGzDecoder;
use http_access_types::{HeaderField, HeaderName, HeaderValue};
use serde::de::{DeserializeSeed, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use zeroize::Zeroizing;

use crate::publication_fence::SharedPublicationFence;
use crate::{
    BoxFuture, ForwardingCancellation, ForwardingResponseBody, ForwardingResponseChunk,
    ForwardingSourceOutcome, MAX_OBSERVATION_DROPPED_COUNT, ObservationDelivery,
    ObservationIntegrity, PublicationFence, RuntimeError, SourceAttemptId, StreamFramingProfile,
    StreamMessageEncoding,
};

const ENVELOPE_BYTES: usize = 5;
const COMPRESSED_FLAG: u8 = 0x01;
const CONNECT_END_STREAM_FLAG: u8 = 0x02;
const DECODE_BUFFER_BYTES: usize = 8 * 1024;
const MAX_CONSECUTIVE_EMPTY_DATA: usize = 64;
const MAX_PROCESSING_BUDGET: Duration = Duration::from_hours(24);

/// Response-header/profile validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum StreamResponseFramingError {
    /// HTTP entity coding must be absent or exactly `identity`.
    #[error("stream response entity coding must be identity")]
    NonIdentityEntityCoding,
    /// The selected coding header was repeated, empty, or comma-combined.
    #[error("ambiguous stream response message coding")]
    AmbiguousMessageCoding,
    /// The selected coding is not supported.
    #[error("unsupported stream response message coding")]
    UnsupportedMessageCoding,
    /// A coding header for the other framing profile was also present.
    #[error("conflicting stream response message coding header")]
    ConflictingMessageCoding,
}

/// Checked server-direction framing derived from the committed response head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamResponseFraming {
    profile: StreamFramingProfile,
    encoding: StreamMessageEncoding,
}

impl StreamResponseFraming {
    /// Validates entity coding and derives Connect/gRPC message coding.
    ///
    /// # Errors
    ///
    /// Rejects non-identity entity coding and ambiguous, conflicting, or
    /// unsupported message-coding declarations.
    pub fn from_headers(
        profile: StreamFramingProfile,
        headers: &[HeaderField],
    ) -> Result<Self, StreamResponseFramingError> {
        let mut entity = find_header_values(headers, b"content-encoding");
        match (entity.next(), entity.next()) {
            (None, None) => {}
            (Some(value), None) if value.eq_ignore_ascii_case(b"identity") => {}
            _ => return Err(StreamResponseFramingError::NonIdentityEntityCoding),
        }
        let (selected, conflicting): (&[u8], &[u8]) = match profile {
            StreamFramingProfile::Connect => (b"connect-content-encoding", b"grpc-encoding"),
            StreamFramingProfile::Grpc => (b"grpc-encoding", b"connect-content-encoding"),
        };
        if find_header_values(headers, conflicting).next().is_some() {
            return Err(StreamResponseFramingError::ConflictingMessageCoding);
        }
        let mut values = find_header_values(headers, selected);
        let encoding = match (values.next(), values.next()) {
            (None, None) => StreamMessageEncoding::Identity,
            (Some(value), None) if value.eq_ignore_ascii_case(b"identity") => {
                StreamMessageEncoding::Identity
            }
            (Some(value), None) if value.eq_ignore_ascii_case(b"gzip") => {
                StreamMessageEncoding::Gzip
            }
            (Some(value), None) if value.is_empty() || value.contains(&b',') => {
                return Err(StreamResponseFramingError::AmbiguousMessageCoding);
            }
            (Some(_), None) => {
                return Err(StreamResponseFramingError::UnsupportedMessageCoding);
            }
            _ => return Err(StreamResponseFramingError::AmbiguousMessageCoding),
        };
        Ok(Self { profile, encoding })
    }

    /// Returns the selected envelope profile.
    #[must_use]
    pub const fn profile(self) -> StreamFramingProfile {
        self.profile
    }

    /// Returns the response-header-selected message coding.
    #[must_use]
    pub const fn encoding(self) -> StreamMessageEncoding {
        self.encoding
    }
}

fn find_header_values<'a>(
    headers: &'a [HeaderField],
    name: &'a [u8],
) -> impl Iterator<Item = &'a [u8]> {
    headers
        .iter()
        .filter(move |header| header.name().as_str().as_bytes().eq_ignore_ascii_case(name))
        .map(|header| trim_ascii(header.value().as_bytes()))
}

fn trim_ascii(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(u8::is_ascii_whitespace) {
        value = &value[1..];
    }
    while value.last().is_some_and(u8::is_ascii_whitespace) {
        value = &value[..value.len() - 1];
    }
    value
}

/// Exact per-relay source, message, and trailer limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamResponseLimits {
    source_chunk: usize,
    encoded_message: usize,
    decoded_message: usize,
    trailer_fields: usize,
    trailer_bytes: usize,
}

impl StreamResponseLimits {
    /// Creates positive bounds for source chunks, messages, and trailers.
    ///
    /// # Errors
    ///
    /// Rejects zero, inconsistent, overflowed, or envelope-unrepresentable
    /// bounds.
    pub fn new(
        max_source_chunk_bytes: usize,
        max_encoded_message_bytes: usize,
        max_decoded_message_bytes: usize,
        max_trailer_fields: usize,
        max_trailer_bytes: usize,
    ) -> Result<Self, RuntimeError> {
        if max_source_chunk_bytes == 0
            || max_encoded_message_bytes == 0
            || max_decoded_message_bytes < max_encoded_message_bytes
            || u32::try_from(max_encoded_message_bytes).is_err()
            || max_decoded_message_bytes > isize::MAX as usize
            || max_source_chunk_bytes
                .checked_add(max_encoded_message_bytes)
                .and_then(|bytes| bytes.checked_add(ENVELOPE_BYTES))
                .is_none_or(|bytes| bytes > isize::MAX as usize)
            || max_trailer_fields == 0
            || max_trailer_bytes == 0
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            source_chunk: max_source_chunk_bytes,
            encoded_message: max_encoded_message_bytes,
            decoded_message: max_decoded_message_bytes,
            trailer_fields: max_trailer_fields,
            trailer_bytes: max_trailer_bytes,
        })
    }

    /// Returns the largest DATA chunk accepted from the source.
    #[must_use]
    pub const fn max_source_chunk_bytes(self) -> usize {
        self.source_chunk
    }

    /// Returns the largest encoded envelope body.
    #[must_use]
    pub const fn max_encoded_message_bytes(self) -> usize {
        self.encoded_message
    }

    /// Returns the largest decoded logical message.
    #[must_use]
    pub const fn max_decoded_message_bytes(self) -> usize {
        self.decoded_message
    }

    /// Returns the largest admitted trailer field count.
    #[must_use]
    pub const fn max_trailer_fields(self) -> usize {
        self.trailer_fields
    }

    /// Returns the sum-of-name-and-value trailer byte ceiling.
    #[must_use]
    pub const fn max_trailer_bytes(self) -> usize {
        self.trailer_bytes
    }

    fn maximum_wire_buffer(self) -> Result<usize, RuntimeError> {
        self.encoded_message
            .checked_add(ENVELOPE_BYTES)
            .and_then(|value| value.checked_add(self.source_chunk))
            .ok_or(RuntimeError::LimitExceeded)
    }

    fn passive_queue_capacity(self) -> usize {
        self.encoded_message
            .div_ceil(self.source_chunk)
            .clamp(16, 256)
    }
}

/// Shared nonblocking count/byte admission for active response relays.
#[derive(Clone)]
pub struct StreamResponseAdmission {
    count: Arc<Semaphore>,
    bytes: Arc<PayloadBudget>,
}

impl StreamResponseAdmission {
    /// Creates positive aggregate count and active-byte bounds.
    ///
    /// # Errors
    ///
    /// Rejects zero or semaphore-unrepresentable bounds.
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

    fn try_acquire(&self) -> Result<OwnedSemaphorePermit, StreamResponseRelayErrorKind> {
        Arc::clone(&self.count)
            .try_acquire_owned()
            .map_err(|_| StreamResponseRelayErrorKind::AtCapacity)
    }
}

/// Sanitized active-hook failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum StreamResponseHookFailure {
    /// Shared native screening storage exhausted its global or subject budget.
    ScreeningCapacity(crate::BodyStorageChargeError),
    /// The proposed decision could not allocate its publication before current
    /// message bytes were published. The binding's failure action applies.
    PublicationCapacity(crate::BodyStorageChargeError),
    /// The processor is unavailable.
    Unavailable,
    /// The processor has no bounded capacity.
    AtCapacity,
    /// Processing failed without a decision.
    Failed,
}

/// Action for a hook failure, deadline, malformed message, or invalid result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamResponseFailureAction {
    /// Publish the retained source envelope when it is safe to do so.
    Continue,
    /// Suppress the current envelope and terminate the committed response.
    Deny,
    /// Suppress the current envelope and report an integration failure.
    Error,
}

/// Binding construction inputs.
#[derive(Clone, Copy)]
pub struct StreamResponseBindingInput {
    /// Complete replacement authority, or `None` for retain/deny only.
    pub max_replacement_bytes: Option<usize>,
    /// Per-message processor budget.
    pub decision_budget: Duration,
    /// Failure, malformed-unit, deadline, and invalid-result action.
    pub on_failure: StreamResponseFailureAction,
    /// Handling of shared screening count or payload-budget exhaustion.
    pub on_capacity: crate::CapacityAction,
}

/// Response binding validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum StreamResponseBindingError {
    /// The decision budget is zero.
    #[error("stream response decision budget is zero")]
    ZeroDecisionBudget,
    /// The decision budget exceeds the bounded runtime maximum.
    #[error("stream response decision budget is too large")]
    DecisionBudgetTooLarge,
    /// The replacement bound is zero or above the decoded ceiling.
    #[error("stream response replacement bound is invalid")]
    InvalidReplacementBound,
}

/// Checked server-message processing authority and failure policy.
pub struct StreamResponseBinding {
    max_replacement_bytes: Option<usize>,
    decision_budget: Duration,
    on_failure: StreamResponseFailureAction,
    on_capacity: crate::CapacityAction,
}

impl StreamResponseBinding {
    pub(crate) fn failure_action(
        &self,
        error: StreamResponseRelayErrorKind,
    ) -> StreamResponseFailureAction {
        if matches!(
            error,
            StreamResponseRelayErrorKind::AtCapacity
                | StreamResponseRelayErrorKind::QuotaSubjectAtCapacity
                | StreamResponseRelayErrorKind::RequestAtCapacity
        ) {
            match self.on_capacity {
                crate::CapacityAction::Error => StreamResponseFailureAction::Error,
                crate::CapacityAction::Continue => StreamResponseFailureAction::Continue,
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

    /// Validates one binding against exact relay limits.
    ///
    /// # Errors
    ///
    /// Rejects zero/unbounded budgets and invalid replacement authority.
    pub fn new(
        input: StreamResponseBindingInput,
        limits: StreamResponseLimits,
    ) -> Result<Self, StreamResponseBindingError> {
        if input.decision_budget.is_zero() {
            return Err(StreamResponseBindingError::ZeroDecisionBudget);
        }
        if input.decision_budget > MAX_PROCESSING_BUDGET {
            return Err(StreamResponseBindingError::DecisionBudgetTooLarge);
        }
        if input
            .max_replacement_bytes
            .is_some_and(|value| value == 0 || value > limits.max_decoded_message_bytes())
        {
            return Err(StreamResponseBindingError::InvalidReplacementBound);
        }
        Ok(Self {
            max_replacement_bytes: input.max_replacement_bytes,
            decision_budget: input.decision_budget,
            on_failure: input.on_failure,
            on_capacity: input.on_capacity,
        })
    }

    /// Returns replacement authority when present.
    #[must_use]
    pub const fn max_replacement_bytes(&self) -> Option<usize> {
        self.max_replacement_bytes
    }

    /// Returns the per-message decision budget.
    #[must_use]
    pub const fn decision_budget(&self) -> Duration {
        self.decision_budget
    }

    /// Returns the configured failure action.
    #[must_use]
    pub const fn on_failure(&self) -> StreamResponseFailureAction {
        self.on_failure
    }
}

/// One complete canonical-identity replacement logical message.
pub struct StreamResponseReplacement {
    basis_revision: u64,
    bytes: crate::ProcessingPayload,
}

impl StreamResponseReplacement {
    /// Creates a replacement based on the named presented revision.
    #[must_use]
    pub fn new(basis_revision: u64, bytes: crate::ProcessingPayload) -> Self {
        Self {
            basis_revision,
            bytes,
        }
    }
}

impl fmt::Debug for StreamResponseReplacement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StreamResponseReplacement")
            .field("basis_revision", &self.basis_revision)
            .field("length", &self.bytes.len())
            .finish()
    }
}

/// Final content selected for one data message.
pub enum StreamResponseContent {
    /// Preserve the validated source envelope byte-for-byte.
    Retain,
    /// Emit a new identity-coded envelope around replacement content.
    Replace(StreamResponseReplacement),
}

/// Accepted continuation and its optional active-operation publication fence.
pub struct StreamResponseContinuation {
    content: StreamResponseContent,
    fence: Option<SharedPublicationFence>,
}

impl StreamResponseContinuation {
    /// Binds selected content and an optional exactly-once publication fence.
    #[must_use]
    pub fn new(content: StreamResponseContent, fence: Option<Box<dyn PublicationFence>>) -> Self {
        Self {
            content,
            fence: fence.map(SharedPublicationFence::new),
        }
    }

    fn into_parts(self) -> (StreamResponseContent, Option<SharedPublicationFence>) {
        (self.content, self.fence)
    }
}

/// Chain-neutral decision for one complete server data message.
pub enum StreamResponseDecision {
    /// Continue with retained or replaced content.
    Continue(StreamResponseContinuation),
    /// Suppress the current message and terminate the committed response.
    Deny,
    /// Apply the binding's failure action.
    Error(StreamResponseHookFailure),
}

/// Kind of complete generic response envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamResponseMessageKind {
    /// A normal logical server data message.
    Data,
    /// A Connect end-stream envelope, never presented to the active hook.
    ConnectEndStream,
}

/// Structurally checked Connect `EndStreamResponse` facts.
///
/// `content` is the exact retained JSON envelope body. Runtime parses only the
/// generic error-code and metadata fields needed to describe Connect terminal
/// framing; error messages, details, and application fields remain opaque.
#[derive(Clone, Copy)]
pub struct StreamResponseEndStream<'a> {
    content: &'a [u8],
    error_code: Option<&'a str>,
    trailers: &'a [HeaderField],
}

impl StreamResponseEndStream<'_> {
    /// Returns the exact retained `EndStreamResponse` JSON bytes.
    #[must_use]
    pub const fn content(&self) -> &[u8] {
        self.content
    }

    /// Returns the validated lowercase Connect error-code token, if present.
    #[must_use]
    pub const fn error_code(&self) -> Option<&str> {
        self.error_code
    }

    /// Returns ordered checked Connect trailing metadata fields.
    #[must_use]
    pub const fn trailers(&self) -> &[HeaderField] {
        self.trailers
    }
}

/// Borrowed complete inner server message.
///
/// The response head is already committed. This view is non-cloneable and has
/// no payload-revealing `Debug` implementation.
pub struct StreamResponseMessage<'a> {
    source_attempt: SourceAttemptId,
    framing: StreamResponseFraming,
    kind: StreamResponseMessageKind,
    compressed_on_wire: bool,
    sequence: u64,
    revision: u64,
    payload: &'a [u8],
    end_stream: Option<StreamResponseEndStream<'a>>,
}

impl StreamResponseMessage<'_> {
    /// Returns the upstream source-attempt identity shared with the head.
    #[must_use]
    pub const fn source_attempt_id(&self) -> SourceAttemptId {
        self.source_attempt
    }

    /// Returns checked response framing facts.
    #[must_use]
    pub const fn framing(&self) -> StreamResponseFraming {
        self.framing
    }

    /// Returns whether this is data or terminal Connect framing.
    #[must_use]
    pub const fn kind(&self) -> StreamResponseMessageKind {
        self.kind
    }

    /// Reports whether the source data envelope was compressed.
    #[must_use]
    pub const fn compressed_on_wire(&self) -> bool {
        self.compressed_on_wire
    }

    /// Returns the contiguous response-attempt sequence.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the presented content revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the complete inner payload without five-byte envelope bytes.
    #[must_use]
    pub const fn payload(&self) -> &[u8] {
        self.payload
    }

    /// Returns parsed generic terminal facts for a Connect end-stream envelope.
    #[must_use]
    pub const fn end_stream(&self) -> Option<StreamResponseEndStream<'_>> {
        self.end_stream
    }

    /// Reports the invariant that the HTTP response head is already committed.
    #[must_use]
    pub const fn response_head_committed(&self) -> bool {
        true
    }
}

/// Borrowed final selected downstream message projection.
pub struct StreamResponseEffectiveMessage<'a> {
    framing: StreamResponseFraming,
    kind: StreamResponseMessageKind,
    source_sequence: u64,
    sequence: u64,
    revision: u64,
    compressed_on_wire: bool,
    payload: Option<&'a [u8]>,
    end_stream: Option<StreamResponseEndStream<'a>>,
}

impl StreamResponseEffectiveMessage<'_> {
    /// Returns the checked Connect end-stream facts of a terminal envelope,
    /// which the effective view carries unchanged.
    #[must_use]
    pub const fn end_stream(&self) -> Option<StreamResponseEndStream<'_>> {
        self.end_stream
    }

    /// Returns checked response framing facts.
    #[must_use]
    pub const fn framing(&self) -> StreamResponseFraming {
        self.framing
    }
    /// Returns whether this is data or terminal Connect framing.
    #[must_use]
    pub const fn kind(&self) -> StreamResponseMessageKind {
        self.kind
    }
    /// Returns the source-attempt sequence of the producing message.
    #[must_use]
    pub const fn source_sequence(&self) -> u64 {
        self.source_sequence
    }
    /// Returns the effective-view sequence, beginning at zero per unit.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }
    /// Returns the selected revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }
    /// Reports whether the selected wire envelope is compressed.
    #[must_use]
    pub const fn compressed_on_wire(&self) -> bool {
        self.compressed_on_wire
    }
    /// Returns content for a full projection, or `None` for metadata-only.
    #[must_use]
    pub const fn payload(&self) -> Option<&[u8]> {
        self.payload
    }
}

/// Payload coverage for effective-response observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamResponseEffectiveMode {
    /// Deliver the complete selected inner message.
    Content,
    /// Deliver only linkage, kind, coding, and revision facts.
    MetadataOnly,
}

/// Fate of one selected message at its downstream publication fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamResponseViewOutcome {
    /// The complete selected envelope was delivered.
    Delivered,
    /// No byte of the selected envelope was published.
    NotPublished,
    /// Publication began but the envelope was not completely delivered.
    DeliveryFailed,
}

/// Exactly-once effective-view terminal for one logical envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamResponseViewCompletion {
    source_sequence: u64,
    sequence: u64,
    outcome: StreamResponseViewOutcome,
    integrity: ObservationIntegrity,
    final_revision: u64,
    last_sequence: Option<u64>,
}

impl StreamResponseViewCompletion {
    /// Returns the source message that produced this projection.
    #[must_use]
    pub const fn source_sequence(self) -> u64 {
        self.source_sequence
    }
    /// Returns this terminal record's effective-view sequence.
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }
    /// Returns the selected envelope's publication outcome.
    #[must_use]
    pub const fn outcome(self) -> StreamResponseViewOutcome {
        self.outcome
    }
    /// Returns whether the effective content record was admitted.
    #[must_use]
    pub const fn integrity(self) -> ObservationIntegrity {
        self.integrity
    }
    /// Returns the selected final revision.
    #[must_use]
    pub const fn final_revision(self) -> u64 {
        self.final_revision
    }
    /// Returns the preceding content-record sequence when emitted.
    #[must_use]
    pub const fn last_sequence(self) -> Option<u64> {
        self.last_sequence
    }
}

/// Per-message cancellation and deadline control.
pub struct StreamResponseMessageControl<'a> {
    max_replacement_bytes: Option<usize>,
    max_decoded_message_bytes: usize,
    accounting: Arc<dyn crate::BodyStorageAccounting>,
    budget: Duration,
    cancellation: &'a ForwardingCancellation,
}

impl StreamResponseMessageControl<'_> {
    /// Checks the current message revision, replacement grant, and framing bounds.
    /// This preview reserves no storage and does not guarantee later admission.
    ///
    /// # Errors
    /// Rejects a stale revision, missing grant, or oversized replacement.
    pub fn validate_replacement_bytes(
        &self,
        basis_revision: u64,
        bytes: &[u8],
    ) -> Result<(), RuntimeError> {
        crate::stream_request_relay::validate_message_replacement(
            self.max_replacement_bytes,
            self.max_decoded_message_bytes,
            basis_revision,
            bytes.len(),
        )
    }

    /// Returns the shared retained-payload accounting owner for hook allocations.
    #[must_use]
    pub fn storage_accounting(&self) -> Arc<dyn crate::BodyStorageAccounting> {
        self.accounting.clone()
    }

    /// Returns the decision budget at dispatch.
    #[must_use]
    pub const fn budget(&self) -> Duration {
        self.budget
    }

    /// Returns sticky cancellation for timeout and relay teardown.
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

/// Object-safe active hook for complete server data messages.
pub trait StreamResponseHook: Send + Sync {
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

    /// Decides one retained unpublished data envelope.
    fn process<'a>(
        &'a self,
        control: StreamResponseMessageControl<'a>,
        message: StreamResponseMessage<'a>,
    ) -> BoxFuture<'a, StreamResponseDecision>;
}

/// One source item from the already-admitted upstream response body.
pub enum StreamResponseSourceItem {
    /// One HTTP DATA fragment; envelope boundaries need not align.
    Data(StreamResponseData),
    /// The one checked HTTP trailer block.
    Trailers(Vec<HeaderField>),
    /// Clean upstream HTTP end-of-stream.
    End,
}

/// One bounded, zeroizing DATA fragment.
pub struct StreamResponseData {
    bytes: Zeroizing<Vec<u8>>,
}

impl StreamResponseData {
    /// Creates an ordinary owned source DATA fragment.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
        }
    }

    fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        self.bytes
    }

    pub(crate) fn into_shared_bytes(self) -> Arc<Zeroizing<Vec<u8>>> {
        Arc::new(self.bytes)
    }
}

/// Concrete source adapter for Runtime's real upstream forwarding body.
///
/// Polling this adapter is the polling/flow-control path of
/// [`ForwardingResponseBody`]. Oversized Runtime chunks are returned in bounded
/// slices. Each copied slice is charged to the active relay before the next
/// forwarding chunk is polled, preserving bounded source backpressure.
pub struct ForwardingStreamResponseSource {
    body: ForwardingResponseBody,
    pending: Option<PendingForwardingChunk>,
    data_done: bool,
    trailers_done: bool,
    final_delivery: Option<crate::forwarding_response::ForwardingResponseFinalDisposition>,
}

struct PendingForwardingChunk {
    chunk: Arc<ForwardingResponseChunk>,
    offset: usize,
}

impl ForwardingStreamResponseSource {
    /// Wraps the actual Runtime response receiver for active streaming.
    #[must_use]
    pub fn new(body: ForwardingResponseBody) -> Self {
        Self {
            body,
            pending: None,
            data_done: false,
            trailers_done: false,
            final_delivery: None,
        }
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

    fn pending_slice(&mut self, max_bytes: usize) -> Option<StreamResponseData> {
        let pending = self.pending.as_mut()?;
        let end = pending
            .offset
            .saturating_add(max_bytes)
            .min(pending.chunk.len());
        let bytes = pending.chunk.as_bytes()[pending.offset..end].to_vec();
        pending.offset = end;
        if pending.offset == pending.chunk.len() {
            self.pending = None;
        }
        Some(StreamResponseData::new(bytes))
    }
}

impl StreamResponseSource for ForwardingStreamResponseSource {
    fn next_item(
        &mut self,
        max_data_bytes: usize,
    ) -> BoxFuture<'_, Result<StreamResponseSourceItem, RuntimeError>> {
        Box::pin(async move {
            if max_data_bytes == 0 {
                return Err(RuntimeError::InvalidInput);
            }
            if let Some(data) = self.pending_slice(max_data_bytes) {
                return Ok(StreamResponseSourceItem::Data(data));
            }
            if !self.data_done {
                match poll_fn(|context| self.body.poll_data(context)).await? {
                    Some(chunk) => {
                        self.pending = Some(PendingForwardingChunk {
                            chunk: Arc::new(chunk),
                            offset: 0,
                        });
                        return self
                            .pending_slice(max_data_bytes)
                            .map(StreamResponseSourceItem::Data)
                            .ok_or(RuntimeError::ServiceFailure);
                    }
                    None => self.data_done = true,
                }
            }
            if !self.trailers_done {
                self.trailers_done = true;
                let (trailers, delivery) =
                    poll_fn(|context| self.body.poll_complete_for_response_gate(context)).await?;
                self.final_delivery = Some(delivery);
                if !trailers.is_empty() {
                    return Ok(StreamResponseSourceItem::Trailers(trailers));
                }
            }
            Ok(StreamResponseSourceItem::End)
        })
    }
}

/// Pull source for upstream response DATA and trailers.
pub trait StreamResponseSource: Send {
    /// Returns the next DATA fragment, trailers, or clean end-of-stream.
    ///
    /// Implementations must not return DATA larger than `max_data_bytes` or
    /// independently poll ahead.
    fn next_item(
        &mut self,
        max_data_bytes: usize,
    ) -> BoxFuture<'_, Result<StreamResponseSourceItem, RuntimeError>>;
}

/// Borrowed checked response trailers.
pub struct StreamResponseTrailers<'a> {
    source_attempt: SourceAttemptId,
    sequence: u64,
    fields: &'a [HeaderField],
}

impl StreamResponseTrailers<'_> {
    /// Returns the upstream source-attempt identity shared with the head.
    #[must_use]
    pub const fn source_attempt_id(&self) -> SourceAttemptId {
        self.source_attempt
    }

    /// Returns the response-attempt sequence.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the checked trailer fields in source order.
    #[must_use]
    pub const fn fields(&self) -> &[HeaderField] {
        self.fields
    }
}

/// Sink-owned publication token for one selected envelope.
///
/// The sink must call [`Self::first_byte_written`] immediately after the first
/// successful byte write. Returning success without doing so is a contract
/// failure. This makes the fence exact rather than equating publication with
/// method entry or handoff.
pub struct StreamResponseEnvelopePublication {
    fence: Option<SharedPublicationFence>,
    crossed: Arc<AtomicBool>,
}

impl StreamResponseEnvelopePublication {
    /// Crosses the selected message's fence at the first successful byte.
    pub fn first_byte_written(&mut self) {
        if self.crossed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(fence) = self.fence.as_ref() {
            fence.cross();
        }
    }

    /// Reports whether the first-byte boundary has crossed.
    #[must_use]
    pub fn has_started(&self) -> bool {
        self.crossed.load(Ordering::Acquire)
    }

    pub(crate) fn into_downstream_first_byte(
        self,
    ) -> crate::downstream_publication::DownstreamFirstByte {
        let crossed = Arc::clone(&self.crossed);
        let fence = self.fence;
        crate::downstream_publication::DownstreamFirstByte::new(Arc::new(move || {
            if crossed.swap(true, Ordering::AcqRel) {
                return;
            }
            if let Some(fence) = fence.as_ref() {
                fence.cross();
            }
        }))
    }
}

/// Ordered downstream response sink.
pub trait StreamResponseSink: Send {
    /// Publishes an ordered portion of a selected envelope with its first-byte token.
    /// All portions of one envelope share the same publication token.
    fn publish_envelope<'a>(
        &'a mut self,
        envelope: &'a [u8],
        publication: StreamResponseEnvelopePublication,
    ) -> BoxFuture<'a, Result<(), RuntimeError>>;

    /// Writes source bytes unchanged after configured fail-open recovery from
    /// malformed or over-limit envelope framing.
    fn publish_unprocessed<'a>(
        &'a mut self,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<(), RuntimeError>>;

    /// Publishes the retained checked HTTP trailer block.
    fn publish_trailers<'a>(
        &'a mut self,
        trailers: &'a [HeaderField],
    ) -> BoxFuture<'a, Result<(), RuntimeError>>;

    /// Completes downstream HTTP end-of-stream after envelopes and trailers.
    fn finish(&mut self) -> BoxFuture<'_, Result<(), RuntimeError>>;

    /// Applies profile-valid reset/termination to the committed response.
    fn terminate(
        &mut self,
        reason: StreamResponseRelayErrorKind,
    ) -> BoxFuture<'_, Result<(), RuntimeError>>;
}

/// Completion of upstream response-source consumption.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamResponseSourceCompletion {
    source_attempt: SourceAttemptId,
    sequence: u64,
    outcome: ForwardingSourceOutcome,
    integrity: ObservationIntegrity,
    last_sequence: Option<u64>,
    dropped_count: u64,
}

impl StreamResponseSourceCompletion {
    /// Returns the upstream source-attempt identity shared with the head.
    #[must_use]
    pub const fn source_attempt_id(self) -> SourceAttemptId {
        self.source_attempt
    }

    /// Returns this terminal record's response-attempt sequence.
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }
    /// Returns how upstream source consumption ended.
    #[must_use]
    pub const fn outcome(self) -> ForwardingSourceOutcome {
        self.outcome
    }
    /// Returns whether every source record reached the observer.
    #[must_use]
    pub const fn integrity(self) -> ObservationIntegrity {
        self.integrity
    }
    /// Returns the preceding message/trailer sequence, if any.
    #[must_use]
    pub const fn last_sequence(self) -> Option<u64> {
        self.last_sequence
    }
    /// Returns the bounded locally dropped observation count.
    #[must_use]
    pub const fn dropped_count(self) -> u64 {
        self.dropped_count
    }
}

/// Fate of the downstream response stream owned by this relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamResponseDeliveryOutcome {
    /// Every selected envelope, trailer block, and HTTP end was delivered.
    Delivered,
    /// The exchange owner cancelled delivery.
    Cancelled,
    /// Policy denied one complete logical server message.
    PolicyDenied,
    /// Framing, processing, termination, or downstream delivery failed.
    Failed,
}

/// Exactly-once downstream response-delivery terminal event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamResponseDeliveryCompletion {
    outcome: StreamResponseDeliveryOutcome,
    delivered_messages: u64,
    delivered_connect_end_stream: bool,
    delivered_trailers: bool,
}

impl StreamResponseDeliveryCompletion {
    /// Returns the terminal delivery outcome.
    #[must_use]
    pub const fn outcome(self) -> StreamResponseDeliveryOutcome {
        self.outcome
    }
    /// Returns the number of completely delivered data envelopes.
    #[must_use]
    pub const fn delivered_messages(self) -> u64 {
        self.delivered_messages
    }
    /// Reports whether a Connect end-stream envelope was delivered.
    #[must_use]
    pub const fn delivered_connect_end_stream(self) -> bool {
        self.delivered_connect_end_stream
    }
    /// Reports whether an HTTP trailer block was delivered.
    #[must_use]
    pub const fn delivered_trailers(self) -> bool {
        self.delivered_trailers
    }
}

/// Best-effort source/effective observation and exactly-once terminals.
pub trait StreamResponseObservation: Send {
    /// Tries to admit one complete source message or Connect end-stream fact.
    fn try_source_message(&mut self, message: StreamResponseMessage<'_>) -> ObservationDelivery;

    /// Tries to admit one checked source trailer block.
    fn try_source_trailers(&mut self, trailers: StreamResponseTrailers<'_>) -> ObservationDelivery;

    /// Selects effective-response payload coverage.
    fn effective_mode(&self) -> Option<StreamResponseEffectiveMode>;

    /// Tries to admit one final selected downstream envelope projection.
    fn try_effective_message(
        &mut self,
        message: StreamResponseEffectiveMessage<'_>,
    ) -> ObservationDelivery;

    /// Receives exactly one terminal for each effective envelope projection.
    fn view_complete(&mut self, completion: StreamResponseViewCompletion);

    /// Receives exactly one upstream source-completion record.
    fn source_complete(&mut self, completion: StreamResponseSourceCompletion);

    /// Receives exactly one downstream delivery-completion record.
    fn delivery_complete(&mut self, completion: StreamResponseDeliveryCompletion);
}

/// Sanitized response relay failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum StreamResponseRelayErrorKind {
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
    /// The sink violated the exact first-byte publication contract.
    PublicationContractViolation,
    /// Profile-valid termination failed.
    TerminationFailed,
    /// An internal blocking worker terminated unexpectedly.
    InternalFailure,
    /// The source returned invalid DATA/trailer ordering or sizes.
    InvalidSourceItem,
    /// Envelope flags are invalid for the selected response profile.
    InvalidEnvelopeFlags,
    /// The encoded envelope body exceeds its configured ceiling.
    EncodedMessageTooLarge,
    /// The HTTP body ended with an incomplete envelope.
    IncompleteEnvelope,
    /// A compressed bit conflicts with the selected response coding.
    MessageCodingMismatch,
    /// A gzip message was malformed.
    MalformedCompressedMessage,
    /// A Connect `EndStreamResponse` body was structurally invalid.
    MalformedEndStream,
    /// Decoded content exceeded its configured ceiling.
    DecodedMessageTooLarge,
    /// The active decision deadline elapsed.
    DecisionDeadlineExceeded,
    /// The hook failed without a usable decision.
    HookFailed,
    /// The hook returned content outside its grant or basis revision.
    InvalidDecision,
    /// Policy denied one logical server message.
    Denied,
    /// DATA or another end-stream envelope followed Connect end-stream.
    DataAfterConnectEndStream,
    /// More than one HTTP trailer block was received or DATA followed trailers.
    InvalidTrailerOrder,
    /// Trailer fields exceeded configured count or bytes.
    TrailersTooLarge,
}

/// Response relay failure plus the current unit's publication state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamResponseRelayError {
    kind: StreamResponseRelayErrorKind,
    current_message_published: bool,
}

impl StreamResponseRelayError {
    /// Returns the sanitized failure category.
    #[must_use]
    pub const fn kind(self) -> StreamResponseRelayErrorKind {
        self.kind
    }

    /// Reports whether the first byte of the failing selected envelope crossed.
    #[must_use]
    pub const fn current_message_published(self) -> bool {
        self.current_message_published
    }

    /// Reports that the HTTP response head predated this relay and is committed.
    #[must_use]
    pub const fn response_head_committed(self) -> bool {
        true
    }
}

impl fmt::Display for StreamResponseRelayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "response stream relay failed: {:?}", self.kind)
    }
}

impl std::error::Error for StreamResponseRelayError {}

/// Successful response relay summary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamResponseRelayReport {
    message_count: u64,
    connect_end_stream: bool,
    trailers: bool,
}

impl StreamResponseRelayReport {
    /// Returns the number of delivered data envelopes.
    #[must_use]
    pub const fn delivered_messages(self) -> u64 {
        self.message_count
    }
    /// Reports whether Connect end-stream was delivered.
    #[must_use]
    pub const fn delivered_connect_end_stream(self) -> bool {
        self.connect_end_stream
    }
    /// Reports whether response trailers were delivered.
    #[must_use]
    pub const fn delivered_trailers(self) -> bool {
        self.trailers
    }
}

/// Request-owned selection and policy for one server Connect/gRPC response.
///
/// The Runtime derives message coding from the checked upstream response head
/// only after forwarding succeeds. Product code selects the generic framing
/// profile and supplies the hook; no application payload semantics enter this
/// attachment.
///
/// An observer supplied to this active attachment follows this processor chain.
/// Once a response matches, setup rejection or abandonment reports a negative
/// source completion. This includes `Continue` fallback: the active chain's
/// source outcome is `PolicyCancelled` even though ordinary forwarding continues.
/// This source outcome does not report downstream delivery failure. To observe
/// the continuing response independently, supply the corresponding passive
/// observation attachment in [`crate::ForwardingResponseProcessing`].
pub struct StreamResponseProcessing {
    profile: StreamFramingProfile,
    limits: StreamResponseLimits,
    binding: StreamResponseBinding,
    hook: Arc<dyn StreamResponseHook>,
    admission: StreamResponseAdmission,
    observation: Option<Box<dyn StreamResponseObservation>>,
}

/// Passive-only observation of one typed Connect/gRPC server response.
///
/// This capability never retains forwarding for a decision and cannot deny,
/// replace, or terminate traffic. Framing and observer failures only gap the
/// detached semantic view.
pub struct StreamResponseObservationProcessing {
    profile: StreamFramingProfile,
    limits: StreamResponseLimits,
    admission: Arc<dyn crate::PassiveObservationAdmission>,
    observation: Option<Box<dyn StreamResponseObservation>>,
    source_attempt: Option<SourceAttemptId>,
}

impl StreamResponseObservationProcessing {
    /// Binds one exact response framing profile and independent drop-only
    /// observer admission pool.
    #[must_use]
    pub fn new(
        profile: StreamFramingProfile,
        limits: StreamResponseLimits,
        admission: Arc<dyn crate::PassiveObservationAdmission>,
        observation: Box<dyn StreamResponseObservation>,
    ) -> Self {
        Self {
            profile,
            limits,
            admission,
            observation: Some(observation),
            source_attempt: None,
        }
    }

    pub(crate) const fn profile(&self) -> StreamFramingProfile {
        self.profile
    }

    pub(crate) fn bind_source(mut self, source_attempt: SourceAttemptId) -> Self {
        self.source_attempt = Some(source_attempt);
        self
    }

    pub(crate) fn attach(
        mut self,
        headers: &[HeaderField],
        source_attempt: SourceAttemptId,
        sequence: StreamResponseSequence,
        cancellation: ForwardingCancellation,
    ) -> StreamResponsePassiveTap {
        let framing = StreamResponseFraming::from_headers(self.profile, headers);
        let permit = self.admission.try_acquire_slot();
        let accounting = self.admission.byte_accounting();
        let admitted = permit.is_some();
        let (items, receiver) = mpsc::channel(self.limits.passive_queue_capacity());
        let (source, source_receiver) = watch::channel(None);
        let (delivery, delivery_receiver) = watch::channel(None);
        let dropped = Arc::new(AtomicU64::new(0));
        drop(tokio::spawn(run_passive_stream_response_observation(
            framing,
            self.limits,
            source_attempt,
            sequence,
            self.observation
                .take()
                .expect("one stream observer attachment"),
            permit,
            Arc::clone(&accounting),
            receiver,
            source_receiver,
            delivery_receiver,
            Arc::clone(&dropped),
            cancellation.clone(),
        )));
        StreamResponsePassiveTap {
            items: admitted.then_some(items),
            accounting,
            limits: self.limits,
            trailers_queued: false,
            source,
            delivery,
            dropped,
            cancellation,
            source_completed: false,
            delivery_completed: false,
        }
    }

    fn into_active_observation(mut self) -> Box<dyn StreamResponseObservation> {
        // Active normalization already owns its charged buffers; these callbacks
        // borrow them. The observer transport charges any copies it retains.
        let permit = self.admission.try_acquire_slot();
        let observation: Box<dyn StreamResponseObservation> =
            Box::new(AdmittedStreamResponseObservation {
                observation: self
                    .observation
                    .take()
                    .expect("one stream observer attachment"),
                permit,
            });
        match self.source_attempt {
            Some(source_attempt) => Box::new(StreamSourceCompletionOwner::new(
                observation,
                source_attempt,
            )),
            None => observation,
        }
    }
}

impl Drop for StreamResponseObservationProcessing {
    fn drop(&mut self) {
        if let (Some(observation), Some(source_attempt)) =
            (self.observation.take(), self.source_attempt)
        {
            drop(StreamSourceCompletionOwner::new(
                observation,
                source_attempt,
            ));
        }
    }
}

struct StreamSourceCompletionOwner {
    observation: Box<dyn StreamResponseObservation>,
    source_attempt: SourceAttemptId,
    last_sequence: Option<u64>,
    dropped_count: u64,
    completed: bool,
}

impl StreamSourceCompletionOwner {
    fn new(
        observation: Box<dyn StreamResponseObservation>,
        source_attempt: SourceAttemptId,
    ) -> Self {
        Self {
            observation,
            source_attempt,
            last_sequence: None,
            dropped_count: 0,
            completed: false,
        }
    }

    fn note(&mut self, delivery: ObservationDelivery) -> ObservationDelivery {
        if delivery == ObservationDelivery::Dropped {
            self.dropped_count = self
                .dropped_count
                .saturating_add(1)
                .min(MAX_OBSERVATION_DROPPED_COUNT);
        }
        delivery
    }
}

impl Drop for StreamSourceCompletionOwner {
    fn drop(&mut self) {
        if !self.completed {
            self.source_complete(StreamResponseSourceCompletion {
                source_attempt: self.source_attempt,
                sequence: self
                    .last_sequence
                    .map_or(1, |sequence| sequence.saturating_add(1)),
                outcome: ForwardingSourceOutcome::PolicyCancelled,
                integrity: if self.dropped_count == 0 {
                    ObservationIntegrity::Complete
                } else {
                    ObservationIntegrity::Gap
                },
                last_sequence: self.last_sequence,
                dropped_count: self.dropped_count,
            });
        }
    }
}

impl StreamResponseObservation for StreamSourceCompletionOwner {
    fn try_source_message(&mut self, message: StreamResponseMessage<'_>) -> ObservationDelivery {
        self.last_sequence = Some(message.sequence());
        let delivery = self.observation.try_source_message(message);
        self.note(delivery)
    }

    fn try_source_trailers(&mut self, trailers: StreamResponseTrailers<'_>) -> ObservationDelivery {
        self.last_sequence = Some(trailers.sequence());
        let delivery = self.observation.try_source_trailers(trailers);
        self.note(delivery)
    }

    fn effective_mode(&self) -> Option<StreamResponseEffectiveMode> {
        self.observation.effective_mode()
    }

    fn try_effective_message(
        &mut self,
        message: StreamResponseEffectiveMessage<'_>,
    ) -> ObservationDelivery {
        self.observation.try_effective_message(message)
    }

    fn view_complete(&mut self, completion: StreamResponseViewCompletion) {
        self.observation.view_complete(completion);
    }

    fn source_complete(&mut self, completion: StreamResponseSourceCompletion) {
        if !self.completed {
            self.completed = true;
            self.observation.source_complete(completion);
        }
    }

    fn delivery_complete(&mut self, completion: StreamResponseDeliveryCompletion) {
        self.observation.delivery_complete(completion);
    }
}

struct AdmittedStreamResponseObservation {
    observation: Box<dyn StreamResponseObservation>,
    permit: Option<Box<dyn Send>>,
}

impl StreamResponseObservation for AdmittedStreamResponseObservation {
    fn try_source_message(&mut self, message: StreamResponseMessage<'_>) -> ObservationDelivery {
        if self.permit.is_some() {
            self.observation.try_source_message(message)
        } else {
            ObservationDelivery::Dropped
        }
    }

    fn try_source_trailers(&mut self, trailers: StreamResponseTrailers<'_>) -> ObservationDelivery {
        if self.permit.is_some() {
            self.observation.try_source_trailers(trailers)
        } else {
            ObservationDelivery::Dropped
        }
    }

    fn effective_mode(&self) -> Option<StreamResponseEffectiveMode> {
        self.observation.effective_mode()
    }

    fn try_effective_message(
        &mut self,
        message: StreamResponseEffectiveMessage<'_>,
    ) -> ObservationDelivery {
        if self.permit.is_some() {
            self.observation.try_effective_message(message)
        } else {
            ObservationDelivery::Dropped
        }
    }

    fn view_complete(&mut self, completion: StreamResponseViewCompletion) {
        self.observation.view_complete(completion);
    }

    fn source_complete(&mut self, completion: StreamResponseSourceCompletion) {
        self.observation.source_complete(completion);
    }

    fn delivery_complete(&mut self, completion: StreamResponseDeliveryCompletion) {
        self.observation.delivery_complete(completion);
    }
}

struct FanoutStreamResponseObservation {
    first: Box<dyn StreamResponseObservation>,
    second: Box<dyn StreamResponseObservation>,
    first_source_drops: u64,
    second_source_drops: u64,
    first_effective_drop: Option<u64>,
    second_effective_drop: Option<u64>,
}

impl FanoutStreamResponseObservation {
    fn new(
        first: Box<dyn StreamResponseObservation>,
        second: Box<dyn StreamResponseObservation>,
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

impl StreamResponseObservation for FanoutStreamResponseObservation {
    fn try_source_message(&mut self, message: StreamResponseMessage<'_>) -> ObservationDelivery {
        let duplicate = duplicate_stream_response_message(&message);
        if self.first.try_source_message(message) == ObservationDelivery::Dropped {
            self.first_source_drops = self.first_source_drops.saturating_add(1);
        }
        if self.second.try_source_message(duplicate) == ObservationDelivery::Dropped {
            self.second_source_drops = self.second_source_drops.saturating_add(1);
        }
        ObservationDelivery::Accepted
    }

    fn try_source_trailers(&mut self, trailers: StreamResponseTrailers<'_>) -> ObservationDelivery {
        let duplicate = StreamResponseTrailers {
            source_attempt: trailers.source_attempt,
            sequence: trailers.sequence,
            fields: trailers.fields,
        };
        if self.first.try_source_trailers(trailers) == ObservationDelivery::Dropped {
            self.first_source_drops = self.first_source_drops.saturating_add(1);
        }
        if self.second.try_source_trailers(duplicate) == ObservationDelivery::Dropped {
            self.second_source_drops = self.second_source_drops.saturating_add(1);
        }
        ObservationDelivery::Accepted
    }

    fn effective_mode(&self) -> Option<StreamResponseEffectiveMode> {
        match (self.first.effective_mode(), self.second.effective_mode()) {
            (Some(StreamResponseEffectiveMode::Content), _)
            | (_, Some(StreamResponseEffectiveMode::Content)) => {
                Some(StreamResponseEffectiveMode::Content)
            }
            (Some(StreamResponseEffectiveMode::MetadataOnly), _)
            | (_, Some(StreamResponseEffectiveMode::MetadataOnly)) => {
                Some(StreamResponseEffectiveMode::MetadataOnly)
            }
            (None, None) => None,
        }
    }

    fn try_effective_message(
        &mut self,
        message: StreamResponseEffectiveMessage<'_>,
    ) -> ObservationDelivery {
        let first_mode = self.first.effective_mode();
        let second_mode = self.second.effective_mode();
        let source_sequence = message.source_sequence;
        if first_mode.is_some()
            && self
                .first
                .try_effective_message(project_stream_effective(&message, first_mode))
                == ObservationDelivery::Dropped
        {
            self.first_effective_drop = Some(source_sequence);
        }
        if second_mode.is_some()
            && self
                .second
                .try_effective_message(project_stream_effective(&message, second_mode))
                == ObservationDelivery::Dropped
        {
            self.second_effective_drop = Some(source_sequence);
        }
        ObservationDelivery::Accepted
    }

    fn view_complete(&mut self, completion: StreamResponseViewCompletion) {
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

    fn source_complete(&mut self, completion: StreamResponseSourceCompletion) {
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

    fn delivery_complete(&mut self, completion: StreamResponseDeliveryCompletion) {
        self.first.delivery_complete(completion);
        self.second.delivery_complete(completion);
    }
}

fn duplicate_stream_response_message<'a>(
    message: &StreamResponseMessage<'a>,
) -> StreamResponseMessage<'a> {
    StreamResponseMessage {
        source_attempt: message.source_attempt,
        framing: message.framing,
        kind: message.kind,
        compressed_on_wire: message.compressed_on_wire,
        sequence: message.sequence,
        revision: message.revision,
        payload: message.payload,
        end_stream: message.end_stream,
    }
}

fn project_stream_effective<'a>(
    message: &StreamResponseEffectiveMessage<'a>,
    mode: Option<StreamResponseEffectiveMode>,
) -> StreamResponseEffectiveMessage<'a> {
    StreamResponseEffectiveMessage {
        framing: message.framing,
        kind: message.kind,
        source_sequence: message.source_sequence,
        sequence: message.sequence,
        revision: message.revision,
        compressed_on_wire: message.compressed_on_wire,
        payload: (mode == Some(StreamResponseEffectiveMode::Content))
            .then_some(message.payload)
            .flatten(),
        end_stream: message.end_stream,
    }
}

enum PassiveStreamResponseItem {
    Data {
        bytes: Arc<Zeroizing<Vec<u8>>>,
        publication: crate::response_observation::PassiveResponsePublication,
    },
    Trailers(Vec<HeaderField>),
}

struct PassiveStreamResponseContribution {
    remaining: usize,
    publication: crate::response_observation::PassiveResponsePublication,
}

pub(crate) struct StreamResponsePassiveTap {
    items: Option<mpsc::Sender<(PassiveStreamResponseItem, StorageCharge)>>,
    accounting: Arc<dyn crate::BodyStorageAccounting>,
    limits: StreamResponseLimits,
    trailers_queued: bool,
    source: watch::Sender<Option<ForwardingSourceOutcome>>,
    delivery: watch::Sender<Option<StreamResponseDeliveryOutcome>>,
    dropped: Arc<AtomicU64>,
    cancellation: ForwardingCancellation,
    source_completed: bool,
    delivery_completed: bool,
}

impl StreamResponsePassiveTap {
    /// Returns the response scope this tap's observer follows.
    ///
    /// The pump that feeds the tap takes its own scope from here, so the
    /// observer, the pump, and downstream abandonment share one token.
    pub(crate) const fn cancellation(&self) -> &ForwardingCancellation {
        &self.cancellation
    }

    pub(crate) fn try_data(
        &mut self,
        bytes: Arc<Zeroizing<Vec<u8>>>,
        publication: crate::response_observation::PassiveResponsePublication,
    ) {
        self.try_item(PassiveStreamResponseItem::Data { bytes, publication });
    }

    pub(crate) fn try_trailers(&mut self, trailers: Vec<HeaderField>) {
        self.try_item(PassiveStreamResponseItem::Trailers(trailers));
    }

    fn try_item(&mut self, item: PassiveStreamResponseItem) {
        let Some(items) = self.items.as_ref() else {
            return;
        };
        let is_trailers = matches!(&item, PassiveStreamResponseItem::Trailers(_));
        let within_bounds = !self.trailers_queued
            && match &item {
                PassiveStreamResponseItem::Data { bytes, .. } => {
                    bytes.len() <= self.limits.max_source_chunk_bytes()
                }
                PassiveStreamResponseItem::Trailers(fields) => {
                    validate_trailers(fields, self.limits).is_ok()
                }
            };
        let retained = match &item {
            PassiveStreamResponseItem::Data { bytes, .. } => bytes.capacity(),
            // Header fields have independent count/byte ceilings; reserve the
            // semantic trailer ceiling while the queue owns their copy.
            PassiveStreamResponseItem::Trailers(_) => self.limits.max_trailer_bytes(),
        };
        let charge = StorageCharge::new(Arc::clone(&self.accounting), retained);
        if !within_bounds || !charge.is_ok_and(|charge| items.try_send((item, charge)).is_ok()) {
            increment_passive_stream_drop(&self.dropped);
            self.items.take();
        } else {
            self.trailers_queued = is_trailers;
        }
    }

    pub(crate) fn source_complete(&mut self, outcome: ForwardingSourceOutcome) {
        if self.source_completed {
            return;
        }
        self.source_completed = true;
        self.items.take();
        self.source.send_replace(Some(outcome));
    }

    pub(crate) fn delivery_complete(&mut self, outcome: StreamResponseDeliveryOutcome) {
        if self.delivery_completed {
            return;
        }
        self.delivery_completed = true;
        self.delivery.send_replace(Some(outcome));
    }
}

impl Drop for StreamResponsePassiveTap {
    fn drop(&mut self) {
        self.source_complete(ForwardingSourceOutcome::PolicyCancelled);
        self.delivery_complete(StreamResponseDeliveryOutcome::Cancelled);
    }
}

impl StreamResponseProcessing {
    /// Pins a server-message response processor to one forwarding exchange.
    #[must_use]
    pub fn new(
        profile: StreamFramingProfile,
        limits: StreamResponseLimits,
        binding: StreamResponseBinding,
        hook: Arc<dyn StreamResponseHook>,
        admission: StreamResponseAdmission,
        observation: Option<Box<dyn StreamResponseObservation>>,
    ) -> Self {
        Self {
            profile,
            limits,
            binding,
            hook,
            admission,
            observation,
        }
    }

    pub(crate) const fn profile(&self) -> StreamFramingProfile {
        self.profile
    }

    pub(crate) fn capacity_failure_action(&self) -> StreamResponseFailureAction {
        self.binding
            .failure_action(StreamResponseRelayErrorKind::AtCapacity)
    }

    pub(crate) const fn on_failure(&self) -> StreamResponseFailureAction {
        self.binding.on_failure()
    }

    pub(crate) fn bind_source(mut self, source_attempt: SourceAttemptId) -> Self {
        self.observation = self.observation.take().map(|observation| {
            Box::new(StreamSourceCompletionOwner::new(
                observation,
                source_attempt,
            )) as Box<dyn StreamResponseObservation>
        });
        self
    }

    pub(crate) fn into_parts(
        self,
        headers: &[HeaderField],
        cancellation: ForwardingCancellation,
        source_attempt: SourceAttemptId,
    ) -> Result<StreamResponseProcessingParts, StreamResponseFramingError> {
        let framing = StreamResponseFraming::from_headers(self.profile, headers)?;
        let relay = StreamResponseRelay::new(
            framing,
            self.limits,
            self.binding,
            self.hook,
            cancellation,
            self.admission,
            source_attempt,
            StreamResponseSequence::after_head(0)
                .expect("a response head leaves stream sequence capacity"),
        );
        Ok(StreamResponseProcessingParts {
            relay,
            observation: self.observation,
        })
    }
}

pub(crate) struct StreamResponseProcessingParts {
    pub(crate) relay: StreamResponseRelay,
    pub(crate) observation: Option<Box<dyn StreamResponseObservation>>,
}

impl StreamResponseProcessingParts {
    pub(crate) fn attach_independent_observation(
        &mut self,
        processing: StreamResponseObservationProcessing,
    ) {
        let second = processing.into_active_observation();
        self.observation = Some(match self.observation.take() {
            Some(first) => Box::new(FanoutStreamResponseObservation::new(first, second)),
            None => second,
        });
    }
}

/// Cloneable attempt-local sequence allocator positioned after the head.
#[derive(Clone)]
pub struct StreamResponseSequence(Arc<AtomicU64>);

impl StreamResponseSequence {
    /// Creates an allocator immediately after the response-head sequence.
    ///
    /// # Errors
    ///
    /// Rejects exhausted sequence space.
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
    /// Rejects exhausted sequence space without wrapping.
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

/// Single-use generic server-response relay.
pub struct StreamResponseRelay {
    framing: StreamResponseFraming,
    limits: StreamResponseLimits,
    binding: StreamResponseBinding,
    hook: Arc<dyn StreamResponseHook>,
    cancellation: ForwardingCancellation,
    admission: StreamResponseAdmission,
    source_attempt: SourceAttemptId,
    sequence: StreamResponseSequence,
    permit: Option<OwnedSemaphorePermit>,
}

impl StreamResponseRelay {
    /// Binds checked framing, limits, processing, cancellation, and admission.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        framing: StreamResponseFraming,
        limits: StreamResponseLimits,
        binding: StreamResponseBinding,
        hook: Arc<dyn StreamResponseHook>,
        cancellation: ForwardingCancellation,
        admission: StreamResponseAdmission,
        source_attempt: SourceAttemptId,
        sequence: StreamResponseSequence,
    ) -> Self {
        Self {
            framing,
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

    pub(crate) fn try_admit(&mut self) -> Result<(), StreamResponseRelayErrorKind> {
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

    /// Relays one committed HTTP response with exact one-message backpressure.
    ///
    /// Source DATA is not polled while a complete envelope is being processed
    /// or delivered. Connect end-stream and HTTP trailers are validated and
    /// retained, but never sent to the active data-message hook.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for admission, source/framing, processing,
    /// cancellation, termination, or downstream-delivery failures.
    #[allow(clippy::too_many_lines)]
    pub async fn run<S, K>(
        mut self,
        source: &mut S,
        sink: &mut K,
        observation: Option<&mut dyn StreamResponseObservation>,
    ) -> Result<StreamResponseRelayReport, StreamResponseRelayError>
    where
        S: StreamResponseSource + ?Sized,
        K: StreamResponseSink + ?Sized,
    {
        let mut observation = OptionalObservation(observation);
        let effective_mode = observation.effective_mode();
        let mut state = RelayState::new(
            self.limits,
            self.source_attempt,
            self.sequence.clone(),
            effective_mode,
            self.admission.bytes.clone(),
        )?;
        let admission = self
            .permit
            .take()
            .map_or_else(|| self.admission.try_acquire(), Ok);
        let mut permit = admission.ok();
        let mut capacity_bypass_failed = false;
        let result = loop {
            let result = if permit.is_some() {
                self.drive(source, sink, &mut observation, &mut state).await
            } else {
                Err(FailedUnit::new(StreamResponseRelayErrorKind::AtCapacity))
            };
            if matches!(
                result,
                Err(FailedUnit {
                    kind: StreamResponseRelayErrorKind::AtCapacity,
                    published: false,
                    ..
                })
            ) && self.binding.on_capacity == crate::CapacityAction::Continue
            {
                match self.bypass_one(source, sink, &mut state).await {
                    Ok(true) => {
                        if permit.is_none() {
                            permit = self.admission.try_acquire().ok();
                        }
                        continue;
                    }
                    Ok(false) => break Ok(()),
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
            Ok(()) => {
                notify_source_complete(&mut observation, &state, ForwardingSourceOutcome::Complete);
                let finish = await_with_cancellation(&self.cancellation, sink.finish()).await;
                if !matches!(finish, Ok(Ok(()))) {
                    let kind = if self.cancellation.is_cancelled() {
                        StreamResponseRelayErrorKind::Cancelled
                    } else {
                        StreamResponseRelayErrorKind::SinkFailed
                    };
                    notify_delivery_complete(&mut observation, &state, kind);
                    let kind = terminate(sink, kind).await;
                    return Err(RelayState::error(kind, false));
                }
                let completion = StreamResponseDeliveryCompletion {
                    outcome: StreamResponseDeliveryOutcome::Delivered,
                    delivered_messages: state.delivered_messages,
                    delivered_connect_end_stream: state.delivered_connect_end_stream,
                    delivered_trailers: state.delivered_trailers,
                };
                observation.delivery_complete(completion);
                Ok(StreamResponseRelayReport {
                    message_count: state.delivered_messages,
                    connect_end_stream: state.delivered_connect_end_stream,
                    trailers: state.delivered_trailers,
                })
            }
            Err(FailedUnit {
                kind,
                published,
                allow_recovery,
            }) => {
                if !published
                    && !capacity_bypass_failed
                    && allow_recovery
                    && self.binding.failure_action(kind) == StreamResponseFailureAction::Continue
                    && matches!(
                        kind,
                        StreamResponseRelayErrorKind::AtCapacity
                            | StreamResponseRelayErrorKind::SourceFailed
                            | StreamResponseRelayErrorKind::InvalidSourceItem
                            | StreamResponseRelayErrorKind::InvalidEnvelopeFlags
                            | StreamResponseRelayErrorKind::EncodedMessageTooLarge
                            | StreamResponseRelayErrorKind::IncompleteEnvelope
                            | StreamResponseRelayErrorKind::MessageCodingMismatch
                            | StreamResponseRelayErrorKind::MalformedCompressedMessage
                            | StreamResponseRelayErrorKind::MalformedEndStream
                            | StreamResponseRelayErrorKind::DecodedMessageTooLarge
                            | StreamResponseRelayErrorKind::DataAfterConnectEndStream
                            | StreamResponseRelayErrorKind::InvalidTrailerOrder
                            | StreamResponseRelayErrorKind::TrailersTooLarge
                    )
                {
                    match self
                        .continue_unprocessed(source, sink, &mut state, kind)
                        .await
                    {
                        Ok(()) => {
                            notify_source_complete(
                                &mut observation,
                                &state,
                                ForwardingSourceOutcome::Complete,
                            );
                            let finish =
                                await_with_cancellation(&self.cancellation, sink.finish()).await;
                            if matches!(finish, Ok(Ok(()))) {
                                observation.delivery_complete(StreamResponseDeliveryCompletion {
                                    outcome: StreamResponseDeliveryOutcome::Delivered,
                                    delivered_messages: state.delivered_messages,
                                    delivered_connect_end_stream: state
                                        .delivered_connect_end_stream,
                                    delivered_trailers: state.delivered_trailers,
                                });
                                return Ok(StreamResponseRelayReport {
                                    message_count: state.delivered_messages,
                                    connect_end_stream: state.delivered_connect_end_stream,
                                    trailers: state.delivered_trailers,
                                });
                            }
                        }
                        Err((failed, published)) => {
                            notify_source_complete(
                                &mut observation,
                                &state,
                                if failed == StreamResponseRelayErrorKind::SourceFailed {
                                    ForwardingSourceOutcome::TransportFailure
                                } else {
                                    ForwardingSourceOutcome::PolicyCancelled
                                },
                            );
                            notify_delivery_complete(&mut observation, &state, failed);
                            let failed = terminate(sink, failed).await;
                            return Err(RelayState::error(failed, published));
                        }
                    }
                    let failed = if self.cancellation.is_cancelled() {
                        StreamResponseRelayErrorKind::Cancelled
                    } else {
                        StreamResponseRelayErrorKind::SinkFailed
                    };
                    notify_delivery_complete(&mut observation, &state, failed);
                    let failed = terminate(sink, failed).await;
                    return Err(RelayState::error(failed, false));
                }
                state.complete_effective(
                    &mut observation,
                    if published {
                        StreamResponseViewOutcome::DeliveryFailed
                    } else {
                        StreamResponseViewOutcome::NotPublished
                    },
                );
                let source_outcome = if state.source_eof {
                    ForwardingSourceOutcome::Complete
                } else {
                    match kind {
                        StreamResponseRelayErrorKind::EncodedMessageTooLarge
                        | StreamResponseRelayErrorKind::DecodedMessageTooLarge
                        | StreamResponseRelayErrorKind::TrailersTooLarge => {
                            ForwardingSourceOutcome::Truncated
                        }
                        StreamResponseRelayErrorKind::SourceFailed
                        | StreamResponseRelayErrorKind::InvalidSourceItem
                        | StreamResponseRelayErrorKind::InvalidEnvelopeFlags
                        | StreamResponseRelayErrorKind::IncompleteEnvelope
                        | StreamResponseRelayErrorKind::MessageCodingMismatch
                        | StreamResponseRelayErrorKind::MalformedCompressedMessage
                        | StreamResponseRelayErrorKind::MalformedEndStream
                        | StreamResponseRelayErrorKind::DataAfterConnectEndStream
                        | StreamResponseRelayErrorKind::InvalidTrailerOrder => {
                            ForwardingSourceOutcome::TransportFailure
                        }
                        _ => ForwardingSourceOutcome::PolicyCancelled,
                    }
                };
                notify_source_complete(&mut observation, &state, source_outcome);
                notify_delivery_complete(&mut observation, &state, kind);
                let kind = terminate(sink, kind).await;
                Err(RelayState::error(kind, published))
            }
        }
    }

    async fn continue_unprocessed<S, K>(
        &self,
        source: &mut S,
        sink: &mut K,
        state: &mut RelayState,
        initial: StreamResponseRelayErrorKind,
    ) -> Result<(), (StreamResponseRelayErrorKind, bool)>
    where
        S: StreamResponseSource + ?Sized,
        K: StreamResponseSink + ?Sized,
    {
        let mut published = false;
        let (buffer, failed_data) = state.take_unpublished_chunks();
        for retained in [&*buffer, &*failed_data] {
            for bytes in retained.chunks(8192) {
                await_with_cancellation(&self.cancellation, sink.publish_unprocessed(bytes))
                    .await
                    .map_err(|()| (StreamResponseRelayErrorKind::Cancelled, published))?
                    .map_err(|_| (StreamResponseRelayErrorKind::SinkFailed, published))?;
                published = true;
            }
        }
        drop(buffer);
        drop(failed_data);
        if let Some(fields) = state.failed_trailers.take() {
            await_with_cancellation(&self.cancellation, sink.publish_trailers(&fields))
                .await
                .map_err(|()| (StreamResponseRelayErrorKind::Cancelled, published))?
                .map_err(|_| (StreamResponseRelayErrorKind::SinkFailed, published))?;
            state.delivered_trailers = true;
        }
        if initial == StreamResponseRelayErrorKind::SourceFailed {
            return Err((StreamResponseRelayErrorKind::SourceFailed, published));
        }
        if state.source_eof {
            return Ok(());
        }
        loop {
            let item = await_with_cancellation(
                &self.cancellation,
                source.next_item(self.limits.max_source_chunk_bytes()),
            )
            .await
            .map_err(|()| (StreamResponseRelayErrorKind::Cancelled, published))?
            .map_err(|_| (StreamResponseRelayErrorKind::SourceFailed, published))?;
            match item {
                StreamResponseSourceItem::Data(data) if data.bytes.is_empty() => {}
                StreamResponseSourceItem::Data(data) => {
                    let bytes = data.into_bytes();
                    for portion in bytes.chunks(8192) {
                        await_with_cancellation(
                            &self.cancellation,
                            sink.publish_unprocessed(portion),
                        )
                        .await
                        .map_err(|()| (StreamResponseRelayErrorKind::Cancelled, published))?
                        .map_err(|_| (StreamResponseRelayErrorKind::SinkFailed, published))?;
                        published = true;
                    }
                }
                StreamResponseSourceItem::Trailers(fields) => {
                    await_with_cancellation(&self.cancellation, sink.publish_trailers(&fields))
                        .await
                        .map_err(|()| (StreamResponseRelayErrorKind::Cancelled, published))?
                        .map_err(|_| (StreamResponseRelayErrorKind::SinkFailed, published))?;
                    state.delivered_trailers = true;
                }
                StreamResponseSourceItem::End => {
                    state.source_eof = true;
                    return Ok(());
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn drive<S, K>(
        &self,
        source: &mut S,
        sink: &mut K,
        observation: &mut OptionalObservation<'_>,
        state: &mut RelayState,
    ) -> Result<(), FailedUnit>
    where
        S: StreamResponseSource + ?Sized,
        K: StreamResponseSink + ?Sized,
    {
        loop {
            while let Some(envelope) = state.next_envelope(self.limits).map_err(FailedUnit::new)? {
                if state.saw_connect_end_stream {
                    return Err(FailedUnit::new(
                        StreamResponseRelayErrorKind::DataAfterConnectEndStream,
                    ));
                }
                let classification = classify_envelope(&envelope, self.framing);
                let kind = match classification {
                    Ok(value) => value,
                    Err(error) => {
                        if self.binding.on_failure == StreamResponseFailureAction::Continue {
                            self.publish_unprocessed(sink, state, &envelope).await?;
                            continue;
                        }
                        return Err(FailedUnit::new(self.map_failure(error)));
                    }
                };
                let decoded = if kind == StreamResponseMessageKind::Data {
                    match decode_message(&envelope, self.framing, self.limits, &self.cancellation)
                        .await
                    {
                        Ok(value) => value,
                        Err(error)
                            if self.binding.failure_action(error)
                                == StreamResponseFailureAction::Continue =>
                        {
                            if error == StreamResponseRelayErrorKind::AtCapacity {
                                let mut validator = crate::stream_capacity::PayloadValidator::new(
                                    envelope.flags() == COMPRESSED_FLAG,
                                    self.limits.max_decoded_message_bytes(),
                                );
                                for chunk in envelope.payload().chunks(8192) {
                                    if !validator
                                        .feed_checked(chunk, || !self.cancellation.is_cancelled())
                                        .map_err(|error| {
                                            FailedUnit::capacity_validation(
                                                map_capacity_validation(error),
                                            )
                                        })?
                                    {
                                        return Err(FailedUnit::new(
                                            StreamResponseRelayErrorKind::Cancelled,
                                        ));
                                    }
                                }
                                validator.finish().map_err(|error| {
                                    FailedUnit::capacity_validation(map_capacity_validation(error))
                                })?;
                                let sequence =
                                    state.next_record_sequence().map_err(FailedUnit::new)?;
                                self.hook.capacity_skipped(
                                    Some(sequence),
                                    0,
                                    crate::BodyStorageChargeError::GlobalCapacityExceeded,
                                );
                            }
                            self.publish_unprocessed(sink, state, &envelope).await?;
                            continue;
                        }
                        Err(error) => return Err(FailedUnit::new(self.map_failure(error))),
                    }
                } else {
                    DecodedMessage::Borrowed(envelope.payload())
                };
                let end_stream = if kind == StreamResponseMessageKind::ConnectEndStream {
                    match parse_connect_end_stream(envelope.payload(), self.limits) {
                        Ok(value) => Some(value),
                        Err(_)
                            if self.binding.on_failure == StreamResponseFailureAction::Continue =>
                        {
                            // The envelope is still the Connect terminal even when its
                            // metadata cannot be checked: relay it unprocessed, count it
                            // only as the delivered terminal, and keep the post-terminal
                            // guard armed.
                            publish_envelope(&self.cancellation, sink, &envelope.wire, None)
                                .await?;
                            state.note_unobserved_source();
                            state.saw_connect_end_stream = true;
                            state.delivered_connect_end_stream = true;
                            continue;
                        }
                        Err(error) => return Err(FailedUnit::new(self.map_failure(error))),
                    }
                } else {
                    None
                };
                let sequence = state.next_record_sequence().map_err(FailedUnit::new)?;
                let message = envelope.message(
                    self.source_attempt,
                    self.framing,
                    kind,
                    sequence,
                    decoded.as_ref(),
                    end_stream
                        .as_ref()
                        .map(|parsed| parsed.view(envelope.payload())),
                );
                state.observe_source(observation, message);
                state.start_effective(sequence);

                let (selected, fence) = if kind == StreamResponseMessageKind::Data {
                    let decision = self
                        .decide(&envelope, decoded.as_ref(), sequence)
                        .await
                        .map_err(FailedUnit::new)?;
                    self.select_wire(&envelope, decision)
                        .map_err(FailedUnit::new)?
                } else {
                    (SelectedWire::Retained(&envelope.wire), None)
                };
                state.observe_effective(
                    observation,
                    self.framing,
                    kind,
                    sequence,
                    decoded.as_ref(),
                    &selected,
                    end_stream
                        .as_ref()
                        .map(|parsed| parsed.view(envelope.payload())),
                );
                let published = match &selected {
                    SelectedWire::ForwardReplacement(bytes) => {
                        publish_replacement(&self.cancellation, sink, bytes, fence.as_ref()).await
                    }
                    _ => {
                        publish_envelope(
                            &self.cancellation,
                            sink,
                            selected.as_ref(),
                            fence.as_ref(),
                        )
                        .await
                    }
                };
                match published {
                    Ok(()) => {
                        if let Some(fence) = fence.as_ref() {
                            fence.transfer_complete();
                        }
                        state.complete_effective(observation, StreamResponseViewOutcome::Delivered);
                        if kind == StreamResponseMessageKind::Data {
                            state.delivered_messages =
                                state.delivered_messages.checked_add(1).ok_or_else(|| {
                                    FailedUnit::new(
                                        StreamResponseRelayErrorKind::EncodedMessageTooLarge,
                                    )
                                })?;
                        } else {
                            state.saw_connect_end_stream = true;
                            state.delivered_connect_end_stream = true;
                        }
                    }
                    Err(failure) => {
                        if let Some(fence) = fence.as_ref() {
                            fence.transfer_failed();
                        }
                        return Err(failure);
                    }
                }
            }

            let item = if let Some(mut bytes) = state.failed_data.take() {
                StreamResponseSourceItem::Data(StreamResponseData::new(std::mem::take(&mut *bytes)))
            } else if let Some(fields) = state.failed_trailers.take() {
                StreamResponseSourceItem::Trailers(fields)
            } else {
                await_with_cancellation(
                    &self.cancellation,
                    source.next_item(self.limits.max_source_chunk_bytes()),
                )
                .await
                .map_err(|()| FailedUnit::new(StreamResponseRelayErrorKind::Cancelled))?
                .map_err(|_| FailedUnit::new(StreamResponseRelayErrorKind::SourceFailed))?
            };
            match item {
                StreamResponseSourceItem::Data(data)
                    if state.saw_trailers || state.saw_connect_end_stream =>
                {
                    state.retain_failed_data(data);
                    return Err(FailedUnit::new(if state.saw_trailers {
                        StreamResponseRelayErrorKind::InvalidTrailerOrder
                    } else {
                        StreamResponseRelayErrorKind::DataAfterConnectEndStream
                    }));
                }
                StreamResponseSourceItem::Data(data)
                    if data.bytes.len() > self.limits.max_source_chunk_bytes() =>
                {
                    state.retain_failed_data(data);
                    return Err(FailedUnit::new(
                        StreamResponseRelayErrorKind::InvalidSourceItem,
                    ));
                }
                StreamResponseSourceItem::Data(data) if data.bytes.is_empty() => {
                    state.empty_data().map_err(FailedUnit::new)?;
                }
                StreamResponseSourceItem::Data(data) => {
                    state.consecutive_empty_data = 0;
                    let Ok(_source_charge) =
                        StorageCharge::new(state.buffer.accounting(), data.bytes.capacity())
                    else {
                        // Preserve the bounded, already-read forwarding item for
                        // the continuation path when screening has no capacity.
                        state.retain_failed_data(data);
                        return Err(FailedUnit::new(StreamResponseRelayErrorKind::AtCapacity));
                    };
                    if let Err(kind) = state.append(&data.bytes) {
                        state.retain_failed_data(data);
                        return Err(FailedUnit::new(kind));
                    }
                    drop(data);
                }
                StreamResponseSourceItem::Trailers(fields) if state.saw_trailers => {
                    state.failed_trailers = Some(fields);
                    return Err(FailedUnit::new(
                        StreamResponseRelayErrorKind::InvalidTrailerOrder,
                    ));
                }
                StreamResponseSourceItem::Trailers(fields) if !state.buffer.is_empty() => {
                    state.failed_trailers = Some(fields);
                    return Err(FailedUnit::new(
                        StreamResponseRelayErrorKind::IncompleteEnvelope,
                    ));
                }
                StreamResponseSourceItem::Trailers(fields) => {
                    if let Err(kind) = validate_trailers(&fields, self.limits) {
                        state.failed_trailers = Some(fields);
                        return Err(FailedUnit::new(kind));
                    }
                    let sequence = state.next_record_sequence().map_err(FailedUnit::new)?;
                    state.observe_trailers(observation, sequence, &fields);
                    await_with_cancellation(&self.cancellation, sink.publish_trailers(&fields))
                        .await
                        .map_err(|()| FailedUnit::new(StreamResponseRelayErrorKind::Cancelled))?
                        .map_err(|_| FailedUnit::new(StreamResponseRelayErrorKind::SinkFailed))?;
                    state.saw_trailers = true;
                    state.delivered_trailers = true;
                }
                StreamResponseSourceItem::End if !state.buffer.is_empty() => {
                    state.source_eof = true;
                    return Err(FailedUnit::new(
                        StreamResponseRelayErrorKind::IncompleteEnvelope,
                    ));
                }
                StreamResponseSourceItem::End => {
                    state.source_eof = true;
                    return Ok(());
                }
            }
        }
    }

    // Keep the one-envelope publication/error boundary explicit in this linear flow.
    #[allow(clippy::too_many_lines)]
    async fn bypass_one<S: StreamResponseSource + ?Sized, K: StreamResponseSink + ?Sized>(
        &self,
        source: &mut S,
        sink: &mut K,
        state: &mut RelayState,
    ) -> Result<bool, FailedUnit> {
        let mut offsets = CapacityOffsets::default();
        let mut header = [0_u8; ENVELOPE_BYTES];
        let mut filled = 0;
        while filled < header.len() {
            let n = self
                .capacity_read(source, state, &mut offsets, &mut header[filled..])
                .await?;
            if n == 0 {
                if filled == 0 {
                    if let Some(fields) = state.failed_trailers.take() {
                        if state.saw_trailers {
                            return Err(FailedUnit::new(
                                StreamResponseRelayErrorKind::InvalidTrailerOrder,
                            ));
                        }
                        validate_trailers(&fields, self.limits).map_err(FailedUnit::new)?;
                        await_with_cancellation(&self.cancellation, sink.publish_trailers(&fields))
                            .await
                            .map_err(|()| FailedUnit::new(StreamResponseRelayErrorKind::Cancelled))?
                            .map_err(|_| {
                                FailedUnit::new(StreamResponseRelayErrorKind::SinkFailed)
                            })?;
                        state.saw_trailers = true;
                        state.delivered_trailers = true;
                    }
                    return Ok(!state.source_eof);
                }
                return Err(FailedUnit::new(
                    StreamResponseRelayErrorKind::IncompleteEnvelope,
                ));
            }
            filled += n;
        }
        if state.saw_trailers || state.saw_connect_end_stream {
            return Err(FailedUnit::new(if state.saw_trailers {
                StreamResponseRelayErrorKind::InvalidTrailerOrder
            } else {
                StreamResponseRelayErrorKind::DataAfterConnectEndStream
            }));
        }
        // Connect terminal metadata stays opaque in the bounded forwarding lane.
        // Validate envelope/order, report a gap, and never claim parsed metadata.
        let terminal = self.framing.profile == StreamFramingProfile::Connect
            && header[0] == CONNECT_END_STREAM_FLAG;
        let compressed = header[0] == COMPRESSED_FLAG;
        if !(header[0] == 0 || compressed || terminal) {
            return Err(FailedUnit::new(
                StreamResponseRelayErrorKind::InvalidEnvelopeFlags,
            ));
        }
        if compressed && self.framing.encoding == StreamMessageEncoding::Identity {
            return Err(FailedUnit::new(
                StreamResponseRelayErrorKind::MessageCodingMismatch,
            ));
        }
        let length = u32::from_be_bytes(header[1..].try_into().expect("four byte length")) as usize;
        if length > self.limits.max_encoded_message_bytes() {
            return Err(FailedUnit::new(
                StreamResponseRelayErrorKind::EncodedMessageTooLarge,
            ));
        }
        let mut validator = crate::stream_capacity::PayloadValidator::new(
            compressed,
            self.limits.max_decoded_message_bytes(),
        );
        let mut published = false;
        let result = async {
            await_with_cancellation(&self.cancellation, sink.publish_unprocessed(&header))
                .await
                .map_err(|()| StreamResponseRelayErrorKind::Cancelled)?
                .map_err(|_| StreamResponseRelayErrorKind::SinkFailed)?;
            published = true;
            let mut remaining = length;
            let mut scratch = Zeroizing::new([0_u8; 8192]);
            while remaining != 0 {
                let requested = remaining.min(scratch.len());
                let n = self
                    .capacity_read(source, state, &mut offsets, &mut scratch[..requested])
                    .await
                    .map_err(|error| error.kind)?;
                if n == 0 {
                    return Err(StreamResponseRelayErrorKind::IncompleteEnvelope);
                }
                if !validator
                    .feed_checked(&scratch[..n], || !self.cancellation.is_cancelled())
                    .map_err(map_capacity_validation)?
                {
                    return Err(StreamResponseRelayErrorKind::Cancelled);
                }
                await_with_cancellation(
                    &self.cancellation,
                    sink.publish_unprocessed(&scratch[..n]),
                )
                .await
                .map_err(|()| StreamResponseRelayErrorKind::Cancelled)?
                .map_err(|_| StreamResponseRelayErrorKind::SinkFailed)?;
                remaining -= n;
            }
            validator.finish().map_err(map_capacity_validation)?;
            Ok(())
        }
        .await;
        result.map_err(|kind| FailedUnit {
            kind,
            published,
            allow_recovery: false,
        })?;
        if offsets.buffer != 0 {
            state.buffer.discard_prefix(offsets.buffer);
        }
        if offsets.data != 0
            && let Some(bytes) = state.failed_data.as_mut()
        {
            bytes.drain(..offsets.data);
        }
        let sequence = state.next_record_sequence().map_err(FailedUnit::new)?;
        self.hook.capacity_skipped(
            Some(sequence),
            0,
            crate::BodyStorageChargeError::GlobalCapacityExceeded,
        );
        state.note_unobserved_source();
        if terminal {
            state.saw_connect_end_stream = true;
            state.delivered_connect_end_stream = true;
        } else {
            state.delivered_messages =
                state.delivered_messages.checked_add(1).ok_or_else(|| {
                    FailedUnit::new(StreamResponseRelayErrorKind::EncodedMessageTooLarge)
                })?;
        }
        Ok(true)
    }

    async fn capacity_read<S: StreamResponseSource + ?Sized>(
        &self,
        source: &mut S,
        state: &mut RelayState,
        offsets: &mut CapacityOffsets,
        output: &mut [u8],
    ) -> Result<usize, FailedUnit> {
        loop {
            if !state.buffer.is_empty() {
                let n = output.len().min(state.buffer.len() - offsets.buffer);
                output[..n].copy_from_slice(&state.buffer[offsets.buffer..offsets.buffer + n]);
                offsets.buffer += n;
                if offsets.buffer == state.buffer.len() {
                    state.release_buffer();
                    offsets.buffer = 0;
                }
                return Ok(n);
            }
            if let Some(bytes) = state.failed_data.as_mut() {
                let n = output.len().min(bytes.len() - offsets.data);
                output[..n].copy_from_slice(&bytes[offsets.data..offsets.data + n]);
                offsets.data += n;
                if offsets.data == bytes.len() {
                    state.failed_data = None;
                    offsets.data = 0;
                }
                if n != 0 {
                    return Ok(n);
                }
            }
            if state.failed_trailers.is_some() || state.source_eof {
                return Ok(0);
            }
            let item = await_with_cancellation(
                &self.cancellation,
                source.next_item(self.limits.max_source_chunk_bytes()),
            )
            .await
            .map_err(|()| FailedUnit::new(StreamResponseRelayErrorKind::Cancelled))?
            .map_err(|_| FailedUnit::new(StreamResponseRelayErrorKind::SourceFailed))?;
            match item {
                StreamResponseSourceItem::Data(data)
                    if data.bytes.len() > self.limits.max_source_chunk_bytes() =>
                {
                    return Err(FailedUnit::new(
                        StreamResponseRelayErrorKind::InvalidSourceItem,
                    ));
                }
                StreamResponseSourceItem::Data(data) if data.bytes.is_empty() => {
                    state.empty_data().map_err(FailedUnit::new)?;
                }
                StreamResponseSourceItem::Data(data) => {
                    state.consecutive_empty_data = 0;
                    state.retain_failed_data(data);
                }
                StreamResponseSourceItem::Trailers(fields) => state.failed_trailers = Some(fields),
                StreamResponseSourceItem::End => state.source_eof = true,
            }
        }
    }

    async fn publish_unprocessed<K: StreamResponseSink + ?Sized>(
        &self,
        sink: &mut K,
        state: &mut RelayState,
        envelope: &Envelope,
    ) -> Result<(), FailedUnit> {
        publish_envelope(&self.cancellation, sink, &envelope.wire, None).await?;
        state.delivered_messages = state
            .delivered_messages
            .checked_add(1)
            .ok_or_else(|| FailedUnit::new(StreamResponseRelayErrorKind::EncodedMessageTooLarge))?;
        state.note_unobserved_source();
        Ok(())
    }

    async fn decide(
        &self,
        envelope: &Envelope,
        payload: &[u8],
        sequence: u64,
    ) -> Result<StreamResponseDecision, StreamResponseRelayErrorKind> {
        let invocation_cancellation = ForwardingCancellation::new();
        let control = StreamResponseMessageControl {
            max_replacement_bytes: self.binding.max_replacement_bytes,
            max_decoded_message_bytes: self.limits.max_decoded_message_bytes(),
            accounting: self.admission.bytes.clone(),
            budget: self.binding.decision_budget,
            cancellation: &invocation_cancellation,
        };
        let message = envelope.message(
            self.source_attempt,
            self.framing,
            StreamResponseMessageKind::Data,
            sequence,
            payload,
            None,
        );
        let hook = self.hook.process(control, message);
        tokio::pin!(hook);
        // Declared after the hook future so cancellation precedes its drop.
        let _invocation = crate::cancellation::CancelOnDrop::new(invocation_cancellation.clone());
        let decision = tokio::select! {
            biased;
            () = self.cancellation.cancelled() => {
                invocation_cancellation.cancel();
                return Err(StreamResponseRelayErrorKind::Cancelled);
            }
            () = tokio::time::sleep(self.binding.decision_budget) => {
                invocation_cancellation.cancel();
                self.hook.decision_timed_out();
                return self.failure_decision(StreamResponseRelayErrorKind::DecisionDeadlineExceeded);
            }
            decision = &mut hook => decision,
        };
        invocation_cancellation.cancel();
        match decision {
            StreamResponseDecision::Error(StreamResponseHookFailure::PublicationCapacity(
                reason,
            )) => self.failure_decision(StreamResponseRelayErrorKind::PublicationCapacity(reason)),
            StreamResponseDecision::Error(StreamResponseHookFailure::ScreeningCapacity(reason)) => {
                if self.binding.on_capacity == crate::CapacityAction::Continue
                    && reason != crate::BodyStorageChargeError::Unavailable
                {
                    self.hook.capacity_skipped(Some(sequence), 0, reason);
                }
                self.failure_decision(match reason {
                    crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded => {
                        StreamResponseRelayErrorKind::QuotaSubjectAtCapacity
                    }
                    crate::BodyStorageChargeError::RequestCapacityExceeded => {
                        StreamResponseRelayErrorKind::RequestAtCapacity
                    }
                    crate::BodyStorageChargeError::GlobalCapacityExceeded => {
                        StreamResponseRelayErrorKind::AtCapacity
                    }
                    crate::BodyStorageChargeError::Unavailable => {
                        StreamResponseRelayErrorKind::HookFailed
                    }
                })
            }
            StreamResponseDecision::Error(_) => {
                self.failure_decision(StreamResponseRelayErrorKind::HookFailed)
            }
            decision => Ok(decision),
        }
    }

    fn failure_decision(
        &self,
        kind: StreamResponseRelayErrorKind,
    ) -> Result<StreamResponseDecision, StreamResponseRelayErrorKind> {
        match self.binding.failure_action(kind) {
            StreamResponseFailureAction::Continue => Ok(StreamResponseDecision::Continue(
                StreamResponseContinuation::new(StreamResponseContent::Retain, None),
            )),
            StreamResponseFailureAction::Deny => Err(StreamResponseRelayErrorKind::Denied),
            StreamResponseFailureAction::Error => Err(kind),
        }
    }

    fn map_failure(&self, kind: StreamResponseRelayErrorKind) -> StreamResponseRelayErrorKind {
        match self.binding.failure_action(kind) {
            StreamResponseFailureAction::Deny => StreamResponseRelayErrorKind::Denied,
            StreamResponseFailureAction::Continue | StreamResponseFailureAction::Error => kind,
        }
    }

    fn select_wire<'a>(
        &self,
        envelope: &'a Envelope,
        decision: StreamResponseDecision,
    ) -> Result<(SelectedWire<'a>, Option<SharedPublicationFence>), StreamResponseRelayErrorKind>
    {
        match decision {
            StreamResponseDecision::Continue(publication) => {
                let (content, fence) = publication.into_parts();
                match content {
                    StreamResponseContent::Retain => {
                        Ok((SelectedWire::Retained(&envelope.wire), fence))
                    }
                    StreamResponseContent::Replace(replacement) => {
                        if crate::stream_request_relay::validate_message_replacement(
                            self.binding.max_replacement_bytes,
                            self.limits.max_decoded_message_bytes(),
                            replacement.basis_revision,
                            replacement.bytes.len(),
                        )
                        .is_err()
                        {
                            return self.invalid_replacement(envelope, fence);
                        }
                        let length = u32::try_from(replacement.bytes.len())
                            .map_err(|_| StreamResponseRelayErrorKind::InvalidDecision)?;
                        let capacity = ENVELOPE_BYTES
                            .checked_add(replacement.bytes.len())
                            .ok_or(StreamResponseRelayErrorKind::InvalidDecision)?;
                        let mut wire = PayloadBuffer::new(envelope.wire.accounting(), capacity);
                        if wire.reserve(capacity).is_err() {
                            if self.binding.on_capacity == crate::CapacityAction::Continue {
                                // The receiver already owns this accepted revision. Transfer it
                                // to the bounded forwarding lane instead of copying or reverting.
                                return Ok((
                                    SelectedWire::ForwardReplacement(replacement.bytes),
                                    fence,
                                ));
                            }
                            return Err(StreamResponseRelayErrorKind::AtCapacity);
                        }
                        wire.extend_from_slice(&[0])
                            .map_err(|_| StreamResponseRelayErrorKind::AtCapacity)?;
                        wire.extend_from_slice(&length.to_be_bytes())
                            .map_err(|_| StreamResponseRelayErrorKind::AtCapacity)?;
                        wire.extend_from_slice(&replacement.bytes)
                            .map_err(|_| StreamResponseRelayErrorKind::AtCapacity)?;
                        drop(replacement);
                        Ok((SelectedWire::Replacement(wire), fence))
                    }
                }
            }
            StreamResponseDecision::Deny => Err(StreamResponseRelayErrorKind::Denied),
            StreamResponseDecision::Error(_) => unreachable!("hook errors map before selection"),
        }
    }

    fn invalid_replacement<'a>(
        &self,
        envelope: &'a Envelope,
        fence: Option<SharedPublicationFence>,
    ) -> Result<(SelectedWire<'a>, Option<SharedPublicationFence>), StreamResponseRelayErrorKind>
    {
        self.replacement_failure(
            envelope,
            fence,
            StreamResponseRelayErrorKind::InvalidDecision,
        )
    }

    fn replacement_failure<'a>(
        &self,
        envelope: &'a Envelope,
        fence: Option<SharedPublicationFence>,
        kind: StreamResponseRelayErrorKind,
    ) -> Result<(SelectedWire<'a>, Option<SharedPublicationFence>), StreamResponseRelayErrorKind>
    {
        match self.binding.on_failure {
            // The hook's result was invalid, so its provisional operation did
            // not authorize publication. Dropping its fence reports
            // `not_published`; fail-open delivery retains source bytes without
            // attaching that untrusted operation to the source publication.
            StreamResponseFailureAction::Continue => {
                drop(fence);
                Ok((SelectedWire::Retained(&envelope.wire), None))
            }
            StreamResponseFailureAction::Deny => Err(StreamResponseRelayErrorKind::Denied),
            StreamResponseFailureAction::Error => Err(kind),
        }
    }
}

#[derive(Default)]
struct CapacityOffsets {
    buffer: usize,
    data: usize,
}

#[derive(Clone, Copy)]
struct FailedUnit {
    kind: StreamResponseRelayErrorKind,
    published: bool,
    allow_recovery: bool,
}

impl FailedUnit {
    const fn new(kind: StreamResponseRelayErrorKind) -> Self {
        Self {
            kind,
            published: false,
            allow_recovery: true,
        }
    }

    fn capacity_validation(kind: StreamResponseRelayErrorKind) -> Self {
        Self {
            kind,
            published: false,
            allow_recovery: false,
        }
    }
}

fn map_capacity_validation(
    error: crate::stream_capacity::ValidationError,
) -> StreamResponseRelayErrorKind {
    match error {
        crate::stream_capacity::ValidationError::DecodedTooLarge => {
            StreamResponseRelayErrorKind::DecodedMessageTooLarge
        }
        crate::stream_capacity::ValidationError::MalformedCompressed => {
            StreamResponseRelayErrorKind::MalformedCompressedMessage
        }
    }
}

async fn publish_envelope<K: StreamResponseSink + ?Sized>(
    cancellation: &ForwardingCancellation,
    sink: &mut K,
    envelope: &[u8],
    fence: Option<&SharedPublicationFence>,
) -> Result<(), FailedUnit> {
    publish_portions(cancellation, sink, &[], envelope, fence).await
}

// No allocation proportional to the selected replacement is needed here.
async fn publish_replacement<K: StreamResponseSink + ?Sized>(
    cancellation: &ForwardingCancellation,
    sink: &mut K,
    payload: &[u8],
    fence: Option<&SharedPublicationFence>,
) -> Result<(), FailedUnit> {
    let mut header = [0_u8; ENVELOPE_BYTES];
    let length = u32::try_from(payload.len())
        .map_err(|_| FailedUnit::new(StreamResponseRelayErrorKind::InvalidDecision))?;
    header[1..].copy_from_slice(&length.to_be_bytes());
    publish_portions(cancellation, sink, &header, payload, fence).await
}

async fn publish_portions<K: StreamResponseSink + ?Sized>(
    cancellation: &ForwardingCancellation,
    sink: &mut K,
    header: &[u8],
    payload: &[u8],
    fence: Option<&SharedPublicationFence>,
) -> Result<(), FailedUnit> {
    let crossed = Arc::new(AtomicBool::new(false));
    for bytes in [header, payload] {
        for part in bytes.chunks(8192) {
            let publication = StreamResponseEnvelopePublication {
                fence: fence.cloned(),
                crossed: Arc::clone(&crossed),
            };
            let result =
                await_with_cancellation(cancellation, sink.publish_envelope(part, publication))
                    .await;
            let published = crossed.load(Ordering::Acquire);
            match result {
                Err(()) => {
                    return Err(FailedUnit {
                        kind: StreamResponseRelayErrorKind::Cancelled,
                        published,
                        allow_recovery: false,
                    });
                }
                Ok(Err(_)) => {
                    return Err(FailedUnit {
                        kind: StreamResponseRelayErrorKind::SinkFailed,
                        published,
                        allow_recovery: false,
                    });
                }
                Ok(Ok(())) if !published => {
                    return Err(FailedUnit::new(
                        StreamResponseRelayErrorKind::PublicationContractViolation,
                    ));
                }
                Ok(Ok(())) => {}
            }
        }
    }
    Ok(())
}

async fn terminate<K: StreamResponseSink + ?Sized>(
    sink: &mut K,
    reason: StreamResponseRelayErrorKind,
) -> StreamResponseRelayErrorKind {
    if sink.terminate(reason).await.is_ok() {
        reason
    } else {
        StreamResponseRelayErrorKind::TerminationFailed
    }
}

enum SelectedWire<'a> {
    Retained(&'a [u8]),
    Replacement(PayloadBuffer),
    ForwardReplacement(crate::ProcessingPayload),
}

impl SelectedWire<'_> {
    fn effective_payload(&self) -> &[u8] {
        match self {
            Self::Retained(bytes) => &bytes[ENVELOPE_BYTES..],
            Self::Replacement(bytes) => &bytes[ENVELOPE_BYTES..],
            Self::ForwardReplacement(bytes) => bytes,
        }
    }

    const fn is_replacement(&self) -> bool {
        matches!(self, Self::Replacement(_) | Self::ForwardReplacement(_))
    }

    const fn revision(&self) -> u64 {
        match self {
            Self::Retained(_) => 0,
            Self::Replacement(_) | Self::ForwardReplacement(_) => 1,
        }
    }

    const fn compressed_on_wire(&self) -> bool {
        match self {
            Self::Retained(bytes) => bytes[0] == COMPRESSED_FLAG,
            Self::Replacement(_) | Self::ForwardReplacement(_) => false,
        }
    }
}

impl AsRef<[u8]> for SelectedWire<'_> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Retained(bytes) => bytes,
            Self::Replacement(bytes) => bytes,
            Self::ForwardReplacement(_) => {
                unreachable!("replacement is published in bounded portions")
            }
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
struct RelayState {
    buffer: PayloadBuffer,
    maximum_buffer: usize,
    source_attempt: SourceAttemptId,
    sequence: StreamResponseSequence,
    last_sequence: Option<u64>,
    dropped_count: u64,
    delivered_messages: u64,
    consecutive_empty_data: usize,
    source_eof: bool,
    saw_connect_end_stream: bool,
    delivered_connect_end_stream: bool,
    saw_trailers: bool,
    delivered_trailers: bool,
    pending_effective: Option<PendingEffective>,
    effective_mode: Option<StreamResponseEffectiveMode>,
    failed_data: Option<Zeroizing<Vec<u8>>>,
    failed_trailers: Option<Vec<HeaderField>>,
}

struct PendingEffective {
    source_sequence: u64,
    revision: u64,
    integrity: ObservationIntegrity,
    emitted: bool,
}

impl RelayState {
    fn new(
        limits: StreamResponseLimits,
        source_attempt: SourceAttemptId,
        sequence: StreamResponseSequence,
        effective_mode: Option<StreamResponseEffectiveMode>,
        accounting: Arc<dyn crate::BodyStorageAccounting>,
    ) -> Result<Self, StreamResponseRelayError> {
        let maximum_buffer =
            limits
                .maximum_wire_buffer()
                .map_err(|_| StreamResponseRelayError {
                    kind: StreamResponseRelayErrorKind::AtCapacity,
                    current_message_published: false,
                })?;
        Ok(Self {
            buffer: PayloadBuffer::new(accounting, maximum_buffer),
            maximum_buffer,
            source_attempt,
            sequence,
            last_sequence: None,
            dropped_count: 0,
            delivered_messages: 0,
            consecutive_empty_data: 0,
            source_eof: false,
            saw_connect_end_stream: false,
            delivered_connect_end_stream: false,
            saw_trailers: false,
            delivered_trailers: false,
            pending_effective: None,
            effective_mode,
            failed_data: None,
            failed_trailers: None,
        })
    }

    fn release_buffer(&mut self) {
        self.buffer = PayloadBuffer::new(self.buffer.accounting(), self.maximum_buffer);
    }

    fn append(&mut self, bytes: &[u8]) -> Result<(), StreamResponseRelayErrorKind> {
        let needed = self
            .buffer
            .len()
            .checked_add(bytes.len())
            .ok_or(StreamResponseRelayErrorKind::EncodedMessageTooLarge)?;
        if needed > self.maximum_buffer {
            return Err(StreamResponseRelayErrorKind::EncodedMessageTooLarge);
        }
        self.buffer
            .extend_from_slice(bytes)
            .map_err(|_| StreamResponseRelayErrorKind::AtCapacity)?;
        Ok(())
    }

    fn retain_failed_data(&mut self, data: StreamResponseData) {
        self.failed_data = Some(data.into_bytes());
    }

    fn take_unpublished_chunks(&mut self) -> (PayloadBuffer, Zeroizing<Vec<u8>>) {
        let empty = PayloadBuffer::new(self.buffer.accounting(), self.maximum_buffer);
        (
            std::mem::replace(&mut self.buffer, empty),
            self.failed_data
                .take()
                .unwrap_or_else(|| Zeroizing::new(Vec::new())),
        )
    }

    fn empty_data(&mut self) -> Result<(), StreamResponseRelayErrorKind> {
        self.consecutive_empty_data = self
            .consecutive_empty_data
            .checked_add(1)
            .ok_or(StreamResponseRelayErrorKind::InvalidSourceItem)?;
        if self.consecutive_empty_data > MAX_CONSECUTIVE_EMPTY_DATA {
            return Err(StreamResponseRelayErrorKind::InvalidSourceItem);
        }
        Ok(())
    }

    fn next_envelope(
        &mut self,
        limits: StreamResponseLimits,
    ) -> Result<Option<Envelope>, StreamResponseRelayErrorKind> {
        if self.buffer.len() < ENVELOPE_BYTES {
            return Ok(None);
        }
        let length = u32::from_be_bytes([
            self.buffer[1],
            self.buffer[2],
            self.buffer[3],
            self.buffer[4],
        ]);
        let length = usize::try_from(length)
            .map_err(|_| StreamResponseRelayErrorKind::EncodedMessageTooLarge)?;
        if length > limits.max_encoded_message_bytes() {
            return Err(StreamResponseRelayErrorKind::EncodedMessageTooLarge);
        }
        let total = ENVELOPE_BYTES
            .checked_add(length)
            .ok_or(StreamResponseRelayErrorKind::EncodedMessageTooLarge)?;
        if self.buffer.len() < total {
            return Ok(None);
        }
        let mut wire = PayloadBuffer::new(self.buffer.accounting(), total);
        wire.extend_from_slice(&self.buffer[..total])
            .map_err(|_| StreamResponseRelayErrorKind::AtCapacity)?;
        self.buffer.discard_prefix(total);
        Ok(Some(Envelope {
            wire: Arc::new(wire),
        }))
    }

    fn next_record_sequence(&self) -> Result<u64, StreamResponseRelayErrorKind> {
        self.sequence
            .next_before_completion()
            .map_err(|_| StreamResponseRelayErrorKind::AtCapacity)
    }

    fn observe_source(
        &mut self,
        observation: &mut OptionalObservation<'_>,
        message: StreamResponseMessage<'_>,
    ) {
        self.last_sequence = Some(message.sequence());
        if observation.try_source_message(message) == ObservationDelivery::Dropped {
            self.note_unobserved_source();
        }
    }

    fn observe_trailers(
        &mut self,
        observation: &mut OptionalObservation<'_>,
        sequence: u64,
        fields: &[HeaderField],
    ) {
        self.last_sequence = Some(sequence);
        if observation.try_source_trailers(StreamResponseTrailers {
            source_attempt: self.source_attempt,
            sequence,
            fields,
        }) == ObservationDelivery::Dropped
        {
            self.note_unobserved_source();
        }
    }

    fn note_unobserved_source(&mut self) {
        self.dropped_count = self
            .dropped_count
            .saturating_add(1)
            .min(MAX_OBSERVATION_DROPPED_COUNT);
    }

    fn start_effective(&mut self, source_sequence: u64) {
        if self.effective_mode.is_some() {
            self.pending_effective = Some(PendingEffective {
                source_sequence,
                revision: 0,
                integrity: ObservationIntegrity::Complete,
                emitted: false,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_effective(
        &mut self,
        observation: &mut OptionalObservation<'_>,
        framing: StreamResponseFraming,
        kind: StreamResponseMessageKind,
        source_sequence: u64,
        decoded_source: &[u8],
        selected: &SelectedWire<'_>,
        end_stream: Option<StreamResponseEndStream<'_>>,
    ) {
        let Some(mode) = self.effective_mode else {
            return;
        };
        let delivery = observation.try_effective_message(StreamResponseEffectiveMessage {
            framing,
            kind,
            source_sequence,
            sequence: 0,
            revision: selected.revision(),
            compressed_on_wire: selected.compressed_on_wire(),
            payload: (mode == StreamResponseEffectiveMode::Content).then(|| {
                if selected.is_replacement() {
                    selected.effective_payload()
                } else {
                    decoded_source
                }
            }),
            end_stream,
        });
        self.pending_effective = Some(PendingEffective {
            source_sequence,
            revision: selected.revision(),
            integrity: if delivery == ObservationDelivery::Accepted {
                ObservationIntegrity::Complete
            } else {
                ObservationIntegrity::Gap
            },
            emitted: true,
        });
    }

    fn complete_effective(
        &mut self,
        observation: &mut OptionalObservation<'_>,
        outcome: StreamResponseViewOutcome,
    ) {
        if let Some(pending) = self.pending_effective.take() {
            observation.view_complete(StreamResponseViewCompletion {
                source_sequence: pending.source_sequence,
                sequence: u64::from(pending.emitted),
                outcome,
                integrity: pending.integrity,
                final_revision: pending.revision,
                last_sequence: pending.emitted.then_some(0),
            });
        }
    }

    const fn error(
        kind: StreamResponseRelayErrorKind,
        current_message_published: bool,
    ) -> StreamResponseRelayError {
        StreamResponseRelayError {
            kind,
            current_message_published,
        }
    }
}

struct Envelope {
    wire: Arc<PayloadBuffer>,
}

impl Envelope {
    fn flags(&self) -> u8 {
        self.wire[0]
    }

    fn payload(&self) -> &[u8] {
        &self.wire[ENVELOPE_BYTES..]
    }

    fn message<'a>(
        &self,
        source_attempt: SourceAttemptId,
        framing: StreamResponseFraming,
        kind: StreamResponseMessageKind,
        sequence: u64,
        payload: &'a [u8],
        end_stream: Option<StreamResponseEndStream<'a>>,
    ) -> StreamResponseMessage<'a> {
        StreamResponseMessage {
            source_attempt,
            framing,
            kind,
            compressed_on_wire: self.flags() == COMPRESSED_FLAG,
            sequence,
            revision: 0,
            payload,
            end_stream,
        }
    }
}

fn classify_envelope(
    envelope: &Envelope,
    framing: StreamResponseFraming,
) -> Result<StreamResponseMessageKind, StreamResponseRelayErrorKind> {
    let flags = envelope.flags();
    match (framing.profile, flags) {
        (StreamFramingProfile::Connect, CONNECT_END_STREAM_FLAG) => {
            Ok(StreamResponseMessageKind::ConnectEndStream)
        }
        (_, 0) => Ok(StreamResponseMessageKind::Data),
        (_, COMPRESSED_FLAG) if framing.encoding == StreamMessageEncoding::Identity => {
            Err(StreamResponseRelayErrorKind::MessageCodingMismatch)
        }
        (_, COMPRESSED_FLAG) => Ok(StreamResponseMessageKind::Data),
        _ => Err(StreamResponseRelayErrorKind::InvalidEnvelopeFlags),
    }
}

struct ParsedConnectEndStream {
    error_code: Option<String>,
    trailers: Vec<HeaderField>,
}

impl ParsedConnectEndStream {
    fn view<'a>(&'a self, content: &'a [u8]) -> StreamResponseEndStream<'a> {
        StreamResponseEndStream {
            content,
            error_code: self.error_code.as_deref(),
            trailers: &self.trailers,
        }
    }
}

fn parse_connect_end_stream(
    content: &[u8],
    limits: StreamResponseLimits,
) -> Result<ParsedConnectEndStream, StreamResponseRelayErrorKind> {
    let mut deserializer = serde_json::Deserializer::from_slice(content);
    let parsed = ConnectEndStreamSeed { limits }
        .deserialize(&mut deserializer)
        .map_err(|_| StreamResponseRelayErrorKind::MalformedEndStream)?;
    deserializer
        .end()
        .map_err(|_| StreamResponseRelayErrorKind::MalformedEndStream)?;
    Ok(parsed)
}

struct ConnectEndStreamSeed {
    limits: StreamResponseLimits,
}

impl<'de> DeserializeSeed<'de> for ConnectEndStreamSeed {
    type Value = ParsedConnectEndStream;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_map(ConnectEndStreamVisitor {
            limits: self.limits,
        })
    }
}

struct ConnectEndStreamVisitor {
    limits: StreamResponseLimits,
}

impl<'de> Visitor<'de> for ConnectEndStreamVisitor {
    type Value = ParsedConnectEndStream;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a Connect EndStreamResponse object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut error_code = None;
        let mut trailers = None;
        while let Some(field) = map.next_key::<String>()? {
            match field.as_str() {
                "error" => {
                    if error_code.is_some() {
                        return Err(A::Error::duplicate_field("error"));
                    }
                    error_code = Some(map.next_value_seed(ConnectEndStreamErrorSeed)?);
                }
                "metadata" => {
                    if trailers.is_some() {
                        return Err(A::Error::duplicate_field("metadata"));
                    }
                    trailers = Some(map.next_value_seed(ConnectEndStreamMetadataSeed {
                        limits: self.limits,
                    })?);
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(ParsedConnectEndStream {
            error_code: error_code.flatten(),
            trailers: trailers.unwrap_or_default(),
        })
    }
}

struct ConnectEndStreamErrorSeed;

impl<'de> DeserializeSeed<'de> for ConnectEndStreamErrorSeed {
    type Value = Option<String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer
            .deserialize_map(ConnectEndStreamErrorVisitor)
            .map(Some)
    }
}

struct ConnectEndStreamErrorVisitor;

impl<'de> Visitor<'de> for ConnectEndStreamErrorVisitor {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a Connect error object with a checked code")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut code = None;
        while let Some(field) = map.next_key::<String>()? {
            if field == "code" {
                if code.is_some() {
                    return Err(A::Error::duplicate_field("code"));
                }
                let value = map.next_value::<String>()?;
                if !is_end_stream_error_code(&value) {
                    return Err(A::Error::custom("invalid Connect error code"));
                }
                code = Some(value);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        code.ok_or_else(|| A::Error::missing_field("code"))
    }
}

/// Accepts exactly the Connect protocol's defined error codes.
fn is_end_stream_error_code(value: &str) -> bool {
    matches!(
        value,
        "canceled"
            | "unknown"
            | "invalid_argument"
            | "deadline_exceeded"
            | "not_found"
            | "already_exists"
            | "permission_denied"
            | "resource_exhausted"
            | "failed_precondition"
            | "aborted"
            | "out_of_range"
            | "unimplemented"
            | "internal"
            | "unavailable"
            | "data_loss"
            | "unauthenticated"
    )
}

struct ConnectEndStreamMetadataSeed {
    limits: StreamResponseLimits,
}

impl<'de> DeserializeSeed<'de> for ConnectEndStreamMetadataSeed {
    type Value = Vec<HeaderField>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_map(ConnectEndStreamMetadataVisitor {
            limits: self.limits,
        })
    }
}

struct ConnectEndStreamMetadataVisitor {
    limits: StreamResponseLimits,
}

impl<'de> Visitor<'de> for ConnectEndStreamMetadataVisitor {
    type Value = Vec<HeaderField>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a Connect trailing metadata object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut names = Vec::<HeaderName>::new();
        let mut trailers = Vec::new();
        let mut trailer_bytes = 0_usize;
        while let Some(name) = map.next_key::<String>()? {
            if names.len() >= self.limits.max_trailer_fields() {
                return Err(A::Error::custom("too many Connect metadata names"));
            }
            let name = HeaderName::new(name.to_ascii_lowercase())
                .map_err(|_| A::Error::custom("invalid Connect metadata name"))?;
            if names.iter().any(|seen| seen == &name) {
                return Err(A::Error::custom("duplicate Connect metadata name"));
            }
            names
                .try_reserve_exact(1)
                .map_err(|_| A::Error::custom("Connect metadata capacity"))?;
            names.push(name.compact_clone());
            let remaining_fields = self
                .limits
                .max_trailer_fields()
                .checked_sub(trailers.len())
                .ok_or_else(|| A::Error::custom("too many Connect metadata values"))?;
            let remaining_bytes = self
                .limits
                .max_trailer_bytes()
                .checked_sub(trailer_bytes)
                .ok_or_else(|| A::Error::custom("Connect metadata too large"))?;
            let (mut fields, bytes) = map.next_value_seed(ConnectMetadataValuesSeed {
                name,
                max_fields: remaining_fields,
                max_bytes: remaining_bytes,
            })?;
            trailers
                .try_reserve_exact(fields.len())
                .map_err(|_| A::Error::custom("Connect metadata capacity"))?;
            trailers.append(&mut fields);
            trailer_bytes = trailer_bytes
                .checked_add(bytes)
                .ok_or_else(|| A::Error::custom("Connect metadata too large"))?;
        }
        Ok(trailers)
    }
}

struct ConnectMetadataValuesSeed {
    name: HeaderName,
    max_fields: usize,
    max_bytes: usize,
}

impl<'de> DeserializeSeed<'de> for ConnectMetadataValuesSeed {
    type Value = (Vec<HeaderField>, usize);

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_seq(ConnectMetadataValuesVisitor {
            name: self.name,
            max_fields: self.max_fields,
            max_bytes: self.max_bytes,
        })
    }
}

struct ConnectMetadataValuesVisitor {
    name: HeaderName,
    max_fields: usize,
    max_bytes: usize,
}

impl<'de> Visitor<'de> for ConnectMetadataValuesVisitor {
    type Value = (Vec<HeaderField>, usize);

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an array of Connect metadata values")
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut fields = Vec::new();
        let mut bytes = 0_usize;
        while let Some(value) = sequence.next_element::<String>()? {
            if fields.len() >= self.max_fields {
                return Err(A::Error::custom("too many Connect metadata values"));
            }
            bytes = bytes
                .checked_add(self.name.as_str().len())
                .and_then(|size| size.checked_add(value.len()))
                .filter(|size| *size <= self.max_bytes)
                .ok_or_else(|| A::Error::custom("Connect metadata too large"))?;
            let value = HeaderValue::new(value.into_bytes())
                .map_err(|_| A::Error::custom("invalid Connect metadata value"))?;
            fields
                .try_reserve_exact(1)
                .map_err(|_| A::Error::custom("Connect metadata capacity"))?;
            fields.push(HeaderField::new(self.name.compact_clone(), value));
        }
        Ok((fields, bytes))
    }
}

enum DecodedMessage<'a> {
    Borrowed(&'a [u8]),
    Owned(PayloadBuffer),
}

impl AsRef<[u8]> for DecodedMessage<'_> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }
}

async fn decode_message<'a>(
    envelope: &'a Envelope,
    framing: StreamResponseFraming,
    limits: StreamResponseLimits,
    cancellation: &ForwardingCancellation,
) -> Result<DecodedMessage<'a>, StreamResponseRelayErrorKind> {
    if cancellation.is_cancelled() {
        return Err(StreamResponseRelayErrorKind::Cancelled);
    }
    if envelope.flags() == 0 {
        if envelope.payload().len() > limits.max_decoded_message_bytes() {
            return Err(StreamResponseRelayErrorKind::DecodedMessageTooLarge);
        }
        return Ok(DecodedMessage::Borrowed(envelope.payload()));
    }
    if framing.encoding != StreamMessageEncoding::Gzip {
        return Err(StreamResponseRelayErrorKind::MessageCodingMismatch);
    }

    let wire = Arc::clone(&envelope.wire);
    let exchange_cancellation = cancellation.clone();
    let worker_cancellation = ForwardingCancellation::new();
    let worker_guard = BlockingDecodeGuard(worker_cancellation.clone());
    let worker = tokio::task::spawn_blocking(move || {
        let mut decoder = MultiGzDecoder::new(&wire[ENVELOPE_BYTES..]);
        let initial = wire[ENVELOPE_BYTES..]
            .len()
            .saturating_mul(2)
            .min(limits.max_decoded_message_bytes());
        let mut output = PayloadBuffer::new(wire.accounting(), limits.max_decoded_message_bytes());
        output
            .reserve(initial)
            .map_err(|_| StreamResponseRelayErrorKind::AtCapacity)?;
        let mut block = [0_u8; DECODE_BUFFER_BYTES];
        loop {
            if exchange_cancellation.is_cancelled() || worker_cancellation.is_cancelled() {
                return Err(StreamResponseRelayErrorKind::Cancelled);
            }
            let read = decoder
                .read(&mut block)
                .map_err(|_| StreamResponseRelayErrorKind::MalformedCompressedMessage)?;
            if read == 0 {
                break;
            }
            let required = output
                .len()
                .checked_add(read)
                .ok_or(StreamResponseRelayErrorKind::DecodedMessageTooLarge)?;
            if required > limits.max_decoded_message_bytes() {
                return Err(StreamResponseRelayErrorKind::DecodedMessageTooLarge);
            }
            output
                .extend_from_slice(&block[..read])
                .map_err(|_| StreamResponseRelayErrorKind::AtCapacity)?;
        }
        if exchange_cancellation.is_cancelled() || worker_cancellation.is_cancelled() {
            return Err(StreamResponseRelayErrorKind::Cancelled);
        }
        Ok(DecodedMessage::Owned(output))
    });
    let result = worker
        .await
        .map_err(|_| StreamResponseRelayErrorKind::InternalFailure)?;
    drop(worker_guard);
    result
}

struct BlockingDecodeGuard(ForwardingCancellation);

impl Drop for BlockingDecodeGuard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

fn validate_trailers(
    fields: &[HeaderField],
    limits: StreamResponseLimits,
) -> Result<(), StreamResponseRelayErrorKind> {
    if fields.len() > limits.max_trailer_fields() {
        return Err(StreamResponseRelayErrorKind::TrailersTooLarge);
    }
    let mut bytes = 0_usize;
    for field in fields {
        bytes = bytes
            .checked_add(field.name().as_str().len())
            .and_then(|value| value.checked_add(field.value().as_bytes().len()))
            .ok_or(StreamResponseRelayErrorKind::TrailersTooLarge)?;
        if bytes > limits.max_trailer_bytes() {
            return Err(StreamResponseRelayErrorKind::TrailersTooLarge);
        }
    }
    Ok(())
}

fn increment_passive_stream_drop(dropped: &AtomicU64) {
    dropped
        .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
            Some(value.saturating_add(1).min(MAX_OBSERVATION_DROPPED_COUNT))
        })
        .ok();
}

fn take_stream_response_publications(
    contributions: &mut VecDeque<PassiveStreamResponseContribution>,
    mut bytes: usize,
) -> Option<Vec<crate::response_observation::PassiveResponsePublication>> {
    let mut publications = Vec::new();
    while bytes != 0 {
        let contribution = contributions.front_mut()?;
        publications.try_reserve_exact(1).ok()?;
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
async fn run_passive_stream_response_observation(
    framing: Result<StreamResponseFraming, StreamResponseFramingError>,
    limits: StreamResponseLimits,
    source_attempt: SourceAttemptId,
    sequence: StreamResponseSequence,
    mut observer: Box<dyn StreamResponseObservation>,
    permit: Option<Box<dyn Send>>,
    accounting: Arc<dyn crate::BodyStorageAccounting>,
    items: mpsc::Receiver<(PassiveStreamResponseItem, StorageCharge)>,
    mut source: watch::Receiver<Option<ForwardingSourceOutcome>>,
    mut delivery: watch::Receiver<Option<StreamResponseDeliveryOutcome>>,
    externally_dropped: Arc<AtomicU64>,
    cancellation: ForwardingCancellation,
) {
    // Queue and parser storage must die before their admission lease.
    let permit_lease = permit;
    let mut items = items;
    let framing = framing.ok();
    let mut semantic_live = framing.is_some() && permit_lease.is_some();
    let mut state = RelayState::new(
        limits,
        source_attempt,
        sequence.clone(),
        observer.effective_mode(),
        accounting,
    )
    .ok();
    semantic_live &= state.is_some();
    // Decoding a received message is bounded work. Its own token lets it
    // finish after the response is cancelled, so already received messages
    // are still observed.
    let decode_cancel = ForwardingCancellation::new();
    let mut contributions = VecDeque::new();
    let mut local_dropped = u64::from(!semantic_live);
    let mut delivered_messages = 0_u64;
    let mut delivered_connect_end_stream = false;
    let mut delivered_trailers = false;

    while let Some((item, _charge)) = recv_until_cancelled(&cancellation, &mut items).await {
        if !semantic_live {
            continue;
        }
        let relay = state.as_mut().expect("live passive parser has state");
        match item {
            PassiveStreamResponseItem::Data { bytes, publication } => {
                if bytes.is_empty() {
                    if relay.empty_data().is_err() {
                        semantic_live = false;
                        relay.release_buffer();
                        contributions.clear();
                        local_dropped = local_dropped.saturating_add(1);
                    }
                    continue;
                }
                relay.consecutive_empty_data = 0;
                if relay.saw_trailers || relay.saw_connect_end_stream {
                    semantic_live = false;
                    relay.release_buffer();
                    contributions.clear();
                    local_dropped = local_dropped.saturating_add(1);
                    continue;
                }
                contributions.push_back(PassiveStreamResponseContribution {
                    remaining: bytes.len(),
                    publication,
                });
                if relay.append(&bytes).is_err() {
                    semantic_live = false;
                    relay.release_buffer();
                    contributions.clear();
                    local_dropped = local_dropped.saturating_add(1);
                    continue;
                }
                loop {
                    let envelope = match relay.next_envelope(limits) {
                        Ok(Some(envelope)) => envelope,
                        Ok(None) => break,
                        Err(_) => {
                            semantic_live = false;
                            relay.release_buffer();
                            contributions.clear();
                            local_dropped = local_dropped.saturating_add(1);
                            break;
                        }
                    };
                    let Some(publications) =
                        take_stream_response_publications(&mut contributions, envelope.wire.len())
                    else {
                        semantic_live = false;
                        relay.release_buffer();
                        contributions.clear();
                        local_dropped = local_dropped.saturating_add(1);
                        break;
                    };
                    let checked_framing = framing.expect("live parser has framing");
                    let Ok(kind) = classify_envelope(&envelope, checked_framing) else {
                        semantic_live = false;
                        relay.release_buffer();
                        contributions.clear();
                        local_dropped = local_dropped.saturating_add(1);
                        break;
                    };
                    let parsed_end_stream = if kind == StreamResponseMessageKind::ConnectEndStream {
                        let Ok(parsed) = parse_connect_end_stream(envelope.payload(), limits)
                        else {
                            semantic_live = false;
                            relay.release_buffer();
                            contributions.clear();
                            local_dropped = local_dropped.saturating_add(1);
                            break;
                        };
                        Some(parsed)
                    } else {
                        None
                    };
                    let decoded = if kind == StreamResponseMessageKind::Data {
                        let Ok(decoded) =
                            decode_message(&envelope, checked_framing, limits, &decode_cancel)
                                .await
                        else {
                            semantic_live = false;
                            relay.release_buffer();
                            contributions.clear();
                            local_dropped = local_dropped.saturating_add(1);
                            break;
                        };
                        decoded
                    } else {
                        DecodedMessage::Borrowed(envelope.payload())
                    };
                    let Ok(record_sequence) = sequence.next_before_completion() else {
                        semantic_live = false;
                        relay.release_buffer();
                        contributions.clear();
                        local_dropped = local_dropped.saturating_add(1);
                        break;
                    };
                    relay.last_sequence = Some(record_sequence);
                    let end_stream = parsed_end_stream
                        .as_ref()
                        .map(|parsed| parsed.view(envelope.payload()));
                    if observer.try_source_message(envelope.message(
                        source_attempt,
                        checked_framing,
                        kind,
                        record_sequence,
                        decoded.as_ref(),
                        end_stream,
                    )) == ObservationDelivery::Dropped
                    {
                        local_dropped = local_dropped.saturating_add(1);
                    }
                    let effective_mode = observer.effective_mode();
                    let effective_delivery = effective_mode.map(|mode| {
                        observer.try_effective_message(StreamResponseEffectiveMessage {
                            framing: checked_framing,
                            kind,
                            source_sequence: record_sequence,
                            sequence: 0,
                            revision: 0,
                            compressed_on_wire: envelope.flags() == COMPRESSED_FLAG,
                            payload: (mode == StreamResponseEffectiveMode::Content)
                                .then_some(decoded.as_ref()),
                            end_stream,
                        })
                    });
                    let mut any_started = false;
                    let mut all_delivered = true;
                    for publication in publications {
                        match publication.outcome_until_cancelled(&cancellation).await {
                            crate::response_observation::PassiveResponsePublicationOutcome::Delivered => {
                                any_started = true;
                            }
                            crate::response_observation::PassiveResponsePublicationOutcome::DeliveryFailed => {
                                any_started = true;
                                all_delivered = false;
                            }
                            crate::response_observation::PassiveResponsePublicationOutcome::NotPublished => {
                                all_delivered = false;
                            }
                        }
                    }
                    if all_delivered {
                        if kind == StreamResponseMessageKind::Data {
                            delivered_messages = delivered_messages.saturating_add(1);
                        } else {
                            delivered_connect_end_stream = true;
                        }
                    }
                    if let Some(effective_delivery) = effective_delivery {
                        observer.view_complete(StreamResponseViewCompletion {
                            source_sequence: record_sequence,
                            sequence: 1,
                            outcome: if all_delivered {
                                StreamResponseViewOutcome::Delivered
                            } else if any_started {
                                StreamResponseViewOutcome::DeliveryFailed
                            } else {
                                StreamResponseViewOutcome::NotPublished
                            },
                            integrity: if effective_delivery == ObservationDelivery::Accepted {
                                ObservationIntegrity::Complete
                            } else {
                                ObservationIntegrity::Gap
                            },
                            final_revision: 0,
                            last_sequence: Some(0),
                        });
                    }
                    if kind == StreamResponseMessageKind::ConnectEndStream {
                        relay.saw_connect_end_stream = true;
                    }
                }
            }
            PassiveStreamResponseItem::Trailers(fields) => {
                if !relay.buffer.is_empty()
                    || relay.saw_trailers
                    || validate_trailers(&fields, limits).is_err()
                {
                    semantic_live = false;
                    relay.release_buffer();
                    contributions.clear();
                    local_dropped = local_dropped.saturating_add(1);
                    continue;
                }
                let Ok(record_sequence) = sequence.next_before_completion() else {
                    semantic_live = false;
                    relay.release_buffer();
                    contributions.clear();
                    local_dropped = local_dropped.saturating_add(1);
                    continue;
                };
                relay.last_sequence = Some(record_sequence);
                if observer.try_source_trailers(StreamResponseTrailers {
                    source_attempt,
                    sequence: record_sequence,
                    fields: &fields,
                }) == ObservationDelivery::Dropped
                {
                    local_dropped = local_dropped.saturating_add(1);
                }
                relay.saw_trailers = true;
                delivered_trailers = true;
            }
        }
    }

    while source.borrow().is_none()
        && matches!(
            until_cancelled(&cancellation, source.changed()).await,
            Some(Ok(()))
        )
    {}
    let source_outcome = (*source.borrow()).unwrap_or(ForwardingSourceOutcome::PolicyCancelled);
    if semantic_live
        && source_outcome == ForwardingSourceOutcome::Complete
        && state.as_ref().is_some_and(|state| !state.buffer.is_empty())
    {
        local_dropped = local_dropped.saturating_add(1);
    }
    let external = externally_dropped.load(Ordering::Acquire);
    let dropped_count = local_dropped
        .saturating_add(external)
        .min(MAX_OBSERVATION_DROPPED_COUNT);
    let terminal_sequence = sequence.next().unwrap_or(u64::MAX);
    observer.source_complete(StreamResponseSourceCompletion {
        source_attempt,
        sequence: terminal_sequence,
        outcome: source_outcome,
        integrity: if dropped_count == 0 && terminal_sequence != u64::MAX {
            ObservationIntegrity::Complete
        } else {
            ObservationIntegrity::Gap
        },
        last_sequence: state.as_ref().and_then(|state| state.last_sequence),
        dropped_count,
    });
    while delivery.borrow().is_none()
        && matches!(
            until_cancelled(&cancellation, delivery.changed()).await,
            Some(Ok(()))
        )
    {}
    observer.delivery_complete(StreamResponseDeliveryCompletion {
        outcome: (*delivery.borrow()).unwrap_or(StreamResponseDeliveryOutcome::Cancelled),
        delivered_messages,
        delivered_connect_end_stream,
        delivered_trailers,
    });
}

async fn await_with_cancellation<T>(
    cancellation: &ForwardingCancellation,
    future: impl std::future::Future<Output = T>,
) -> Result<T, ()> {
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(()),
        output = future => Ok(output),
    }
}

struct OptionalObservation<'a>(Option<&'a mut dyn StreamResponseObservation>);

impl OptionalObservation<'_> {
    fn try_source_message(&mut self, message: StreamResponseMessage<'_>) -> ObservationDelivery {
        self.0
            .as_deref_mut()
            .map_or(ObservationDelivery::Accepted, |observer| {
                observer.try_source_message(message)
            })
    }

    fn try_source_trailers(&mut self, trailers: StreamResponseTrailers<'_>) -> ObservationDelivery {
        self.0
            .as_deref_mut()
            .map_or(ObservationDelivery::Accepted, |observer| {
                observer.try_source_trailers(trailers)
            })
    }

    fn effective_mode(&self) -> Option<StreamResponseEffectiveMode> {
        self.0
            .as_deref()
            .and_then(StreamResponseObservation::effective_mode)
    }

    fn try_effective_message(
        &mut self,
        message: StreamResponseEffectiveMessage<'_>,
    ) -> ObservationDelivery {
        self.0
            .as_deref_mut()
            .map_or(ObservationDelivery::Accepted, |observer| {
                observer.try_effective_message(message)
            })
    }

    fn view_complete(&mut self, completion: StreamResponseViewCompletion) {
        if let Some(observer) = self.0.as_deref_mut() {
            observer.view_complete(completion);
        }
    }

    fn source_complete(&mut self, completion: StreamResponseSourceCompletion) {
        if let Some(observer) = self.0.as_deref_mut() {
            observer.source_complete(completion);
        }
    }

    fn delivery_complete(&mut self, completion: StreamResponseDeliveryCompletion) {
        if let Some(observer) = self.0.as_deref_mut() {
            observer.delivery_complete(completion);
        }
    }
}

fn notify_source_complete(
    observation: &mut OptionalObservation<'_>,
    state: &RelayState,
    outcome: ForwardingSourceOutcome,
) {
    let sequence = state.sequence.next();
    let sequence_gap = sequence.is_err();
    observation.source_complete(StreamResponseSourceCompletion {
        source_attempt: state.source_attempt,
        sequence: sequence.unwrap_or(u64::MAX),
        outcome,
        integrity: if state.dropped_count == 0 && !sequence_gap {
            ObservationIntegrity::Complete
        } else {
            ObservationIntegrity::Gap
        },
        last_sequence: state.last_sequence,
        dropped_count: state.dropped_count,
    });
}

fn notify_delivery_complete(
    observation: &mut OptionalObservation<'_>,
    state: &RelayState,
    kind: StreamResponseRelayErrorKind,
) {
    let outcome = match kind {
        StreamResponseRelayErrorKind::Cancelled => StreamResponseDeliveryOutcome::Cancelled,
        StreamResponseRelayErrorKind::Denied => StreamResponseDeliveryOutcome::PolicyDenied,
        _ => StreamResponseDeliveryOutcome::Failed,
    };
    observation.delivery_complete(StreamResponseDeliveryCompletion {
        outcome,
        delivered_messages: state.delivered_messages,
        delivered_connect_end_stream: state.delivered_connect_end_stream,
        delivered_trailers: state.delivered_trailers,
    });
}

#[cfg(test)]
mod tests;
