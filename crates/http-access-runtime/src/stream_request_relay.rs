//! Product-neutral Connect/gRPC request-stream framing and processing.
//!
//! The relay owns the byte-stream boundary between a downstream HTTP body and
//! an upstream request body. It holds permission to publish the upstream head
//! until the first complete logical unit is accepted (or optional screening is
//! explicitly skipped on capacity), reassembles five-byte envelopes across
//! arbitrary source chunks, and never polls the source for a
//! later unit while the current unit is being decided or published. The public
//! contracts deliberately contain no Hyper, protobuf-service, Cursor, or other
//! product types.

use crate::cancellation::{recv_until_cancelled, until_cancelled};
use crate::payload_budget::PayloadBudget;
use crate::payload_buffer::{PayloadBuffer, StorageCharge};
use std::collections::VecDeque;
use std::fmt;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use access_async_contracts::AccessCancellation;
use bytes::Bytes;
use flate2::read::MultiGzDecoder;
use http_access_types::HeaderField;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::publication_fence::SharedPublicationFence;
use crate::{
    BoxFuture, ForwardingCancellation, MAX_OBSERVATION_DROPPED_COUNT, ObservationDelivery,
    ObservationIntegrity, PublicationFence, RuntimeError,
};

const ENVELOPE_BYTES: usize = 5;
const COMPRESSED_FLAG: u8 = 0x01;
const DECODE_BUFFER_BYTES: usize = 8 * 1024;
const MAX_CONSECUTIVE_EMPTY_SOURCE_CHUNKS: usize = 64;
const MAX_PROCESSING_BUDGET: Duration = Duration::from_hours(24);

/// Five-byte envelope profile selected for one HTTP request stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamFramingProfile {
    /// Connect protocol envelopes.
    Connect,
    /// gRPC protocol envelopes.
    Grpc,
}

/// Header-selected message coding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamMessageEncoding {
    /// Messages are not compressed.
    Identity,
    /// Compressed messages use gzip.
    Gzip,
}

impl StreamMessageEncoding {
    /// Returns the canonical header token.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Gzip => "gzip",
        }
    }
}

/// Header/profile validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum StreamRequestFramingError {
    /// HTTP entity coding must be absent or exactly `identity`.
    #[error("stream request entity coding must be identity")]
    NonIdentityEntityCoding,
    /// A relevant message-coding header occurred more than once or was empty.
    #[error("ambiguous stream message coding")]
    AmbiguousMessageCoding,
    /// The selected message coding is not supported by this runtime.
    #[error("unsupported stream message coding")]
    UnsupportedMessageCoding,
    /// A coding header for the other framing profile was also present.
    #[error("conflicting stream message coding header")]
    ConflictingMessageCoding,
}

/// Checked framing derived from sanitized request headers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamRequestFraming {
    profile: StreamFramingProfile,
    encoding: StreamMessageEncoding,
}

impl StreamRequestFraming {
    /// Validates HTTP entity coding and derives the profile message coding.
    ///
    /// `content-encoding` must be absent or exactly `identity`. Connect reads
    /// `connect-content-encoding`; gRPC reads `grpc-encoding`. The initial
    /// runtime admits only identity and gzip message coding. A header belonging
    /// to the other profile is rejected instead of being silently ignored.
    ///
    /// # Errors
    ///
    /// Rejects non-identity entity coding and ambiguous, conflicting, or
    /// unsupported message-coding declarations.
    pub fn from_headers(
        profile: StreamFramingProfile,
        headers: &[HeaderField],
    ) -> Result<Self, StreamRequestFramingError> {
        validate_identity_entity_coding(headers)?;
        let (selected, conflicting): (&[u8], &[u8]) = match profile {
            StreamFramingProfile::Connect => (b"connect-content-encoding", b"grpc-encoding"),
            StreamFramingProfile::Grpc => (b"grpc-encoding", b"connect-content-encoding"),
        };
        if find_header_values(headers, conflicting).next().is_some() {
            return Err(StreamRequestFramingError::ConflictingMessageCoding);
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
                return Err(StreamRequestFramingError::AmbiguousMessageCoding);
            }
            (Some(_), None) => {
                return Err(StreamRequestFramingError::UnsupportedMessageCoding);
            }
            _ => return Err(StreamRequestFramingError::AmbiguousMessageCoding),
        };
        Ok(Self { profile, encoding })
    }

    /// Returns the selected envelope profile.
    #[must_use]
    pub const fn profile(self) -> StreamFramingProfile {
        self.profile
    }

    /// Returns the header-selected message coding.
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

fn validate_identity_entity_coding(
    headers: &[HeaderField],
) -> Result<(), StreamRequestFramingError> {
    let mut values = find_header_values(headers, b"content-encoding");
    match (values.next(), values.next()) {
        (None, None) => Ok(()),
        (Some(value), None) if value.eq_ignore_ascii_case(b"identity") => Ok(()),
        _ => Err(StreamRequestFramingError::NonIdentityEntityCoding),
    }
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

/// Checked memory and input bounds for one relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamRequestLimits {
    source_chunk_ceiling: usize,
    encoded_message_limit: usize,
    decoded_ceiling: usize,
}

impl StreamRequestLimits {
    /// Creates positive envelope, decoded-message, and source-chunk bounds.
    ///
    /// # Errors
    ///
    /// Rejects zero bounds, decoded limits below encoded limits, and encoded
    /// lengths that cannot be represented by the five-byte envelope.
    pub fn new(
        max_source_chunk_bytes: usize,
        max_encoded_message_bytes: usize,
        max_decoded_message_bytes: usize,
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
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            source_chunk_ceiling: max_source_chunk_bytes,
            encoded_message_limit: max_encoded_message_bytes,
            decoded_ceiling: max_decoded_message_bytes,
        })
    }

    /// Returns the maximum source chunk accepted from the downstream body.
    #[must_use]
    pub const fn max_source_chunk_bytes(self) -> usize {
        self.source_chunk_ceiling
    }

    /// Returns the maximum encoded envelope body.
    #[must_use]
    pub const fn max_encoded_message_bytes(self) -> usize {
        self.encoded_message_limit
    }

    /// Returns the maximum decoded logical message.
    #[must_use]
    pub const fn max_decoded_message_bytes(self) -> usize {
        self.decoded_ceiling
    }

    fn maximum_wire_buffer(self) -> Result<usize, RuntimeError> {
        self.encoded_message_limit
            .checked_add(ENVELOPE_BYTES)
            .and_then(|message| message.checked_add(self.source_chunk_ceiling))
            .ok_or(RuntimeError::LimitExceeded)
    }

    fn passive_queue_capacity(self) -> usize {
        self.encoded_message_limit
            .div_ceil(self.source_chunk_ceiling)
            .clamp(16, 256)
    }
}

/// Shared nonblocking count/byte admission for request-stream relays.
#[derive(Clone)]
pub struct StreamRequestAdmission {
    count: Arc<Semaphore>,
    bytes: Arc<PayloadBudget>,
}

impl StreamRequestAdmission {
    /// Creates positive aggregate count and byte bounds.
    ///
    /// # Errors
    ///
    /// Rejects zero and semaphore-unrepresentable capacities.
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

    fn try_acquire(&self) -> Result<OwnedSemaphorePermit, StreamRequestRelayErrorKind> {
        Arc::clone(&self.count)
            .try_acquire_owned()
            .map_err(|_| StreamRequestRelayErrorKind::AtCapacity)
    }

    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> (usize, usize) {
        (
            self.count.available_permits(),
            self.bytes.maximum_bytes() - self.bytes.used_bytes(),
        )
    }
}

/// Independent drop-only count/byte admission for passive request taps.
///
/// Exhaustion disables observation for that request; it never delays or
/// changes forwarding and is intentionally separate from active relay
/// admission.
#[derive(Clone)]
pub struct StreamRequestObservationAdmission {
    admission: StreamRequestAdmission,
    max_slots: usize,
    max_bytes: usize,
    failure_observer: Option<Arc<dyn crate::PassiveAdmissionFailureObserver>>,
}

impl StreamRequestObservationAdmission {
    /// Creates positive aggregate passive-tap count and byte bounds.
    ///
    /// # Errors
    /// Rejects zero and semaphore-unrepresentable capacities.
    pub fn new(max_taps: usize, max_active_bytes: usize) -> Result<Self, RuntimeError> {
        Ok(Self {
            admission: StreamRequestAdmission::new(max_taps, max_active_bytes)?,
            max_slots: max_taps,
            max_bytes: max_active_bytes,
            failure_observer: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> (usize, usize) {
        self.admission.available_permits()
    }

    /// Attaches product diagnostics to this handle while retaining the same
    /// shared pools. A clone may carry a different pinned request context.
    #[must_use]
    pub fn with_failure_observer(
        mut self,
        observer: Arc<dyn crate::PassiveAdmissionFailureObserver>,
    ) -> Self {
        self.failure_observer = Some(observer);
        self
    }

    fn rejected(
        &self,
        reason: crate::PassiveAdmissionFailureReason,
        slots: usize,
        bytes: Option<usize>,
    ) {
        if let Some(observer) = &self.failure_observer {
            observer.rejected(crate::PassiveAdmissionFailure {
                reason,
                requested_slots: slots,
                requested_bytes: bytes,
                configured_slots: self.max_slots,
                remaining_slots: self.admission.count.available_permits(),
                configured_bytes: self.max_bytes,
                remaining_bytes: self.admission.bytes.maximum_bytes()
                    - self.admission.bytes.used_bytes(),
            });
        }
    }
}

impl crate::PassiveObservationAdmission for StreamRequestObservationAdmission {
    fn try_acquire_slot(&self) -> Option<Box<dyn Send>> {
        match Arc::clone(&self.admission.count).try_acquire_owned() {
            Ok(permit) => Some(Box::new(permit)),
            Err(error) => {
                self.rejected(
                    if matches!(error, tokio::sync::TryAcquireError::Closed) {
                        crate::PassiveAdmissionFailureReason::Unavailable
                    } else {
                        crate::PassiveAdmissionFailureReason::SlotCapacity
                    },
                    1,
                    None,
                );
                None
            }
        }
    }

    fn byte_accounting(&self) -> Arc<dyn crate::BodyStorageAccounting> {
        Arc::new(self.clone())
    }
}

impl crate::BodyStorageAccounting for StreamRequestObservationAdmission {
    fn try_charge(&self, bytes: usize) -> Result<(), crate::BodyStorageChargeError> {
        self.admission.bytes.try_charge(bytes).inspect_err(|_| {
            self.rejected(
                crate::PassiveAdmissionFailureReason::ByteCapacity,
                0,
                Some(bytes),
            );
        })
    }

    fn allocation_failed(&self, requested_capacity: usize) {
        self.rejected(
            crate::PassiveAdmissionFailureReason::AllocationFailed,
            0,
            Some(requested_capacity),
        );
    }
    fn release(&self, bytes: usize) {
        self.admission.bytes.release(bytes);
    }
}

/// Hook-declared sanitized failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum StreamRequestHookFailure {
    /// The processor is unavailable.
    Unavailable,
    /// The processor has no bounded capacity.
    AtCapacity,
    /// Proxy-owned optional screening storage could not be admitted.
    /// Receiver-local admission remains governed by `on_failure` instead.
    ScreeningCapacity(crate::BodyStorageChargeError),
    /// A completed local-response decision could not allocate publication storage.
    PublicationCapacity(crate::BodyStorageChargeError),
    /// Processing failed without a decision.
    Failed,
    /// Message-zero credential preparation failed locally.
    Credential,
}

/// Binding action for a hook failure, deadline, or invalid decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamRequestFailureAction {
    /// Publish the current logical message unchanged.
    Continue,
    /// Suppress the message and deny the stream.
    Deny,
    /// Suppress the message with an integration failure.
    Error,
}

/// Static action for a clean request half-close with no message units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamRequestEmptyAction {
    /// Publish the held request head followed by HTTP end-of-stream.
    Publish,
    /// Keep the head unpublished and deny the request.
    Deny,
}

/// Upstream publication state presented with a request-stream unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamRequestPublicationState {
    /// The request head has not crossed the upstream publication fence.
    HeadHeld,
    /// The request head has crossed, or may have crossed, the fence.
    HeadPublished,
}

/// Payload coverage requested by an effective-upstream observer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamRequestEffectiveMode {
    /// Deliver the complete selected logical message.
    Content,
    /// Deliver linkage and revision metadata without repeating content.
    MetadataOnly,
}

/// Outcome of one effective-upstream projected unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamRequestViewOutcome {
    /// The selected unit was published upstream.
    Published,
    /// Publication began, but the complete envelope was not delivered.
    DeliveryFailed,
    /// The selected unit did not cross its publication fence.
    NotPublished,
}

/// Cloneable attempt-wide sequence allocator shared with the HTTP adapter.
///
/// The adapter assigns the request-head sequence, then constructs this value
/// with [`Self::after_head`]. The relay assigns message and source-completion
/// records from the same sequence space. Adapter-owned trailer records use a
/// clone, preserving one contiguous attempt-wide sequence.
#[derive(Clone)]
pub struct StreamRequestSequence(Arc<AtomicU64>);

impl StreamRequestSequence {
    /// Creates a sequence allocator positioned immediately after `head_sequence`.
    ///
    /// # Errors
    ///
    /// Rejects an exhausted sequence space.
    pub fn after_head(head_sequence: u64) -> Result<Self, RuntimeError> {
        if head_sequence >= u64::MAX - 1 {
            return Err(RuntimeError::LimitExceeded);
        }
        let next = head_sequence + 1;
        Ok(Self(Arc::new(AtomicU64::new(next))))
    }

    /// Allocates the next contiguous source-attempt sequence.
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

/// One complete replacement of the presented logical message.
pub struct StreamRequestReplacement {
    basis_revision: u64,
    bytes: crate::ProcessingPayload,
}

impl StreamRequestReplacement {
    /// Creates a replacement based on the named revision, transferring its
    /// already-admitted allocation through final upstream publication.
    #[must_use]
    pub fn new(basis_revision: u64, bytes: crate::ProcessingPayload) -> Self {
        Self {
            basis_revision,
            bytes,
        }
    }
}

impl fmt::Debug for StreamRequestReplacement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StreamRequestReplacement")
            .field("basis_revision", &self.basis_revision)
            .field("length", &self.bytes.len())
            .finish()
    }
}

/// Final content selected by a continue decision.
pub enum StreamMessageContent {
    /// Publish the original envelope unchanged.
    Retain,
    /// Publish a canonical uncompressed replacement envelope.
    Replace(StreamRequestReplacement),
}

/// Checked credential-only rebinding for an unpublished request head.
/// The original plan identity is retained; only named credential mutations may
/// be removed. Routing, request identity, limits, and transport trust are fixed.
pub struct StreamHeadCredentials {
    original: Arc<http_access_types::ForwardingPlan>,
    plan: Arc<http_access_types::ForwardingPlan>,
    credentials: Option<crate::ForwardingCredentials>,
}

impl StreamHeadCredentials {
    /// Derives a head plan by removing exactly the supplied credential references.
    ///
    /// # Errors
    /// Rejects duplicate or unknown references and invalid resulting plans.
    pub fn new(
        original: Arc<http_access_types::ForwardingPlan>,
        discarded: &[http_access_types::CredentialRef],
    ) -> Result<Self, RuntimeError> {
        for (index, reference) in discarded.iter().enumerate() {
            if discarded[..index].contains(reference)
                || !original
                    .credential_mutations()
                    .iter()
                    .any(|m| m.credential() == reference)
            {
                return Err(RuntimeError::BindingMismatch);
            }
        }
        let plan = if discarded.is_empty() {
            Arc::clone(&original)
        } else {
            Arc::new(crate::rebind_plan_filtered_credentials(
                &original,
                original.request_binding(),
                original.request_body(),
                discarded,
            )?)
        };
        Ok(Self {
            original,
            plan,
            credentials: None,
        })
    }

    /// Returns the exact plan against which retained credentials must be admitted.
    #[must_use]
    pub fn plan(&self) -> Arc<http_access_types::ForwardingPlan> {
        Arc::clone(&self.plan)
    }

    /// Attaches the complete admitted credential program for the derived plan.
    ///
    /// # Errors
    /// Rejects missing, unexpected, or differently bound credentials.
    pub fn bind(
        mut self,
        credentials: Option<crate::ForwardingCredentials>,
    ) -> Result<Self, RuntimeError> {
        if credentials.is_some() == self.plan.credential_mutations().is_empty()
            || credentials
                .as_ref()
                .is_some_and(|c| !c.matches_plan(&self.plan))
        {
            return Err(RuntimeError::BindingMismatch);
        }
        self.credentials = credentials;
        Ok(self)
    }

    pub(crate) fn into_bound_parts(
        self,
        original: &Arc<http_access_types::ForwardingPlan>,
    ) -> Result<
        (
            Arc<http_access_types::ForwardingPlan>,
            Option<crate::ForwardingCredentials>,
        ),
        RuntimeError,
    > {
        if !Arc::ptr_eq(original, &self.original)
            || self.credentials.is_some() == self.plan.credential_mutations().is_empty()
            || self
                .credentials
                .as_ref()
                .is_some_and(|c| !c.matches_plan(&self.plan))
        {
            return Err(RuntimeError::BindingMismatch);
        }
        Ok((self.plan, self.credentials))
    }
}

/// Accepted continuation and its optional active-operation publication fence.
pub struct StreamRequestContinuation {
    content: StreamMessageContent,
    fence: Option<SharedPublicationFence>,
    head_credentials: Option<Box<StreamHeadCredentials>>,
}

impl StreamRequestContinuation {
    /// Binds selected content, an optional exactly-once publication fence, and
    /// a complete credential program for the still-held request head.
    ///
    /// Head credentials are legal only on message zero while the upstream
    /// request head remains unpublished. Runtime rejects them on every later
    /// message rather than allowing a product adapter to mutate published
    /// request metadata.
    #[must_use]
    pub fn new(
        content: StreamMessageContent,
        fence: Option<Box<dyn PublicationFence>>,
        head_credentials: Option<StreamHeadCredentials>,
    ) -> Self {
        Self {
            content,
            fence: fence.map(SharedPublicationFence::new),
            head_credentials: head_credentials.map(Box::new),
        }
    }

    fn into_parts(
        self,
    ) -> (
        StreamMessageContent,
        Option<SharedPublicationFence>,
        Option<Box<StreamHeadCredentials>>,
    ) {
        (self.content, self.fence, self.head_credentials)
    }
}

/// Chain-neutral decision for one complete logical request message.
pub enum StreamRequestDecision {
    /// Continue with retained or replaced content.
    Continue(StreamRequestContinuation),
    /// Return a checked finite HTTP response while the upstream head is held.
    Synthesize(crate::HttpUnitSyntheticResponse),
    /// Suppress this unit and deny the stream.
    Deny,
    /// Apply the binding's failure action.
    Error(StreamRequestHookFailure),
}

/// Borrowed complete decoded request-stream message.
///
/// This view is deliberately non-cloneable and has no revealing `Debug`.
pub struct StreamRequestMessage<'a> {
    framing: StreamRequestFraming,
    compressed_on_wire: bool,
    publication_state: StreamRequestPublicationState,
    sequence: u64,
    revision: u64,
    payload: &'a [u8],
}

impl StreamRequestMessage<'_> {
    /// Returns the selected framing facts.
    #[must_use]
    pub const fn framing(&self) -> StreamRequestFraming {
        self.framing
    }

    /// Reports whether the source envelope body was compressed.
    #[must_use]
    pub const fn compressed_on_wire(&self) -> bool {
        self.compressed_on_wire
    }

    /// Returns the upstream head publication state at presentation time.
    #[must_use]
    pub const fn publication_state(&self) -> StreamRequestPublicationState {
        self.publication_state
    }

    /// Returns the contiguous client-message sequence.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the presented content revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the complete decoded inner request message.
    #[must_use]
    pub const fn payload(&self) -> &[u8] {
        self.payload
    }
}

/// Borrowed effective-upstream projection after active processing.
pub struct StreamRequestEffectiveMessage<'a> {
    framing: StreamRequestFraming,
    source_sequence: u64,
    sequence: u64,
    revision: u64,
    compressed_on_wire: bool,
    publication_state: StreamRequestPublicationState,
    payload: Option<&'a [u8]>,
}

impl StreamRequestEffectiveMessage<'_> {
    /// Returns the validated stream framing and coding facts.
    #[must_use]
    pub const fn framing(&self) -> StreamRequestFraming {
        self.framing
    }
    /// Returns the source-attempt sequence of the producing message.
    #[must_use]
    pub const fn source_sequence(&self) -> u64 {
        self.source_sequence
    }
    /// Returns the effective projection sequence, beginning at zero.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }
    /// Returns the final selected revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }
    /// Reports whether the selected upstream envelope remains compressed.
    #[must_use]
    pub const fn compressed_on_wire(&self) -> bool {
        self.compressed_on_wire
    }
    /// Returns the head publication state at projection time.
    #[must_use]
    pub const fn publication_state(&self) -> StreamRequestPublicationState {
        self.publication_state
    }
    /// Returns content for a full projection, or `None` for metadata-only.
    #[must_use]
    pub const fn payload(&self) -> Option<&[u8]> {
        self.payload
    }
}

/// Completion of one effective-upstream projected unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamRequestViewCompletion {
    source_sequence: u64,
    sequence: u64,
    outcome: StreamRequestViewOutcome,
    integrity: ObservationIntegrity,
    final_revision: u64,
    last_sequence: Option<u64>,
}

impl StreamRequestViewCompletion {
    /// Returns the source message that produced this projection.
    #[must_use]
    pub const fn source_sequence(self) -> u64 {
        self.source_sequence
    }
    /// Returns this terminal record's effective projection sequence.
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }
    /// Returns whether the projected unit was published.
    #[must_use]
    pub const fn outcome(self) -> StreamRequestViewOutcome {
        self.outcome
    }
    /// Returns whether the effective record was admitted by the observer.
    #[must_use]
    pub const fn integrity(self) -> ObservationIntegrity {
        self.integrity
    }
    /// Returns the final selected revision.
    #[must_use]
    pub const fn final_revision(self) -> u64 {
        self.final_revision
    }
    /// Returns the last effective content-record sequence, if one was emitted.
    #[must_use]
    pub const fn last_sequence(self) -> Option<u64> {
        self.last_sequence
    }
}

pub(crate) fn validate_message_replacement(
    grant: Option<usize>,
    decoded_bound: usize,
    revision: u64,
    length: usize,
) -> Result<(), RuntimeError> {
    let Some(grant) = grant else {
        return Err(RuntimeError::InvalidInput);
    };
    if revision != 0 {
        return Err(RuntimeError::InvalidInput);
    }
    if length > grant
        || length > decoded_bound
        || u32::try_from(length).is_err()
        || length.checked_add(ENVELOPE_BYTES).is_none()
    {
        return Err(RuntimeError::LimitExceeded);
    }
    Ok(())
}

/// Per-message cancellation and deadline control.
pub struct StreamRequestMessageControl<'a> {
    max_replacement_bytes: Option<usize>,
    max_decoded_message_bytes: usize,
    storage_accounting: Arc<dyn crate::BodyStorageAccounting>,
    budget: Duration,
    cancellation: &'a ForwardingCancellation,
}

impl StreamRequestMessageControl<'_> {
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

    /// Returns the shared owner for distinct retained processor payload copies.
    #[must_use]
    pub fn storage_accounting(&self) -> Arc<dyn crate::BodyStorageAccounting> {
        Arc::clone(&self.storage_accounting)
    }

    /// Returns the full remaining decision budget at dispatch.
    #[must_use]
    pub const fn budget(&self) -> Duration {
        self.budget
    }

    /// Returns sticky cancellation for timeout, exchange cancellation, and
    /// relay teardown.
    #[must_use]
    pub const fn cancellation(&self) -> &dyn AccessCancellation {
        self.cancellation
    }

    /// Returns an owned clone of the sticky cancellation token for a
    /// processor call that must propagate cancellation before its hook future
    /// is dropped.
    #[must_use]
    pub fn cancellation_handle(&self) -> ForwardingCancellation {
        self.cancellation.clone()
    }
}

/// Object-safe complete-message hook.
pub trait StreamRequestHook: Send + Sync {
    /// Reports expiry of Runtime's processing decision budget. This callback
    /// cannot change the configured failure action and must not block or panic.
    fn decision_timed_out(&self) {}

    /// Supplies independently configured credentials when the held head is
    /// forwarded without processor outputs, including pre-hook admission skips.
    /// This bounded synchronous operation must not resolve secrets or perform I/O.
    ///
    /// # Errors
    /// A credential authority or admission failure remains a publication error.
    fn fallback_head_credentials(&self) -> Result<Option<StreamHeadCredentials>, RuntimeError> {
        Ok(None)
    }

    /// Reports one unit whose optional Runtime screening storage was unavailable.
    /// This notification grants no decision authority and must not block.
    fn capacity_skipped(
        &self,
        _sequence: u64,
        _revision: u64,
        _publication_state: StreamRequestPublicationState,
        _cause: crate::BodyStorageChargeError,
    ) {
    }

    /// Decides one logical message before it is published upstream.
    fn process<'a>(
        &'a self,
        control: StreamRequestMessageControl<'a>,
        message: StreamRequestMessage<'a>,
    ) -> BoxFuture<'a, StreamRequestDecision>;
}

/// Binding construction inputs.
#[derive(Clone, Copy)]
pub struct StreamRequestBindingInput {
    /// Replacement authority, or `None` for retain/deny only.
    pub max_replacement_bytes: Option<usize>,
    /// Maximum time the upstream request head may remain unpublished.
    pub head_hold_budget: Duration,
    /// Per-message processor budget.
    pub decision_budget: Duration,
    /// Failure, deadline, and invalid-result action.
    pub on_failure: StreamRequestFailureAction,
    /// Handling of shared screening count or payload-budget exhaustion.
    pub on_capacity: crate::CapacityAction,
    /// Static policy for a clean stream containing no messages.
    pub on_empty: StreamRequestEmptyAction,
}

/// Binding validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum StreamRequestBindingError {
    /// The head-hold budget is zero.
    #[error("stream request head-hold budget is zero")]
    ZeroHeadHoldBudget,
    /// The head-hold budget exceeds the bounded runtime maximum.
    #[error("stream request head-hold budget is too large")]
    HeadHoldBudgetTooLarge,
    /// The decision budget is zero.
    #[error("stream request decision budget is zero")]
    ZeroDecisionBudget,
    /// The decision budget exceeds the bounded runtime maximum.
    #[error("stream request decision budget is too large")]
    DecisionBudgetTooLarge,
    /// The replacement bound is zero or above the decoded message ceiling.
    #[error("stream request replacement bound is invalid")]
    InvalidReplacementBound,
}

/// Checked request-stream processing authority and failure policy.
pub struct StreamRequestBinding {
    max_replacement_bytes: Option<usize>,
    head_hold_budget: Duration,
    decision_budget: Duration,
    on_failure: StreamRequestFailureAction,
    on_capacity: crate::CapacityAction,
    on_empty: StreamRequestEmptyAction,
}

impl StreamRequestBinding {
    /// Returns the shared screening capacity policy.
    #[must_use]
    pub const fn on_capacity(&self) -> crate::CapacityAction {
        self.on_capacity
    }

    /// Validates one binding against the relay limits.
    ///
    /// # Errors
    ///
    /// Rejects zero or unbounded time budgets and an invalid replacement bound.
    pub fn new(
        input: StreamRequestBindingInput,
        limits: StreamRequestLimits,
    ) -> Result<Self, StreamRequestBindingError> {
        if input.head_hold_budget.is_zero() {
            return Err(StreamRequestBindingError::ZeroHeadHoldBudget);
        }
        if input.head_hold_budget > MAX_PROCESSING_BUDGET {
            return Err(StreamRequestBindingError::HeadHoldBudgetTooLarge);
        }
        if input.decision_budget.is_zero() {
            return Err(StreamRequestBindingError::ZeroDecisionBudget);
        }
        if input.decision_budget > MAX_PROCESSING_BUDGET {
            return Err(StreamRequestBindingError::DecisionBudgetTooLarge);
        }
        if input
            .max_replacement_bytes
            .is_some_and(|bytes| bytes == 0 || bytes > limits.max_decoded_message_bytes())
        {
            return Err(StreamRequestBindingError::InvalidReplacementBound);
        }
        Ok(Self {
            max_replacement_bytes: input.max_replacement_bytes,
            head_hold_budget: input.head_hold_budget,
            decision_budget: input.decision_budget,
            on_failure: input.on_failure,
            on_capacity: input.on_capacity,
            on_empty: input.on_empty,
        })
    }

    /// Returns the replacement ceiling when replacement is granted.
    #[must_use]
    pub const fn max_replacement_bytes(&self) -> Option<usize> {
        self.max_replacement_bytes
    }

    /// Returns the maximum initial request-head hold.
    #[must_use]
    pub const fn head_hold_budget(&self) -> Duration {
        self.head_hold_budget
    }

    /// Returns the per-message decision budget.
    #[must_use]
    pub const fn decision_budget(&self) -> Duration {
        self.decision_budget
    }

    /// Returns the failure action.
    #[must_use]
    pub const fn on_failure(&self) -> StreamRequestFailureAction {
        self.on_failure
    }

    /// Returns the static zero-message half-close action.
    #[must_use]
    pub const fn on_empty(&self) -> StreamRequestEmptyAction {
        self.on_empty
    }
}

/// Pull source for already-admitted downstream request-body chunks.
pub trait StreamRequestSource: Send {
    /// Returns the next nonempty byte chunk or clean HTTP half-close.
    ///
    /// The relay passes its exact source-chunk ceiling. Implementations must
    /// not return a larger chunk and must not poll ahead independently.
    fn next_chunk(
        &mut self,
        max_bytes: usize,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, RuntimeError>>;
}

/// Ordered publication sink for an upstream request.
pub trait StreamRequestSink: Send {
    /// Atomically publishes optional message-zero credentials and the
    /// previously held sanitized request head.
    fn publish_head(
        &mut self,
        head_credentials: Option<StreamHeadCredentials>,
        publication: Option<StreamRequestHeadPublication>,
    ) -> BoxFuture<'_, Result<(), RuntimeError>>;

    /// Publishes an ordered portion of a five-byte-framed envelope.
    ///
    /// Header flags and lengths are checked before publication. Capacity bypass
    /// validates compressed payloads incrementally and aborts the affected
    /// stream if a later portion fails transport validation.
    /// Portions of one envelope are contiguous: another envelope cannot begin
    /// until the previous one finishes. The relay completes its publication
    /// fence only after all portions have been delivered.
    fn publish_envelope<'a>(
        &'a mut self,
        envelope: &'a [u8],
        publication: StreamRequestEnvelopePublication,
    ) -> BoxFuture<'a, Result<(), RuntimeError>>;

    /// Propagates clean HTTP request half-close after every unit is published.
    fn publish_half_close(&mut self) -> BoxFuture<'_, Result<(), RuntimeError>>;

    /// Aborts an already-published upstream stream without blocking.
    fn abort(&mut self, reason: StreamRequestRelayErrorKind);
}

/// Sink-owned exact publication marker for a credential-bearing request head.
///
/// The sink must call [`Self::publication_started`] at the request-head
/// publication boundary. Returning success without crossing the marker is a
/// contract violation. Dropping it before that boundary reports the active
/// operation as not published.
pub struct StreamRequestHeadPublication {
    fence: Option<SharedPublicationFence>,
    crossed: Arc<AtomicBool>,
}

impl StreamRequestHeadPublication {
    /// Crosses the active-operation fence when the credential-bearing head is
    /// irreversibly handed to the HTTP implementation.
    pub fn publication_started(&mut self) {
        if self.crossed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(fence) = self.fence.as_ref() {
            fence.cross();
        }
    }

    /// Reports whether head publication has begun.
    #[must_use]
    pub fn has_started(&self) -> bool {
        self.crossed.load(Ordering::Acquire)
    }
}

/// Sink-owned exact first-byte marker for one selected request envelope.
///
/// The sink must call [`Self::publication_started`] at its direction-specific
/// irreversible publication boundary. Concrete HTTP/2 activation uses h2 DATA
/// scheduler acceptance. Returning success without crossing the marker is a
/// contract violation.
pub struct StreamRequestEnvelopePublication {
    fence: Option<SharedPublicationFence>,
    crossed: Arc<AtomicBool>,
}

impl StreamRequestEnvelopePublication {
    /// Crosses the active-operation fence at irreversible envelope publication.
    pub fn publication_started(&mut self) {
        if self.crossed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(fence) = self.fence.as_ref() {
            fence.cross();
        }
    }

    /// Reports whether publication has begun.
    #[must_use]
    pub fn has_started(&self) -> bool {
        self.crossed.load(Ordering::Acquire)
    }
}

/// Completion of downstream request-stream source consumption.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamRequestSourceCompletion {
    sequence: u64,
    outcome: crate::ForwardingSourceOutcome,
    integrity: ObservationIntegrity,
    last_sequence: Option<u64>,
    dropped_count: u64,
}

impl StreamRequestSourceCompletion {
    /// Returns this terminal record's attempt-wide sequence.
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }
    /// Returns how downstream source consumption ended.
    #[must_use]
    pub const fn outcome(self) -> crate::ForwardingSourceOutcome {
        self.outcome
    }

    /// Returns whether every logical source record was admitted by the observer.
    #[must_use]
    pub const fn integrity(self) -> ObservationIntegrity {
        self.integrity
    }

    /// Returns the last logical-message sequence, if any.
    #[must_use]
    pub const fn last_sequence(self) -> Option<u64> {
        self.last_sequence
    }

    /// Returns the bounded count of locally dropped message observations.
    #[must_use]
    pub const fn dropped_count(self) -> u64 {
        self.dropped_count
    }
}

/// Fate of the upstream request stream owned by the relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamRequestDeliveryOutcome {
    /// Head, accepted envelopes, and HTTP half-close were published.
    Delivered,
    /// The exchange owner cancelled the relay.
    Cancelled,
    /// Policy denied a logical message.
    PolicyDenied,
    /// Policy selected a complete local HTTP response before head publication.
    Synthesized,
    /// Framing, processing, or upstream publication failed.
    Failed,
}

/// Exactly-once upstream request-delivery terminal event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamRequestDeliveryCompletion {
    outcome: StreamRequestDeliveryOutcome,
    head_published: bool,
    published_messages: u64,
}

impl StreamRequestDeliveryCompletion {
    /// Returns the terminal delivery outcome.
    #[must_use]
    pub const fn outcome(self) -> StreamRequestDeliveryOutcome {
        self.outcome
    }

    /// Reports whether the held head crossed its publication fence.
    #[must_use]
    pub const fn head_published(self) -> bool {
        self.head_published
    }

    /// Returns the number of logical envelopes published upstream.
    #[must_use]
    pub const fn published_messages(self) -> u64 {
        self.published_messages
    }
}

/// Best-effort source observation and exactly-once terminal reporting.
pub trait StreamRequestObservation: Send {
    /// Tries to admit one complete decoded client message without blocking.
    fn try_source_message(&mut self, message: StreamRequestMessage<'_>) -> ObservationDelivery;

    /// Selects whether effective-upstream units carry content or metadata only.
    fn effective_mode(&self) -> Option<StreamRequestEffectiveMode>;

    /// Tries to admit one final selected upstream message without blocking.
    fn try_effective_message(
        &mut self,
        message: StreamRequestEffectiveMessage<'_>,
    ) -> ObservationDelivery;

    /// Receives exactly one terminal marker for each selected effective unit.
    fn view_complete(&mut self, completion: StreamRequestViewCompletion);

    /// Receives exactly one request-source terminal event.
    fn source_complete(&mut self, completion: StreamRequestSourceCompletion);

    /// Receives exactly one upstream request-delivery terminal event.
    fn delivery_complete(&mut self, completion: StreamRequestDeliveryCompletion);
}

/// Sanitized terminal relay failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum StreamRequestRelayErrorKind {
    /// This operation reached its configured retained-storage limit.
    RequestAtCapacity,
    /// A local screening allocation could not be created.
    StorageUnavailable,
    /// The request quota subject could not admit optional screening storage.
    QuotaSubjectAtCapacity,
    /// Shared count/byte admission was exhausted.
    AtCapacity,
    /// The exchange owner cancelled the relay.
    Cancelled,
    /// The downstream request source failed.
    SourceFailed,
    /// The upstream sink failed.
    SinkFailed,
    /// Message-zero credential preparation or publication failed locally.
    HeadCredentialFailed,
    /// An internal relay worker terminated without a result.
    InternalFailure,
    /// The source returned an empty or over-limit chunk.
    InvalidSourceChunk,
    /// Envelope flags are invalid for the selected profile.
    InvalidEnvelopeFlags,
    /// The encoded envelope body exceeds its configured ceiling.
    EncodedMessageTooLarge,
    /// The HTTP body ended with an incomplete envelope.
    IncompleteEnvelope,
    /// A compressed flag conflicts with the selected coding header.
    MessageCodingMismatch,
    /// A gzip message was malformed.
    MalformedCompressedMessage,
    /// Decoded content exceeded its configured ceiling.
    DecodedMessageTooLarge,
    /// The per-message decision deadline elapsed.
    DecisionDeadlineExceeded,
    /// The first complete unit did not resolve before the head-hold deadline.
    HeadHoldDeadlineExceeded,
    /// The hook failed without a usable decision.
    HookFailed,
    /// The hook returned content outside its granted authority.
    InvalidDecision,
    /// The sink returned success without marking the first written byte.
    PublicationContractViolation,
    /// Policy denied one logical message.
    Denied,
}

/// Relay error plus publication-fence state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamRequestRelayError {
    kind: StreamRequestRelayErrorKind,
    head_published: bool,
}

impl StreamRequestRelayError {
    /// Returns the sanitized failure category.
    #[must_use]
    pub const fn kind(self) -> StreamRequestRelayErrorKind {
        self.kind
    }

    /// Reports whether the request head crossed, or may have crossed, its
    /// publication fence. An ordinary HTTP synthetic response is legal only
    /// while this is false.
    #[must_use]
    pub const fn head_published(self) -> bool {
        self.head_published
    }
}

impl fmt::Display for StreamRequestRelayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "request stream relay failed: {:?}", self.kind)
    }
}

impl std::error::Error for StreamRequestRelayError {}

/// Successful request-stream relay summary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamRequestRelayReport {
    published_messages: u64,
}

/// Terminal result of a request-stream relay.
pub enum StreamRequestRelayOutcome {
    /// The request head, accepted messages, and half-close were forwarded.
    Forwarded(StreamRequestRelayReport),
    /// A checked local response was selected before upstream publication.
    Synthetic(crate::HttpUnitSyntheticResponse),
}

impl fmt::Debug for StreamRequestRelayOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forwarded(report) => formatter.debug_tuple("Forwarded").field(report).finish(),
            Self::Synthetic(_) => formatter.write_str("Synthetic(..)"),
        }
    }
}

impl StreamRequestRelayOutcome {
    /// Returns the number of envelopes published before terminal success.
    #[must_use]
    pub const fn published_messages(&self) -> u64 {
        match self {
            Self::Forwarded(report) => report.published_messages(),
            Self::Synthetic(_) => 0,
        }
    }
}

impl StreamRequestRelayReport {
    /// Returns the number of logical envelopes published upstream.
    #[must_use]
    pub const fn published_messages(self) -> u64 {
        self.published_messages
    }
}

/// Single-use generic request-stream relay.
pub struct StreamRequestRelay {
    framing: StreamRequestFraming,
    limits: StreamRequestLimits,
    binding: StreamRequestBinding,
    hook: Arc<dyn StreamRequestHook>,
    cancellation: ForwardingCancellation,
    admission: StreamRequestAdmission,
    sequence: StreamRequestSequence,
    synthetic_validation: Option<StreamRequestSyntheticAuthority>,
}

/// Request-bound authority for validating a pre-head synthetic response.
///
/// Obtain this capability from [`crate::RuntimeRequest`] before transferring
/// the request into a standalone exchange. It cannot be constructed from
/// detached response data.
pub struct StreamRequestSyntheticAuthority {
    clock: Arc<dyn crate::Clock>,
    absolute_deadline_millis: u64,
    head_request: bool,
    request_brand: Arc<()>,
}

impl StreamRequestSyntheticAuthority {
    pub(crate) fn new(
        clock: Arc<dyn crate::Clock>,
        absolute_deadline_millis: u64,
        head_request: bool,
        request_brand: Arc<()>,
    ) -> Self {
        Self {
            clock,
            absolute_deadline_millis,
            head_request,
            request_brand,
        }
    }
}

/// Single-use request-owned activation for an explicitly selected
/// Connect/gRPC request stream.
///
/// The product selects the profile and supplies the neutral hook. Runtime
/// revalidates the sanitized HTTP headers before any upstream publication and
/// owns envelope reassembly, coding, ordering, and re-encoding.
pub struct StreamRequestProcessing {
    framing: StreamRequestFraming,
    limits: StreamRequestLimits,
    binding: StreamRequestBinding,
    hook: Arc<dyn StreamRequestHook>,
    admission: StreamRequestAdmission,
    sequence: StreamRequestSequence,
    observation: Option<Box<dyn StreamRequestObservation>>,
    synthetic_validation: Option<StreamRequestSyntheticAuthority>,
}

impl StreamRequestProcessing {
    /// Binds one explicitly selected stream profile to one forwarding request.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        framing: StreamRequestFraming,
        limits: StreamRequestLimits,
        binding: StreamRequestBinding,
        hook: Arc<dyn StreamRequestHook>,
        admission: StreamRequestAdmission,
        sequence: StreamRequestSequence,
        observation: Option<Box<dyn StreamRequestObservation>>,
    ) -> Self {
        Self {
            framing,
            limits,
            binding,
            hook,
            admission,
            sequence,
            observation,
            synthetic_validation: None,
        }
    }

    pub(crate) fn bind_synthetic_validation(
        &mut self,
        clock: Arc<dyn crate::Clock>,
        absolute_deadline_millis: u64,
        head_request: bool,
        request_brand: Arc<()>,
    ) -> Result<(), RuntimeError> {
        if self.synthetic_validation.is_some() {
            return Err(RuntimeError::BindingMismatch);
        }
        self.synthetic_validation = Some(StreamRequestSyntheticAuthority::new(
            clock,
            absolute_deadline_millis,
            head_request,
            request_brand,
        ));
        Ok(())
    }

    pub(crate) fn validate_headers(
        &self,
        headers: &[HeaderField],
    ) -> Result<(), StreamRequestFramingError> {
        let actual = StreamRequestFraming::from_headers(self.framing.profile(), headers)?;
        if actual == self.framing {
            Ok(())
        } else {
            Err(StreamRequestFramingError::UnsupportedMessageCoding)
        }
    }

    pub(crate) fn into_parts(
        self,
        cancellation: ForwardingCancellation,
    ) -> (
        StreamRequestRelay,
        Option<Box<dyn StreamRequestObservation>>,
    ) {
        let relay = StreamRequestRelay::new(
            self.framing,
            self.limits,
            self.binding,
            self.hook,
            cancellation,
            self.admission,
            self.sequence,
        );
        let relay = match self.synthetic_validation {
            Some(authority) => relay.with_synthetic_authority(authority),
            None => relay,
        };
        (relay, self.observation)
    }
}

/// One passive-only Connect/gRPC request observation attached independently
/// of active processing.
///
/// Runtime forwards the original HTTP/2 head, DATA, and trailers unchanged.
/// A detached bounded worker parses copied chunk handles and invokes the
/// nonblocking observation callbacks. Any framing, coding, allocation, or
/// queue failure permanently gaps this observation without affecting traffic.
pub struct StreamRequestObservationProcessing {
    profile: StreamFramingProfile,
    limits: StreamRequestLimits,
    admission: Arc<dyn crate::PassiveObservationAdmission>,
    sequence: StreamRequestSequence,
    observation: Box<dyn StreamRequestObservation>,
}

impl StreamRequestObservationProcessing {
    /// Binds one expected logical framing profile and passive observer.
    #[must_use]
    pub fn new(
        profile: StreamFramingProfile,
        limits: StreamRequestLimits,
        admission: Arc<dyn crate::PassiveObservationAdmission>,
        sequence: StreamRequestSequence,
        observation: Box<dyn StreamRequestObservation>,
    ) -> Self {
        Self {
            profile,
            limits,
            admission,
            sequence,
            observation,
        }
    }

    pub(crate) fn attach(
        self,
        headers: &[HeaderField],
        cancellation: ForwardingCancellation,
    ) -> StreamRequestPassiveTap {
        let framing = StreamRequestFraming::from_headers(self.profile, headers);
        let permit = self.admission.try_acquire_slot();
        let accounting = self.admission.byte_accounting();
        let admitted = permit.is_some();
        let (chunks, receiver) = mpsc::channel(self.limits.passive_queue_capacity());
        let (terminal, terminal_receiver) = watch::channel(None);
        let dropped = Arc::new(AtomicU64::new(0));
        drop(tokio::spawn(run_passive_stream_observation(
            framing,
            self.limits,
            permit,
            Arc::clone(&accounting),
            self.sequence,
            self.observation,
            receiver,
            terminal_receiver,
            Arc::clone(&dropped),
            cancellation,
        )));
        StreamRequestPassiveTap {
            chunks: admitted.then_some(chunks),
            accounting,
            source_chunk_ceiling: self.limits.max_source_chunk_bytes(),
            terminal,
            dropped,
            completed: false,
        }
    }
}

pub(crate) enum StreamRequestAttachment {
    Active(StreamRequestProcessing),
    Observe(StreamRequestObservationProcessing),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PassivePublicationStatus {
    Pending,
    Published,
    Delivered,
    FailedBeforePublication,
    FailedAfterPublication,
}

#[derive(Clone)]
pub(crate) struct StreamRequestPassivePublicationSignal {
    status: watch::Sender<PassivePublicationStatus>,
}

#[derive(Clone)]
pub(crate) struct StreamRequestPassivePublication {
    status: watch::Receiver<PassivePublicationStatus>,
}

pub(crate) fn stream_request_passive_publication() -> (
    StreamRequestPassivePublicationSignal,
    StreamRequestPassivePublication,
) {
    let (status, receiver) = watch::channel(PassivePublicationStatus::Pending);
    (
        StreamRequestPassivePublicationSignal { status },
        StreamRequestPassivePublication { status: receiver },
    )
}

impl StreamRequestPassivePublicationSignal {
    pub(crate) fn publication_started(&self) {
        self.status
            .send_replace(PassivePublicationStatus::Published);
    }

    pub(crate) fn finish(&self, delivered: bool) {
        let published = matches!(
            *self.status.borrow(),
            PassivePublicationStatus::Published | PassivePublicationStatus::Delivered
        );
        self.status.send_replace(match (published, delivered) {
            (_, true) => PassivePublicationStatus::Delivered,
            (true, false) => PassivePublicationStatus::FailedAfterPublication,
            (false, false) => PassivePublicationStatus::FailedBeforePublication,
        });
    }
}

impl StreamRequestPassivePublication {
    async fn publication_started(mut self) -> bool {
        loop {
            match *self.status.borrow() {
                PassivePublicationStatus::Pending => {}
                PassivePublicationStatus::Published
                | PassivePublicationStatus::Delivered
                | PassivePublicationStatus::FailedAfterPublication => return true,
                PassivePublicationStatus::FailedBeforePublication => return false,
            }
            if self.status.changed().await.is_err() {
                return false;
            }
        }
    }

    async fn delivered(mut self) -> bool {
        loop {
            match *self.status.borrow() {
                PassivePublicationStatus::Pending | PassivePublicationStatus::Published => {}
                PassivePublicationStatus::Delivered => return true,
                PassivePublicationStatus::FailedBeforePublication
                | PassivePublicationStatus::FailedAfterPublication => return false,
            }
            if self.status.changed().await.is_err() {
                return false;
            }
        }
    }
}

struct PassiveStreamChunk {
    bytes: Bytes,
    _charge: StorageCharge,
    publication: StreamRequestPassivePublication,
}

struct PassiveStreamContribution {
    remaining: usize,
    publication: StreamRequestPassivePublication,
}

#[derive(Clone)]
struct PassiveStreamTerminal {
    outcome: crate::ForwardingSourceOutcome,
    publication: Option<StreamRequestPassivePublication>,
}

pub(crate) struct StreamRequestPassiveTap {
    chunks: Option<mpsc::Sender<PassiveStreamChunk>>,
    accounting: Arc<dyn crate::BodyStorageAccounting>,
    source_chunk_ceiling: usize,
    terminal: watch::Sender<Option<PassiveStreamTerminal>>,
    dropped: Arc<AtomicU64>,
    completed: bool,
}

impl StreamRequestPassiveTap {
    pub(crate) fn try_chunk(&mut self, bytes: Bytes, publication: StreamRequestPassivePublication) {
        let Some(chunks) = self.chunks.as_ref() else {
            return;
        };
        // Source Bytes may be a slice of a larger forwarding chunk. Charge the
        // bounded source chunk ceiling while this independent queue retains it.
        let charge = StorageCharge::new(Arc::clone(&self.accounting), self.source_chunk_ceiling);
        let delivered = if bytes.len() <= self.source_chunk_ceiling {
            charge.is_ok_and(|charge| {
                chunks
                    .try_send(PassiveStreamChunk {
                        bytes,
                        _charge: charge,
                        publication,
                    })
                    .is_ok()
            })
        } else {
            false
        };
        if !delivered {
            self.dropped
                .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                    Some(value.saturating_add(1).min(MAX_OBSERVATION_DROPPED_COUNT))
                })
                .ok();
            // Without an explicit resynchronization point, one missing DATA
            // fragment makes every later length prefix ambiguous.
            self.chunks.take();
        }
    }

    pub(crate) fn source_complete(
        &mut self,
        outcome: crate::ForwardingSourceOutcome,
        publication: Option<StreamRequestPassivePublication>,
    ) {
        if self.completed {
            return;
        }
        self.completed = true;
        self.chunks.take();
        self.terminal.send_replace(Some(PassiveStreamTerminal {
            outcome,
            publication,
        }));
    }
}

impl Drop for StreamRequestPassiveTap {
    fn drop(&mut self) {
        self.source_complete(crate::ForwardingSourceOutcome::PolicyCancelled, None);
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_passive_stream_observation(
    framing: Result<StreamRequestFraming, StreamRequestFramingError>,
    limits: StreamRequestLimits,
    permit: Option<Box<dyn Send>>,
    accounting: Arc<dyn crate::BodyStorageAccounting>,
    sequence: StreamRequestSequence,
    mut observer: Box<dyn StreamRequestObservation>,
    chunks: mpsc::Receiver<PassiveStreamChunk>,
    mut terminal: watch::Receiver<Option<PassiveStreamTerminal>>,
    externally_dropped: Arc<AtomicU64>,
    cancellation: ForwardingCancellation,
) {
    // Queue and parser storage must die before their admission lease.
    let permit_lease = permit;
    let mut chunks = chunks;
    let mut observation = OptionalObservation(Some(observer.as_mut()));
    let effective_mode = observation.effective_mode();
    let mut state = RelayState::new(limits, sequence, effective_mode, accounting).ok();
    if let Some(state) = state.as_mut() {
        state.head_published = true;
    }
    let framing = framing.ok();
    let mut semantic_live = framing.is_some() && state.is_some() && permit_lease.is_some();
    // Decoding a received message is bounded work. Its own token lets it
    // finish after the exchange is cancelled, including when a product
    // cancels a normally completed exchange before this observer catches up.
    let decode_cancel = ForwardingCancellation::new();
    let mut contributions = VecDeque::<PassiveStreamContribution>::new();

    while let Some(chunk) = recv_until_cancelled(&cancellation, &mut chunks).await {
        if !semantic_live {
            continue;
        }
        let state = state.as_mut().expect("live passive parser has state");
        if chunk.bytes.is_empty() {
            if state.empty_chunk().is_err() {
                semantic_live = false;
                state.release_buffer();
                contributions.clear();
            }
            continue;
        }
        state.consecutive_empty_chunks = 0;
        contributions.push_back(PassiveStreamContribution {
            remaining: chunk.bytes.len(),
            publication: chunk.publication,
        });
        if state.append(&chunk.bytes).is_err() {
            semantic_live = false;
            state.release_buffer();
            contributions.clear();
            continue;
        }
        loop {
            let envelope =
                match state.next_envelope(framing.expect("live parser has framing"), limits) {
                    Ok(Some(envelope)) => envelope,
                    Ok(None) => break,
                    Err(_) => {
                        semantic_live = false;
                        break;
                    }
                };
            let Some(publications) =
                take_passive_publications(&mut contributions, envelope.wire.len())
            else {
                semantic_live = false;
                break;
            };
            let Ok(decoded) = decode_message(
                &envelope,
                framing.expect("live parser has framing"),
                limits,
                &decode_cancel,
                None,
            )
            .await
            else {
                semantic_live = false;
                break;
            };
            let Ok(source_sequence) = state.next_message_sequence() else {
                semantic_live = false;
                break;
            };
            state.observe(
                &mut observation,
                envelope.message(
                    framing.expect("live parser has framing"),
                    source_sequence,
                    StreamRequestPublicationState::HeadPublished,
                    decoded.as_ref(),
                ),
            );
            state.start_effective(source_sequence);
            let selected = SelectedWire::Retained(envelope.wire.as_ref());
            state.observe_effective(
                &mut observation,
                framing.expect("live parser has framing"),
                source_sequence,
                decoded.as_ref(),
                &selected,
            );
            let mut published = false;
            let mut delivered = true;
            for publication in publications {
                published |=
                    until_cancelled(&cancellation, publication.clone().publication_started())
                        .await
                        .unwrap_or(false);
                delivered &= until_cancelled(&cancellation, publication.delivered())
                    .await
                    .unwrap_or(false);
            }
            if published {
                state.published_messages = state.published_messages.saturating_add(1);
            }
            state.complete_effective(
                &mut observation,
                match (published, delivered) {
                    (false, _) => StreamRequestViewOutcome::NotPublished,
                    (true, true) => StreamRequestViewOutcome::Published,
                    (true, false) => StreamRequestViewOutcome::DeliveryFailed,
                },
            );
        }
        if !semantic_live {
            state.release_buffer();
            contributions.clear();
        }
    }

    let terminal = loop {
        if let Some(value) = terminal.borrow().clone() {
            break value;
        }
        if !matches!(
            until_cancelled(&cancellation, terminal.changed()).await,
            Some(Ok(()))
        ) {
            break PassiveStreamTerminal {
                outcome: crate::ForwardingSourceOutcome::PolicyCancelled,
                publication: None,
            };
        }
    };
    let Some(mut state) = state else {
        return;
    };
    let external_drops = externally_dropped.load(Ordering::Acquire);
    if !semantic_live || !state.buffer.is_empty() || framing.is_none() || permit_lease.is_none() {
        state.dropped_count = state
            .dropped_count
            .saturating_add(external_drops.max(1))
            .min(MAX_OBSERVATION_DROPPED_COUNT);
    } else {
        state.dropped_count = state
            .dropped_count
            .saturating_add(external_drops)
            .min(MAX_OBSERVATION_DROPPED_COUNT);
    }
    notify_source_complete(&mut observation, &state, terminal.outcome);
    let delivered = match terminal.publication {
        Some(publication) => until_cancelled(&cancellation, publication.delivered())
            .await
            .unwrap_or(false),
        None => false,
    };
    notify_delivery(
        &mut observation,
        StreamRequestDeliveryCompletion {
            outcome: if terminal.outcome == crate::ForwardingSourceOutcome::PolicyCancelled {
                StreamRequestDeliveryOutcome::Cancelled
            } else if terminal.outcome == crate::ForwardingSourceOutcome::Complete && delivered {
                StreamRequestDeliveryOutcome::Delivered
            } else {
                StreamRequestDeliveryOutcome::Failed
            },
            head_published: true,
            published_messages: state.published_messages,
        },
    );
}

fn take_passive_publications(
    contributions: &mut VecDeque<PassiveStreamContribution>,
    mut bytes: usize,
) -> Option<Vec<StreamRequestPassivePublication>> {
    let mut publications = Vec::new();
    while bytes != 0 {
        let contribution = contributions.front_mut()?;
        let consumed = contribution.remaining.min(bytes);
        if consumed == 0 {
            contributions.pop_front();
            continue;
        }
        publications.push(contribution.publication.clone());
        contribution.remaining -= consumed;
        bytes -= consumed;
        if contribution.remaining == 0 {
            contributions.pop_front();
        }
    }
    Some(publications)
}

impl StreamRequestRelay {
    /// Binds checked framing, limits, processing, cancellation, and admission.
    #[must_use]
    pub fn new(
        framing: StreamRequestFraming,
        limits: StreamRequestLimits,
        binding: StreamRequestBinding,
        hook: Arc<dyn StreamRequestHook>,
        cancellation: ForwardingCancellation,
        admission: StreamRequestAdmission,
        sequence: StreamRequestSequence,
    ) -> Self {
        Self {
            framing,
            limits,
            binding,
            hook,
            cancellation,
            admission,
            sequence,
            synthetic_validation: None,
        }
    }

    /// Grants validation authority for message-zero HTTP synthesis.
    ///
    /// Direct adapters must use authority derived from the exact still-unread
    /// request body presented by `source`; this capability is not transferable
    /// between request streams.
    #[must_use]
    pub fn with_synthetic_authority(mut self, authority: StreamRequestSyntheticAuthority) -> Self {
        self.synthetic_validation = Some(authority);
        self
    }

    /// Relays one downstream HTTP request stream with one-unit backpressure.
    ///
    /// The source is not polled again while a complete unit is held by the
    /// hook or sink. The upstream head is published immediately before the
    /// first accepted envelope, or immediately before half-close for a clean
    /// zero-message request. An explicit capacity continuation uses bounded
    /// framing validation for one unit, then retries screening at its next
    /// boundary without waiting for capacity.
    ///
    /// # Errors
    ///
    /// Returns a sanitized relay error for admission, source/framing,
    /// processing, cancellation, deadline, or upstream-publication failure.
    #[allow(clippy::too_many_lines)]
    pub async fn run<S, K>(
        self,
        source: &mut S,
        sink: &mut K,
        observation: Option<&mut dyn StreamRequestObservation>,
    ) -> Result<StreamRequestRelayOutcome, StreamRequestRelayError>
    where
        S: StreamRequestSource + ?Sized,
        K: StreamRequestSink + ?Sized,
    {
        let mut observation = OptionalObservation(observation);
        let effective_mode = observation.effective_mode();
        let mut state = RelayState::new(
            self.limits,
            self.sequence.clone(),
            effective_mode,
            self.admission.bytes.clone(),
        )?;
        let admission = self.admission.try_acquire();
        let mut permit = match admission {
            Ok(permit) => Some(permit),
            Err(_) if self.binding.on_capacity == crate::CapacityAction::Continue => None,
            Err(kind) => {
                notify_source_complete(
                    &mut observation,
                    &state,
                    crate::ForwardingSourceOutcome::PolicyCancelled,
                );
                notify_delivery_complete(&mut observation, &state, kind);
                return Err(state.error(kind));
            }
        };
        let Some(head_deadline) = Instant::now().checked_add(self.binding.head_hold_budget) else {
            let kind = StreamRequestRelayErrorKind::HeadHoldDeadlineExceeded;
            notify_source_complete(
                &mut observation,
                &state,
                crate::ForwardingSourceOutcome::PolicyCancelled,
            );
            notify_delivery_complete(&mut observation, &state, kind);
            return Err(state.error(kind));
        };
        let result = self
            .drive(
                source,
                sink,
                &mut observation,
                &mut state,
                head_deadline,
                &mut permit,
            )
            .await;
        match result {
            Ok(StreamRequestDriveOutcome::Forwarded) => {
                notify_source_complete(
                    &mut observation,
                    &state,
                    crate::ForwardingSourceOutcome::Complete,
                );
                let half_close =
                    await_with_cancellation(&self.cancellation, sink.publish_half_close()).await;
                if !matches!(half_close, Ok(Ok(()))) {
                    let kind = match half_close {
                        Err(()) => StreamRequestRelayErrorKind::Cancelled,
                        Ok(Err(_)) => StreamRequestRelayErrorKind::SinkFailed,
                        Ok(Ok(())) => unreachable!("successful half-close handled above"),
                    };
                    if state.head_published {
                        sink.abort(kind);
                    }
                    notify_delivery_complete(&mut observation, &state, kind);
                    return Err(state.error(kind));
                }
                notify_delivery(
                    &mut observation,
                    StreamRequestDeliveryCompletion {
                        outcome: StreamRequestDeliveryOutcome::Delivered,
                        head_published: state.head_published,
                        published_messages: state.published_messages,
                    },
                );
                Ok(StreamRequestRelayOutcome::Forwarded(
                    StreamRequestRelayReport {
                        published_messages: state.published_messages,
                    },
                ))
            }
            Ok(StreamRequestDriveOutcome::Synthetic(response)) => {
                state.complete_effective(&mut observation, StreamRequestViewOutcome::NotPublished);
                notify_source_complete(
                    &mut observation,
                    &state,
                    crate::ForwardingSourceOutcome::PolicyCancelled,
                );
                notify_delivery(
                    &mut observation,
                    StreamRequestDeliveryCompletion {
                        outcome: StreamRequestDeliveryOutcome::Synthesized,
                        head_published: false,
                        published_messages: 0,
                    },
                );
                Ok(StreamRequestRelayOutcome::Synthetic(response))
            }
            Err(kind) => {
                state.complete_effective(
                    &mut observation,
                    if state.partial_publication {
                        StreamRequestViewOutcome::DeliveryFailed
                    } else {
                        StreamRequestViewOutcome::NotPublished
                    },
                );
                let source_outcome = if state.source_eof
                    && kind != StreamRequestRelayErrorKind::IncompleteEnvelope
                {
                    crate::ForwardingSourceOutcome::Complete
                } else {
                    match kind {
                        StreamRequestRelayErrorKind::EncodedMessageTooLarge
                        | StreamRequestRelayErrorKind::DecodedMessageTooLarge => {
                            crate::ForwardingSourceOutcome::Truncated
                        }
                        StreamRequestRelayErrorKind::SourceFailed
                        | StreamRequestRelayErrorKind::InvalidSourceChunk
                        | StreamRequestRelayErrorKind::InvalidEnvelopeFlags
                        | StreamRequestRelayErrorKind::IncompleteEnvelope
                        | StreamRequestRelayErrorKind::MessageCodingMismatch
                        | StreamRequestRelayErrorKind::MalformedCompressedMessage => {
                            crate::ForwardingSourceOutcome::TransportFailure
                        }
                        _ => crate::ForwardingSourceOutcome::PolicyCancelled,
                    }
                };
                notify_source_complete(&mut observation, &state, source_outcome);
                if state.head_published {
                    sink.abort(kind);
                }
                notify_delivery_complete(&mut observation, &state, kind);
                Err(state.error(kind))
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
        head_deadline: Instant,
        permit: &mut Option<OwnedSemaphorePermit>,
    ) -> Result<StreamRequestDriveOutcome, StreamRequestRelayErrorKind>
    where
        S: StreamRequestSource + ?Sized,
        K: StreamRequestSink + ?Sized,
    {
        loop {
            if permit.is_none() {
                *permit = self.admission.try_acquire().ok();
                if permit.is_none()
                    && self
                        .bypass_one(source, sink, observation, state, head_deadline)
                        .await?
                {
                    continue;
                }
            }
            loop {
                let envelope = match state.next_envelope(self.framing, self.limits) {
                    Ok(Some(envelope)) => envelope,
                    Ok(None) => break,
                    Err(StreamRequestRelayErrorKind::AtCapacity)
                        if self.binding.on_capacity == crate::CapacityAction::Continue =>
                    {
                        self.bypass_one(source, sink, observation, state, head_deadline)
                            .await?;
                        continue;
                    }
                    Err(kind) => return Err(kind),
                };
                let payload = decode_message(
                    &envelope,
                    self.framing,
                    self.limits,
                    &self.cancellation,
                    (!state.head_published).then_some(head_deadline),
                )
                .await;
                let payload = match payload {
                    Ok(payload) => payload,
                    Err(StreamRequestRelayErrorKind::AtCapacity)
                        if self.binding.on_capacity == crate::CapacityAction::Continue =>
                    {
                        self.bypass_retained(&envelope, sink, observation, state, head_deadline)
                            .await?;
                        continue;
                    }
                    Err(kind) => return Err(kind),
                };
                let sequence = state.next_message_sequence()?;
                let publication_state = state.publication_state();
                let message =
                    envelope.message(self.framing, sequence, publication_state, payload.as_ref());
                state.observe(observation, message);
                state.start_effective(sequence);
                let mut capacity_skipped = false;
                let decision = self
                    .decide(
                        &envelope,
                        payload.as_ref(),
                        sequence,
                        publication_state,
                        (!state.head_published).then_some(head_deadline),
                        !state.head_published && state.published_messages == 0,
                        &mut capacity_skipped,
                    )
                    .await?;
                let (selected, fence, head_credentials, head_fence) = match self.select_wire(
                    &envelope,
                    decision,
                    !state.head_published && state.published_messages == 0,
                )? {
                    SelectedDecision::Publish {
                        wire,
                        fence,
                        head_credentials,
                        head_fence,
                    } => (wire, fence, head_credentials, head_fence),
                    SelectedDecision::Synthesize(response) => {
                        return Ok(StreamRequestDriveOutcome::Synthetic(response));
                    }
                };
                state.observe_effective(
                    observation,
                    self.framing,
                    sequence,
                    payload.as_ref(),
                    &selected,
                );
                if capacity_skipped && let Some(pending) = &mut state.pending_effective {
                    pending.integrity = ObservationIntegrity::Gap;
                }
                if !state.head_published {
                    if self.cancellation.is_cancelled() {
                        return Err(StreamRequestRelayErrorKind::Cancelled);
                    }
                    let head_credentials = match head_credentials {
                        Some(credentials) => Some(credentials),
                        None => self
                            .hook
                            .fallback_head_credentials()
                            .map_err(head_publication_error)?
                            .map(Box::new),
                    };
                    let credential_head = head_credentials.is_some();
                    let head_crossed = credential_head.then(|| Arc::new(AtomicBool::new(false)));
                    let publication =
                        head_crossed
                            .as_ref()
                            .map(|crossed| StreamRequestHeadPublication {
                                fence: head_fence,
                                crossed: Arc::clone(crossed),
                            });
                    let result = await_with_cancellation(
                        &self.cancellation,
                        sink.publish_head(
                            head_credentials.map(|credentials| *credentials),
                            publication,
                        ),
                    )
                    .await;
                    let crossed = head_crossed
                        .as_ref()
                        .is_some_and(|crossed| crossed.load(Ordering::Acquire));
                    match result {
                        Err(()) => {
                            state.head_published = head_crossed.is_none() || crossed;
                            return Err(StreamRequestRelayErrorKind::Cancelled);
                        }
                        Ok(Err(error)) => {
                            let kind = head_publication_error(error);
                            state.head_published = head_crossed.is_none()
                                || crossed
                                || matches!(kind, StreamRequestRelayErrorKind::SinkFailed);
                            return Err(kind);
                        }
                        Ok(Ok(())) => {}
                    }
                    if head_crossed
                        .as_ref()
                        .is_some_and(|crossed| !crossed.load(Ordering::Acquire))
                    {
                        state.head_published = true;
                        return Err(StreamRequestRelayErrorKind::PublicationContractViolation);
                    }
                    state.head_published = true;
                }
                if let Err((kind, published)) =
                    publish_selected(&self.cancellation, sink, &selected, fence.as_ref()).await
                {
                    if published {
                        state.complete_effective(
                            observation,
                            StreamRequestViewOutcome::DeliveryFailed,
                        );
                    }
                    return Err(kind);
                }
                state.published_messages = state
                    .published_messages
                    .checked_add(1)
                    .ok_or(StreamRequestRelayErrorKind::EncodedMessageTooLarge)?;
                state.complete_effective(observation, StreamRequestViewOutcome::Published);
            }

            let next = if state.source_eof {
                None
            } else if let Some((chunk, offset)) = state.pending_chunk.take() {
                // The forwarding lane retained the original source allocation.
                // Compact only its remaining tail before screening readmission;
                // a rare large bypass must not charge an unrelated small unit.
                let tail = &chunk[offset..];
                let mut remainder = Vec::new();
                remainder
                    .try_reserve_exact(tail.len())
                    .map_err(|_| StreamRequestRelayErrorKind::StorageUnavailable)?;
                remainder.extend_from_slice(tail);
                Some(remainder)
            } else {
                await_with_deadline(
                    &self.cancellation,
                    (!state.head_published).then_some(head_deadline),
                    source.next_chunk(self.limits.max_source_chunk_bytes()),
                )
                .await
                .map_err(wait_error_kind)?
                .map_err(|_| StreamRequestRelayErrorKind::SourceFailed)?
            };
            match next {
                Some(chunk) if chunk.len() > self.limits.max_source_chunk_bytes() => {
                    return Err(StreamRequestRelayErrorKind::InvalidSourceChunk);
                }
                Some(chunk) if chunk.is_empty() => state.empty_chunk()?,
                Some(chunk) => {
                    state.consecutive_empty_chunks = 0;
                    let charge = StorageCharge::new(state.buffer.accounting(), chunk.capacity());
                    let chunk = Zeroizing::new(chunk);
                    let appended = match charge {
                        Ok(_charge) => state.append(&chunk),
                        Err(error) => Err(screening_storage_error(error)),
                    };
                    match appended {
                        Ok(()) => {}
                        Err(StreamRequestRelayErrorKind::AtCapacity)
                            if self.binding.on_capacity == crate::CapacityAction::Continue =>
                        {
                            state.pending_chunk = Some((chunk, 0));
                            self.bypass_one(source, sink, observation, state, head_deadline)
                                .await?;
                        }
                        Err(kind) => return Err(kind),
                    }
                }
                None if !state.buffer.is_empty() => {
                    return Err(StreamRequestRelayErrorKind::IncompleteEnvelope);
                }
                None => {
                    state.source_eof = true;
                    if !state.head_published {
                        if state.published_messages == 0
                            && self.binding.on_empty == StreamRequestEmptyAction::Deny
                        {
                            return Err(StreamRequestRelayErrorKind::Denied);
                        }
                        if self.cancellation.is_cancelled() {
                            return Err(StreamRequestRelayErrorKind::Cancelled);
                        }
                        state.head_published = true;
                        await_with_cancellation(
                            &self.cancellation,
                            sink.publish_head(
                                self.hook
                                    .fallback_head_credentials()
                                    .map_err(head_publication_error)?,
                                None,
                            ),
                        )
                        .await
                        .map_err(|()| StreamRequestRelayErrorKind::Cancelled)?
                        .map_err(|_| StreamRequestRelayErrorKind::SinkFailed)?;
                    }
                    return Ok(StreamRequestDriveOutcome::Forwarded);
                }
            }
        }
    }

    // Skip only one envelope. The next boundary reattempts ordinary screening.
    // Retained bytes remain owned by their existing allocations; the only new
    // forwarding storage is this fixed block and the gzip decoder workspace.
    async fn bypass_one<S: StreamRequestSource + ?Sized, K: StreamRequestSink + ?Sized>(
        &self,
        source: &mut S,
        sink: &mut K,
        observation: &mut OptionalObservation<'_>,
        state: &mut RelayState,
        head_deadline: Instant,
    ) -> Result<bool, StreamRequestRelayErrorKind> {
        let mut header = [0; ENVELOPE_BYTES];
        let mut used = 0;
        let mut buffer_offset = 0;
        while used < ENVELOPE_BYTES {
            let read = self
                .bypass_read(
                    source,
                    state,
                    &mut buffer_offset,
                    &mut header[used..],
                    head_deadline,
                )
                .await?;
            if read == 0 {
                return if used == 0 {
                    Ok(false)
                } else {
                    Err(StreamRequestRelayErrorKind::IncompleteEnvelope)
                };
            }
            used += read;
        }
        let compressed = validate_flags(self.framing, header[0])?;
        let length =
            u32::from_be_bytes(header[1..].try_into().expect("four length bytes")) as usize;
        if length > self.limits.max_encoded_message_bytes() {
            return Err(StreamRequestRelayErrorKind::EncodedMessageTooLarge);
        }
        if !compressed && length > self.limits.max_decoded_message_bytes() {
            return Err(StreamRequestRelayErrorKind::DecodedMessageTooLarge);
        }
        let mut validator = crate::stream_capacity::PayloadValidator::new(
            compressed,
            self.limits.max_decoded_message_bytes(),
        );
        if length == 0 {
            validator.finish().map_err(capacity_validation_error)?;
        }
        let sequence = state.next_message_sequence()?;
        self.hook.capacity_skipped(
            sequence,
            0,
            state.publication_state(),
            crate::BodyStorageChargeError::GlobalCapacityExceeded,
        );
        state.mark_capacity_gap(sequence);
        self.bypass_head(sink, state, head_deadline).await?;
        self.publish_bypass_part(sink, state, &header).await?;
        let mut remaining = length;
        let mut block = Zeroizing::new([0; DECODE_BUFFER_BYTES]);
        while remaining != 0 {
            let wanted = remaining.min(block.len());
            let read = self
                .bypass_read(
                    source,
                    state,
                    &mut buffer_offset,
                    &mut block[..wanted],
                    head_deadline,
                )
                .await?;
            if read == 0 {
                return Err(StreamRequestRelayErrorKind::IncompleteEnvelope);
            }
            if !validator
                .feed_checked(&block[..read], || {
                    check_decode_control(&self.cancellation, None).is_ok()
                })
                .map_err(capacity_validation_error)?
            {
                return Err(StreamRequestRelayErrorKind::Cancelled);
            }
            remaining -= read;
            if remaining == 0 {
                validator.finish().map_err(capacity_validation_error)?;
            }
            self.publish_bypass_part(sink, state, &block[..read])
                .await?;
            tokio::task::yield_now().await;
        }
        // Compact a retained multi-envelope prefix once at the boundary,
        // never once per output block (which would make large bypasses quadratic).
        if buffer_offset != 0 {
            state.buffer.discard_prefix(buffer_offset);
        }
        state.published_messages = state
            .published_messages
            .checked_add(1)
            .ok_or(StreamRequestRelayErrorKind::EncodedMessageTooLarge)?;
        state.complete_effective(observation, StreamRequestViewOutcome::Published);
        state.partial_publication = false;
        tokio::task::yield_now().await;
        Ok(true)
    }

    async fn bypass_read<S: StreamRequestSource + ?Sized>(
        &self,
        source: &mut S,
        state: &mut RelayState,
        buffer_offset: &mut usize,
        destination: &mut [u8],
        head_deadline: Instant,
    ) -> Result<usize, StreamRequestRelayErrorKind> {
        loop {
            check_decode_control(
                &self.cancellation,
                (!state.head_published).then_some(head_deadline),
            )?;
            if !state.buffer.is_empty() {
                let take = destination.len().min(state.buffer.len() - *buffer_offset);
                destination[..take]
                    .copy_from_slice(&state.buffer[*buffer_offset..*buffer_offset + take]);
                *buffer_offset += take;
                if *buffer_offset == state.buffer.len() {
                    state.release_buffer();
                    *buffer_offset = 0;
                }
                return Ok(take);
            }
            if let Some((chunk, offset)) = &mut state.pending_chunk {
                let take = destination.len().min(chunk.len() - *offset);
                destination[..take].copy_from_slice(&chunk[*offset..*offset + take]);
                *offset += take;
                if *offset == chunk.len() {
                    state.pending_chunk = None;
                }
                return Ok(take);
            }
            if state.source_eof {
                return Ok(0);
            }
            let next = await_with_deadline(
                &self.cancellation,
                (!state.head_published).then_some(head_deadline),
                source.next_chunk(self.limits.max_source_chunk_bytes()),
            )
            .await
            .map_err(wait_error_kind)?
            .map_err(|_| StreamRequestRelayErrorKind::SourceFailed)?;
            match next {
                Some(chunk) if chunk.len() > self.limits.max_source_chunk_bytes() => {
                    return Err(StreamRequestRelayErrorKind::InvalidSourceChunk);
                }
                Some(chunk) if chunk.is_empty() => state.empty_chunk()?,
                Some(chunk) => {
                    state.consecutive_empty_chunks = 0;
                    state.pending_chunk = Some((Zeroizing::new(chunk), 0));
                }
                None => {
                    state.source_eof = true;
                    return Ok(0);
                }
            }
        }
    }

    async fn publish_bypass_part<K: StreamRequestSink + ?Sized>(
        &self,
        sink: &mut K,
        state: &mut RelayState,
        bytes: &[u8],
    ) -> Result<(), StreamRequestRelayErrorKind> {
        match publish_envelope(&self.cancellation, sink, bytes, None).await {
            Ok(()) => {
                state.partial_publication = true;
                Ok(())
            }
            Err((kind, published)) => {
                state.partial_publication |= published;
                Err(kind)
            }
        }
    }

    async fn bypass_head<K: StreamRequestSink + ?Sized>(
        &self,
        sink: &mut K,
        state: &mut RelayState,
        head_deadline: Instant,
    ) -> Result<(), StreamRequestRelayErrorKind> {
        if !state.head_published {
            check_decode_control(&self.cancellation, Some(head_deadline))?;
            // Retain independent credentials while discarding unavailable
            // processor outputs; the publisher checks the exact derived plan.
            state.head_published = true;
            await_with_deadline(
                &self.cancellation,
                Some(head_deadline),
                sink.publish_head(
                    self.hook
                        .fallback_head_credentials()
                        .map_err(head_publication_error)?,
                    None,
                ),
            )
            .await
            .map_err(wait_error_kind)?
            .map_err(head_publication_error)?;
        }
        Ok(())
    }

    async fn bypass_retained<K: StreamRequestSink + ?Sized>(
        &self,
        envelope: &Envelope,
        sink: &mut K,
        observation: &mut OptionalObservation<'_>,
        state: &mut RelayState,
        head_deadline: Instant,
    ) -> Result<(), StreamRequestRelayErrorKind> {
        let mut validator = crate::stream_capacity::PayloadValidator::new(
            envelope.compressed,
            self.limits.max_decoded_message_bytes(),
        );
        for block in envelope.payload().chunks(DECODE_BUFFER_BYTES) {
            check_decode_control(
                &self.cancellation,
                (!state.head_published).then_some(head_deadline),
            )?;
            if !validator
                .feed_checked(block, || {
                    check_decode_control(
                        &self.cancellation,
                        (!state.head_published).then_some(head_deadline),
                    )
                    .is_ok()
                })
                .map_err(capacity_validation_error)?
            {
                check_decode_control(
                    &self.cancellation,
                    (!state.head_published).then_some(head_deadline),
                )?;
                return Err(StreamRequestRelayErrorKind::Cancelled);
            }
            tokio::task::yield_now().await;
        }
        validator.finish().map_err(capacity_validation_error)?;
        let sequence = state.next_message_sequence()?;
        self.hook.capacity_skipped(
            sequence,
            0,
            state.publication_state(),
            crate::BodyStorageChargeError::GlobalCapacityExceeded,
        );
        state.mark_capacity_gap(sequence);
        self.bypass_head(sink, state, head_deadline).await?;
        for block in envelope.wire.chunks(DECODE_BUFFER_BYTES) {
            self.publish_bypass_part(sink, state, block).await?;
        }
        state.published_messages = state
            .published_messages
            .checked_add(1)
            .ok_or(StreamRequestRelayErrorKind::EncodedMessageTooLarge)?;
        state.complete_effective(observation, StreamRequestViewOutcome::Published);
        state.partial_publication = false;
        Ok(())
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    async fn decide(
        &self,
        envelope: &Envelope,
        payload: &[u8],
        sequence: u64,
        publication_state: StreamRequestPublicationState,
        head_deadline: Option<Instant>,
        allow_synthesis: bool,
        capacity_skipped: &mut bool,
    ) -> Result<StreamRequestDecision, StreamRequestRelayErrorKind> {
        let invocation_cancellation = ForwardingCancellation::new();
        let (decision_budget, timeout_kind) = head_deadline.map_or(
            (
                self.binding.decision_budget,
                StreamRequestRelayErrorKind::DecisionDeadlineExceeded,
            ),
            |deadline| {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining <= self.binding.decision_budget {
                    (
                        remaining,
                        StreamRequestRelayErrorKind::HeadHoldDeadlineExceeded,
                    )
                } else {
                    (
                        self.binding.decision_budget,
                        StreamRequestRelayErrorKind::DecisionDeadlineExceeded,
                    )
                }
            },
        );
        if decision_budget.is_zero() {
            return Err(StreamRequestRelayErrorKind::HeadHoldDeadlineExceeded);
        }
        let Some(decision_deadline) = Instant::now().checked_add(decision_budget) else {
            return Err(StreamRequestRelayErrorKind::DecisionDeadlineExceeded);
        };
        let control = StreamRequestMessageControl {
            max_replacement_bytes: self.binding.max_replacement_bytes,
            max_decoded_message_bytes: self.limits.max_decoded_message_bytes(),
            storage_accounting: envelope.wire.accounting(),
            budget: decision_budget,
            cancellation: &invocation_cancellation,
        };
        let message = envelope.message(self.framing, sequence, publication_state, payload);
        let hook = self.hook.process(control, message);
        tokio::pin!(hook);
        // Keep the token guarded through any synthetic-response validation too.
        let _invocation = crate::cancellation::CancelOnDrop::new(invocation_cancellation.clone());
        let decision = tokio::select! {
            biased;
            () = self.cancellation.cancelled() => {
                invocation_cancellation.cancel();
                return Err(StreamRequestRelayErrorKind::Cancelled);
            }
            () = tokio::time::sleep_until(decision_deadline) => {
                invocation_cancellation.cancel();
                if timeout_kind == StreamRequestRelayErrorKind::HeadHoldDeadlineExceeded {
                    return Err(timeout_kind);
                }
                self.hook.decision_timed_out();
                return self.failure_decision(timeout_kind);
            }
            decision = &mut hook => decision,
        };
        let decision = match decision {
            // Local message-zero credential preparation failed while the head
            // was still held; the processor's owned cancellation ends here.
            StreamRequestDecision::Error(StreamRequestHookFailure::Credential)
                if publication_state == StreamRequestPublicationState::HeadHeld =>
            {
                invocation_cancellation.cancel();
                return Err(StreamRequestRelayErrorKind::HeadCredentialFailed);
            }
            StreamRequestDecision::Error(StreamRequestHookFailure::PublicationCapacity(error)) => {
                invocation_cancellation.cancel();
                self.failure_decision(screening_storage_error(RuntimeError::BodyStorageCharge(
                    error,
                )))?
            }
            StreamRequestDecision::Error(StreamRequestHookFailure::ScreeningCapacity(error)) => {
                invocation_cancellation.cancel();
                let kind = screening_storage_error(RuntimeError::BodyStorageCharge(error));
                if matches!(
                    kind,
                    StreamRequestRelayErrorKind::AtCapacity
                        | StreamRequestRelayErrorKind::RequestAtCapacity
                        | StreamRequestRelayErrorKind::QuotaSubjectAtCapacity
                ) && self.binding.on_capacity == crate::CapacityAction::Continue
                {
                    self.hook
                        .capacity_skipped(sequence, 0, publication_state, error);
                    *capacity_skipped = true;
                    StreamRequestDecision::Continue(StreamRequestContinuation::new(
                        StreamMessageContent::Retain,
                        None,
                        None,
                    ))
                } else {
                    return Err(kind);
                }
            }
            StreamRequestDecision::Error(_) => {
                invocation_cancellation.cancel();
                self.failure_decision(StreamRequestRelayErrorKind::HookFailed)?
            }
            decision => decision,
        };
        let decision = if allow_synthesis {
            match decision {
                StreamRequestDecision::Synthesize(response) => {
                    let Some(validation) = self.synthetic_validation.as_ref() else {
                        invocation_cancellation.cancel();
                        return self.failure_decision(StreamRequestRelayErrorKind::InvalidDecision);
                    };
                    let remaining = decision_deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        invocation_cancellation.cancel();
                        return self.failure_decision(timeout_kind);
                    }
                    let decision_millis = u64::try_from(remaining.as_millis())
                        .unwrap_or(u64::MAX)
                        .max(1);
                    let deadline = validation
                        .clock
                        .monotonic_millis()
                        .saturating_add(decision_millis)
                        .min(validation.absolute_deadline_millis);
                    let connection = response.connection();
                    let (response, _) = response.into_boxed_parts();
                    let validation = crate::unit_processing::validate_synthetic(
                        Arc::clone(&validation.clock),
                        deadline,
                        Arc::new(invocation_cancellation.clone()),
                        validation.head_request,
                        &validation.request_brand,
                        response,
                    );
                    tokio::pin!(validation);
                    // The response also sees cancellation before its destructor.
                    let _validating =
                        crate::cancellation::CancelOnDrop::new(invocation_cancellation.clone());
                    let validation = tokio::select! {
                        biased;
                        () = self.cancellation.cancelled() => {
                            invocation_cancellation.cancel();
                            return Err(StreamRequestRelayErrorKind::Cancelled);
                        }
                        () = tokio::time::sleep_until(decision_deadline) => {
                            invocation_cancellation.cancel();
                            return self.failure_decision(timeout_kind);
                        }
                        validation = &mut validation => validation,
                    };
                    match validation {
                        Ok(response) => StreamRequestDecision::Synthesize(
                            crate::HttpUnitSyntheticResponse::from_boxed(response, connection),
                        ),
                        Err(crate::HttpUnitError::Body(RuntimeError::BodyStorageCharge(cause))) => {
                            invocation_cancellation.cancel();
                            return Err(screening_storage_error(RuntimeError::BodyStorageCharge(
                                cause,
                            )));
                        }
                        Err(crate::HttpUnitError::Cancelled) => {
                            invocation_cancellation.cancel();
                            return Err(StreamRequestRelayErrorKind::Cancelled);
                        }
                        Err(crate::HttpUnitError::DeadlineExceeded) => {
                            invocation_cancellation.cancel();
                            return self.failure_decision(timeout_kind);
                        }
                        Err(_) => {
                            invocation_cancellation.cancel();
                            return self
                                .failure_decision(StreamRequestRelayErrorKind::InvalidDecision);
                        }
                    }
                }
                decision => decision,
            }
        } else {
            decision
        };
        invocation_cancellation.cancel();
        Ok(decision)
    }

    fn failure_decision(
        &self,
        kind: StreamRequestRelayErrorKind,
    ) -> Result<StreamRequestDecision, StreamRequestRelayErrorKind> {
        match self.binding.on_failure {
            StreamRequestFailureAction::Continue => Ok(StreamRequestDecision::Continue(
                StreamRequestContinuation::new(StreamMessageContent::Retain, None, None),
            )),
            StreamRequestFailureAction::Deny => Err(StreamRequestRelayErrorKind::Denied),
            StreamRequestFailureAction::Error => Err(kind),
        }
    }

    fn select_wire<'a>(
        &self,
        envelope: &'a Envelope,
        decision: StreamRequestDecision,
        allow_synthesis: bool,
    ) -> Result<SelectedDecision<'a>, StreamRequestRelayErrorKind> {
        match decision {
            StreamRequestDecision::Continue(continuation) => {
                let (content, fence, head_credentials) = continuation.into_parts();
                if head_credentials.is_some() && !allow_synthesis {
                    return self.invalid_decision(envelope);
                }
                let (fence, head_fence) = if head_credentials.is_some() {
                    (None, fence)
                } else {
                    (fence, None)
                };
                match content {
                    StreamMessageContent::Retain => Ok(SelectedDecision::Publish {
                        wire: SelectedWire::Retained(&envelope.wire),
                        fence,
                        head_credentials,
                        head_fence,
                    }),
                    StreamMessageContent::Replace(replacement) => {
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
                            .map_err(|_| StreamRequestRelayErrorKind::InvalidDecision)?;
                        let mut header = [0; ENVELOPE_BYTES];
                        header[1..].copy_from_slice(&length.to_be_bytes());
                        let wire = ReplacementWire {
                            header,
                            payload: replacement.bytes,
                        };
                        Ok(SelectedDecision::Publish {
                            wire: SelectedWire::Replacement(wire),
                            fence,
                            head_credentials,
                            head_fence,
                        })
                    }
                }
            }
            StreamRequestDecision::Synthesize(response) if allow_synthesis => {
                Ok(SelectedDecision::Synthesize(response))
            }
            StreamRequestDecision::Synthesize(_) => self.invalid_decision(envelope),
            StreamRequestDecision::Deny => Err(StreamRequestRelayErrorKind::Denied),
            StreamRequestDecision::Error(_) => {
                unreachable!("hook errors are mapped before selection")
            }
        }
    }

    fn invalid_replacement<'a>(
        &self,
        envelope: &'a Envelope,
        fence: Option<SharedPublicationFence>,
    ) -> Result<SelectedDecision<'a>, StreamRequestRelayErrorKind> {
        match self.binding.on_failure {
            StreamRequestFailureAction::Continue => {
                drop(fence);
                Ok(SelectedDecision::Publish {
                    wire: SelectedWire::Retained(&envelope.wire),
                    fence: None,
                    head_credentials: None,
                    head_fence: None,
                })
            }
            StreamRequestFailureAction::Deny => Err(StreamRequestRelayErrorKind::Denied),
            StreamRequestFailureAction::Error => Err(StreamRequestRelayErrorKind::InvalidDecision),
        }
    }

    fn invalid_decision<'a>(
        &self,
        envelope: &'a Envelope,
    ) -> Result<SelectedDecision<'a>, StreamRequestRelayErrorKind> {
        match self.binding.on_failure {
            StreamRequestFailureAction::Continue => Ok(SelectedDecision::Publish {
                wire: SelectedWire::Retained(&envelope.wire),
                fence: None,
                head_credentials: None,
                head_fence: None,
            }),
            StreamRequestFailureAction::Deny => Err(StreamRequestRelayErrorKind::Denied),
            StreamRequestFailureAction::Error => Err(StreamRequestRelayErrorKind::InvalidDecision),
        }
    }
}

fn screening_storage_error(error: RuntimeError) -> StreamRequestRelayErrorKind {
    match error {
        RuntimeError::BodyStorageCharge(crate::BodyStorageChargeError::RequestCapacityExceeded) => {
            StreamRequestRelayErrorKind::RequestAtCapacity
        }
        RuntimeError::BodyStorageCharge(crate::BodyStorageChargeError::GlobalCapacityExceeded) => {
            StreamRequestRelayErrorKind::AtCapacity
        }
        RuntimeError::BodyStorageCharge(
            crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded,
        ) => StreamRequestRelayErrorKind::QuotaSubjectAtCapacity,
        RuntimeError::BodyStorageCharge(crate::BodyStorageChargeError::Unavailable) => {
            StreamRequestRelayErrorKind::StorageUnavailable
        }
        _ => StreamRequestRelayErrorKind::InternalFailure,
    }
}

fn capacity_validation_error(
    error: crate::stream_capacity::ValidationError,
) -> StreamRequestRelayErrorKind {
    match error {
        crate::stream_capacity::ValidationError::DecodedTooLarge => {
            StreamRequestRelayErrorKind::DecodedMessageTooLarge
        }
        crate::stream_capacity::ValidationError::MalformedCompressed => {
            StreamRequestRelayErrorKind::MalformedCompressedMessage
        }
    }
}

fn head_publication_error(error: RuntimeError) -> StreamRequestRelayErrorKind {
    match error {
        RuntimeError::Cancelled => StreamRequestRelayErrorKind::Cancelled,
        RuntimeError::CredentialPublicationFailed => {
            StreamRequestRelayErrorKind::HeadCredentialFailed
        }
        RuntimeError::DeadlineExceeded => StreamRequestRelayErrorKind::HeadHoldDeadlineExceeded,
        RuntimeError::BindingMismatch
        | RuntimeError::ForeignSnapshot
        | RuntimeError::LimitExceeded
        | RuntimeError::ManagedProfileViolation
        | RuntimeError::RequestRejected
        | RuntimeError::InvalidInput => StreamRequestRelayErrorKind::InternalFailure,
        _ => StreamRequestRelayErrorKind::SinkFailed,
    }
}

enum SelectedDecision<'a> {
    Publish {
        wire: SelectedWire<'a>,
        fence: Option<SharedPublicationFence>,
        head_credentials: Option<Box<StreamHeadCredentials>>,
        head_fence: Option<SharedPublicationFence>,
    },
    Synthesize(crate::HttpUnitSyntheticResponse),
}

enum StreamRequestDriveOutcome {
    Forwarded,
    Synthetic(crate::HttpUnitSyntheticResponse),
}

async fn publish_selected<K: StreamRequestSink + ?Sized>(
    cancellation: &ForwardingCancellation,
    sink: &mut K,
    selected: &SelectedWire<'_>,
    fence: Option<&SharedPublicationFence>,
) -> Result<(), (StreamRequestRelayErrorKind, bool)> {
    match selected {
        SelectedWire::Retained(bytes) => publish_parts(cancellation, sink, &[*bytes], fence).await,
        SelectedWire::Replacement(wire) => {
            publish_parts(cancellation, sink, &[&wire.header, &wire.payload], fence).await
        }
    }
}

async fn publish_envelope<K: StreamRequestSink + ?Sized>(
    cancellation: &ForwardingCancellation,
    sink: &mut K,
    envelope: &[u8],
    fence: Option<&SharedPublicationFence>,
) -> Result<(), (StreamRequestRelayErrorKind, bool)> {
    publish_parts(cancellation, sink, &[envelope], fence).await
}

async fn publish_parts<K: StreamRequestSink + ?Sized>(
    cancellation: &ForwardingCancellation,
    sink: &mut K,
    parts: &[&[u8]],
    fence: Option<&SharedPublicationFence>,
) -> Result<(), (StreamRequestRelayErrorKind, bool)> {
    let mut published = false;
    for part in parts {
        for block in part.chunks(DECODE_BUFFER_BYTES) {
            let crossed = Arc::new(AtomicBool::new(false));
            let publication = StreamRequestEnvelopePublication {
                fence: fence.cloned(),
                crossed: Arc::clone(&crossed),
            };
            let result =
                await_with_cancellation(cancellation, sink.publish_envelope(block, publication))
                    .await;
            let current_published = crossed.load(Ordering::Acquire);
            published |= current_published;
            let kind = match result {
                Err(()) => Some(StreamRequestRelayErrorKind::Cancelled),
                Ok(Err(_)) => Some(StreamRequestRelayErrorKind::SinkFailed),
                Ok(Ok(())) if !current_published => {
                    Some(StreamRequestRelayErrorKind::PublicationContractViolation)
                }
                Ok(Ok(())) => None,
            };
            if let Some(kind) = kind {
                if published && let Some(fence) = fence {
                    fence.transfer_failed();
                }
                return Err((kind, published));
            }
        }
    }
    if let Some(fence) = fence {
        fence.transfer_complete();
    }
    Ok(())
}

enum SelectedWire<'a> {
    Retained(&'a [u8]),
    Replacement(ReplacementWire),
}

impl SelectedWire<'_> {
    fn effective_payload(&self) -> &[u8] {
        match self {
            Self::Retained(bytes) => &bytes[ENVELOPE_BYTES..],
            Self::Replacement(bytes) => &bytes.payload,
        }
    }

    const fn is_replacement(&self) -> bool {
        matches!(self, Self::Replacement(_))
    }

    const fn revision(&self) -> u64 {
        match self {
            Self::Retained(_) => 0,
            Self::Replacement(_) => 1,
        }
    }

    const fn compressed_on_wire(&self) -> bool {
        match self {
            Self::Retained(bytes) => bytes[0] == COMPRESSED_FLAG,
            Self::Replacement(_) => false,
        }
    }
}

struct ReplacementWire {
    header: [u8; ENVELOPE_BYTES],
    // The product admits this allocation before accepting its revision. Moving
    // it into bounded publication retains that owner, without a second charge.
    payload: crate::ProcessingPayload,
}

struct RelayState {
    partial_publication: bool,
    pending_chunk: Option<(Zeroizing<Vec<u8>>, usize)>,
    buffer: PayloadBuffer,
    maximum_buffer: usize,
    head_published: bool,
    sequence: StreamRequestSequence,
    last_sequence: Option<u64>,
    dropped_count: u64,
    published_messages: u64,
    consecutive_empty_chunks: usize,
    source_eof: bool,
    pending_effective: Option<PendingEffective>,
    effective_mode: Option<StreamRequestEffectiveMode>,
}

struct PendingEffective {
    source_sequence: u64,
    revision: u64,
    integrity: ObservationIntegrity,
    emitted: bool,
}

impl RelayState {
    fn new(
        limits: StreamRequestLimits,
        sequence: StreamRequestSequence,
        effective_mode: Option<StreamRequestEffectiveMode>,
        accounting: Arc<dyn crate::BodyStorageAccounting>,
    ) -> Result<Self, StreamRequestRelayError> {
        let maximum_buffer = limits
            .maximum_wire_buffer()
            .map_err(|_| StreamRequestRelayError {
                kind: StreamRequestRelayErrorKind::AtCapacity,
                head_published: false,
            })?;
        Ok(Self {
            partial_publication: false,
            pending_chunk: None,
            buffer: PayloadBuffer::new(accounting, maximum_buffer),
            maximum_buffer,
            head_published: false,
            sequence,
            last_sequence: None,
            dropped_count: 0,
            published_messages: 0,
            consecutive_empty_chunks: 0,
            source_eof: false,
            pending_effective: None,
            effective_mode,
        })
    }

    fn mark_capacity_gap(&mut self, sequence: u64) {
        self.last_sequence = Some(sequence);
        self.dropped_count = self
            .dropped_count
            .saturating_add(1)
            .min(MAX_OBSERVATION_DROPPED_COUNT);
        self.start_effective(sequence);
        if let Some(pending) = &mut self.pending_effective {
            pending.integrity = ObservationIntegrity::Gap;
        }
    }

    fn release_buffer(&mut self) {
        self.buffer = PayloadBuffer::new(self.buffer.accounting(), self.maximum_buffer);
    }

    fn append(&mut self, bytes: &[u8]) -> Result<(), StreamRequestRelayErrorKind> {
        let needed = self
            .buffer
            .len()
            .checked_add(bytes.len())
            .ok_or(StreamRequestRelayErrorKind::EncodedMessageTooLarge)?;
        if needed > self.maximum_buffer {
            return Err(StreamRequestRelayErrorKind::EncodedMessageTooLarge);
        }
        self.buffer
            .extend_from_slice(bytes)
            .map_err(screening_storage_error)?;
        Ok(())
    }

    fn empty_chunk(&mut self) -> Result<(), StreamRequestRelayErrorKind> {
        self.consecutive_empty_chunks = self
            .consecutive_empty_chunks
            .checked_add(1)
            .ok_or(StreamRequestRelayErrorKind::InvalidSourceChunk)?;
        if self.consecutive_empty_chunks > MAX_CONSECUTIVE_EMPTY_SOURCE_CHUNKS {
            return Err(StreamRequestRelayErrorKind::InvalidSourceChunk);
        }
        Ok(())
    }

    fn next_envelope(
        &mut self,
        framing: StreamRequestFraming,
        limits: StreamRequestLimits,
    ) -> Result<Option<Envelope>, StreamRequestRelayErrorKind> {
        if self.buffer.len() < ENVELOPE_BYTES {
            return Ok(None);
        }
        let flags = self.buffer[0];
        let length = u32::from_be_bytes([
            self.buffer[1],
            self.buffer[2],
            self.buffer[3],
            self.buffer[4],
        ]);
        let length = usize::try_from(length)
            .map_err(|_| StreamRequestRelayErrorKind::EncodedMessageTooLarge)?;
        if length > limits.max_encoded_message_bytes() {
            return Err(StreamRequestRelayErrorKind::EncodedMessageTooLarge);
        }
        let total = ENVELOPE_BYTES
            .checked_add(length)
            .ok_or(StreamRequestRelayErrorKind::EncodedMessageTooLarge)?;
        if self.buffer.len() < total {
            return Ok(None);
        }
        let compressed = validate_flags(framing, flags)?;
        let wire = if self.buffer.len() == total {
            let empty = PayloadBuffer::new(self.buffer.accounting(), self.maximum_buffer);
            std::mem::replace(&mut self.buffer, empty)
        } else {
            let mut wire = PayloadBuffer::new(self.buffer.accounting(), total);
            wire.extend_from_slice(&self.buffer[..total])
                .map_err(screening_storage_error)?;
            self.buffer.discard_prefix(total);
            wire
        };
        Ok(Some(Envelope {
            wire: Arc::new(wire),
            compressed,
        }))
    }

    fn observe(
        &mut self,
        observation: &mut OptionalObservation<'_>,
        message: StreamRequestMessage<'_>,
    ) {
        self.last_sequence = Some(message.sequence());
        if observation.try_source_message(message) == ObservationDelivery::Dropped {
            self.dropped_count = self
                .dropped_count
                .saturating_add(1)
                .min(MAX_OBSERVATION_DROPPED_COUNT);
        }
    }

    fn next_message_sequence(&self) -> Result<u64, StreamRequestRelayErrorKind> {
        self.sequence
            .next_before_completion()
            .map_err(|_| StreamRequestRelayErrorKind::InternalFailure)
    }

    const fn publication_state(&self) -> StreamRequestPublicationState {
        if self.head_published {
            StreamRequestPublicationState::HeadPublished
        } else {
            StreamRequestPublicationState::HeadHeld
        }
    }

    fn observe_effective(
        &mut self,
        observation: &mut OptionalObservation<'_>,
        framing: StreamRequestFraming,
        source_sequence: u64,
        decoded_source: &[u8],
        selected: &SelectedWire<'_>,
    ) {
        let Some(mode) = self.effective_mode else {
            return;
        };
        let delivery = observation.try_effective_message(StreamRequestEffectiveMessage {
            framing,
            source_sequence,
            sequence: 0,
            revision: selected.revision(),
            compressed_on_wire: selected.compressed_on_wire(),
            publication_state: self.publication_state(),
            payload: (mode == StreamRequestEffectiveMode::Content).then(|| {
                if selected.is_replacement() {
                    selected.effective_payload()
                } else {
                    decoded_source
                }
            }),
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

    fn complete_effective(
        &mut self,
        observation: &mut OptionalObservation<'_>,
        outcome: StreamRequestViewOutcome,
    ) {
        if let Some(pending) = self.pending_effective.take() {
            observation.view_complete(StreamRequestViewCompletion {
                source_sequence: pending.source_sequence,
                sequence: u64::from(pending.emitted),
                outcome,
                integrity: pending.integrity,
                final_revision: pending.revision,
                last_sequence: pending.emitted.then_some(0),
            });
        }
    }

    const fn error(&self, kind: StreamRequestRelayErrorKind) -> StreamRequestRelayError {
        StreamRequestRelayError {
            kind,
            head_published: self.head_published,
        }
    }
}

struct Envelope {
    wire: Arc<PayloadBuffer>,
    compressed: bool,
}

impl Envelope {
    fn payload(&self) -> &[u8] {
        &self.wire[ENVELOPE_BYTES..]
    }

    fn message<'a>(
        &self,
        framing: StreamRequestFraming,
        sequence: u64,
        publication_state: StreamRequestPublicationState,
        payload: &'a [u8],
    ) -> StreamRequestMessage<'a> {
        StreamRequestMessage {
            framing,
            compressed_on_wire: self.compressed,
            publication_state,
            sequence,
            revision: 0,
            payload,
        }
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

fn validate_flags(
    framing: StreamRequestFraming,
    flags: u8,
) -> Result<bool, StreamRequestRelayErrorKind> {
    // Both client/request profiles admit only the data compressed bit.
    // Connect's end-stream envelope is a server/response construct.
    if flags & !COMPRESSED_FLAG != 0 {
        return Err(StreamRequestRelayErrorKind::InvalidEnvelopeFlags);
    }
    let compressed = flags == COMPRESSED_FLAG;
    if compressed && framing.encoding == StreamMessageEncoding::Identity {
        return Err(StreamRequestRelayErrorKind::MessageCodingMismatch);
    }
    Ok(compressed)
}

async fn decode_message<'a>(
    envelope: &'a Envelope,
    framing: StreamRequestFraming,
    limits: StreamRequestLimits,
    cancellation: &ForwardingCancellation,
    head_deadline: Option<Instant>,
) -> Result<DecodedMessage<'a>, StreamRequestRelayErrorKind> {
    check_decode_control(cancellation, head_deadline)?;
    if !envelope.compressed {
        if envelope.payload().len() > limits.max_decoded_message_bytes() {
            return Err(StreamRequestRelayErrorKind::DecodedMessageTooLarge);
        }
        return Ok(DecodedMessage::Borrowed(envelope.payload()));
    }
    match framing.encoding {
        StreamMessageEncoding::Identity => Err(StreamRequestRelayErrorKind::MessageCodingMismatch),
        StreamMessageEncoding::Gzip => {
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
                let mut output =
                    PayloadBuffer::new(wire.accounting(), limits.max_decoded_message_bytes());
                output.reserve(initial).map_err(screening_storage_error)?;
                let mut block = [0_u8; DECODE_BUFFER_BYTES];
                loop {
                    check_decode_worker_control(
                        &exchange_cancellation,
                        &worker_cancellation,
                        head_deadline,
                    )?;
                    let read = decoder
                        .read(&mut block)
                        .map_err(|_| StreamRequestRelayErrorKind::MalformedCompressedMessage)?;
                    if read == 0 {
                        break;
                    }
                    if output
                        .len()
                        .checked_add(read)
                        .is_none_or(|length| length > limits.max_decoded_message_bytes())
                    {
                        return Err(StreamRequestRelayErrorKind::DecodedMessageTooLarge);
                    }
                    output
                        .extend_from_slice(&block[..read])
                        .map_err(screening_storage_error)?;
                }
                check_decode_worker_control(
                    &exchange_cancellation,
                    &worker_cancellation,
                    head_deadline,
                )?;
                Ok(DecodedMessage::Owned(output))
            });
            let result = worker
                .await
                .map_err(|_| StreamRequestRelayErrorKind::InternalFailure)?;
            drop(worker_guard);
            result
        }
    }
}

struct BlockingDecodeGuard(ForwardingCancellation);

impl Drop for BlockingDecodeGuard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

fn check_decode_worker_control(
    exchange_cancellation: &ForwardingCancellation,
    worker_cancellation: &ForwardingCancellation,
    head_deadline: Option<Instant>,
) -> Result<(), StreamRequestRelayErrorKind> {
    if worker_cancellation.is_cancelled() {
        return Err(StreamRequestRelayErrorKind::Cancelled);
    }
    check_decode_control(exchange_cancellation, head_deadline)
}

fn check_decode_control(
    cancellation: &ForwardingCancellation,
    head_deadline: Option<Instant>,
) -> Result<(), StreamRequestRelayErrorKind> {
    if cancellation.is_cancelled() {
        return Err(StreamRequestRelayErrorKind::Cancelled);
    }
    if head_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(StreamRequestRelayErrorKind::HeadHoldDeadlineExceeded);
    }
    Ok(())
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

#[derive(Clone, Copy)]
enum WaitError {
    Cancelled,
    HeadDeadline,
}

async fn await_with_deadline<T>(
    cancellation: &ForwardingCancellation,
    deadline: Option<Instant>,
    future: impl std::future::Future<Output = T>,
) -> Result<T, WaitError> {
    let deadline = async move {
        match deadline {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(WaitError::Cancelled),
        () = deadline => Err(WaitError::HeadDeadline),
        output = future => Ok(output),
    }
}

const fn wait_error_kind(error: WaitError) -> StreamRequestRelayErrorKind {
    match error {
        WaitError::Cancelled => StreamRequestRelayErrorKind::Cancelled,
        WaitError::HeadDeadline => StreamRequestRelayErrorKind::HeadHoldDeadlineExceeded,
    }
}

struct OptionalObservation<'a>(Option<&'a mut dyn StreamRequestObservation>);

impl OptionalObservation<'_> {
    fn try_source_message(&mut self, message: StreamRequestMessage<'_>) -> ObservationDelivery {
        self.0
            .as_deref_mut()
            .map_or(ObservationDelivery::Accepted, |observer| {
                observer.try_source_message(message)
            })
    }

    fn effective_mode(&self) -> Option<StreamRequestEffectiveMode> {
        self.0
            .as_deref()
            .and_then(StreamRequestObservation::effective_mode)
    }

    fn try_effective_message(
        &mut self,
        message: StreamRequestEffectiveMessage<'_>,
    ) -> ObservationDelivery {
        self.0
            .as_deref_mut()
            .map_or(ObservationDelivery::Accepted, |observer| {
                observer.try_effective_message(message)
            })
    }

    fn view_complete(&mut self, completion: StreamRequestViewCompletion) {
        if let Some(observer) = self.0.as_deref_mut() {
            observer.view_complete(completion);
        }
    }

    fn source_complete(&mut self, completion: StreamRequestSourceCompletion) {
        if let Some(observer) = self.0.as_deref_mut() {
            observer.source_complete(completion);
        }
    }

    fn delivery_complete(&mut self, completion: StreamRequestDeliveryCompletion) {
        if let Some(observer) = self.0.as_deref_mut() {
            observer.delivery_complete(completion);
        }
    }
}

fn notify_source_complete(
    observation: &mut OptionalObservation<'_>,
    state: &RelayState,
    outcome: crate::ForwardingSourceOutcome,
) {
    let sequence = state.sequence.next();
    let sequence_gap = sequence.is_err();
    observation.source_complete(StreamRequestSourceCompletion {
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
    kind: StreamRequestRelayErrorKind,
) {
    let outcome = match kind {
        StreamRequestRelayErrorKind::Cancelled => StreamRequestDeliveryOutcome::Cancelled,
        StreamRequestRelayErrorKind::Denied => StreamRequestDeliveryOutcome::PolicyDenied,
        _ => StreamRequestDeliveryOutcome::Failed,
    };
    notify_delivery(
        observation,
        StreamRequestDeliveryCompletion {
            outcome,
            head_published: state.head_published,
            published_messages: state.published_messages,
        },
    );
}

fn notify_delivery(
    observation: &mut OptionalObservation<'_>,
    completion: StreamRequestDeliveryCompletion,
) {
    observation.delivery_complete(completion);
}

#[cfg(test)]
mod tests;
