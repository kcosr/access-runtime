//! Product-neutral complete logical WebSocket message processing contracts.
//!
//! Independently bound hooks see complete client and server messages after fragment
//! reassembly, unmasking, bounded no-context-takeover decompression, UTF-8
//! validation for text, and any direction-specific native pass. Each returns
//! the chain-neutral decision vocabulary shared with the HTTP unit seam.
//! Direction bindings carry independent replacement authority, deadlines,
//! failure policy, observations, and hook identity; selecting one direction
//! never grants authority over the other.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use access_async_contracts::AccessCancellation;
use http_access_redaction::PayloadClass;
use http_access_types::{PolicyGeneration, SnapshotIdentity};
use zeroize::Zeroizing;

use crate::publication_fence::{PublicationFence, SharedPublicationFence};
use crate::{
    BoxFuture, ForwardingCancellation, ForwardingSourceOutcome, ReceiverProcessingEpochLease,
    RuntimeError,
};

const MAX_SYNTHETIC_MESSAGES: usize = 64;

/// Direction of one normalized logical WebSocket message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpgradeMessageDirection {
    /// A client message addressed to the upstream server.
    ClientToUpstream,
    /// An upstream-server message addressed to the client.
    UpstreamToClient,
}

/// Provenance of one logical message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpgradeMessageOrigin {
    /// The message was sent by the peer named by its direction.
    Peer,
    /// The message was synthesized by the proxy for a client message.
    Proxy,
}

/// The independently observable view of one passive logical message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpgradeMessageObservationView {
    /// The normalized message supplied by the peer in the bound direction.
    Source,
    /// The revision selected for publication in the bound direction.
    Effective,
}

/// Sanitized reason a passive logical-message observation was lost.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum UpgradeMessageObservationGapReason {
    /// The observer declined the message because its bounded queue or admission
    /// capacity was unavailable.
    AtCapacity,
    /// Runtime-owned bounded normalization storage could not be allocated.
    Allocation,
    /// The source message exceeded the passive observation bound.
    Oversize,
    /// The source message could not be normalized safely.
    InvalidMessage,
    /// The negotiated message coding is not enabled for this observer.
    UnsupportedCoding,
}

/// One best-effort passive-observation gap that never affects the wire path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UpgradeMessageObservationGap {
    view: UpgradeMessageObservationView,
    sequence: Option<u64>,
    reason: UpgradeMessageObservationGapReason,
}

impl UpgradeMessageObservationGap {
    pub(crate) const fn new(
        view: UpgradeMessageObservationView,
        sequence: Option<u64>,
        reason: UpgradeMessageObservationGapReason,
    ) -> Self {
        Self {
            view,
            sequence,
            reason,
        }
    }

    /// Returns the view whose observation was lost.
    #[must_use]
    pub const fn view(self) -> UpgradeMessageObservationView {
        self.view
    }

    /// Returns the source-message sequence, when one was assigned.
    #[must_use]
    pub const fn sequence(self) -> Option<u64> {
        self.sequence
    }

    /// Returns the sanitized loss reason.
    #[must_use]
    pub const fn reason(self) -> UpgradeMessageObservationGapReason {
        self.reason
    }
}

/// Checked bounds for normalized and synthetic logical messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UpgradeMessageLimits {
    max_frame_bytes: usize,
    max_message_bytes: usize,
    max_synthetic_messages: usize,
    max_synthetic_message_bytes: usize,
    max_synthetic_batch_bytes: usize,
    allow_permessage_deflate: bool,
}

impl UpgradeMessageLimits {
    /// Creates positive, internally consistent message bounds.
    ///
    /// # Errors
    ///
    /// Rejects zero, inverted, or unreasonably large synthetic counts.
    pub fn new(
        max_frame_bytes: usize,
        max_message_bytes: usize,
        max_synthetic_messages: usize,
        max_synthetic_message_bytes: usize,
        max_synthetic_batch_bytes: usize,
        allow_permessage_deflate: bool,
    ) -> Result<Self, RuntimeError> {
        if max_frame_bytes == 0
            || max_message_bytes < max_frame_bytes
            || max_synthetic_messages == 0
            || max_synthetic_messages > MAX_SYNTHETIC_MESSAGES
            || max_synthetic_message_bytes == 0
            || max_synthetic_message_bytes > max_message_bytes
            || max_synthetic_batch_bytes < max_synthetic_message_bytes
            || max_synthetic_message_bytes
                .checked_mul(max_synthetic_messages)
                .is_none_or(|maximum| max_synthetic_batch_bytes > maximum)
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            max_frame_bytes,
            max_message_bytes,
            max_synthetic_messages,
            max_synthetic_message_bytes,
            max_synthetic_batch_bytes,
            allow_permessage_deflate,
        })
    }

    /// Returns the maximum encoded frame payload size.
    #[must_use]
    pub const fn max_frame_bytes(self) -> usize {
        self.max_frame_bytes
    }

    /// Returns the maximum decoded logical-message size.
    #[must_use]
    pub const fn max_message_bytes(self) -> usize {
        self.max_message_bytes
    }

    /// Returns the maximum number of messages in one synthesis result.
    #[must_use]
    pub const fn max_synthetic_messages(self) -> usize {
        self.max_synthetic_messages
    }

    /// Returns the maximum payload size of each synthetic message.
    #[must_use]
    pub const fn max_synthetic_message_bytes(self) -> usize {
        self.max_synthetic_message_bytes
    }

    /// Returns the maximum aggregate bytes in one synthesis result.
    #[must_use]
    pub const fn max_synthetic_batch_bytes(self) -> usize {
        self.max_synthetic_batch_bytes
    }

    /// Reports whether decoded processing permits negotiated per-message deflate.
    #[must_use]
    pub const fn allow_permessage_deflate(self) -> bool {
        self.allow_permessage_deflate
    }
}

/// Borrowed complete decoded message presented after native redaction.
///
/// This view is deliberately non-cloneable and has no revealing `Debug`
/// implementation.
pub struct UpgradeLogicalMessage<'a> {
    direction: UpgradeMessageDirection,
    origin: UpgradeMessageOrigin,
    class: PayloadClass,
    compressed_on_wire: bool,
    sequence: Option<u64>,
    parent_sequence: Option<u64>,
    delivery_order: Option<u64>,
    generation: PolicyGeneration,
    revision: u64,
    payload: &'a [u8],
}

impl UpgradeLogicalMessage<'_> {
    /// Returns the peer direction.
    #[must_use]
    pub const fn direction(&self) -> UpgradeMessageDirection {
        self.direction
    }

    /// Returns whether the peer or the proxy produced the message.
    #[must_use]
    pub const fn origin(&self) -> UpgradeMessageOrigin {
        self.origin
    }

    /// Returns the checked text or binary class.
    #[must_use]
    pub const fn class(&self) -> PayloadClass {
        self.class
    }

    /// Reports whether this view's wire representation used per-message
    /// deflate.
    ///
    /// A source peer view reports the received representation. An effective
    /// view reports the selected output representation, which is currently
    /// always uncompressed. Proxy-originated messages are also uncompressed.
    #[must_use]
    pub const fn compressed_on_wire(&self) -> bool {
        self.compressed_on_wire
    }

    /// Returns the zero-based source sequence within this direction.
    ///
    /// Proxy-originated messages occupy no source sequence and return `None`.
    #[must_use]
    pub const fn sequence(&self) -> Option<u64> {
        self.sequence
    }

    /// Returns the client-message sequence whose decision produced a
    /// proxy-originated message.
    #[must_use]
    pub const fn parent_sequence(&self) -> Option<u64> {
        self.parent_sequence
    }

    /// Returns the zero-based position the server-direction writer assigned to
    /// a proxy-originated message among every message it delivered.
    #[must_use]
    pub const fn delivery_order(&self) -> Option<u64> {
        self.delivery_order
    }

    /// Returns the revision of the presented bytes.
    ///
    /// Revision 0 is the canonical message after reassembly, unmasking, and
    /// decompression; when the native redaction pass changed the bytes, the
    /// hook is handed revision 1. A replacement must
    /// name exactly this revision as its basis. Server-originated and
    /// proxy-originated messages are never redacted and report 0.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the exact processing generation pinned at upgrade establishment.
    #[must_use]
    pub const fn generation(&self) -> PolicyGeneration {
        self.generation
    }

    /// Returns the complete decoded, post-redaction bytes.
    #[must_use]
    pub const fn payload(&self) -> &[u8] {
        self.payload
    }
}

/// Bounded per-invocation control handed to a hook with each message.
pub struct UpgradeMessageControl<'a> {
    replacement_validation: UpgradeReplacementValidation,
    direction: UpgradeMessageDirection,
    limits: UpgradeMessageLimits,
    storage_accounting: Arc<dyn crate::BodyStorageAccounting>,
    budget: Duration,
    cancellation: &'a ForwardingCancellation,
}

#[derive(Clone, Copy)]
pub(crate) struct UpgradeReplacementValidation {
    pub(crate) revision: u64,
    pub(crate) class: PayloadClass,
    pub(crate) max_message_bytes: usize,
    pub(crate) grant: Option<UpgradeMessageReplacementGrant>,
}

impl UpgradeReplacementValidation {
    pub(crate) fn validate(self, basis_revision: u64, payload: &[u8]) -> Result<(), RuntimeError> {
        let grant = self.grant.ok_or(RuntimeError::InvalidInput)?;
        if basis_revision != self.revision
            || payload.len() > grant.max_bytes()
            || payload.len() > self.max_message_bytes
            || (self.class == PayloadClass::Text && std::str::from_utf8(payload).is_err())
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(())
    }
}

impl UpgradeMessageControl<'_> {
    /// Validates synthetic message direction, count, and byte bounds without
    /// reserving publication resources or writing messages.
    ///
    /// # Errors
    /// Returns an invalid-input error for a forbidden direction or exceeded bound.
    pub fn validate_synthesis(
        &self,
        messages: &UpgradeSyntheticMessages,
    ) -> Result<(), RuntimeError> {
        if self.direction != UpgradeMessageDirection::ClientToUpstream {
            return Err(RuntimeError::InvalidInput);
        }
        messages.validate_bounds(self.limits).map(|_| ())
    }

    /// Validates a proposed replacement against this invocation's pinned message
    /// revision, payload class, replacement grant, and transport message bound.
    /// Does not publish or allocate replacement bytes.
    ///
    /// # Errors
    /// Returns an invalid-input error for an unauthorized or invalid replacement.
    pub fn validate_replacement_bytes(
        &self,
        basis_revision: u64,
        payload: &[u8],
    ) -> Result<(), RuntimeError> {
        self.replacement_validation
            .validate(basis_revision, payload)
    }

    /// Returns the shared hierarchical owner for retained processing payloads.
    #[must_use]
    pub fn storage_accounting(&self) -> Arc<dyn crate::BodyStorageAccounting> {
        Arc::clone(&self.storage_accounting)
    }

    /// Returns the remaining decision budget at invocation.
    ///
    /// The runtime cancels the invocation and applies the binding's failure
    /// policy when the budget elapses.
    #[must_use]
    pub const fn budget(&self) -> Duration {
        self.budget
    }

    /// Returns the sticky cancellation covering a peer close during the
    /// hold, the decision budget, and relay teardown.
    #[must_use]
    pub const fn cancellation(&self) -> &dyn AccessCancellation {
        self.cancellation
    }

    /// Returns an owned sticky cancellation handle suitable for a detached
    /// processor invocation.
    #[must_use]
    pub fn cancellation_handle(&self) -> ForwardingCancellation {
        self.cancellation.clone()
    }
}

/// One owned synthetic server-to-client logical message.
pub struct UpgradeSyntheticMessage {
    class: PayloadClass,
    payload: Zeroizing<Vec<u8>>,
}

impl UpgradeSyntheticMessage {
    /// Creates a text message after validating UTF-8.
    ///
    /// # Errors
    ///
    /// Rejects invalid UTF-8.
    pub fn text(payload: Vec<u8>) -> Result<Self, RuntimeError> {
        std::str::from_utf8(&payload).map_err(|_| RuntimeError::InvalidInput)?;
        Ok(Self {
            class: PayloadClass::Text,
            payload: Zeroizing::new(payload),
        })
    }

    /// Creates a binary message.
    #[must_use]
    pub fn binary(payload: Vec<u8>) -> Self {
        Self {
            class: PayloadClass::Binary,
            payload: Zeroizing::new(payload),
        }
    }

    /// Returns the logical payload class.
    #[must_use]
    pub const fn class(&self) -> PayloadClass {
        self.class
    }

    /// Returns the payload bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

/// Relay disposition after ordered synthetic messages are written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpgradeSyntheticAfter {
    /// Keep the WebSocket open for later logical messages.
    KeepOpen,
    /// Close both peers normally after the synthetic messages are written.
    Close,
}

/// Ordered synthetic server-to-client messages and their terminal disposition.
pub struct UpgradeSyntheticMessages {
    messages: Vec<UpgradeSyntheticMessage>,
    after: UpgradeSyntheticAfter,
}

impl UpgradeSyntheticMessages {
    pub(crate) fn validate_bounds(
        &self,
        limits: UpgradeMessageLimits,
    ) -> Result<usize, RuntimeError> {
        if self.messages.len() > limits.max_synthetic_messages() {
            return Err(RuntimeError::InvalidInput);
        }
        let mut aggregate = 0_usize;
        for message in &self.messages {
            if message.payload().len() > limits.max_synthetic_message_bytes() {
                return Err(RuntimeError::InvalidInput);
            }
            aggregate = aggregate
                .checked_add(message.payload().len())
                .ok_or(RuntimeError::InvalidInput)?;
            if aggregate > limits.max_synthetic_batch_bytes() {
                return Err(RuntimeError::InvalidInput);
            }
        }
        Ok(aggregate)
    }

    /// Creates a nonempty ordered synthesis result.
    ///
    /// Final count and payload bounds are independently revalidated against
    /// the exact upgrade binding before any message is written.
    ///
    /// # Errors
    ///
    /// Rejects an empty result or the process-wide count ceiling.
    pub fn new(
        messages: Vec<UpgradeSyntheticMessage>,
        after: UpgradeSyntheticAfter,
    ) -> Result<Self, RuntimeError> {
        if messages.is_empty() || messages.len() > MAX_SYNTHETIC_MESSAGES {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self { messages, after })
    }

    /// Returns the relay disposition after synthesis.
    #[must_use]
    pub const fn after(&self) -> UpgradeSyntheticAfter {
        self.after
    }

    /// Returns the ordered messages.
    #[must_use]
    pub fn messages(&self) -> &[UpgradeSyntheticMessage] {
        &self.messages
    }
}

/// One complete replacement of the message presented to a direction hook.
///
/// The replacement names the presented message's revision
/// ([`UpgradeLogicalMessage::revision`]) as its basis and keeps the
/// direction, text/binary class, sequence, and framing of the message it
/// replaces; a text replacement must be valid UTF-8. The runtime emits every
/// changed message uncompressed, using frames within the configured frame limit.
pub struct UpgradeMessageReplacement {
    basis_revision: u64,
    payload: crate::ProcessingPayload,
}

impl UpgradeMessageReplacement {
    /// Creates a replacement based on the named revision.
    #[must_use]
    pub fn new(basis_revision: u64, payload: crate::ProcessingPayload) -> Self {
        Self {
            basis_revision,
            payload,
        }
    }

    /// Returns the revision this replacement is based on.
    #[must_use]
    pub const fn basis_revision(&self) -> u64 {
        self.basis_revision
    }

    pub(crate) fn payload(&self) -> &[u8] {
        &self.payload
    }
}

impl fmt::Debug for UpgradeMessageReplacement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UpgradeMessageReplacement")
            .field("basis_revision", &self.basis_revision)
            .field("len", &self.payload.len())
            .finish()
    }
}

/// The logical-message content selected by a continue decision.
pub enum UpgradeMessageContent {
    /// Publish the presented revision unchanged.
    Retain,
    /// Publish one complete replacement of the same class.
    Replace(UpgradeMessageReplacement),
}

/// A continued message and its optional exactly-once publication
/// callback.
///
/// A product attaches a callback when the active chain created provisional
/// state. The runtime reports
/// [`PublicationFenceOutcome::PublicationStarted`](crate::PublicationFenceOutcome::PublicationStarted)
/// on the first successful output frame write. If no byte is written, the
/// callback reports
/// [`PublicationFenceOutcome::NotPublished`](crate::PublicationFenceOutcome::NotPublished)
/// when the continuation is released.
pub struct UpgradeMessageContinuation {
    content: UpgradeMessageContent,
    publication_fence: Option<SharedPublicationFence>,
}

impl UpgradeMessageContinuation {
    /// Creates a single-use continuation and binds its optional publication
    /// callback.
    ///
    /// The callback is fixed at construction so provisional state cannot be
    /// rebound or silently replaced before the runtime consumes the decision.
    #[must_use]
    pub fn new(
        content: UpgradeMessageContent,
        publication_fence: Option<Box<dyn PublicationFence>>,
    ) -> Self {
        Self {
            content,
            publication_fence: publication_fence.map(SharedPublicationFence::new),
        }
    }

    pub(crate) fn into_parts(self) -> (UpgradeMessageContent, Option<SharedPublicationFence>) {
        (self.content, self.publication_fence)
    }
}

/// Sanitized hook-declared failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum UpgradeMessageHookFailure {
    /// The native screening storage budget or allocator could not retain this unit.
    ScreeningCapacity(crate::BodyStorageChargeError),
    /// The proposed decision could not allocate its publication before any bytes
    /// were published. The binding's failure action governs the retained original.
    PublicationCapacity(crate::BodyStorageChargeError),
    /// The external processor is unavailable.
    Unavailable,
    /// The external processor has no bounded capacity for this message.
    AtCapacity,
    /// The processor failed without returning a decision.
    Failed,
}

/// Whether the first frame byte of one accepted message became observable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpgradeMessagePublicationState {
    /// No frame byte was published.
    NotPublished,
    /// At least the first frame byte was published.
    PublicationStarted,
}

/// Sanitized final downstream or upstream delivery result for one accepted
/// logical message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpgradeMessageDeliveryOutcome {
    /// The complete reconstructed message, including flush, was delivered.
    Delivered,
    /// Message publication failed before or after its first frame byte.
    Failed,
}

/// Delivery completion kept distinct from source and effective observations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UpgradeMessageDeliveryCompletion {
    direction: UpgradeMessageDirection,
    sequence: u64,
    final_revision: u64,
    publication_state: UpgradeMessagePublicationState,
    outcome: UpgradeMessageDeliveryOutcome,
}

/// Exactly-once terminal for one WebSocket message source direction.
///
/// This stream-wide lifecycle is independent of each effective-message view
/// and each message-delivery completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UpgradeMessageSourceCompletion {
    direction: UpgradeMessageDirection,
    outcome: ForwardingSourceOutcome,
}

impl UpgradeMessageSourceCompletion {
    pub(crate) const fn client(outcome: ForwardingSourceOutcome) -> Self {
        Self {
            direction: UpgradeMessageDirection::ClientToUpstream,
            outcome,
        }
    }

    pub(crate) const fn server(outcome: ForwardingSourceOutcome) -> Self {
        Self {
            direction: UpgradeMessageDirection::UpstreamToClient,
            outcome,
        }
    }

    /// Returns the completed logical-message source direction.
    #[must_use]
    pub const fn direction(self) -> UpgradeMessageDirection {
        self.direction
    }

    /// Returns how consumption of the bound message source ended.
    #[must_use]
    pub const fn outcome(self) -> ForwardingSourceOutcome {
        self.outcome
    }
}

/// Nonblocking sink for passive logical-message observations.
///
/// Source callbacks identify the normalized pre-processing bytes; effective
/// callbacks identify the final selected revision. Their timing never gates
/// publication. Implementations may only synchronously copy into
/// already-admitted bounded storage. They have no decision or
/// replacement authority; returning `false` reports a view gap and never
/// delays, denies, rewrites, or closes traffic. View completion supplies the
/// later publication truth independently.
pub trait UpgradeMessageObserver: Send + Sync {
    /// Attempts to accept the normalized peer source view.
    fn try_observe_source(&self, message: UpgradeLogicalMessage<'_>) -> bool;

    /// Attempts to accept the final selected publication revision.
    fn try_observe_effective(&self, message: UpgradeLogicalMessage<'_>) -> bool;

    /// Attempts to accept publication completion for one effective view.
    fn try_view_complete(&self, completion: UpgradeMessageDeliveryCompletion) -> bool;

    /// Reports a dropped or non-normalizable observation without affecting
    /// the established stream. This callback itself must not block.
    fn observation_gap(&self, gap: UpgradeMessageObservationGap);

    /// Reports the bound direction's logical-message source terminal exactly once.
    fn source_complete(&self, completion: UpgradeMessageSourceCompletion);
}

/// Independent drop-only admission for Runtime-owned passive logical-message
/// normalization storage across WebSocket, SSE, and typed stream transports.
pub trait PassiveObservationAdmission: Send + Sync {
    /// Takes one logical observation slot without waiting. Growing byte storage
    /// must not consume additional logical slots.
    fn try_acquire_slot(&self) -> Option<Box<dyn Send>>;

    /// Returns the pinned, nonblocking authority for retained buffer capacities
    /// and conservative transport bookkeeping allowances. This operational
    /// budget is independent of logical size/count limits and is not process RSS.
    fn byte_accounting(&self) -> Arc<dyn crate::BodyStorageAccounting>;

    /// Composes one slot and a byte reservation for transports whose checked
    /// normalization plan still uses an upfront maximum. Failure rolls back.
    fn try_acquire(&self, bytes: usize) -> Option<Box<dyn Send>> {
        let slot = self.try_acquire_slot()?;
        let accounting = self.byte_accounting();
        accounting.try_charge(bytes).ok()?;
        Some(Box::new(PassiveObservationCombinedLease {
            _slot: slot,
            accounting,
            bytes,
        }))
    }
}

struct PassiveObservationCombinedLease {
    _slot: Box<dyn Send>,
    accounting: Arc<dyn crate::BodyStorageAccounting>,
    bytes: usize,
}
impl Drop for PassiveObservationCombinedLease {
    fn drop(&mut self) {
        self.accounting.release(self.bytes);
    }
}

/// Sanitized cause of a real passive observation resource failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PassiveAdmissionFailureReason {
    /// No observation slots remain.
    SlotCapacity,
    /// The byte pool cannot accept the complete requested charge.
    ByteCapacity,
    /// The requested size cannot be represented by the pool.
    InvalidSize,
    /// The resource authority is closed or unavailable.
    Unavailable,
    /// The allocator failed after a successful charge was rolled back.
    AllocationFailed,
}

/// Counts sampled at an actual failed attempt. Concurrent activity means the
/// remaining slot/byte fields are informative snapshots, not an atomic promise.
/// No identity or content is included. Allocation failures report the requested
/// allocator capacity; byte-capacity failures report the attempted full charge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PassiveAdmissionFailure {
    /// Fixed failure cause.
    pub reason: PassiveAdmissionFailureReason,
    /// Slots requested by this operation; byte growth requests zero.
    pub requested_slots: usize,
    /// Requested charge/allocation bytes, absent for a slot-only failure.
    pub requested_bytes: Option<usize>,
    /// Configured shared slot ceiling.
    pub configured_slots: usize,
    /// Available slots sampled after failure.
    pub remaining_slots: usize,
    /// Configured shared byte ceiling.
    pub configured_bytes: usize,
    /// Available bytes sampled after failure.
    pub remaining_bytes: usize,
}

/// Product-owned, nonblocking and nonpanicking metadata-only failure reporting.
pub trait PassiveAdmissionFailureObserver: Send + Sync {
    /// Reports one actual rejected charge/acquisition or allocation failure.
    fn rejected(&self, failure: PassiveAdmissionFailure);
}

/// Generation-pinned passive observation capability for one direction.
///
/// This capability owns no active decision hook, replacement authority,
/// publication fence, or active request permit. Its bound is used only for
/// best-effort logical normalization; exceeding it produces a gap while the
/// original WebSocket frames continue unchanged.
pub struct UpgradeMessageObservation {
    epoch: ReceiverProcessingEpochLease,
    limits: UpgradeMessageLimits,
    direction: UpgradeMessageDirection,
    view: UpgradeMessageObservationView,
    observer: Arc<dyn UpgradeMessageObserver>,
    admission: Arc<dyn PassiveObservationAdmission>,
}

impl fmt::Debug for UpgradeMessageObservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UpgradeMessageObservation")
            .field("generation", &self.epoch.generation())
            .field("limits", &self.limits)
            .field("direction", &self.direction)
            .field("view", &self.view)
            .finish_non_exhaustive()
    }
}

impl UpgradeMessageObservation {
    /// Binds one passive observer to an exact processing epoch and immutable
    /// WebSocket normalization limits.
    #[must_use]
    pub fn new(
        epoch: ReceiverProcessingEpochLease,
        limits: UpgradeMessageLimits,
        direction: UpgradeMessageDirection,
        view: UpgradeMessageObservationView,
        observer: Arc<dyn UpgradeMessageObserver>,
        admission: Arc<dyn PassiveObservationAdmission>,
    ) -> Self {
        Self {
            epoch,
            limits,
            direction,
            view,
            observer,
            admission,
        }
    }

    /// Returns the retained generation.
    #[must_use]
    pub const fn generation(&self) -> PolicyGeneration {
        self.epoch.generation()
    }

    /// Returns the passive normalization limits.
    #[must_use]
    pub const fn limits(&self) -> UpgradeMessageLimits {
        self.limits
    }

    /// Returns the independently observed direction.
    #[must_use]
    pub const fn direction(&self) -> UpgradeMessageDirection {
        self.direction
    }

    /// Returns the one independently selected passive view.
    #[must_use]
    pub const fn view(&self) -> UpgradeMessageObservationView {
        self.view
    }

    pub(crate) fn belongs_to(&self, identity: &SnapshotIdentity) -> bool {
        self.epoch.belongs_to(identity)
    }

    pub(crate) fn observer(&self) -> &Arc<dyn UpgradeMessageObserver> {
        &self.observer
    }

    pub(crate) fn try_acquire_normalization(&self) -> Option<Box<dyn Send>> {
        let representations = if self.limits.allow_permessage_deflate() {
            2
        } else {
            1
        };
        self.limits
            .max_message_bytes()
            .checked_mul(representations)
            .and_then(|bytes| self.admission.try_acquire(bytes))
    }

    pub(crate) fn peer_message<'a>(
        &self,
        class: PayloadClass,
        compressed_on_wire: bool,
        sequence: u64,
        revision: u64,
        payload: &'a [u8],
    ) -> UpgradeLogicalMessage<'a> {
        UpgradeLogicalMessage {
            direction: self.direction,
            origin: UpgradeMessageOrigin::Peer,
            class,
            compressed_on_wire,
            sequence: Some(sequence),
            parent_sequence: None,
            delivery_order: None,
            generation: self.generation(),
            revision,
            payload,
        }
    }
}

/// Independently optional source and effective observations in each direction.
pub struct UpgradeMessageObservationsInput {
    /// Original client messages addressed to the upstream server.
    pub client_source: Option<UpgradeMessageObservation>,
    /// Final client messages selected for upstream publication.
    pub client_effective: Option<UpgradeMessageObservation>,
    /// Original server messages addressed to the downstream client.
    pub server_source: Option<UpgradeMessageObservation>,
    /// Final server messages selected for downstream publication.
    pub server_effective: Option<UpgradeMessageObservation>,
}

/// Failure to bind passive WebSocket observations by direction and view.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum UpgradeMessageObservationBindingError {
    /// No observation was configured.
    #[error("upgrade message observation has no direction bindings")]
    NoDirectionBindings,
    /// An observation was placed in the opposite direction slot.
    #[error("upgrade message observation direction does not match its binding")]
    DirectionMismatch,
    /// An observation was placed in the opposite view slot.
    #[error("upgrade message observation view does not match its binding")]
    ViewMismatch,
}

#[derive(Debug)]
pub(crate) struct UpgradeDirectionObservations {
    pub(crate) source: Option<UpgradeMessageObservation>,
    pub(crate) effective: Option<UpgradeMessageObservation>,
}

/// Move-only, independently admitted source and effective observation bindings.
#[derive(Debug)]
pub struct UpgradeMessageObservations {
    client: UpgradeDirectionObservations,
    server: UpgradeDirectionObservations,
}

impl UpgradeMessageObservations {
    /// Binds at most one passive observer to each direction and view.
    ///
    /// # Errors
    ///
    /// Rejects empty input or an observation whose direction or view differs
    /// from its slot. Each slot retains independent admission and gap state.
    pub fn new(
        input: UpgradeMessageObservationsInput,
    ) -> Result<Self, UpgradeMessageObservationBindingError> {
        let bindings = Self {
            client: UpgradeDirectionObservations {
                source: input.client_source,
                effective: input.client_effective,
            },
            server: UpgradeDirectionObservations {
                source: input.server_source,
                effective: input.server_effective,
            },
        };
        if bindings.iter().next().is_none() {
            return Err(UpgradeMessageObservationBindingError::NoDirectionBindings);
        }
        for (direction, pair) in [
            (UpgradeMessageDirection::ClientToUpstream, &bindings.client),
            (UpgradeMessageDirection::UpstreamToClient, &bindings.server),
        ] {
            for (view, observation) in [
                (UpgradeMessageObservationView::Source, pair.source.as_ref()),
                (
                    UpgradeMessageObservationView::Effective,
                    pair.effective.as_ref(),
                ),
            ] {
                if let Some(observation) = observation {
                    if observation.direction() != direction {
                        return Err(UpgradeMessageObservationBindingError::DirectionMismatch);
                    }
                    if observation.view() != view {
                        return Err(UpgradeMessageObservationBindingError::ViewMismatch);
                    }
                }
            }
        }
        Ok(bindings)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &UpgradeMessageObservation> {
        [
            &self.client.source,
            &self.client.effective,
            &self.server.source,
            &self.server.effective,
        ]
        .into_iter()
        .filter_map(Option::as_ref)
    }

    pub(crate) fn into_directions(
        self,
    ) -> (
        Option<UpgradeDirectionObservations>,
        Option<UpgradeDirectionObservations>,
    ) {
        let nonempty = |pair: UpgradeDirectionObservations| {
            (pair.source.is_some() || pair.effective.is_some()).then_some(pair)
        };
        (nonempty(self.client), nonempty(self.server))
    }

    pub(crate) fn projection_limits(&self) -> UpgradeMessageLimits {
        self.iter()
            .find(|observation| observation.limits().allow_permessage_deflate())
            .or_else(|| self.iter().next())
            .expect("checked observations are nonempty")
            .limits()
    }
}

impl UpgradeMessageDeliveryCompletion {
    pub(crate) const fn new(
        direction: UpgradeMessageDirection,
        sequence: u64,
        final_revision: u64,
        publication_state: UpgradeMessagePublicationState,
        outcome: UpgradeMessageDeliveryOutcome,
    ) -> Self {
        Self {
            direction,
            sequence,
            final_revision,
            publication_state,
            outcome,
        }
    }

    /// Returns the message direction.
    #[must_use]
    pub const fn direction(self) -> UpgradeMessageDirection {
        self.direction
    }

    /// Returns the stable source sequence within the direction.
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    /// Returns the final selected revision.
    #[must_use]
    pub const fn final_revision(self) -> u64 {
        self.final_revision
    }

    /// Returns whether any frame byte crossed the publication fence.
    #[must_use]
    pub const fn publication_state(self) -> UpgradeMessagePublicationState {
        self.publication_state
    }

    /// Returns the sanitized full-message delivery result.
    #[must_use]
    pub const fn outcome(self) -> UpgradeMessageDeliveryOutcome {
        self.outcome
    }
}

/// Chain-neutral complete-message decision.
pub enum UpgradeMessageDecision {
    /// Publish the retained or replaced message in its original direction.
    Continue(UpgradeMessageContinuation),
    /// Suppress the message and close both peers with policy violation 1008.
    Deny,
    /// Suppress a client message and emit ordered server messages to the client.
    ///
    /// This effect is invalid for a server-direction binding and resolves
    /// through that binding's failure action before the message is published.
    Synthesize(UpgradeSyntheticMessages),
    /// The hook failed; the binding's failure policy applies.
    Error(UpgradeMessageHookFailure),
}

/// Product-configured handling of a hook failure, decision timeout, or
/// invalid decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpgradeMessageFailureAction {
    /// Publish the latest accepted revision unchanged.
    Continue,
    /// Suppress the message and apply the post-publication mapping as a
    /// policy denial (close code 1008).
    Deny,
    /// Suppress the message and apply the post-publication mapping as an
    /// integration failure (close code 1011).
    Error,
}

/// Handling of a suppressed message on an established stream whose upgrade
/// response is already published.
pub enum UpgradeMessagePostPublication {
    /// Close both peers with the failure's close code.
    Close,
    /// Suppress the message and keep the stream open.
    ///
    /// Legal only when the binding declares messages independently droppable.
    DropMessage,
    /// Suppress the message, write this static server batch to the client,
    /// and apply the batch's disposition.
    Synthesize(UpgradeSyntheticMessages),
}

/// Complete-message replacement authority for the bound hook.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UpgradeMessageReplacementGrant {
    max_bytes: usize,
}

impl UpgradeMessageReplacementGrant {
    /// Grants replacement of complete messages in one bound direction up to
    /// `max_bytes`.
    ///
    /// # Errors
    ///
    /// Rejects a zero bound.
    pub fn new(max_bytes: usize) -> Result<Self, UpgradeMessageBindingError> {
        if max_bytes == 0 {
            return Err(UpgradeMessageBindingError::InvalidReplacementBound);
        }
        Ok(Self { max_bytes })
    }

    /// Returns the maximum accepted replacement size.
    #[must_use]
    pub const fn max_bytes(self) -> usize {
        self.max_bytes
    }
}

/// Failure to bind one message-processing configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum UpgradeMessageBindingError {
    /// The replacement bound is zero or exceeds the decoded message limit.
    #[error("upgrade message replacement bound is invalid")]
    InvalidReplacementBound,
    /// The decision budget is zero.
    #[error("upgrade message decision budget is zero")]
    ZeroDecisionBudget,
    /// `drop_message` was configured for a profile whose messages are not
    /// independently droppable.
    #[error("upgrade messages are not independently droppable")]
    MessagesNotDroppable,
    /// No client- or server-direction hook was configured.
    #[error("upgrade message processing has no direction bindings")]
    NoDirectionBindings,
    /// Server processing attempted to enable client-only drop, synthesis, or
    /// synthetic-observation behavior.
    #[error("upgrade server message binding enables a client-only effect")]
    InvalidServerBinding,
}

/// Inputs for one checked message-processing binding.
pub struct UpgradeMessageBindingInput {
    /// Complete-message replacement authority, if granted.
    pub replacement: Option<UpgradeMessageReplacementGrant>,
    /// Handling of hook failures, decision timeouts, and invalid decisions.
    pub on_failure: UpgradeMessageFailureAction,
    /// Handling of shared screening count or payload-budget exhaustion.
    pub on_capacity: crate::CapacityAction,
    /// Established-stream handling of a suppressed message.
    pub post_publication: UpgradeMessagePostPublication,
    /// Per-message decision budget.
    pub decision_budget: Duration,
    /// Whether the client profile declares messages independently droppable.
    ///
    /// WebSocket does not by default; a product declares it only for an
    /// application profile whose messages carry no cross-message state.
    pub messages_independently_droppable: bool,
    /// Whether the hook observes proxy-originated synthetic server messages.
    pub observe_synthetic: bool,
}

pub(crate) enum PostPublication {
    Close,
    DropMessage,
    Synthesize(Arc<UpgradeSyntheticMessages>),
}

/// Checked per-upgrade processing authority and failure policy.
pub struct UpgradeMessageBinding {
    replacement: Option<UpgradeMessageReplacementGrant>,
    on_failure: UpgradeMessageFailureAction,
    on_capacity: crate::CapacityAction,
    post_publication: PostPublication,
    decision_budget: Duration,
    observe_synthetic: bool,
}

impl fmt::Debug for UpgradeMessageBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UpgradeMessageBinding")
            .field("on_capacity", &self.on_capacity)
            .field("replacement", &self.replacement)
            .field("on_failure", &self.on_failure)
            .field(
                "post_publication",
                &match self.post_publication {
                    PostPublication::Close => "close",
                    PostPublication::DropMessage => "drop_message",
                    PostPublication::Synthesize(_) => "synthesize",
                },
            )
            .field("decision_budget", &self.decision_budget)
            .field("observe_synthetic", &self.observe_synthetic)
            .finish()
    }
}

impl UpgradeMessageBinding {
    /// Returns the shared screening capacity policy.
    #[must_use]
    pub const fn on_capacity(&self) -> crate::CapacityAction {
        self.on_capacity
    }

    /// Validates one binding.
    ///
    /// # Errors
    ///
    /// Rejects a zero decision budget and `drop_message` without the
    /// droppable declaration.
    pub fn new(input: UpgradeMessageBindingInput) -> Result<Self, UpgradeMessageBindingError> {
        if input.decision_budget.is_zero() {
            return Err(UpgradeMessageBindingError::ZeroDecisionBudget);
        }
        let post_publication = match input.post_publication {
            UpgradeMessagePostPublication::Close => PostPublication::Close,
            UpgradeMessagePostPublication::DropMessage => {
                if !input.messages_independently_droppable {
                    return Err(UpgradeMessageBindingError::MessagesNotDroppable);
                }
                PostPublication::DropMessage
            }
            UpgradeMessagePostPublication::Synthesize(messages) => {
                PostPublication::Synthesize(Arc::new(messages))
            }
        };
        Ok(Self {
            replacement: input.replacement,
            on_failure: input.on_failure,
            on_capacity: input.on_capacity,
            post_publication,
            decision_budget: input.decision_budget,
            observe_synthetic: input.observe_synthetic,
        })
    }

    /// Returns the replacement grant, if any.
    #[must_use]
    pub const fn replacement(&self) -> Option<UpgradeMessageReplacementGrant> {
        self.replacement
    }

    /// Returns the failure action.
    #[must_use]
    pub const fn on_failure(&self) -> UpgradeMessageFailureAction {
        self.on_failure
    }

    /// Returns the per-message decision budget.
    #[must_use]
    pub const fn decision_budget(&self) -> Duration {
        self.decision_budget
    }

    /// Reports whether the hook observes synthetic server messages.
    #[must_use]
    pub const fn observe_synthetic(&self) -> bool {
        self.observe_synthetic
    }

    pub(crate) const fn post_publication(&self) -> &PostPublication {
        &self.post_publication
    }
}

/// Complete logical-message hook retained by one direction binding.
pub trait UpgradeMessageHook: Send + Sync {
    /// Reports expiry of Runtime's processing decision budget. This callback
    /// cannot change the configured failure action and must not block or panic.
    fn decision_timed_out(&self) {}

    /// Reports a resource denial before the affected message is published.
    /// Screening admission skips use the direction's capacity `Continue` policy.
    /// Synthetic prepublication resource failures instead use `on_failure`, which
    /// may forward the original, deny, or terminate with an error. The denial
    /// supplies only resource/scope metadata. This callback is not a publication
    /// receipt, cannot change the selected action, and must not block or panic.
    fn capacity_skipped(
        &self,
        _direction: UpgradeMessageDirection,
        _sequence: u64,
        _revision: u64,
        _denial: crate::UpgradeAdmissionDenial,
    ) {
    }

    /// Best-effort, nonblocking observation of one original peer message and,
    /// for an opted-in client binding, proxy-originated synthetic messages.
    ///
    /// For peer-originated messages,
    /// [`UpgradeLogicalMessage::compressed_on_wire`] describes the received
    /// source representation. Implementations may synchronously copy into an
    /// already-admitted queue; they must not block or affect forwarding.
    fn try_observe(&self, message: UpgradeLogicalMessage<'_>);

    /// Best-effort, nonblocking observation of the final message selected for
    /// publication in its original direction.
    ///
    /// This callback runs after trusted-replacement validation, but before the
    /// first output frame byte. In the client direction, native redaction has
    /// already run once on the original message and is not reapplied to a
    /// replacement. The message is always represented as the uncompressed
    /// logical payload that will be emitted.
    /// A replacement advances the presented revision once. Implementations
    /// select whether this effective view, the source view supplied to
    /// [`Self::try_observe`], or both are configured; they must not block or
    /// affect forwarding. [`UpgradeLogicalMessage::compressed_on_wire`] is
    /// `false` because this runtime emits accepted messages as one uncompressed
    /// FIN message. When an observation was accepted, the
    /// returned callback receives its terminal `published`/`not_published`
    /// outcome and is joined with any active-operation publication callback.
    fn try_observe_effective(
        &self,
        message: UpgradeLogicalMessage<'_>,
    ) -> Option<Box<dyn PublicationFence>>;

    /// Nonblocking terminal observation for one accepted message publication.
    ///
    /// This is emitted exactly once after the complete frame flush or a failed
    /// publication attempt. It is independent of the effective observation's
    /// first-byte fence and of direction-wide source completion.
    fn delivery_complete(&self, completion: UpgradeMessageDeliveryCompletion);

    /// Reports the server-direction logical-message source terminal exactly
    /// once for the lifetime of the established WebSocket relay.
    ///
    /// This callback is made after the last source observation and remains
    /// distinct from per-message effective-view and delivery completion. A
    /// normal upstream close reports `Complete`; policy/cancellation reports
    /// `PolicyCancelled`; framing or upstream transport failure reports
    /// `TransportFailure`.
    fn source_complete(&self, completion: UpgradeMessageSourceCompletion);

    /// Decides one logical message serially before publication.
    ///
    /// Observe-only implementations return a continuation retaining the
    /// message immediately.
    /// Control frames are never presented.
    fn process<'a>(
        &'a self,
        control: UpgradeMessageControl<'a>,
        message: UpgradeLogicalMessage<'a>,
    ) -> BoxFuture<'a, UpgradeMessageDecision>;
}

/// One direction's independently checked binding and hook.
pub struct UpgradeMessageDirectionProcessing {
    binding: UpgradeMessageBinding,
    hook: Arc<dyn UpgradeMessageHook>,
}

impl fmt::Debug for UpgradeMessageDirectionProcessing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UpgradeMessageDirectionProcessing")
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

impl UpgradeMessageDirectionProcessing {
    /// Binds one checked direction policy to its hook.
    #[must_use]
    pub fn new(binding: UpgradeMessageBinding, hook: Arc<dyn UpgradeMessageHook>) -> Self {
        Self { binding, hook }
    }

    /// Returns this direction's checked binding.
    #[must_use]
    pub const fn binding(&self) -> &UpgradeMessageBinding {
        &self.binding
    }

    pub(crate) fn hook(&self) -> &Arc<dyn UpgradeMessageHook> {
        &self.hook
    }
}

/// Independently optional client- and server-direction processing inputs.
pub struct UpgradeMessageProcessingInput {
    /// Client messages addressed to the upstream server.
    pub client: Option<UpgradeMessageDirectionProcessing>,
    /// Server messages addressed to the downstream client.
    pub server: Option<UpgradeMessageDirectionProcessing>,
}

/// Move-only exact-generation processing capability for one matched upgrade.
pub struct UpgradeMessageProcessing {
    epoch: ReceiverProcessingEpochLease,
    limits: UpgradeMessageLimits,
    client: Option<UpgradeMessageDirectionProcessing>,
    server: Option<UpgradeMessageDirectionProcessing>,
}

impl fmt::Debug for UpgradeMessageProcessing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UpgradeMessageProcessing")
            .field("generation", &self.epoch.generation())
            .field("limits", &self.limits)
            .field("client", &self.client)
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl UpgradeMessageProcessing {
    /// Binds independent direction hooks and policies to an exact snapshot
    /// epoch under shared immutable wire limits.
    ///
    /// # Errors
    ///
    /// Rejects an empty processing input, any replacement grant above the
    /// decoded message limit, or a server binding whose established-stream
    /// action could drop or synthesize a server message.
    pub fn new(
        epoch: ReceiverProcessingEpochLease,
        limits: UpgradeMessageLimits,
        input: UpgradeMessageProcessingInput,
    ) -> Result<Self, UpgradeMessageBindingError> {
        if input.client.is_none() && input.server.is_none() {
            return Err(UpgradeMessageBindingError::NoDirectionBindings);
        }
        if [&input.client, &input.server]
            .into_iter()
            .flatten()
            .any(|direction| {
                direction
                    .binding
                    .replacement
                    .is_some_and(|grant| grant.max_bytes() > limits.max_message_bytes())
            })
        {
            return Err(UpgradeMessageBindingError::InvalidReplacementBound);
        }
        if input.server.as_ref().is_some_and(|server| {
            !matches!(server.binding.post_publication, PostPublication::Close)
                || server.binding.observe_synthetic
        }) {
            return Err(UpgradeMessageBindingError::InvalidServerBinding);
        }
        Ok(Self {
            epoch,
            limits,
            client: input.client,
            server: input.server,
        })
    }

    /// Returns the retained generation.
    #[must_use]
    pub const fn generation(&self) -> PolicyGeneration {
        self.epoch.generation()
    }

    /// Returns the immutable message limits.
    #[must_use]
    pub const fn limits(&self) -> UpgradeMessageLimits {
        self.limits
    }

    /// Returns the checked client-direction binding, if configured.
    #[must_use]
    pub const fn client_binding(&self) -> Option<&UpgradeMessageBinding> {
        match self.client.as_ref() {
            Some(direction) => Some(&direction.binding),
            None => None,
        }
    }

    /// Returns the checked server-direction binding, if configured.
    #[must_use]
    pub const fn server_binding(&self) -> Option<&UpgradeMessageBinding> {
        match self.server.as_ref() {
            Some(direction) => Some(&direction.binding),
            None => None,
        }
    }

    pub(crate) fn belongs_to(&self, identity: &SnapshotIdentity) -> bool {
        self.epoch.belongs_to(identity)
    }

    pub(crate) fn direction(
        &self,
        direction: UpgradeMessageDirection,
    ) -> Option<&UpgradeMessageDirectionProcessing> {
        match direction {
            UpgradeMessageDirection::ClientToUpstream => self.client.as_ref(),
            UpgradeMessageDirection::UpstreamToClient => self.server.as_ref(),
        }
    }

    pub(crate) fn control<'a>(
        &self,
        direction: UpgradeMessageDirection,
        cancellation: &'a ForwardingCancellation,
        storage_accounting: Arc<dyn crate::BodyStorageAccounting>,
        replacement_validation: UpgradeReplacementValidation,
    ) -> Option<UpgradeMessageControl<'a>> {
        self.direction(direction)
            .map(|processing| UpgradeMessageControl {
                replacement_validation,
                direction,
                limits: self.limits(),
                budget: processing.binding.decision_budget,
                cancellation,
                storage_accounting,
            })
    }

    pub(crate) fn peer_message<'a>(
        &self,
        direction: UpgradeMessageDirection,
        class: PayloadClass,
        compressed_on_wire: bool,
        sequence: u64,
        revision: u64,
        payload: &'a [u8],
    ) -> UpgradeLogicalMessage<'a> {
        UpgradeLogicalMessage {
            direction,
            origin: UpgradeMessageOrigin::Peer,
            class,
            compressed_on_wire,
            sequence: Some(sequence),
            parent_sequence: None,
            delivery_order: None,
            generation: self.generation(),
            revision,
            payload,
        }
    }

    pub(crate) fn synthetic_message<'a>(
        &self,
        class: PayloadClass,
        parent_sequence: u64,
        delivery_order: u64,
        payload: &'a [u8],
    ) -> UpgradeLogicalMessage<'a> {
        UpgradeLogicalMessage {
            direction: UpgradeMessageDirection::UpstreamToClient,
            origin: UpgradeMessageOrigin::Proxy,
            class,
            compressed_on_wire: false,
            sequence: None,
            parent_sequence: Some(parent_sequence),
            delivery_order: Some(delivery_order),
            generation: self.generation(),
            revision: 0,
            payload,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_control_handle_shares_sticky_cancellation_identity() {
        let cancellation = ForwardingCancellation::new();
        let control = UpgradeMessageControl {
            direction: UpgradeMessageDirection::ClientToUpstream,
            limits: UpgradeMessageLimits::new(128, 1024, 8, 128, 256, false).unwrap(),
            replacement_validation: UpgradeReplacementValidation {
                revision: 0,
                class: PayloadClass::Text,
                max_message_bytes: 1024,
                grant: None,
            },
            storage_accounting: crate::PayloadBudget::new(1024).unwrap(),
            budget: Duration::from_secs(1),
            cancellation: &cancellation,
        };
        let owned = control.cancellation_handle();

        assert!(!owned.is_cancelled());
        cancellation.cancel();
        assert!(owned.is_cancelled());
        assert!(control.cancellation().is_cancelled());
    }
    #[test]
    fn previews_use_pinned_authority_and_do_not_allocate() {
        let cancellation = ForwardingCancellation::new();
        let budget = crate::PayloadBudget::new(1024).unwrap();
        let mut control = UpgradeMessageControl {
            direction: UpgradeMessageDirection::ClientToUpstream,
            limits: UpgradeMessageLimits::new(8, 32, 2, 8, 12, false).unwrap(),
            replacement_validation: UpgradeReplacementValidation {
                revision: 3,
                class: PayloadClass::Text,
                max_message_bytes: 4,
                grant: Some(UpgradeMessageReplacementGrant::new(8).unwrap()),
            },
            storage_accounting: budget.clone(),
            budget: Duration::from_secs(1),
            cancellation: &cancellation,
        };
        assert!(control.validate_replacement_bytes(3, b"good").is_ok());
        for (revision, bytes) in [
            (2, b"good".as_slice()),
            (3, b"large".as_slice()),
            (3, &[0xff]),
        ] {
            assert!(control.validate_replacement_bytes(revision, bytes).is_err());
        }
        control.replacement_validation.grant = None;
        assert!(control.validate_replacement_bytes(3, b"good").is_err());
        let messages = UpgradeSyntheticMessages::new(
            vec![UpgradeSyntheticMessage::binary(vec![0; 8])],
            UpgradeSyntheticAfter::KeepOpen,
        )
        .unwrap();
        assert!(control.validate_synthesis(&messages).is_ok());
        control.direction = UpgradeMessageDirection::UpstreamToClient;
        assert!(control.validate_synthesis(&messages).is_err());
        control.direction = UpgradeMessageDirection::ClientToUpstream;
        for sizes in [vec![9], vec![8, 8], vec![1, 1, 1]] {
            let messages = UpgradeSyntheticMessages::new(
                sizes
                    .into_iter()
                    .map(|size| UpgradeSyntheticMessage::binary(vec![0; size]))
                    .collect(),
                UpgradeSyntheticAfter::KeepOpen,
            )
            .unwrap();
            assert!(control.validate_synthesis(&messages).is_err());
        }
        assert_eq!(budget.used_bytes(), 0);
    }
}
