//! Product-neutral complete HTTP request unit processing.
//!
//! The runtime retains the complete admitted request entity under its encoded,
//! decoded, and aggregate storage bounds, normalizes it to revision 0, and
//! hands it to one product-supplied asynchronous unit hook. The hook returns a
//! chain-neutral decision: forward the final revision (optionally a complete
//! canonical-identity replacement plus staged outputs), deny, synthesize a
//! complete response, or report a failure. Method, destination, request
//! target, identity, and execution context never change.

use std::future::poll_fn;
use std::sync::Arc;

use access_async_contracts::AccessCancellation;
use credential_core::{
    BoxCredentialFuture, CredentialCancellation, CredentialError, CredentialResolutionRequest,
    CredentialResolver, ResolvedCredential,
};
use http_access_types::{
    BodyRepresentation, CredentialRef, CredentialTransportRequirement, HeaderField, HeaderValue,
    HttpMethod, HttpVersion, InterceptedRequestFacts, PolicyHeaderFacts, TransportSecurity,
};
use zeroize::Zeroizing;

use crate::entity_decoding::{
    EntityCoding, EntityDecodeError, HttpEntityDecoders, decode_entity, parse_content_codings,
};
use crate::publication_fence::{PublicationFence, SharedPublicationFence};
use crate::{
    BodyBounds, BodyRetention, BodyStorageChargeError, BoxFuture, CapacityAction,
    ForwardingCancellation, LocalResponsePolicy, RuntimeError, RuntimeRequest, RuntimeResponse,
    RuntimeTrailerField, RuntimeTrailers,
};

/// Maximum output slots one unit binding may grant.
pub const MAX_HTTP_UNIT_OUTPUT_SLOTS: usize = 64;
/// Maximum bytes one staged output value may carry.
pub const MAX_HTTP_UNIT_OUTPUT_BYTES: usize = 64 * 1024;

const INTEGRITY_BOUND_HEADERS: [&str; 6] = [
    "content-digest",
    "repr-digest",
    "digest",
    "content-md5",
    "signature",
    "signature-input",
];

/// A normalized complete HTTP request unit borrowed for one hook invocation.
///
/// The entity remains owned by the runtime and replayable byte-for-byte. This
/// view is deliberately non-cloneable and has no revealing `Debug`.
pub struct HttpRequestUnit<'a> {
    request: &'a RuntimeRequest,
    content_codings: &'a [EntityCoding],
    source_content_len: u64,
    integrity_bound: bool,
}

impl HttpRequestUnit<'_> {
    /// Returns the revision number of this unit's content.
    ///
    /// This is the request's own revision counter: the admitted entity, plus
    /// one for every accepted normalization or replacement. A replacement
    /// must name exactly this number as its basis.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.request.revision()
    }

    /// Returns the checked request facts after complete entity admission.
    #[must_use]
    pub const fn facts(&self) -> &InterceptedRequestFacts {
        self.request.facts()
    }

    /// Returns the checked policy-visible header partition.
    #[must_use]
    pub const fn policy_header_facts(&self) -> &PolicyHeaderFacts {
        self.request.policy_header_facts()
    }

    /// Returns the immutable request method.
    #[must_use]
    pub const fn method(&self) -> &HttpMethod {
        self.request.facts().method()
    }

    /// Returns the immutable canonical URL.
    #[must_use]
    pub const fn url(&self) -> &http_access_types::CanonicalUrl {
        self.request.facts().url()
    }

    /// Returns the ingress HTTP version.
    #[must_use]
    pub const fn version(&self) -> HttpVersion {
        self.request.facts().version()
    }

    /// Returns the selected ordered policy-visible headers at this revision.
    #[must_use]
    pub fn headers(&self) -> &[HeaderField] {
        self.request.facts().headers()
    }

    /// Returns the content representation of the retained entity.
    #[must_use]
    pub const fn representation(&self) -> BodyRepresentation {
        self.request.body_representation()
    }

    /// Returns the ordered content codings still applied to the entity.
    ///
    /// Canonical-identity units always report an empty list.
    #[must_use]
    pub const fn content_codings(&self) -> &[EntityCoding] {
        self.content_codings
    }

    /// Returns the admitted `content-type` value, when present.
    #[must_use]
    pub fn media_type(&self) -> Option<&HeaderValue> {
        self.headers()
            .iter()
            .find(|field| field.name().as_str() == "content-type")
            .map(HeaderField::value)
    }

    /// Reports whether the entity carries digest or signature headers.
    #[must_use]
    pub const fn is_integrity_bound(&self) -> bool {
        self.integrity_bound
    }

    /// Returns the checked identity admitted with the request.
    #[must_use]
    pub fn identity(&self) -> &access_identity::IdentityContext {
        self.request.identity()
    }

    /// Returns the independently admitted execution context.
    #[must_use]
    pub const fn execution_context(&self) -> Option<&access_execution_context::ExecutionContext> {
        self.request.execution_context()
    }

    /// Returns the complete entity byte length.
    #[must_use]
    pub const fn content_len(&self) -> u64 {
        self.request.body.observed_bytes
    }

    /// Returns the admitted entity length before content-coding normalization.
    ///
    /// This counts original entity payload bytes after HTTP transfer framing
    /// has been removed. It is immutable across native normalization and later
    /// content replacement, allowing a processor profile to enforce its own
    /// source-wire entity ceiling independently of [`Self::content_len`].
    #[must_use]
    pub const fn source_content_len(&self) -> u64 {
        self.source_content_len
    }

    /// Visits the exact retained entity chunks in order.
    pub fn visit_content(&self, mut visitor: impl FnMut(&[u8])) {
        for chunk in &self.request.body.observed_chunks {
            visitor(chunk.as_bytes());
        }
    }

    /// Returns the admitted trailers, when present.
    #[must_use]
    pub const fn trailers(&self) -> Option<&RuntimeTrailers> {
        self.request.body.trailers.as_ref()
    }

    /// Derives a bounded local-response policy while this unit is live.
    ///
    /// # Errors
    ///
    /// Returns the ordinary checked local-response policy failures.
    pub fn local_response_policy(
        &self,
        body_bounds: BodyBounds,
        max_header_count: usize,
        max_header_bytes: usize,
    ) -> Result<LocalResponsePolicy, RuntimeError> {
        self.request
            .local_response_policy(body_bounds, max_header_count, max_header_bytes)
    }
}

/// Lifetime controls for one unit hook invocation.
#[derive(Clone, Copy)]
pub struct HttpUnitControl<'a> {
    replacement_binding: &'a HttpUnitBinding,
    revision: u64,
    canonical_bytes: u64,
    integrity_bound: bool,
    deadline_millis: u64,
    cancellation: &'a ForwardingCancellation,
    storage_accounting: &'a Arc<dyn crate::BodyStorageAccounting>,
}

impl HttpUnitControl<'_> {
    /// Checks replacement authority, revision, integrity policy, and canonical size.
    /// This read-only preview reserves no storage and does not guarantee later admission.
    ///
    /// # Errors
    /// Returns a sanitized error when the proposed replacement cannot be selected.
    pub fn validate_replacement_bytes(
        &self,
        basis_revision: u64,
        bytes: &[u8],
    ) -> Result<(), RuntimeError> {
        validate_http_replacement(
            self.replacement_binding,
            self.revision,
            self.canonical_bytes,
            self.integrity_bound,
            basis_revision,
            bytes.len(),
        )
        .map_err(|(_, error)| match error {
            HttpUnitError::Retention(error) => error,
            _ => RuntimeError::InvalidInput,
        })
    }

    /// Returns the shared storage authority backing this admitted request.
    #[must_use]
    pub fn storage_accounting(&self) -> Arc<dyn crate::BodyStorageAccounting> {
        Arc::clone(self.storage_accounting)
    }

    /// Returns the absolute monotonic decision deadline.
    #[must_use]
    pub const fn deadline_millis(self) -> u64 {
        self.deadline_millis
    }

    /// Returns the sticky cancellation observation for this hook invocation.
    ///
    /// The runtime owns the token and cancels it when the owner's
    /// cancellation (downstream disconnect or owner cancel) becomes sticky
    /// and when the decision deadline expires, or when the enclosing call is
    /// dropped while the hook is running. Cancellation precedes dropping the
    /// hook future, so a hook that propagated it to an external processor can
    /// send its correlated cancel.
    #[must_use]
    pub const fn cancellation(&self) -> &dyn AccessCancellation {
        self.cancellation
    }

    /// Returns an owned clone of the sticky cancellation token for work the
    /// hook detaches from its own future (for example a processor call whose
    /// cancel frame must still be sent after the hook is dropped).
    #[must_use]
    pub fn cancellation_handle(&self) -> ForwardingCancellation {
        self.cancellation.clone()
    }
}

/// Sanitized hook-declared failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HttpUnitHookFailure {
    /// The external processor is unavailable.
    Unavailable,
    /// The external processor has no bounded capacity for this unit.
    AtCapacity,
    /// The shared screening storage budget could not retain the current unit.
    ScreeningCapacity(BodyStorageChargeError),
    /// The proposed decision could not allocate its publication before any bytes
    /// were published. The binding's failure action governs the retained original.
    PublicationCapacity(BodyStorageChargeError),
    /// The processor failed without returning a decision.
    Failed,
}

/// One complete canonical-identity replacement entity.
pub struct HttpUnitReplacement {
    basis_revision: u64,
    bytes: crate::ProcessingPayload,
}

impl HttpUnitReplacement {
    /// Creates a replacement of the named basis revision from an already charged candidate.
    /// The candidate retains its storage authority through publication or discard.
    #[must_use]
    pub const fn new(basis_revision: u64, bytes: crate::ProcessingPayload) -> Self {
        Self {
            basis_revision,
            bytes,
        }
    }
}

impl std::fmt::Debug for HttpUnitReplacement {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpUnitReplacement")
            .field("basis_revision", &self.basis_revision)
            .field("length", &self.bytes.len())
            .finish()
    }
}

/// Sanitized staged-output staging failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HttpUnitOutputError {
    /// The slot was already staged for this unit.
    DuplicateSlot,
    /// The value is empty or exceeds [`MAX_HTTP_UNIT_OUTPUT_BYTES`].
    InvalidValue,
    /// More than [`MAX_HTTP_UNIT_OUTPUT_SLOTS`] values were staged.
    TooManySlots,
}

struct StagedOutput {
    slot: CredentialRef,
    value: Zeroizing<Vec<u8>>,
}

/// Opaque staged output values returned by a hook.
///
/// Values are zeroizing, never exposed as plain bytes, and released only as a
/// credential resolver at the forwarding boundary after the final plan and its
/// transport-security requirement validate.
#[derive(Default)]
pub struct HttpUnitStagedOutputs {
    outputs: Vec<StagedOutput>,
}

impl HttpUnitStagedOutputs {
    /// Creates an empty staging set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Stages one bounded value for a configuration-declared slot.
    ///
    /// # Errors
    ///
    /// Rejects duplicate slots, empty or oversized values, and slot overflow.
    pub fn stage(
        &mut self,
        slot: CredentialRef,
        value: Zeroizing<Vec<u8>>,
    ) -> Result<(), HttpUnitOutputError> {
        if value.is_empty() || value.len() > MAX_HTTP_UNIT_OUTPUT_BYTES {
            return Err(HttpUnitOutputError::InvalidValue);
        }
        if self.outputs.len() >= MAX_HTTP_UNIT_OUTPUT_SLOTS {
            return Err(HttpUnitOutputError::TooManySlots);
        }
        if self.outputs.iter().any(|output| output.slot == slot) {
            return Err(HttpUnitOutputError::DuplicateSlot);
        }
        self.outputs.push(StagedOutput { slot, value });
        Ok(())
    }

    /// Discards values staged after a previously accepted length.
    ///
    /// Removed values are zeroized when dropped. A length at or above the
    /// current length leaves the set unchanged.
    pub fn truncate(&mut self, len: usize) {
        self.outputs.truncate(len);
    }

    /// Returns the number of staged values.
    #[must_use]
    pub fn len(&self) -> usize {
        self.outputs.len()
    }

    /// Reports whether nothing is staged.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.outputs.is_empty()
    }

    /// Returns the staged slot references in staging order.
    pub fn slots(&self) -> impl Iterator<Item = &CredentialRef> {
        self.outputs.iter().map(|output| &output.slot)
    }

    fn validate(&self, grants: &[HttpUnitOutputGrant]) -> Result<(), HttpUnitError> {
        for output in &self.outputs {
            let grant = grants
                .iter()
                .find(|grant| grant.slot == output.slot)
                .ok_or(HttpUnitError::InvalidDecision)?;
            if output.value.len() > grant.max_bytes {
                return Err(HttpUnitError::InvalidDecision);
            }
        }
        Ok(())
    }

    pub(crate) fn transport_requirement_met(
        &self,
        grants: &[HttpUnitOutputGrant],
        security: &TransportSecurity,
    ) -> bool {
        self.outputs.iter().all(|output| {
            grants
                .iter()
                .find(|grant| grant.slot == output.slot)
                .is_some_and(|grant| grant.transport_requirement.allows(security))
        })
    }
}

impl std::fmt::Debug for HttpUnitStagedOutputs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpUnitStagedOutputs")
            .field("slot_count", &self.outputs.len())
            .finish()
    }
}

impl CredentialResolver for HttpUnitStagedOutputs {
    fn resolve<'a>(
        &'a self,
        request: CredentialResolutionRequest<'a>,
        cancellation: &'a dyn CredentialCancellation,
    ) -> BoxCredentialFuture<'a, Result<ResolvedCredential, CredentialError>> {
        Box::pin(async move {
            if cancellation.is_cancelled() {
                return Err(CredentialError::Cancelled);
            }
            let staged = self
                .outputs
                .iter()
                .find(|output| output.slot == *request.descriptor().reference())
                .ok_or(CredentialError::BindingMismatch)?;
            let mut writer = request.material_writer(staged.value.len())?;
            writer.as_mut_bytes().copy_from_slice(&staged.value);
            writer.finish()
        })
    }
}

/// The final content selected by a forward decision.
pub enum HttpUnitContent {
    /// Forward the current revision unchanged.
    Retain,
    /// Restore the exact pre-normalization body and headers while retaining
    /// this forward decision's validated outputs and publication fence.
    ///
    /// Unlike [`HttpUnitDecision::ForwardOriginal`], this remains a successful
    /// processing selection, with rollback authority retained until admission.
    RestoreOriginal,
    /// Install one complete canonical-identity replacement as the next revision.
    Replace(HttpUnitReplacement),
}

/// Downstream connection handling after a synthesized HTTP response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpUnitConnectionDisposition {
    /// Permit the downstream HTTP connection to remain reusable.
    KeepAlive,
    /// Close the downstream HTTP connection after delivering the response.
    Close,
}

/// A complete synthesized HTTP response and its downstream connection choice.
///
/// The response remains request-bound and is fully validated by the runtime
/// before this value reaches [`crate::StandaloneDispatch::synthesize`].
pub struct HttpUnitSyntheticResponse {
    response: Box<RuntimeResponse>,
    connection: HttpUnitConnectionDisposition,
}

impl HttpUnitSyntheticResponse {
    /// Creates a synthetic response decision for one complete request unit.
    #[must_use]
    pub fn new(response: RuntimeResponse, connection: HttpUnitConnectionDisposition) -> Self {
        Self {
            response: Box::new(response),
            connection,
        }
    }

    /// Returns the checked response.
    #[must_use]
    pub fn response(&self) -> &RuntimeResponse {
        &self.response
    }

    /// Returns the downstream connection disposition.
    #[must_use]
    pub const fn connection(&self) -> HttpUnitConnectionDisposition {
        self.connection
    }

    /// Consumes the decision into its response and connection disposition.
    #[must_use]
    pub fn into_parts(self) -> (RuntimeResponse, HttpUnitConnectionDisposition) {
        (*self.response, self.connection)
    }

    pub(crate) fn into_boxed_parts(self) -> (Box<RuntimeResponse>, HttpUnitConnectionDisposition) {
        (self.response, self.connection)
    }

    pub(crate) const fn from_boxed(
        response: Box<RuntimeResponse>,
        connection: HttpUnitConnectionDisposition,
    ) -> Self {
        Self {
            response,
            connection,
        }
    }
}

impl std::fmt::Debug for HttpUnitSyntheticResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpUnitSyntheticResponse")
            .field("status", &self.response.status())
            .field("connection", &self.connection)
            .finish_non_exhaustive()
    }
}

/// Why request processing suppressed forwarding.
///
/// Explicit rejection records a completed policy decision. Failure records a
/// technical or coverage failure whose configured action suppresses forwarding;
/// callers must not describe it as an explicit content rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessingDenialReason {
    /// Processing explicitly rejected the request content.
    ExplicitRejection,
    /// Processing could not complete and its failure policy denied forwarding.
    Failure,
}

/// The chain-neutral decision returned by a unit hook.
pub enum HttpUnitDecision {
    /// Forward the original unit and discard this processing binding's outputs.
    ForwardOriginal,
    /// Forward the final revision with staged outputs injected at the
    /// forwarding boundary.
    Forward {
        /// Retained or replaced content.
        content: HttpUnitContent,
        /// Opaque staged output values; discarded on every other outcome.
        outputs: HttpUnitStagedOutputs,
    },
    /// Suppress the unit with checked denial provenance for product dispatch.
    Deny(ProcessingDenialReason),
    /// Suppress the unit and return this complete checked response and
    /// downstream connection disposition.
    Synthesize(HttpUnitSyntheticResponse),
    /// The hook failed; the binding's failure action applies.
    Error(HttpUnitHookFailure),
}

/// Object-safe asynchronous complete-unit hook.
pub trait HttpUnitHook: Send + Sync {
    /// Reports a unit whose screening was skipped by the explicit capacity policy.
    ///
    /// This is a proxy-side incomplete-screening disposition, not a fabricated
    /// receiver decision. Implementations must not block or panic.
    fn capacity_skipped(&self, _cause: BodyStorageChargeError) {}

    /// Reports a Runtime-origin failure after its configured action is selected.
    /// Hook-origin errors are excluded because the hook already owns their
    /// diagnostics. Implementations must not block or panic and cannot affect
    /// the selected action. This is not a network-publication receipt.
    fn failure_resolved(&self, _error: HttpUnitError, _action: HttpUnitFailureAction) {}

    /// Processes one normalized complete request unit.
    fn process<'a>(
        &'a self,
        control: HttpUnitControl<'a>,
        unit: HttpRequestUnit<'a>,
    ) -> BoxFuture<'a, HttpUnitDecision>;
}

/// Product-configured handling for one failure class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpUnitFailureAction {
    /// Forward the original source unit byte-for-byte.
    Continue,
    /// Suppress the unit and apply product-owned generic denial behavior.
    Deny,
    /// Fail closed with a product-owned integration failure.
    Error,
}

/// Handling of entities that carry digest or signature headers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntegrityBoundEntityPolicy {
    /// Reject decoding and replacement of a signed or integrity-bound entity.
    RejectMutation,
    /// An explicit profile accepted responsibility for mutation.
    AllowMutation,
}

/// One configuration-declared output slot the hook may produce.
#[derive(Clone, Debug)]
pub struct HttpUnitOutputGrant {
    slot: CredentialRef,
    max_bytes: usize,
    transport_requirement: CredentialTransportRequirement,
}

impl HttpUnitOutputGrant {
    /// Declares one slot with its byte bound and transport requirement.
    #[must_use]
    pub const fn new(
        slot: CredentialRef,
        max_bytes: usize,
        transport_requirement: CredentialTransportRequirement,
    ) -> Self {
        Self {
            slot,
            max_bytes,
            transport_requirement,
        }
    }

    /// Returns the granted slot reference.
    #[must_use]
    pub const fn slot(&self) -> &CredentialRef {
        &self.slot
    }
}

/// Complete-entity replacement authority for one binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpUnitReplacementGrant {
    max_bytes: u64,
}

impl HttpUnitReplacementGrant {
    /// Grants replacement up to `max_bytes` canonical-identity bytes.
    #[must_use]
    pub const fn new(max_bytes: u64) -> Self {
        Self { max_bytes }
    }
}

/// Sanitized unit-binding compile failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum HttpUnitBindingError {
    /// Replacement over preserved content-coded units requires enabled decoders.
    #[error("replacement over a preserved content-coded unit requires an entity decoder")]
    ReplacementRequiresEntityDecoder,
    /// The replacement bound is zero or above the retained-body ceiling.
    #[error("invalid replacement byte bound")]
    InvalidReplacementBound,
    /// An output slot appears more than once.
    #[error("duplicate output slot")]
    DuplicateOutputSlot,
    /// More than the supported number of output slots were declared.
    #[error("too many output slots")]
    TooManyOutputSlots,
    /// An output byte bound is zero or above [`MAX_HTTP_UNIT_OUTPUT_BYTES`].
    #[error("invalid output byte bound")]
    InvalidOutputBound,
    /// Capacity continuation requires an armed single-pass forwarding budget.
    #[error("capacity continuation requires a bounded single-pass forwarding budget")]
    InvalidCapacityForwardingBudget,
}

/// Inputs for one checked unit binding.
pub struct HttpUnitBindingInput {
    /// The entity representation this binding admits at ingress.
    pub representation: BodyRepresentation,
    /// Complete-entity replacement authority, if granted.
    pub replacement: Option<HttpUnitReplacementGrant>,
    /// Output slots the hook may produce.
    pub outputs: Vec<HttpUnitOutputGrant>,
    /// Bounded entity decoders enabled for preserved content-coded units.
    pub entity_decoders: Option<HttpEntityDecoders>,
    /// Handling of digest or signature-bound entities.
    pub integrity_bound: IntegrityBoundEntityPolicy,
    /// Handling of hook failures, timeouts, and invalid decisions.
    pub on_failure: HttpUnitFailureAction,
    /// Handling of shared screening storage exhaustion, separate from hook failure.
    pub on_capacity: CapacityAction,
    /// Bounded ordinary-forwarding storage authority used only after screening capacity fails.
    pub capacity_forwarding_budget: Option<crate::BodyBudget>,
    /// Handling of unknown, unsupported, ambiguous, or malformed codings and
    /// rejected integrity-bound mutation.
    pub on_unsupported: HttpUnitFailureAction,
    /// Handling of a decoded entity above the configured ceiling.
    pub on_oversize: HttpUnitFailureAction,
    /// Streaming request framing whose HTTP/2 media types must never enter
    /// finite-body retention. Absent when the rule is not framing-pinned.
    pub streaming_guard: Option<crate::StreamFramingProfile>,
}

/// Checked per-rule unit-processing authority and failure policy.
#[derive(Clone, Debug)]
pub struct HttpUnitBinding {
    representation: BodyRepresentation,
    replacement: Option<HttpUnitReplacementGrant>,
    outputs: Vec<HttpUnitOutputGrant>,
    entity_decoders: Option<HttpEntityDecoders>,
    integrity_bound: IntegrityBoundEntityPolicy,
    on_failure: HttpUnitFailureAction,
    on_capacity: CapacityAction,
    capacity_forwarding_budget: Option<crate::BodyBudget>,
    on_unsupported: HttpUnitFailureAction,
    on_oversize: HttpUnitFailureAction,
    streaming_guard: Option<crate::StreamFramingProfile>,
}

impl HttpUnitBinding {
    /// Compiles one checked binding.
    ///
    /// # Errors
    ///
    /// Rejects a replacement grant over a preserved content-coded
    /// representation without an entity decoder, invalid bounds, and
    /// duplicate or excessive output slots.
    pub fn new(input: HttpUnitBindingInput) -> Result<Self, HttpUnitBindingError> {
        let HttpUnitBindingInput {
            representation,
            replacement,
            outputs,
            entity_decoders,
            integrity_bound,
            on_failure,
            on_capacity,
            capacity_forwarding_budget,
            on_unsupported,
            on_oversize,
            streaming_guard,
        } = input;
        if replacement.is_some()
            && representation == BodyRepresentation::PreservedContentCoded
            && entity_decoders.is_none()
        {
            return Err(HttpUnitBindingError::ReplacementRequiresEntityDecoder);
        }
        if replacement
            .is_some_and(|grant| grant.max_bytes == 0 || usize::try_from(grant.max_bytes).is_err())
        {
            return Err(HttpUnitBindingError::InvalidReplacementBound);
        }
        if on_capacity == CapacityAction::Continue {
            let valid = capacity_forwarding_budget.as_ref().is_some_and(|budget| {
                let state = budget
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.retention == Some(BodyRetention::SinglePass)
                    && state.capacity_bytes.is_some_and(|capacity| capacity > 0)
                    && state.accounting.is_some()
            });
            if !valid {
                return Err(HttpUnitBindingError::InvalidCapacityForwardingBudget);
            }
        }
        if outputs.len() > MAX_HTTP_UNIT_OUTPUT_SLOTS {
            return Err(HttpUnitBindingError::TooManyOutputSlots);
        }
        for (index, grant) in outputs.iter().enumerate() {
            if grant.max_bytes == 0 || grant.max_bytes > MAX_HTTP_UNIT_OUTPUT_BYTES {
                return Err(HttpUnitBindingError::InvalidOutputBound);
            }
            if outputs[..index]
                .iter()
                .any(|other| other.slot == grant.slot)
            {
                return Err(HttpUnitBindingError::DuplicateOutputSlot);
            }
        }
        Ok(Self {
            representation,
            replacement,
            outputs,
            entity_decoders,
            integrity_bound,
            on_failure,
            on_capacity,
            capacity_forwarding_budget,
            on_unsupported,
            on_oversize,
            streaming_guard,
        })
    }

    /// Reports whether this binding normalizes preserved content-coded
    /// entities to canonical identity before the hook runs.
    #[must_use]
    pub const fn normalizes_to_canonical_identity(&self) -> bool {
        self.entity_decoders.is_some()
    }

    /// Returns the admitted ingress representation.
    #[must_use]
    pub const fn representation(&self) -> BodyRepresentation {
        self.representation
    }

    /// Returns the granted output slots.
    #[must_use]
    pub fn outputs(&self) -> &[HttpUnitOutputGrant] {
        &self.outputs
    }
}

/// Cloneable per-rule capability for one product-owned unit hook.
#[derive(Clone)]
pub struct HttpUnitGate {
    hook: Arc<dyn HttpUnitHook>,
    binding: Arc<HttpUnitBinding>,
}

impl HttpUnitGate {
    /// Creates a product-neutral unit gate around an opaque hook.
    #[must_use]
    pub fn new(hook: Arc<dyn HttpUnitHook>, binding: HttpUnitBinding) -> Self {
        Self {
            hook,
            binding: Arc::new(binding),
        }
    }

    /// Binds one caller-owned deadline, cancellation, and publication fence.
    ///
    /// The decision deadline must be strictly earlier than the request's
    /// overall absolute deadline so a continued unit can still be forwarded.
    #[must_use]
    pub fn bind(
        &self,
        deadline_millis: u64,
        cancellation: Arc<dyn AccessCancellation>,
        fence: Option<Box<dyn PublicationFence>>,
    ) -> HttpUnitCall {
        HttpUnitCall {
            gate: self.clone(),
            deadline_millis,
            cancellation,
            fence: fence.map(SharedPublicationFence::new),
            original: std::sync::Mutex::new(None),
        }
    }
}

/// Single-use unit processing attached after terminal rule selection.
pub struct HttpUnitCall {
    original: std::sync::Mutex<Option<Box<OriginalHttpUnit>>>,
    gate: HttpUnitGate,
    deadline_millis: u64,
    cancellation: Arc<dyn AccessCancellation>,
    fence: Option<SharedPublicationFence>,
}

/// Sanitized unit-processing failure category.
///
/// Carried by [`RequestPipelineError::HttpUnitFailed`] so products can map
/// the distinct terminal causes to their own integration-failure terminals
/// and metrics without any payload or parser detail.
///
/// [`RequestPipelineError::HttpUnitFailed`]: crate::RequestPipelineError::HttpUnitFailed
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HttpUnitError {
    /// The selected request body was not replayable.
    BodyNotReplayable,
    /// Complete entity admission failed under existing runtime bounds.
    Body(RuntimeError),
    /// Caller cancellation became sticky.
    Cancelled,
    /// The caller-owned absolute decision deadline elapsed.
    DeadlineExceeded,
    /// The decision deadline was not strictly earlier than the request deadline.
    InvalidDeadlineBinding,
    /// The hook failed without a decision.
    Hook(HttpUnitHookFailure),
    /// The hook returned a decision outside its granted authority.
    InvalidDecision,
    /// A synthetic response violated the complete-response contract.
    InvalidSyntheticResponse,
    /// Entity normalization was rejected.
    Decode(EntityDecodeError),
    /// Mutation of a signed or integrity-bound entity was rejected.
    IntegrityBoundEntity,
    /// The current revision could not be retained.
    Retention(RuntimeError),
    /// The request's actual body representation differs from the
    /// representation the binding was compiled against, so the compile-time
    /// replacement/decoder rule would not hold at run time.
    /// Never configurable: the unit fails closed.
    RepresentationMismatch,
    /// An HTTP/2 Connect or gRPC streaming request was routed into finite
    /// unit processing. The configured unsupported action resolves this
    /// before Runtime polls or retains any body byte.
    StreamingRpcRequiresLogicalProcessing,
}

/// One sanitized internal unit failure.
pub(crate) struct HttpUnitFailure {
    error: HttpUnitError,
}

impl HttpUnitFailure {
    #[must_use]
    pub(crate) const fn error(&self) -> HttpUnitError {
        self.error
    }
}

/// Retains the exact completed source without copying its charged payload.
pub(crate) struct OriginalHttpUnit {
    facts: http_access_types::InterceptedRequestFacts,
    header_facts: http_access_types::PolicyHeaderFacts,
    revision: u64,
    representation: BodyRepresentation,
    body: crate::RuntimeBody,
}
impl OriginalHttpUnit {
    fn retain(request: &mut RuntimeRequest) -> Result<Self, RuntimeError> {
        let mut evaluation = crate::RuntimeBody::new(
            Box::pin(crate::ChunkSource {
                chunks: std::collections::VecDeque::new(),
                pending_chunk: None,
                pending_copy: None,
                copy_offset: 0,
            }),
            request.body.bounds,
            Arc::clone(&request.body.clock),
            request.body.budget.clone(),
            request.absolute_deadline_millis,
        )?;
        evaluation
            .observed_chunks
            .try_reserve_exact(request.body.observed_chunks.len())
            .map_err(|_| RuntimeError::LimitExceeded)?;
        evaluation
            .observed_chunks
            .extend(request.body.observed_chunks.iter().cloned());
        evaluation.observed_bytes = request.body.observed_bytes;
        evaluation.progress = request.body.progress;
        evaluation.trailers.clone_from(&request.body.trailers);
        evaluation.observed_chunk_reallocations = request.body.observed_chunk_reallocations;
        Ok(Self {
            facts: request.facts.clone(),
            header_facts: request.header_facts.clone(),
            revision: request.revision,
            representation: request.representation,
            body: std::mem::replace(&mut request.body, evaluation),
        })
    }
    pub(crate) fn restore(self, request: &mut RuntimeRequest) {
        request.facts = self.facts;
        request.header_facts = self.header_facts;
        request.revision = self.revision;
        request.representation = self.representation;
        request.body = self.body;
    }
}

/// Effects carried by a forwarded unit into the forwarding boundary.
pub(crate) struct HttpUnitEffects {
    pub(crate) fence: Option<SharedPublicationFence>,
    pub(crate) outputs: HttpUnitStagedOutputs,
    pub(crate) output_grants: Vec<HttpUnitOutputGrant>,
    pub(crate) outputs_suppressed: bool,
    pub(crate) original_selected: bool,
    pub(crate) original: Option<Box<OriginalHttpUnit>>,
}

/// Terminal unit outcome retained by the shared pipeline.
pub(crate) enum CompletedHttpUnit {
    Forward(Box<RuntimeRequest>, HttpUnitEffects),
    Deny(ProcessingDenialReason),
    Synthesize(HttpUnitSyntheticResponse),
}

enum Normalization {
    Applied,
    Skipped,
}

struct DecodeCancellationGuard(ForwardingCancellation);

impl Drop for DecodeCancellationGuard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

impl HttpUnitCall {
    pub(crate) async fn execute(
        mut self,
        request: RuntimeRequest,
    ) -> Result<CompletedHttpUnit, HttpUnitFailure> {
        self.run(request).await
    }

    #[allow(clippy::too_many_lines)]
    async fn run(
        &mut self,
        mut request: RuntimeRequest,
    ) -> Result<CompletedHttpUnit, HttpUnitFailure> {
        if request.facts().version() == HttpVersion::Http2
            && let Some(profile) = self.gate.binding.streaming_guard
        {
            match crate::downstream_response::stream_content_type(
                request.facts().headers(),
                profile,
            ) {
                Ok(false) => {}
                Ok(true) | Err(()) => {
                    return self.apply_failure_action(
                        self.gate.binding.on_unsupported,
                        HttpUnitError::StreamingRpcRequiresLogicalProcessing,
                        request,
                    );
                }
            }
        }
        if request.body.retention != BodyRetention::Replayable {
            return Err(failure(HttpUnitError::BodyNotReplayable));
        }
        // Validate ingress representation before reading, so a capacity skip
        // cannot evade the binding's checked decoder/replacement authority.
        if request.body_representation() != self.gate.binding.representation {
            return Err(failure(HttpUnitError::RepresentationMismatch));
        }
        let now = request.body.clock.monotonic_millis();
        if self.deadline_millis >= request.absolute_deadline_millis {
            return Err(failure(HttpUnitError::InvalidDeadlineBinding));
        }
        if self.deadline_millis <= now {
            if now >= request.absolute_deadline_millis {
                return Err(failure(HttpUnitError::DeadlineExceeded));
            }
            if self.gate.binding.on_failure == HttpUnitFailureAction::Continue {
                request
                    .body
                    .resume_after_processing_timeout()
                    .map_err(|error| failure(HttpUnitError::Body(error)))?;
            }
            return self.apply_failure_action(
                self.gate.binding.on_failure,
                HttpUnitError::DeadlineExceeded,
                request,
            );
        }
        let clock = Arc::clone(&request.body.clock);
        let deadline = self.deadline_millis;
        let cancellation = Arc::clone(&self.cancellation);
        let completion = {
            let complete = async {
                while poll_fn(|context| request.poll_body_chunk(context))
                    .await?
                    .is_some()
                {}
                let _ = poll_fn(|context| request.poll_trailers(context)).await?;
                Ok::<(), RuntimeError>(())
            };
            tokio::pin!(complete);
            tokio::select! {
                biased;
                () = cancellation.cancelled() => Err(HttpUnitError::Cancelled),
                () = clock.sleep_until(deadline) => Err(HttpUnitError::DeadlineExceeded),
                result = &mut complete => result.map_err(HttpUnitError::Body),
            }
        };
        if let Err(error) = completion {
            if error == HttpUnitError::DeadlineExceeded {
                request
                    .ensure_live()
                    .map_err(|error| failure(HttpUnitError::Body(error)))?;
                if self.gate.binding.on_failure == HttpUnitFailureAction::Continue {
                    request
                        .body
                        .resume_after_processing_timeout()
                        .map_err(|error| failure(HttpUnitError::Body(error)))?;
                }
                return self.apply_failure_action(self.gate.binding.on_failure, error, request);
            }
            if let HttpUnitError::Body(RuntimeError::BodyStorageCharge(_)) = error
                && self.gate.binding.on_capacity == CapacityAction::Continue
                && let Some(budget) = self.gate.binding.capacity_forwarding_budget.clone()
            {
                request
                    .body
                    .resume_capacity_with_budget(budget)
                    .map_err(|error| failure(HttpUnitError::Body(error)))?;
                return self.apply_capacity_failure(error, request);
            }
            return Err(failure(error));
        }
        let source_content_len = request.body.observed_bytes;
        match OriginalHttpUnit::retain(&mut request) {
            Ok(original) => {
                *self
                    .original
                    .get_mut()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(original));
            }
            Err(error) => {
                return self.apply_failure_action(
                    self.gate.binding.on_failure,
                    HttpUnitError::Retention(error),
                    request,
                );
            }
        }

        let binding = Arc::clone(&self.gate.binding);
        let integrity_bound = entity_is_integrity_bound(&request);
        let mut content_codings = match parse_content_codings(request.facts().headers()) {
            Ok(codings) => codings,
            Err(error) => {
                return self.apply_failure_action(
                    binding.on_unsupported,
                    HttpUnitError::Decode(error),
                    request,
                );
            }
        };
        if binding.entity_decoders.is_some()
            && request.body_representation() == BodyRepresentation::PreservedContentCoded
        {
            match normalize(
                &binding,
                &mut request,
                &content_codings,
                integrity_bound,
                Arc::clone(&clock),
                deadline,
                Arc::clone(&cancellation),
            )
            .await
            {
                Ok(Normalization::Applied) => content_codings.clear(),
                Ok(Normalization::Skipped) => {}
                Err((action, error)) => {
                    if matches!(
                        error,
                        HttpUnitError::Decode(EntityDecodeError::Workspace(
                            RuntimeError::BodyStorageCharge(
                                BodyStorageChargeError::GlobalCapacityExceeded
                                    | BodyStorageChargeError::RequestCapacityExceeded
                                    | BodyStorageChargeError::QuotaSubjectCapacityExceeded
                            )
                        )) | HttpUnitError::Retention(RuntimeError::BodyStorageCharge(
                            BodyStorageChargeError::GlobalCapacityExceeded
                                | BodyStorageChargeError::RequestCapacityExceeded
                                | BodyStorageChargeError::QuotaSubjectCapacityExceeded
                        ))
                    ) {
                        return self.apply_capacity_failure(error, request);
                    }
                    return self.apply_failure_action(action, error, request);
                }
            }
        }

        // The hook observes a runtime-owned sticky token: it is cancelled on
        // owner cancellation and on the decision deadline before the hook
        // future is dropped, so cancellation propagates to detached work.
        let hook_cancellation = ForwardingCancellation::new();
        let storage_accounting = request
            .body
            .budget
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .accounting
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| failure(HttpUnitError::Body(RuntimeError::InvalidInput)))?;
        let control = HttpUnitControl {
            replacement_binding: &self.gate.binding,
            revision: request.revision(),
            canonical_bytes: request.body.bounds.canonical_bytes(),
            integrity_bound,
            deadline_millis: deadline,
            cancellation: &hook_cancellation,
            storage_accounting: &storage_accounting,
        };
        let decision = {
            let unit = HttpRequestUnit {
                request: &request,
                content_codings: &content_codings,
                source_content_len,
                integrity_bound,
            };
            let decision = self.gate.hook.process(control, unit);
            tokio::pin!(decision);
            // Declared after the hook future so cancellation precedes its drop.
            let invocation = crate::cancellation::CancelOnDrop::new(hook_cancellation.clone());
            tokio::select! {
                biased;
                () = cancellation.cancelled() => Err(HttpUnitError::Cancelled),
                () = clock.sleep_until(deadline) => Err(HttpUnitError::DeadlineExceeded),
                decision = &mut decision => {
                    invocation.disarm();
                    Ok(decision)
                },
            }
        };
        let decision = match decision {
            Ok(HttpUnitDecision::Error(HttpUnitHookFailure::PublicationCapacity(reason))) => {
                return self.apply_failure_action(
                    binding.on_failure,
                    HttpUnitError::Retention(RuntimeError::BodyStorageCharge(reason)),
                    request,
                );
            }
            Ok(HttpUnitDecision::Error(HttpUnitHookFailure::ScreeningCapacity(reason))) => {
                return self.apply_capacity_failure(
                    HttpUnitError::Hook(HttpUnitHookFailure::ScreeningCapacity(reason)),
                    request,
                );
            }
            Ok(HttpUnitDecision::Error(hook_failure)) => {
                return self.apply_failure_action(
                    binding.on_failure,
                    HttpUnitError::Hook(hook_failure),
                    request,
                );
            }
            Ok(decision) => decision,
            Err(HttpUnitError::Cancelled) => return Err(failure(HttpUnitError::Cancelled)),
            Err(error) => return self.apply_failure_action(binding.on_failure, error, request),
        };
        match decision {
            HttpUnitDecision::Error(_) => unreachable!("hook failures are handled above"),
            HttpUnitDecision::ForwardOriginal => Ok(self.forward(
                request,
                HttpUnitStagedOutputs::new(),
                Vec::new(),
                true,
                true,
            )),
            HttpUnitDecision::Deny(reason) => Ok(CompletedHttpUnit::Deny(reason)),
            HttpUnitDecision::Synthesize(response) => {
                let head_request = request.facts().method().as_str() == "HEAD";
                let request_brand = Arc::clone(&request.brand);
                let (response, connection) = response.into_boxed_parts();
                match validate_synthetic(
                    clock,
                    deadline,
                    cancellation,
                    head_request,
                    &request_brand,
                    response,
                )
                .await
                {
                    Ok(response) => Ok(CompletedHttpUnit::Synthesize(
                        HttpUnitSyntheticResponse::from_boxed(response, connection),
                    )),
                    Err(HttpUnitError::Cancelled) => Err(failure(HttpUnitError::Cancelled)),
                    Err(error) => self.apply_failure_action(binding.on_failure, error, request),
                }
            }
            HttpUnitDecision::Forward { content, outputs } => {
                if let Err(error) = outputs.validate(&binding.outputs) {
                    drop(outputs);
                    return self.apply_failure_action(binding.on_failure, error, request);
                }
                let original_selected = matches!(&content, HttpUnitContent::RestoreOriginal);
                if original_selected {
                    let original = self
                        .original
                        .get_mut()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    let Some(original) = original else {
                        return self.apply_failure_action(
                            binding.on_failure,
                            HttpUnitError::InvalidDecision,
                            request,
                        );
                    };
                    original.restore(&mut request);
                    // Retain the exact source until product admission without
                    // duplicating payload allocations or their storage charges.
                    match OriginalHttpUnit::retain(&mut request) {
                        Ok(original) => {
                            *self
                                .original
                                .get_mut()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                Some(Box::new(original));
                        }
                        Err(error) => {
                            return self.apply_failure_action(
                                binding.on_failure,
                                HttpUnitError::Retention(error),
                                request,
                            );
                        }
                    }
                }
                if let HttpUnitContent::Replace(replacement) = content
                    && let Err((action, error)) =
                        apply_replacement(&binding, &mut request, &replacement, integrity_bound)
                {
                    if matches!(
                        error,
                        HttpUnitError::Retention(RuntimeError::BodyStorageCharge(
                            BodyStorageChargeError::GlobalCapacityExceeded
                                | BodyStorageChargeError::RequestCapacityExceeded
                                | BodyStorageChargeError::QuotaSubjectCapacityExceeded
                        ))
                    ) && binding.on_capacity == CapacityAction::Continue
                        && let Some(budget) = binding.capacity_forwarding_budget.clone()
                    {
                        if let Err(error) =
                            install_capacity_replacement(&mut request, replacement, budget)
                        {
                            return self.apply_failure_action(
                                binding.on_failure,
                                HttpUnitError::Retention(error),
                                request,
                            );
                        }
                        // Screening completed and its accepted replacement
                        // is still published. Only the writer storage path
                        // changed, so this is not a screening skip.
                        return Ok(self.forward(
                            request,
                            outputs,
                            binding.outputs.clone(),
                            false,
                            false,
                        ));
                    }
                    drop(outputs);
                    return self.apply_failure_action(action, error, request);
                }
                Ok(self.forward(
                    request,
                    outputs,
                    binding.outputs.clone(),
                    false,
                    original_selected,
                ))
            }
        }
    }

    fn forward(
        &mut self,
        mut request: RuntimeRequest,
        outputs: HttpUnitStagedOutputs,
        output_grants: Vec<HttpUnitOutputGrant>,
        outputs_suppressed: bool,
        original_selected: bool,
    ) -> CompletedHttpUnit {
        if outputs_suppressed
            && let Some(original) = self
                .original
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        {
            original.restore(&mut request);
        }
        CompletedHttpUnit::Forward(
            Box::new(request),
            HttpUnitEffects {
                fence: self.fence.take(),
                outputs,
                outputs_suppressed,
                original_selected,
                original: self
                    .original
                    .get_mut()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take(),
                output_grants,
            },
        )
    }

    fn apply_capacity_failure(
        &mut self,
        error: HttpUnitError,
        request: RuntimeRequest,
    ) -> Result<CompletedHttpUnit, HttpUnitFailure> {
        if !matches!(error, HttpUnitError::Hook(_)) {
            self.gate.hook.failure_resolved(
                error,
                match self.gate.binding.on_capacity {
                    CapacityAction::Continue => HttpUnitFailureAction::Continue,
                    CapacityAction::Error => HttpUnitFailureAction::Error,
                },
            );
        }
        if self.gate.binding.on_capacity == CapacityAction::Continue {
            let (HttpUnitError::Hook(HttpUnitHookFailure::ScreeningCapacity(reason))
            | HttpUnitError::Body(RuntimeError::BodyStorageCharge(reason))
            | HttpUnitError::Retention(RuntimeError::BodyStorageCharge(reason))
            | HttpUnitError::Decode(EntityDecodeError::Workspace(
                RuntimeError::BodyStorageCharge(reason),
            ))) = error
            else {
                return Err(failure(error));
            };
            self.fence.take();
            self.gate.hook.capacity_skipped(reason);
            Ok(self.forward(
                request,
                HttpUnitStagedOutputs::new(),
                Vec::new(),
                true,
                true,
            ))
        } else {
            Err(failure(error))
        }
    }

    fn apply_failure_action(
        &mut self,
        action: HttpUnitFailureAction,
        error: HttpUnitError,
        request: RuntimeRequest,
    ) -> Result<CompletedHttpUnit, HttpUnitFailure> {
        if !matches!(error, HttpUnitError::Hook(_)) {
            self.gate.hook.failure_resolved(error, action);
        }
        match action {
            HttpUnitFailureAction::Continue => {
                self.fence.take();
                if let HttpUnitError::Retention(RuntimeError::BodyStorageCharge(reason))
                | HttpUnitError::Body(RuntimeError::BodyStorageCharge(reason))
                | HttpUnitError::Hook(HttpUnitHookFailure::PublicationCapacity(reason)) = error
                {
                    self.gate.hook.capacity_skipped(reason);
                }
                Ok(self.forward(
                    request,
                    HttpUnitStagedOutputs::new(),
                    Vec::new(),
                    true,
                    true,
                ))
            }
            HttpUnitFailureAction::Deny => {
                Ok(CompletedHttpUnit::Deny(ProcessingDenialReason::Failure))
            }
            HttpUnitFailureAction::Error => Err(failure(error)),
        }
    }
}

/// Keeps an already selected replacement intact while only copying bounded
/// forwarding chunks. The hook's owned candidate remains the one representation.
struct CapacityReplacementSource {
    bytes: Option<crate::ProcessingPayload>,
    offset: usize,
    chunk_bytes: usize,
    trailers: Option<RuntimeTrailers>,
    trailer_copy: Option<crate::BodyTrailerCopy>,
}

impl crate::BodySource for CapacityReplacementSource {
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
        budget: &crate::BodyBudget,
    ) -> std::task::Poll<Result<crate::BodySourceEvent, RuntimeError>> {
        let Some(bytes) = self.bytes.as_ref() else {
            return std::task::Poll::Ready(Ok(crate::BodySourceEvent::End));
        };
        if bytes.is_empty() {
            self.bytes = None;
            return std::task::Poll::Ready(Ok(crate::BodySourceEvent::End));
        }
        let length = bytes.len();
        let end = self.offset.saturating_add(self.chunk_bytes).min(length);
        let chunk = budget.copy_chunk(&bytes[self.offset..end])?;
        self.offset = end;
        if end == length {
            self.bytes = None;
        }
        std::task::Poll::Ready(Ok(crate::BodySourceEvent::Chunk(chunk)))
    }

    fn poll_trailers(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        budget: &crate::BodyBudget,
    ) -> std::task::Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
        if self.trailer_copy.is_none() {
            let Some(trailers) = self.trailers.as_ref() else {
                return std::task::Poll::Ready(Ok(None));
            };
            let mut copy = budget
                .begin_trailer_copy(trailers.len() as u64, trailers.payload_bytes() as u64)?;
            for field in trailers.iter() {
                copy.start_field(field.name(), field.value().len() as u64)?;
                for fragment in field
                    .value()
                    .chunks(crate::BODY_REPLACEMENT_COPY_BLOCK_BYTES)
                {
                    copy.push_value_fragment(fragment)?;
                }
                copy.finish_field()?;
            }
            self.trailer_copy = Some(copy);
            self.trailers = None;
        }
        self.trailer_copy
            .as_mut()
            .expect("trailer transaction exists")
            .poll_finish(context)
            .map(|result| result.map(Some))
    }
}

fn install_capacity_replacement(
    request: &mut RuntimeRequest,
    replacement: HttpUnitReplacement,
    budget: crate::BodyBudget,
) -> Result<(), RuntimeError> {
    request.ensure_live()?;
    let length = replacement.bytes.len() as u64;
    if length > request.body.bounds.canonical_bytes() {
        return Err(RuntimeError::LimitExceeded);
    }
    let (facts, header_facts, revision) = request.canonical_body_replacement_metadata(length)?;
    let mut bounds = request.body.bounds;
    bounds.current_source_bytes = bounds.canonical_bytes;
    let source = CapacityReplacementSource {
        bytes: Some(replacement.bytes),
        offset: 0,
        chunk_bytes: usize::try_from(bounds.chunk_bytes())
            .map_err(|_| RuntimeError::InvalidInput)?
            .min(crate::BODY_REPLACEMENT_COPY_BLOCK_BYTES),
        trailers: request.body.trailers.clone(),
        trailer_copy: None,
    };
    let mut body = crate::RuntimeBody::new(
        Box::pin(source),
        bounds,
        Arc::clone(&request.body.clock),
        budget,
        request.absolute_deadline_millis,
    )?;
    if body.retention != BodyRetention::SinglePass {
        return Err(RuntimeError::InvalidInput);
    }
    // Keep the already admitted trailer set visible to pre-publication
    // transport checks until the bounded source has delivered its copy.
    body.trailers.clone_from(&request.body.trailers);
    request.body = body;
    request.facts = facts;
    request.header_facts = header_facts;
    request.revision = revision;
    request.representation = BodyRepresentation::CanonicalIdentity;
    Ok(())
}

fn canonicalize_unframed_empty(
    request: &mut RuntimeRequest,
) -> Result<Normalization, (HttpUnitFailureAction, HttpUnitError)> {
    // A completely observed, unframed request is canonical empty content.
    // Rebind its representation for the hook without inventing framing or
    // changing headers (including any integrity-bound declarations).
    request.ensure_live().map_err(|error| {
        (
            HttpUnitFailureAction::Error,
            HttpUnitError::Retention(error),
        )
    })?;
    let revision = request.revision.checked_add(1).ok_or((
        HttpUnitFailureAction::Error,
        HttpUnitError::Retention(RuntimeError::InvalidInput),
    ))?;
    request.representation = BodyRepresentation::CanonicalIdentity;
    request.revision = revision;
    Ok(Normalization::Applied)
}

async fn normalize(
    binding: &HttpUnitBinding,
    request: &mut RuntimeRequest,
    codings: &[EntityCoding],
    integrity_bound: bool,
    clock: Arc<dyn crate::Clock>,
    deadline: u64,
    cancellation: Arc<dyn AccessCancellation>,
) -> Result<Normalization, (HttpUnitFailureAction, HttpUnitError)> {
    let Some(decoders) = binding.entity_decoders.as_ref() else {
        return Ok(Normalization::Skipped);
    };
    if codings.is_empty()
        && request.facts().body().framing() == http_access_types::BodyFraming::None
    {
        return canonicalize_unframed_empty(request);
    }
    if integrity_bound && binding.integrity_bound == IntegrityBoundEntityPolicy::RejectMutation {
        return Err((binding.on_unsupported, HttpUnitError::IntegrityBoundEntity));
    }
    if codings.is_empty() {
        // An identity entity is already canonical: rebind the representation
        // and repair the framing without a second charged copy.
        request.canonicalize_identity_body().map_err(|error| {
            (
                HttpUnitFailureAction::Error,
                HttpUnitError::Retention(error),
            )
        })?;
        return Ok(Normalization::Applied);
    }
    let ceiling = decoders
        .max_decoded_bytes()
        .min(request.body.bounds.canonical_bytes());
    let ceiling = usize::try_from(ceiling).map_err(|_| {
        (
            binding.on_oversize,
            HttpUnitError::Decode(EntityDecodeError::DecodedTooLarge),
        )
    })?;
    // BodyChunk clones retain the already charged immutable allocations; no
    // payload copy is needed to keep CPU-heavy codec work off async workers.
    let chunks = request.body.observed_chunks.clone();
    let budget = request.body.budget.clone();
    let decoders = *decoders;
    let codings = codings.to_vec();
    let worker_cancellation = ForwardingCancellation::new();
    let worker_guard = DecodeCancellationGuard(worker_cancellation.clone());
    let decoded = tokio::task::spawn_blocking(move || {
        let fragments = chunks
            .iter()
            .map(crate::BodyChunk::as_bytes)
            .collect::<Vec<_>>();
        let mut control = || {
            if cancellation.is_cancelled() || worker_cancellation.is_cancelled() {
                Err(EntityDecodeError::Cancelled)
            } else if clock.monotonic_millis() >= deadline {
                Err(EntityDecodeError::DeadlineExceeded)
            } else {
                Ok(())
            }
        };
        decode_entity(
            &decoders,
            &codings,
            &fragments,
            ceiling,
            &budget,
            &mut control,
        )
    })
    .await
    .map_err(|_| {
        (
            HttpUnitFailureAction::Error,
            HttpUnitError::Decode(EntityDecodeError::Workspace(RuntimeError::ServiceFailure)),
        )
    })?;
    drop(worker_guard);
    let decoded = decoded.map_err(|error| {
        let action = match error {
            EntityDecodeError::DecodedTooLarge => binding.on_oversize,
            EntityDecodeError::Workspace(_) | EntityDecodeError::Cancelled => {
                HttpUnitFailureAction::Error
            }
            EntityDecodeError::DeadlineExceeded => binding.on_failure,
            EntityDecodeError::UnknownCoding
            | EntityDecodeError::UnsupportedCoding(_)
            | EntityDecodeError::DecoderDisabled(_)
            | EntityDecodeError::AmbiguousCoding
            | EntityDecodeError::Malformed => binding.on_unsupported,
        };
        let error = match error {
            EntityDecodeError::Cancelled => HttpUnitError::Cancelled,
            EntityDecodeError::DeadlineExceeded => HttpUnitError::DeadlineExceeded,
            error => HttpUnitError::Decode(error),
        };
        (action, error)
    })?;
    request.replace_body(&decoded).map_err(|error| {
        (
            HttpUnitFailureAction::Error,
            HttpUnitError::Retention(error),
        )
    })?;
    Ok(Normalization::Applied)
}

fn validate_http_replacement(
    binding: &HttpUnitBinding,
    revision: u64,
    canonical_bytes: u64,
    integrity_bound: bool,
    basis_revision: u64,
    length: usize,
) -> Result<(), (HttpUnitFailureAction, HttpUnitError)> {
    let Some(grant) = binding.replacement else {
        return Err((binding.on_failure, HttpUnitError::InvalidDecision));
    };
    let Ok(length) = u64::try_from(length) else {
        return Err((binding.on_failure, HttpUnitError::InvalidDecision));
    };
    if basis_revision != revision || length > grant.max_bytes {
        return Err((binding.on_failure, HttpUnitError::InvalidDecision));
    }
    if integrity_bound && binding.integrity_bound == IntegrityBoundEntityPolicy::RejectMutation {
        return Err((binding.on_unsupported, HttpUnitError::IntegrityBoundEntity));
    }
    if length > canonical_bytes {
        return Err((
            binding.on_oversize,
            HttpUnitError::Retention(RuntimeError::LimitExceeded),
        ));
    }
    if revision == u64::MAX {
        return Err((binding.on_failure, HttpUnitError::InvalidDecision));
    }
    Ok(())
}

fn apply_replacement(
    binding: &HttpUnitBinding,
    request: &mut RuntimeRequest,
    replacement: &HttpUnitReplacement,
    integrity_bound: bool,
) -> Result<(), (HttpUnitFailureAction, HttpUnitError)> {
    validate_http_replacement(
        binding,
        request.revision(),
        request.body.bounds.canonical_bytes(),
        integrity_bound,
        replacement.basis_revision,
        replacement.bytes.len(),
    )?;
    request.replace_body(&replacement.bytes).map_err(|error| {
        let action = if error == RuntimeError::LimitExceeded {
            binding.on_oversize
        } else {
            HttpUnitFailureAction::Error
        };
        (action, HttpUnitError::Retention(error))
    })
}

pub(crate) async fn validate_synthetic(
    clock: Arc<dyn crate::Clock>,
    deadline: u64,
    cancellation: Arc<dyn AccessCancellation>,
    head_request: bool,
    request_brand: &Arc<()>,
    mut response: Box<RuntimeResponse>,
) -> Result<Box<RuntimeResponse>, HttpUnitError> {
    if response.headers.iter().any(|field| {
        matches!(
            field.name().as_str(),
            "content-encoding" | "proxy-authenticate" | "proxy-authorization"
        )
    }) || response.body.retention != BodyRetention::Replayable
        || !Arc::ptr_eq(request_brand, &response.originating_request_brand)
    {
        return Err(HttpUnitError::InvalidSyntheticResponse);
    }
    let result = {
        let complete_response = async {
            while poll_fn(|context| response.body.poll_next_chunk(context))
                .await?
                .is_some()
            {}
            let _ = poll_fn(|context| response.body.poll_trailers(context)).await?;
            Ok::<(), RuntimeError>(())
        };
        tokio::pin!(complete_response);
        tokio::select! {
            biased;
            () = cancellation.cancelled() => Err(HttpUnitError::Cancelled),
            () = clock.sleep_until(deadline) => Err(HttpUnitError::DeadlineExceeded),
            result = &mut complete_response => result.map_err(|error| match error {
                RuntimeError::BodyStorageCharge(_) => HttpUnitError::Body(error),
                _ => HttpUnitError::InvalidSyntheticResponse,
            }),
        }
    };
    match result {
        Ok(())
            if (matches!(response.status, 204 | 205 | 304) || head_request)
                && response.body.observed_bytes != 0 =>
        {
            Err(HttpUnitError::InvalidSyntheticResponse)
        }
        Ok(()) => Ok(response),
        Err(error) => Err(error),
    }
}

fn entity_is_integrity_bound(request: &RuntimeRequest) -> bool {
    request
        .facts()
        .headers()
        .iter()
        .map(|field| field.name().as_str())
        .chain(
            request
                .policy_header_facts()
                .sensitive_header_presence()
                .iter()
                .map(http_access_types::HeaderName::as_str),
        )
        .chain(
            request
                .body
                .trailers
                .iter()
                .flat_map(RuntimeTrailers::iter)
                .map(RuntimeTrailerField::name),
        )
        .any(|name| INTEGRITY_BOUND_HEADERS.contains(&name))
}

const fn failure(error: HttpUnitError) -> HttpUnitFailure {
    HttpUnitFailure { error }
}

#[cfg(test)]
mod tests;
