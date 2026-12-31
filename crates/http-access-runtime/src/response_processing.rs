//! Bounded active processing for complete, unpublished finite HTTP responses.
//!
//! This seam is deliberately response-specific. Eligibility is checked before
//! a source is handed to the gate, provider-source observation remains
//! nonblocking and independent of the active decision, and a response head is
//! published only through an explicit first-byte publication token.
use crate::payload_budget::{PayloadBudget, PayloadCharge};
use std::future::poll_fn;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use access_async_contracts::AccessCancellation;
use http_access_types::{BodyRepresentation, HeaderField, HeaderName, HeaderValue, HttpVersion};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

use crate::downstream_publication::DownstreamFirstByte;
use crate::entity_decoding::{decode_entity, parse_content_codings};
use crate::publication_fence::SharedPublicationFence;
use crate::{
    BodyBudget, BodyRetention, BodyStorageAccounting, BoxFuture, Clock, EntityCoding,
    EntityDecodeError, ForwardingCancellation, ForwardingDeliveryCompletion,
    ForwardingDeliveryOutcome, ForwardingResponseChunk, ForwardingResponseHead,
    ForwardingResponseProvenance, HttpEntityDecoders, ObservationDelivery, ObservationIntegrity,
    PublicationFence, RuntimeError, SourceAttemptId,
};

const MAX_RESPONSE_BYTES: usize = 1024 * 1024 * 1024;
const MAX_RESPONSE_TRAILERS: usize = 4_096;
const MAX_RESPONSE_TRAILER_BYTES: usize = 1024 * 1024;
const MAX_RESPONSE_STREAMING_MEDIA_TYPES: usize = 64;
const MAX_RESPONSE_MEDIA_TYPE_BYTES: usize = 255;
const MAX_PROCESSING_MILLIS: u64 = 24 * 60 * 60 * 1_000;
const MAX_EMPTY_SOURCE_CHUNKS: usize = 64;

const INTEGRITY_HEADERS: [&str; 6] = [
    "content-digest",
    "repr-digest",
    "digest",
    "content-md5",
    "signature",
    "signature-input",
];

const REPLACED_REPRESENTATION_HEADERS: [&str; 12] = [
    "content-encoding",
    "content-length",
    "content-digest",
    "repr-digest",
    "digest",
    "content-md5",
    "etag",
    "content-range",
    "transfer-encoding",
    "trailer",
    "signature",
    "signature-input",
];

/// Checked memory and time limits for one finite response gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpResponseLimits {
    encoded_bytes: usize,
    decoded_bytes: usize,
    workspace_bytes: usize,
    replacement_bytes: usize,
    trailer_count: usize,
    trailer_bytes: usize,
    processing_millis: u64,
}

impl HttpResponseLimits {
    /// Creates explicit source, canonical, workspace, replacement, trailer,
    /// and overall processing bounds.
    ///
    /// # Errors
    ///
    /// Rejects zero, inconsistent, excessive, or process-unrepresentable limits.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        encoded_bytes: usize,
        decoded_bytes: usize,
        workspace_bytes: usize,
        replacement_bytes: usize,
        trailer_count: usize,
        trailer_bytes: usize,
        processing_millis: u64,
    ) -> Result<Self, RuntimeError> {
        let minimum_workspace = decoded_bytes
            .checked_mul(2)
            .ok_or(RuntimeError::InvalidInput)?;
        if encoded_bytes == 0
            || decoded_bytes == 0
            || workspace_bytes < minimum_workspace
            || replacement_bytes == 0
            || encoded_bytes > MAX_RESPONSE_BYTES
            || decoded_bytes > MAX_RESPONSE_BYTES
            || workspace_bytes > MAX_RESPONSE_BYTES
            || replacement_bytes > MAX_RESPONSE_BYTES
            || trailer_count > MAX_RESPONSE_TRAILERS
            || trailer_bytes > MAX_RESPONSE_TRAILER_BYTES
            || (trailer_count == 0) != (trailer_bytes == 0)
            || processing_millis == 0
            || processing_millis > MAX_PROCESSING_MILLIS
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            encoded_bytes,
            decoded_bytes,
            workspace_bytes,
            replacement_bytes,
            trailer_count,
            trailer_bytes,
            processing_millis,
        })
    }

    /// Maximum retained source-encoded entity bytes.
    #[must_use]
    pub const fn encoded_bytes(self) -> usize {
        self.encoded_bytes
    }
    /// Maximum decoded canonical entity bytes.
    #[must_use]
    pub const fn decoded_bytes(self) -> usize {
        self.decoded_bytes
    }
    /// Maximum decoder workspace bytes.
    #[must_use]
    pub const fn workspace_bytes(self) -> usize {
        self.workspace_bytes
    }
    /// Maximum accepted replacement bytes.
    #[must_use]
    pub const fn replacement_bytes(self) -> usize {
        self.replacement_bytes
    }
    /// Overall active processing duration.
    #[must_use]
    pub const fn processing_millis(self) -> u64 {
        self.processing_millis
    }
}

/// Shared nonblocking pending-count and exact active-byte admission.
#[derive(Clone)]
pub struct HttpResponseAdmission {
    count: Arc<Semaphore>,
    bytes: Arc<PayloadBudget>,
}

impl HttpResponseAdmission {
    /// Creates positive process-representable aggregate bounds.
    ///
    /// # Errors
    ///
    /// Rejects zero or semaphore-unrepresentable capacities.
    pub fn new(max_pending: usize, max_active_bytes: usize) -> Result<Self, RuntimeError> {
        Self::from_budget(max_pending, PayloadBudget::new(max_active_bytes)?)
    }

    /// Creates a count admission sharing an existing payload budget.
    ///
    /// # Errors
    /// Rejects a zero or semaphore-unrepresentable operation count.
    pub fn from_budget(
        max_pending: usize,
        bytes: Arc<PayloadBudget>,
    ) -> Result<Self, RuntimeError> {
        if max_pending == 0 || max_pending > Semaphore::MAX_PERMITS {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            count: Arc::new(Semaphore::new(max_pending)),
            bytes,
        })
    }

    fn try_acquire(&self) -> Result<ResponsePermit, HttpResponseGateError> {
        let count = Arc::clone(&self.count)
            .try_acquire_owned()
            .map_err(|_| HttpResponseGateError::AtCapacity)?;
        Ok(ResponsePermit { _count: count })
    }
}

pub(crate) struct ResponsePermit {
    _count: OwnedSemaphorePermit,
}

/// Checked neutral response head used by the finite-response seam.
#[derive(Clone, Debug)]
pub struct HttpResponseHead {
    version: HttpVersion,
    status: u16,
    headers: Vec<HeaderField>,
}

impl HttpResponseHead {
    /// Copies an already checked upstream response head.
    #[must_use]
    pub fn from_forwarding(head: &ForwardingResponseHead) -> Self {
        Self {
            version: head.version(),
            status: head.status(),
            headers: head.headers().to_vec(),
        }
    }
    /// HTTP version of the selected source response.
    #[must_use]
    pub const fn version(&self) -> HttpVersion {
        self.version
    }
    /// HTTP status code.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }
    /// Ordered checked headers.
    #[must_use]
    pub fn headers(&self) -> &[HeaderField] {
        &self.headers
    }
}

/// Sanitized eligibility rejection detected before source ownership transfers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum HttpResponseEligibilityError {
    /// The response media type is configured as streaming.
    #[error("response media type is configured as streaming")]
    StreamingMediaType,
    /// The response Content-Type is repeated or comma-combined.
    #[error("response content type is ambiguous")]
    AmbiguousContentType,
    /// The declared content length is ambiguous or invalid.
    #[error("response content length is invalid")]
    InvalidContentLength,
    /// The declared entity exceeds the encoded ceiling.
    #[error("declared response entity exceeds the encoded ceiling")]
    DeclaredOversize,
    /// The actual representation does not match the compiled binding.
    #[error("response representation does not match the binding")]
    RepresentationMismatch,
    /// The declared content coding is unsupported by the binding.
    #[error("response content coding is unsupported")]
    UnsupportedCoding,
    /// A partial representation cannot provide complete-unit screening or safe range repair.
    #[error("partial response representation is unsupported")]
    PartialRepresentation,
}

/// Proof that a finite response passed the pre-source gate.
pub struct HttpResponseEligibility {
    head: HttpResponseHead,
    declared_length: Option<usize>,
    codings: Vec<EntityCoding>,
    integrity_bound: bool,
    body_forbidden: bool,
    /// The downstream request was HEAD, so no selected response may carry
    /// content regardless of its status.
    head_request: bool,
}

/// Sanitized hook failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HttpResponseHookFailure {
    /// Proxy-owned screening storage failed, independently of receiver admission.
    ScreeningCapacity(crate::BodyStorageChargeError),
    /// The proposed decision could not allocate its publication before any bytes
    /// were published. The binding's failure action governs the retained original.
    PublicationCapacity(crate::BodyStorageChargeError),
    /// The configured processor is unavailable.
    Unavailable,
    /// The configured processor has no admission for this unit.
    AtCapacity,
    /// The processor failed without a decision.
    Failed,
}

/// One complete replacement of the current canonical revision.
pub struct HttpResponseReplacement {
    basis_revision: u64,
    bytes: crate::ProcessingPayload,
}

impl HttpResponseReplacement {
    /// Creates a replacement named against `basis_revision`.
    #[must_use]
    pub fn new(basis_revision: u64, bytes: crate::ProcessingPayload) -> Self {
        Self {
            basis_revision,
            bytes,
        }
    }
}

/// Selected content effect for a continued response.
pub enum HttpResponseContent {
    /// Keep the current revision.
    Retain,
    /// Install one complete canonical-identity revision.
    Replace(HttpResponseReplacement),
}

/// Complete finite synthetic response selected before publication.
pub struct HttpResponseSynthesis {
    status: u16,
    headers: Vec<HeaderField>,
    body: crate::ProcessingPayload,
    trailers: Vec<HeaderField>,
    connection: crate::HttpUnitConnectionDisposition,
}

impl HttpResponseSynthesis {
    /// Creates an unchecked candidate; the gate applies the same closed head,
    /// entity, trailer, and bodyless validation used for upstream responses.
    #[must_use]
    pub fn new(
        status: u16,
        headers: Vec<HeaderField>,
        body: crate::ProcessingPayload,
        trailers: Vec<HeaderField>,
        connection: crate::HttpUnitConnectionDisposition,
    ) -> Self {
        Self {
            status,
            headers,
            body,
            trailers,
            connection,
        }
    }

    /// Returns the downstream connection disposition.
    #[must_use]
    pub const fn connection(&self) -> crate::HttpUnitConnectionDisposition {
        self.connection
    }
}

/// Chain-neutral response decision.
pub enum HttpResponseDecision {
    /// Publish the retained or replacement content.
    Continue(HttpResponseContent),
    /// Suppress the upstream response without publishing it.
    Deny,
    /// Publish a checked finite local response instead.
    Synthesize(HttpResponseSynthesis),
    /// Report a sanitized processor failure.
    Error(HttpResponseHookFailure),
}

/// Binding-selected handling for a pre-publication processing failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpResponseFailureAction {
    /// Publish the latest valid revision.
    Continue,
    /// Suppress the response while its head remains held.
    Deny,
    /// Return a sanitized integration failure.
    Error,
}

#[derive(Clone, Copy)]
struct ResponseReplacementValidation {
    revision: u64,
    max_bytes: usize,
    body_forbidden: bool,
    integrity_forbidden: bool,
}

impl ResponseReplacementValidation {
    fn validate(self, basis_revision: u64, length: usize) -> Result<(), RuntimeError> {
        if basis_revision != self.revision || self.body_forbidden || self.integrity_forbidden {
            return Err(RuntimeError::InvalidInput);
        }
        if length > self.max_bytes {
            return Err(RuntimeError::LimitExceeded);
        }
        Ok(())
    }
}

/// Hook invocation controls.
#[derive(Clone, Copy)]
pub struct HttpResponseControl<'a> {
    replacement: ResponseReplacementValidation,
    storage: &'a Arc<PayloadBudget>,
    deadline_millis: u64,
    cancellation: &'a ForwardingCancellation,
}

impl HttpResponseControl<'_> {
    /// Checks pinned revision, body eligibility, integrity policy, and replacement bounds.
    /// This preview reserves no storage and does not guarantee later admission.
    ///
    /// # Errors
    /// Rejects a stale, forbidden, or oversized replacement.
    pub fn validate_replacement_bytes(
        &self,
        basis_revision: u64,
        bytes: &[u8],
    ) -> Result<(), RuntimeError> {
        self.replacement.validate(basis_revision, bytes.len())
    }

    /// Shared retained-payload accounting for hook-owned revisions.
    #[must_use]
    pub fn storage_accounting(&self) -> Arc<dyn BodyStorageAccounting> {
        self.storage.clone()
    }

    /// Absolute monotonic decision deadline.
    #[must_use]
    pub const fn deadline_millis(self) -> u64 {
        self.deadline_millis
    }
    /// Sticky cancellation observation.
    #[must_use]
    pub const fn cancellation(&self) -> &dyn AccessCancellation {
        self.cancellation
    }
    /// Owned sticky handle suitable for a detached processor call.
    #[must_use]
    pub fn cancellation_handle(&self) -> ForwardingCancellation {
        self.cancellation.clone()
    }
}

/// Borrowed complete response unit.
pub struct HttpResponseUnit<'a> {
    head: &'a HttpResponseHead,
    source_attempt: SourceAttemptId,
    encoded_length: usize,
    content: &'a [u8],
    decoded_length: Option<usize>,
    codings: &'a [EntityCoding],
    trailers: &'a [HeaderField],
    integrity_bound: bool,
    revision: u64,
}

impl HttpResponseUnit<'_> {
    /// Returns the upstream status.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.head.status
    }
    /// Returns the source HTTP version.
    #[must_use]
    pub const fn version(&self) -> HttpVersion {
        self.head.version
    }
    /// Returns the checked headers for the current revision.
    #[must_use]
    pub fn headers(&self) -> &[HeaderField] {
        &self.head.headers
    }
    /// Returns the upstream source-attempt identifier.
    #[must_use]
    pub const fn source_attempt_id(&self) -> SourceAttemptId {
        self.source_attempt
    }
    /// Returns the exact source-encoded entity length.
    #[must_use]
    pub const fn encoded_content_len(&self) -> usize {
        self.encoded_length
    }
    /// Returns the decoded length when canonical decoding was required.
    #[must_use]
    pub const fn decoded_content_len(&self) -> Option<usize> {
        self.decoded_length
    }
    /// Returns codings still applied to the processable content.
    #[must_use]
    pub const fn content_codings(&self) -> &[EntityCoding] {
        self.codings
    }
    /// Returns the complete processable entity.
    #[must_use]
    pub const fn content(&self) -> &[u8] {
        self.content
    }
    /// Returns the complete admitted trailers.
    #[must_use]
    pub const fn trailers(&self) -> &[HeaderField] {
        self.trailers
    }
    /// Reports whether headers or trailers bind entity integrity.
    #[must_use]
    pub const fn is_integrity_bound(&self) -> bool {
        self.integrity_bound
    }
    /// Returns the current content revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }
    /// Returns the admitted content type, when present.
    #[must_use]
    pub fn media_type(&self) -> Option<&HeaderValue> {
        self.headers()
            .iter()
            .find(|field| field.name().as_str() == "content-type")
            .map(HeaderField::value)
    }
}

/// Object-safe active response hook.
pub trait HttpResponseHook: Send + Sync {
    /// Reports expiry of Runtime's processing decision budget. This callback
    /// cannot change the configured failure action and must not block or panic.
    fn decision_timed_out(&self) {}

    /// Reports proxy-owned screening skipped because retained storage was unavailable.
    fn capacity_skipped(&self, _cause: crate::BodyStorageChargeError) {}

    /// Processes one complete response before its publication fence.
    fn process<'a>(
        &'a self,
        control: HttpResponseControl<'a>,
        unit: HttpResponseUnit<'a>,
    ) -> BoxFuture<'a, HttpResponseDecision>;
}

/// Checked response binding inputs.
pub struct HttpResponseBindingInput {
    /// Required representation. A canonical binding with decoders also admits
    /// supported content-coded sources for normalization before processing.
    pub representation: BodyRepresentation,
    /// Every finite response resource limit.
    pub limits: HttpResponseLimits,
    /// Decoders required to normalize content-coded entities.
    pub entity_decoders: Option<HttpEntityDecoders>,
    /// Whether a profile explicitly assumes integrity repair responsibility.
    pub allow_integrity_mutation: bool,
    /// Exact lower-case media types excluded as streaming.
    pub streaming_media_types: Vec<String>,
    /// Handling of processor failures and invalid results.
    pub on_failure: HttpResponseFailureAction,
    /// Handling of shared screening count or payload-budget exhaustion.
    pub on_capacity: crate::CapacityAction,
    /// Handling of unsupported coding and integrity mutation.
    pub on_unsupported: HttpResponseFailureAction,
    /// Handling of finite source or decoded oversize.
    pub on_oversize: HttpResponseFailureAction,
}

/// Binding compile failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum HttpResponseBindingError {
    /// Content-coded replacement cannot be safe without normalization.
    #[error("replacement over preserved coding requires decoders")]
    ReplacementRequiresDecoder,
    /// The exclusion set is invalid or omits `text/event-stream`.
    #[error("invalid streaming media type set")]
    InvalidStreamingMediaTypes,
    /// The decoder ceiling differs from the gate's decoded bound.
    #[error("decoded limit disagrees with decoder configuration")]
    DecoderLimitMismatch,
}

/// Checked finite-response eligibility, authority, and bounds.
#[derive(Clone)]
pub struct HttpResponseBinding {
    representation: BodyRepresentation,
    limits: HttpResponseLimits,
    decoders: Option<HttpEntityDecoders>,
    allow_integrity_mutation: bool,
    streaming_media_types: Vec<String>,
    on_failure: HttpResponseFailureAction,
    on_capacity: crate::CapacityAction,
    on_unsupported: HttpResponseFailureAction,
    on_oversize: HttpResponseFailureAction,
}

impl HttpResponseBinding {
    pub(crate) fn failure_action(&self, error: HttpResponseGateError) -> HttpResponseFailureAction {
        if matches!(
            error,
            HttpResponseGateError::AtCapacity | HttpResponseGateError::QuotaSubjectAtCapacity
        ) {
            match self.on_capacity {
                crate::CapacityAction::Error => HttpResponseFailureAction::Error,
                crate::CapacityAction::Continue => HttpResponseFailureAction::Continue,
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

    /// Compiles an explicitly opted-in finite response binding.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent decoder, streaming-media, or oversize-action
    /// configuration.
    pub fn new(input: HttpResponseBindingInput) -> Result<Self, HttpResponseBindingError> {
        if input.representation == BodyRepresentation::PreservedContentCoded
            && input.entity_decoders.is_none()
        {
            return Err(HttpResponseBindingError::ReplacementRequiresDecoder);
        }
        if input.entity_decoders.is_some_and(|decoder| {
            usize::try_from(decoder.max_decoded_bytes()).ok() != Some(input.limits.decoded_bytes)
        }) {
            return Err(HttpResponseBindingError::DecoderLimitMismatch);
        }
        if input.streaming_media_types.is_empty()
            || input.streaming_media_types.len() > MAX_RESPONSE_STREAMING_MEDIA_TYPES
            || !input
                .streaming_media_types
                .iter()
                .any(|value| value == "text/event-stream")
            || input
                .streaming_media_types
                .iter()
                .any(|value| !valid_media_type(value))
        {
            return Err(HttpResponseBindingError::InvalidStreamingMediaTypes);
        }
        Ok(Self {
            representation: input.representation,
            limits: input.limits,
            decoders: input.entity_decoders,
            allow_integrity_mutation: input.allow_integrity_mutation,
            streaming_media_types: input.streaming_media_types,
            on_failure: input.on_failure,
            on_capacity: input.on_capacity,
            on_unsupported: input.on_unsupported,
            on_oversize: input.on_oversize,
        })
    }

    /// Checks eligibility without consuming the source.
    ///
    /// # Errors
    ///
    /// Rejects streaming media, declared oversize, malformed lengths or
    /// codings, partial representations, and representation mismatches.
    pub fn check_eligibility(
        &self,
        head: &HttpResponseHead,
        is_head_request: bool,
    ) -> Result<HttpResponseEligibility, HttpResponseEligibilityError> {
        let body_forbidden = is_head_request || body_forbidden(head.status);
        if !body_forbidden
            && (head.status == 206
                || head
                    .headers()
                    .iter()
                    .any(|field| field.name().as_str() == "content-range"))
        {
            return Err(HttpResponseEligibilityError::PartialRepresentation);
        }
        if !body_forbidden
            && media_type_base(head.headers())?.is_some_and(|media| {
                self.streaming_media_types
                    .iter()
                    .any(|excluded| excluded.as_bytes().eq_ignore_ascii_case(media))
            })
        {
            return Err(HttpResponseEligibilityError::StreamingMediaType);
        }
        let declared_length = content_length(head.headers())?;
        if !body_forbidden
            && declared_length.is_some_and(|length| length > self.limits.encoded_bytes)
        {
            return Err(HttpResponseEligibilityError::DeclaredOversize);
        }
        let mut codings = parse_content_codings(head.headers())
            .map_err(|_| HttpResponseEligibilityError::UnsupportedCoding)?;
        let actual = if body_forbidden {
            self.representation
        } else if codings.is_empty() {
            BodyRepresentation::CanonicalIdentity
        } else {
            BodyRepresentation::PreservedContentCoded
        };
        let normalizes_to_identity =
            self.representation == BodyRepresentation::CanonicalIdentity && self.decoders.is_some();
        if actual != self.representation && !normalizes_to_identity {
            return Err(HttpResponseEligibilityError::RepresentationMismatch);
        }
        if body_forbidden {
            codings.clear();
        } else if let Some(decoders) = self.decoders {
            decoders
                .require(&codings)
                .map_err(|_| HttpResponseEligibilityError::UnsupportedCoding)?;
        }
        Ok(HttpResponseEligibility {
            head: head.clone(),
            declared_length,
            codings,
            integrity_bound: has_integrity_headers(head.headers()),
            body_forbidden,
            head_request: is_head_request,
        })
    }

    /// Returns the configured pre-source action for an eligibility rejection.
    ///
    /// Streaming exclusions are intentional routing decisions and therefore
    /// always continue through the ordinary forwarding path. Other failures
    /// use the binding's stage-specific action.
    #[must_use]
    pub const fn action_for_eligibility(
        &self,
        error: HttpResponseEligibilityError,
    ) -> HttpResponseFailureAction {
        match error {
            HttpResponseEligibilityError::StreamingMediaType => HttpResponseFailureAction::Continue,
            HttpResponseEligibilityError::DeclaredOversize => self.on_oversize,
            HttpResponseEligibilityError::AmbiguousContentType
            | HttpResponseEligibilityError::InvalidContentLength => self.on_failure,
            HttpResponseEligibilityError::RepresentationMismatch
            | HttpResponseEligibilityError::UnsupportedCoding
            | HttpResponseEligibilityError::PartialRepresentation => self.on_unsupported,
        }
    }
}

fn valid_media_type(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_RESPONSE_MEDIA_TYPE_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(
                    byte,
                    b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-' | b'/'
                )
        })
        && value
            .find('/')
            .is_some_and(|first| value.rfind('/') == Some(first))
}

/// Sanitized source failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HttpResponseSourceError {
    /// Upstream transport failed.
    Transport,
    /// Upstream framing or trailer content was malformed.
    Malformed,
    /// The owning exchange was cancelled.
    Cancelled,
}

/// One source-owned response chunk borrowed by the gate before its admitted
/// copy is allocated.
pub struct HttpResponseSourceChunk {
    storage: HttpResponseSourceChunkStorage,
}

enum HttpResponseSourceChunkStorage {
    Owned(Vec<u8>),
    Forwarded(ForwardingResponseChunk),
    Retained(ChargedBytes),
}

impl HttpResponseSourceChunk {
    /// Wraps one source-owned byte vector.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            storage: HttpResponseSourceChunkStorage::Owned(bytes),
        }
    }

    pub(crate) fn forwarded(chunk: ForwardingResponseChunk) -> Self {
        Self {
            storage: HttpResponseSourceChunkStorage::Forwarded(chunk),
        }
    }

    /// Borrows the chunk bytes without copying them.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.storage {
            HttpResponseSourceChunkStorage::Owned(bytes) => bytes,
            HttpResponseSourceChunkStorage::Forwarded(chunk) => chunk.as_bytes(),
            HttpResponseSourceChunkStorage::Retained(bytes) => bytes.as_slice(),
        }
    }
}

/// Complete-response source owned by the gate after eligibility succeeds.
pub trait HttpResponseSource: Send {
    /// Polls one source-encoded entity chunk, or entity EOF.
    fn poll_chunk(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<HttpResponseSourceChunk>, HttpResponseSourceError>>;
    /// Polls complete response trailers after entity EOF.
    fn poll_trailers(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Vec<HeaderField>, HttpResponseSourceError>>;

    /// Receives the final downstream disposition after source completion.
    /// Implementations which retain upstream delivery ownership may override
    /// this to join provider-source and downstream lifecycles without merging
    /// their observations.
    fn delivery_complete(&mut self, _completion: ForwardingDeliveryCompletion) {}
}

/// Owned byte-exact original response used when active processing fails open
/// after source ownership has transferred to the gate.
///
/// The replay emits the bounded retained prefix, then an already-polled source
/// chunk or failure exactly once, and finally resumes the remaining source.
/// It never reconstructs or changes the original response head or body bytes.
pub struct HttpResponseOriginal {
    head: HttpResponseHead,
    prefix: Option<ChargedBytes>,
    pending_chunk: Option<HttpResponseSourceChunk>,
    pending_body_error: Option<HttpResponseSourceError>,
    body_eof: bool,
    pending_trailers: Option<Result<Vec<HeaderField>, HttpResponseSourceError>>,
    trailers_done: bool,
    source: Box<dyn HttpResponseSource>,
    source_attempt: Option<SourceAttemptId>,
    cancellation: Arc<dyn AccessCancellation>,
    terminal: bool,
    /// Set once the sink that selected this original resolves its delivery.
    delivery_resolved: Arc<AtomicBool>,
}

impl HttpResponseOriginal {
    /// Returns the unchanged original response head.
    #[must_use]
    pub const fn head(&self) -> &HttpResponseHead {
        &self.head
    }

    /// Reports sticky owner cancellation before publication or replay.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    /// Polls the next exact original entity chunk.
    pub fn poll_chunk(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<HttpResponseSourceChunk>, HttpResponseSourceError>> {
        if self.terminal {
            return Poll::Ready(Ok(None));
        }
        if self.cancellation.is_cancelled() {
            self.terminal = true;
            return Poll::Ready(Err(HttpResponseSourceError::Cancelled));
        }
        if let Some(prefix) = self.prefix.take()
            && !prefix.as_slice().is_empty()
        {
            return Poll::Ready(Ok(Some(HttpResponseSourceChunk {
                storage: HttpResponseSourceChunkStorage::Retained(prefix),
            })));
        }
        if let Some(chunk) = self.pending_chunk.take() {
            return Poll::Ready(Ok(Some(chunk)));
        }
        if let Some(error) = self.pending_body_error.take() {
            self.terminal = true;
            return Poll::Ready(Err(error));
        }
        if self.body_eof {
            return Poll::Ready(Ok(None));
        }
        match self.source.poll_chunk(context) {
            Poll::Ready(Ok(None)) => {
                self.body_eof = true;
                Poll::Ready(Ok(None))
            }
            other => other,
        }
    }

    /// Polls the unchanged original trailers after entity EOF.
    pub fn poll_trailers(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Vec<HeaderField>, HttpResponseSourceError>> {
        if self.cancellation.is_cancelled() {
            self.terminal = true;
            return Poll::Ready(Err(HttpResponseSourceError::Cancelled));
        }
        if self.trailers_done {
            return Poll::Ready(Err(HttpResponseSourceError::Malformed));
        }
        if !self.body_eof {
            return Poll::Ready(Err(HttpResponseSourceError::Malformed));
        }
        if let Some(trailers) = self.pending_trailers.take() {
            self.trailers_done = true;
            return Poll::Ready(trailers);
        }
        let result = self.source.poll_trailers(context);
        if result.is_ready() {
            self.trailers_done = true;
        }
        result
    }

    /// Resolves delivery of this original and forwards the final downstream
    /// disposition to its source.
    ///
    /// A sink that selects the original for publication owns its delivery and
    /// must report the disposition here. An original the sink drops without
    /// resolving delivery was never selected: the listener replaces it with a
    /// local response, which reports the exchange delivery terminal itself.
    pub fn delivery_complete(&mut self, outcome: ForwardingDeliveryOutcome) {
        self.delivery_resolved.store(true, Ordering::Release);
        if let Some(source_attempt) = self.source_attempt {
            self.source
                .delivery_complete(ForwardingDeliveryCompletion::selected(
                    outcome,
                    ForwardingResponseProvenance::Upstream(source_attempt),
                ));
        }
    }
}

/// Effective-response payload coverage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpResponseEffectiveMode {
    /// Observe final content and metadata.
    Content,
    /// Observe linkage and metadata without content use.
    MetadataOnly,
}

/// Final effective response borrowed before publication.
pub struct HttpResponseEffectiveUnit<'a> {
    output: HttpResponseOutput<'a>,
    content: Option<&'a [u8]>,
    source_attempt: SourceAttemptId,
    revision: u64,
    provenance: ForwardingResponseProvenance,
}

impl HttpResponseEffectiveUnit<'_> {
    /// Returns the final head.
    #[must_use]
    pub const fn head(&self) -> &HttpResponseHead {
        self.output.head
    }
    /// Returns final content only when content observation was requested.
    #[must_use]
    pub const fn content(&self) -> Option<&[u8]> {
        self.content
    }
    /// Returns the final checked trailers.
    #[must_use]
    pub const fn trailers(&self) -> &[HeaderField] {
        self.output.trailers
    }
    /// Returns the upstream source-attempt identifier.
    #[must_use]
    pub const fn source_attempt_id(&self) -> SourceAttemptId {
        self.source_attempt
    }
    /// Returns the final response revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }
    /// Returns the source of the final selected response.
    ///
    /// The upstream attempt remains available separately as causal linkage
    /// when a processor synthesized the selected local response.
    #[must_use]
    pub const fn provenance(&self) -> ForwardingResponseProvenance {
        self.provenance
    }
}

/// Effective view completion outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpResponseViewOutcome {
    /// The response publication fence crossed.
    Published,
    /// No response head byte was published.
    NotPublished,
}

/// Exactly-once effective view completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpResponseViewCompletion {
    source_attempt: SourceAttemptId,
    outcome: HttpResponseViewOutcome,
    integrity: ObservationIntegrity,
    provenance: ForwardingResponseProvenance,
}

impl HttpResponseViewCompletion {
    /// Returns the source-attempt identity.
    #[must_use]
    pub const fn source_attempt_id(self) -> SourceAttemptId {
        self.source_attempt
    }
    /// Returns whether the effective response crossed its publication fence.
    #[must_use]
    pub const fn outcome(self) -> HttpResponseViewOutcome {
        self.outcome
    }
    /// Returns effective-observation delivery integrity.
    #[must_use]
    pub const fn integrity(self) -> ObservationIntegrity {
        self.integrity
    }
    /// Returns the source of the final selected response view.
    #[must_use]
    pub const fn provenance(self) -> ForwardingResponseProvenance {
        self.provenance
    }
}

/// Provider-source completion, independent of active processing and delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpResponseSourceCompletion {
    source_attempt: SourceAttemptId,
    outcome: crate::ForwardingSourceOutcome,
    integrity: ObservationIntegrity,
}

impl HttpResponseSourceCompletion {
    /// Returns the source-attempt identity.
    #[must_use]
    pub const fn source_attempt_id(self) -> SourceAttemptId {
        self.source_attempt
    }
    /// Returns how original source consumption ended.
    #[must_use]
    pub const fn outcome(self) -> crate::ForwardingSourceOutcome {
        self.outcome
    }
    /// Returns original-source observation delivery integrity.
    #[must_use]
    pub const fn integrity(self) -> ObservationIntegrity {
        self.integrity
    }
}

/// Nonblocking response observation split by source, effective view, and delivery.
pub trait HttpResponseObservation: Send {
    /// Observes the original upstream head without blocking processing.
    fn try_source_head(
        &mut self,
        source_attempt: SourceAttemptId,
        head: &HttpResponseHead,
    ) -> ObservationDelivery;
    /// Observes one original source-encoded content chunk.
    fn try_source_content(
        &mut self,
        source_attempt: SourceAttemptId,
        bytes: &[u8],
    ) -> ObservationDelivery;
    /// Observes complete original response trailers.
    fn try_source_trailers(
        &mut self,
        source_attempt: SourceAttemptId,
        trailers: &[HeaderField],
    ) -> ObservationDelivery;
    /// Reports original source completion exactly once.
    fn source_complete(&mut self, completion: HttpResponseSourceCompletion);
    /// Chooses whether the effective observation includes content.
    fn effective_mode(&self) -> HttpResponseEffectiveMode {
        HttpResponseEffectiveMode::MetadataOnly
    }
    /// Observes the final selected response before publication.
    fn try_effective(&mut self, unit: HttpResponseEffectiveUnit<'_>) -> ObservationDelivery;
    /// Reports effective-view completion exactly once.
    fn view_complete(&mut self, completion: HttpResponseViewCompletion);
    /// Reports downstream delivery independently of source completion.
    fn delivery_complete(&mut self, completion: ForwardingDeliveryCompletion);
}

/// Borrowed final response presented to the downstream sink.
#[derive(Clone, Copy)]
pub struct HttpResponseOutput<'a> {
    head: &'a HttpResponseHead,
    content: &'a [u8],
    trailers: &'a [HeaderField],
    connection: Option<crate::HttpUnitConnectionDisposition>,
}

impl HttpResponseOutput<'_> {
    /// Returns the final response head.
    #[must_use]
    pub const fn head(&self) -> &HttpResponseHead {
        self.head
    }
    /// Returns the final complete entity.
    #[must_use]
    pub const fn content(&self) -> &[u8] {
        self.content
    }
    /// Returns the final complete trailer set.
    #[must_use]
    pub const fn trailers(&self) -> &[HeaderField] {
        self.trailers
    }
    /// Returns the synthetic downstream connection disposition, when the
    /// selected response was synthesized rather than retained or replaced.
    #[must_use]
    pub const fn connection(&self) -> Option<crate::HttpUnitConnectionDisposition> {
        self.connection
    }
}

/// Publication token owned by the Runtime and borrowed by the sink.
pub struct HttpResponsePublication {
    first_byte: DownstreamFirstByte,
    queued_admission: Arc<PayloadBudget>,
    capacity_fallback: bool,
}

impl HttpResponsePublication {
    /// Marks the instant immediately before the first downstream response-head
    /// byte is written. Calling this at sink handoff is a contract violation.
    pub fn first_head_byte(&self) {
        self.first_byte.written();
    }
    #[must_use]
    /// Reports whether publication has begun.
    pub fn has_started(&self) -> bool {
        self.first_byte.has_been_written()
    }

    pub(crate) fn hyper_response_extension(&self) -> hyper::body::AccessRuntimeResponsePublication {
        self.first_byte.hyper_response_extension()
    }

    pub(crate) fn downstream_first_byte(&self) -> DownstreamFirstByte {
        self.first_byte.clone()
    }

    pub(crate) const fn capacity_fallback(&self) -> bool {
        self.capacity_fallback
    }

    pub(crate) fn charge_queued(&self, bytes: usize) -> Result<PayloadCharge, RuntimeError> {
        self.queued_admission.charge(bytes)
    }
}

/// Downstream finite-response publisher.
pub trait HttpResponseSink: Send {
    /// Publishes a complete response, marking `publication` immediately before
    /// writing its first head byte.
    fn publish<'a>(
        &'a mut self,
        publication: &'a HttpResponsePublication,
        response: HttpResponseOutput<'a>,
    ) -> BoxFuture<'a, Result<(), HttpResponseDeliveryError>>;

    /// Publishes an unchanged original response after a configured fail-open
    /// action. Ownership permits zero-copy prefix replay and continued source
    /// streaming while the original head remains held.
    fn publish_original<'a>(
        &'a mut self,
        publication: &'a HttpResponsePublication,
        response: HttpResponseOriginal,
    ) -> BoxFuture<'a, Result<(), HttpResponseDeliveryError>>;
}

/// Sanitized downstream publication failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpResponseDeliveryError {
    /// Local publication storage could not be admitted before publication.
    Capacity(crate::BodyStorageChargeError),
    /// The downstream cancelled delivery.
    Cancelled,
    /// Delivery failed for another sanitized reason.
    Failed,
}

/// Gate completion category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpResponseGateReport {
    /// One accepted response was fully delivered at this revision.
    Published {
        /// Final delivered content revision.
        revision: u64,
    },
    /// The hook denied the response while its head remained unpublished.
    Denied,
}

/// Sanitized finite-response gate failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum HttpResponseGateError {
    #[error("response processing is at capacity")]
    /// Count, byte, workspace, or allocation admission failed.
    AtCapacity,
    /// The quota subject has no retained-payload capacity.
    #[error("response quota subject payload capacity exhausted")]
    QuotaSubjectAtCapacity,
    #[error("response source exceeded a configured bound")]
    /// Encoded, decoded, replacement, or trailer limits were exceeded.
    Oversize,
    #[error("response source failed")]
    /// The source failed or contradicted its checked head.
    Source,
    #[error("response processing was cancelled")]
    /// Owner cancellation stopped source, processing, or selected publication.
    Cancelled,
    #[error("response processing deadline elapsed")]
    /// The one overall processing deadline elapsed.
    DeadlineExceeded,
    #[error("response hook failed: {0:?}")]
    /// The hook reported a sanitized failure.
    Hook(HttpResponseHookFailure),
    #[error("response decision was invalid")]
    /// The decision exceeded its revision, representation, or body authority.
    InvalidDecision,
    #[error("response decoding failed: {0}")]
    /// Canonical decoding failed.
    Decode(EntityDecodeError),
    #[error("response publication failed")]
    /// Downstream delivery failed, possibly after publication began.
    Delivery,
    #[error("response sink completed without publishing a head")]
    /// The sink claimed success without crossing the head fence.
    InvalidPublication,
}

/// Cloneable active finite-response gate.
#[derive(Clone)]
pub struct HttpResponseGate {
    hook: Arc<dyn HttpResponseHook>,
    binding: Arc<HttpResponseBinding>,
    admission: HttpResponseAdmission,
}

/// One request-owned opt-in response-processing attachment.
///
/// The attachment is pinned to [`crate::StandaloneForwarding`] and consumed by
/// the shared serving path after the upstream response head is checked.
pub struct HttpResponseProcessing {
    gate: HttpResponseGate,
    observation: Option<Box<dyn HttpResponseObservation>>,
    fence: Option<Box<dyn PublicationFence>>,
}

pub(crate) struct HttpResponseProcessingParts {
    pub(crate) gate: HttpResponseGate,
    pub(crate) observation: Option<Box<dyn HttpResponseObservation>>,
    pub(crate) fence: Option<Box<dyn PublicationFence>>,
}

impl HttpResponseProcessing {
    /// Creates one finite-response attachment with optional independent
    /// observation and publication fencing.
    #[must_use]
    pub fn new(
        gate: HttpResponseGate,
        observation: Option<Box<dyn HttpResponseObservation>>,
        fence: Option<Box<dyn PublicationFence>>,
    ) -> Self {
        Self {
            gate,
            observation,
            fence,
        }
    }

    pub(crate) fn try_admit(&self) -> Result<ResponsePermit, HttpResponseGateError> {
        self.gate.admission.try_acquire()
    }
    pub(crate) fn admission_action(
        &self,
        error: HttpResponseGateError,
    ) -> HttpResponseFailureAction {
        self.gate.failure_action(error)
    }

    pub(crate) fn into_parts(self) -> HttpResponseProcessingParts {
        HttpResponseProcessingParts {
            gate: self.gate,
            observation: self.observation,
            fence: self.fence,
        }
    }

    pub(crate) fn check_forwarding_eligibility(
        &self,
        head: &ForwardingResponseHead,
        is_head_request: bool,
    ) -> Result<HttpResponseEligibility, HttpResponseEligibilityError> {
        self.gate
            .check_forwarding_eligibility(head, is_head_request)
    }

    pub(crate) fn action_for_eligibility(
        &self,
        error: HttpResponseEligibilityError,
    ) -> HttpResponseFailureAction {
        self.gate.binding.action_for_eligibility(error)
    }
}

impl HttpResponseGate {
    fn failure_action(&self, error: HttpResponseGateError) -> HttpResponseFailureAction {
        let action = self.binding.failure_action(error);
        if action == HttpResponseFailureAction::Continue {
            let cause = match error {
                HttpResponseGateError::AtCapacity => {
                    Some(crate::BodyStorageChargeError::GlobalCapacityExceeded)
                }
                HttpResponseGateError::QuotaSubjectAtCapacity => {
                    Some(crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded)
                }
                _ => None,
            };
            if let Some(cause) = cause {
                self.hook.capacity_skipped(cause);
            }
        }
        action
    }

    fn storage_failure_action(
        &self,
        cause: crate::BodyStorageChargeError,
    ) -> HttpResponseFailureAction {
        let action = self
            .binding
            .failure_action(publication_capacity_error(cause));
        if action == HttpResponseFailureAction::Continue {
            self.hook.capacity_skipped(cause);
        }
        action
    }

    pub(crate) fn check_forwarding_eligibility(
        &self,
        head: &ForwardingResponseHead,
        is_head_request: bool,
    ) -> Result<HttpResponseEligibility, HttpResponseEligibilityError> {
        self.binding
            .check_eligibility(&HttpResponseHead::from_forwarding(head), is_head_request)
    }

    /// Creates a response gate from one hook, checked binding, and shared admission.
    /// Storage is admitted incrementally as retained payload buffers grow.
    #[must_use]
    pub fn new(
        hook: Arc<dyn HttpResponseHook>,
        binding: HttpResponseBinding,
        admission: HttpResponseAdmission,
    ) -> Self {
        Self {
            hook,
            binding: Arc::new(binding),
            admission,
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    /// Retains, processes, validates, and publishes one eligible finite response.
    ///
    /// # Errors
    ///
    /// Returns only sanitized admission, source, processing, validation, and
    /// downstream delivery categories.
    pub async fn process(
        &self,
        eligibility: HttpResponseEligibility,
        source_attempt: SourceAttemptId,
        downstream_version: HttpVersion,
        source: Box<dyn HttpResponseSource>,
        clock: Arc<dyn Clock>,
        cancellation: Arc<dyn AccessCancellation>,
        fence: Option<Box<dyn PublicationFence>>,
        observation: Option<&mut dyn HttpResponseObservation>,
        sink: &mut dyn HttpResponseSink,
    ) -> Result<HttpResponseGateReport, HttpResponseGateError> {
        self.process_admitted(
            eligibility,
            source_attempt,
            downstream_version,
            source,
            clock,
            cancellation,
            fence,
            observation,
            sink,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) async fn process_admitted(
        &self,
        eligibility: HttpResponseEligibility,
        source_attempt: SourceAttemptId,
        downstream_version: HttpVersion,
        mut source: Box<dyn HttpResponseSource>,
        clock: Arc<dyn Clock>,
        cancellation: Arc<dyn AccessCancellation>,
        fence: Option<Box<dyn PublicationFence>>,
        observation: Option<&mut dyn HttpResponseObservation>,
        sink: &mut dyn HttpResponseSink,
        admitted: Option<ResponsePermit>,
    ) -> Result<HttpResponseGateReport, HttpResponseGateError> {
        let fence = fence.map(SharedPublicationFence::new);
        let mut observation = observation;
        note_source(&mut observation, |observer| {
            observer.try_source_head(source_attempt, &eligibility.head)
        });
        let original_head = eligibility.head.clone();
        let _permit = match admitted.map_or_else(|| self.admission.try_acquire(), Ok) {
            Ok(permit) => permit,
            Err(error) => {
                complete_source(
                    &mut observation,
                    source_attempt,
                    crate::ForwardingSourceOutcome::Truncated,
                    ObservationIntegrity::Complete,
                );
                return resolve_incomplete_failure(
                    self.failure_action(error),
                    error,
                    original_replay(
                        eligibility.head,
                        ChargedBytes::empty(Arc::clone(&self.admission.bytes)),
                        None,
                        None,
                        false,
                        None,
                        source,
                        cancellation,
                    ),
                    source_attempt,
                    0,
                    fence,
                    &mut observation,
                    sink,
                )
                .await;
            }
        };
        let now = clock.monotonic_millis();
        let Some(deadline) = now.checked_add(self.binding.limits.processing_millis) else {
            complete_source(
                &mut observation,
                source_attempt,
                crate::ForwardingSourceOutcome::Truncated,
                ObservationIntegrity::Complete,
            );
            return resolve_incomplete_failure(
                self.binding.on_failure,
                HttpResponseGateError::DeadlineExceeded,
                original_replay(
                    eligibility.head,
                    ChargedBytes::empty(Arc::clone(&self.admission.bytes)),
                    None,
                    None,
                    false,
                    None,
                    source,
                    cancellation,
                ),
                source_attempt,
                0,
                fence,
                &mut observation,
                sink,
            )
            .await;
        };
        let mut source_integrity = ObservationIntegrity::Complete;
        let mut encoded = ChargedBytes::empty(Arc::clone(&self.admission.bytes));
        let mut empty_chunks = 0usize;
        loop {
            let next = poll_with_control(
                source.as_mut(),
                &clock,
                deadline,
                cancellation.as_ref(),
                true,
            )
            .await;
            let chunk = match next {
                Ok(SourcePoll::Chunk(Some(chunk))) => chunk,
                Ok(SourcePoll::Chunk(None)) => break,
                Err(
                    ControlledSourceError::Cancelled
                    | ControlledSourceError::Source(HttpResponseSourceError::Cancelled),
                ) => {
                    complete_source(
                        &mut observation,
                        source_attempt,
                        crate::ForwardingSourceOutcome::PolicyCancelled,
                        source_integrity,
                    );
                    return Err(HttpResponseGateError::Cancelled);
                }
                Err(error) => {
                    let gate_error = controlled_gate_error(error);
                    let pending_error = match error {
                        ControlledSourceError::Source(error) => Some(error),
                        ControlledSourceError::Deadline | ControlledSourceError::Cancelled => None,
                    };
                    complete_source(
                        &mut observation,
                        source_attempt,
                        crate::ForwardingSourceOutcome::TransportFailure,
                        source_integrity,
                    );
                    return resolve_incomplete_failure(
                        self.binding.on_failure,
                        gate_error,
                        original_replay(
                            eligibility.head,
                            encoded,
                            None,
                            pending_error,
                            false,
                            None,
                            source,
                            cancellation,
                        ),
                        source_attempt,
                        0,
                        fence,
                        &mut observation,
                        sink,
                    )
                    .await;
                }
                Ok(SourcePoll::Trailers(_)) => unreachable!("chunk poll returns only chunks"),
            };
            if chunk.as_bytes().is_empty() {
                empty_chunks += 1;
                if empty_chunks > MAX_EMPTY_SOURCE_CHUNKS {
                    complete_source(
                        &mut observation,
                        source_attempt,
                        crate::ForwardingSourceOutcome::TransportFailure,
                        source_integrity,
                    );
                    return resolve_incomplete_failure(
                        self.binding.on_failure,
                        HttpResponseGateError::Source,
                        original_replay(
                            eligibility.head,
                            encoded,
                            None,
                            Some(HttpResponseSourceError::Malformed),
                            false,
                            None,
                            source,
                            cancellation,
                        ),
                        source_attempt,
                        0,
                        fence,
                        &mut observation,
                        sink,
                    )
                    .await;
                }
                continue;
            }
            empty_chunks = 0;
            if note_source(&mut observation, |observer| {
                observer.try_source_content(source_attempt, chunk.as_bytes())
            }) == ObservationDelivery::Dropped
            {
                source_integrity = ObservationIntegrity::Gap;
            }
            if encoded
                .len()
                .checked_add(chunk.as_bytes().len())
                .is_none_or(|length| length > self.binding.limits.encoded_bytes)
            {
                complete_source(
                    &mut observation,
                    source_attempt,
                    crate::ForwardingSourceOutcome::Truncated,
                    source_integrity,
                );
                return resolve_incomplete_failure(
                    self.binding.on_oversize,
                    HttpResponseGateError::Oversize,
                    original_replay(
                        eligibility.head,
                        encoded,
                        Some(chunk),
                        None,
                        false,
                        None,
                        source,
                        cancellation,
                    ),
                    source_attempt,
                    0,
                    fence,
                    &mut observation,
                    sink,
                )
                .await;
            }
            if let Err(error) = encoded.extend(chunk.as_bytes()) {
                complete_source(
                    &mut observation,
                    source_attempt,
                    crate::ForwardingSourceOutcome::Truncated,
                    source_integrity,
                );
                return resolve_incomplete_failure(
                    self.failure_action(error),
                    error,
                    original_replay(
                        eligibility.head,
                        encoded,
                        Some(chunk),
                        None,
                        false,
                        None,
                        source,
                        cancellation,
                    ),
                    source_attempt,
                    0,
                    fence,
                    &mut observation,
                    sink,
                )
                .await;
            }
        }
        let mut trailers = match poll_with_control(
            source.as_mut(),
            &clock,
            deadline,
            cancellation.as_ref(),
            false,
        )
        .await
        {
            Ok(SourcePoll::Trailers(trailers)) => trailers,
            Err(
                ControlledSourceError::Cancelled
                | ControlledSourceError::Source(HttpResponseSourceError::Cancelled),
            ) => {
                complete_source(
                    &mut observation,
                    source_attempt,
                    crate::ForwardingSourceOutcome::PolicyCancelled,
                    source_integrity,
                );
                return Err(HttpResponseGateError::Cancelled);
            }
            Err(error) => {
                let gate_error = controlled_gate_error(error);
                let pending_error = match error {
                    ControlledSourceError::Source(error) => Some(error),
                    ControlledSourceError::Deadline | ControlledSourceError::Cancelled => None,
                };
                complete_source(
                    &mut observation,
                    source_attempt,
                    crate::ForwardingSourceOutcome::TransportFailure,
                    source_integrity,
                );
                return resolve_incomplete_failure(
                    self.binding.on_failure,
                    gate_error,
                    original_replay(
                        eligibility.head,
                        encoded,
                        None,
                        None,
                        true,
                        pending_error.map(Err),
                        source,
                        cancellation,
                    ),
                    source_attempt,
                    0,
                    fence,
                    &mut observation,
                    sink,
                )
                .await;
            }
            Ok(SourcePoll::Chunk(_)) => unreachable!("trailer poll returns only trailers"),
        };
        if !valid_trailers(
            &trailers,
            self.binding.limits.trailer_count,
            self.binding.limits.trailer_bytes,
        ) {
            let (action, error) = if trailers_exceed_limits(
                &trailers,
                self.binding.limits.trailer_count,
                self.binding.limits.trailer_bytes,
            ) {
                (self.binding.on_oversize, HttpResponseGateError::Oversize)
            } else {
                (self.binding.on_failure, HttpResponseGateError::Source)
            };
            complete_source(
                &mut observation,
                source_attempt,
                crate::ForwardingSourceOutcome::Truncated,
                source_integrity,
            );
            return resolve_incomplete_failure(
                action,
                error,
                original_replay(
                    eligibility.head,
                    encoded,
                    None,
                    None,
                    true,
                    Some(Ok(trailers)),
                    source,
                    cancellation,
                ),
                source_attempt,
                0,
                fence,
                &mut observation,
                sink,
            )
            .await;
        }
        if note_source(&mut observation, |observer| {
            observer.try_source_trailers(source_attempt, &trailers)
        }) == ObservationDelivery::Dropped
        {
            source_integrity = ObservationIntegrity::Gap;
        }
        let mut trailer_charge = match charge_trailers(&trailers, &self.admission.bytes) {
            Ok(charge) => charge,
            Err(error) => {
                complete_source(
                    &mut observation,
                    source_attempt,
                    crate::ForwardingSourceOutcome::Complete,
                    source_integrity,
                );
                return resolve_incomplete_failure(
                    self.failure_action(error),
                    error,
                    original_replay(
                        eligibility.head,
                        encoded,
                        None,
                        None,
                        true,
                        Some(Ok(trailers)),
                        source,
                        cancellation,
                    ),
                    source_attempt,
                    0,
                    fence,
                    &mut observation,
                    sink,
                )
                .await;
            }
        };
        complete_source(
            &mut observation,
            source_attempt,
            crate::ForwardingSourceOutcome::Complete,
            source_integrity,
        );
        if (!eligibility.body_forbidden
            && eligibility
                .declared_length
                .is_some_and(|length| length != encoded.len()))
            || (eligibility.body_forbidden && encoded.len() != 0)
        {
            return resolve_complete_failure(
                self.binding.on_failure,
                HttpResponseGateError::Source,
                eligibility.head,
                encoded,
                trailers,
                source,
                cancellation,
                source_attempt,
                fence,
                &mut observation,
                sink,
            )
            .await;
        }
        let integrity_bound = eligibility.integrity_bound || has_integrity_headers(&trailers);

        let encoded_length = encoded.len();
        let mut original = Some(encoded);
        let mut connection = None;
        let (mut head, mut canonical, mut revision, decoded_length) = if let Some(decoders) = self
            .binding
            .decoders
            .filter(|_| !eligibility.body_forbidden)
        {
            if integrity_bound && !self.binding.allow_integrity_mutation {
                return resolve_complete_failure(
                    self.binding.on_unsupported,
                    HttpResponseGateError::InvalidDecision,
                    eligibility.head,
                    original
                        .take()
                        .ok_or(HttpResponseGateError::InvalidDecision)?,
                    trailers,
                    source,
                    cancellation,
                    source_attempt,
                    fence,
                    &mut observation,
                    sink,
                )
                .await;
            }
            let budget = BodyBudget::new(
                u64::try_from(self.binding.limits.workspace_bytes)
                    .map_err(|_| HttpResponseGateError::Oversize)?,
                Arc::clone(&self.admission.bytes) as Arc<dyn BodyStorageAccounting>,
                BodyRetention::Replayable,
            )
            .map_err(|_| HttpResponseGateError::AtCapacity);
            let budget = match budget {
                Ok(budget) => budget,
                Err(error) => {
                    return resolve_complete_failure(
                        self.failure_action(error),
                        error,
                        eligibility.head,
                        original
                            .take()
                            .ok_or(HttpResponseGateError::InvalidDecision)?,
                        trailers,
                        source,
                        cancellation,
                        source_attempt,
                        fence,
                        &mut observation,
                        sink,
                    )
                    .await;
                }
            };
            let fragments = [original
                .as_ref()
                .ok_or(HttpResponseGateError::InvalidDecision)?
                .as_slice()];
            let decoded = decode_entity(
                &decoders,
                &eligibility.codings,
                &fragments,
                self.binding.limits.decoded_bytes,
                &budget,
                &mut || {
                    if cancellation.is_cancelled() {
                        Err(EntityDecodeError::Cancelled)
                    } else if clock.monotonic_millis() >= deadline {
                        Err(EntityDecodeError::DeadlineExceeded)
                    } else {
                        Ok(())
                    }
                },
            );
            let decoded = match decoded {
                Ok(decoded) => decoded,
                Err(error) => {
                    let action = match error {
                        EntityDecodeError::DecodedTooLarge => self.binding.on_oversize,
                        EntityDecodeError::UnknownCoding
                        | EntityDecodeError::UnsupportedCoding(_)
                        | EntityDecodeError::DecoderDisabled(_)
                        | EntityDecodeError::AmbiguousCoding
                        | EntityDecodeError::Malformed => self.binding.on_unsupported,
                        EntityDecodeError::Workspace(RuntimeError::BodyStorageCharge(cause)) => {
                            self.storage_failure_action(cause)
                        }
                        EntityDecodeError::Workspace(_) => {
                            self.failure_action(map_decode_error(error))
                        }
                        EntityDecodeError::DeadlineExceeded => self.binding.on_failure,
                        EntityDecodeError::Cancelled => {
                            return Err(HttpResponseGateError::Cancelled);
                        }
                    };
                    return resolve_complete_failure(
                        action,
                        map_decode_error(error),
                        eligibility.head,
                        original
                            .take()
                            .ok_or(HttpResponseGateError::InvalidDecision)?,
                        trailers,
                        source,
                        cancellation,
                        source_attempt,
                        fence,
                        &mut observation,
                        sink,
                    )
                    .await;
                }
            };
            let canonical =
                match ChargedBytes::copy_from(&decoded, Arc::clone(&self.admission.bytes)) {
                    Ok(canonical) => canonical,
                    Err(error) => {
                        return resolve_complete_failure(
                            self.failure_action(error),
                            error,
                            eligibility.head,
                            original
                                .take()
                                .ok_or(HttpResponseGateError::InvalidDecision)?,
                            trailers,
                            source,
                            cancellation,
                            source_attempt,
                            fence,
                            &mut observation,
                            sink,
                        )
                        .await;
                    }
                };
            (
                repair_head(
                    &eligibility.head,
                    canonical.len(),
                    false,
                    !trailers.is_empty(),
                )?,
                canonical,
                1,
                Some(decoded.len()),
            )
        } else {
            let encoded = original
                .take()
                .ok_or(HttpResponseGateError::InvalidDecision)?;
            let length = encoded.len();
            (
                eligibility.head.clone(),
                encoded,
                0,
                eligibility.codings.is_empty().then_some(length),
            )
        };

        let hook_cancel = ForwardingCancellation::new();
        let outcome = {
            let unit = HttpResponseUnit {
                head: &head,
                source_attempt,
                encoded_length,
                content: canonical.as_slice(),
                decoded_length,
                codings: if revision == 0 {
                    &eligibility.codings
                } else {
                    &[]
                },
                trailers: &trailers,
                integrity_bound,
                revision,
            };
            let future = self.hook.process(
                HttpResponseControl {
                    replacement: ResponseReplacementValidation {
                        revision,
                        max_bytes: self.binding.limits.replacement_bytes,
                        body_forbidden: eligibility.body_forbidden,
                        integrity_forbidden: integrity_bound
                            && !self.binding.allow_integrity_mutation,
                    },
                    storage: &self.admission.bytes,
                    deadline_millis: deadline,
                    cancellation: &hook_cancel,
                },
                unit,
            );
            tokio::pin!(future);
            // A completed hook keeps its token; an abandoned hook is cancelled.
            let invocation = crate::cancellation::CancelOnDrop::new(hook_cancel.clone());
            tokio::select! {
                biased;
                () = cancellation.cancelled() => HookOutcome::Cancelled,
                () = clock.sleep_until(deadline) => HookOutcome::Deadline,
                decision = &mut future => {
                    invocation.disarm();
                    HookOutcome::Decision(decision)
                },
            }
        };
        let decision = match outcome {
            HookOutcome::Cancelled => return Err(HttpResponseGateError::Cancelled),
            HookOutcome::Deadline => {
                self.hook.decision_timed_out();
                return resolve_complete_failure(
                    self.binding.on_failure,
                    HttpResponseGateError::DeadlineExceeded,
                    original_head,
                    original.take().unwrap_or(canonical),
                    trailers,
                    source,
                    cancellation,
                    source_attempt,
                    fence,
                    &mut observation,
                    sink,
                )
                .await;
            }
            HookOutcome::Decision(decision) => decision,
        };
        let decision = match decision {
            HttpResponseDecision::Error(HttpResponseHookFailure::PublicationCapacity(cause)) => {
                return resolve_complete_failure(
                    self.binding.on_failure,
                    publication_capacity_error(cause),
                    original_head,
                    original.take().unwrap_or(canonical),
                    trailers,
                    source,
                    cancellation,
                    source_attempt,
                    fence,
                    &mut observation,
                    sink,
                )
                .await;
            }
            HttpResponseDecision::Error(HttpResponseHookFailure::ScreeningCapacity(error)) => {
                let action = self.storage_failure_action(error);
                let error = if error == crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded
                {
                    HttpResponseGateError::QuotaSubjectAtCapacity
                } else {
                    HttpResponseGateError::AtCapacity
                };
                return resolve_complete_failure(
                    action,
                    error,
                    original_head,
                    original.take().unwrap_or(canonical),
                    trailers,
                    source,
                    cancellation,
                    source_attempt,
                    fence,
                    &mut observation,
                    sink,
                )
                .await;
            }
            HttpResponseDecision::Error(error) => match self.binding.on_failure {
                HttpResponseFailureAction::Continue => {
                    return resolve_complete_failure(
                        HttpResponseFailureAction::Continue,
                        HttpResponseGateError::Hook(error),
                        original_head,
                        original.take().unwrap_or(canonical),
                        trailers,
                        source,
                        cancellation,
                        source_attempt,
                        fence,
                        &mut observation,
                        sink,
                    )
                    .await;
                }
                HttpResponseFailureAction::Deny => HttpResponseDecision::Deny,
                HttpResponseFailureAction::Error => return Err(HttpResponseGateError::Hook(error)),
            },
            decision => decision,
        };
        let mut effective_provenance = ForwardingResponseProvenance::Upstream(source_attempt);
        match decision {
            HttpResponseDecision::Error(_) => unreachable!("hook errors resolved above"),
            HttpResponseDecision::Deny => {
                return Ok(complete_denied(source_attempt, &mut observation));
            }
            HttpResponseDecision::Continue(HttpResponseContent::Retain) => {
                if let Some(encoded) = original.take() {
                    head = original_head;
                    canonical = encoded;
                    revision = 0;
                }
            }
            HttpResponseDecision::Continue(HttpResponseContent::Replace(replacement)) => {
                if (ResponseReplacementValidation {
                    revision,
                    max_bytes: self.binding.limits.replacement_bytes,
                    body_forbidden: eligibility.body_forbidden,
                    integrity_forbidden: integrity_bound && !self.binding.allow_integrity_mutation,
                })
                .validate(replacement.basis_revision, replacement.bytes.len())
                .is_err()
                {
                    match self.binding.on_failure {
                        HttpResponseFailureAction::Continue => {
                            return resolve_complete_failure(
                                HttpResponseFailureAction::Continue,
                                HttpResponseGateError::InvalidDecision,
                                original_head,
                                original.take().unwrap_or(canonical),
                                trailers,
                                source,
                                cancellation,
                                source_attempt,
                                fence,
                                &mut observation,
                                sink,
                            )
                            .await;
                        }
                        HttpResponseFailureAction::Deny => {
                            return Ok(complete_denied(source_attempt, &mut observation));
                        }
                        HttpResponseFailureAction::Error => {
                            return Err(HttpResponseGateError::InvalidDecision);
                        }
                    }
                }
                // The validated replacement is already owned. Transfer it rather than
                // allocating another whole-body copy. Capacity fallback must never
                // resurrect the original sensitive response.
                drop(original.take());
                drop(canonical);
                canonical = ChargedBytes::from_processing(
                    replacement.bytes,
                    Arc::clone(&self.admission.bytes),
                );
                revision = revision
                    .checked_add(1)
                    .ok_or(HttpResponseGateError::InvalidDecision)?;
                head = repair_head(&head, canonical.len(), false, !trailers.is_empty())?;
            }
            HttpResponseDecision::Synthesize(synthesis) => {
                let selected = validate_synthesis(
                    synthesis,
                    downstream_version,
                    eligibility.head_request,
                    &self.binding,
                    Arc::clone(&self.admission.bytes),
                );
                match selected {
                    Ok(selected) => {
                        head = selected.head;
                        canonical = selected.body;
                        trailers = selected.trailers;
                        trailer_charge = selected.trailer_charge;
                        connection = Some(selected.connection);
                        revision = revision
                            .checked_add(1)
                            .ok_or(HttpResponseGateError::InvalidDecision)?;
                        effective_provenance = ForwardingResponseProvenance::Local;
                    }
                    Err(
                        error @ (HttpResponseGateError::AtCapacity
                        | HttpResponseGateError::QuotaSubjectAtCapacity),
                    ) => return Err(error),
                    Err(error) => match self.failure_action(error) {
                        HttpResponseFailureAction::Continue => {
                            return resolve_complete_failure(
                                HttpResponseFailureAction::Continue,
                                error,
                                original_head,
                                original.take().unwrap_or(canonical),
                                trailers,
                                source,
                                cancellation,
                                source_attempt,
                                fence,
                                &mut observation,
                                sink,
                            )
                            .await;
                        }
                        HttpResponseFailureAction::Deny => {
                            return Ok(complete_denied(source_attempt, &mut observation));
                        }
                        HttpResponseFailureAction::Error => return Err(error),
                    },
                }
            }
        }
        let result = publish_selected(
            head,
            canonical,
            trailers,
            source_attempt,
            revision,
            effective_provenance,
            self.binding.on_capacity,
            connection,
            fence,
            cancellation,
            source.as_mut(),
            &mut observation,
            sink,
        )
        .await;
        drop(trailer_charge);
        result
    }
}

struct ChargedBytes {
    processing: Option<crate::ProcessingPayload>,
    bytes: Zeroizing<Vec<u8>>,
    charge: Option<PayloadCharge>,
    admission: Arc<PayloadBudget>,
}

impl ChargedBytes {
    fn from_processing(payload: crate::ProcessingPayload, admission: Arc<PayloadBudget>) -> Self {
        Self {
            processing: Some(payload),
            bytes: Zeroizing::new(Vec::new()),
            charge: None,
            admission,
        }
    }
    fn empty(admission: Arc<PayloadBudget>) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::new()),
            processing: None,
            charge: None,
            admission,
        }
    }
    fn copy_from(
        bytes: &[u8],
        admission: Arc<PayloadBudget>,
    ) -> Result<Self, HttpResponseGateError> {
        let mut copy = Self::empty(admission);
        copy.extend(bytes)?;
        Ok(copy)
    }

    fn extend(&mut self, bytes: &[u8]) -> Result<(), HttpResponseGateError> {
        let required = self
            .bytes
            .len()
            .checked_add(bytes.len())
            .ok_or(HttpResponseGateError::Oversize)?;
        if required <= self.bytes.capacity() {
            self.bytes.extend_from_slice(bytes);
            return Ok(());
        }
        // Geometric growth bounds total prefix copying while charging coexistence.
        let target = self
            .bytes
            .capacity()
            .saturating_mul(2)
            .max(required)
            .min(self.admission.maximum_bytes())
            .max(required);
        // Spare growth capacity is optional: retry the exact live requirement
        // once if charging the geometric target would exhaust the shared pool.
        let (mut charge, target) = match self.admission.charge(target) {
            Ok(charge) => (charge, target),
            Err(_) if required < target => (
                self.admission
                    .charge(required)
                    .map_err(|_| HttpResponseGateError::AtCapacity)?,
                required,
            ),
            Err(_) => return Err(HttpResponseGateError::AtCapacity),
        };
        let mut allocation = Zeroizing::new(Vec::new());
        allocation
            .try_reserve_exact(target)
            .map_err(|_| HttpResponseGateError::AtCapacity)?;
        if allocation.capacity() > target {
            charge.merge(
                self.admission
                    .charge(allocation.capacity() - target)
                    .map_err(|_| HttpResponseGateError::AtCapacity)?,
            );
        }
        allocation.extend_from_slice(&self.bytes);
        allocation.extend_from_slice(bytes);
        self.bytes = allocation;
        self.charge = Some(charge);
        Ok(())
    }
    fn len(&self) -> usize {
        self.as_slice().len()
    }
    fn as_slice(&self) -> &[u8] {
        self.processing
            .as_ref()
            .map_or(&self.bytes, |payload| &**payload)
    }
}

enum SourcePoll {
    Chunk(Option<HttpResponseSourceChunk>),
    Trailers(Vec<HeaderField>),
}

enum HookOutcome {
    Decision(HttpResponseDecision),
    Cancelled,
    Deadline,
}

#[derive(Clone, Copy)]
enum ControlledSourceError {
    Cancelled,
    Deadline,
    Source(HttpResponseSourceError),
}

async fn poll_with_control(
    source: &mut dyn HttpResponseSource,
    clock: &Arc<dyn Clock>,
    deadline: u64,
    cancellation: &dyn AccessCancellation,
    chunk: bool,
) -> Result<SourcePoll, ControlledSourceError> {
    let operation = poll_fn(|context| {
        if chunk {
            source
                .poll_chunk(context)
                .map(|result| result.map(SourcePoll::Chunk))
        } else {
            source
                .poll_trailers(context)
                .map(|result| result.map(SourcePoll::Trailers))
        }
    });
    tokio::pin!(operation);
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(ControlledSourceError::Cancelled),
        () = clock.sleep_until(deadline) => Err(ControlledSourceError::Deadline),
        result = &mut operation => result.map_err(ControlledSourceError::Source),
    }
}

const fn controlled_gate_error(error: ControlledSourceError) -> HttpResponseGateError {
    match error {
        ControlledSourceError::Cancelled => HttpResponseGateError::Cancelled,
        ControlledSourceError::Deadline => HttpResponseGateError::DeadlineExceeded,
        ControlledSourceError::Source(_) => HttpResponseGateError::Source,
    }
}

fn publication_capacity_error(cause: crate::BodyStorageChargeError) -> HttpResponseGateError {
    match cause {
        crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded => {
            HttpResponseGateError::QuotaSubjectAtCapacity
        }
        _ => HttpResponseGateError::AtCapacity,
    }
}

fn map_decode_error(error: EntityDecodeError) -> HttpResponseGateError {
    match error {
        EntityDecodeError::Cancelled => HttpResponseGateError::Cancelled,
        EntityDecodeError::DeadlineExceeded => HttpResponseGateError::DeadlineExceeded,
        EntityDecodeError::DecodedTooLarge => HttpResponseGateError::Oversize,
        EntityDecodeError::Workspace(RuntimeError::BodyStorageCharge(cause)) => {
            publication_capacity_error(cause)
        }
        EntityDecodeError::Workspace(_) => HttpResponseGateError::AtCapacity,
        error => HttpResponseGateError::Decode(error),
    }
}

#[allow(clippy::too_many_arguments)]
fn original_replay(
    head: HttpResponseHead,
    prefix: ChargedBytes,
    pending_chunk: Option<HttpResponseSourceChunk>,
    pending_body_error: Option<HttpResponseSourceError>,
    body_eof: bool,
    pending_trailers: Option<Result<Vec<HeaderField>, HttpResponseSourceError>>,
    source: Box<dyn HttpResponseSource>,
    cancellation: Arc<dyn AccessCancellation>,
) -> HttpResponseOriginal {
    HttpResponseOriginal {
        head,
        prefix: Some(prefix),
        pending_chunk,
        pending_body_error,
        body_eof,
        pending_trailers,
        trailers_done: false,
        source,
        source_attempt: None,
        cancellation,
        terminal: false,
        delivery_resolved: Arc::new(AtomicBool::new(false)),
    }
}

#[allow(clippy::too_many_arguments)]
async fn resolve_incomplete_failure(
    action: HttpResponseFailureAction,
    error: HttpResponseGateError,
    mut response: HttpResponseOriginal,
    source_attempt: SourceAttemptId,
    revision: u64,
    fence: Option<SharedPublicationFence>,
    observation: &mut Option<&mut dyn HttpResponseObservation>,
    sink: &mut dyn HttpResponseSink,
) -> Result<HttpResponseGateReport, HttpResponseGateError> {
    response.source_attempt = Some(source_attempt);
    match action {
        HttpResponseFailureAction::Continue => {
            publish_original(response, source_attempt, revision, fence, observation, sink).await
        }
        HttpResponseFailureAction::Deny => Ok(complete_denied(source_attempt, observation)),
        HttpResponseFailureAction::Error => Err(error),
    }
}

fn complete_denied(
    source_attempt: SourceAttemptId,
    observation: &mut Option<&mut dyn HttpResponseObservation>,
) -> HttpResponseGateReport {
    // The upstream unit was not published; the listener selects a local
    // denial response whose delivery terminal follows.
    note_void(observation, |observer| {
        observer.view_complete(HttpResponseViewCompletion {
            source_attempt,
            outcome: HttpResponseViewOutcome::NotPublished,
            integrity: ObservationIntegrity::Complete,
            provenance: ForwardingResponseProvenance::Local,
        });
    });
    HttpResponseGateReport::Denied
}

#[allow(clippy::too_many_arguments)]
async fn resolve_complete_failure(
    action: HttpResponseFailureAction,
    error: HttpResponseGateError,
    head: HttpResponseHead,
    content: ChargedBytes,
    trailers: Vec<HeaderField>,
    source: Box<dyn HttpResponseSource>,
    cancellation: Arc<dyn AccessCancellation>,
    source_attempt: SourceAttemptId,
    fence: Option<SharedPublicationFence>,
    observation: &mut Option<&mut dyn HttpResponseObservation>,
    sink: &mut dyn HttpResponseSink,
) -> Result<HttpResponseGateReport, HttpResponseGateError> {
    resolve_incomplete_failure(
        action,
        error,
        original_replay(
            head,
            content,
            None,
            None,
            true,
            Some(Ok(trailers)),
            source,
            cancellation,
        ),
        source_attempt,
        0,
        fence,
        observation,
        sink,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn publish_original(
    response: HttpResponseOriginal,
    source_attempt: SourceAttemptId,
    revision: u64,
    fence: Option<SharedPublicationFence>,
    observation: &mut Option<&mut dyn HttpResponseObservation>,
    sink: &mut dyn HttpResponseSink,
) -> Result<HttpResponseGateReport, HttpResponseGateError> {
    if response.is_cancelled() {
        return Err(HttpResponseGateError::Cancelled);
    }
    let queued_admission = Arc::clone(
        &response
            .prefix
            .as_ref()
            .expect("original replay always owns a prefix admission")
            .admission,
    );
    let publication_fence = fence.clone();
    let publication = HttpResponsePublication {
        first_byte: DownstreamFirstByte::new(Arc::new(move || {
            if let Some(fence) = publication_fence.as_ref() {
                fence.cross();
            }
        })),
        queued_admission,
        capacity_fallback: true,
    };
    let delivery_resolved = Arc::clone(&response.delivery_resolved);
    let cancellation = Arc::clone(&response.cancellation);
    let (result, owner_cancelled) = tokio::select! {
        biased;
        () = cancellation.cancelled() => (Err(HttpResponseDeliveryError::Cancelled), true),
        result = sink.publish_original(&publication, response) => (result, false),
    };
    let started = publication.has_started();
    // The sink selected the original once it published its head or resolved
    // its delivery. A sink that rejected the original before either leaves
    // the exchange terminal to the local response the listener selects
    // instead, exactly as a denial does.
    let selected = started || delivery_resolved.load(Ordering::Acquire);
    note_void(observation, |observer| {
        observer.view_complete(HttpResponseViewCompletion {
            source_attempt,
            outcome: if started {
                HttpResponseViewOutcome::Published
            } else {
                HttpResponseViewOutcome::NotPublished
            },
            // A partial original was deliberately streamed without a complete
            // effective-content observation.
            integrity: ObservationIntegrity::Gap,
            provenance: if selected {
                ForwardingResponseProvenance::Upstream(source_attempt)
            } else {
                ForwardingResponseProvenance::Local
            },
        });
    });
    let delivery = match result {
        Ok(()) if started => ForwardingDeliveryOutcome::Delivered,
        Ok(()) => return Err(HttpResponseGateError::InvalidPublication),
        Err(HttpResponseDeliveryError::Capacity(cause)) if !started => {
            return Err(publication_capacity_error(cause));
        }
        Err(_) if !selected => {
            return Err(if owner_cancelled {
                HttpResponseGateError::Cancelled
            } else {
                HttpResponseGateError::Delivery
            });
        }
        Err(HttpResponseDeliveryError::Capacity(_) | HttpResponseDeliveryError::Failed) => {
            ForwardingDeliveryOutcome::DeliveryFailed
        }
        Err(HttpResponseDeliveryError::Cancelled) => ForwardingDeliveryOutcome::DownstreamCancelled,
    };
    note_void(observation, |observer| {
        observer.delivery_complete(ForwardingDeliveryCompletion::selected(
            delivery,
            ForwardingResponseProvenance::Upstream(source_attempt),
        ));
    });
    if delivery == ForwardingDeliveryOutcome::Delivered {
        Ok(HttpResponseGateReport::Published { revision })
    } else if owner_cancelled {
        Err(HttpResponseGateError::Cancelled)
    } else {
        Err(HttpResponseGateError::Delivery)
    }
}

#[allow(clippy::too_many_arguments)]
async fn publish_selected(
    head: HttpResponseHead,
    content: ChargedBytes,
    trailers: Vec<HeaderField>,
    source_attempt: SourceAttemptId,
    revision: u64,
    provenance: ForwardingResponseProvenance,
    on_capacity: crate::CapacityAction,
    connection: Option<crate::HttpUnitConnectionDisposition>,
    fence: Option<SharedPublicationFence>,
    cancellation: Arc<dyn AccessCancellation>,
    source: &mut dyn HttpResponseSource,
    observation: &mut Option<&mut dyn HttpResponseObservation>,
    sink: &mut dyn HttpResponseSink,
) -> Result<HttpResponseGateReport, HttpResponseGateError> {
    let output = HttpResponseOutput {
        head: &head,
        content: content.as_slice(),
        trailers: &trailers,
        connection,
    };
    let effective_delivery = match observation {
        Some(observer) => {
            let content = (observer.effective_mode() == HttpResponseEffectiveMode::Content)
                .then_some(output.content);
            observer.try_effective(HttpResponseEffectiveUnit {
                output,
                content,
                source_attempt,
                revision,
                provenance,
            })
        }
        None => ObservationDelivery::Accepted,
    };
    let publication_fence = fence.clone();
    let publication = HttpResponsePublication {
        first_byte: DownstreamFirstByte::new(Arc::new(move || {
            if let Some(fence) = publication_fence.as_ref() {
                fence.cross();
            }
        })),
        queued_admission: Arc::clone(&content.admission),
        capacity_fallback: on_capacity == crate::CapacityAction::Continue,
    };
    let (result, owner_cancelled) = tokio::select! {
        biased;
        () = cancellation.cancelled() => (Err(HttpResponseDeliveryError::Cancelled), true),
        result = sink.publish(&publication, output) => (result, false),
    };
    let started = publication.has_started();
    note_void(observation, |observer| {
        observer.view_complete(HttpResponseViewCompletion {
            source_attempt,
            outcome: if started {
                HttpResponseViewOutcome::Published
            } else {
                HttpResponseViewOutcome::NotPublished
            },
            integrity: if effective_delivery == ObservationDelivery::Accepted {
                ObservationIntegrity::Complete
            } else {
                ObservationIntegrity::Gap
            },
            provenance,
        });
    });
    let delivery = match result {
        Ok(()) if started => ForwardingDeliveryOutcome::Delivered,
        Ok(()) => return Err(HttpResponseGateError::InvalidPublication),
        Err(HttpResponseDeliveryError::Capacity(cause)) if !started => {
            return Err(publication_capacity_error(cause));
        }
        Err(HttpResponseDeliveryError::Capacity(_) | HttpResponseDeliveryError::Failed) => {
            ForwardingDeliveryOutcome::DeliveryFailed
        }
        Err(HttpResponseDeliveryError::Cancelled) => ForwardingDeliveryOutcome::DownstreamCancelled,
    };
    note_void(observation, |observer| {
        observer.delivery_complete(ForwardingDeliveryCompletion::selected(delivery, provenance));
    });
    source.delivery_complete(ForwardingDeliveryCompletion::selected(delivery, provenance));
    if delivery == ForwardingDeliveryOutcome::Delivered {
        Ok(HttpResponseGateReport::Published { revision })
    } else if owner_cancelled {
        Err(HttpResponseGateError::Cancelled)
    } else {
        Err(HttpResponseGateError::Delivery)
    }
}

struct ValidatedSynthesis {
    head: HttpResponseHead,
    body: ChargedBytes,
    trailers: Vec<HeaderField>,
    trailer_charge: Option<PayloadCharge>,
    connection: crate::HttpUnitConnectionDisposition,
}

fn validate_synthesis(
    synthesis: HttpResponseSynthesis,
    version: HttpVersion,
    head_request: bool,
    binding: &HttpResponseBinding,
    admission: Arc<PayloadBudget>,
) -> Result<ValidatedSynthesis, HttpResponseGateError> {
    // Only the downstream method and the selected status constrain the
    // synthesized entity; the upstream status it replaces does not.
    let synthesis_body_is_forbidden = head_request || body_forbidden(synthesis.status);
    // A response that ends at its head cannot carry trailers, and HTTP/1.0
    // framing has no trailer section at all.
    let trailers_are_forbidden = synthesis_body_is_forbidden || version == HttpVersion::Http10;
    if !(200..=599).contains(&synthesis.status)
        || synthesis.body.len() > binding.limits.replacement_bytes
        || (synthesis_body_is_forbidden && !synthesis.body.is_empty())
        || (trailers_are_forbidden && !synthesis.trailers.is_empty())
        || !valid_headers(&synthesis.headers)
        || !valid_trailers(
            &synthesis.trailers,
            binding.limits.trailer_count,
            binding.limits.trailer_bytes,
        )
        || synthesis.headers.iter().any(|field| {
            matches!(
                field.name().as_str(),
                "content-encoding"
                    | "transfer-encoding"
                    | "content-length"
                    | "trailer"
                    | "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "upgrade"
            )
        })
    {
        return Err(HttpResponseGateError::InvalidDecision);
    }
    if version == HttpVersion::Http2
        && synthesis.connection == crate::HttpUnitConnectionDisposition::Close
    {
        return Err(HttpResponseGateError::InvalidDecision);
    }
    let mut head = HttpResponseHead {
        version,
        status: synthesis.status,
        headers: synthesis.headers,
    };
    let trailer_charge = match charge_trailers(&synthesis.trailers, &admission) {
        Ok(charge) => charge,
        Err(HttpResponseGateError::AtCapacity)
            if binding.on_capacity == crate::CapacityAction::Continue =>
        {
            None
        }
        Err(error) => return Err(error),
    };
    let body = ChargedBytes::from_processing(synthesis.body, admission);
    head = repair_head(
        &head,
        body.len(),
        synthesis_body_is_forbidden,
        !synthesis.trailers.is_empty(),
    )?;
    match (version, synthesis.connection) {
        (HttpVersion::Http10, crate::HttpUnitConnectionDisposition::KeepAlive) => {
            head.headers.push(HeaderField::new(
                HeaderName::new("connection".to_owned())
                    .map_err(|_| HttpResponseGateError::InvalidDecision)?,
                HeaderValue::new(b"keep-alive".to_vec())
                    .map_err(|_| HttpResponseGateError::InvalidDecision)?,
            ));
        }
        (
            HttpVersion::Http10 | HttpVersion::Http11,
            crate::HttpUnitConnectionDisposition::Close,
        ) => {
            head.headers.push(HeaderField::new(
                HeaderName::new("connection".to_owned())
                    .map_err(|_| HttpResponseGateError::InvalidDecision)?,
                HeaderValue::new(b"close".to_vec())
                    .map_err(|_| HttpResponseGateError::InvalidDecision)?,
            ));
        }
        (
            HttpVersion::Http11 | HttpVersion::Http2,
            crate::HttpUnitConnectionDisposition::KeepAlive,
        ) => {}
        (HttpVersion::Http2, crate::HttpUnitConnectionDisposition::Close) => {
            unreachable!("HTTP/2 close disposition was rejected above")
        }
    }
    head.headers
        .sort_by(|left, right| left.name().cmp(right.name()));
    // Runtime-added framing and connection fields count against the same
    // checked head bounds as the candidate.
    if !valid_headers(&head.headers) {
        return Err(HttpResponseGateError::InvalidDecision);
    }
    Ok(ValidatedSynthesis {
        head,
        body,
        trailers: synthesis.trailers,
        trailer_charge,
        connection: synthesis.connection,
    })
}

fn repair_head(
    head: &HttpResponseHead,
    content_length: usize,
    body_is_forbidden: bool,
    has_trailers: bool,
) -> Result<HttpResponseHead, HttpResponseGateError> {
    let mut headers = head
        .headers
        .iter()
        .filter(|field| !REPLACED_REPRESENTATION_HEADERS.contains(&field.name().as_str()))
        .cloned()
        .collect::<Vec<_>>();
    if (!body_is_forbidden || head.status == 205)
        && (head.version == HttpVersion::Http2 || !has_trailers)
    {
        headers.push(HeaderField::new(
            HeaderName::new("content-length".to_owned())
                .map_err(|_| HttpResponseGateError::InvalidDecision)?,
            HeaderValue::new(content_length.to_string().into_bytes())
                .map_err(|_| HttpResponseGateError::InvalidDecision)?,
        ));
    }
    headers.sort_by(|left, right| left.name().cmp(right.name()));
    Ok(HttpResponseHead {
        version: head.version,
        status: head.status,
        headers,
    })
}

fn body_forbidden(status: u16) -> bool {
    (100..200).contains(&status) || matches!(status, 204 | 205 | 304)
}

fn has_integrity_headers(headers: &[HeaderField]) -> bool {
    headers
        .iter()
        .any(|field| INTEGRITY_HEADERS.contains(&field.name().as_str()))
}

fn media_type_base(headers: &[HeaderField]) -> Result<Option<&[u8]>, HttpResponseEligibilityError> {
    let mut values = headers
        .iter()
        .filter(|field| field.name().as_str() == "content-type");
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let value = value.value().as_bytes();
    if values.next().is_some() {
        return Err(HttpResponseEligibilityError::AmbiguousContentType);
    }
    if value.contains(&b',') {
        return Err(HttpResponseEligibilityError::AmbiguousContentType);
    }
    Ok(Some(
        value
            .split(|byte| *byte == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii(),
    ))
}

fn content_length(headers: &[HeaderField]) -> Result<Option<usize>, HttpResponseEligibilityError> {
    let mut parsed = None;
    for field in headers
        .iter()
        .filter(|field| field.name().as_str() == "content-length")
    {
        for value in field.value().as_bytes().split(|byte| *byte == b',') {
            let text = std::str::from_utf8(value.trim_ascii())
                .map_err(|_| HttpResponseEligibilityError::InvalidContentLength)?;
            let length = text
                .parse::<usize>()
                .map_err(|_| HttpResponseEligibilityError::InvalidContentLength)?;
            if parsed.is_some_and(|prior| prior != length) {
                return Err(HttpResponseEligibilityError::InvalidContentLength);
            }
            parsed = Some(length);
        }
    }
    Ok(parsed)
}

fn valid_headers(headers: &[HeaderField]) -> bool {
    headers.len() <= 4_096
        && headers
            .iter()
            .try_fold(0usize, |total, field| {
                total
                    .checked_add(field.name().as_str().len())?
                    .checked_add(field.value().as_bytes().len())
            })
            .is_some_and(|bytes| bytes <= 1024 * 1024)
}

fn valid_trailers(trailers: &[HeaderField], count: usize, bytes: usize) -> bool {
    !trailers_exceed_limits(trailers, count, bytes)
        && trailers.iter().all(|field| {
            !matches!(
                field.name().as_str(),
                "content-length"
                    | "transfer-encoding"
                    | "trailer"
                    | "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "upgrade"
                    | "host"
            )
        })
}

fn trailers_exceed_limits(trailers: &[HeaderField], count: usize, bytes: usize) -> bool {
    trailers.len() > count || trailer_bytes(trailers).is_none_or(|total| total > bytes)
}

fn trailer_bytes(trailers: &[HeaderField]) -> Option<usize> {
    trailers.iter().try_fold(0usize, |total, field| {
        total
            .checked_add(field.name().as_str().len())?
            .checked_add(field.value().as_bytes().len())
    })
}

fn charge_trailers(
    trailers: &[HeaderField],
    admission: &Arc<PayloadBudget>,
) -> Result<Option<PayloadCharge>, HttpResponseGateError> {
    let bytes = trailer_bytes(trailers).ok_or(HttpResponseGateError::Oversize)?;
    (bytes != 0)
        .then(|| admission.charge(bytes))
        .transpose()
        .map_err(|_| HttpResponseGateError::AtCapacity)
}

fn note_source(
    observation: &mut Option<&mut dyn HttpResponseObservation>,
    operation: impl FnOnce(&mut dyn HttpResponseObservation) -> ObservationDelivery,
) -> ObservationDelivery {
    match observation {
        Some(observer) => operation(&mut **observer),
        None => ObservationDelivery::Accepted,
    }
}

fn note_void(
    observation: &mut Option<&mut dyn HttpResponseObservation>,
    operation: impl FnOnce(&mut dyn HttpResponseObservation),
) {
    if let Some(observer) = observation {
        operation(&mut **observer);
    }
}

fn complete_source(
    observation: &mut Option<&mut dyn HttpResponseObservation>,
    source_attempt: SourceAttemptId,
    outcome: crate::ForwardingSourceOutcome,
    integrity: ObservationIntegrity,
) {
    note_void(observation, |observer| {
        observer.source_complete(HttpResponseSourceCompletion {
            source_attempt,
            outcome,
            integrity,
        });
    });
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::future::pending;
    use std::sync::Mutex;

    use super::*;
    use crate::PublicationFenceOutcome;
    use crate::entity_decoding::tests::{gzip, zlib};

    struct TestClock;

    impl Clock for TestClock {
        fn monotonic_millis(&self) -> u64 {
            10
        }
        fn unix_millis(&self) -> u64 {
            0
        }
        fn sleep_until(&self, _deadline_millis: u64) -> BoxFuture<'static, ()> {
            Box::pin(pending())
        }
    }

    struct Source {
        chunks: VecDeque<Vec<u8>>,
        trailers: Option<Vec<HeaderField>>,
    }

    impl HttpResponseSource for Source {
        fn poll_chunk(
            &mut self,
            _context: &mut Context<'_>,
        ) -> Poll<Result<Option<HttpResponseSourceChunk>, HttpResponseSourceError>> {
            Poll::Ready(Ok(self
                .chunks
                .pop_front()
                .map(HttpResponseSourceChunk::new)))
        }

        fn poll_trailers(
            &mut self,
            _context: &mut Context<'_>,
        ) -> Poll<Result<Vec<HeaderField>, HttpResponseSourceError>> {
            Poll::Ready(Ok(self.trailers.take().unwrap_or_default()))
        }
    }

    #[test]
    fn finite_assembly_grows_geometrically_and_releases_all_capacity() {
        let budget = PayloadBudget::new(1024 * 1024).unwrap();
        let mut bytes = ChargedBytes::empty(budget.clone());
        let mut growths = 0;
        for _ in 0..8192 {
            let previous = bytes.bytes.capacity();
            bytes.extend(b"abcd").unwrap();
            growths += usize::from(previous != bytes.bytes.capacity());
        }
        assert!(growths <= 14, "geometric growth count {growths}");
        assert_eq!(bytes.len(), 32768);
        assert_eq!(budget.used_bytes(), bytes.bytes.capacity());
        drop(bytes);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn geometric_growth_retries_exact_required_under_shared_contention() {
        let budget = PayloadBudget::new(100).unwrap();
        let held = budget.charge(25).unwrap();
        let mut bytes = ChargedBytes::copy_from(&[b'A'; 32], budget.clone()).unwrap();
        assert_eq!(budget.used_bytes(), 57);

        // The old 32-byte allocation and a doubled 64-byte candidate cannot
        // coexist with the other operation's 25 bytes; a 33-byte candidate can.
        bytes.extend(b"B").unwrap();
        assert_eq!(bytes.len(), 33);
        assert_eq!(bytes.bytes.capacity(), 33);
        assert_eq!(&bytes.as_slice()[..32], &[b'A'; 32]);
        assert_eq!(bytes.as_slice()[32], b'B');
        assert_eq!(budget.used_bytes(), 58);

        // Neither candidate fits now; failed attempts must leave the admitted
        // representation and the unrelated operation's charge intact.
        assert_eq!(
            bytes.extend(&[b'C'; 10]),
            Err(HttpResponseGateError::AtCapacity)
        );
        assert_eq!(bytes.len(), 33);
        assert_eq!(bytes.bytes.capacity(), 33);
        assert_eq!(budget.used_bytes(), 58);
        drop(bytes);
        assert_eq!(budget.used_bytes(), 25);
        drop(held);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn failed_geometric_growth_preserves_the_previous_allocation() {
        let budget = PayloadBudget::new(16).unwrap();
        let mut bytes = ChargedBytes::copy_from(b"accepted", budget.clone()).unwrap();
        assert_eq!(bytes.extend(b"!"), Err(HttpResponseGateError::AtCapacity));
        assert_eq!(bytes.as_slice(), b"accepted");
        assert_eq!(budget.used_bytes(), 8);
        drop(bytes);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[tokio::test]
    async fn prepublication_capacity_preserves_global_and_quota_causes() {
        for (cause, expected) in [
            (
                crate::BodyStorageChargeError::GlobalCapacityExceeded,
                HttpResponseGateError::AtCapacity,
            ),
            (
                crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded,
                HttpResponseGateError::QuotaSubjectAtCapacity,
            ),
        ] {
            let gate = gate(Script::Retain, binding(64, 64));
            let mut sink = Sink {
                failure: Some(HttpResponseDeliveryError::Capacity(cause)),
                ..Sink::default()
            };
            let result = execute(
                &gate,
                head(200, Vec::new()),
                vec![b"body".to_vec()],
                &mut sink,
                None,
            )
            .await;
            assert_eq!(result, Err(expected));
        }
    }

    #[tokio::test]
    async fn prepublication_capacity_respects_failure_action() {
        for action in [
            HttpResponseFailureAction::Continue,
            HttpResponseFailureAction::Deny,
            HttpResponseFailureAction::Error,
        ] {
            let mut policy = binding(64, 64);
            policy.on_capacity = crate::CapacityAction::Continue;
            policy.on_failure = action;
            let gate = gate(
                Script::PublicationCapacity(
                    crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded,
                ),
                policy,
            );
            let mut sink = Sink {
                start: true,
                ..Sink::default()
            };
            let result = execute(
                &gate,
                head(200, Vec::new()),
                vec![b"original".to_vec()],
                &mut sink,
                None,
            )
            .await;
            match action {
                HttpResponseFailureAction::Continue => {
                    assert_eq!(
                        result,
                        Ok(HttpResponseGateReport::Published { revision: 0 })
                    );
                    assert_eq!(sink.body, b"original");
                }
                HttpResponseFailureAction::Deny => {
                    assert_eq!(result, Ok(HttpResponseGateReport::Denied));
                    assert_eq!(sink.body, [] as [u8; 0]);
                }
                HttpResponseFailureAction::Error => {
                    assert_eq!(result, Err(HttpResponseGateError::QuotaSubjectAtCapacity));
                    assert_eq!(sink.body, [] as [u8; 0]);
                }
            }
        }
    }

    enum Script {
        PublicationCapacity(crate::BodyStorageChargeError),
        Retain,
        Deny,
        Replace(Vec<u8>),
        Synthesize(HttpResponseSynthesis),
    }

    struct Hook(Mutex<Option<Script>>);

    impl HttpResponseHook for Hook {
        fn process<'a>(
            &'a self,
            _control: HttpResponseControl<'a>,
            unit: HttpResponseUnit<'a>,
        ) -> BoxFuture<'a, HttpResponseDecision> {
            let script = self.0.lock().unwrap().take().unwrap();
            Box::pin(async move {
                match script {
                    Script::PublicationCapacity(cause) => HttpResponseDecision::Error(
                        HttpResponseHookFailure::PublicationCapacity(cause),
                    ),
                    Script::Retain => HttpResponseDecision::Continue(HttpResponseContent::Retain),
                    Script::Deny => HttpResponseDecision::Deny,
                    Script::Replace(bytes) => HttpResponseDecision::Continue(
                        HttpResponseContent::Replace(HttpResponseReplacement::new(
                            unit.revision(),
                            crate::processing_payload::test_payload(bytes),
                        )),
                    ),
                    Script::Synthesize(response) => HttpResponseDecision::Synthesize(response),
                }
            })
        }
    }

    #[derive(Default)]
    struct Sink {
        status: Option<u16>,
        headers: Vec<HeaderField>,
        body: Vec<u8>,
        trailers: Vec<HeaderField>,
        connection: Option<crate::HttpUnitConnectionDisposition>,
        start: bool,
        failure: Option<HttpResponseDeliveryError>,
    }

    impl HttpResponseSink for Sink {
        fn publish<'a>(
            &'a mut self,
            publication: &'a HttpResponsePublication,
            response: HttpResponseOutput<'a>,
        ) -> BoxFuture<'a, Result<(), HttpResponseDeliveryError>> {
            Box::pin(async move {
                if self.start {
                    publication.first_head_byte();
                }
                self.status = Some(response.head().status());
                self.headers = response.head().headers().to_vec();
                self.body = response.content().to_vec();
                self.trailers = response.trailers().to_vec();
                self.connection = response.connection();
                self.failure.map_or(Ok(()), Err)
            })
        }

        fn publish_original<'a>(
            &'a mut self,
            publication: &'a HttpResponsePublication,
            mut response: HttpResponseOriginal,
        ) -> BoxFuture<'a, Result<(), HttpResponseDeliveryError>> {
            Box::pin(async move {
                // A failing sink rejects the original before taking
                // ownership of its delivery.
                if let Some(failure) = self.failure {
                    return Err(failure);
                }
                if self.start {
                    publication.first_head_byte();
                }
                self.status = Some(response.head().status());
                self.headers = response.head().headers().to_vec();
                while let Some(chunk) = poll_fn(|context| response.poll_chunk(context))
                    .await
                    .map_err(|_| HttpResponseDeliveryError::Failed)?
                {
                    self.body.extend_from_slice(chunk.as_bytes());
                }
                self.trailers = poll_fn(|context| response.poll_trailers(context))
                    .await
                    .map_err(|_| HttpResponseDeliveryError::Failed)?;
                response.delivery_complete(ForwardingDeliveryOutcome::Delivered);
                Ok(())
            })
        }
    }

    struct Fence(Arc<Mutex<Vec<PublicationFenceOutcome>>>);

    impl PublicationFence for Fence {
        fn publication_outcome(self: Box<Self>, outcome: PublicationFenceOutcome) {
            self.0.lock().unwrap().push(outcome);
        }
    }

    struct Observer {
        events: Arc<Mutex<Vec<String>>>,
        provenances: Option<Arc<Mutex<Vec<ForwardingResponseProvenance>>>>,
    }

    impl Observer {
        fn new(events: Arc<Mutex<Vec<String>>>) -> Self {
            Self {
                events,
                provenances: None,
            }
        }

        fn with_provenance(
            events: Arc<Mutex<Vec<String>>>,
            provenances: Arc<Mutex<Vec<ForwardingResponseProvenance>>>,
        ) -> Self {
            Self {
                events,
                provenances: Some(provenances),
            }
        }

        fn note_provenance(&self, provenance: ForwardingResponseProvenance) {
            if let Some(provenances) = self.provenances.as_ref() {
                provenances.lock().unwrap().push(provenance);
            }
        }
    }

    impl HttpResponseObservation for Observer {
        fn try_source_head(
            &mut self,
            _attempt: SourceAttemptId,
            _head: &HttpResponseHead,
        ) -> ObservationDelivery {
            self.events.lock().unwrap().push("source_head".to_owned());
            ObservationDelivery::Accepted
        }
        fn try_source_content(
            &mut self,
            _attempt: SourceAttemptId,
            _bytes: &[u8],
        ) -> ObservationDelivery {
            self.events
                .lock()
                .unwrap()
                .push("source_content".to_owned());
            ObservationDelivery::Accepted
        }
        fn try_source_trailers(
            &mut self,
            _attempt: SourceAttemptId,
            _trailers: &[HeaderField],
        ) -> ObservationDelivery {
            self.events
                .lock()
                .unwrap()
                .push("source_trailers".to_owned());
            ObservationDelivery::Accepted
        }
        fn source_complete(&mut self, _completion: HttpResponseSourceCompletion) {
            self.events
                .lock()
                .unwrap()
                .push("source_complete".to_owned());
        }
        fn effective_mode(&self) -> HttpResponseEffectiveMode {
            HttpResponseEffectiveMode::Content
        }
        fn try_effective(&mut self, unit: HttpResponseEffectiveUnit<'_>) -> ObservationDelivery {
            let content = std::str::from_utf8(unit.content().unwrap()).unwrap();
            self.note_provenance(unit.provenance());
            self.events
                .lock()
                .unwrap()
                .push(format!("effective:{content}"));
            ObservationDelivery::Accepted
        }
        fn view_complete(&mut self, completion: HttpResponseViewCompletion) {
            self.note_provenance(completion.provenance());
            self.events
                .lock()
                .unwrap()
                .push(format!("view:{:?}", completion.outcome()));
        }
        fn delivery_complete(&mut self, completion: ForwardingDeliveryCompletion) {
            self.note_provenance(completion.provenance());
            self.events
                .lock()
                .unwrap()
                .push(format!("delivery:{:?}", completion.outcome()));
        }
    }

    fn field(name: &str, value: &str) -> HeaderField {
        HeaderField::new(
            HeaderName::new(name.to_owned()).unwrap(),
            HeaderValue::new(value.as_bytes().to_vec()).unwrap(),
        )
    }

    fn head(status: u16, headers: Vec<HeaderField>) -> HttpResponseHead {
        HttpResponseHead {
            version: HttpVersion::Http11,
            status,
            headers,
        }
    }

    fn binding(encoded: usize, replacement: usize) -> HttpResponseBinding {
        binding_with_actions(
            encoded,
            replacement,
            HttpResponseFailureAction::Error,
            HttpResponseFailureAction::Error,
        )
    }

    fn binding_with_actions(
        encoded: usize,
        replacement: usize,
        on_failure: HttpResponseFailureAction,
        on_oversize: HttpResponseFailureAction,
    ) -> HttpResponseBinding {
        let limits =
            HttpResponseLimits::new(encoded, encoded, encoded * 2, replacement, 8, 1024, 1_000)
                .unwrap();
        HttpResponseBinding::new(HttpResponseBindingInput {
            on_capacity: crate::CapacityAction::Error,
            representation: BodyRepresentation::CanonicalIdentity,
            limits,
            entity_decoders: None,
            allow_integrity_mutation: false,
            streaming_media_types: vec!["text/event-stream".to_owned()],
            on_failure,
            on_unsupported: HttpResponseFailureAction::Error,
            on_oversize,
        })
        .unwrap()
    }

    fn gate(script: Script, binding: HttpResponseBinding) -> HttpResponseGate {
        let pool_bytes = 16 * 1024 * 1024;
        HttpResponseGate::new(
            Arc::new(Hook(Mutex::new(Some(script)))),
            binding,
            HttpResponseAdmission::new(1, pool_bytes).unwrap(),
        )
    }

    async fn execute(
        gate: &HttpResponseGate,
        head: HttpResponseHead,
        chunks: Vec<Vec<u8>>,
        sink: &mut Sink,
        fence: Option<Box<dyn PublicationFence>>,
    ) -> Result<HttpResponseGateReport, HttpResponseGateError> {
        execute_for_version(gate, head, chunks, sink, fence, HttpVersion::Http11).await
    }

    async fn execute_for_version(
        gate: &HttpResponseGate,
        head: HttpResponseHead,
        chunks: Vec<Vec<u8>>,
        sink: &mut Sink,
        fence: Option<Box<dyn PublicationFence>>,
        downstream_version: HttpVersion,
    ) -> Result<HttpResponseGateReport, HttpResponseGateError> {
        let eligibility = gate.binding.check_eligibility(&head, false).unwrap();
        gate.process(
            eligibility,
            SourceAttemptId::upstream(1).unwrap(),
            downstream_version,
            Box::new(Source {
                chunks: chunks.into(),
                trailers: Some(Vec::new()),
            }),
            Arc::new(TestClock),
            Arc::new(ForwardingCancellation::new()),
            fence,
            None,
            sink,
        )
        .await
    }

    async fn execute_observed(
        gate: &HttpResponseGate,
        head: HttpResponseHead,
        chunks: Vec<Vec<u8>>,
        observer: &mut dyn HttpResponseObservation,
    ) -> Result<HttpResponseGateReport, HttpResponseGateError> {
        let eligibility = gate.binding.check_eligibility(&head, false).unwrap();
        let mut sink = Sink::default();
        gate.process(
            eligibility,
            SourceAttemptId::upstream(1).unwrap(),
            HttpVersion::Http11,
            Box::new(Source {
                chunks: chunks.into(),
                trailers: Some(Vec::new()),
            }),
            Arc::new(TestClock),
            Arc::new(ForwardingCancellation::new()),
            None,
            Some(observer),
            &mut sink,
        )
        .await
    }

    fn assert_one_not_published_view(events: &Mutex<Vec<String>>) {
        let events = events.lock().unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|event| event.as_str() == "view:NotPublished")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn replacement_repairs_representation_before_first_head_byte() {
        let binding = binding(128, 128);
        let gate = gate(Script::Replace(b"safe".to_vec()), binding);
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let report = execute(
            &gate,
            head(
                200,
                vec![
                    field("content-length", "6"),
                    field("etag", "old"),
                    field("content-type", "text/plain"),
                ],
            ),
            vec![b"secret".to_vec()],
            &mut sink,
            Some(Box::new(Fence(Arc::clone(&outcomes)))),
        )
        .await
        .unwrap();
        assert_eq!(report, HttpResponseGateReport::Published { revision: 1 });
        assert_eq!(sink.body, b"safe");
        assert_eq!(
            sink.headers
                .iter()
                .filter(|header| header.name().as_str() == "content-length")
                .map(|header| header.value().as_bytes())
                .collect::<Vec<_>>(),
            [b"4".as_slice()]
        );
        assert!(
            !sink
                .headers
                .iter()
                .any(|header| header.name().as_str() == "etag")
        );
        assert_eq!(
            *outcomes.lock().unwrap(),
            [PublicationFenceOutcome::PublicationStarted]
        );
    }

    #[test]
    fn eligibility_rejects_streaming_and_declared_oversize_before_source_transfer() {
        let binding = binding(8, 8);
        assert!(matches!(
            binding.check_eligibility(
                &head(
                    200,
                    vec![field("content-type", "text/event-stream; charset=utf-8")]
                ),
                false
            ),
            Err(HttpResponseEligibilityError::StreamingMediaType)
        ));
        assert!(matches!(
            binding.check_eligibility(&head(200, vec![field("content-length", "9")]), false),
            Err(HttpResponseEligibilityError::DeclaredOversize)
        ));
    }

    #[test]
    fn partial_entities_follow_unsupported_policy_before_source_transfer() {
        for action in [
            HttpResponseFailureAction::Continue,
            HttpResponseFailureAction::Deny,
            HttpResponseFailureAction::Error,
        ] {
            let mut binding = binding(64, 64);
            binding.on_unsupported = action;
            for head in [
                head(206, Vec::new()),
                head(200, vec![field("content-range", "bytes 0-5/20")]),
            ] {
                let error = binding.check_eligibility(&head, false).err().unwrap();
                assert_eq!(error, HttpResponseEligibilityError::PartialRepresentation);
                assert_eq!(binding.action_for_eligibility(error), action);
                assert!(binding.check_eligibility(&head, true).is_ok());
            }
            for status in [204, 205, 304] {
                assert!(
                    binding
                        .check_eligibility(&head(status, Vec::new()), false)
                        .is_ok()
                );
            }
        }
    }

    #[test]
    fn canonical_source_requires_enabled_decoder_for_content_codings() {
        let mut binding = binding(64, 64);
        let gzip_head = head(200, vec![field("content-encoding", "gzip")]);
        assert!(matches!(
            binding.check_eligibility(&gzip_head, false),
            Err(HttpResponseEligibilityError::RepresentationMismatch)
        ));
        binding.decoders = Some(HttpEntityDecoders::new(&[EntityCoding::Gzip], 64).unwrap());
        assert!(binding.check_eligibility(&gzip_head, false).is_ok());
        assert!(matches!(
            binding.check_eligibility(
                &head(200, vec![field("content-encoding", "deflate")]),
                false
            ),
            Err(HttpResponseEligibilityError::UnsupportedCoding)
        ));
    }

    #[tokio::test]
    async fn incrementally_oversized_response_never_publishes() {
        let binding = binding(4, 4);
        let gate = gate(Script::Retain, binding);
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let error = execute(
            &gate,
            head(200, Vec::new()),
            vec![b"123".to_vec(), b"45".to_vec()],
            &mut sink,
            Some(Box::new(Fence(Arc::clone(&outcomes)))),
        )
        .await
        .unwrap_err();
        assert_eq!(error, HttpResponseGateError::Oversize);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [PublicationFenceOutcome::NotPublished]
        );
        assert_eq!(sink.status, None);
    }

    #[tokio::test]
    async fn original_rejected_before_delivery_ownership_leaves_terminal_to_local_response() {
        let binding = binding_with_actions(
            4,
            4,
            HttpResponseFailureAction::Error,
            HttpResponseFailureAction::Continue,
        );
        let gate = gate(Script::Retain, binding);
        let eligibility = gate
            .binding
            .check_eligibility(&head(200, Vec::new()), false)
            .unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let provenances = Arc::new(Mutex::new(Vec::new()));
        let mut observer = Observer::with_provenance(Arc::clone(&events), Arc::clone(&provenances));
        let mut sink = Sink {
            failure: Some(HttpResponseDeliveryError::Failed),
            ..Sink::default()
        };
        let error = gate
            .process(
                eligibility,
                SourceAttemptId::upstream(1).unwrap(),
                HttpVersion::Http11,
                Box::new(Source {
                    chunks: vec![b"123".to_vec(), b"45".to_vec()].into(),
                    trailers: Some(Vec::new()),
                }),
                Arc::new(TestClock),
                Arc::new(ForwardingCancellation::new()),
                None,
                Some(&mut observer),
                &mut sink,
            )
            .await
            .unwrap_err();
        assert_eq!(error, HttpResponseGateError::Delivery);
        assert_eq!(sink.status, None);
        // The unselected original reports no upstream delivery terminal; the
        // local response the listener selects instead owns the terminal.
        assert_eq!(
            *events.lock().unwrap(),
            [
                "source_head",
                "source_content",
                "source_content",
                "source_complete",
                "view:NotPublished",
            ]
        );
        assert_eq!(
            *provenances.lock().unwrap(),
            [ForwardingResponseProvenance::Local]
        );
    }

    #[test]
    fn declared_oversize_can_select_ordinary_fail_open_before_source_transfer() {
        let binding = binding_with_actions(
            4,
            4,
            HttpResponseFailureAction::Error,
            HttpResponseFailureAction::Continue,
        );
        let Err(error) =
            binding.check_eligibility(&head(200, vec![field("content-length", "5")]), false)
        else {
            panic!("declared oversize must be rejected before source transfer");
        };
        assert_eq!(error, HttpResponseEligibilityError::DeclaredOversize);
        assert_eq!(
            binding.action_for_eligibility(error),
            HttpResponseFailureAction::Continue
        );
    }

    #[tokio::test]
    async fn dynamic_oversize_replays_exact_prefix_current_chunk_remainder_and_trailers() {
        let binding = binding_with_actions(
            4,
            4,
            HttpResponseFailureAction::Error,
            HttpResponseFailureAction::Continue,
        );
        let gate = gate(Script::Retain, binding);
        let eligibility = gate
            .binding
            .check_eligibility(&head(200, Vec::new()), false)
            .unwrap();
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let report = gate
            .process(
                eligibility,
                SourceAttemptId::upstream(1).unwrap(),
                HttpVersion::Http11,
                Box::new(Source {
                    chunks: [b"12".to_vec(), b"345".to_vec(), b"6".to_vec()].into(),
                    trailers: Some(vec![field("x-finish", "yes")]),
                }),
                Arc::new(TestClock),
                Arc::new(ForwardingCancellation::new()),
                None,
                None,
                &mut sink,
            )
            .await
            .unwrap();
        assert_eq!(report, HttpResponseGateReport::Published { revision: 0 });
        assert_eq!(sink.body, b"123456");
        assert_eq!(sink.trailers, [field("x-finish", "yes")]);
    }

    struct StepClock(AtomicUsize);

    impl Clock for StepClock {
        fn monotonic_millis(&self) -> u64 {
            10
        }
        fn unix_millis(&self) -> u64 {
            0
        }
        fn sleep_until(&self, _deadline_millis: u64) -> BoxFuture<'static, ()> {
            let call = self.0.fetch_add(1, Ordering::SeqCst);
            if call >= 3 {
                Box::pin(std::future::ready(()))
            } else {
                Box::pin(pending())
            }
        }
    }

    struct TimeoutHook(AtomicUsize);
    impl HttpResponseHook for TimeoutHook {
        fn decision_timed_out(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn process<'a>(
            &'a self,
            _control: HttpResponseControl<'a>,
            _unit: HttpResponseUnit<'a>,
        ) -> BoxFuture<'a, HttpResponseDecision> {
            Box::pin(pending())
        }
    }

    #[tokio::test]
    async fn hook_timeout_fail_open_publishes_complete_original_representation() {
        let binding = binding_with_actions(
            16,
            16,
            HttpResponseFailureAction::Continue,
            HttpResponseFailureAction::Error,
        );
        let hook = Arc::new(TimeoutHook(AtomicUsize::new(0)));
        let gate = HttpResponseGate::new(
            hook.clone(),
            binding,
            HttpResponseAdmission::new(1, 16 * 1024 * 1024).unwrap(),
        );
        let eligibility = gate
            .binding
            .check_eligibility(
                &head(
                    200,
                    vec![field("content-length", "6"), field("etag", "keep")],
                ),
                false,
            )
            .unwrap();
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let report = gate
            .process(
                eligibility,
                SourceAttemptId::upstream(1).unwrap(),
                HttpVersion::Http11,
                Box::new(Source {
                    chunks: [b"secret".to_vec()].into(),
                    trailers: Some(Vec::new()),
                }),
                Arc::new(StepClock(AtomicUsize::new(0))),
                Arc::new(ForwardingCancellation::new()),
                None,
                None,
                &mut sink,
            )
            .await
            .unwrap();
        assert_eq!(hook.0.load(Ordering::SeqCst), 1);
        assert_eq!(report, HttpResponseGateReport::Published { revision: 0 });
        assert_eq!(sink.body, b"secret");
        assert!(
            sink.headers
                .iter()
                .any(|field| field.name().as_str() == "etag")
        );
    }

    struct FailingSource {
        polls: Arc<AtomicUsize>,
        first: Option<Vec<u8>>,
        failed: bool,
    }

    impl HttpResponseSource for FailingSource {
        fn poll_chunk(
            &mut self,
            _context: &mut Context<'_>,
        ) -> Poll<Result<Option<HttpResponseSourceChunk>, HttpResponseSourceError>> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            if let Some(first) = self.first.take() {
                return Poll::Ready(Ok(Some(HttpResponseSourceChunk::new(first))));
            }
            if !self.failed {
                self.failed = true;
                return Poll::Ready(Err(HttpResponseSourceError::Transport));
            }
            panic!("a consumed source failure must not be polled a second time");
        }

        fn poll_trailers(
            &mut self,
            _context: &mut Context<'_>,
        ) -> Poll<Result<Vec<HeaderField>, HttpResponseSourceError>> {
            panic!("a body failure cannot advance to trailers");
        }
    }

    #[tokio::test]
    async fn partial_source_failure_publishes_prefix_then_same_failure_without_repoll() {
        let binding = binding_with_actions(
            16,
            16,
            HttpResponseFailureAction::Continue,
            HttpResponseFailureAction::Error,
        );
        let gate = gate(Script::Retain, binding);
        let eligibility = gate
            .binding
            .check_eligibility(&head(200, Vec::new()), false)
            .unwrap();
        let polls = Arc::new(AtomicUsize::new(0));
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let error = gate
            .process(
                eligibility,
                SourceAttemptId::upstream(1).unwrap(),
                HttpVersion::Http11,
                Box::new(FailingSource {
                    polls: Arc::clone(&polls),
                    first: Some(b"prefix".to_vec()),
                    failed: false,
                }),
                Arc::new(TestClock),
                Arc::new(ForwardingCancellation::new()),
                None,
                None,
                &mut sink,
            )
            .await
            .unwrap_err();
        assert_eq!(error, HttpResponseGateError::Delivery);
        assert_eq!(sink.body, b"prefix");
        assert_eq!(polls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn bodyless_response_cannot_acquire_replacement_content() {
        let binding = binding(8, 8);
        let gate = gate(Script::Replace(b"no".to_vec()), binding);
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let error = execute(&gate, head(204, Vec::new()), Vec::new(), &mut sink, None)
            .await
            .unwrap_err();
        assert_eq!(error, HttpResponseGateError::InvalidDecision);
        assert_eq!(sink.status, None);
    }

    #[tokio::test]
    async fn head_response_can_be_observed_and_synthesized_but_remains_bodyless() {
        let gate = gate(
            Script::Synthesize(HttpResponseSynthesis::new(
                403,
                vec![field("content-type", "text/plain")],
                crate::processing_payload::test_payload(Vec::new()),
                Vec::new(),
                crate::HttpUnitConnectionDisposition::KeepAlive,
            )),
            binding(16, 16),
        );
        let eligibility = gate
            .binding
            .check_eligibility(&head(200, vec![field("content-length", "42")]), true)
            .unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let provenances = Arc::new(Mutex::new(Vec::new()));
        let mut observer = Observer::with_provenance(Arc::clone(&events), Arc::clone(&provenances));
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let report = gate
            .process(
                eligibility,
                SourceAttemptId::upstream(1).unwrap(),
                HttpVersion::Http11,
                Box::new(Source {
                    chunks: VecDeque::new(),
                    trailers: Some(Vec::new()),
                }),
                Arc::new(TestClock),
                Arc::new(ForwardingCancellation::new()),
                None,
                Some(&mut observer),
                &mut sink,
            )
            .await
            .unwrap();

        assert_eq!(report, HttpResponseGateReport::Published { revision: 1 });
        assert_eq!(sink.status, Some(403));
        assert_eq!(sink.body, [] as [u8; 0]);
        assert!(events.lock().unwrap().contains(&"effective:".to_owned()));
        assert_eq!(
            *provenances.lock().unwrap(),
            [
                ForwardingResponseProvenance::Local,
                ForwardingResponseProvenance::Local,
                ForwardingResponseProvenance::Local,
            ]
        );
    }

    #[tokio::test]
    async fn synthesis_replaces_status_headers_body_and_trailers_before_publication() {
        let synthesis = HttpResponseSynthesis::new(
            403,
            vec![field("content-type", "text/plain")],
            crate::processing_payload::test_payload(b"denied".to_vec()),
            vec![field("x-end", "yes")],
            crate::HttpUnitConnectionDisposition::KeepAlive,
        );
        let binding = binding(32, 32);
        let gate = gate(Script::Synthesize(synthesis), binding);
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let report = execute(
            &gate,
            head(200, vec![field("content-length", "2")]),
            vec![b"ok".to_vec()],
            &mut sink,
            None,
        )
        .await
        .unwrap();
        assert_eq!(report, HttpResponseGateReport::Published { revision: 1 });
        assert_eq!(sink.status, Some(403));
        assert_eq!(sink.body, b"denied");
        assert_eq!(sink.trailers, [field("x-end", "yes")]);
        assert_eq!(
            sink.connection,
            Some(crate::HttpUnitConnectionDisposition::KeepAlive)
        );
    }

    #[tokio::test]
    async fn synthesis_applies_http1_connection_disposition_before_publication() {
        for (version, connection, expected_value) in [
            (
                HttpVersion::Http10,
                crate::HttpUnitConnectionDisposition::KeepAlive,
                "keep-alive",
            ),
            (
                HttpVersion::Http11,
                crate::HttpUnitConnectionDisposition::Close,
                "close",
            ),
        ] {
            let synthesis = HttpResponseSynthesis::new(
                403,
                Vec::new(),
                crate::processing_payload::test_payload(b"denied".to_vec()),
                Vec::new(),
                connection,
            );
            assert_eq!(synthesis.connection(), connection);
            let gate = gate(Script::Synthesize(synthesis), binding(32, 32));
            let mut sink = Sink {
                start: true,
                ..Sink::default()
            };
            let report = execute_for_version(
                &gate,
                head(200, vec![field("content-length", "2")]),
                vec![b"ok".to_vec()],
                &mut sink,
                None,
                version,
            )
            .await
            .unwrap();
            assert_eq!(report, HttpResponseGateReport::Published { revision: 1 });
            assert_eq!(sink.connection, Some(connection));
            assert!(sink.headers.iter().any(|field| {
                field.name().as_str() == "connection"
                    && field.value().as_bytes() == expected_value.as_bytes()
            }));
        }
    }

    #[tokio::test]
    async fn synthesis_rejects_http2_close_and_keeps_http2_headers_connection_neutral() {
        let close = gate(
            Script::Synthesize(HttpResponseSynthesis::new(
                403,
                Vec::new(),
                crate::processing_payload::test_payload(b"denied".to_vec()),
                Vec::new(),
                crate::HttpUnitConnectionDisposition::Close,
            )),
            binding(32, 32),
        );
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let error = execute_for_version(
            &close,
            head(200, vec![field("content-length", "2")]),
            vec![b"ok".to_vec()],
            &mut sink,
            None,
            HttpVersion::Http2,
        )
        .await
        .unwrap_err();
        assert_eq!(error, HttpResponseGateError::InvalidDecision);
        assert_eq!(sink.status, None);

        let keep_alive = gate(
            Script::Synthesize(HttpResponseSynthesis::new(
                403,
                Vec::new(),
                crate::processing_payload::test_payload(b"denied".to_vec()),
                Vec::new(),
                crate::HttpUnitConnectionDisposition::KeepAlive,
            )),
            binding(32, 32),
        );
        let report = execute_for_version(
            &keep_alive,
            head(200, vec![field("content-length", "2")]),
            vec![b"ok".to_vec()],
            &mut sink,
            None,
            HttpVersion::Http2,
        )
        .await
        .unwrap();
        assert_eq!(report, HttpResponseGateReport::Published { revision: 1 });
        assert_eq!(
            sink.connection,
            Some(crate::HttpUnitConnectionDisposition::KeepAlive)
        );
        assert!(!sink.headers.iter().any(|field| matches!(
            field.name().as_str(),
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
        )));
    }

    #[tokio::test]
    async fn synthesis_cannot_add_content_to_a_bodyless_final_status() {
        let gate = gate(
            Script::Synthesize(HttpResponseSynthesis::new(
                204,
                Vec::new(),
                crate::processing_payload::test_payload(b"forbidden".to_vec()),
                Vec::new(),
                crate::HttpUnitConnectionDisposition::KeepAlive,
            )),
            binding(32, 32),
        );
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let error = execute(
            &gate,
            head(200, vec![field("content-length", "2")]),
            vec![b"ok".to_vec()],
            &mut sink,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error, HttpResponseGateError::InvalidDecision);
        assert_eq!(sink.status, None);
    }

    #[tokio::test]
    async fn bodyless_synthesis_cannot_carry_trailers() {
        for (status, version) in [
            (204, HttpVersion::Http11),
            (304, HttpVersion::Http2),
            (200, HttpVersion::Http10),
        ] {
            let gate = gate(
                Script::Synthesize(HttpResponseSynthesis::new(
                    status,
                    Vec::new(),
                    crate::processing_payload::test_payload(Vec::new()),
                    vec![field("x-trace", "abc")],
                    crate::HttpUnitConnectionDisposition::KeepAlive,
                )),
                binding(32, 32),
            );
            let mut sink = Sink {
                start: true,
                ..Sink::default()
            };
            let error = execute_for_version(
                &gate,
                head(200, vec![field("content-length", "2")]),
                vec![b"ok".to_vec()],
                &mut sink,
                None,
                version,
            )
            .await
            .unwrap_err();
            assert_eq!(
                error,
                HttpResponseGateError::InvalidDecision,
                "{status} {version:?}"
            );
            assert_eq!(sink.status, None);
        }
    }

    #[tokio::test]
    async fn bodyless_upstream_status_does_not_forbid_a_synthesized_body() {
        let gate = gate(
            Script::Synthesize(HttpResponseSynthesis::new(
                403,
                Vec::new(),
                crate::processing_payload::test_payload(b"forbidden".to_vec()),
                Vec::new(),
                crate::HttpUnitConnectionDisposition::KeepAlive,
            )),
            binding(32, 32),
        );
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let report = execute(&gate, head(204, Vec::new()), Vec::new(), &mut sink, None)
            .await
            .unwrap();
        assert_eq!(report, HttpResponseGateReport::Published { revision: 1 });
        assert_eq!(sink.status, Some(403));
        assert_eq!(sink.body, b"forbidden");
    }

    #[tokio::test]
    async fn synthetic_trailers_reject_every_hop_by_hop_field() {
        for name in ["keep-alive", "proxy-connection", "connection", "upgrade"] {
            let gate = gate(
                Script::Synthesize(HttpResponseSynthesis::new(
                    200,
                    Vec::new(),
                    crate::processing_payload::test_payload(b"ok".to_vec()),
                    vec![field(name, "x")],
                    crate::HttpUnitConnectionDisposition::KeepAlive,
                )),
                binding(32, 32),
            );
            let mut sink = Sink {
                start: true,
                ..Sink::default()
            };
            let error = execute(
                &gate,
                head(200, vec![field("content-length", "2")]),
                vec![b"ok".to_vec()],
                &mut sink,
                None,
            )
            .await
            .unwrap_err();
            assert_eq!(error, HttpResponseGateError::InvalidDecision, "{name}");
        }
    }

    #[tokio::test]
    async fn repaired_synthetic_head_stays_within_checked_bounds() {
        let headers = (0..4_096)
            .map(|index| field(&format!("x-{index}"), "v"))
            .collect::<Vec<_>>();
        let gate = gate(
            Script::Synthesize(HttpResponseSynthesis::new(
                200,
                headers,
                crate::processing_payload::test_payload(b"ok".to_vec()),
                Vec::new(),
                crate::HttpUnitConnectionDisposition::KeepAlive,
            )),
            binding(32, 32),
        );
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let error = execute(
            &gate,
            head(200, vec![field("content-length", "2")]),
            vec![b"ok".to_vec()],
            &mut sink,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error, HttpResponseGateError::InvalidDecision);
    }

    #[tokio::test]
    async fn coded_source_is_decoded_and_replaced_as_identity() {
        for representation in [
            BodyRepresentation::CanonicalIdentity,
            BodyRepresentation::PreservedContentCoded,
        ] {
            for (coding, encoded) in [("gzip", gzip(b"secret")), ("deflate", zlib(b"secret"))] {
                let limits =
                    HttpResponseLimits::new(encoded.len(), 64, 128, 64, 8, 1024, 1_000).unwrap();
                let binding = HttpResponseBinding::new(HttpResponseBindingInput {
                    on_capacity: crate::CapacityAction::Error,
                    representation,
                    limits,
                    entity_decoders: Some(
                        HttpEntityDecoders::new(&[EntityCoding::Gzip, EntityCoding::Deflate], 64)
                            .unwrap(),
                    ),
                    allow_integrity_mutation: true,
                    streaming_media_types: vec!["text/event-stream".to_owned()],
                    on_failure: HttpResponseFailureAction::Error,
                    on_unsupported: HttpResponseFailureAction::Error,
                    on_oversize: HttpResponseFailureAction::Error,
                })
                .unwrap();
                let gate = gate(Script::Replace(b"safe".to_vec()), binding);
                let mut sink = Sink {
                    start: true,
                    ..Sink::default()
                };
                let report = execute(
                    &gate,
                    head(
                        200,
                        vec![
                            field("content-encoding", coding),
                            field("content-length", &encoded.len().to_string()),
                            field("etag", "old"),
                            field("content-digest", "old"),
                            field("signature", "old"),
                            field("signature-input", "old"),
                        ],
                    ),
                    vec![encoded],
                    &mut sink,
                    None,
                )
                .await
                .unwrap();
                assert_eq!(report, HttpResponseGateReport::Published { revision: 2 });
                assert_eq!(sink.body, b"safe");
                assert!(!sink.headers.iter().any(|header| matches!(
                    header.name().as_str(),
                    "content-encoding"
                        | "etag"
                        | "content-digest"
                        | "signature"
                        | "signature-input"
                )));
            }
        }
    }

    #[tokio::test]
    async fn coded_retain_publishes_the_exact_original_entity_and_head_at_revision_zero() {
        let encoded = gzip(b"secret");
        let limits = HttpResponseLimits::new(encoded.len(), 64, 128, 64, 8, 1024, 1_000).unwrap();
        let binding = HttpResponseBinding::new(HttpResponseBindingInput {
            on_capacity: crate::CapacityAction::Error,
            representation: BodyRepresentation::PreservedContentCoded,
            limits,
            entity_decoders: Some(HttpEntityDecoders::new(&[EntityCoding::Gzip], 64).unwrap()),
            allow_integrity_mutation: true,
            streaming_media_types: vec!["text/event-stream".to_owned()],
            on_failure: HttpResponseFailureAction::Error,
            on_unsupported: HttpResponseFailureAction::Error,
            on_oversize: HttpResponseFailureAction::Error,
        })
        .unwrap();
        let gate = gate(Script::Retain, binding);
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let report = execute(
            &gate,
            head(
                200,
                vec![
                    field("content-encoding", "gzip"),
                    field("content-length", &encoded.len().to_string()),
                    field("etag", "original-tag"),
                    field("digest", "sha-256=original"),
                ],
            ),
            vec![encoded.clone()],
            &mut sink,
            None,
        )
        .await
        .unwrap();

        assert_eq!(report, HttpResponseGateReport::Published { revision: 0 });
        assert_eq!(sink.body, encoded);
        for (name, value) in [
            ("content-encoding", "gzip"),
            ("etag", "original-tag"),
            ("digest", "sha-256=original"),
        ] {
            assert!(sink.headers.iter().any(|field| {
                field.name().as_str() == name && field.value().as_bytes() == value.as_bytes()
            }));
        }
    }

    #[tokio::test]
    async fn every_denial_path_emits_exactly_one_not_published_view_completion() {
        let cases = [
            gate(Script::Deny, binding(8, 8)),
            gate(
                Script::Replace(b"replacement-too-large".to_vec()),
                binding_with_actions(
                    8,
                    4,
                    HttpResponseFailureAction::Deny,
                    HttpResponseFailureAction::Error,
                ),
            ),
            gate(
                Script::Synthesize(HttpResponseSynthesis::new(
                    199,
                    Vec::new(),
                    crate::processing_payload::test_payload(Vec::new()),
                    Vec::new(),
                    crate::HttpUnitConnectionDisposition::KeepAlive,
                )),
                binding_with_actions(
                    8,
                    8,
                    HttpResponseFailureAction::Deny,
                    HttpResponseFailureAction::Error,
                ),
            ),
        ];
        for gate in cases {
            let events = Arc::new(Mutex::new(Vec::new()));
            let mut observer = Observer::new(Arc::clone(&events));
            let report = execute_observed(
                &gate,
                head(200, vec![field("content-length", "2")]),
                vec![b"ok".to_vec()],
                &mut observer,
            )
            .await
            .unwrap();
            assert_eq!(report, HttpResponseGateReport::Denied);
            assert_one_not_published_view(&events);
        }

        let gate = gate(
            Script::Retain,
            binding_with_actions(
                8,
                8,
                HttpResponseFailureAction::Deny,
                HttpResponseFailureAction::Error,
            ),
        );
        let _exhaustion = gate
            .admission
            .bytes
            .charge(gate.admission.bytes.maximum)
            .unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut observer = Observer::new(Arc::clone(&events));
        let error = execute_observed(
            &gate,
            head(200, vec![field("content-length", "2")]),
            vec![b"ok".to_vec()],
            &mut observer,
        )
        .await
        .unwrap_err();
        assert_eq!(error, HttpResponseGateError::AtCapacity);
    }

    #[tokio::test]
    async fn capacity_policy_is_independent_of_hook_failure_at_admission_and_growth() {
        for count_exhausted in [false, true] {
            for action in [
                crate::CapacityAction::Error,
                crate::CapacityAction::Continue,
            ] {
                let mut policy = binding(1024, 1024);
                policy.on_capacity = action;
                policy.on_failure = if action == crate::CapacityAction::Error {
                    HttpResponseFailureAction::Continue
                } else {
                    HttpResponseFailureAction::Deny
                };
                let admission = HttpResponseAdmission::new(1, 4).unwrap();
                let held = count_exhausted.then(|| admission.try_acquire().unwrap());
                let hook = Arc::new(Hook(Mutex::new(Some(Script::Deny))));
                let gate = HttpResponseGate::new(hook.clone(), policy, admission.clone());
                let mut sink = Sink {
                    start: true,
                    ..Sink::default()
                };
                let result = execute(
                    &gate,
                    head(200, vec![field("content-length", "8")]),
                    vec![b"abc".to_vec(), b"defgh".to_vec()],
                    &mut sink,
                    None,
                )
                .await;
                if action == crate::CapacityAction::Continue {
                    assert!(result.is_ok());
                    assert_eq!(sink.body, b"abcdefgh");
                } else {
                    assert_eq!(result.unwrap_err(), HttpResponseGateError::AtCapacity);
                    assert_eq!(sink.body, [] as [u8; 0]);
                }
                assert!(
                    hook.0.lock().unwrap().is_some(),
                    "capacity skipped the hook"
                );
                assert_eq!(admission.bytes.used_bytes(), 0);
                drop(held);
                assert!(admission.try_acquire().is_ok());
            }
        }
    }

    #[tokio::test]
    async fn capacity_fallback_preserves_an_accepted_replacement_larger_than_the_pool() {
        let mut policy = binding(64, 20_000);
        policy.on_capacity = crate::CapacityAction::Continue;
        let admission = HttpResponseAdmission::new(1, 64).unwrap();
        let replacement = vec![b'R'; 20_000];
        let gate = HttpResponseGate::new(
            Arc::new(Hook(Mutex::new(Some(Script::Replace(replacement.clone()))))),
            policy,
            admission.clone(),
        );
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let report = execute(
            &gate,
            head(200, vec![field("content-length", "6")]),
            vec![b"secret".to_vec()],
            &mut sink,
            None,
        )
        .await
        .unwrap();
        assert_eq!(report, HttpResponseGateReport::Published { revision: 1 });
        assert_eq!(sink.body, replacement);
        assert_eq!(admission.bytes.used_bytes(), 0);
    }

    #[tokio::test]
    async fn owner_cancellation_keeps_head_unpublished_and_releases_admission() {
        let binding = binding(8, 8);
        let pool_bytes = 16 * 1024 * 1024;
        let admission = HttpResponseAdmission::new(1, pool_bytes).unwrap();
        let gate = HttpResponseGate::new(
            Arc::new(Hook(Mutex::new(Some(Script::Retain)))),
            binding,
            admission.clone(),
        );
        let eligibility = gate
            .binding
            .check_eligibility(&head(200, Vec::new()), false)
            .unwrap();
        let cancellation = ForwardingCancellation::new();
        cancellation.cancel();
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let error = gate
            .process(
                eligibility,
                SourceAttemptId::upstream(1).unwrap(),
                HttpVersion::Http11,
                Box::new(Source {
                    chunks: vec![b"body".to_vec()].into(),
                    trailers: Some(Vec::new()),
                }),
                Arc::new(TestClock),
                Arc::new(cancellation),
                Some(Box::new(Fence(Arc::clone(&outcomes)))),
                None,
                &mut sink,
            )
            .await
            .unwrap_err();
        assert_eq!(error, HttpResponseGateError::Cancelled);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [PublicationFenceOutcome::NotPublished]
        );
        assert!(admission.try_acquire().is_ok());
    }

    struct ChargedReplacementHook;
    impl HttpResponseHook for ChargedReplacementHook {
        fn process<'a>(
            &'a self,
            control: HttpResponseControl<'a>,
            unit: HttpResponseUnit<'a>,
        ) -> BoxFuture<'a, HttpResponseDecision> {
            Box::pin(async move {
                HttpResponseDecision::Continue(HttpResponseContent::Replace(
                    HttpResponseReplacement::new(
                        unit.revision(),
                        crate::ProcessingPayload::copy_from(b"safe", control.storage_accounting())
                            .unwrap(),
                    ),
                ))
            })
        }
    }

    struct PublicationDropFlag(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for PublicationDropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    struct BlockingPublicationSink {
        entered: Arc<tokio::sync::Notify>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
        start: bool,
    }
    impl HttpResponseSink for BlockingPublicationSink {
        fn publish<'a>(
            &'a mut self,
            publication: &'a HttpResponsePublication,
            output: HttpResponseOutput<'a>,
        ) -> BoxFuture<'a, Result<(), HttpResponseDeliveryError>> {
            Box::pin(async move {
                let _drop_flag = PublicationDropFlag(self.dropped.clone());
                assert_eq!(output.content(), b"safe");
                if self.start {
                    publication.first_head_byte();
                }
                self.entered.notify_one();
                pending().await
            })
        }
        fn publish_original<'a>(
            &'a mut self,
            _: &'a HttpResponsePublication,
            _: HttpResponseOriginal,
        ) -> BoxFuture<'a, Result<(), HttpResponseDeliveryError>> {
            Box::pin(async { panic!("accepted replacement must never revert") })
        }
    }

    #[tokio::test]
    async fn cancellation_during_selected_publication_drops_writer_and_releases_payload() {
        for started in [false, true] {
            let admission = HttpResponseAdmission::new(1, 64).unwrap();
            let mut policy = binding(64, 64);
            policy.on_capacity = crate::CapacityAction::Continue;
            let gate =
                HttpResponseGate::new(Arc::new(ChargedReplacementHook), policy, admission.clone());
            let eligibility = gate
                .binding
                .check_eligibility(&head(200, vec![field("content-length", "6")]), false)
                .unwrap();
            let cancellation = ForwardingCancellation::new();
            let entered = Arc::new(tokio::sync::Notify::new());
            let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mut sink = BlockingPublicationSink {
                entered: entered.clone(),
                dropped: dropped.clone(),
                start: started,
            };
            let events = Arc::new(Mutex::new(Vec::new()));
            let mut observer = Observer::new(events.clone());
            let outcomes = Arc::new(Mutex::new(Vec::new()));
            let processing = gate.process(
                eligibility,
                SourceAttemptId::upstream(1).unwrap(),
                HttpVersion::Http11,
                Box::new(Source {
                    chunks: vec![b"secret".to_vec()].into(),
                    trailers: Some(Vec::new()),
                }),
                Arc::new(TestClock),
                Arc::new(cancellation.clone()),
                Some(Box::new(Fence(outcomes.clone()))),
                Some(&mut observer),
                &mut sink,
            );
            let cancel = async {
                entered.notified().await;
                assert_eq!(
                    admission.bytes.used_bytes(),
                    4,
                    "accepted revision remains charged while publisher blocks"
                );
                assert!(admission.try_acquire().is_err());
                cancellation.cancel();
            };
            let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(1), async {
                tokio::join!(processing, cancel)
            })
            .await
            .unwrap();
            assert_eq!(result.unwrap_err(), HttpResponseGateError::Cancelled);
            assert!(dropped.load(Ordering::Acquire));
            assert_eq!(admission.bytes.used_bytes(), 0);
            assert!(admission.try_acquire().is_ok());
            assert_eq!(
                *outcomes.lock().unwrap(),
                [if started {
                    PublicationFenceOutcome::PublicationStarted
                } else {
                    PublicationFenceOutcome::NotPublished
                }]
            );
            assert_eq!(
                events
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|event| event.as_str() == "delivery:DownstreamCancelled")
                    .count(),
                1
            );
        }
    }

    struct PendingOriginal {
        response: HttpResponseOriginal,
        started: bool,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }
    impl Drop for PendingOriginal {
        fn drop(&mut self) {
            if self.started {
                self.response
                    .delivery_complete(ForwardingDeliveryOutcome::DownstreamCancelled);
            }
            self.dropped.store(true, Ordering::Release);
        }
    }
    struct BlockingOriginalSink {
        entered: Arc<tokio::sync::Notify>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
        start: bool,
    }
    impl HttpResponseSink for BlockingOriginalSink {
        fn publish<'a>(
            &'a mut self,
            _: &'a HttpResponsePublication,
            _: HttpResponseOutput<'a>,
        ) -> BoxFuture<'a, Result<(), HttpResponseDeliveryError>> {
            Box::pin(async { panic!("capacity failure must select original replay") })
        }
        fn publish_original<'a>(
            &'a mut self,
            publication: &'a HttpResponsePublication,
            response: HttpResponseOriginal,
        ) -> BoxFuture<'a, Result<(), HttpResponseDeliveryError>> {
            Box::pin(async move {
                assert_eq!(response.prefix.as_ref().unwrap().as_slice(), b"ab");
                let _owned = PendingOriginal {
                    response,
                    started: self.start,
                    dropped: self.dropped.clone(),
                };
                if self.start {
                    publication.first_head_byte();
                }
                self.entered.notify_one();
                pending().await
            })
        }
    }

    #[tokio::test]
    async fn cancellation_during_capacity_replay_releases_prefix_and_count() {
        for started in [false, true] {
            let admission = HttpResponseAdmission::new(1, 8).unwrap();
            let mut policy = binding(64, 64);
            policy.on_capacity = crate::CapacityAction::Continue;
            let gate =
                HttpResponseGate::new(Arc::new(Hook(Mutex::new(None))), policy, admission.clone());
            let eligibility = gate
                .binding
                .check_eligibility(&head(200, vec![field("content-length", "8")]), false)
                .unwrap();
            let cancellation = ForwardingCancellation::new();
            let entered = Arc::new(tokio::sync::Notify::new());
            let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mut sink = BlockingOriginalSink {
                entered: entered.clone(),
                dropped: dropped.clone(),
                start: started,
            };
            let outcomes = Arc::new(Mutex::new(Vec::new()));
            let events = Arc::new(Mutex::new(Vec::new()));
            let mut observer = Observer::new(events.clone());
            let processing = gate.process(
                eligibility,
                SourceAttemptId::upstream(1).unwrap(),
                HttpVersion::Http11,
                Box::new(Source {
                    chunks: vec![b"ab".to_vec(), b"cdefgh".to_vec()].into(),
                    trailers: Some(Vec::new()),
                }),
                Arc::new(TestClock),
                Arc::new(cancellation.clone()),
                Some(Box::new(Fence(outcomes.clone()))),
                Some(&mut observer),
                &mut sink,
            );
            let cancel = async {
                entered.notified().await;
                assert_eq!(admission.bytes.used_bytes(), 2);
                assert!(admission.try_acquire().is_err());
                cancellation.cancel();
            };
            let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(1), async {
                tokio::join!(processing, cancel)
            })
            .await
            .unwrap();
            assert_eq!(result.unwrap_err(), HttpResponseGateError::Cancelled);
            assert!(dropped.load(Ordering::Acquire));
            assert_eq!(admission.bytes.used_bytes(), 0);
            assert!(admission.try_acquire().is_ok());
            assert_eq!(
                *outcomes.lock().unwrap(),
                [if started {
                    PublicationFenceOutcome::PublicationStarted
                } else {
                    PublicationFenceOutcome::NotPublished
                }]
            );
            assert_eq!(
                events
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|event| event.as_str() == "delivery:DownstreamCancelled")
                    .count(),
                usize::from(started)
            );
        }
    }

    #[tokio::test]
    async fn source_effective_view_and_delivery_observations_stay_distinct() {
        let binding = binding(16, 16);
        let gate = gate(Script::Replace(b"safe".to_vec()), binding);
        let eligibility = gate
            .binding
            .check_eligibility(&head(200, vec![field("content-length", "6")]), false)
            .unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut observer = Observer::new(Arc::clone(&events));
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        gate.process(
            eligibility,
            SourceAttemptId::upstream(1).unwrap(),
            HttpVersion::Http11,
            Box::new(Source {
                chunks: vec![b"secret".to_vec()].into(),
                trailers: Some(Vec::new()),
            }),
            Arc::new(TestClock),
            Arc::new(ForwardingCancellation::new()),
            None,
            Some(&mut observer),
            &mut sink,
        )
        .await
        .unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            [
                "source_head",
                "source_content",
                "source_trailers",
                "source_complete",
                "effective:safe",
                "view:Published",
                "delivery:Delivered",
            ]
        );
    }
    struct TokenKeepingHook {
        kept: Arc<Mutex<Option<ForwardingCancellation>>>,
        decides: bool,
    }

    impl HttpResponseHook for TokenKeepingHook {
        fn process<'a>(
            &'a self,
            control: HttpResponseControl<'a>,
            _unit: HttpResponseUnit<'a>,
        ) -> BoxFuture<'a, HttpResponseDecision> {
            *self.kept.lock().unwrap() = Some(control.cancellation_handle());
            Box::pin(async move {
                if self.decides {
                    HttpResponseDecision::Continue(HttpResponseContent::Retain)
                } else {
                    pending().await
                }
            })
        }
    }

    /// Polls a gate call around a token-keeping hook once, then drops the
    /// call. Returns whether the call completed and the token its hook was
    /// given.
    fn token_after_one_poll(decides: bool) -> (bool, ForwardingCancellation) {
        let kept = Arc::new(Mutex::new(None));
        let gate = HttpResponseGate::new(
            Arc::new(TokenKeepingHook {
                kept: Arc::clone(&kept),
                decides,
            }),
            binding(8, 8),
            HttpResponseAdmission::new(1, 16 * 1024 * 1024).unwrap(),
        );
        let eligibility = gate
            .binding
            .check_eligibility(&head(200, Vec::new()), false)
            .unwrap();
        let mut sink = Sink {
            start: true,
            ..Sink::default()
        };
        let mut running = Box::pin(gate.process(
            eligibility,
            SourceAttemptId::upstream(1).unwrap(),
            HttpVersion::Http11,
            Box::new(Source {
                chunks: vec![b"held".to_vec()].into(),
                trailers: Some(Vec::new()),
            }),
            Arc::new(TestClock),
            Arc::new(ForwardingCancellation::new()),
            None,
            None,
            &mut sink,
        ));
        let polled = running
            .as_mut()
            .poll(&mut Context::from_waker(std::task::Waker::noop()));
        let token = kept.lock().unwrap().take().expect("the hook was called");
        let completed = match polled {
            Poll::Ready(result) => {
                assert!(result.is_ok());
                true
            }
            Poll::Pending => {
                assert!(!token.is_cancelled());
                false
            }
        };
        drop(running);
        (completed, token)
    }

    #[tokio::test]
    async fn dropping_a_gate_call_cancels_the_token_of_a_hook_still_running() {
        // The exchange ends by dropping its gate call, as when the future
        // that awaits it loses a race against the retirement of its identity.
        let (completed, token) = token_after_one_poll(false);
        assert!(!completed);
        assert!(
            token.is_cancelled(),
            "work a dropped hook invocation left behind still holds a live token"
        );
    }

    #[tokio::test]
    async fn a_response_hook_that_returned_keeps_its_token_live() {
        // Work a product tied to the token may outlive the hook: only owner
        // cancellation, the decision deadline, and a call dropped while the
        // hook runs cancel it.
        let (completed, token) = token_after_one_poll(true);
        assert!(completed);
        assert!(
            !token.is_cancelled(),
            "the token of a hook that returned was cancelled"
        );
    }
}

#[cfg(test)]
mod replacement_preview_tests {
    use super::*;

    #[test]
    fn replacement_preview_checks_body_eligibility_integrity_revision_and_bound() {
        let storage = PayloadBudget::new(1024).unwrap();
        let cancellation = ForwardingCancellation::new();
        for body_forbidden in [false, true] {
            for integrity_forbidden in [false, true] {
                let control = HttpResponseControl {
                    replacement: ResponseReplacementValidation {
                        revision: 3,
                        max_bytes: 4,
                        body_forbidden,
                        integrity_forbidden,
                    },
                    storage: &storage,
                    deadline_millis: 100,
                    cancellation: &cancellation,
                };
                for (revision, bytes) in [(3, &b"okay"[..]), (2, &b"okay"[..]), (3, &b"12345"[..])]
                {
                    let expected = !body_forbidden
                        && !integrity_forbidden
                        && revision == 3
                        && bytes.len() <= 4;
                    assert_eq!(
                        control.validate_replacement_bytes(revision, bytes).is_ok(),
                        expected
                    );
                }
            }
        }
    }
}
