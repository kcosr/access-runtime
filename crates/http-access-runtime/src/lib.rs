//! Executable, transport-neutral HTTP access runtime contracts.
//!
//! This crate turns checked decision intent into request-bound executable
//! capabilities and product-neutral request orchestration. Product policy,
//! configuration, and lifecycle adapters remain outside this crate.
//!
//! Executable capabilities and receipts are deliberately non-cloneable:
//!
//! ```compile_fail
//! use http_access_runtime::{BodyBudgetActivation, StandalonePlan, ValidatedManagedPlan,
//!     DurableAuditChallenge, DurableAuditReservation, DurableStartedAuditReceipt,
//!     DurableTerminalAuditChallenge, DurableTerminalAuditObligation,
//!     DurableTerminalAuditReceipt, ProviderRequestLineage};
//! fn requires_clone<T: Clone>() {}
//! requires_clone::<StandalonePlan>();
//! requires_clone::<ValidatedManagedPlan>();
//! requires_clone::<DurableAuditChallenge>();
//! requires_clone::<DurableStartedAuditReceipt>();
//! requires_clone::<DurableAuditReservation>();
//! requires_clone::<DurableTerminalAuditObligation>();
//! requires_clone::<DurableTerminalAuditChallenge>();
//! requires_clone::<DurableTerminalAuditReceipt>();
//! requires_clone::<ProviderRequestLineage>();
//! requires_clone::<BodyBudgetActivation>();
//! ```
//!
//! Audit acceptance is a consuming value and cannot be reused:
//!
//! ```compile_fail
//! use http_access_runtime::DurableAuditAcceptance;
//! fn consume(_: DurableAuditAcceptance) {}
//! fn prove_single_use(acceptance: DurableAuditAcceptance) {
//!     consume(acceptance);
//!     consume(acceptance);
//! }
//! ```
//!
//! Provider request lineage is consumed atomically with exchange preparation:
//!
//! ```compile_fail
//! use http_access_runtime::{prepare_standalone_exchange, ProviderRequestLineage,
//!     RuntimeRequest, StandalonePlan};
//! fn prepare_then_reuse(lineage: ProviderRequestLineage, plan: StandalonePlan,
//!     request: RuntimeRequest) {
//!     let _ = prepare_standalone_exchange(lineage, plan, request);
//!     drop(lineage);
//! }
//! ```
//!
//! Runtime bodies and executable capabilities also cannot cross a serialization
//! boundary:
//!
//! ```compile_fail
//! use http_access_runtime::{ProviderRequestLineage, RuntimeBody, StandalonePlan,
//!     ValidatedManagedPlan};
//! fn requires_serialize<T: serde::Serialize>() {}
//! requires_serialize::<RuntimeBody>();
//! requires_serialize::<StandalonePlan>();
//! requires_serialize::<ValidatedManagedPlan>();
//! requires_serialize::<ProviderRequestLineage>();
//! ```
//!
//! Durable audit capabilities are also process-local rather than serializable:
//!
//! ```compile_fail
//! use http_access_runtime::{DurableAuditChallenge, DurableAuditReservation,
//!     DurableStartedAuditReceipt, DurableTerminalAuditObligation};
//! fn requires_serialize<T: serde::Serialize>() {}
//! requires_serialize::<DurableAuditChallenge>();
//! requires_serialize::<DurableStartedAuditReceipt>();
//! requires_serialize::<DurableAuditReservation>();
//! requires_serialize::<DurableTerminalAuditObligation>();
//! ```
//!
//! Validated wrappers expose no dereference or extraction escape hatch:
//!
//! ```compile_fail
//! use http_access_runtime::{StandalonePlan, ValidatedManagedPlan};
//! fn requires_deref<T: std::ops::Deref>() {}
//! requires_deref::<StandalonePlan>();
//! requires_deref::<ValidatedManagedPlan>();
//! fn extract(plan: StandalonePlan) { let _ = plan.into_inner(); }
//! fn extract_managed(plan: ValidatedManagedPlan) { let _ = plan.into_inner(); }
//! ```
//!
//! Their private fields prevent direct construction:
//!
//! ```compile_fail
//! use http_access_runtime::StandalonePlan;
//! let _ = StandalonePlan {};
//! ```
//!
//! ```compile_fail
//! use http_access_runtime::ValidatedManagedPlan;
//! let _ = ValidatedManagedPlan {};
//! ```
//!
/// Bounded incremental HTTP/1 parsing primitives.
pub mod http1;

mod cancellation;
mod concrete_http;
mod connection_transport;
mod downstream_publication;
mod downstream_response;
pub mod endpoint_distribution;
pub mod endpoint_health;
mod endpoint_probe;
mod entity_decoding;
mod forwarding_credentials;
mod forwarding_executor;
mod forwarding_network;
mod forwarding_request;
mod forwarding_resources;
mod forwarding_response;
mod forwarding_tls;
mod h2_stream_cancellation;
mod header_hygiene;
mod http_identity;
mod http_serving;
mod http_upgrade;
mod listener;
mod managed_executor;
mod managed_network;
mod managed_session;
mod origin_service;
pub use origin_service::{
    OriginBodyError, OriginService, OriginServiceRequest, OriginServiceResponse,
};
mod payload_budget;
mod payload_buffer;
mod processing_payload;
pub use processing_payload::ProcessingPayload;
mod pipeline;
mod publication_fence;
#[cfg(test)]
mod raw_h2_conformance;
mod response_activation;
mod response_observation;
pub use payload_budget::{CapacityAction, PayloadBudget};
mod response_processing;
mod sse_response;
mod standalone_body;
mod standalone_boundary;
mod stream_capacity;
mod stream_request_relay;
mod stream_response_relay;
#[cfg(test)]
mod test_body;
mod tls_trust;
mod unit_processing;
mod upgrade_message;
mod upgrade_relay;
mod upgrade_runtime;

pub use cancellation::ForwardingCancellation;
pub use endpoint_probe::{
    EndpointProbeAuthentication, EndpointProbeAuthenticationError, EndpointProbeFailureCategory,
    EndpointProbeInput, EndpointProbeInputError, EndpointProbeOutcome,
    MAX_ENDPOINT_PROBE_AUTHENTICATION_BYTES, MAX_ENDPOINT_PROBE_AUTHENTICATION_FIELDS,
    MAX_ENDPOINT_PROBE_PATH_BYTES, MAX_ENDPOINT_PROBE_SUCCESS_STATUSES,
};
pub use entity_decoding::{
    EntityCoding, EntityDecodeError, EntityDecoderConfigError, HttpEntityDecoders,
    MAX_ENTITY_CONTENT_CODINGS, parse_content_codings,
};
pub use forwarding_credentials::ForwardingCredentials;
pub use forwarding_executor::{
    AclProxyParentPresentation, ForwardingActivationError, ForwardingError, ForwardingExecutor,
    ForwardingResponse, ParentAuthenticationFailure, ParentProxyAuthentication,
    ParentProxyBasicAuthentication, ParentProxyConnectMode, ParentProxyCredentialError,
};
#[cfg(feature = "dev-harness")]
pub use forwarding_network::{ForwardingDevHarness, MAX_FORWARDING_DEV_HARNESS_MAPPINGS};
pub use forwarding_network::{
    ForwardingNetworkError, ForwardingNetworkFacts, ForwardingNetworkGuard,
    ForwardingTargetPreflight, MAX_FORWARDING_LISTENER_BINDS, MAX_FORWARDING_LOCAL_ADDRESSES,
    MAX_FORWARDING_RESERVED_BASE_PATH_BYTES, PreparedForwardingTarget, ResolvedForwardingTarget,
    classify_endpoint_resolution_error,
};
pub use forwarding_resources::{
    ForwardingAdmission, ForwardingDeliveryCompletion, ForwardingDeliveryOutcome,
    ForwardingDownstreamAbort, ForwardingLocalResponse, ForwardingLoopMarker,
    ForwardingObservation, ForwardingRequestHead, ForwardingResources, ForwardingResponseHead,
    ForwardingResponseProvenance, ForwardingResponseSelection, ForwardingRetention,
    ForwardingSourceCompletion, ForwardingSourceOutcome, ForwardingTerminal,
    ForwardingTerminalOutcome, ForwardingTerminalOwner, HttpTerminalCause, HttpTerminalLifecycle,
    MAX_OBSERVATION_DROPPED_COUNT, ObservationDelivery, ObservationIntegrity, ObservationRecord,
    SourceAttemptId, TerminalLifecycleObserver, TerminalLifecycleReport, UpgradeTerminalCause,
};
pub use forwarding_response::{ForwardingResponseBody, ForwardingResponseChunk};
pub use header_hygiene::{
    HeaderHygieneError, MAX_HEADER_HYGIENE_BYTES, MAX_HEADER_HYGIENE_FIELDS,
    MAX_REQUEST_TARGET_BYTES, PREPARTITION_CALLER_CREDENTIAL_HEADERS, PreparedRequestHead,
    PreparedRequestTarget, PreparedRequestTargetForm, SanitizedConnectRequestHead,
    SanitizedRequestHead, is_prepartition_caller_credential_header, prepare_request_head,
    prepare_upgrade_request_head, prepare_upgrade_response_headers,
    prepartition_connection_nominations, sanitize_connect_request_head, sanitize_request_head,
    sanitize_response_headers, validate_header_projection,
};
pub(crate) use http_identity::HttpIdentityLifetime;
pub use http_identity::{
    HTTP_IDENTITY_TOKEN_HEADER, HttpAuthenticationAdmissionContext,
    HttpAuthenticationAdmissionDenial, HttpAuthenticationResourceScope,
    HttpConnectionAuthenticationCapacity, HttpIdentityAdmission, HttpIdentityAdmissionError,
    HttpIdentityAdmissionInput, HttpIdentityAdmissionResult, HttpIdentityEvidence,
    HttpIdentityPresentationFailure, HttpIdentityProvenance, HttpIngressBinding,
    HttpIngressBindingLookup, HttpIngressHeaderPolicy, HttpIngressPrincipal,
    ListenerIdentityCarrier, ListenerIdentityContract, ListenerIdentityMode,
    ListenerIdentitySource,
};
pub use listener::{
    Http1ConnectPolicy, HttpAccessConnectionError, HttpAccessConnectionOutcome,
    HttpAccessConnectionRejection, HttpAccessConnectionRejectionPhase,
    HttpAccessConnectionRejectionReason, HttpAccessFlowService, ListenerConfig,
    ListenerFailureObserver, ListenerLimits, ListenerMode, ListenerRuntime, ListenerServices,
    ListenerTlsAcceptors, ListenerTransport, LocalAddressProvider, OriginalDestinationProvider,
    PreboundListener, PreboundListenerBundle, PreboundListenerEndpoint,
};
pub use managed_executor::{
    ManagedForwardingAdmission, ManagedForwardingExecutor, ManagedForwardingResources,
    ManagedForwardingServices,
};
pub use managed_network::{
    AddressGrant, IpFamily, ManagedEndpoint, ManagedNetworkPolicy,
    ManagedNetworkPolicyRegistration, NetworkAddressClass, NetworkCidr, WildcardListenerPort,
};
pub use pipeline::{
    RequestPipeline, RequestPipelineError, StandaloneDispatch, StandaloneRequestContext,
};
pub use publication_fence::{PublicationFence, PublicationFenceOutcome};
pub use response_activation::ForwardingResponseProcessing;
pub use response_processing::{
    HttpResponseAdmission, HttpResponseBinding, HttpResponseBindingError, HttpResponseBindingInput,
    HttpResponseContent, HttpResponseControl, HttpResponseDecision, HttpResponseDeliveryError,
    HttpResponseEffectiveMode, HttpResponseEffectiveUnit, HttpResponseEligibility,
    HttpResponseEligibilityError, HttpResponseFailureAction, HttpResponseGate,
    HttpResponseGateError, HttpResponseGateReport, HttpResponseHead, HttpResponseHook,
    HttpResponseHookFailure, HttpResponseLimits, HttpResponseObservation, HttpResponseOriginal,
    HttpResponseOutput, HttpResponseProcessing, HttpResponsePublication, HttpResponseReplacement,
    HttpResponseSink, HttpResponseSource, HttpResponseSourceChunk, HttpResponseSourceCompletion,
    HttpResponseSourceError, HttpResponseSynthesis, HttpResponseUnit, HttpResponseViewCompletion,
    HttpResponseViewOutcome,
};
pub use sse_response::{
    SseForwardingResponseSource, SseResponseAdmission, SseResponseBinding, SseResponseBindingError,
    SseResponseBindingInput, SseResponseContent, SseResponseContinuation, SseResponseDecision,
    SseResponseDeliveryCompletion, SseResponseDeliveryOutcome, SseResponseEffectiveEvent,
    SseResponseEffectiveMode, SseResponseEvent, SseResponseEventControl,
    SseResponseEventPublication, SseResponseFailureAction, SseResponseHook, SseResponseHookFailure,
    SseResponseLimits, SseResponseObservation, SseResponseObservationProcessing,
    SseResponseProcessing, SseResponseRelay, SseResponseRelayError, SseResponseRelayErrorKind,
    SseResponseRelayReport, SseResponseReplacement, SseResponseSequence, SseResponseSink,
    SseResponseSource, SseResponseSourceCompletion, SseResponseSourceOutcome,
    SseResponseViewCompletion, SseResponseViewOutcome,
};
pub use standalone_body::StandaloneIngressBody;
pub use standalone_boundary::{
    Http1PeerEofPhase, PreparedStandaloneRequest, RequestAuthenticationBudget,
    SharedPrePolicyRejection, SharedPrePolicyRejectionContext, SharedRequestTargetRejection,
    SharedResourceAdmissionContext, SharedResourceAdmissionDenial,
    SharedResourceAdmissionRequestContext, StandaloneForwarding, StandaloneIngress,
    StandaloneIngressProjection, StandaloneRequestFactory, StandaloneTerminal,
    WireBodyQuotaSubject, WireBodyQuotaSubjectKind,
};
pub use stream_request_relay::{
    StreamFramingProfile, StreamHeadCredentials, StreamMessageContent, StreamMessageEncoding,
    StreamRequestAdmission, StreamRequestBinding, StreamRequestBindingError,
    StreamRequestBindingInput, StreamRequestContinuation, StreamRequestDecision,
    StreamRequestDeliveryCompletion, StreamRequestDeliveryOutcome, StreamRequestEffectiveMessage,
    StreamRequestEffectiveMode, StreamRequestEmptyAction, StreamRequestEnvelopePublication,
    StreamRequestFailureAction, StreamRequestFraming, StreamRequestFramingError,
    StreamRequestHeadPublication, StreamRequestHook, StreamRequestHookFailure, StreamRequestLimits,
    StreamRequestMessage, StreamRequestMessageControl, StreamRequestObservation,
    StreamRequestObservationAdmission, StreamRequestObservationProcessing, StreamRequestProcessing,
    StreamRequestPublicationState, StreamRequestRelay, StreamRequestRelayError,
    StreamRequestRelayErrorKind, StreamRequestRelayOutcome, StreamRequestRelayReport,
    StreamRequestReplacement, StreamRequestSequence, StreamRequestSink, StreamRequestSource,
    StreamRequestSourceCompletion, StreamRequestSyntheticAuthority, StreamRequestViewCompletion,
    StreamRequestViewOutcome,
};
pub(crate) use stream_request_relay::{
    StreamRequestAttachment, StreamRequestPassivePublicationSignal, StreamRequestPassiveTap,
    stream_request_passive_publication,
};
pub use stream_response_relay::{
    ForwardingStreamResponseSource, StreamResponseAdmission, StreamResponseBinding,
    StreamResponseBindingError, StreamResponseBindingInput, StreamResponseContent,
    StreamResponseContinuation, StreamResponseData, StreamResponseDecision,
    StreamResponseDeliveryCompletion, StreamResponseDeliveryOutcome,
    StreamResponseEffectiveMessage, StreamResponseEffectiveMode, StreamResponseEndStream,
    StreamResponseEnvelopePublication, StreamResponseFailureAction, StreamResponseFraming,
    StreamResponseFramingError, StreamResponseHook, StreamResponseHookFailure,
    StreamResponseLimits, StreamResponseMessage, StreamResponseMessageControl,
    StreamResponseMessageKind, StreamResponseObservation, StreamResponseObservationProcessing,
    StreamResponseProcessing, StreamResponseRelay, StreamResponseRelayError,
    StreamResponseRelayErrorKind, StreamResponseRelayReport, StreamResponseReplacement,
    StreamResponseSequence, StreamResponseSink, StreamResponseSource,
    StreamResponseSourceCompletion, StreamResponseSourceItem, StreamResponseTrailers,
    StreamResponseViewCompletion, StreamResponseViewOutcome,
};
pub use tls_trust::TlsTrustRegistration;
pub use unit_processing::{
    HttpRequestUnit, HttpUnitBinding, HttpUnitBindingError, HttpUnitBindingInput, HttpUnitCall,
    HttpUnitConnectionDisposition, HttpUnitContent, HttpUnitControl, HttpUnitDecision,
    HttpUnitError, HttpUnitFailureAction, HttpUnitGate, HttpUnitHook, HttpUnitHookFailure,
    HttpUnitOutputError, HttpUnitOutputGrant, HttpUnitReplacement, HttpUnitReplacementGrant,
    HttpUnitStagedOutputs, HttpUnitSyntheticResponse, IntegrityBoundEntityPolicy,
    MAX_HTTP_UNIT_OUTPUT_BYTES, MAX_HTTP_UNIT_OUTPUT_SLOTS, ProcessingDenialReason,
};
pub use upgrade_message::{
    PassiveAdmissionFailure, PassiveAdmissionFailureObserver, PassiveAdmissionFailureReason,
    PassiveObservationAdmission, UpgradeLogicalMessage, UpgradeMessageBinding,
    UpgradeMessageBindingError, UpgradeMessageBindingInput, UpgradeMessageContent,
    UpgradeMessageContinuation, UpgradeMessageControl, UpgradeMessageDecision,
    UpgradeMessageDeliveryCompletion, UpgradeMessageDeliveryOutcome, UpgradeMessageDirection,
    UpgradeMessageDirectionProcessing, UpgradeMessageFailureAction, UpgradeMessageHook,
    UpgradeMessageHookFailure, UpgradeMessageLimits, UpgradeMessageObservation,
    UpgradeMessageObservationBindingError, UpgradeMessageObservationGap,
    UpgradeMessageObservationGapReason, UpgradeMessageObservationView, UpgradeMessageObservations,
    UpgradeMessageObservationsInput, UpgradeMessageObserver, UpgradeMessageOrigin,
    UpgradeMessagePostPublication, UpgradeMessageProcessing, UpgradeMessageProcessingInput,
    UpgradeMessagePublicationState, UpgradeMessageReplacement, UpgradeMessageReplacementGrant,
    UpgradeMessageSourceCompletion, UpgradeSyntheticAfter, UpgradeSyntheticMessage,
    UpgradeSyntheticMessages,
};
pub use upgrade_relay::{
    UpgradeCaptureAttempt, UpgradeCaptureCompletion, UpgradeCaptureDirection,
    UpgradeCaptureFactory, UpgradeCaptureMessage,
};
pub use upgrade_runtime::{
    UpgradeAdmissionDenial, UpgradeAdmissionObserver, UpgradeAdmissionPlan,
    UpgradeAdmissionPlanError, UpgradeAdmissionStage, UpgradeFixedBufferProjection,
    UpgradeFixedBufferProjectionError, UpgradeLimitingResource, UpgradeMessageAccounting,
    UpgradeResourceAdmission, UpgradeResourceScope, UpgradeResourceUnit, UpgradeRuntime,
    UpgradeRuntimeError, UpgradeRuntimeLimits,
};

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll};
use std::thread::{self, JoinHandle};

use sha2::{Digest as _, Sha256};

use access_tls_trust::{
    MAX_CUSTOM_DER_BYTES, MAX_CUSTOM_ROOTS, MAX_SYSTEM_DER_BYTES, MAX_SYSTEM_ROOTS,
    PreparedTlsClientTrust, TlsClientTrustMode, TlsTrustBinding,
    aggregate_tls_client_trust_projection,
};
use credential_core::{
    CredentialError, CredentialProfile, ManagedCredentialRedeemer, ManagedRedemptionHandle,
    ManagedRedemptionRequest, TransportCredentialBatch,
};
use http_access_types::{
    AuditEventBinding, AuditEventBindingInput, BodyFraming, BodyMetadata, BodyObservation,
    BodyRepresentation, CaptureRef, CredentialRef, DecisionAuditFacts, DecisionProvenance,
    DecisionReason, ForwardingPlan, ForwardingPlanInput, HeaderField, HeaderMutationBatch,
    HeaderName, HeaderValue, InterceptedRequestFacts, MAX_FORWARDING_TIMEOUT_MS,
    ManagedNetworkPolicyBinding, ManagedWireDecision, ManagedWireDecisionKind, PlanBinding,
    PolicyGeneration, PolicyHeaderFacts, RedactionRef, ReleaseHandleBinding,
    ReleaseHandleBindingInput, RequestBinding, RequestBindingInput, SnapshotIdentity, StableId,
    StandaloneDecision, TerminalAuditEventBinding, TerminalAuditEventBindingInput,
    TerminalAuditResult, TlsTrust, TransportSecurity, UpgradeIntent, UpgradePolicy,
    apply_header_mutation_batches,
};
use tls_trust::{TlsTrustKey, selector_reference};

// Cumulative source and canonical stream bounds do not describe retained
// storage and may therefore exceed one simultaneously live allocation.
const MAX_RUNTIME_STREAMING_BODY_BYTES: u64 = 64 * 1024 * 1024 * 1024;
// These limits describe storage that can be allocated or retained at once.
// Keep them independent from the cumulative streaming ceiling.
const MAX_RUNTIME_BODY_CHUNK_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_RUNTIME_TRAILER_BYTES: u64 = 1024 * 1024 * 1024;
const TERMINAL_AUDIT_COMMIT_MILLIS: u64 = 10 * 1_000;
const MAX_RUNTIME_BODY_SOURCE_EVENTS_PER_POLL: usize = 64;
const MAX_RUNTIME_CONSECUTIVE_BODY_SOURCE_PROGRESS_EVENTS: usize = 65_536;
const MAX_RUNTIME_BODY_CHUNKS: usize = 65_536;
/// Maximum work items accepted by one fragmented body replacement.
pub const MAX_BODY_REPLACEMENT_FRAGMENTS: usize = 65_536;
const BODY_REPLACEMENT_COPY_BLOCK_BYTES: usize = 64 * 1024;
const MAX_LOCAL_RESPONSE_HEADERS: usize = 4_096;
const MAX_LOCAL_RESPONSE_HEADER_BYTES: usize = 1024 * 1024;
const MAX_LOCAL_RESPONSE_HEADER_VALUE_BYTES: usize = 64 * 1024;
const MAX_SENSITIVE_HEADER_NAMES: usize = 4_096;
const MAX_CREDENTIAL_REGISTRY_ENTRIES: usize = 3 * 1_024;
const MAX_AUXILIARY_REGISTRY_ENTRIES: usize = 256;
const MAX_TLS_TRUST_REGISTRATIONS: usize = 258;
const MAX_SNAPSHOT_TLS_TRUST_ANCHORS: usize =
    MAX_SYSTEM_ROOTS + MAX_TLS_TRUST_REGISTRATIONS * MAX_CUSTOM_ROOTS;
const MAX_SNAPSHOT_TLS_TRUST_DER_BYTES: u64 =
    MAX_SYSTEM_DER_BYTES as u64 + MAX_TLS_TRUST_REGISTRATIONS as u64 * MAX_CUSTOM_DER_BYTES as u64;
const MAX_SNAPSHOT_TLS_TRUST_RETAINED_BYTES: u64 = 256 * 1024 * 1024;
const MAX_MANAGED_CREDENTIAL_HANDLES: usize = 256;
const MAX_BEST_EFFORT_WORKERS: usize = 16;
const MAX_BEST_EFFORT_POOL_BYTES: usize = 64 * 1024 * 1024;

/// A boxed asynchronous operation borrowing its service for `'a`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Sanitized runtime contract failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RuntimeError {
    /// A byte, chunk, collection, or queue bound was exceeded.
    LimitExceeded,
    /// Exact external body-storage accounting denied or could not commit a charge.
    BodyStorageCharge(BodyStorageChargeError),
    /// The request or one of its executable capabilities has expired.
    DeadlineExceeded,
    /// The inbound request body stopped making progress before its idle deadline.
    RequestBodyIdleDeadlineExceeded,
    /// The operation was cancelled by its owner.
    Cancelled,
    /// A request body was consumed only partially.
    PartialBody,
    /// Checked intent did not match the current request or managed context.
    BindingMismatch,
    /// A snapshot-owned value came from a different immutable snapshot.
    ForeignSnapshot,
    /// Managed wire input named an unknown local capability.
    UnknownReference,
    /// Managed intent contains a choice prohibited by the managed profile.
    ManagedProfileViolation,
    /// Required durable audit evidence did not match this operation.
    AuditMismatch,
    /// A different terminal result was already committed for this audit event.
    AuditConflict,
    /// A body source or injected service failed.
    ServiceFailure,
    /// The checked admission security snapshot is unavailable or was retired before preparation.
    IdentityUnavailable,
    /// Request-bound credential resolution or publication failed.
    CredentialPublicationFailed,
    /// The product rejected untrusted request input before admission.
    RequestRejected,
    /// A checked constructor received inconsistent inputs.
    InvalidInput,
}

/// A forwarding stage whose configured timeout is capped by request lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionStage {
    /// Origin or parent connection establishment.
    Connect,
    /// Waiting for the upstream response head.
    ResponseHead,
    /// Waiting for progress on a forwarded body.
    BodyIdle,
    /// Waiting for progress on an accepted upgraded stream.
    UpgradeIdle,
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::LimitExceeded => "runtime resource limit exceeded",
            Self::BodyStorageCharge(BodyStorageChargeError::QuotaSubjectCapacityExceeded) => {
                "quota-subject body storage capacity exceeded"
            }
            Self::BodyStorageCharge(BodyStorageChargeError::GlobalCapacityExceeded) => {
                "global body storage capacity exceeded"
            }
            Self::BodyStorageCharge(BodyStorageChargeError::RequestCapacityExceeded) => {
                "request body storage capacity exceeded"
            }
            Self::BodyStorageCharge(BodyStorageChargeError::Unavailable) => {
                "body storage accounting unavailable"
            }
            Self::DeadlineExceeded => "runtime deadline exceeded",
            Self::RequestBodyIdleDeadlineExceeded => "request body idle deadline exceeded",
            Self::Cancelled => "runtime operation cancelled",
            Self::PartialBody => "request body is only partially observed",
            Self::BindingMismatch => "runtime binding mismatch",
            Self::ForeignSnapshot => "runtime value belongs to another snapshot",
            Self::UnknownReference => "unknown managed reference",
            Self::ManagedProfileViolation => "managed profile rejected forwarding intent",
            Self::AuditMismatch => "durable audit evidence mismatch",
            Self::AuditConflict => "conflicting durable terminal audit result",
            Self::ServiceFailure => "runtime service failed",
            Self::IdentityUnavailable => "identity admission unavailable",
            Self::CredentialPublicationFailed => "credential publication failed",
            Self::RequestRejected => "request input rejected before admission",
            Self::InvalidInput => "invalid runtime contract input",
        })
    }
}

impl std::error::Error for RuntimeError {}

/// Monotonic and diagnostic wall-clock services used by runtime contracts.
pub trait Clock: Send + Sync {
    /// Returns monotonic milliseconds from an implementation-defined epoch.
    fn monotonic_millis(&self) -> u64;

    /// Returns diagnostic wall-clock milliseconds since the Unix epoch.
    fn unix_millis(&self) -> u64;

    /// Completes when the monotonic deadline is reached.
    fn sleep_until(&self, deadline_millis: u64) -> BoxFuture<'static, ()>;
}

struct BodyBudgetState {
    capacity_bytes: Option<usize>,
    used_bytes: usize,
    accounting: Option<Arc<dyn BodyStorageAccounting>>,
    retention: Option<BodyRetention>,
    body_owners: usize,
    allocation_started: bool,
    invariant_violations: usize,
    #[cfg(test)]
    fail_next_body_allocation: bool,
}

/// Shared request-local accounting for runtime-owned HTTP body storage.
#[derive(Clone)]
pub struct BodyBudget(Arc<Mutex<BodyBudgetState>>);

// A budget can be cloned by sources, but retention promotion requires exactly
// one live body owner. This guard outlives the body's source and retained bytes.
struct BodyBudgetOwner(BodyBudget);

impl Drop for BodyBudgetOwner {
    fn drop(&mut self) {
        let mut state = self
            .0
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(owners) = state.body_owners.checked_sub(1) {
            state.body_owners = owners;
        } else {
            state.invariant_violations = state.invariant_violations.saturating_add(1);
        }
    }
}

impl fmt::Debug for BodyBudget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        formatter
            .debug_struct("BodyBudget")
            .field("capacity_bytes", &state.capacity_bytes)
            .field("used_bytes", &state.used_bytes)
            .field("invariant_violations", &state.invariant_violations)
            .finish_non_exhaustive()
    }
}

/// A transport-neutral failure from an exact body-storage authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum BodyStorageChargeError {
    /// The request's configured quota-subject capacity cannot accept the bytes.
    #[error("quota-subject body storage capacity exceeded")]
    QuotaSubjectCapacityExceeded,
    /// The configured process-global capacity cannot accept the bytes.
    #[error("global body storage capacity exceeded")]
    GlobalCapacityExceeded,
    /// The configured retained-storage capacity for this request is exhausted.
    #[error("request body storage capacity exceeded")]
    RequestCapacityExceeded,
    /// The external accounting service could not complete the charge.
    #[error("body storage accounting unavailable")]
    Unavailable,
}

/// Product-owned exact accounting for variable HTTP body and passive observation storage.
///
/// Implementations are pinned to the selected process/quota-subject body pools
/// or independent passive observation byte pool. They must not block or panic, including from [`Self::release`], and
/// failed charges must leave their live counters unchanged. Debug output must
/// not expose the pinned quota identity.
pub trait BodyStorageAccounting: Send + Sync {
    /// Charges allocation capacity plus runtime accounting metadata.
    ///
    /// # Errors
    ///
    /// Returns a scoped capacity error when the product authority cannot
    /// transactionally commit the complete charge. Failure must not change
    /// any live accounting counter.
    fn try_charge(&self, bytes: usize) -> Result<(), BodyStorageChargeError>;

    /// Observes allocator unavailability after a successful charge was rolled back.
    ///
    /// `requested_capacity` is the byte capacity requested from the allocator,
    /// not a configured pool limit. Implementations must not fabricate pool
    /// usage or limit values for this event.
    fn allocation_failed(&self, requested_capacity: usize);

    /// Releases a previously successful charge exactly once.
    fn release(&self, bytes: usize);
}

#[cfg(test)]
#[derive(Debug, Default)]
struct TestBodyStorageAccounting;

#[cfg(test)]
impl BodyStorageAccounting for TestBodyStorageAccounting {
    fn try_charge(&self, _bytes: usize) -> Result<(), BodyStorageChargeError> {
        Ok(())
    }

    fn allocation_failed(&self, _requested_capacity: usize) {}

    fn release(&self, _bytes: usize) {}
}

#[cfg(test)]
pub(crate) fn test_body_budget(capacity_bytes: u64) -> Result<BodyBudget, RuntimeError> {
    BodyBudget::new(
        capacity_bytes,
        Arc::new(TestBodyStorageAccounting),
        BodyRetention::Replayable,
    )
}

/// A single-use capability that activates its paired deferred [`BodyBudget`].
pub struct BodyBudgetActivation {
    state: Weak<Mutex<BodyBudgetState>>,
}

/// An exact-length, budget-reserved body-chunk copy transaction.
pub struct BodyChunkCopy {
    reservation: Option<BodyAllocationReservation>,
    bytes: Vec<u8>,
    expected_length: usize,
    fragment_count: usize,
}

/// A transactional, incrementally populated runtime trailer allocation.
///
/// The builder is deliberately non-cloneable. Every accepted byte and field
/// range is charged to its body budget before allocation or copying, and the
/// complete charge is released if the builder fails or is dropped.
pub struct BodyTrailerCopy {
    reservation: Option<TrailerAllocationReservation>,
    reversed: Option<Box<TrailerNode>>,
    ordered: Option<Box<TrailerNode>>,
    current: Option<TrailerFieldCopy>,
    expected_field_count: usize,
    completed_field_count: usize,
    payload_limit: usize,
    payload_bytes: usize,
    fragment_count: usize,
    reversing: bool,
}

struct TrailerFieldCopy {
    bytes: Vec<u8>,
    expected_length: usize,
    name_end: usize,
}

impl BodyBudget {
    fn attach_body(&self) -> Result<(BodyRetention, BodyBudgetOwner), RuntimeError> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let retention = state.retention.ok_or(RuntimeError::InvalidInput)?;
        state.body_owners = state
            .body_owners
            .checked_add(1)
            .ok_or(RuntimeError::LimitExceeded)?;
        Ok((retention, BodyBudgetOwner(self.clone())))
    }

    /// Creates a positive process-representable storage budget.
    ///
    /// # Errors
    ///
    /// Rejects zero or non-representable capacities.
    pub fn new(
        capacity_bytes: u64,
        accounting: Arc<dyn BodyStorageAccounting>,
        retention: BodyRetention,
    ) -> Result<Self, RuntimeError> {
        let capacity_bytes =
            usize::try_from(capacity_bytes).map_err(|_| RuntimeError::InvalidInput)?;
        if capacity_bytes == 0 {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self(Arc::new(Mutex::new(BodyBudgetState {
            capacity_bytes: Some(capacity_bytes),
            used_bytes: 0,
            accounting: Some(accounting),
            retention: Some(retention),
            body_owners: 0,
            allocation_started: false,
            invariant_violations: 0,
            #[cfg(test)]
            fail_next_body_allocation: false,
        }))))
    }

    /// Creates a cloneable deferred budget and its single-use activation capability.
    ///
    /// The budget rejects copies and body polling until the capability installs
    /// a checked capacity. Zero is valid for a body that requires no storage.
    #[must_use]
    pub fn unarmed(retention: BodyRetention) -> (Self, BodyBudgetActivation) {
        let state = Arc::new(Mutex::new(BodyBudgetState {
            capacity_bytes: None,
            used_bytes: 0,
            accounting: None,
            retention: Some(retention),
            body_owners: 0,
            allocation_started: false,
            invariant_violations: 0,
            #[cfg(test)]
            fail_next_body_allocation: false,
        }));
        (
            Self(Arc::clone(&state)),
            BodyBudgetActivation {
                state: Arc::downgrade(&state),
            },
        )
    }

    /// Computes the exact charged storage for a payload and allocation count.
    ///
    /// # Errors
    ///
    /// Rejects arithmetic overflow or a result that cannot be represented by
    /// the current process.
    pub fn required_storage_bytes(
        payload_bytes: u64,
        allocation_count: u64,
    ) -> Result<u64, RuntimeError> {
        let accounting_bytes =
            u64::try_from(BODY_CHUNK_ACCOUNTING_BYTES).map_err(|_| RuntimeError::LimitExceeded)?;
        let required = allocation_count
            .checked_mul(accounting_bytes)
            .and_then(|metadata| payload_bytes.checked_add(metadata))
            .ok_or(RuntimeError::LimitExceeded)?;
        usize::try_from(required).map_err(|_| RuntimeError::LimitExceeded)?;
        Ok(required)
    }

    /// Computes the maximum simultaneously live variable storage for a
    /// single-pass body forwarded by the shared request adapter.
    ///
    /// The adapter publishes one zero-copy transport owner backed by the
    /// charged runtime chunk and does not poll another single-pass chunk until
    /// that owner is dropped. Trailer storage begins only after data EOF, so
    /// chunk and trailer charges are mutually exclusive and the result is
    /// their maximum, not their sum.
    /// This value is a request-local allocation ceiling and must not be
    /// prepaid against an external authority.
    ///
    /// # Errors
    ///
    /// Rejects zero or over-ceiling chunk sizes, inconsistent trailer bounds,
    /// excessive trailer fields, arithmetic overflow, or a result that cannot
    /// be represented by the current process.
    pub fn maximum_single_pass_live_storage_bytes(
        chunk_bytes: u64,
        trailer_count: u64,
        trailer_bytes: u64,
    ) -> Result<u64, RuntimeError> {
        let maximum_fields =
            u64::try_from(MAX_RUNTIME_BODY_CHUNKS).map_err(|_| RuntimeError::LimitExceeded)?;
        if chunk_bytes == 0
            || chunk_bytes > MAX_RUNTIME_BODY_CHUNK_BYTES
            || (trailer_count == 0) != (trailer_bytes == 0)
            || trailer_count > maximum_fields
            || trailer_bytes > MAX_RUNTIME_TRAILER_BYTES
        {
            return Err(RuntimeError::InvalidInput);
        }
        let chunk = Self::required_storage_bytes(chunk_bytes, 1)?;
        let trailers = if trailer_count == 0 {
            0
        } else {
            let field_accounting = u64::try_from(TRAILER_FIELD_ACCOUNTING_BYTES)
                .map_err(|_| RuntimeError::LimitExceeded)?;
            let allocation_accounting = u64::try_from(TRAILER_ALLOCATION_ACCOUNTING_BYTES)
                .map_err(|_| RuntimeError::LimitExceeded)?;
            let transport_accounting = u64::try_from(TRAILER_TRANSPORT_CHARGE_ACCOUNTING_BYTES)
                .map_err(|_| RuntimeError::LimitExceeded)?;
            trailer_bytes
                .checked_mul(2)
                .and_then(|payload_and_name_copy| {
                    trailer_count
                        .checked_mul(field_accounting)
                        .and_then(|metadata| payload_and_name_copy.checked_add(metadata))
                })
                .and_then(|value| value.checked_add(allocation_accounting))
                .and_then(|value| value.checked_add(transport_accounting))
                .ok_or(RuntimeError::LimitExceeded)?
        };
        let required = chunk.max(trailers);
        usize::try_from(required).map_err(|_| RuntimeError::LimitExceeded)?;
        Ok(required)
    }

    /// Computes the safe maximum capacity for replaying one bounded source body.
    ///
    /// Zero trailer count and bytes mean trailers are denied. A present
    /// canonical replacement contributes one simultaneous final allocation.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent bounds, more than 65,536 source allocations,
    /// arithmetic overflow, or a result not representable by this process.
    pub fn required_replay_storage_bytes(
        source_payload_bytes: u64,
        chunk_bytes: u64,
        trailer_count: u64,
        trailer_bytes: u64,
        canonical_replacement_bytes: Option<u64>,
    ) -> Result<u64, RuntimeError> {
        let maximum_chunks =
            u64::try_from(MAX_RUNTIME_BODY_CHUNKS).map_err(|_| RuntimeError::LimitExceeded)?;
        if chunk_bytes == 0
            || chunk_bytes > MAX_RUNTIME_BODY_CHUNK_BYTES
            || usize::try_from(source_payload_bytes).is_err()
            || canonical_replacement_bytes.is_some_and(|value| usize::try_from(value).is_err())
            || (trailer_count == 0) != (trailer_bytes == 0)
            || trailer_bytes > MAX_RUNTIME_TRAILER_BYTES
            || trailer_count > maximum_chunks
        {
            return Err(RuntimeError::InvalidInput);
        }
        let source_allocations = if source_payload_bytes == 0 {
            0
        } else {
            source_payload_bytes
                .checked_add(chunk_bytes - 1)
                .ok_or(RuntimeError::LimitExceeded)?
                / chunk_bytes
        };
        if source_allocations > maximum_chunks {
            return Err(RuntimeError::LimitExceeded);
        }
        let source = Self::required_storage_bytes(source_payload_bytes, source_allocations)?;
        let trailers = if trailer_count == 0 {
            0
        } else {
            let field_accounting = u64::try_from(TRAILER_FIELD_ACCOUNTING_BYTES)
                .map_err(|_| RuntimeError::LimitExceeded)?;
            let allocation_overhead = u64::try_from(TRAILER_ALLOCATION_ACCOUNTING_BYTES)
                .map_err(|_| RuntimeError::LimitExceeded)?;
            let transport_overhead = u64::try_from(TRAILER_TRANSPORT_CHARGE_ACCOUNTING_BYTES)
                .map_err(|_| RuntimeError::LimitExceeded)?;
            trailer_bytes
                .checked_mul(2)
                .and_then(|payload_and_name_copy| {
                    trailer_count
                        .checked_mul(field_accounting)
                        .and_then(|metadata| payload_and_name_copy.checked_add(metadata))
                })
                .and_then(|value| value.checked_add(allocation_overhead))
                .and_then(|value| value.checked_add(transport_overhead))
                .ok_or(RuntimeError::LimitExceeded)?
        };
        let replacement = match canonical_replacement_bytes {
            Some(0) | None => 0,
            Some(bytes) => Self::required_storage_bytes(bytes, 1)?,
        };
        let required = source
            .checked_add(trailers)
            .and_then(|value| value.checked_add(replacement))
            .ok_or(RuntimeError::LimitExceeded)?;
        usize::try_from(required).map_err(|_| RuntimeError::LimitExceeded)?;
        Ok(required)
    }

    fn try_adjust(&self, current: usize, replacement: usize) -> Result<(), RuntimeError> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(without_current) = state.used_bytes.checked_sub(current) else {
            state.invariant_violations = state.invariant_violations.saturating_add(1);
            let stranded = std::mem::take(&mut state.used_bytes);
            if stranded != 0
                && let Some(accounting) = state.accounting.as_ref().map(Arc::clone)
            {
                accounting.release(stranded);
            }
            return Err(RuntimeError::InvalidInput);
        };
        let Some(projected) = without_current.checked_add(replacement) else {
            return Err(RuntimeError::LimitExceeded);
        };
        let capacity = state.capacity_bytes.ok_or(RuntimeError::InvalidInput)?;
        let Some(accounting) = state.accounting.as_ref().map(Arc::clone) else {
            return Err(RuntimeError::InvalidInput);
        };
        if replacement > current {
            let growth = replacement - current;
            accounting
                .try_charge(growth)
                .map_err(RuntimeError::BodyStorageCharge)?;
            // Shared admission owns the global/quota cause, even when the
            // request-local safety ceiling happens to equal that pool limit.
            // Roll back the provisional shared reservation if only the local
            // ceiling rejects it; no allocation has happened yet.
            if projected > capacity {
                accounting.release(growth);
                return Err(RuntimeError::BodyStorageCharge(
                    BodyStorageChargeError::RequestCapacityExceeded,
                ));
            }
            state.used_bytes = projected;
            state.allocation_started = true;
        } else {
            let shrinkage = current - replacement;
            state.used_bytes = projected;
            if shrinkage != 0 {
                accounting.release(shrinkage);
            }
        }
        Ok(())
    }

    /// Copies one transport-owned byte slice into runtime-owned storage after
    /// atomically reserving its aggregate budget.
    ///
    /// # Errors
    ///
    /// Rejects empty or larger-than-64-KiB slices, an unarmed budget, exhausted
    /// capacity, or allocation failure. Larger chunks use
    /// [`BodyBudget::begin_chunk_copy`] across bounded steps.
    pub fn copy_chunk(&self, bytes: &[u8]) -> Result<BodyChunk, RuntimeError> {
        if bytes.len() > BODY_REPLACEMENT_COPY_BLOCK_BYTES {
            return Err(RuntimeError::LimitExceeded);
        }
        let payload_bytes = u64::try_from(bytes.len()).map_err(|_| RuntimeError::LimitExceeded)?;
        let mut copy = self.begin_chunk_copy(payload_bytes)?;
        copy.push_fragment(bytes)?;
        copy.finish()
    }

    /// Begins one exact-length runtime-owned chunk copy transaction.
    ///
    /// # Errors
    ///
    /// Rejects an unarmed budget, a zero or over-ceiling length, arithmetic
    /// overflow, budget exhaustion, or allocation failure.
    pub fn begin_chunk_copy(&self, expected_length: u64) -> Result<BodyChunkCopy, RuntimeError> {
        if expected_length == 0 || expected_length > MAX_RUNTIME_BODY_CHUNK_BYTES {
            return Err(RuntimeError::InvalidInput);
        }
        let expected_length =
            usize::try_from(expected_length).map_err(|_| RuntimeError::LimitExceeded)?;
        let payload_bytes =
            u64::try_from(expected_length).map_err(|_| RuntimeError::LimitExceeded)?;
        let charged_bytes = usize::try_from(Self::required_storage_bytes(payload_bytes, 1)?)
            .map_err(|_| RuntimeError::LimitExceeded)?;
        let reservation = self.reserve_body_allocation(charged_bytes)?;
        #[cfg(test)]
        if self.take_body_allocation_failure() {
            drop(reservation);
            self.notify_allocation_failed(expected_length)?;
            return Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::Unavailable,
            ));
        }
        let mut owned = Vec::new();
        if owned.try_reserve_exact(expected_length).is_err() || owned.capacity() != expected_length
        {
            drop(owned);
            drop(reservation);
            self.notify_allocation_failed(expected_length)?;
            return Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::Unavailable,
            ));
        }
        Ok(BodyChunkCopy {
            reservation: Some(reservation),
            bytes: owned,
            expected_length,
            fragment_count: 0,
        })
    }

    /// Charges a transient decoder or transform workspace against this budget.
    pub(crate) fn reserve_workspace(
        &self,
        charged_bytes: usize,
    ) -> Result<BodyWorkspaceReservation, RuntimeError> {
        if !self.is_armed() {
            return Err(RuntimeError::InvalidInput);
        }
        self.try_adjust(0, charged_bytes)?;
        Ok(BodyWorkspaceReservation {
            budget: self.clone(),
            charged_bytes,
        })
    }

    #[cfg(test)]
    pub(crate) fn used_bytes_for_test(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .used_bytes
    }

    fn reserve_body_allocation(
        &self,
        charged_bytes: usize,
    ) -> Result<BodyAllocationReservation, RuntimeError> {
        if !self.is_armed() {
            return Err(RuntimeError::InvalidInput);
        }
        self.try_adjust(0, charged_bytes)?;
        Ok(BodyAllocationReservation {
            budget: self.clone(),
            charged_bytes,
            committed: false,
        })
    }

    fn is_armed(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .capacity_bytes
            .is_some()
    }

    fn retention(&self) -> Option<BodyRetention> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retention
    }

    fn notify_allocation_failed(&self, requested_capacity: usize) -> Result<(), RuntimeError> {
        let accounting = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .accounting
            .as_ref()
            .map(Arc::clone)
            .ok_or(RuntimeError::InvalidInput)?;
        accounting.allocation_failed(requested_capacity);
        Ok(())
    }

    #[cfg(test)]
    fn fail_next_body_allocation(&self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fail_next_body_allocation = true;
    }

    #[cfg(test)]
    fn take_body_allocation_failure(&self) -> bool {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let fail = state.fail_next_body_allocation;
        state.fail_next_body_allocation = false;
        fail
    }

    #[cfg(test)]
    fn used_bytes(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .used_bytes
    }

    /// Begins one bounded runtime-owned trailer copy transaction.
    ///
    /// # Errors
    ///
    /// `field_count` is the exact number of fields presented by the source and
    /// `payload_limit` is the checked aggregate name-and-value byte ceiling.
    /// The completed allocation is charged for its exact retained payload and
    /// per-field allocations.
    ///
    /// # Errors
    ///
    /// Rejects an unarmed budget, inconsistent or over-ceiling bounds,
    /// arithmetic overflow, or budget exhaustion.
    pub fn begin_trailer_copy(
        &self,
        field_count: u64,
        payload_limit: u64,
    ) -> Result<BodyTrailerCopy, RuntimeError> {
        let maximum_fields =
            u64::try_from(MAX_RUNTIME_BODY_CHUNKS).map_err(|_| RuntimeError::LimitExceeded)?;
        if field_count == 0
            || payload_limit == 0
            || field_count > maximum_fields
            || payload_limit > MAX_RUNTIME_TRAILER_BYTES
        {
            return Err(RuntimeError::InvalidInput);
        }
        let expected_field_count =
            usize::try_from(field_count).map_err(|_| RuntimeError::LimitExceeded)?;
        let payload_limit =
            usize::try_from(payload_limit).map_err(|_| RuntimeError::LimitExceeded)?;
        let reservation =
            TrailerAllocationReservation::new(self.clone(), TRAILER_ALLOCATION_ACCOUNTING_BYTES)?;
        Ok(BodyTrailerCopy {
            reservation: Some(reservation),
            reversed: None,
            ordered: None,
            current: None,
            expected_field_count,
            completed_field_count: 0,
            payload_limit,
            payload_bytes: 0,
            fragment_count: 0,
            reversing: false,
        })
    }
}

impl BodyChunkCopy {
    /// Copies one bounded fragment into the reserved final allocation.
    ///
    /// Empty fragments count toward the shared fragment ceiling. A failure
    /// immediately rolls back the storage reservation and makes the
    /// transaction unfinishable.
    ///
    /// # Errors
    ///
    /// Rejects a fragment larger than 64 KiB, excessive fragment work,
    /// arithmetic overflow, or bytes beyond the declared exact length.
    pub fn push_fragment(&mut self, fragment: &[u8]) -> Result<(), RuntimeError> {
        if self.reservation.is_none() {
            return Err(RuntimeError::InvalidInput);
        }
        let fragment_count = match self.fragment_count.checked_add(1) {
            Some(value) if value <= MAX_BODY_REPLACEMENT_FRAGMENTS => value,
            _ => return self.fail(RuntimeError::LimitExceeded),
        };
        if fragment.len() > BODY_REPLACEMENT_COPY_BLOCK_BYTES {
            return self.fail(RuntimeError::LimitExceeded);
        }
        let observed_length = match self.bytes.len().checked_add(fragment.len()) {
            Some(value) if value <= self.expected_length => value,
            _ => return self.fail(RuntimeError::InvalidInput),
        };
        self.bytes.extend_from_slice(fragment);
        debug_assert_eq!(self.bytes.len(), observed_length);
        self.fragment_count = fragment_count;
        Ok(())
    }

    /// Finishes the allocation only when the exact declared length was copied.
    ///
    /// # Errors
    ///
    /// A short or previously failed transaction releases its reservation and
    /// returns [`RuntimeError::InvalidInput`].
    pub fn finish(mut self) -> Result<BodyChunk, RuntimeError> {
        if self.bytes.len() != self.expected_length {
            drop(std::mem::take(&mut self.bytes));
            self.reservation.take();
            return Err(RuntimeError::InvalidInput);
        }
        let reservation = self.reservation.take().ok_or(RuntimeError::InvalidInput)?;
        Ok(reservation.finish(std::mem::take(&mut self.bytes)))
    }

    fn fail(&mut self, error: RuntimeError) -> Result<(), RuntimeError> {
        drop(std::mem::take(&mut self.bytes));
        self.reservation.take();
        Err(error)
    }
}

impl BodyTrailerCopy {
    /// Starts one trailer field from a borrowed canonical name and its exact
    /// value length.
    ///
    /// # Errors
    ///
    /// Rejects invalid or forbidden names, nested fields, excessive field or
    /// payload counts, and budget or allocation exhaustion. Any error cancels
    /// the complete transaction.
    pub fn start_field(&mut self, name: &str, value_length: u64) -> Result<(), RuntimeError> {
        if self.reservation.is_none() || self.current.is_some() || self.reversing {
            return self.fail(RuntimeError::InvalidInput);
        }
        if self.completed_field_count >= self.expected_field_count
            || !valid_canonical_header_name(name)
            || header_hygiene::response_trailer_name_is_forbidden(name)
        {
            return self.fail(RuntimeError::InvalidInput);
        }
        let Ok(value_length) = usize::try_from(value_length) else {
            return self.fail(RuntimeError::LimitExceeded);
        };
        let Some(expected_length) = name.len().checked_add(value_length) else {
            return self.fail(RuntimeError::LimitExceeded);
        };
        let Some(projected_payload) = self.payload_bytes.checked_add(expected_length) else {
            return self.fail(RuntimeError::LimitExceeded);
        };
        if projected_payload > self.payload_limit {
            return self.fail(RuntimeError::LimitExceeded);
        }
        let Some(charged) = expected_length.checked_add(TRAILER_FIELD_ACCOUNTING_BYTES) else {
            return self.fail(RuntimeError::LimitExceeded);
        };
        if let Err(error) = self.reserve_additional(charged) {
            return self.fail(error);
        }
        #[cfg(test)]
        {
            let budget = self
                .reservation
                .as_ref()
                .map(|reservation| reservation.budget.clone())
                .ok_or(RuntimeError::InvalidInput)?;
            if budget.take_body_allocation_failure() {
                self.cancel();
                budget.notify_allocation_failed(expected_length)?;
                return Err(RuntimeError::BodyStorageCharge(
                    BodyStorageChargeError::Unavailable,
                ));
            }
        }
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(expected_length).is_err() || bytes.capacity() != expected_length
        {
            drop(bytes);
            let budget = self
                .reservation
                .as_ref()
                .map(|reservation| reservation.budget.clone())
                .ok_or(RuntimeError::InvalidInput)?;
            self.cancel();
            budget.notify_allocation_failed(expected_length)?;
            return Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::Unavailable,
            ));
        }
        bytes.extend_from_slice(name.as_bytes());
        self.payload_bytes = projected_payload;
        self.current = Some(TrailerFieldCopy {
            bytes,
            expected_length,
            name_end: name.len(),
        });
        Ok(())
    }

    /// Copies one borrowed value fragment for the open trailer field.
    ///
    /// Each call accepts at most 64 KiB, so callers can suspend between
    /// fragments without leaving an uncharged allocation live.
    ///
    /// # Errors
    ///
    /// Rejects a missing field, invalid field-value bytes, oversized work,
    /// excessive aggregate payload, and budget or allocation exhaustion. Any
    /// error cancels the complete transaction.
    pub fn push_value_fragment(&mut self, fragment: &[u8]) -> Result<(), RuntimeError> {
        if self.reservation.is_none() || self.current.is_none() || self.reversing {
            return self.fail(RuntimeError::InvalidInput);
        }
        if fragment.is_empty() || fragment.len() > BODY_REPLACEMENT_COPY_BLOCK_BYTES {
            return self.fail(RuntimeError::LimitExceeded);
        }
        self.fragment_count = match self.fragment_count.checked_add(1) {
            Some(value) if value <= MAX_BODY_REPLACEMENT_FRAGMENTS => value,
            _ => return self.fail(RuntimeError::LimitExceeded),
        };
        if HeaderValue::validate(fragment).is_err() {
            return self.fail(RuntimeError::InvalidInput);
        }
        let Some(current) = self.current.as_mut() else {
            return self.fail(RuntimeError::InvalidInput);
        };
        if current
            .bytes
            .len()
            .checked_add(fragment.len())
            .is_none_or(|length| length > current.expected_length)
        {
            return self.fail(RuntimeError::InvalidInput);
        }
        current.bytes.extend_from_slice(fragment);
        Ok(())
    }

    /// Finishes the open trailer field and charges its range metadata.
    ///
    /// # Errors
    ///
    /// Rejects a missing field or budget and allocation exhaustion. Any error
    /// cancels the complete transaction.
    pub fn finish_field(&mut self) -> Result<(), RuntimeError> {
        let Some(current) = self.current.take() else {
            return self.fail(RuntimeError::InvalidInput);
        };
        if current.bytes.len() != current.expected_length {
            return self.fail(RuntimeError::InvalidInput);
        }
        self.reversed = Some(Box::new(TrailerNode {
            bytes: current.bytes.into_boxed_slice(),
            name_end: current.name_end,
            next: self.reversed.take(),
        }));
        self.completed_field_count = match self.completed_field_count.checked_add(1) {
            Some(value) => value,
            None => return self.fail(RuntimeError::LimitExceeded),
        };
        Ok(())
    }

    /// Incrementally commits the ordered immutable trailer list.
    ///
    /// At most 64 list nodes are reversed per call. When more work remains the
    /// current task is self-woken and `Pending` is returned.
    pub fn poll_finish(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<RuntimeTrailers, RuntimeError>> {
        if self.reservation.is_none()
            || self.current.is_some()
            || self.completed_field_count != self.expected_field_count
        {
            return Poll::Ready(self.fail(RuntimeError::InvalidInput));
        }
        self.reversing = true;
        for _ in 0..MAX_RUNTIME_BODY_SOURCE_EVENTS_PER_POLL {
            let Some(mut node) = self.reversed.take() else {
                let Some(reservation) = self.reservation.take() else {
                    return Poll::Ready(self.fail(RuntimeError::InvalidInput));
                };
                let (budget, charged_bytes) = reservation.commit();
                return Poll::Ready(Ok(RuntimeTrailers {
                    allocation: Arc::new(ChargedTrailerAllocation {
                        head: self.ordered.take(),
                        field_count: self.completed_field_count,
                        payload_bytes: self.payload_bytes,
                        budget,
                        charged_bytes,
                    }),
                }));
            };
            self.reversed = node.next.take();
            node.next = self.ordered.take();
            self.ordered = Some(node);
        }
        context.waker().wake_by_ref();
        Poll::Pending
    }

    fn reserve_additional(&mut self, bytes: usize) -> Result<(), RuntimeError> {
        self.reservation
            .as_mut()
            .ok_or(RuntimeError::InvalidInput)?
            .reserve_additional(bytes)
    }

    fn fail<T>(&mut self, error: RuntimeError) -> Result<T, RuntimeError> {
        self.cancel();
        Err(error)
    }

    fn cancel(&mut self) {
        self.current = None;
        drop_trailer_nodes(self.reversed.take());
        drop_trailer_nodes(self.ordered.take());
        self.reservation.take();
    }
}

impl Drop for BodyTrailerCopy {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl BodyBudgetActivation {
    /// Activates the paired deferred budget with a checked capacity.
    ///
    /// # Errors
    ///
    /// Rejects a foreign budget, a dropped budget, a nonrepresentable capacity,
    /// or a budget that is already active.
    pub fn activate(
        self,
        budget: &BodyBudget,
        capacity_bytes: u64,
        accounting: Arc<dyn BodyStorageAccounting>,
    ) -> Result<(), RuntimeError> {
        let capacity_bytes =
            usize::try_from(capacity_bytes).map_err(|_| RuntimeError::InvalidInput)?;
        let state = self.state.upgrade().ok_or(RuntimeError::InvalidInput)?;
        if !Arc::ptr_eq(&state, &budget.0) {
            return Err(RuntimeError::BindingMismatch);
        }
        let mut state = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.capacity_bytes.is_some()
            || state.accounting.is_some()
            || state.retention.is_none()
            || state.used_bytes != 0
        {
            return Err(RuntimeError::InvalidInput);
        }
        state.capacity_bytes = Some(capacity_bytes);
        state.accounting = Some(accounting);
        Ok(())
    }
}

// Exact variable heap layout for a replayable published chunk:
// - the charged allocation plus the strong/weak Arc counters (two words);
// - one BodyChunk slot in RuntimeBody's replay vector;
// - bytes::Owned<PublishedRequestChunk>, containing its refcount (one word),
//   one BodyChunk, the optional publication Arc (one word), and the optional
//   request-publication owner Arc (one word).
// The Bytes handle and request-wide RequestChunkPublication are fixed transport
// workspace; the owner vtable is static. Single-pass safely overcounts the
// replay-vector BodyChunk slot. Therefore five usize words are exact for
// Replayable; the prior four-word projection undercounted the request owner.
const BODY_CHUNK_ACCOUNTING_BYTES: usize = std::mem::size_of::<ChargedBodyAllocation>()
    + 2 * std::mem::size_of::<BodyChunk>()
    + 5 * std::mem::size_of::<usize>();
const TRAILER_ALLOCATION_ACCOUNTING_BYTES: usize =
    std::mem::size_of::<ChargedTrailerAllocation>() + 2 * std::mem::size_of::<usize>();
// Includes one retained node plus the zero-copy transport owner's refcount,
// `RuntimeTrailers` handle, field index, and transport-map entry bookkeeping.
// The owner vtable is static and does not allocate. The separate projection
// allows a second copy of all trailer payload bytes because custom names are
// copied by `http::HeaderName`; runtime charging uses the exact name share.
const TRAILER_FIELD_ACCOUNTING_BYTES: usize = std::mem::size_of::<TrailerNode>()
    + 4 * std::mem::size_of::<usize>()
    + 2 * (std::mem::size_of::<http::HeaderName>()
        + std::mem::size_of::<http::HeaderValue>()
        + std::mem::size_of::<usize>());
const TRAILER_TRANSPORT_CHARGE_ACCOUNTING_BYTES: usize =
    std::mem::size_of::<RuntimeTrailerTransportCharge>() + 2 * std::mem::size_of::<usize>();

struct BodyAllocationReservation {
    budget: BodyBudget,
    charged_bytes: usize,
    committed: bool,
}

struct TrailerAllocationReservation {
    budget: BodyBudget,
    charged_bytes: usize,
    committed: bool,
}

impl TrailerAllocationReservation {
    fn new(budget: BodyBudget, initial_charge: usize) -> Result<Self, RuntimeError> {
        if !budget.is_armed() {
            return Err(RuntimeError::InvalidInput);
        }
        budget.try_adjust(0, initial_charge)?;
        Ok(Self {
            budget,
            charged_bytes: initial_charge,
            committed: false,
        })
    }

    fn reserve_additional(&mut self, additional: usize) -> Result<(), RuntimeError> {
        let replacement = self
            .charged_bytes
            .checked_add(additional)
            .ok_or(RuntimeError::LimitExceeded)?;
        self.budget.try_adjust(self.charged_bytes, replacement)?;
        self.charged_bytes = replacement;
        Ok(())
    }

    fn commit(mut self) -> (BodyBudget, usize) {
        self.committed = true;
        (self.budget.clone(), self.charged_bytes)
    }
}

impl Drop for TrailerAllocationReservation {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.budget.try_adjust(self.charged_bytes, 0);
        }
    }
}

impl BodyAllocationReservation {
    fn finish(mut self, bytes: Vec<u8>) -> BodyChunk {
        let allocation = Arc::new(ChargedBodyAllocation {
            bytes: zeroize::Zeroizing::new(bytes),
            budget: self.budget.clone(),
            charged_bytes: self.charged_bytes,
        });
        self.committed = true;
        BodyChunk {
            end: allocation.bytes.len(),
            allocation,
            start: 0,
        }
    }
}

impl Drop for BodyAllocationReservation {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.budget.try_adjust(self.charged_bytes, 0);
        }
    }
}

/// One budget-charged body allocation; the bytes are zeroized when the
/// allocation is released so a superseded revision never lingers in freed
/// memory.
struct ChargedBodyAllocation {
    bytes: zeroize::Zeroizing<Vec<u8>>,
    budget: BodyBudget,
    charged_bytes: usize,
}

impl Drop for ChargedBodyAllocation {
    fn drop(&mut self) {
        let _ = self.budget.try_adjust(self.charged_bytes, 0);
    }
}

/// One immutable runtime-owned body chunk backed by an aggregate budget permit.
#[derive(Clone)]
pub struct BodyChunk {
    allocation: Arc<ChargedBodyAllocation>,
    start: usize,
    end: usize,
}

impl BodyChunk {
    /// Returns this chunk's exact bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.allocation.bytes[self.start..self.end]
    }

    pub(crate) fn retention(&self) -> Option<BodyRetention> {
        self.allocation.budget.retention()
    }

    fn belongs_to(&self, budget: &BodyBudget) -> bool {
        Arc::ptr_eq(&self.allocation.budget.0, &budget.0)
    }

    fn slice(&self, start: usize, end: usize) -> Self {
        Self {
            allocation: Arc::clone(&self.allocation),
            start: self.start + start,
            end: self.start + end,
        }
    }
}

impl fmt::Debug for BodyChunk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BodyChunk")
            .field("byte_length", &self.as_bytes().len())
            .finish_non_exhaustive()
    }
}

impl PartialEq for BodyChunk {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for BodyChunk {}

struct TrailerNode {
    bytes: Box<[u8]>,
    name_end: usize,
    next: Option<Box<TrailerNode>>,
}

struct ChargedTrailerAllocation {
    head: Option<Box<TrailerNode>>,
    field_count: usize,
    payload_bytes: usize,
    budget: BodyBudget,
    charged_bytes: usize,
}

impl Drop for ChargedTrailerAllocation {
    fn drop(&mut self) {
        drop_trailer_nodes(self.head.take());
        let _ = self.budget.try_adjust(self.charged_bytes, 0);
    }
}

fn drop_trailer_nodes(mut head: Option<Box<TrailerNode>>) {
    while let Some(mut node) = head {
        head = node.next.take();
    }
}

/// One borrowed checked trailer field backed by runtime-owned storage.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RuntimeTrailerField<'a> {
    name: &'a str,
    value: &'a [u8],
}

impl fmt::Debug for RuntimeTrailerField<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuntimeTrailerField")
            .field("name", &self.name)
            .field("value_length", &self.value.len())
            .finish_non_exhaustive()
    }
}

impl<'a> RuntimeTrailerField<'a> {
    /// Returns the canonical lower-case trailer name.
    #[must_use]
    pub const fn name(self) -> &'a str {
        self.name
    }

    /// Returns the byte-exact trailer value.
    #[must_use]
    pub const fn value(self) -> &'a [u8] {
        self.value
    }
}

/// Immutable checked trailers retained under the same aggregate body budget.
#[derive(Clone)]
pub struct RuntimeTrailers {
    allocation: Arc<ChargedTrailerAllocation>,
}

struct RuntimeTrailerIter<'a> {
    next: Option<&'a TrailerNode>,
    remaining: usize,
}

impl<'a> Iterator for RuntimeTrailerIter<'a> {
    type Item = RuntimeTrailerField<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let node = self.next.take()?;
        self.next = node.next.as_deref();
        self.remaining = self.remaining.saturating_sub(1);
        Some(RuntimeTrailerField {
            name: std::str::from_utf8(&node.bytes[..node.name_end])
                .expect("checked header names are ASCII"),
            value: &node.bytes[node.name_end..],
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for RuntimeTrailerIter<'_> {}

impl RuntimeTrailers {
    /// Returns the number of ordered trailer fields.
    #[must_use]
    pub fn len(&self) -> usize {
        self.allocation.field_count
    }

    /// Returns whether no trailers were retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.allocation.field_count == 0
    }

    /// Returns the aggregate name and value payload bytes.
    #[must_use]
    pub fn payload_bytes(&self) -> usize {
        self.allocation.payload_bytes
    }

    /// Iterates ordered borrowed trailer fields without allocation.
    ///
    /// # Panics
    ///
    /// Panics only if the runtime's private trailer allocation invariant is
    /// violated and a checked ASCII header name is internally corrupted.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = RuntimeTrailerField<'_>> {
        RuntimeTrailerIter {
            next: self.allocation.head.as_deref(),
            remaining: self.allocation.field_count,
        }
    }

    fn belongs_to(&self, budget: &BodyBudget) -> bool {
        Arc::ptr_eq(&self.allocation.budget.0, &budget.0)
    }

    pub(crate) fn begin_transport_name_copy(
        &self,
    ) -> Result<Arc<RuntimeTrailerTransportCharge>, RuntimeError> {
        let name_bytes = self.iter().try_fold(0_usize, |total, field| {
            total.checked_add(field.name().len())
        });
        let name_bytes = name_bytes.ok_or(RuntimeError::LimitExceeded)?;
        let charged_bytes = name_bytes
            .checked_add(TRAILER_TRANSPORT_CHARGE_ACCOUNTING_BYTES)
            .ok_or(RuntimeError::LimitExceeded)?;
        self.allocation.budget.try_adjust(0, charged_bytes)?;
        Ok(Arc::new(RuntimeTrailerTransportCharge {
            budget: self.allocation.budget.clone(),
            charged_bytes,
        }))
    }

    pub(crate) fn value_owner(
        &self,
        index: usize,
        transport_charge: Arc<RuntimeTrailerTransportCharge>,
    ) -> Option<RuntimeTrailerValueOwner> {
        self.iter().nth(index)?;
        Some(RuntimeTrailerValueOwner {
            trailers: self.clone(),
            index,
            _transport_charge: transport_charge,
        })
    }
}

pub(crate) struct RuntimeTrailerTransportCharge {
    budget: BodyBudget,
    charged_bytes: usize,
}

impl Drop for RuntimeTrailerTransportCharge {
    fn drop(&mut self) {
        let _ = self.budget.try_adjust(self.charged_bytes, 0);
    }
}

pub(crate) struct RuntimeTrailerValueOwner {
    trailers: RuntimeTrailers,
    index: usize,
    _transport_charge: Arc<RuntimeTrailerTransportCharge>,
}

impl AsRef<[u8]> for RuntimeTrailerValueOwner {
    fn as_ref(&self) -> &[u8] {
        self.trailers
            .iter()
            .nth(self.index)
            .map_or(&[], |field| field.value())
    }
}

impl fmt::Debug for RuntimeTrailers {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuntimeTrailers")
            .field("field_count", &self.len())
            .field("payload_bytes", &self.payload_bytes())
            .finish_non_exhaustive()
    }
}

/// Checked bounds attached to one runtime-owned byte stream.
///
/// Source and canonical bytes are cumulative streaming ceilings up to 64 GiB;
/// chunk and trailer allocations retain their independent 1 GiB ceilings.
/// Body-idle intervals use the shared forwarding ceiling of 24 hours.
/// [`RuntimeBody::new`] additionally restricts replayable streams to the
/// retained-body ceiling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BodyBounds {
    current_source_bytes: u64,
    canonical_bytes: u64,
    chunk_bytes: u64,
    trailer_count: u64,
    trailer_bytes: u64,
    idle_millis: u64,
}

impl BodyBounds {
    /// Creates positive body bounds.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidInput`] for zero or inconsistent bounds.
    pub const fn new(
        current_source_bytes: u64,
        canonical_bytes: u64,
        chunk_bytes: u64,
        trailer_count: u64,
        trailer_bytes: u64,
        idle_millis: u64,
    ) -> Result<Self, RuntimeError> {
        if current_source_bytes == 0
            || canonical_bytes == 0
            || chunk_bytes == 0
            || idle_millis == 0
            || chunk_bytes > current_source_bytes
            || chunk_bytes > canonical_bytes
            || (trailer_count == 0) != (trailer_bytes == 0)
            || current_source_bytes > MAX_RUNTIME_STREAMING_BODY_BYTES
            || canonical_bytes > MAX_RUNTIME_STREAMING_BODY_BYTES
            || chunk_bytes > MAX_RUNTIME_BODY_CHUNK_BYTES
            || trailer_bytes > MAX_RUNTIME_TRAILER_BYTES
            || trailer_count > MAX_RUNTIME_BODY_CHUNKS as u64
            || idle_millis > MAX_FORWARDING_TIMEOUT_MS
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            current_source_bytes,
            canonical_bytes,
            chunk_bytes,
            trailer_count,
            trailer_bytes,
            idle_millis,
        })
    }

    /// Returns the active source byte ceiling.
    #[must_use]
    pub const fn current_source_bytes(self) -> u64 {
        self.current_source_bytes
    }

    /// Returns the canonical transformation byte ceiling.
    #[must_use]
    pub const fn canonical_bytes(self) -> u64 {
        self.canonical_bytes
    }

    /// Returns the per-chunk byte ceiling.
    #[must_use]
    pub const fn chunk_bytes(self) -> u64 {
        self.chunk_bytes
    }

    /// Returns the trailer-field count ceiling.
    #[must_use]
    pub const fn trailer_count(self) -> u64 {
        self.trailer_count
    }

    /// Returns the aggregate trailer name/value byte ceiling.
    #[must_use]
    pub const fn trailer_bytes(self) -> u64 {
        self.trailer_bytes
    }

    /// Returns the idle interval in milliseconds.
    #[must_use]
    pub const fn idle_millis(self) -> u64 {
        self.idle_millis
    }
}

/// One event produced by a [`BodySource`].
#[derive(Debug, Eq, PartialEq)]
pub enum BodySourceEvent {
    /// New nonempty source bytes arrived; any chunk made from them follows this event.
    Progress,
    /// One nonempty budget-backed chunk is ready.
    Chunk(BodyChunk),
    /// The data stream reached end-of-stream.
    End,
}

/// An asynchronous producer consumed exclusively by [`RuntimeBody`].
pub trait BodySource: Send {
    /// Resumes after a recoverable storage-capacity failure without losing source bytes.
    ///
    /// Implementations return true only when the next poll retries the exact failed
    /// chunk or trailer transaction. Other failures must remain terminal.
    #[must_use]
    fn resume_after_capacity(self: Pin<&mut Self>) -> bool {
        false
    }

    /// Polls the next source-progress, chunk, end-of-stream, or sanitized error.
    ///
    /// Implementations report [`BodySourceEvent::Progress`] once before any
    /// chunk produced from newly accepted nonempty source bytes. Delivering a
    /// buffered chunk or end-of-stream does not report progress.
    fn poll_next(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        budget: &BodyBudget,
    ) -> Poll<Result<BodySourceEvent, RuntimeError>>;

    /// Polls the optional final trailer block after the data stream reaches
    /// end-of-stream. Implementations use [`BodyBudget::begin_trailer_copy`]
    /// before returning fields.
    fn poll_trailers(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        budget: &BodyBudget,
    ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BodyProgress {
    Unobserved,
    Partial,
    AwaitingTrailers,
    Complete,
    Failed,
}

/// Storage-retention behavior fixed before the first source poll.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BodyRetention {
    /// Deliver each chunk once without retaining a replay copy.
    SinglePass,
    /// Retain observed chunks and trailers for bounded replay or replacement.
    Replayable,
}

#[derive(Default)]
pub(crate) struct HttpRequestTrailerGuard {
    pub(crate) forbidden: std::sync::atomic::AtomicBool,
    pub(crate) seen: std::sync::atomic::AtomicBool,
}

#[derive(Default)]
pub(crate) struct RequestTrailerState {
    pub(crate) guard: Option<Arc<HttpRequestTrailerGuard>>,
    pub(crate) declared: bool,
    pub(crate) forbidden: bool,
}

/// An owned bounded asynchronous request or response byte stream.
pub struct RuntimeBody {
    ingress_header_policy: HttpIngressHeaderPolicy,
    request_trailers: RequestTrailerState,
    source: Pin<Box<dyn BodySource>>,
    bounds: BodyBounds,
    clock: Arc<dyn Clock>,
    budget: BodyBudget,
    retention: BodyRetention,
    absolute_deadline_millis: u64,
    idle_deadline_millis: u64,
    absolute_timer: BoxFuture<'static, ()>,
    idle_timer: BoxFuture<'static, ()>,
    progress: BodyProgress,
    observed_chunks: Vec<BodyChunk>,
    observed_chunk_reallocations: usize,
    observed_bytes: u64,
    single_pass_digest: Option<Sha256>,
    complete_single_pass_observation: Option<BodyObservation>,
    consecutive_source_progress_events: usize,
    trailers: Option<RuntimeTrailers>,
    replay_chunk_index: usize,
    replay_offset: usize,
    replayed_trailers: bool,
    terminal_error: Option<RuntimeError>,
    source_polled: bool,
    capacity_prefix: VecDeque<BodyChunk>,
    capacity_pending_chunk: Option<BodyChunk>,
    capacity_failed_progress: Option<BodyProgress>,
    capacity_forwarding_unobserved: bool,
    transport_bounds_before_promotion: Option<BodyBounds>,
    budget_owner: BodyBudgetOwner,
}

impl RuntimeBody {
    /// Stops optional complete-body evaluation without losing its observed
    /// prefix or relaxing the original transport deadlines and resource bounds.
    fn resume_after_processing_timeout(&mut self) -> Result<(), RuntimeError> {
        if self.terminal_error.is_some() || self.retention != BodyRetention::Replayable {
            return Err(RuntimeError::InvalidInput);
        }
        if matches!(
            self.progress,
            BodyProgress::Unobserved | BodyProgress::Complete
        ) {
            return Ok(());
        }
        // Preserve the budget identity: a source may own an unfinished chunk
        // copy across polls. Swapping budgets would invalidate that exact chunk.
        // No capacity failure occurred, so reducing retention needs no new budget.
        {
            let mut state = self
                .budget
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.body_owners != 1 || state.retention != Some(BodyRetention::Replayable) {
                return Err(RuntimeError::InvalidInput);
            }
            state.retention = Some(BodyRetention::SinglePass);
        }
        let mut digest = Sha256::new();
        for chunk in &self.observed_chunks {
            digest.update(chunk.as_bytes());
        }
        self.capacity_prefix = std::mem::take(&mut self.observed_chunks).into();
        self.retention = BodyRetention::SinglePass;
        self.single_pass_digest = Some(digest);
        self.capacity_forwarding_unobserved = true;
        if let Some(bounds) = self.transport_bounds_before_promotion.take() {
            self.bounds = bounds;
        }
        Ok(())
    }

    fn resume_capacity_with_budget(&mut self, budget: BodyBudget) -> Result<(), RuntimeError> {
        let Some(RuntimeError::BodyStorageCharge(reason)) = self.terminal_error else {
            return Err(RuntimeError::InvalidInput);
        };
        if self.capacity_pending_chunk.is_none() && !self.source.as_mut().resume_after_capacity() {
            return Err(RuntimeError::BodyStorageCharge(reason));
        }
        let (retention, owner) = budget.attach_body()?;
        if retention != BodyRetention::SinglePass || !budget.is_armed() {
            return Err(RuntimeError::InvalidInput);
        }
        let mut digest = Sha256::new();
        for chunk in &self.observed_chunks {
            digest.update(chunk.as_bytes());
        }
        if let Some(chunk) = &self.capacity_pending_chunk {
            digest.update(chunk.as_bytes());
            self.observed_bytes = self
                .observed_bytes
                .checked_add(chunk.as_bytes().len() as u64)
                .ok_or(RuntimeError::LimitExceeded)?;
        }
        self.capacity_prefix = std::mem::take(&mut self.observed_chunks).into();
        self.budget = budget;
        self.budget_owner = owner;
        self.retention = BodyRetention::SinglePass;
        self.single_pass_digest = Some(digest);
        self.terminal_error = None;
        self.capacity_forwarding_unobserved = true;
        if let Some(bounds) = self.transport_bounds_before_promotion.take() {
            self.bounds = bounds;
        }
        self.progress = self
            .capacity_failed_progress
            .take()
            .unwrap_or(BodyProgress::Partial);
        Ok(())
    }

    /// Wraps a source with source, canonical, chunk, idle, and deadline bounds.
    ///
    /// # Errors
    ///
    /// Rejects a deadline that has already elapsed or a body bound that cannot
    /// be represented by this process. Replayable bodies also reject source or
    /// canonical bounds above the retained-body ceiling.
    pub fn new(
        source: Pin<Box<dyn BodySource>>,
        bounds: BodyBounds,
        clock: Arc<dyn Clock>,
        budget: BodyBudget,
        absolute_deadline_millis: u64,
    ) -> Result<Self, RuntimeError> {
        let now = clock.monotonic_millis();
        let (retention, budget_owner) = budget.attach_body()?;
        if absolute_deadline_millis <= now
            || usize::try_from(bounds.current_source_bytes()).is_err()
            || usize::try_from(bounds.canonical_bytes()).is_err()
            || (retention == BodyRetention::Replayable
                && (usize::try_from(bounds.current_source_bytes()).is_err()
                    || usize::try_from(bounds.canonical_bytes()).is_err()))
        {
            return Err(RuntimeError::InvalidInput);
        }
        let idle_deadline_millis = now.saturating_add(bounds.idle_millis());
        let absolute_timer = clock.sleep_until(absolute_deadline_millis);
        let idle_timer = clock.sleep_until(idle_deadline_millis);
        Ok(Self {
            ingress_header_policy: HttpIngressHeaderPolicy::default(),
            request_trailers: RequestTrailerState::default(),
            source,
            bounds,
            clock,
            budget,
            retention,
            absolute_deadline_millis,
            idle_deadline_millis,
            absolute_timer,
            idle_timer,
            progress: BodyProgress::Unobserved,
            observed_chunks: Vec::new(),
            observed_chunk_reallocations: 0,
            observed_bytes: 0,
            single_pass_digest: (retention == BodyRetention::SinglePass).then(Sha256::new),
            complete_single_pass_observation: None,
            consecutive_source_progress_events: 0,
            trailers: None,
            replay_chunk_index: 0,
            replay_offset: 0,
            replayed_trailers: false,
            terminal_error: None,
            source_polled: false,
            capacity_prefix: VecDeque::new(),
            capacity_pending_chunk: None,
            capacity_failed_progress: None,
            capacity_forwarding_unobserved: false,
            transport_bounds_before_promotion: None,
            budget_owner,
        })
    }

    /// Builds a deterministic source from already owned chunks.
    ///
    /// # Errors
    ///
    /// Returns the same constructor errors as [`RuntimeBody::new`].
    pub fn from_chunks(
        chunks: Vec<Vec<u8>>,
        bounds: BodyBounds,
        clock: Arc<dyn Clock>,
        budget: BodyBudget,
        absolute_deadline_millis: u64,
    ) -> Result<Self, RuntimeError> {
        Self::new(
            Box::pin(ChunkSource {
                chunks: chunks.into(),
                pending_chunk: None,
                pending_copy: None,
                copy_offset: 0,
            }),
            bounds,
            clock,
            budget,
            absolute_deadline_millis,
        )
    }

    fn promote_to_replayable(
        &mut self,
        max_source_bytes: u64,
        max_canonical_bytes: u64,
        retained_capacity_bytes: u64,
    ) -> Result<(), RuntimeError> {
        let retained_capacity_bytes =
            usize::try_from(retained_capacity_bytes).map_err(|_| RuntimeError::InvalidInput)?;
        if retained_capacity_bytes == 0 {
            return Err(RuntimeError::InvalidInput);
        }
        let now = self.clock.monotonic_millis();
        if now >= self.absolute_deadline_millis {
            return Err(RuntimeError::DeadlineExceeded);
        }
        if now >= self.idle_deadline_millis {
            return Err(RuntimeError::RequestBodyIdleDeadlineExceeded);
        }
        if self.retention != BodyRetention::SinglePass
            || self.progress != BodyProgress::Unobserved
            || self.source_polled
            || max_source_bytes > self.bounds.current_source_bytes()
            || max_canonical_bytes > self.bounds.canonical_bytes()
            || usize::try_from(max_source_bytes).is_err()
            || usize::try_from(max_canonical_bytes).is_err()
        {
            return Err(RuntimeError::InvalidInput);
        }
        let bounds = BodyBounds::new(
            max_source_bytes,
            max_canonical_bytes,
            self.bounds
                .chunk_bytes()
                .min(max_source_bytes)
                .min(max_canonical_bytes),
            self.bounds.trailer_count(),
            self.bounds.trailer_bytes(),
            self.bounds.idle_millis(),
        )?;
        let mut state = self
            .budget
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.retention != Some(BodyRetention::SinglePass)
            || state.body_owners != 1
            || state.allocation_started
            || state.used_bytes != 0
            || state.capacity_bytes.is_none()
            || state.accounting.is_none()
        {
            return Err(RuntimeError::InvalidInput);
        }
        state.capacity_bytes = Some(retained_capacity_bytes);
        state.retention = Some(BodyRetention::Replayable);
        self.retention = BodyRetention::Replayable;
        self.transport_bounds_before_promotion = Some(self.bounds);
        self.bounds = bounds;
        self.single_pass_digest = None;
        Ok(())
    }

    /// Returns the enforced body bounds.
    #[must_use]
    pub const fn bounds(&self) -> BodyBounds {
        self.bounds
    }

    /// Returns the storage-retention mode selected before polling.
    #[must_use]
    pub const fn retention(&self) -> BodyRetention {
        self.retention
    }

    /// Polls one bounded chunk.
    ///
    /// Once a limit, deadline, or source error occurs, all later polls return
    /// the same terminal error.
    #[allow(clippy::too_many_lines)]
    pub fn poll_next_chunk(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<BodyChunk>, RuntimeError>> {
        if let Some(error) = self.terminal_error {
            return Poll::Ready(Err(error));
        }
        self.capacity_forwarding_unobserved = false;
        if !self.capacity_prefix.is_empty() || self.capacity_pending_chunk.is_some() {
            let now = self.clock.monotonic_millis();
            if now >= self.absolute_deadline_millis
                || self.absolute_timer.as_mut().poll(context).is_ready()
            {
                return self.fail(RuntimeError::DeadlineExceeded);
            }
            if now >= self.idle_deadline_millis || self.idle_timer.as_mut().poll(context).is_ready()
            {
                return self.fail(RuntimeError::RequestBodyIdleDeadlineExceeded);
            }
            return Poll::Ready(Ok(self
                .capacity_prefix
                .pop_front()
                .or_else(|| self.capacity_pending_chunk.take())));
        }
        if self.progress == BodyProgress::Complete {
            return Poll::Ready(Ok(None));
        }
        if self.progress == BodyProgress::AwaitingTrailers {
            return Poll::Ready(Ok(None));
        }
        if !self.budget.is_armed() {
            return self.fail(RuntimeError::InvalidInput);
        }
        for _ in 0..MAX_RUNTIME_BODY_SOURCE_EVENTS_PER_POLL {
            let now = self.clock.monotonic_millis();
            if now >= self.absolute_deadline_millis {
                return self.fail(RuntimeError::DeadlineExceeded);
            }
            if now >= self.idle_deadline_millis {
                return self.fail(RuntimeError::RequestBodyIdleDeadlineExceeded);
            }
            if self.absolute_timer.as_mut().poll(context).is_ready() {
                return self.fail(RuntimeError::DeadlineExceeded);
            }
            if self.idle_timer.as_mut().poll(context).is_ready() {
                return self.fail(RuntimeError::RequestBodyIdleDeadlineExceeded);
            }
            self.source_polled = true;
            match self.source.as_mut().poll_next(context, &self.budget) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return self.fail(error),
                Poll::Ready(Ok(BodySourceEvent::End)) => {
                    self.progress = BodyProgress::AwaitingTrailers;
                    return Poll::Ready(Ok(None));
                }
                Poll::Ready(Ok(BodySourceEvent::Progress)) => {
                    self.consecutive_source_progress_events =
                        self.consecutive_source_progress_events.saturating_add(1);
                    if self.consecutive_source_progress_events
                        > MAX_RUNTIME_CONSECUTIVE_BODY_SOURCE_PROGRESS_EVENTS
                    {
                        return self.fail(RuntimeError::LimitExceeded);
                    }
                    let progress_now = self.clock.monotonic_millis();
                    if progress_now >= self.absolute_deadline_millis
                        || self.absolute_timer.as_mut().poll(context).is_ready()
                    {
                        return self.fail(RuntimeError::DeadlineExceeded);
                    }
                    self.idle_deadline_millis =
                        progress_now.saturating_add(self.bounds.idle_millis());
                    self.idle_timer = self.clock.sleep_until(self.idle_deadline_millis);
                }
                Poll::Ready(Ok(BodySourceEvent::Chunk(chunk))) => {
                    if !chunk.belongs_to(&self.budget) {
                        return self.fail(RuntimeError::InvalidInput);
                    }
                    let chunk_len = u64::try_from(chunk.as_bytes().len()).unwrap_or(u64::MAX);
                    let projected = self.observed_bytes.checked_add(chunk_len);
                    if chunk_len == 0
                        || chunk_len > self.bounds.chunk_bytes()
                        || projected.is_none_or(|value| value > self.bounds.current_source_bytes())
                    {
                        return self.fail(RuntimeError::LimitExceeded);
                    }
                    if self.retention == BodyRetention::Replayable
                        && self.observed_chunks.len() >= MAX_RUNTIME_BODY_CHUNKS
                    {
                        self.capacity_failed_progress = Some(self.progress);
                        self.capacity_pending_chunk = Some(chunk);
                        return self.fail(RuntimeError::BodyStorageCharge(
                            BodyStorageChargeError::Unavailable,
                        ));
                    }
                    if self.retention == BodyRetention::Replayable
                        && self.observed_chunks.len() == self.observed_chunks.capacity()
                    {
                        let additional = self.observed_chunks.capacity().max(1);
                        if self.observed_chunks.try_reserve_exact(additional).is_err() {
                            let requested_capacity =
                                additional.saturating_mul(std::mem::size_of::<BodyChunk>());
                            self.capacity_pending_chunk = Some(chunk);
                            if let Err(error) =
                                self.budget.notify_allocation_failed(requested_capacity)
                            {
                                return self.fail(error);
                            }
                            return self.fail(RuntimeError::BodyStorageCharge(
                                BodyStorageChargeError::Unavailable,
                            ));
                        }
                        self.observed_chunk_reallocations =
                            self.observed_chunk_reallocations.saturating_add(1);
                    }
                    self.consecutive_source_progress_events = 0;
                    match self.retention {
                        BodyRetention::Replayable => self.observed_chunks.push(chunk.clone()),
                        BodyRetention::SinglePass => {
                            let Some(digest) = self.single_pass_digest.as_mut() else {
                                return self.fail(RuntimeError::InvalidInput);
                            };
                            digest.update(chunk.as_bytes());
                        }
                    }
                    self.observed_bytes = projected.unwrap_or(u64::MAX);
                    self.progress = BodyProgress::Partial;
                    return Poll::Ready(Ok(Some(chunk)));
                }
            }
        }
        context.waker().wake_by_ref();
        Poll::Pending
    }

    /// Polls and retains the optional final trailer block after data EOF.
    pub fn poll_trailers(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
        if let Some(error) = self.terminal_error {
            return Poll::Ready(Err(error));
        }
        if self.progress == BodyProgress::Complete {
            return Poll::Ready(Ok(self.trailers.clone()));
        }
        if self.progress != BodyProgress::AwaitingTrailers {
            return self.fail(RuntimeError::InvalidInput);
        }
        if !self.budget.is_armed() {
            return self.fail(RuntimeError::InvalidInput);
        }
        let now = self.clock.monotonic_millis();
        if now >= self.absolute_deadline_millis {
            return self.fail(RuntimeError::DeadlineExceeded);
        }
        if now >= self.idle_deadline_millis {
            return self.fail(RuntimeError::RequestBodyIdleDeadlineExceeded);
        }
        if self.absolute_timer.as_mut().poll(context).is_ready() {
            return self.fail(RuntimeError::DeadlineExceeded);
        }
        if self.idle_timer.as_mut().poll(context).is_ready() {
            return self.fail(RuntimeError::RequestBodyIdleDeadlineExceeded);
        }
        match self.source.as_mut().poll_trailers(context, &self.budget) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => self.fail(error),
            Poll::Ready(Ok(trailers)) => {
                if self.request_trailers.forbidden && trailers.is_some() {
                    return self.fail(RuntimeError::RequestRejected);
                }
                if let Some(value) = &trailers {
                    let count = u64::try_from(value.len()).unwrap_or(u64::MAX);
                    let bytes = u64::try_from(value.payload_bytes()).unwrap_or(u64::MAX);
                    if !value.belongs_to(&self.budget)
                        || count > self.bounds.trailer_count()
                        || bytes > self.bounds.trailer_bytes()
                    {
                        return self.fail(RuntimeError::LimitExceeded);
                    }
                }
                if self.retention == BodyRetention::Replayable {
                    self.trailers.clone_from(&trailers);
                } else {
                    self.trailers = None;
                    let Some(digest) = self.single_pass_digest.take() else {
                        return self.fail(RuntimeError::InvalidInput);
                    };
                    let digest = digest.finalize().into();
                    self.complete_single_pass_observation = Some(BodyObservation::complete_digest(
                        self.observed_bytes,
                        digest,
                    ));
                }
                self.progress = BodyProgress::Complete;
                Poll::Ready(Ok(trailers))
            }
        }
    }

    fn fail<T>(&mut self, error: RuntimeError) -> Poll<Result<T, RuntimeError>> {
        if matches!(error, RuntimeError::BodyStorageCharge(_)) {
            self.capacity_failed_progress = Some(self.progress);
        }
        self.progress = BodyProgress::Failed;
        self.terminal_error = Some(error);
        Poll::Ready(Err(error))
    }

    fn observation(&self) -> Result<BodyObservation, RuntimeError> {
        // Capacity recovery reconstructs the intact entity from its retained
        // prefix and exact unread source. Until the first outbound poll this
        // source can bind like any other unobserved single-pass entity.
        if self.capacity_forwarding_unobserved && self.terminal_error.is_none() {
            return Ok(BodyObservation::unobserved());
        }
        match self.progress {
            BodyProgress::Unobserved => Ok(BodyObservation::unobserved()),
            BodyProgress::Complete => match self.retention {
                BodyRetention::Replayable => Ok(BodyObservation::complete_fragments(
                    self.observed_chunks.iter().map(BodyChunk::as_bytes),
                )),
                BodyRetention::SinglePass => self
                    .complete_single_pass_observation
                    .ok_or(RuntimeError::InvalidInput),
            },
            BodyProgress::Partial | BodyProgress::AwaitingTrailers => {
                Err(RuntimeError::PartialBody)
            }
            BodyProgress::Failed => {
                Err(self.terminal_error.unwrap_or(RuntimeError::ServiceFailure))
            }
        }
    }

    fn next_replay_chunk(&mut self) -> Result<Option<BodyChunk>, RuntimeError> {
        if self.retention != BodyRetention::Replayable {
            return Err(RuntimeError::InvalidInput);
        }
        if self.progress != BodyProgress::Complete {
            return Err(
                if matches!(
                    self.progress,
                    BodyProgress::Partial | BodyProgress::AwaitingTrailers
                ) {
                    RuntimeError::PartialBody
                } else {
                    RuntimeError::InvalidInput
                },
            );
        }
        if self.clock.monotonic_millis() >= self.absolute_deadline_millis {
            return Err(RuntimeError::DeadlineExceeded);
        }
        if self.replay_chunk_index == self.observed_chunks.len() {
            return Ok(None);
        }
        let chunk_bytes =
            usize::try_from(self.bounds.chunk_bytes()).map_err(|_| RuntimeError::LimitExceeded)?;
        let source = &self.observed_chunks[self.replay_chunk_index];
        let end = self
            .replay_offset
            .saturating_add(chunk_bytes)
            .min(source.as_bytes().len());
        let chunk = source.slice(self.replay_offset, end);
        if end == source.as_bytes().len() {
            self.replay_chunk_index += 1;
            self.replay_offset = 0;
        } else {
            self.replay_offset = end;
        }
        Ok(Some(chunk))
    }

    fn replay_trailers(&mut self) -> Result<Option<RuntimeTrailers>, RuntimeError> {
        if self.retention != BodyRetention::Replayable {
            return Err(RuntimeError::InvalidInput);
        }
        if self.progress != BodyProgress::Complete {
            return Err(RuntimeError::PartialBody);
        }
        if self.clock.monotonic_millis() >= self.absolute_deadline_millis {
            return Err(RuntimeError::DeadlineExceeded);
        }
        if self.replay_chunk_index != self.observed_chunks.len() || self.replayed_trailers {
            return Err(RuntimeError::InvalidInput);
        }
        self.replayed_trailers = true;
        Ok(self.trailers.clone())
    }
}

struct ChunkSource {
    chunks: VecDeque<Vec<u8>>,
    pending_chunk: Option<Vec<u8>>,
    pending_copy: Option<BodyChunkCopy>,
    copy_offset: usize,
}

impl BodySource for ChunkSource {
    fn resume_after_capacity(self: Pin<&mut Self>) -> bool {
        self.pending_chunk.is_some() && self.pending_copy.is_none()
    }

    fn poll_next(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        budget: &BodyBudget,
    ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
        if let Some(chunk) = self.pending_chunk.take() {
            if self.pending_copy.is_none() {
                let length = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                self.pending_copy = match budget.begin_chunk_copy(length) {
                    Ok(copy) => Some(copy),
                    Err(error) => {
                        self.pending_chunk = Some(chunk);
                        return Poll::Ready(Err(error));
                    }
                };
            }
            let end = self
                .copy_offset
                .saturating_add(BODY_REPLACEMENT_COPY_BLOCK_BYTES)
                .min(chunk.len());
            let fragment = &chunk[self.copy_offset..end];
            if let Err(error) = self
                .pending_copy
                .as_mut()
                .expect("pending chunk has a copy transaction")
                .push_fragment(fragment)
            {
                return Poll::Ready(Err(error));
            }
            self.copy_offset = end;
            if end == chunk.len() {
                self.copy_offset = 0;
                let copy = self
                    .pending_copy
                    .take()
                    .expect("completed chunk has a copy transaction");
                return Poll::Ready(copy.finish().map(BodySourceEvent::Chunk));
            }
            self.pending_chunk = Some(chunk);
            context.waker().wake_by_ref();
            return Poll::Pending;
        }
        match self.chunks.pop_front() {
            Some(chunk) if chunk.is_empty() => Poll::Ready(Err(RuntimeError::LimitExceeded)),
            Some(chunk) => {
                self.pending_chunk = Some(chunk);
                Poll::Ready(Ok(BodySourceEvent::Progress))
            }
            None => Poll::Ready(Ok(BodySourceEvent::End)),
        }
    }

    fn poll_trailers(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        _budget: &BodyBudget,
    ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
        Poll::Ready(Ok(None))
    }
}

/// A charged transient workspace released when dropped.
pub(crate) struct BodyWorkspaceReservation {
    budget: BodyBudget,
    charged_bytes: usize,
}

impl BodyWorkspaceReservation {
    /// Grows or shrinks the charged workspace to exactly `charged_bytes`.
    pub(crate) fn resize(&mut self, charged_bytes: usize) -> Result<(), RuntimeError> {
        self.budget.try_adjust(self.charged_bytes, charged_bytes)?;
        self.charged_bytes = charged_bytes;
        Ok(())
    }
}

impl Drop for BodyWorkspaceReservation {
    fn drop(&mut self) {
        let _ = self.budget.try_adjust(self.charged_bytes, 0);
    }
}

/// A single-use capability binding one provider invocation to its admitted request lineage.
pub struct ProviderRequestLineage {
    request_brand: Arc<()>,
    admitted_revision: u64,
}

/// One admitted request with an unforgeable brand and monotonic revision.
pub struct RuntimeRequest {
    facts: InterceptedRequestFacts,
    peer_ip: IpAddr,
    header_facts: PolicyHeaderFacts,
    brand: Arc<()>,
    revision: u64,
    representation: BodyRepresentation,
    body: RuntimeBody,
    absolute_deadline_millis: u64,
    identity: Arc<access_identity::IdentityContext>,
    execution_context: Option<access_execution_context::ExecutionContext>,
    forwarding_publication_fence: Option<publication_fence::SharedPublicationFence>,
    identity_provenance: HttpIdentityProvenance,
}

impl RuntimeRequest {
    /// The revision assigned to newly admitted request facts.
    pub const INITIAL_REVISION: u64 = 1;

    /// Creates a request from complete checked ingress and admitted identity
    /// state.
    ///
    /// # Errors
    ///
    /// Rejects unsorted or duplicate sensitive-header presence names and a body
    /// whose deadline differs from the request deadline.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        facts: InterceptedRequestFacts,
        peer_ip: IpAddr,
        header_facts: PolicyHeaderFacts,
        representation: BodyRepresentation,
        body: RuntimeBody,
        absolute_deadline_millis: u64,
        identity: Arc<access_identity::IdentityContext>,
        execution_context: Option<access_execution_context::ExecutionContext>,
        identity_provenance: HttpIdentityProvenance,
    ) -> Result<Self, RuntimeError> {
        if identity_provenance
            .asserted_subject()
            .is_some_and(|evidence| {
                access_identity::identity_binding(identity.as_ref())
                    .ok()
                    .as_ref()
                    != Some(evidence.expected_identity_binding())
            })
        {
            return Err(RuntimeError::BindingMismatch);
        }
        if facts.headers() != header_facts.ordinary_headers()
            || body.absolute_deadline_millis != absolute_deadline_millis
            || (representation == BodyRepresentation::CanonicalIdentity
                && (facts
                    .headers()
                    .iter()
                    .any(|field| canonical_identity_forbidden_header(field.name().as_str()))
                    || header_facts
                        .sensitive_header_presence()
                        .iter()
                        .any(|name| canonical_identity_forbidden_header(name.as_str()))))
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            facts,
            peer_ip,
            header_facts,
            brand: Arc::new(()),
            revision: Self::INITIAL_REVISION,
            representation,
            body,
            absolute_deadline_millis,
            identity,
            execution_context,
            forwarding_publication_fence: None,
            identity_provenance,
        })
    }

    /// Reports whether ingress carried any Trailer declaration before sanitization.
    #[must_use]
    pub const fn request_trailers_declared(&self) -> bool {
        self.body.request_trailers.declared
    }

    /// Forbids request trailer declarations and every actual trailer frame.
    ///
    /// This restriction is permanent for this request and can be reapplied.
    /// Trailer count and byte limits are narrowed to zero, including any saved
    /// limits used when resuming a streaming body. A late frame aborts forwarding;
    /// earlier bytes may already have reached the
    /// upstream service.
    ///
    /// # Errors
    /// Rejects any original Trailer declaration, already observed trailer frame,
    /// or retained trailers. Does not discard a declaration or a trailer.
    pub fn forbid_request_trailers(&mut self) -> Result<(), RuntimeError> {
        if let Some(guard) = self.body.request_trailers.guard.as_ref() {
            guard
                .forbidden
                .store(true, std::sync::atomic::Ordering::Release);
        }
        if self.body.request_trailers.declared
            || self
                .body
                .request_trailers
                .guard
                .as_ref()
                .is_some_and(|guard| guard.seen.load(std::sync::atomic::Ordering::Acquire))
            || self.body.trailers.is_some()
        {
            return Err(RuntimeError::RequestRejected);
        }
        self.body.request_trailers.forbidden = true;
        self.body.bounds.trailer_count = 0;
        self.body.bounds.trailer_bytes = 0;
        if let Some(bounds) = self.body.transport_bounds_before_promotion.as_mut() {
            bounds.trailer_count = 0;
            bounds.trailer_bytes = 0;
        }
        Ok(())
    }

    /// Returns immutable checked request facts at the current revision.
    #[must_use]
    pub const fn facts(&self) -> &InterceptedRequestFacts {
        &self.facts
    }

    /// Returns the checked policy-visible header partition at the current revision.
    #[must_use]
    pub const fn policy_header_facts(&self) -> &PolicyHeaderFacts {
        &self.header_facts
    }

    /// Returns the current request revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the current body representation.
    #[must_use]
    pub const fn body_representation(&self) -> BodyRepresentation {
        self.representation
    }

    /// Reports whether the retained body carries a non-empty admitted trailer
    /// set, which is known only once the body is complete.
    pub(crate) fn retains_trailers(&self) -> bool {
        self.body
            .trailers
            .as_ref()
            .is_some_and(|trailers| !trailers.is_empty())
    }

    /// Returns the immutable absolute monotonic deadline.
    #[must_use]
    pub const fn absolute_deadline_millis(&self) -> u64 {
        self.absolute_deadline_millis
    }

    /// Returns the immutable checked identity admitted for this request.
    ///
    /// An identity minted by a dynamic resolver keeps its product attachment,
    /// which rule evaluation reads from this context.
    #[must_use]
    pub fn identity(&self) -> &access_identity::IdentityContext {
        self.identity.as_ref()
    }

    /// Returns the immutable optional execution context admitted for this request.
    #[must_use]
    pub const fn execution_context(&self) -> Option<&access_execution_context::ExecutionContext> {
        self.execution_context.as_ref()
    }

    /// Returns private provenance of the exact bearer verified at ingress.
    ///
    /// This is excluded from provider facts and observations. It may only be
    /// published through a private credential path to a trusted recipient.
    #[must_use]
    pub const fn bearer_fingerprint(&self) -> Option<&access_identity::VerifiedBearerFingerprint> {
        self.identity_provenance.bearer_fingerprint()
    }

    /// Returns checked private assertion evidence admitted before preparation.
    #[must_use]
    pub fn asserted_subject(&self) -> Option<&access_identity::AssertedSubjectEvidence> {
        self.identity_provenance.asserted_subject()
    }

    /// Returns the checked current body observation state.
    ///
    /// # Errors
    ///
    /// Rejects a partially consumed or failed body.
    pub fn body_observation(&self) -> Result<BodyObservation, RuntimeError> {
        self.body.observation()
    }

    /// Begins one provider invocation bound to this exact request lineage.
    ///
    /// The returned capability must be consumed when validating any request
    /// returned by that invocation.
    #[must_use]
    pub fn begin_provider_invocation(&self) -> ProviderRequestLineage {
        ProviderRequestLineage {
            request_brand: Arc::clone(&self.brand),
            admitted_revision: self.revision,
        }
    }

    /// Derives a local-response policy while this request is still live.
    ///
    /// The request deadline continues to bound decision work. A selected local
    /// response receives a separate delivery window capped by the body's idle
    /// bound so a timeout response can still be published after that decision
    /// deadline expires.
    ///
    /// # Errors
    ///
    /// Rejects zero or over-ceiling response-header limits.
    pub fn local_response_policy(
        &self,
        body_bounds: BodyBounds,
        max_header_count: usize,
        max_header_bytes: usize,
    ) -> Result<LocalResponsePolicy, RuntimeError> {
        self.ensure_live()?;
        if max_header_count == 0
            || max_header_count > MAX_LOCAL_RESPONSE_HEADERS
            || max_header_bytes == 0
            || max_header_bytes > MAX_LOCAL_RESPONSE_HEADER_BYTES
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(LocalResponsePolicy {
            body_bounds,
            max_header_count,
            max_header_bytes,
            request_brand: Arc::clone(&self.brand),
        })
    }

    /// Derives request-bound validation authority for stream-message synthesis.
    ///
    /// The capability lets a directly embedded [`StreamRequestRelay`] validate
    /// that a message-zero HTTP synthesis belongs to this exact request. The
    /// standalone forwarding attachment derives the same authority internally.
    /// A direct adapter must attach it only to the relay whose source is this
    /// request's still-unread body; the authority is not transferable between
    /// request streams.
    ///
    /// # Errors
    ///
    /// Rejects a request whose lifetime has ended or whose body has already
    /// been observed.
    pub fn stream_request_synthetic_authority(
        &self,
    ) -> Result<StreamRequestSyntheticAuthority, RuntimeError> {
        self.ensure_live()?;
        if self.body.progress != BodyProgress::Unobserved {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(StreamRequestSyntheticAuthority::new(
            Arc::clone(&self.body.clock),
            self.absolute_deadline_millis,
            self.facts.method().as_str() == "HEAD",
            Arc::clone(&self.brand),
        ))
    }

    /// Computes the binding for the current request revision.
    ///
    /// # Errors
    ///
    /// Rejects a partially consumed or failed body.
    pub fn binding(&self) -> Result<RequestBinding, RuntimeError> {
        let identity_binding = access_identity::identity_binding(self.identity.as_ref())
            .map_err(|_| RuntimeError::InvalidInput)?;
        RequestBinding::compute(RequestBindingInput {
            facts: &self.facts,
            peer_ip: self.peer_ip,
            sensitive_header_presence: self.header_facts.sensitive_header_presence(),
            revision: self.revision,
            body_representation: self.representation,
            body_observation: self.body.observation()?,
            identity_binding: &identity_binding,
            execution_context: self.execution_context.as_ref(),
            asserted_subject: self.asserted_subject(),
            request_trailers_declared: self.request_trailers_declared(),
        })
        .map_err(|_| RuntimeError::InvalidInput)
    }

    /// Applies checked ordinary header mutation scopes transactionally.
    ///
    /// # Errors
    ///
    /// Rejects forbidden, invalid, oversized, or revision-overflowing mutations.
    pub fn apply_header_mutation_batches(
        &mut self,
        batches: &[HeaderMutationBatch],
    ) -> Result<(), RuntimeError> {
        let headers = apply_header_mutation_batches(self.facts.headers(), batches)
            .map_err(|_| RuntimeError::InvalidInput)?;
        let facts = InterceptedRequestFacts::new(
            self.facts.ingress_mode(),
            self.facts.version(),
            self.facts.method().clone(),
            self.facts.url().clone(),
            headers,
            self.facts.body(),
            self.facts.upgrade().cloned(),
        )
        .map_err(|_| RuntimeError::InvalidInput)?;
        let header_facts = self
            .header_facts
            .with_ordinary_headers(facts.headers().to_vec())
            .map_err(|_| RuntimeError::InvalidInput)?;
        let revision = self
            .revision
            .checked_add(1)
            .ok_or(RuntimeError::InvalidInput)?;
        self.facts = facts;
        self.header_facts = header_facts;
        self.revision = revision;
        Ok(())
    }

    /// Attaches one publication callback to this ordinary HTTP request.
    ///
    /// Attachment does not poll or retain body bytes, change the revision, or
    /// grant forwarding authority. The callback follows checked dispatch and
    /// reports the actual upstream handoff, independently of source completion.
    /// An active HTTP unit callback, if present, receives the same handoff too.
    /// Dropping an unpublished request reports `NotPublished`.
    ///
    /// # Errors
    ///
    /// Rejects an elapsed deadline, duplicate attachment, CONNECT, or an upgrade
    /// request. The rejected callback receives `NotPublished`; any previously
    /// attached callback remains bound to the request.
    pub fn attach_forwarding_publication_fence(
        &mut self,
        fence: Box<dyn PublicationFence>,
    ) -> Result<(), RuntimeError> {
        let fence = publication_fence::SharedPublicationFence::new(fence);
        self.ensure_live()?;
        if self.forwarding_publication_fence.is_some()
            || self.facts.upgrade().is_some()
            || self.facts.method().as_str() == "CONNECT"
        {
            return Err(RuntimeError::InvalidInput);
        }
        self.forwarding_publication_fence = Some(fence);
        Ok(())
    }

    /// Returns the current body retention selected before source polling.
    #[must_use]
    pub const fn body_retention(&self) -> BodyRetention {
        self.body.retention()
    }

    /// Returns the current enforced body bounds.
    #[must_use]
    pub const fn body_bounds(&self) -> BodyBounds {
        self.body.bounds()
    }

    /// Enables bounded replay after a metadata decision requires a finite body.
    ///
    /// This operation never polls or allocates source bytes. Both supplied
    /// ceilings must narrow the current bounds. The fresh body's retained-storage
    /// capacity changes to the supplied operational ceiling without reserving it;
    /// its accounting owner, trailer limits, deadlines, content and revision remain
    /// unchanged. The budget must already be armed and unused.
    ///
    /// # Errors
    ///
    /// Rejects zero, widened or over-ceiling limits, an elapsed deadline, an
    /// already replayable or polled body (including a pending source poll), a
    /// budget that has begun allocation, or a budget shared by another live body.
    pub fn promote_body_to_replayable(
        &mut self,
        max_source_bytes: u64,
        max_canonical_bytes: u64,
        retained_capacity_bytes: u64,
    ) -> Result<(), RuntimeError> {
        self.body.promote_to_replayable(
            max_source_bytes,
            max_canonical_bytes,
            retained_capacity_bytes,
        )
    }

    /// Polls the request body and advances the revision on state transitions.
    pub fn poll_body_chunk(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<BodyChunk>, RuntimeError>> {
        let before = self.body.progress;
        let result = self.body.poll_next_chunk(context);
        if self.body.progress != before {
            let Some(revision) = self.revision.checked_add(1) else {
                return Poll::Ready(Err(RuntimeError::InvalidInput));
            };
            self.revision = revision;
        }
        result
    }

    /// Polls the optional final request trailers after body data EOF.
    pub fn poll_trailers(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
        let before = self.body.progress;
        let mut result = self.body.poll_trailers(context);
        let contains_sensitive_trailer = match &result {
            Poll::Ready(Ok(Some(trailers))) => trailers.iter().any(|field| {
                self.header_facts
                    .sensitive_headers()
                    .iter()
                    .any(|name| name.as_str() == field.name())
            }),
            Poll::Pending | Poll::Ready(Ok(None) | Err(_)) => false,
        };
        if contains_sensitive_trailer {
            self.body.trailers = None;
            result = self.body.fail(RuntimeError::InvalidInput);
        }
        if self.body.progress != before {
            let Some(revision) = self.revision.checked_add(1) else {
                return Poll::Ready(Err(RuntimeError::InvalidInput));
            };
            self.revision = revision;
        }
        result
    }

    /// Rebinds an already identity-coded, completely observed body as the
    /// canonical-identity representation without copying it.
    ///
    /// The retained chunks and admitted trailers are kept; only the framing,
    /// coding, length, transfer, and trailer declarations are repaired the
    /// way [`replace_body`](Self::replace_body) repairs them, and the
    /// revision advances.
    ///
    /// # Errors
    ///
    /// Rejects an incomplete or non-replayable source body, a stale
    /// deadline, or an entity above the canonical-transformation ceiling.
    pub fn canonicalize_identity_body(&mut self) -> Result<(), RuntimeError> {
        if self.body.retention != BodyRetention::Replayable
            || self.body.progress != BodyProgress::Complete
        {
            return Err(RuntimeError::InvalidInput);
        }
        self.ensure_live()?;
        let length = self.body.observed_bytes;
        if length > self.body.bounds.canonical_bytes() || usize::try_from(length).is_err() {
            return Err(RuntimeError::LimitExceeded);
        }
        let (facts, header_facts, revision) = self.canonical_body_replacement_metadata(length)?;
        self.body.replay_chunk_index = 0;
        self.body.replay_offset = 0;
        self.body.replayed_trailers = false;
        self.body.bounds.current_source_bytes = self.body.bounds.canonical_bytes;
        self.facts = facts;
        self.header_facts = header_facts;
        self.representation = BodyRepresentation::CanonicalIdentity;
        self.revision = revision;
        Ok(())
    }

    /// Replaces a completely observed body with canonical identity-coded bytes.
    ///
    /// Admitted trailers are preserved across the replacement.
    /// The retained trailer set and its bounds are kept,
    /// an HTTP/1.1 entity that carries trailers is reframed as chunked, and
    /// an HTTP/2 entity keeps stream framing. The `Trailer` declaration is
    /// removed with the coding, length, and transfer declarations and is not
    /// re-emitted: it is hop-by-hop, optional under RFC 9110, and never part
    /// of a canonical-identity header set. The forwarding executor rebuilds
    /// `Content-Length`/`Transfer-Encoding` for the final HTTP version and
    /// emits the trailers with the request body; a plan whose origin is
    /// HTTP/1 cannot carry request trailers and is rejected before the
    /// publication fence when the final unit retains them.
    ///
    /// # Errors
    ///
    /// Rejects an incomplete source body, stale deadline, resource exhaustion,
    /// or bytes that exceed the canonical-transformation ceiling.
    pub fn replace_body(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        let expected_length =
            u64::try_from(bytes.len()).map_err(|_| RuntimeError::LimitExceeded)?;
        self.replace_body_fragments(expected_length, std::iter::once(bytes))
    }

    /// Transactionally replaces a completely observed body from borrowed fragments.
    ///
    /// Every presented fragment, including an empty fragment, counts against
    /// [`MAX_BODY_REPLACEMENT_FRAGMENTS`]. Permitted empty fragments are ignored
    /// for storage. Successful non-empty replacement uses one budget-charged
    /// allocation, independent of fragment count.
    ///
    /// # Errors
    ///
    /// Rejects an incomplete source body, stale deadline, resource exhaustion,
    /// excessive fragment work, an expected length that exceeds the canonical-
    /// transformation ceiling, or a mismatch between expected and observed
    /// length. Every failure leaves the request unchanged and releases temporary
    /// storage reservations.
    pub fn replace_body_fragments<'a>(
        &mut self,
        expected_length: u64,
        fragments: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<(), RuntimeError> {
        if self.body.retention != BodyRetention::Replayable {
            return Err(RuntimeError::InvalidInput);
        }
        if self.body.progress != BodyProgress::Complete {
            return Err(
                if matches!(
                    self.body.progress,
                    BodyProgress::Partial | BodyProgress::AwaitingTrailers
                ) {
                    RuntimeError::PartialBody
                } else {
                    RuntimeError::InvalidInput
                },
            );
        }
        self.ensure_live()?;
        if expected_length > self.body.bounds.canonical_bytes()
            || usize::try_from(expected_length).is_err()
        {
            return Err(RuntimeError::LimitExceeded);
        }
        let expected_length_usize =
            usize::try_from(expected_length).map_err(|_| RuntimeError::LimitExceeded)?;
        let (facts, header_facts, revision) =
            self.canonical_body_replacement_metadata(expected_length)?;
        let mut observed_chunks = Vec::new();
        if expected_length != 0 {
            observed_chunks
                .try_reserve_exact(1)
                .map_err(|_| RuntimeError::LimitExceeded)?;
        }
        if let Some(replacement) =
            self.copy_body_replacement_fragments(expected_length_usize, fragments)?
        {
            observed_chunks.push(replacement);
        }
        self.ensure_live()?;

        self.body.observed_chunks = observed_chunks;
        self.body.observed_chunk_reallocations = usize::from(expected_length != 0);
        self.body.observed_bytes = expected_length;
        self.body.source = Box::pin(ChunkSource {
            chunks: VecDeque::new(),
            pending_chunk: None,
            pending_copy: None,
            copy_offset: 0,
        });
        self.body.progress = BodyProgress::Complete;
        self.body.replay_chunk_index = 0;
        self.body.replay_offset = 0;
        self.body.replayed_trailers = false;
        self.body.terminal_error = None;
        self.body.bounds.current_source_bytes = self.body.bounds.canonical_bytes;
        self.facts = facts;
        self.header_facts = header_facts;
        self.representation = BodyRepresentation::CanonicalIdentity;
        self.revision = revision;
        Ok(())
    }

    fn canonical_body_replacement_metadata(
        &self,
        expected_length: u64,
    ) -> Result<(InterceptedRequestFacts, PolicyHeaderFacts, u64), RuntimeError> {
        let mut headers = self
            .facts
            .headers()
            .iter()
            .filter(|field| {
                !matches!(
                    field.name().as_str(),
                    "content-length" | "transfer-encoding" | "content-encoding" | "trailer"
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        headers.sort_by(|left, right| left.name().cmp(right.name()));
        let retains_trailers = self
            .body
            .trailers
            .as_ref()
            .is_some_and(|trailers| !trailers.is_empty());
        let framing = if self.facts.version() == http_access_types::HttpVersion::Http2 {
            BodyFraming::Http2Stream
        } else if retains_trailers {
            // Content-length framing cannot carry trailers; the preserved
            // trailer set requires chunked framing on HTTP/1.1.
            BodyFraming::Chunked
        } else {
            BodyFraming::ContentLength(expected_length)
        };
        let facts = InterceptedRequestFacts::new(
            self.facts.ingress_mode(),
            self.facts.version(),
            self.facts.method().clone(),
            self.facts.url().clone(),
            headers,
            BodyMetadata::new(framing),
            self.facts.upgrade().cloned(),
        )
        .map_err(|_| RuntimeError::InvalidInput)?;
        let header_facts = self
            .header_facts
            .with_canonical_identity_headers(facts.headers().to_vec())
            .map_err(|_| RuntimeError::InvalidInput)?;
        let revision = self
            .revision
            .checked_add(1)
            .ok_or(RuntimeError::InvalidInput)?;
        Ok((facts, header_facts, revision))
    }

    fn copy_body_replacement_fragments<'a>(
        &self,
        expected_length: usize,
        fragments: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Option<BodyChunk>, RuntimeError> {
        let mut reservation = if expected_length == 0 {
            None
        } else {
            let expected_length_u64 =
                u64::try_from(expected_length).map_err(|_| RuntimeError::LimitExceeded)?;
            let charged_bytes =
                usize::try_from(BodyBudget::required_storage_bytes(expected_length_u64, 1)?)
                    .map_err(|_| RuntimeError::LimitExceeded)?;
            Some(self.body.budget.reserve_body_allocation(charged_bytes)?)
        };
        #[cfg(test)]
        if reservation.is_some() && self.body.budget.take_body_allocation_failure() {
            drop(reservation.take());
            self.body.budget.notify_allocation_failed(expected_length)?;
            return Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::Unavailable,
            ));
        }
        let mut replacement = Vec::new();
        if expected_length != 0
            && (replacement.try_reserve_exact(expected_length).is_err()
                || replacement.capacity() != expected_length)
        {
            drop(replacement);
            drop(reservation.take());
            self.body.budget.notify_allocation_failed(expected_length)?;
            return Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::Unavailable,
            ));
        }
        let mut observed_length = 0usize;
        let mut fragment_count = 0usize;
        for fragment in fragments {
            fragment_count = fragment_count
                .checked_add(1)
                .ok_or(RuntimeError::LimitExceeded)?;
            if fragment_count > MAX_BODY_REPLACEMENT_FRAGMENTS {
                return Err(RuntimeError::LimitExceeded);
            }
            self.ensure_live()?;
            let next_length = observed_length
                .checked_add(fragment.len())
                .ok_or(RuntimeError::LimitExceeded)?;
            if next_length > expected_length {
                return Err(RuntimeError::InvalidInput);
            }
            for block in fragment.chunks(BODY_REPLACEMENT_COPY_BLOCK_BYTES) {
                self.ensure_live()?;
                replacement.extend_from_slice(block);
            }
            observed_length = next_length;
        }
        if observed_length != expected_length {
            return Err(RuntimeError::InvalidInput);
        }
        let replacement = reservation.map(|reservation| reservation.finish(replacement));
        self.ensure_live()?;
        Ok(replacement)
    }

    fn same_brand(&self, brand: &Arc<()>) -> bool {
        Arc::ptr_eq(&self.brand, brand)
    }

    fn ensure_live(&self) -> Result<(), RuntimeError> {
        (self.body.clock.monotonic_millis() < self.absolute_deadline_millis)
            .then_some(())
            .ok_or(RuntimeError::DeadlineExceeded)
    }
}

/// Request-bound authority and explicit limits for one bounded local response.
#[derive(Clone)]
pub struct LocalResponsePolicy {
    body_bounds: BodyBounds,
    max_header_count: usize,
    max_header_bytes: usize,
    request_brand: Arc<()>,
}

impl LocalResponsePolicy {
    /// Returns the maximum delivery window for a selected local response body.
    #[must_use]
    pub const fn max_delivery_millis(&self) -> u64 {
        self.body_bounds.idle_millis()
    }
}

/// A bounded transport-neutral provider or local response.
pub struct RuntimeResponse {
    status: u16,
    headers: Vec<HeaderField>,
    trusted_local_headers: Option<TrustedLocalHeaders>,
    header_limits: (usize, usize),
    body: RuntimeBody,
    final_owner: Option<OpaqueFinalOwner>,
    resource_admission_request: Option<SharedResourceAdmissionRequestContext>,
    originating_request_brand: Arc<()>,
}

/// Private provenance for headers authored by a trusted product response path.
/// Ordinary response fields, including upstream and synthesized fields, cannot
/// construct this extension. It is published only after local conversion succeeds.
#[derive(Clone)]
struct TrustedLocalHeaders(Vec<HeaderField>);

#[derive(Clone)]
pub(crate) struct OpaqueFinalOwner {
    _owner: Arc<Mutex<Box<dyn Send>>>,
}

impl OpaqueFinalOwner {
    pub(crate) fn new<T>(owner: T) -> Self
    where
        T: Send + 'static,
    {
        Self {
            _owner: Arc::new(Mutex::new(Box::new(owner))),
        }
    }

    pub(crate) fn boxed_handle(&self) -> Box<dyn Send> {
        Box::new(self.clone())
    }
}

impl RuntimeResponse {
    /// Creates a response with explicit body bounds.
    ///
    /// # Errors
    ///
    /// Rejects an invalid status or a body created with different bounds. The
    /// resulting response remains bound to the request that derived `policy`.
    pub fn new(
        status: u16,
        headers: Vec<HeaderField>,
        body: RuntimeBody,
        policy: LocalResponsePolicy,
    ) -> Result<Self, RuntimeError> {
        let header_bytes = headers.iter().try_fold(0usize, |total, field| {
            total
                .checked_add(field.name().as_str().len())?
                .checked_add(field.value().as_bytes().len())
        });
        let body_now = body.clock.monotonic_millis();
        let latest_body_deadline = body_now.checked_add(policy.max_delivery_millis());
        if !(200..=599).contains(&status)
            || body.bounds() != policy.body_bounds
            || body.absolute_deadline_millis <= body_now
            || latest_body_deadline.is_none_or(|deadline| body.absolute_deadline_millis > deadline)
            || headers.len() > policy.max_header_count
            || header_bytes.is_none_or(|bytes| bytes > policy.max_header_bytes)
            || headers.iter().any(|field| {
                field.value().as_bytes().len() > MAX_LOCAL_RESPONSE_HEADER_VALUE_BYTES
                    || matches!(
                        field.name().as_str(),
                        "connection"
                            | "proxy-connection"
                            | "keep-alive"
                            | "transfer-encoding"
                            | "te"
                            | "trailer"
                            | "upgrade"
                            | "content-length"
                    )
            })
            || headers
                .windows(2)
                .any(|pair| pair[0].name() > pair[1].name())
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            status,
            headers,
            trusted_local_headers: None,
            header_limits: (policy.max_header_count, policy.max_header_bytes),
            body,
            final_owner: None,
            resource_admission_request: None,
            originating_request_brand: policy.request_brand,
        })
    }

    /// Attaches product-authored headers separately from ordinary response fields.
    ///
    /// Only trusted product response construction may call this method; never
    /// pass fields received from an upstream, provider, or processor. The shared
    /// HTTP listener first removes every protected ordinary response field, then
    /// publishes these fields only when their names are explicitly owned by the
    /// product's [`HttpIngressHeaderPolicy`]. Other names are not published.
    /// No field is published if local response conversion fails or is cancelled.
    /// The returned [`Self::headers`] view does not include these private fields.
    ///
    /// # Errors
    ///
    /// Rejects repeated attachment, unsorted or duplicate trusted names, framing
    /// or hop-by-hop fields, oversized values, and combined ordinary/trusted
    /// header counts or bytes beyond the original local response policy.
    pub fn with_trusted_local_headers(
        mut self,
        headers: Vec<HeaderField>,
    ) -> Result<Self, RuntimeError> {
        let count = self.headers.len().checked_add(headers.len());
        let bytes = self
            .headers
            .iter()
            .chain(&headers)
            .try_fold(0usize, |total, field| {
                total
                    .checked_add(field.name().as_str().len())?
                    .checked_add(field.value().as_bytes().len())
            });
        if self.trusted_local_headers.is_some()
            || count.is_none_or(|count| count > self.header_limits.0)
            || bytes.is_none_or(|bytes| bytes > self.header_limits.1)
            || headers
                .windows(2)
                .any(|pair| pair[0].name() >= pair[1].name())
            || headers.iter().any(|field| {
                field.value().as_bytes().len() > MAX_LOCAL_RESPONSE_HEADER_VALUE_BYTES
                    || matches!(
                        field.name().as_str(),
                        "connection"
                            | "proxy-authenticate"
                            | "proxy-authorization"
                            | "proxy-connection"
                            | "keep-alive"
                            | "transfer-encoding"
                            | "te"
                            | "trailer"
                            | "upgrade"
                            | "host"
                            | "content-length"
                            | "content-encoding"
                    )
            })
        {
            return Err(RuntimeError::InvalidInput);
        }
        self.trusted_local_headers = Some(TrustedLocalHeaders(headers));
        Ok(self)
    }

    /// Retains one opaque product owner through final local-response delivery.
    ///
    /// The value is never exposed to shared policy or transport code. It is
    /// released only after the response reaches terminal delivery or the final
    /// downstream response owner abandons it.
    #[must_use]
    pub fn with_final_owner<T>(mut self, owner: T) -> Self
    where
        T: Send + 'static,
    {
        let owner = match self.final_owner.take() {
            Some(existing) => OpaqueFinalOwner::new((existing, owner)),
            None => OpaqueFinalOwner::new(owner),
        };
        self.final_owner = Some(owner);
        self
    }

    /// Attaches sanitized post-policy facts for a later shared admission gate.
    #[must_use]
    pub fn with_resource_admission_request(
        mut self,
        context: SharedResourceAdmissionRequestContext,
    ) -> Self {
        self.resource_admission_request = Some(context);
        self
    }

    pub(crate) fn take_resource_admission_request(
        &mut self,
    ) -> Option<SharedResourceAdmissionRequestContext> {
        self.resource_admission_request.take()
    }

    pub(crate) fn final_owner_handle(&self) -> Option<Box<dyn Send>> {
        self.final_owner
            .as_ref()
            .map(OpaqueFinalOwner::boxed_handle)
    }

    /// Returns the checked status code.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// Returns ordered checked response headers.
    #[must_use]
    pub fn headers(&self) -> &[HeaderField] {
        &self.headers
    }

    /// Returns the bounded response body.
    #[must_use]
    pub const fn body(&self) -> &RuntimeBody {
        &self.body
    }

    /// Polls one bounded response-body chunk.
    ///
    /// A response completed by unit processing replays its retained chunks in
    /// their original order exactly once. Each successful call advances the
    /// replay cursor, so polling is not idempotent. Poll trailers only after
    /// this method returns data EOF.
    pub fn poll_body_chunk(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<BodyChunk>, RuntimeError>> {
        if self.body.progress == BodyProgress::Complete
            && self.body.retention == BodyRetention::Replayable
        {
            Poll::Ready(self.body.next_replay_chunk())
        } else {
            self.body.poll_next_chunk(context)
        }
    }

    /// Polls the optional final response trailers after body data EOF.
    ///
    /// For a response completed by unit processing, the retained trailer block
    /// is returned at most once and only after the caller has consumed the
    /// single ordered body replay. Polling is not idempotent.
    pub fn poll_trailers(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
        if self.body.progress == BodyProgress::Complete
            && self.body.retention == BodyRetention::Replayable
        {
            Poll::Ready(self.body.replay_trailers())
        } else {
            self.body.poll_trailers(context)
        }
    }
}

/// The exact terminal outcomes of a standalone decision provider.
#[allow(clippy::large_enum_variant)]
pub enum ProviderOutcome {
    /// Forward using a validated request-bound standalone plan.
    Forward {
        /// Non-cloneable executable plan.
        plan: StandalonePlan,
        /// The exact possibly rebuilt request validated with the plan.
        request: RuntimeRequest,
    },
    /// Process the complete request unit through one bound hook before
    /// forwarding.
    ProcessHttpUnit {
        /// The plan selected by the terminal rule before entity processing.
        plan: StandalonePlan,
        /// The exact request selected with the plan.
        request: RuntimeRequest,
        /// Single-use product-neutral unit invocation.
        unit: HttpUnitCall,
    },
    /// Return a bounded local response.
    Respond(RuntimeResponse),
}

/// An object-safe asynchronous standalone decision provider.
pub trait DecisionProvider: Send + Sync {
    /// Decides and returns only a validated forwarding pair or bounded response.
    fn decide<'a>(
        &'a self,
        facts: &'a InterceptedRequestFacts,
        request: RuntimeRequest,
    ) -> BoxFuture<'a, ProviderOutcome>;
}

/// One checked managed plan template owned by a snapshot.
pub struct ManagedPlanTemplate {
    id: StableId,
    plan: ForwardingPlan,
}

impl ManagedPlanTemplate {
    /// Creates a template lookup entry.
    #[must_use]
    pub const fn new(id: StableId, plan: ForwardingPlan) -> Self {
        Self { id, plan }
    }
}

/// Trusted metadata for one managed release-handle lookup entry.
pub struct ManagedHandleRegistration {
    handle_id: StableId,
    handle_version: u64,
    credential_id: StableId,
    material_version: u64,
}

impl ManagedHandleRegistration {
    /// Creates a trusted handle registration.
    ///
    /// # Errors
    ///
    /// Rejects zero handle or material versions.
    pub fn new(
        handle_id: StableId,
        handle_version: u64,
        credential_id: StableId,
        material_version: u64,
    ) -> Result<Self, RuntimeError> {
        if handle_version == 0 || material_version == 0 {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            handle_id,
            handle_version,
            credential_id,
            material_version,
        })
    }
}

struct SnapshotState {
    identity: SnapshotIdentity,
    generation: PolicyGeneration,
    sensitive_headers: BTreeSet<HeaderName>,
    templates: BTreeMap<String, ForwardingPlan>,
    handles: BTreeMap<String, ManagedHandleRegistration>,
    registries: SnapshotRegistries,
    managed_network_policies:
        BTreeMap<(String, u64, ManagedNetworkPolicyBinding), Arc<ManagedNetworkPolicy>>,
    tls_trust: BTreeMap<TlsTrustKey, Arc<PreparedTlsClientTrust>>,
    resource_limits: RuntimeResourceLimits,
}

/// Runtime pool ceilings used to independently accept plan projections.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::struct_field_names)]
pub struct RuntimeResourceLimits {
    request_peak_bytes: u64,
    response_peak_bytes: u64,
    capture_peak_bytes: u64,
}

impl RuntimeResourceLimits {
    /// Creates positive request/response ceilings and an optional capture pool.
    ///
    /// # Errors
    ///
    /// Rejects zero request or response capacity.
    pub const fn new(
        request_peak_bytes: u64,
        response_peak_bytes: u64,
        capture_peak_bytes: u64,
    ) -> Result<Self, RuntimeError> {
        if request_peak_bytes == 0 || response_peak_bytes == 0 {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            request_peak_bytes,
            response_peak_bytes,
            capture_peak_bytes,
        })
    }
}

/// Exact ID/version membership retained by generation-owned non-material registries.
pub struct SnapshotRegistries {
    identity: SnapshotIdentity,
    credentials: BTreeSet<(String, u64)>,
    redactions: BTreeSet<(String, u64)>,
    captures: BTreeSet<(String, u64)>,
}

impl SnapshotRegistries {
    /// Captures exact local registry membership for one snapshot identity.
    ///
    /// # Errors
    ///
    /// Rejects foreign references or duplicate ID/version entries.
    pub fn new(
        identity: &SnapshotIdentity,
        credentials: &[CredentialRef],
        redactions: &[RedactionRef],
        captures: &[CaptureRef],
    ) -> Result<Self, RuntimeError> {
        if credentials.len() > MAX_CREDENTIAL_REGISTRY_ENTRIES
            || [redactions.len(), captures.len()]
                .into_iter()
                .any(|length| length > MAX_AUXILIARY_REGISTRY_ENTRIES)
        {
            return Err(RuntimeError::LimitExceeded);
        }
        Ok(Self {
            identity: identity.clone(),
            credentials: collect_registry(credentials, |value| {
                (
                    value.belongs_to(identity),
                    value.id().as_str().to_owned(),
                    value.version(),
                )
            })?,
            redactions: collect_registry(redactions, |value| {
                (
                    value.belongs_to(identity),
                    value.id().as_str().to_owned(),
                    value.version(),
                )
            })?,
            captures: collect_registry(captures, |value| {
                (
                    value.belongs_to(identity),
                    value.id().as_str().to_owned(),
                    value.version(),
                )
            })?,
        })
    }

    /// Creates empty registries for plans containing no local references.
    #[must_use]
    pub fn empty(identity: &SnapshotIdentity) -> Self {
        Self {
            identity: identity.clone(),
            credentials: BTreeSet::new(),
            redactions: BTreeSet::new(),
            captures: BTreeSet::new(),
        }
    }
}

fn collect_registry<T>(
    values: &[T],
    inspect: impl Fn(&T) -> (bool, String, u64),
) -> Result<BTreeSet<(String, u64)>, RuntimeError> {
    let mut entries = BTreeSet::new();
    for value in values {
        let (belongs, id, version) = inspect(value);
        if !belongs {
            return Err(RuntimeError::ForeignSnapshot);
        }
        if !entries.insert((id, version)) {
            return Err(RuntimeError::InvalidInput);
        }
    }
    Ok(entries)
}

type ManagedNetworkPolicyMap =
    BTreeMap<(String, u64, ManagedNetworkPolicyBinding), Arc<ManagedNetworkPolicy>>;
type TlsTrustMap = BTreeMap<TlsTrustKey, Arc<PreparedTlsClientTrust>>;

fn collect_managed_network_policies(
    identity: &SnapshotIdentity,
    generation: PolicyGeneration,
    registrations: Vec<ManagedNetworkPolicyRegistration>,
) -> Result<ManagedNetworkPolicyMap, RuntimeError> {
    let mut policies = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for registration in registrations {
        if !registration.reference.belongs_to(identity) {
            return Err(RuntimeError::ForeignSnapshot);
        }
        if registration.policy.generation() != generation {
            return Err(RuntimeError::InvalidInput);
        }
        let key = (
            registration.reference.id().as_str().to_owned(),
            registration.reference.version(),
            registration.reference.binding(),
        );
        if !ids.insert((key.0.clone(), key.1))
            || policies
                .insert(key, Arc::new(registration.policy))
                .is_some()
        {
            return Err(RuntimeError::InvalidInput);
        }
    }
    Ok(policies)
}

fn collect_tls_trust(
    identity: &SnapshotIdentity,
    generation: PolicyGeneration,
    registrations: Vec<TlsTrustRegistration>,
) -> Result<TlsTrustMap, RuntimeError> {
    let mut trusts = BTreeMap::new();
    let mut references = BTreeMap::new();
    let mut prepared_by_binding: BTreeMap<
        (TlsClientTrustMode, TlsTrustBinding),
        Arc<PreparedTlsClientTrust>,
    > = BTreeMap::new();
    for registration in registrations {
        if let Some(reference) = selector_reference(&registration.selector) {
            if !reference.belongs_to(identity) {
                return Err(RuntimeError::ForeignSnapshot);
            }
            let reference_key = (reference.id().as_str().to_owned(), reference.version());
            if references
                .insert(reference_key, reference.binding())
                .is_some_and(|binding| binding != reference.binding())
            {
                return Err(RuntimeError::InvalidInput);
            }
        }
        if registration.prepared.generation().get() != generation.get() {
            return Err(RuntimeError::InvalidInput);
        }
        let key = TlsTrustKey::from_selector(&registration.selector);
        let prepared_key = (
            registration.prepared.mode(),
            registration.prepared.binding(),
        );
        let prepared = if let Some(prepared) = prepared_by_binding.get(&prepared_key) {
            Arc::clone(prepared)
        } else {
            prepared_by_binding.insert(prepared_key, Arc::clone(&registration.prepared));
            registration.prepared
        };
        if trusts.insert(key, prepared).is_some() {
            return Err(RuntimeError::InvalidInput);
        }
    }
    let retained = trusts.values().cloned().collect::<Vec<_>>();
    let projection = aggregate_tls_client_trust_projection(&retained)
        .map_err(|_| RuntimeError::LimitExceeded)?;
    if !snapshot_tls_trust_projection_within_limits(
        projection.anchor_count(),
        projection.der_bytes(),
        projection.retained_bytes(),
    ) {
        return Err(RuntimeError::LimitExceeded);
    }
    Ok(trusts)
}

const fn snapshot_tls_trust_projection_within_limits(
    anchor_count: usize,
    der_bytes: u64,
    retained_bytes: u64,
) -> bool {
    anchor_count <= MAX_SNAPSHOT_TLS_TRUST_ANCHORS
        && der_bytes <= MAX_SNAPSHOT_TLS_TRUST_DER_BYTES
        && retained_bytes <= MAX_SNAPSHOT_TLS_TRUST_RETAINED_BYTES
}

/// A generation-wide lease retaining all exact snapshot registries.
#[derive(Clone)]
pub struct SnapshotLease(Arc<SnapshotState>);

/// Complete checked input for one immutable snapshot lease.
pub struct SnapshotLeaseInput {
    /// Exact in-process snapshot identity.
    pub identity: SnapshotIdentity,
    /// Published policy generation.
    pub generation: PolicyGeneration,
    /// Canonical sensitive header names.
    pub sensitive_headers: Vec<HeaderName>,
    /// Exact local auxiliary registries.
    pub registries: SnapshotRegistries,
    /// Snapshot-bound managed network policies.
    pub managed_network_policies: Vec<ManagedNetworkPolicyRegistration>,
    /// Exact HTTP trust selectors bound to prepared shared TLS trust.
    pub tls_trust: Vec<TlsTrustRegistration>,
    /// Runtime resource ceilings.
    pub resource_limits: RuntimeResourceLimits,
    /// Managed plan templates retained by this snapshot.
    pub templates: Vec<ManagedPlanTemplate>,
    /// Managed release-handle registrations retained by this snapshot.
    pub handles: Vec<ManagedHandleRegistration>,
}

impl SnapshotLease {
    /// Creates an immutable snapshot lease and validates all local entries.
    ///
    /// # Errors
    ///
    /// Rejects foreign templates, generation mismatch, or duplicate registry IDs.
    pub fn new(input: SnapshotLeaseInput) -> Result<Self, RuntimeError> {
        let SnapshotLeaseInput {
            identity,
            generation,
            sensitive_headers,
            registries,
            managed_network_policies,
            tls_trust,
            resource_limits,
            templates,
            handles,
        } = input;
        if sensitive_headers.len() > MAX_SENSITIVE_HEADER_NAMES
            || templates.len() > 256
            || handles.len() > 256
            || managed_network_policies.len() > MAX_AUXILIARY_REGISTRY_ENTRIES
            || tls_trust.len() > MAX_TLS_TRUST_REGISTRATIONS
        {
            return Err(RuntimeError::LimitExceeded);
        }
        if !registries.identity.same_snapshot(&identity) {
            return Err(RuntimeError::ForeignSnapshot);
        }
        let sensitive_count = sensitive_headers.len();
        let sensitive_headers = sensitive_headers.into_iter().collect::<BTreeSet<_>>();
        if sensitive_headers.len() != sensitive_count {
            return Err(RuntimeError::InvalidInput);
        }
        let managed_network_policy_map =
            collect_managed_network_policies(&identity, generation, managed_network_policies)?;
        let tls_trust_map = collect_tls_trust(&identity, generation, tls_trust)?;
        let mut template_map = BTreeMap::new();
        for template in templates {
            if template.plan.credential_mutations().len() > MAX_MANAGED_CREDENTIAL_HANDLES {
                return Err(RuntimeError::LimitExceeded);
            }
            if !template.plan.snapshot_identity().same_snapshot(&identity) {
                return Err(RuntimeError::ForeignSnapshot);
            }
            if !plan_fits_resource_limits(&template.plan, resource_limits) {
                return Err(RuntimeError::LimitExceeded);
            }
            if template.plan.provenance().generation() != generation
                || !plan_has_exact_membership(&template.plan, &registries)
                || !plan_has_tls_trust(&template.plan, &tls_trust_map)
                || !plan_has_managed_network_policy(&template.plan, &managed_network_policy_map)
                || template_map
                    .insert(template.id.as_str().to_owned(), template.plan)
                    .is_some()
            {
                return Err(RuntimeError::InvalidInput);
            }
        }
        let mut handle_map = BTreeMap::new();
        for handle in handles {
            if handle_map
                .insert(handle.handle_id.as_str().to_owned(), handle)
                .is_some()
            {
                return Err(RuntimeError::InvalidInput);
            }
        }
        Ok(Self(Arc::new(SnapshotState {
            identity,
            generation,
            sensitive_headers,
            templates: template_map,
            handles: handle_map,
            registries,
            managed_network_policies: managed_network_policy_map,
            tls_trust: tls_trust_map,
            resource_limits,
        })))
    }

    /// Returns the published generation retained by this lease.
    #[must_use]
    pub fn generation(&self) -> PolicyGeneration {
        self.0.generation
    }

    /// Tests whether this lease owns an exact local snapshot identity.
    #[must_use]
    pub fn owns(&self, identity: &SnapshotIdentity) -> bool {
        self.0.identity.same_snapshot(identity)
    }

    pub(crate) fn identity(&self) -> &SnapshotIdentity {
        &self.0.identity
    }

    /// Consumes a generation lease into a narrow established snapshot lease.
    #[must_use]
    pub fn into_established_snapshot(self) -> EstablishedSnapshotLease {
        EstablishedSnapshotLease {
            identity: self.0.identity.clone(),
            generation: self.0.generation,
        }
    }

    /// Creates a narrow capture epoch lease independent of stream state.
    #[must_use]
    pub fn capture_epoch(&self) -> CaptureEpochLease {
        CaptureEpochLease {
            identity: self.0.identity.clone(),
            generation: self.0.generation,
        }
    }

    /// Creates a narrow receiver-processing epoch lease independent of stream state.
    #[must_use]
    pub fn receiver_processing_epoch(&self) -> ReceiverProcessingEpochLease {
        ReceiverProcessingEpochLease {
            identity: self.0.identity.clone(),
            generation: self.0.generation,
        }
    }

    pub(crate) fn prepared_tls_trust(
        &self,
        selector: &TlsTrust,
    ) -> Option<&PreparedTlsClientTrust> {
        if selector_reference(selector)
            .is_some_and(|reference| !reference.belongs_to(&self.0.identity))
        {
            return None;
        }
        self.0
            .tls_trust
            .get(&TlsTrustKey::from_selector(selector))
            .map(Arc::as_ref)
    }

    fn validates_sensitive_presence(&self, request: &RuntimeRequest) -> bool {
        self.0
            .sensitive_headers
            .iter()
            .eq(request.header_facts.sensitive_headers())
            && request.facts.headers() == request.header_facts.ordinary_headers()
    }
}

/// A narrow non-cloneable snapshot lease retained by one established stream.
pub struct EstablishedSnapshotLease {
    identity: SnapshotIdentity,
    generation: PolicyGeneration,
}

impl EstablishedSnapshotLease {
    /// Returns the retained generation.
    #[must_use]
    pub const fn generation(&self) -> PolicyGeneration {
        self.generation
    }

    /// Tests exact snapshot ownership without exposing the identity.
    #[must_use]
    pub fn belongs_to(&self, identity: &SnapshotIdentity) -> bool {
        self.identity.same_snapshot(identity)
    }
}

/// A narrow non-cloneable lease retained by asynchronous capture work.
pub struct CaptureEpochLease {
    identity: SnapshotIdentity,
    generation: PolicyGeneration,
}

/// A narrow non-cloneable lease retained by receiver processing work.
pub struct ReceiverProcessingEpochLease {
    identity: SnapshotIdentity,
    generation: PolicyGeneration,
}

impl ReceiverProcessingEpochLease {
    #[cfg(test)]
    pub(crate) fn for_test(generation: PolicyGeneration) -> Self {
        Self {
            identity: SnapshotIdentity::new(),
            generation,
        }
    }

    /// Returns the retained generation.
    #[must_use]
    pub const fn generation(&self) -> PolicyGeneration {
        self.generation
    }

    /// Tests exact snapshot ownership without exposing the identity.
    #[must_use]
    pub fn belongs_to(&self, identity: &SnapshotIdentity) -> bool {
        self.identity.same_snapshot(identity)
    }
}

impl CaptureEpochLease {
    /// Returns the retained generation.
    #[must_use]
    pub const fn generation(&self) -> PolicyGeneration {
        self.generation
    }

    /// Tests exact snapshot ownership without exposing the identity.
    #[must_use]
    pub fn belongs_to(&self, identity: &SnapshotIdentity) -> bool {
        self.identity.same_snapshot(identity)
    }
}

/// A non-cloneable standalone executable plan bound to one request revision.
pub struct StandalonePlan {
    plan: Arc<ForwardingPlan>,
    snapshot_lease: SnapshotLease,
    request_brand: Arc<()>,
    request_revision: u64,
    body_representation: BodyRepresentation,
    request_binding: RequestBinding,
}

impl StandalonePlan {
    /// Returns the complete immutable plan binding.
    #[must_use]
    pub fn binding(&self) -> PlanBinding {
        self.plan.binding()
    }

    /// Returns read-only validated forwarding intent for the trusted transport.
    #[must_use]
    pub fn forwarding_plan(&self) -> &ForwardingPlan {
        &self.plan
    }

    /// Clones the shared handle to this exact validated forwarding plan.
    ///
    /// This narrow ownership handoff is for request-scoped shared execution
    /// components, including credential resolution, that must retain the plan
    /// without cloning its contents.
    #[must_use]
    pub fn forwarding_plan_arc(&self) -> Arc<ForwardingPlan> {
        Arc::clone(&self.plan)
    }

    /// Verifies that this capability is still paired with its exact request.
    ///
    /// # Errors
    ///
    /// Rejects request, revision, body-state, or binding substitution.
    pub fn validate_request(&self, request: &RuntimeRequest) -> Result<(), RuntimeError> {
        if !self.snapshot_lease.owns(self.plan.snapshot_identity()) {
            return Err(RuntimeError::ForeignSnapshot);
        }
        validate_executable_pair(
            &self.request_brand,
            self.request_revision,
            self.body_representation,
            self.request_binding,
            request,
        )
    }
}

/// Validator for the standalone trusted profile.
pub struct StandaloneTrusted;

impl StandaloneTrusted {
    /// Consumes checked forwarding intent into a request-bound executable plan.
    ///
    /// # Errors
    ///
    /// Rejects foreign snapshots, stale request bindings, origin substitution,
    /// and body-state mismatch.
    pub fn validate(
        plan: ForwardingPlan,
        request: &RuntimeRequest,
        snapshot: &SnapshotLease,
    ) -> Result<StandalonePlan, RuntimeError> {
        request.ensure_live()?;
        let request_binding = request.binding()?;
        if !snapshot.owns(plan.snapshot_identity()) {
            return Err(RuntimeError::ForeignSnapshot);
        }
        if plan.managed_network_policy().is_some() {
            return Err(RuntimeError::InvalidInput);
        }
        if plan.origin() != request.facts().url() {
            return Err(RuntimeError::BindingMismatch);
        }
        if !plan_fits_resource_limits(&plan, snapshot.0.resource_limits) {
            return Err(RuntimeError::LimitExceeded);
        }
        if !plan_has_exact_membership(&plan, &snapshot.0.registries)
            || !plan_has_tls_trust(&plan, &snapshot.0.tls_trust)
            || !snapshot.validates_sensitive_presence(request)
            || plan.provenance().generation() != snapshot.generation()
            || plan.request_binding() != request_binding
            || !plan_matches_request(&plan, request)
        {
            return Err(RuntimeError::BindingMismatch);
        }
        Ok(StandalonePlan {
            plan: Arc::new(plan),
            snapshot_lease: snapshot.clone(),
            request_brand: Arc::clone(&request.brand),
            request_revision: request.revision,
            body_representation: request.representation,
            request_binding,
        })
    }

    /// Validates a terminal standalone decision without creating a fallback.
    ///
    /// # Errors
    ///
    /// Returns the same failures as [`StandaloneTrusted::validate`].
    pub fn validate_decision(
        decision: StandaloneDecision,
        request: &RuntimeRequest,
        snapshot: &SnapshotLease,
    ) -> Result<StandaloneValidation, RuntimeError> {
        match decision {
            StandaloneDecision::Deny { reason, provenance } => {
                request.ensure_live()?;
                if provenance.generation() != snapshot.generation() || provenance.reason() != reason
                {
                    return Err(RuntimeError::BindingMismatch);
                }
                Ok(StandaloneValidation::Deny { reason, provenance })
            }
            StandaloneDecision::Forward(plan) => {
                Self::validate(plan, request, snapshot).map(StandaloneValidation::Forward)
            }
        }
    }
}

/// Validated terminal standalone states.
#[allow(clippy::large_enum_variant)]
pub enum StandaloneValidation {
    /// A terminal local denial.
    Deny {
        /// Sanitized reason.
        reason: DecisionReason,
        /// Decision provenance.
        provenance: DecisionProvenance,
    },
    /// A request-bound executable plan.
    Forward(StandalonePlan),
}

/// A freshly revalidated request/plan pair consumable only by standalone transport.
pub struct StandaloneExchange {
    plan: StandalonePlan,
    request: RuntimeRequest,
    unit_effects: Option<unit_processing::HttpUnitEffects>,
}

impl StandaloneExchange {
    /// Returns read-only validated forwarding intent.
    #[must_use]
    pub fn plan(&self) -> &ForwardingPlan {
        self.plan.forwarding_plan()
    }

    /// Clones the shared handle to this exchange's exact validated plan.
    ///
    /// The returned handle preserves the allocation retained by the validated
    /// standalone capability; callers must still use this exchange for request
    /// and transport authority.
    #[must_use]
    pub fn plan_arc(&self) -> Arc<ForwardingPlan> {
        self.plan.forwarding_plan_arc()
    }

    pub(crate) fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.request.body.clock)
    }

    pub(crate) fn request_brand(&self) -> Arc<()> {
        Arc::clone(&self.request.brand)
    }

    /// Returns the current checked request facts.
    #[must_use]
    pub const fn facts(&self) -> &InterceptedRequestFacts {
        self.request.facts()
    }

    /// Returns the immutable request deadline.
    #[must_use]
    pub const fn absolute_deadline_millis(&self) -> u64 {
        self.request.absolute_deadline_millis()
    }

    /// Returns the stage deadline capped by the request's remaining lifetime.
    ///
    /// # Errors
    ///
    /// Rejects an already expired request.
    pub fn stage_deadline_millis(&self, stage: ExecutionStage) -> Result<u64, RuntimeError> {
        capped_stage_deadline(
            self.request.body.clock.as_ref(),
            self.request.absolute_deadline_millis,
            self.plan.forwarding_plan().timeouts(),
            stage,
        )
    }

    /// Polls the next outbound body chunk from either the intact source or
    /// complete replay storage.
    pub fn poll_body_chunk(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<BodyChunk>, RuntimeError>> {
        if self.request.body.progress == BodyProgress::Complete
            && self.request.body.retention == BodyRetention::Replayable
        {
            Poll::Ready(self.request.body.next_replay_chunk())
        } else {
            self.request.poll_body_chunk(context)
        }
    }

    /// Polls retained or source request trailers after body data EOF.
    pub fn poll_trailers(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
        if self.request.body.progress == BodyProgress::Complete {
            Poll::Ready(self.request.body.replay_trailers())
        } else {
            self.request.poll_trailers(context)
        }
    }

    pub(crate) fn into_parts(self) -> (StandalonePlan, RuntimeRequest) {
        (self.plan, self.request)
    }

    /// Releases the staged unit outputs as an opaque credential resolver.
    ///
    /// Values are released only once and only for a forwarded unit. The final
    /// rebound plan has already been checked structurally against every staged
    /// slot's transport requirement before this exchange can exist.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::BindingMismatch`] when a staged slot requires a
    /// transport the selected plan does not provide.
    pub fn take_staged_outputs(&mut self) -> Result<Option<HttpUnitStagedOutputs>, RuntimeError> {
        let Some(effects) = self.unit_effects.as_mut() else {
            return Ok(None);
        };
        if effects.outputs.is_empty() {
            return Ok(None);
        }
        if !effects.outputs.transport_requirement_met(
            &effects.output_grants,
            self.plan.forwarding_plan().origin_security(),
        ) {
            return Err(RuntimeError::BindingMismatch);
        }
        Ok(Some(std::mem::take(&mut effects.outputs)))
    }

    /// Restores the retained exact source after a pre-publication processing
    /// failure. Proposed outputs and the active publication fence are discarded.
    ///
    /// # Errors
    /// Rejects missing original authority or an invalid/expired request binding.
    pub fn restore_processing_original(&mut self) -> Result<(), RuntimeError> {
        self.request.ensure_live()?;
        let effects = self
            .unit_effects
            .as_mut()
            .ok_or(RuntimeError::BindingMismatch)?;
        if let Some(original) = effects.original.take() {
            original.restore(&mut self.request);
        } else if !effects.outputs_suppressed {
            return Err(RuntimeError::BindingMismatch);
        }
        effects.fence.take();
        effects.outputs = HttpUnitStagedOutputs::new();
        effects.output_grants.clear();
        effects.outputs_suppressed = true;
        effects.original_selected = true;
        let template = self.plan.forwarding_plan();
        let policy = template.request_body();
        let body = http_access_types::RequestBodyPolicy::new(
            self.request.representation,
            policy.limits(),
            policy.trailer_policy(),
        )
        .map_err(|_| RuntimeError::InvalidInput)?;
        let rebound = rebind_plan_with_request_body(template, self.request.binding()?, body)?;
        self.plan = StandaloneTrusted::validate(rebound, &self.request, &self.plan.snapshot_lease)?;
        Ok(())
    }

    /// Attaches replacement observation after a processing rollback, preserving
    /// existing publication callbacks and exactly-once outcome reporting.
    ///
    /// # Errors
    /// Rejects expired requests or exchanges without explicit original-selection authority.
    pub fn attach_processing_publication_fence(
        &mut self,
        fence: Box<dyn PublicationFence>,
    ) -> Result<(), RuntimeError> {
        let fence = publication_fence::SharedPublicationFence::new(fence);
        self.request.ensure_live()?;
        let effects = self
            .unit_effects
            .as_mut()
            .filter(|effects| effects.original_selected)
            .ok_or(RuntimeError::BindingMismatch)?;
        effects.fence = Some(match effects.fence.take() {
            Some(previous) => publication_fence::SharedPublicationFence::combine(previous, fence),
            None => fence,
        });
        Ok(())
    }

    /// Releases retained rollback authority after product processing admission.
    pub fn commit_processing_selection(&mut self) {
        if let Some(effects) = self.unit_effects.as_mut() {
            effects.original.take();
        }
    }

    /// Whether processing explicitly selected the exact pre-normalization source.
    ///
    /// This is independent of output suppression: a successful original-content
    /// selection may retain accepted credential outputs and publication callbacks.
    #[must_use]
    pub fn processing_original_selected(&self) -> bool {
        self.unit_effects
            .as_ref()
            .is_some_and(|effects| effects.original_selected)
    }

    /// Whether active processing explicitly discarded its proposed outputs.
    #[must_use]
    pub fn processing_outputs_suppressed(&self) -> bool {
        self.unit_effects
            .as_ref()
            .is_some_and(|effects| effects.outputs_suppressed)
    }

    /// Removes exactly the caller-owned optional credential mutations before
    /// forwarding, preserving request authority and revalidating the plan.
    ///
    /// # Errors
    /// Rejects unknown or duplicate references and unconsumed staged outputs.
    pub fn discard_credential_mutations(
        &mut self,
        references: &[http_access_types::CredentialRef],
    ) -> Result<(), RuntimeError> {
        if self.has_unconsumed_staged_outputs()
            || references.iter().enumerate().any(|(index, reference)| {
                references[..index].contains(reference)
                    || !self
                        .plan()
                        .credential_mutations()
                        .iter()
                        .any(|mutation| mutation.credential() == reference)
            })
        {
            return Err(RuntimeError::BindingMismatch);
        }
        let template = self.plan();
        let rebound = rebind_plan_filtered_credentials(
            template,
            self.request.binding()?,
            template.request_body(),
            references,
        )?;
        self.plan = StandaloneTrusted::validate(rebound, &self.request, &self.plan.snapshot_lease)?;
        Ok(())
    }

    pub(crate) fn has_unconsumed_staged_outputs(&self) -> bool {
        self.unit_effects
            .as_ref()
            .is_some_and(|effects| !effects.outputs.is_empty())
    }

    pub(crate) fn take_publication_fence(
        &mut self,
    ) -> Option<publication_fence::SharedPublicationFence> {
        let unit = self
            .unit_effects
            .as_mut()
            .and_then(|effects| effects.fence.take());
        let request = self.request.forwarding_publication_fence.take();
        match (unit, request) {
            (Some(unit), Some(request)) => Some(
                publication_fence::SharedPublicationFence::combine(unit, request),
            ),
            (unit, request) => unit.or(request),
        }
    }
}

/// Atomically consumes provider lineage while revalidating the returned pair.
///
/// # Errors
///
/// Rejects a foreign or rolled-back provider request, or a swapped, revised,
/// partially consumed, or expired plan/request pair.
pub fn prepare_standalone_exchange(
    lineage: ProviderRequestLineage,
    plan: StandalonePlan,
    request: RuntimeRequest,
) -> Result<StandaloneExchange, RuntimeError> {
    let ProviderRequestLineage {
        request_brand,
        admitted_revision,
    } = lineage;
    if !request.same_brand(&request_brand) || request.revision < admitted_revision {
        return Err(RuntimeError::BindingMismatch);
    }
    request.ensure_live()?;
    plan.validate_request(&request)?;
    Ok(StandaloneExchange {
        plan,
        request,
        unit_effects: None,
    })
}

/// Rebinds the pre-unit plan to the final unit revision.
///
/// The plan's request-body representation follows the final entity: a
/// normalized or replaced unit is canonical identity. The prior plan's
/// trailer policy is carried over because admitted trailers are preserved
/// across normalization and replacement; the runtime rebuilt the framing and
/// removed the coding, length, transfer, and trailer declarations only.
///
/// Revalidation runs before the publication fence: a unit that retains
/// trailers against an HTTP/1 origin (which cannot carry request trailers)
/// fails here with [`RuntimeError::BindingMismatch`], so the fence reports
/// `NotPublished` instead of a post-fence partial-transfer failure.
pub(crate) fn rebind_standalone_exchange_after_http_unit(
    prior: &StandalonePlan,
    request: RuntimeRequest,
    effects: unit_processing::HttpUnitEffects,
) -> Result<StandaloneExchange, RuntimeError> {
    let template = prior.forwarding_plan();
    let request_body = if template.request_body().representation() == request.representation {
        template.request_body()
    } else {
        let policy = template.request_body();
        http_access_types::RequestBodyPolicy::new(
            request.representation,
            policy.limits(),
            policy.trailer_policy(),
        )
        .map_err(|_| RuntimeError::InvalidInput)?
    };
    let rebound = rebind_plan_with_request_body(template, request.binding()?, request_body)?;
    let plan = StandaloneTrusted::validate(rebound, &request, &prior.snapshot_lease)?;
    if !effects.outputs.transport_requirement_met(
        &effects.output_grants,
        plan.forwarding_plan().origin_security(),
    ) {
        return Err(RuntimeError::BindingMismatch);
    }
    Ok(StandaloneExchange {
        plan,
        request,
        unit_effects: Some(effects),
    })
}

/// Trusted identities and nonce expected for one managed validation.
pub struct ManagedValidationContext {
    deployment_id: StableId,
    workload_id: StableId,
    trusted_enforcer_id: StableId,
    nonce: [u8; 32],
    maximum_lease_millis: u64,
}

impl ManagedValidationContext {
    /// Creates a checked managed validation context.
    ///
    /// # Errors
    ///
    /// Rejects a zero maximum lease.
    pub fn new(
        deployment_id: StableId,
        workload_id: StableId,
        trusted_enforcer_id: StableId,
        nonce: [u8; 32],
        maximum_lease_millis: u64,
    ) -> Result<Self, RuntimeError> {
        if maximum_lease_millis == 0 {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            deployment_id,
            workload_id,
            trusted_enforcer_id,
            nonce,
            maximum_lease_millis,
        })
    }
}

/// Trusted authoritative validation of absolute managed expiry.
pub trait ManagedExpiryAuthority: Send + Sync {
    /// Repeatably rejects expired, overlong, or context-mismatched managed state.
    ///
    /// This check does not consume replay state. Atomic one-use handle
    /// consumption belongs exclusively to [`ManagedCredentialRedeemer`].
    ///
    /// # Errors
    ///
    /// Returns a sanitized expiry error when authoritative state rejects the lease.
    fn validate(&self, check: &ManagedAuthorityCheck<'_>) -> Result<(), RuntimeError>;
}

/// Full context presented to repeatable authoritative managed expiry validation.
pub struct ManagedAuthorityCheck<'a> {
    request_binding: RequestBinding,
    plan_binding: PlanBinding,
    release_handles: &'a [ManagedReleaseHandle],
    deployment_id: &'a StableId,
    workload_id: &'a StableId,
    trusted_enforcer_id: &'a StableId,
    policy_generation: PolicyGeneration,
    nonce: [u8; 32],
    expires_at_unix_millis: u64,
    maximum_lease_millis: u64,
}

impl ManagedAuthorityCheck<'_> {
    /// Returns the exact request binding.
    #[must_use]
    pub const fn request_binding(&self) -> RequestBinding {
        self.request_binding
    }

    /// Returns the exact plan binding.
    #[must_use]
    pub const fn plan_binding(&self) -> PlanBinding {
        self.plan_binding
    }

    /// Returns release handles in credential-mutation order.
    #[must_use]
    pub fn release_handles(&self) -> &[ManagedReleaseHandle] {
        self.release_handles
    }

    /// Returns the deployment identity.
    #[must_use]
    pub const fn deployment_id(&self) -> &StableId {
        self.deployment_id
    }

    /// Returns the workload identity.
    #[must_use]
    pub const fn workload_id(&self) -> &StableId {
        self.workload_id
    }

    /// Returns the trusted-enforcer identity.
    #[must_use]
    pub const fn trusted_enforcer_id(&self) -> &StableId {
        self.trusted_enforcer_id
    }

    /// Returns the policy generation.
    #[must_use]
    pub const fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }

    /// Returns the replay nonce.
    #[must_use]
    pub const fn nonce(&self) -> [u8; 32] {
        self.nonce
    }

    /// Returns absolute managed expiry.
    #[must_use]
    pub const fn expires_at_unix_millis(&self) -> u64 {
        self.expires_at_unix_millis
    }

    /// Returns the configured maximum lease interval.
    #[must_use]
    pub const fn maximum_lease_millis(&self) -> u64 {
        self.maximum_lease_millis
    }
}

/// One locally reconstructed release handle in credential-mutation order.
#[derive(Clone)]
pub struct ManagedReleaseHandle {
    credential_id: StableId,
    material_version: u64,
    handle_id: StableId,
    handle_version: u64,
    binding: ReleaseHandleBinding,
}

impl ManagedReleaseHandle {
    /// Returns the credential identifier.
    #[must_use]
    pub const fn credential_id(&self) -> &StableId {
        &self.credential_id
    }

    /// Returns the credential material version.
    #[must_use]
    pub const fn material_version(&self) -> u64 {
        self.material_version
    }

    /// Returns the release-handle identifier.
    #[must_use]
    pub const fn handle_id(&self) -> &StableId {
        &self.handle_id
    }

    /// Returns the release-handle version.
    #[must_use]
    pub const fn handle_version(&self) -> u64 {
        self.handle_version
    }

    /// Returns the complete release-handle binding.
    #[must_use]
    pub const fn binding(&self) -> ReleaseHandleBinding {
        self.binding
    }
}

/// A non-cloneable validated managed plan.
pub struct ValidatedManagedPlan {
    plan: ForwardingPlan,
    snapshot_lease: SnapshotLease,
    request_brand: Arc<()>,
    request_revision: u64,
    body_representation: BodyRepresentation,
    request_binding: RequestBinding,
    release_handles: Vec<ManagedReleaseHandle>,
    deployment_id: StableId,
    workload_id: StableId,
    trusted_enforcer_id: StableId,
    nonce: [u8; 32],
    expires_at_unix_millis: u64,
    generation: PolicyGeneration,
    capability: Arc<()>,
    maximum_lease_millis: u64,
    request_clock: Arc<dyn Clock>,
    absolute_deadline_millis: u64,
    managed_network_policy: Arc<ManagedNetworkPolicy>,
}

impl ValidatedManagedPlan {
    pub(crate) fn forwarding_plan_arc(&self) -> Arc<ForwardingPlan> {
        Arc::new(self.plan.clone())
    }

    pub(crate) fn snapshot_lease(&self) -> SnapshotLease {
        self.snapshot_lease.clone()
    }

    pub(crate) fn request_clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.request_clock)
    }

    pub(crate) const fn absolute_deadline(&self) -> u64 {
        self.absolute_deadline_millis
    }

    pub(crate) fn network_policy(&self) -> Arc<ManagedNetworkPolicy> {
        Arc::clone(&self.managed_network_policy)
    }

    /// Returns the complete validated plan binding.
    #[must_use]
    pub const fn binding(&self) -> PlanBinding {
        self.plan.binding()
    }

    /// Verifies that the plan is still paired with its exact request.
    ///
    /// # Errors
    ///
    /// Rejects request, revision, body-state, or binding substitution.
    pub fn validate_request(&self, request: &RuntimeRequest) -> Result<(), RuntimeError> {
        if !self.snapshot_lease.owns(self.plan.snapshot_identity())
            || self.managed_network_policy.generation() != self.generation
        {
            return Err(RuntimeError::ForeignSnapshot);
        }
        validate_executable_pair(
            &self.request_brand,
            self.request_revision,
            self.body_representation,
            self.request_binding,
            request,
        )
    }

    /// Returns the stage deadline capped by the request's remaining lifetime.
    ///
    /// # Errors
    ///
    /// Rejects an already expired request.
    pub fn stage_deadline_millis(&self, stage: ExecutionStage) -> Result<u64, RuntimeError> {
        capped_stage_deadline(
            self.request_clock.as_ref(),
            self.absolute_deadline_millis,
            self.plan.timeouts(),
            stage,
        )
    }

    fn authority_check(&self) -> ManagedAuthorityCheck<'_> {
        ManagedAuthorityCheck {
            request_binding: self.request_binding,
            plan_binding: self.plan.binding(),
            release_handles: &self.release_handles,
            deployment_id: &self.deployment_id,
            workload_id: &self.workload_id,
            trusted_enforcer_id: &self.trusted_enforcer_id,
            policy_generation: self.generation,
            nonce: self.nonce,
            expires_at_unix_millis: self.expires_at_unix_millis,
            maximum_lease_millis: self.maximum_lease_millis,
        }
    }

    fn audit_challenge(
        &self,
        event_id: StableId,
        request: &RuntimeRequest,
        audit_sink: Arc<dyn DurableAuditSink>,
    ) -> Result<(DurableAuditEvent, DurableAuditChallenge), RuntimeError> {
        self.validate_request(request)?;
        let release_handle_bindings = self
            .release_handles
            .iter()
            .map(ManagedReleaseHandle::binding)
            .collect::<Vec<_>>();
        let binding = AuditEventBinding::compute(AuditEventBindingInput {
            event_id: &event_id,
            request_binding: self.request_binding,
            plan_binding: self.plan.binding(),
            release_handle_bindings: &release_handle_bindings,
            policy_generation: self.generation,
            deployment_id: &self.deployment_id,
            workload_id: &self.workload_id,
            trusted_enforcer_id: &self.trusted_enforcer_id,
            nonce: self.nonce,
            origin: self.plan.origin(),
            route: self.plan.route(),
            origin_security: self.plan.origin_security(),
            expires_at_unix_ms: self.expires_at_unix_millis,
            request_revision: self.request_revision,
            body_representation: self.body_representation,
        })
        .map_err(|_| RuntimeError::InvalidInput)?;
        let event = DurableAuditEvent {
            event_id,
            binding,
            plan: self.plan.clone(),
            release_handles: self.release_handles.clone(),
            deployment_id: self.deployment_id.clone(),
            workload_id: self.workload_id.clone(),
            trusted_enforcer_id: self.trusted_enforcer_id.clone(),
            nonce: self.nonce,
            expires_at_unix_millis: self.expires_at_unix_millis,
            request_revision: self.request_revision,
            body_representation: self.body_representation,
        };
        let challenge = DurableAuditChallenge {
            plan_capability: Arc::clone(&self.capability),
            request_brand: Arc::clone(&self.request_brand),
            request_revision: self.request_revision,
            request_binding: self.request_binding,
            event_binding: binding,
            plan_binding: self.plan.binding(),
            snapshot_identity: self.plan.snapshot_identity().clone(),
            policy_generation: self.generation,
            body_representation: self.body_representation,
            terminal_capability: Arc::new(()),
            audit_sink,
        };
        Ok((event, challenge))
    }

    /// Sends an event and its unforgeable challenge directly to the durable sink.
    ///
    /// # Errors
    ///
    /// Rejects stale request state, sink failure, or a swapped sink receipt.
    pub(crate) fn commit_audit<'a>(
        &'a self,
        event_id: StableId,
        request: &'a RuntimeRequest,
        expiry: &'a dyn ManagedExpiryAuthority,
        sink: Arc<dyn DurableAuditSink>,
    ) -> BoxFuture<'a, Result<DurableAuditAcceptance, RuntimeError>> {
        let parts = self.audit_challenge(event_id, request, Arc::clone(&sink));
        let clock = Arc::clone(&request.body.clock);
        let deadline = request.absolute_deadline_millis;
        Box::pin(async move {
            let (event, challenge) = parts?;
            expiry.validate(&self.authority_check())?;
            let reservation = {
                let mut commit = sink.commit_started(&event, challenge);
                let mut timer = clock.sleep_until(deadline);
                std::future::poll_fn(|context| {
                    if clock.monotonic_millis() >= deadline
                        || timer.as_mut().poll(context).is_ready()
                    {
                        return Poll::Ready(Err(RuntimeError::DeadlineExceeded));
                    }
                    commit.as_mut().poll(context)
                })
                .await?
            };
            expiry.validate(&self.authority_check())?;
            let receipt = &reservation.started_receipt;
            let obligation = &reservation.terminal_obligation;
            if receipt.event_binding != event.binding
                || receipt.plan_binding != event.plan_binding()
                || obligation.started_event_binding != event.binding
                || obligation.request_binding != self.request_binding
                || obligation.plan_binding != self.plan.binding()
                || obligation.policy_generation != self.generation
                || obligation.request_revision != self.request_revision
                || obligation.body_representation != self.body_representation
                || !Arc::ptr_eq(&self.capability, &receipt.plan_capability)
                || !Arc::ptr_eq(&self.capability, &obligation.plan_capability)
                || !Arc::ptr_eq(
                    &receipt.terminal_capability,
                    &obligation.terminal_capability,
                )
                || !Arc::ptr_eq(&receipt.audit_sink, &obligation.audit_sink)
                || !Arc::ptr_eq(&sink, &obligation.audit_sink)
                || !receipt
                    .snapshot_identity
                    .same_snapshot(self.plan.snapshot_identity())
                || !obligation
                    .snapshot_identity
                    .same_snapshot(self.plan.snapshot_identity())
            {
                return Err(RuntimeError::AuditMismatch);
            }
            Ok(DurableAuditAcceptance {
                event,
                receipt: reservation.started_receipt,
                terminal_obligation: reservation.terminal_obligation,
            })
        })
    }

    /// Consumes and verifies a durable-started receipt before redemption.
    ///
    /// # Errors
    ///
    /// Rejects a receipt from another event, plan, request, or revision.
    #[allow(clippy::needless_pass_by_value)]
    pub(crate) fn accept_audit_receipt(
        &self,
        request: &RuntimeRequest,
        acceptance: DurableAuditAcceptance,
        expiry: &dyn ManagedExpiryAuthority,
    ) -> Result<CredentialRedemptionPermit, RuntimeError> {
        let DurableAuditAcceptance {
            event,
            receipt,
            terminal_obligation,
        } = acceptance;
        self.validate_request(request)?;
        expiry.validate(&self.authority_check())?;
        if self.release_handles.is_empty() {
            return Err(RuntimeError::InvalidInput);
        }
        if !Arc::ptr_eq(&self.capability, &receipt.plan_capability)
            || !request.same_brand(&receipt.request_brand)
            || receipt.request_revision != request.revision
            || receipt.event_binding != event.binding
            || terminal_obligation.started_event_binding != event.binding
            || !request.same_brand(&terminal_obligation.request_brand)
            || terminal_obligation.request_binding != self.request_binding
            || terminal_obligation.plan_binding != self.plan.binding()
            || terminal_obligation.policy_generation != self.generation
            || terminal_obligation.request_revision != request.revision
            || terminal_obligation.body_representation != self.body_representation
            || receipt.plan_binding != self.plan.binding()
            || event.plan_binding() != self.plan.binding()
            || !Arc::ptr_eq(&self.capability, &terminal_obligation.plan_capability)
            || !Arc::ptr_eq(
                &receipt.terminal_capability,
                &terminal_obligation.terminal_capability,
            )
            || !Arc::ptr_eq(&receipt.audit_sink, &terminal_obligation.audit_sink)
            || !receipt
                .snapshot_identity
                .same_snapshot(self.plan.snapshot_identity())
            || !terminal_obligation
                .snapshot_identity
                .same_snapshot(self.plan.snapshot_identity())
        {
            return Err(RuntimeError::AuditMismatch);
        }
        Ok(CredentialRedemptionPermit {
            snapshot_lease: self.snapshot_lease.clone(),
            plan_capability: Arc::clone(&self.capability),
            event_binding: event.binding,
            request_binding: self.request_binding,
            plan_binding: self.plan.binding(),
            release_handles: self.release_handles.clone(),
            deployment_id: self.deployment_id.clone(),
            workload_id: self.workload_id.clone(),
            trusted_enforcer_id: self.trusted_enforcer_id.clone(),
            policy_generation: self.generation,
            nonce: self.nonce,
            expires_at_unix_millis: self.expires_at_unix_millis,
            maximum_lease_millis: self.maximum_lease_millis,
            request_clock: Arc::clone(&self.request_clock),
            absolute_deadline_millis: self.absolute_deadline_millis,
            terminal_obligation,
        })
    }
}

/// The only locally validated terminal managed states.
#[allow(clippy::large_enum_variant)]
pub enum ManagedDecision {
    /// Managed policy denied forwarding.
    Deny {
        /// Sanitized terminal reason.
        reason: DecisionReason,
        /// Decision provenance.
        provenance: DecisionProvenance,
    },
    /// Managed forwarding intent passed every local check.
    Forward(ValidatedManagedPlan),
}

/// Validator for the fail-closed managed host-enforcer profile.
pub struct HostEnforcer;

impl HostEnforcer {
    /// Consumes untrusted managed wire state and validates all local bindings.
    ///
    /// # Errors
    ///
    /// Rejects foreign, expired, unknown, reordered, or mismatched wire intent.
    #[allow(clippy::too_many_lines)]
    pub fn validate(
        decision: ManagedWireDecision,
        request: &RuntimeRequest,
        snapshot: &SnapshotLease,
        context: &ManagedValidationContext,
        expiry: &dyn ManagedExpiryAuthority,
    ) -> Result<ManagedDecision, RuntimeError> {
        let wire = match decision.into_kind() {
            ManagedWireDecisionKind::Deny { reason, provenance } => {
                request.ensure_live()?;
                if provenance.generation() != snapshot.generation() || provenance.reason() != reason
                {
                    return Err(RuntimeError::BindingMismatch);
                }
                return Ok(ManagedDecision::Deny { reason, provenance });
            }
            ManagedWireDecisionKind::Forward(wire) => wire,
        };

        request.ensure_live()?;
        let request_binding = request.binding()?;
        if wire.request_binding() != request_binding
            || wire.policy_generation() != snapshot.0.generation
            || wire.deployment_id().as_str() != context.deployment_id.as_str()
            || wire.workload_id().as_str() != context.workload_id.as_str()
            || wire.trusted_enforcer_id().as_str() != context.trusted_enforcer_id.as_str()
            || !constant_time_nonce_eq(wire.nonce(), &context.nonce)
            || !snapshot.validates_sensitive_presence(request)
        {
            return Err(RuntimeError::BindingMismatch);
        }
        let template = snapshot
            .0
            .templates
            .get(wire.plan_template_id().as_str())
            .ok_or(RuntimeError::UnknownReference)?;
        let plan = rebind_plan(template, request_binding)?;
        if plan.binding() != wire.plan_binding() {
            return Err(RuntimeError::BindingMismatch);
        }
        validate_managed_profile(&plan)?;
        let policy_reference = plan
            .managed_network_policy()
            .ok_or(RuntimeError::ManagedProfileViolation)?;
        let managed_network_policy = snapshot
            .0
            .managed_network_policies
            .get(&(
                policy_reference.id().as_str().to_owned(),
                policy_reference.version(),
                policy_reference.binding(),
            ))
            .cloned()
            .ok_or(RuntimeError::UnknownReference)?;
        if !plan_fits_resource_limits(&plan, snapshot.0.resource_limits) {
            return Err(RuntimeError::LimitExceeded);
        }
        if !plan_matches_request(&plan, request) {
            return Err(RuntimeError::BindingMismatch);
        }

        let mutations = plan.credential_mutations();
        if mutations.len() != wire.credential_handles().len() {
            return Err(RuntimeError::BindingMismatch);
        }
        let mut release_handles = Vec::with_capacity(mutations.len());
        for (mutation, asserted) in mutations.iter().zip(wire.credential_handles()) {
            let credential = mutation.credential();
            let registered = snapshot
                .0
                .handles
                .get(asserted.release_handle_id().as_str())
                .ok_or(RuntimeError::UnknownReference)?;
            if credential.id().as_str() != asserted.credential_id().as_str()
                || credential.version() != asserted.material_version()
                || registered.handle_version != asserted.handle_version()
                || registered.credential_id.as_str() != asserted.credential_id().as_str()
                || registered.material_version != asserted.material_version()
            {
                return Err(RuntimeError::BindingMismatch);
            }
            let binding = ReleaseHandleBinding::compute(ReleaseHandleBindingInput {
                request_binding,
                plan_binding: plan.binding(),
                deployment_id: &context.deployment_id,
                workload_id: &context.workload_id,
                trusted_enforcer_id: &context.trusted_enforcer_id,
                policy_generation: snapshot.0.generation,
                credential_id: credential.id(),
                material_version: credential.version(),
                handle_id: &registered.handle_id,
                handle_version: registered.handle_version,
                origin: plan.origin(),
                route: plan.route(),
                origin_security: plan.origin_security(),
                nonce: context.nonce,
                expires_at_unix_ms: wire.expires_at_unix_ms(),
            })
            .map_err(|_| RuntimeError::InvalidInput)?;
            if binding != asserted.release_handle_binding() {
                return Err(RuntimeError::BindingMismatch);
            }
            release_handles.push(ManagedReleaseHandle {
                credential_id: registered.credential_id.clone(),
                material_version: registered.material_version,
                handle_id: registered.handle_id.clone(),
                handle_version: registered.handle_version,
                binding,
            });
        }
        let validated = ValidatedManagedPlan {
            plan,
            snapshot_lease: snapshot.clone(),
            request_brand: Arc::clone(&request.brand),
            request_revision: request.revision,
            body_representation: request.representation,
            request_binding,
            release_handles,
            deployment_id: context.deployment_id.clone(),
            workload_id: context.workload_id.clone(),
            trusted_enforcer_id: context.trusted_enforcer_id.clone(),
            nonce: context.nonce,
            expires_at_unix_millis: wire.expires_at_unix_ms(),
            generation: snapshot.0.generation,
            capability: Arc::new(()),
            maximum_lease_millis: context.maximum_lease_millis,
            request_clock: Arc::clone(&request.body.clock),
            absolute_deadline_millis: request.absolute_deadline_millis,
            managed_network_policy,
        };
        expiry.validate(&validated.authority_check())?;
        Ok(ManagedDecision::Forward(validated))
    }
}

fn rebind_plan(
    template: &ForwardingPlan,
    request_binding: RequestBinding,
) -> Result<ForwardingPlan, RuntimeError> {
    rebind_plan_with_request_body(template, request_binding, template.request_body())
}

fn rebind_plan_with_request_body(
    template: &ForwardingPlan,
    request_binding: RequestBinding,
    request_body: http_access_types::RequestBodyPolicy,
) -> Result<ForwardingPlan, RuntimeError> {
    rebind_plan_filtered_credentials(template, request_binding, request_body, &[])
}

fn rebind_plan_filtered_credentials(
    template: &ForwardingPlan,
    request_binding: RequestBinding,
    request_body: http_access_types::RequestBodyPolicy,
    discarded: &[http_access_types::CredentialRef],
) -> Result<ForwardingPlan, RuntimeError> {
    ForwardingPlan::new(ForwardingPlanInput {
        snapshot_identity: template.snapshot_identity().clone(),
        request_binding,
        origin: template.origin().clone(),
        origin_protocol: template.origin_protocol(),
        route: template.route().clone(),
        origin_security: template.origin_security().clone(),
        managed_network_policy: template.managed_network_policy().cloned(),
        timeouts: template.timeouts(),
        request_body,
        response: template.response(),
        request_mutation_batches: template.request_mutation_batches().to_vec(),
        response_mutation_batches: template.response_mutation_batches().to_vec(),
        redaction: template.redaction().cloned(),
        capture: template.capture().cloned(),
        upgrade: template.upgrade().clone(),
        provenance: template.provenance().clone(),
        credential_mutations: template
            .credential_mutations()
            .iter()
            .filter(|mutation| !discarded.contains(mutation.credential()))
            .cloned()
            .collect(),
    })
    .map_err(|_| RuntimeError::InvalidInput)
}

fn validate_managed_profile(plan: &ForwardingPlan) -> Result<(), RuntimeError> {
    let origin_secure = matches!(
        plan.origin_security(),
        TransportSecurity::Tls(tls) if !matches!(tls.trust(), TlsTrust::Insecure)
    );
    let direct_with_network_policy = matches!(
        plan.route(),
        http_access_types::Route::Direct {
            target: http_access_types::DirectConnectTarget::Origin
        }
    ) && plan.managed_network_policy().is_some();
    if !origin_secure
        || !direct_with_network_policy
        || plan.credential_mutations().len() > MAX_MANAGED_CREDENTIAL_HANDLES
    {
        return Err(RuntimeError::ManagedProfileViolation);
    }
    Ok(())
}

fn plan_matches_request(plan: &ForwardingPlan, request: &RuntimeRequest) -> bool {
    if plan.request_body().representation() != request.representation {
        return false;
    }
    // An HTTP/1 origin transport exposes no request trailers. Preserved
    // trailers require valid entity framing on the final version.
    // A complete retained unit knows its trailer set, so the mismatch is
    // decided here, before any publication fence, instead of failing the
    // transfer after the head handoff.
    if plan.origin_protocol() == http_access_types::HttpProtocol::Http1
        && request.retains_trailers()
    {
        return false;
    }
    let policy = plan.request_body();
    let limits = policy.limits();
    let bounds = request.body.bounds();
    let source_limit = match request.representation {
        BodyRepresentation::PreservedContentCoded => limits.wire_bytes(),
        BodyRepresentation::CanonicalIdentity => limits.decoded_bytes(),
    };
    if bounds.current_source_bytes() > source_limit
        || bounds.canonical_bytes() > limits.decoded_bytes()
        || bounds.chunk_bytes() > limits.chunk_bytes()
        || bounds.idle_millis() > plan.timeouts().body_idle_ms()
        || bounds.trailer_count() > limits.trailer_count()
        || bounds.trailer_bytes() > limits.trailer_bytes()
        || (policy.trailer_policy() == http_access_types::TrailerPolicy::Deny
            && (bounds.trailer_count() != 0
                || bounds.trailer_bytes() != 0
                || request_has_header(request, "trailer")))
    {
        return false;
    }
    match (plan.upgrade(), request.facts.upgrade()) {
        (UpgradePolicy::Deny, _) | (UpgradePolicy::WebSocket, Some(UpgradeIntent::WebSocket)) => {
            true
        }
        (UpgradePolicy::Opaque(expected), Some(UpgradeIntent::Other(actual))) => expected == actual,
        (UpgradePolicy::WebSocket | UpgradePolicy::Opaque(_), _) => false,
    }
}

fn request_has_header(request: &RuntimeRequest, name: &str) -> bool {
    request
        .facts
        .headers()
        .iter()
        .any(|field| field.name().as_str() == name)
        || request
            .header_facts
            .sensitive_header_presence()
            .iter()
            .any(|present| present.as_str() == name)
}

fn canonical_identity_forbidden_header(name: &str) -> bool {
    matches!(
        name,
        "content-encoding" | "content-length" | "transfer-encoding" | "trailer"
    )
}

fn valid_canonical_header_name(name: &str) -> bool {
    fn token_byte(byte: u8) -> bool {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    }

    !name.is_empty()
        && name.len() <= 256
        && name
            .bytes()
            .all(|byte| token_byte(byte) && !byte.is_ascii_uppercase())
}

fn constant_time_nonce_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

fn plan_has_exact_membership(plan: &ForwardingPlan, registries: &SnapshotRegistries) -> bool {
    let member = |entries: &BTreeSet<(String, u64)>, id: &StableId, version| {
        entries.contains(&(id.as_str().to_owned(), version))
    };
    if plan
        .redaction()
        .is_some_and(|value| !member(&registries.redactions, value.id(), value.version()))
        || plan.capture().is_some_and(|value| {
            let reference = value.reference();
            !member(&registries.captures, reference.id(), reference.version())
        })
        || plan.credential_mutations().iter().any(|value| {
            let reference = value.credential();
            !member(&registries.credentials, reference.id(), reference.version())
        })
    {
        return false;
    }
    true
}

fn plan_has_tls_trust(plan: &ForwardingPlan, trusts: &TlsTrustMap) -> bool {
    let security_member = |security: &TransportSecurity| {
        let TransportSecurity::Tls(tls) = security else {
            return true;
        };
        trusts.contains_key(&TlsTrustKey::from_selector(tls.trust()))
    };
    security_member(plan.origin_security())
        && match plan.route() {
            http_access_types::Route::Direct { .. } => true,
            http_access_types::Route::GenericParent { security, .. }
            | http_access_types::Route::AclProxyParent { security, .. } => {
                security_member(security)
            }
        }
}

fn plan_has_managed_network_policy(
    plan: &ForwardingPlan,
    policies: &BTreeMap<(String, u64, ManagedNetworkPolicyBinding), Arc<ManagedNetworkPolicy>>,
) -> bool {
    plan.managed_network_policy().is_none_or(|reference| {
        policies.contains_key(&(
            reference.id().as_str().to_owned(),
            reference.version(),
            reference.binding(),
        ))
    })
}

fn plan_fits_resource_limits(plan: &ForwardingPlan, limits: RuntimeResourceLimits) -> bool {
    let request = plan.request_body();
    let response = plan.response();
    request.projection_is_valid()
        && response.projection_is_valid()
        && request.projection().simultaneous_peak_bytes() <= limits.request_peak_bytes
        && response.projection().simultaneous_peak_bytes() <= limits.response_peak_bytes
        && plan.capture().is_none_or(|capture| {
            capture.projection_is_valid()
                && capture.projection().simultaneous_peak_bytes() <= limits.capture_peak_bytes
        })
}

fn validate_executable_pair(
    brand: &Arc<()>,
    revision: u64,
    representation: BodyRepresentation,
    binding: RequestBinding,
    request: &RuntimeRequest,
) -> Result<(), RuntimeError> {
    request.ensure_live()?;
    if !request.same_brand(brand)
        || request.revision != revision
        || request.representation != representation
        || request.binding()? != binding
    {
        return Err(RuntimeError::BindingMismatch);
    }
    Ok(())
}

fn capped_stage_deadline(
    clock: &dyn Clock,
    absolute_deadline_millis: u64,
    timeouts: http_access_types::StageTimeouts,
    stage: ExecutionStage,
) -> Result<u64, RuntimeError> {
    let now = clock.monotonic_millis();
    if now >= absolute_deadline_millis {
        return Err(RuntimeError::DeadlineExceeded);
    }
    let timeout = match stage {
        ExecutionStage::Connect => timeouts.connect_ms(),
        ExecutionStage::ResponseHead => timeouts.response_head_ms(),
        ExecutionStage::BodyIdle => timeouts.body_idle_ms(),
        ExecutionStage::UpgradeIdle => timeouts.upgrade_idle_ms(),
    };
    Ok(now.saturating_add(timeout).min(absolute_deadline_millis))
}

/// Product observation code invoked only on a runtime-owned worker.
pub trait ObservationSink: Send + 'static {
    /// Records one already admitted typed, sanitized event.
    fn record(&mut self, facts: &DecisionAuditFacts);
}

/// Nonblocking best-effort admission result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BestEffortAdmission {
    /// The worker queue accepted the payload.
    Accepted,
    /// No queue slot was immediately available.
    DroppedFull,
    /// The payload or aggregate pool bound would be exceeded.
    DroppedLimit,
    /// Admission was closed.
    DroppedClosed,
}

struct QueueShared {
    admission: AtomicUsize,
    worker_thread: OnceLock<thread::Thread>,
    #[cfg(test)]
    empty_observation_hook: Mutex<Option<Arc<BestEffortEmptyObservationHook>>>,
    _pool_permit: BestEffortPoolPermit,
}

#[cfg(test)]
struct BestEffortEmptyObservationHook {
    observed: std::sync::Barrier,
    release: std::sync::Barrier,
}

struct QueueAdmissionGuard<'queue> {
    shared: &'queue QueueShared,
}

struct WorkerQueue {
    shared: Arc<QueueShared>,
    sender: tokio::sync::mpsc::Sender<DecisionAuditFacts>,
    max_fact_bytes: usize,
    worker: Option<JoinHandle<()>>,
}

const BEST_EFFORT_CLOSED_BIT: usize = 1usize << (usize::BITS - 1);
const BEST_EFFORT_ACTIVE_MASK: usize = BEST_EFFORT_CLOSED_BIT - 1;

#[derive(Clone, Copy, Eq, PartialEq)]
struct BestEffortWorkerBudget {
    workers: usize,
    pool_bytes: usize,
}

static BEST_EFFORT_WORKER_BUDGET: Mutex<BestEffortWorkerBudget> =
    Mutex::new(BestEffortWorkerBudget {
        workers: 0,
        pool_bytes: 0,
    });

struct BestEffortWorkerPermit;

struct BestEffortPoolPermit {
    pool_bytes: usize,
}

impl BestEffortWorkerPermit {
    fn acquire(pool_bytes: usize) -> Result<(Self, BestEffortPoolPermit), RuntimeError> {
        let mut budget = BEST_EFFORT_WORKER_BUDGET
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let workers = budget
            .workers
            .checked_add(1)
            .ok_or(RuntimeError::LimitExceeded)?;
        let aggregate_pool_bytes = budget
            .pool_bytes
            .checked_add(pool_bytes)
            .ok_or(RuntimeError::LimitExceeded)?;
        if workers > MAX_BEST_EFFORT_WORKERS || aggregate_pool_bytes > MAX_BEST_EFFORT_POOL_BYTES {
            return Err(RuntimeError::LimitExceeded);
        }
        budget.workers = workers;
        budget.pool_bytes = aggregate_pool_bytes;
        Ok((Self, BestEffortPoolPermit { pool_bytes }))
    }
}

impl Drop for BestEffortWorkerPermit {
    fn drop(&mut self) {
        let mut budget = BEST_EFFORT_WORKER_BUDGET
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        budget.workers = budget.workers.saturating_sub(1);
    }
}

impl Drop for BestEffortPoolPermit {
    fn drop(&mut self) {
        let mut budget = BEST_EFFORT_WORKER_BUDGET
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        budget.pool_bytes = budget.pool_bytes.saturating_sub(self.pool_bytes);
    }
}

impl WorkerQueue {
    fn new(
        capacity: usize,
        max_fact_bytes: usize,
        pool_bytes: usize,
        mut consume: impl FnMut(&DecisionAuditFacts) + Send + 'static,
    ) -> Result<Self, RuntimeError> {
        let Some(pool_slots) = capacity.checked_add(1) else {
            return Err(RuntimeError::InvalidInput);
        };
        let Some(required_pool_bytes) = pool_slots.checked_mul(max_fact_bytes) else {
            return Err(RuntimeError::InvalidInput);
        };
        if capacity == 0 || max_fact_bytes == 0 || pool_bytes < required_pool_bytes {
            return Err(RuntimeError::InvalidInput);
        }
        let (worker_permit, pool_permit) = BestEffortWorkerPermit::acquire(required_pool_bytes)?;
        let (sender, receiver) = tokio::sync::mpsc::channel(capacity);
        let shared = Arc::new(QueueShared {
            admission: AtomicUsize::new(0),
            worker_thread: OnceLock::new(),
            #[cfg(test)]
            empty_observation_hook: Mutex::new(None),
            _pool_permit: pool_permit,
        });
        let worker_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("http-access-best-effort-sink".to_owned())
            .spawn(move || {
                let _worker_permit = worker_permit;
                run_best_effort_worker(receiver, &worker_shared, &mut consume);
            })
            .map_err(|_| RuntimeError::ServiceFailure)?;
        Ok(Self {
            shared,
            sender,
            max_fact_bytes,
            worker: Some(worker),
        })
    }

    fn try_submit(&self, facts: DecisionAuditFacts) -> BestEffortAdmission {
        if facts.retained_bytes() > self.max_fact_bytes {
            return BestEffortAdmission::DroppedLimit;
        }
        let Some(_admission) = self.shared.try_enter() else {
            return BestEffortAdmission::DroppedClosed;
        };
        match self.sender.try_send(facts) {
            Ok(()) => {
                self.shared.wake_worker();
                BestEffortAdmission::Accepted
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                BestEffortAdmission::DroppedFull
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                BestEffortAdmission::DroppedClosed
            }
        }
    }

    fn close_admission(&self) {
        self.shared.close_admission();
    }
}

impl Drop for WorkerQueue {
    fn drop(&mut self) {
        self.shared.close_admission();
        // A product sink may block its worker indefinitely. The detached worker
        // retains process-wide worker and pool permits, bounding detached work.
        let _ = self.worker.take();
    }
}

fn run_best_effort_worker(
    mut receiver: tokio::sync::mpsc::Receiver<DecisionAuditFacts>,
    shared: &QueueShared,
    consume: &mut impl FnMut(&DecisionAuditFacts),
) {
    let _ = shared.worker_thread.set(thread::current());
    loop {
        let facts = match receiver.try_recv() {
            Ok(facts) => facts,
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                #[cfg(test)]
                shared.pause_after_empty_observation();
                if !shared.is_closed_and_quiescent() {
                    thread::park();
                    continue;
                }
                // The acquire observation above proves that every pre-close
                // submitter has released admission. Recheck after that proof
                // before treating the earlier empty observation as terminal.
                let Ok(facts) = receiver.try_recv() else {
                    return;
                };
                facts
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => return,
        };
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| consume(&facts))).is_err() {
            shared.close_admission();
            receiver.close();
            while receiver.try_recv().is_ok() {}
            return;
        }
    }
}

impl QueueShared {
    fn try_enter(&self) -> Option<QueueAdmissionGuard<'_>> {
        let mut state = self.admission.load(Ordering::Acquire);
        loop {
            if state & BEST_EFFORT_CLOSED_BIT != 0
                || state & BEST_EFFORT_ACTIVE_MASK == BEST_EFFORT_ACTIVE_MASK
            {
                return None;
            }
            match self.admission.compare_exchange_weak(
                state,
                state + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(QueueAdmissionGuard { shared: self }),
                Err(observed) => state = observed,
            }
        }
    }

    fn close_admission(&self) {
        self.admission
            .fetch_or(BEST_EFFORT_CLOSED_BIT, Ordering::AcqRel);
        self.wake_worker();
    }

    fn is_closed_and_quiescent(&self) -> bool {
        self.admission.load(Ordering::Acquire) == BEST_EFFORT_CLOSED_BIT
    }

    fn wake_worker(&self) {
        if let Some(worker) = self.worker_thread.get() {
            worker.unpark();
        }
    }

    #[cfg(test)]
    fn pause_after_empty_observation(&self) {
        let hook = self
            .empty_observation_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(hook) = hook {
            hook.observed.wait();
            hook.release.wait();
        }
    }
}

impl Drop for QueueAdmissionGuard<'_> {
    fn drop(&mut self) {
        let before = self.shared.admission.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(
            before & BEST_EFFORT_ACTIVE_MASK != 0,
            "best-effort admission underflow"
        );
        self.shared.wake_worker();
    }
}

/// Runtime-owned observation queue and worker boundary.
pub struct ObservationQueue(WorkerQueue);

impl ObservationQueue {
    /// Starts one bounded runtime-owned observation worker.
    ///
    /// # Errors
    ///
    /// Rejects invalid bounds or worker creation failure.
    pub fn new(
        capacity: usize,
        max_fact_bytes: usize,
        pool_bytes: usize,
        mut sink: Box<dyn ObservationSink>,
    ) -> Result<Self, RuntimeError> {
        WorkerQueue::new(capacity, max_fact_bytes, pool_bytes, move |facts| {
            sink.record(facts);
        })
        .map(Self)
    }

    /// Attempts typed admission without calling or waiting for product sink code.
    #[must_use]
    pub fn try_submit(&self, facts: DecisionAuditFacts) -> BestEffortAdmission {
        self.0.try_submit(facts)
    }

    /// Permanently closes producer admission.
    pub fn close_admission(&self) {
        self.0.close_admission();
    }
}

/// Sanitized facts durably committed before managed credential release.
#[derive(Clone)]
pub struct DurableAuditEvent {
    event_id: StableId,
    binding: AuditEventBinding,
    plan: ForwardingPlan,
    release_handles: Vec<ManagedReleaseHandle>,
    deployment_id: StableId,
    workload_id: StableId,
    trusted_enforcer_id: StableId,
    nonce: [u8; 32],
    expires_at_unix_millis: u64,
    request_revision: u64,
    body_representation: BodyRepresentation,
}

impl DurableAuditEvent {
    /// Returns the stable event identifier.
    #[must_use]
    pub const fn event_id(&self) -> &StableId {
        &self.event_id
    }

    /// Returns the complete event binding.
    #[must_use]
    pub const fn binding(&self) -> AuditEventBinding {
        self.binding
    }

    /// Returns the complete forwarding-plan binding.
    #[must_use]
    pub const fn plan_binding(&self) -> PlanBinding {
        self.plan.binding()
    }

    /// Returns the complete non-secret forwarding intent committed by the event.
    #[must_use]
    pub const fn plan(&self) -> &ForwardingPlan {
        &self.plan
    }

    /// Returns reconstructed release handles in credential-mutation order.
    #[must_use]
    pub fn release_handles(&self) -> &[ManagedReleaseHandle] {
        &self.release_handles
    }

    /// Returns deployment, workload, and trusted-enforcer identities.
    #[must_use]
    pub const fn managed_identities(&self) -> (&StableId, &StableId, &StableId) {
        (
            &self.deployment_id,
            &self.workload_id,
            &self.trusted_enforcer_id,
        )
    }

    /// Returns the managed replay nonce.
    #[must_use]
    pub const fn nonce(&self) -> [u8; 32] {
        self.nonce
    }

    /// Returns absolute managed expiry.
    #[must_use]
    pub const fn expires_at_unix_millis(&self) -> u64 {
        self.expires_at_unix_millis
    }

    /// Returns the bound request revision and body representation.
    #[must_use]
    pub const fn request_state(&self) -> (u64, BodyRepresentation) {
        (self.request_revision, self.body_representation)
    }

    /// Returns the durable lookup key for restart reconciliation.
    #[must_use]
    pub const fn pending_terminal_record(&self) -> PendingTerminalAuditRecord {
        PendingTerminalAuditRecord {
            started_event_binding: self.binding,
        }
    }
}

/// A single-use challenge delivered only to the required durable audit sink.
pub struct DurableAuditChallenge {
    plan_capability: Arc<()>,
    request_brand: Arc<()>,
    request_revision: u64,
    request_binding: RequestBinding,
    event_binding: AuditEventBinding,
    plan_binding: PlanBinding,
    snapshot_identity: SnapshotIdentity,
    policy_generation: PolicyGeneration,
    body_representation: BodyRepresentation,
    terminal_capability: Arc<()>,
    audit_sink: Arc<dyn DurableAuditSink>,
}

impl DurableAuditChallenge {
    /// Consumes a challenge after the trusted sink durably commits its event
    /// and reserves the matching pending terminal state.
    #[must_use]
    pub fn acknowledge(self) -> DurableAuditReservation {
        let DurableAuditChallenge {
            plan_capability,
            request_brand,
            request_revision,
            request_binding,
            event_binding,
            plan_binding,
            snapshot_identity,
            policy_generation,
            body_representation,
            terminal_capability,
            audit_sink,
        } = self;
        DurableAuditReservation {
            started_receipt: DurableStartedAuditReceipt {
                plan_capability: Arc::clone(&plan_capability),
                request_brand: Arc::clone(&request_brand),
                request_revision,
                event_binding,
                plan_binding,
                snapshot_identity: snapshot_identity.clone(),
                terminal_capability: Arc::clone(&terminal_capability),
                audit_sink: Arc::clone(&audit_sink),
            },
            terminal_obligation: DurableTerminalAuditObligation {
                plan_capability,
                request_brand,
                request_revision,
                request_binding,
                started_event_binding: event_binding,
                plan_binding,
                snapshot_identity,
                policy_generation,
                body_representation,
                terminal_capability,
                audit_sink,
            },
        }
    }
}

/// A non-cloneable receipt proving the matching started event was accepted.
pub struct DurableStartedAuditReceipt {
    plan_capability: Arc<()>,
    request_brand: Arc<()>,
    request_revision: u64,
    event_binding: AuditEventBinding,
    plan_binding: PlanBinding,
    snapshot_identity: SnapshotIdentity,
    terminal_capability: Arc<()>,
    audit_sink: Arc<dyn DurableAuditSink>,
}

/// The atomic durable result of started-event commit and terminal reservation.
pub struct DurableAuditReservation {
    started_receipt: DurableStartedAuditReceipt,
    terminal_obligation: DurableTerminalAuditObligation,
}

/// A non-cloneable obligation to complete one exact pending terminal record.
pub struct DurableTerminalAuditObligation {
    plan_capability: Arc<()>,
    request_brand: Arc<()>,
    request_revision: u64,
    request_binding: RequestBinding,
    started_event_binding: AuditEventBinding,
    plan_binding: PlanBinding,
    snapshot_identity: SnapshotIdentity,
    policy_generation: PolicyGeneration,
    body_representation: BodyRepresentation,
    terminal_capability: Arc<()>,
    audit_sink: Arc<dyn DurableAuditSink>,
}

/// Opaque consuming pairing of one audit event and its matching sink receipt.
pub struct DurableAuditAcceptance {
    event: DurableAuditEvent,
    receipt: DurableStartedAuditReceipt,
    terminal_obligation: DurableTerminalAuditObligation,
}

impl DurableStartedAuditReceipt {
    /// Returns the committed event binding for trusted adapter reconciliation.
    #[must_use]
    pub const fn event_binding(&self) -> AuditEventBinding {
        self.event_binding
    }
}

/// A consuming capability required by the later credential redemption boundary.
pub(crate) struct CredentialRedemptionPermit {
    snapshot_lease: SnapshotLease,
    plan_capability: Arc<()>,
    event_binding: AuditEventBinding,
    request_binding: RequestBinding,
    plan_binding: PlanBinding,
    release_handles: Vec<ManagedReleaseHandle>,
    deployment_id: StableId,
    workload_id: StableId,
    trusted_enforcer_id: StableId,
    policy_generation: PolicyGeneration,
    nonce: [u8; 32],
    expires_at_unix_millis: u64,
    maximum_lease_millis: u64,
    request_clock: Arc<dyn Clock>,
    absolute_deadline_millis: u64,
    terminal_obligation: DurableTerminalAuditObligation,
}

impl CredentialRedemptionPermit {
    #[allow(clippy::too_many_arguments)]
    async fn redeem_transport_credentials(
        &self,
        plan: &ValidatedManagedPlan,
        expiry: &dyn ManagedExpiryAuthority,
        redeemer: &dyn ManagedCredentialRedeemer,
        selected_endpoint: std::net::SocketAddr,
        authenticated_name: http_access_types::CanonicalHost,
        tls_version: credential_core::ManagedTlsVersion,
        negotiated_alpn: http_access_types::HttpProtocol,
        leaf_spki_sha256: [u8; 32],
    ) -> Result<TransportCredentialBatch, RuntimeError> {
        self.validate_authority(expiry)?;
        if !self.belongs_to(plan)
            || self.request_binding != plan.request_binding
            || self.plan_binding != plan.plan.binding()
            || self.policy_generation != plan.generation
            || !self.snapshot_lease.owns(plan.plan.snapshot_identity())
        {
            return Err(RuntimeError::BindingMismatch);
        }
        let handles = self
            .release_handles
            .iter()
            .map(|handle| {
                ManagedRedemptionHandle::new(
                    handle.credential_id.clone(),
                    handle.material_version,
                    handle.handle_id.clone(),
                    handle.handle_version,
                    handle.binding,
                )
            })
            .collect();
        let request = ManagedRedemptionRequest::new(
            self.event_binding,
            self.request_binding,
            self.plan_binding,
            handles,
            self.deployment_id.clone(),
            self.workload_id.clone(),
            self.trusted_enforcer_id.clone(),
            self.policy_generation,
            self.nonce,
            self.expires_at_unix_millis,
            plan.plan.origin().clone(),
            plan.plan.route().clone(),
            plan.plan.origin_security().clone(),
            selected_endpoint,
            authenticated_name,
            tls_version,
            negotiated_alpn,
            leaf_spki_sha256,
        )
        .map_err(runtime_credential_error)?;
        let credential = redeemer
            .redeem(request)
            .await
            .map_err(runtime_credential_error)?;
        credential
            .into_batch()
            .into_transport_for(&plan.plan, CredentialProfile::HostEnforcer)
            .map_err(runtime_credential_error)
    }

    /// Tests whether this permit was issued for an exact validated plan capability.
    #[must_use]
    fn belongs_to(&self, plan: &ValidatedManagedPlan) -> bool {
        Arc::ptr_eq(&self.plan_capability, &plan.capability)
    }

    /// Revalidates authoritative expiry, high-water, and context state
    /// immediately before the later credential redemption boundary consumes
    /// this permit.
    ///
    /// # Errors
    ///
    /// Returns the authority's sanitized rejection.
    fn validate_authority(&self, expiry: &dyn ManagedExpiryAuthority) -> Result<(), RuntimeError> {
        if self.snapshot_lease.generation() != self.policy_generation {
            return Err(RuntimeError::ForeignSnapshot);
        }
        if self.request_clock.monotonic_millis() >= self.absolute_deadline_millis {
            return Err(RuntimeError::DeadlineExceeded);
        }
        expiry.validate(&ManagedAuthorityCheck {
            request_binding: self.request_binding,
            plan_binding: self.plan_binding,
            release_handles: &self.release_handles,
            deployment_id: &self.deployment_id,
            workload_id: &self.workload_id,
            trusted_enforcer_id: &self.trusted_enforcer_id,
            policy_generation: self.policy_generation,
            nonce: self.nonce,
            expires_at_unix_millis: self.expires_at_unix_millis,
            maximum_lease_millis: self.maximum_lease_millis,
        })
    }

    /// Consumes the exact pending terminal obligation and commits one result.
    ///
    /// # Errors
    ///
    /// Rejects plan, snapshot, capability, terminal-window, or receipt
    /// substitution. Failure from the bound durable sink leaves its pending
    /// record for restart reconciliation.
    fn commit_terminal(
        self,
        result: TerminalAuditResult,
    ) -> BoxFuture<'static, Result<DurableTerminalAuditReceipt, RuntimeError>> {
        let sink = Arc::clone(&self.terminal_obligation.audit_sink);
        let terminal = self.prepare_terminal(result);
        let clock = Arc::clone(&self.request_clock);
        let deadline = terminal_audit_deadline(clock.as_ref());
        Box::pin(async move {
            let (event, challenge) = terminal?;
            let expected_binding = event.binding;
            let expected_capability = Arc::clone(&challenge.terminal_capability);
            let mut commit = sink.commit_terminal(&event, challenge);
            let mut timer = clock.sleep_until(deadline);
            let receipt = std::future::poll_fn(|context| {
                if clock.monotonic_millis() >= deadline || timer.as_mut().poll(context).is_ready() {
                    return Poll::Ready(Err(RuntimeError::DeadlineExceeded));
                }
                commit.as_mut().poll(context)
            })
            .await?;
            if receipt.binding != expected_binding
                || !Arc::ptr_eq(&receipt.terminal_capability, &expected_capability)
            {
                return Err(RuntimeError::AuditMismatch);
            }
            Ok(receipt)
        })
    }

    fn prepare_terminal(
        &self,
        result: TerminalAuditResult,
    ) -> Result<(DurableTerminalAuditEvent, DurableTerminalAuditChallenge), RuntimeError> {
        let obligation = &self.terminal_obligation;
        if self.event_binding != obligation.started_event_binding
            || self.request_binding != obligation.request_binding
            || self.plan_binding != obligation.plan_binding
            || self.policy_generation != obligation.policy_generation
            || !Arc::ptr_eq(&self.plan_capability, &obligation.plan_capability)
            || !self.snapshot_lease.owns(&obligation.snapshot_identity)
        {
            return Err(RuntimeError::AuditMismatch);
        }
        let pending = PendingTerminalAuditRecord {
            started_event_binding: obligation.started_event_binding,
        };
        let binding = pending.terminal_binding(result)?;
        Ok((
            DurableTerminalAuditEvent {
                pending,
                result,
                binding,
            },
            DurableTerminalAuditChallenge {
                binding,
                terminal_capability: Arc::clone(&obligation.terminal_capability),
            },
        ))
    }
}

fn runtime_credential_error(error: CredentialError) -> RuntimeError {
    match error {
        CredentialError::InvalidContract
        | CredentialError::BindingMismatch
        | CredentialError::UseMismatch => RuntimeError::BindingMismatch,
        CredentialError::UnknownReference => RuntimeError::UnknownReference,
        CredentialError::ResourceLimit => RuntimeError::LimitExceeded,
        CredentialError::AuthorityRejected => RuntimeError::DeadlineExceeded,
        _ => RuntimeError::ServiceFailure,
    }
}

fn terminal_audit_deadline(clock: &dyn Clock) -> u64 {
    clock
        .monotonic_millis()
        .saturating_add(TERMINAL_AUDIT_COMMIT_MILLIS)
}

/// Durable identity of one pending terminal state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingTerminalAuditRecord {
    started_event_binding: AuditEventBinding,
}

impl PendingTerminalAuditRecord {
    /// Reconstructs a trusted restart lookup from a persisted started binding.
    ///
    /// This does not create a pending row. The durable sink must prove the row
    /// already exists before accepting reconciliation.
    #[must_use]
    pub const fn from_started_event_binding(started_event_binding: AuditEventBinding) -> Self {
        Self {
            started_event_binding,
        }
    }

    /// Returns the exact started event that reserved terminal capacity.
    #[must_use]
    pub const fn started_event_binding(self) -> AuditEventBinding {
        self.started_event_binding
    }

    /// Computes the terminal binding used by live and recovery paths.
    ///
    /// # Errors
    ///
    /// Returns a sanitized canonical binding failure.
    pub fn terminal_binding(
        self,
        result: TerminalAuditResult,
    ) -> Result<TerminalAuditEventBinding, RuntimeError> {
        TerminalAuditEventBinding::compute(TerminalAuditEventBindingInput {
            started_event_binding: self.started_event_binding,
            result,
        })
        .map_err(|_| RuntimeError::InvalidInput)
    }
}

/// Typed terminal event passed to the required durable sink.
pub struct DurableTerminalAuditEvent {
    pending: PendingTerminalAuditRecord,
    result: TerminalAuditResult,
    binding: TerminalAuditEventBinding,
}

impl DurableTerminalAuditEvent {
    /// Returns the pending started-event record.
    #[must_use]
    pub const fn pending(&self) -> PendingTerminalAuditRecord {
        self.pending
    }

    /// Returns the exact terminal result.
    #[must_use]
    pub const fn result(&self) -> TerminalAuditResult {
        self.result
    }

    /// Returns the exact terminal binding.
    #[must_use]
    pub const fn binding(&self) -> TerminalAuditEventBinding {
        self.binding
    }
}

/// Single-use live terminal completion challenge.
pub struct DurableTerminalAuditChallenge {
    binding: TerminalAuditEventBinding,
    terminal_capability: Arc<()>,
}

impl DurableTerminalAuditChallenge {
    /// Consumes the challenge after the exact terminal result is durable.
    #[must_use]
    pub fn acknowledge(self) -> DurableTerminalAuditReceipt {
        DurableTerminalAuditReceipt {
            binding: self.binding,
            terminal_capability: self.terminal_capability,
        }
    }
}

/// Non-cloneable receipt for one live terminal commit.
pub struct DurableTerminalAuditReceipt {
    binding: TerminalAuditEventBinding,
    terminal_capability: Arc<()>,
}

impl DurableTerminalAuditReceipt {
    /// Returns the committed terminal binding.
    #[must_use]
    pub const fn binding(&self) -> TerminalAuditEventBinding {
        self.binding
    }
}

/// Result of an idempotent trusted restart reconciliation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalAuditReconciliation {
    /// A durable pending row transitioned to the exact terminal result.
    Committed,
    /// The identical terminal binding had already been committed.
    AlreadyCommitted,
}

/// Required fail-capable pre-forward durable audit service.
pub trait DurableAuditSink: Send + Sync {
    /// Commits the started event and reserves pending terminal state atomically.
    fn commit_started<'a>(
        &'a self,
        event: &'a DurableAuditEvent,
        challenge: DurableAuditChallenge,
    ) -> BoxFuture<'a, Result<DurableAuditReservation, RuntimeError>>;

    /// Commits a live terminal result using its single-use challenge.
    fn commit_terminal<'a>(
        &'a self,
        event: &'a DurableTerminalAuditEvent,
        challenge: DurableTerminalAuditChallenge,
    ) -> BoxFuture<'a, Result<DurableTerminalAuditReceipt, RuntimeError>>;

    /// Performs trusted restart CAS over an already durable pending row.
    ///
    /// An absent row must fail without insertion; pending transitions to
    /// committed; an identical committed binding returns `AlreadyCommitted`;
    /// and a different committed binding returns [`RuntimeError::AuditConflict`].
    fn reconcile_terminal(
        &self,
        pending: PendingTerminalAuditRecord,
        result: TerminalAuditResult,
    ) -> BoxFuture<'_, Result<TerminalAuditReconciliation, RuntimeError>>;
}

#[cfg(test)]
mod tests {
    mod body_promotion;
    mod forwarding_publication;
    use super::*;
    use access_tls_trust::{
        TlsClientTrustMode, TlsTrustGeneration, prepare_tls_client_trust_from_conformance_der,
    };
    use http_access_types::{
        BodyFraming, BodyLimits, BodyMetadata, BodyObservationState, CanonicalAuthority,
        CanonicalHost, CanonicalUrl, CredentialMutation, CredentialTransportRequirement,
        DecisionReasonCategory, EffectivePolicy, HeaderMutation, HeaderMutationCondition,
        HeaderValue, HttpMethod, HttpScheme, HttpVersion, IngressMode, ManagedNetworkPolicyBinding,
        ManagedNetworkPolicyRef, RedirectPolicy, RequestBodyPolicy, ResponsePolicy, Route,
        StageTimeouts, TlsRootsRef, TrailerPolicy, UpgradePolicy,
    };
    use std::sync::Condvar;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    static BEST_EFFORT_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct FakeClock {
        monotonic: AtomicU64,
        unix: AtomicU64,
    }

    #[derive(Debug)]
    struct ExactBodyAccounting {
        limit: usize,
        live: AtomicUsize,
        peak: AtomicUsize,
        released: AtomicUsize,
        underflows: AtomicUsize,
        allocation_failed_capacity: AtomicUsize,
        live_at_allocation_failure: AtomicUsize,
    }

    impl ExactBodyAccounting {
        fn new(limit: usize) -> Self {
            Self {
                limit,
                live: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
                released: AtomicUsize::new(0),
                underflows: AtomicUsize::new(0),
                allocation_failed_capacity: AtomicUsize::new(0),
                live_at_allocation_failure: AtomicUsize::new(usize::MAX),
            }
        }
    }

    impl BodyStorageAccounting for ExactBodyAccounting {
        fn try_charge(&self, bytes: usize) -> Result<(), BodyStorageChargeError> {
            let mut observed = self.live.load(Ordering::SeqCst);
            loop {
                let Some(next) = observed.checked_add(bytes) else {
                    return Err(BodyStorageChargeError::GlobalCapacityExceeded);
                };
                if next > self.limit {
                    return Err(BodyStorageChargeError::QuotaSubjectCapacityExceeded);
                }
                match self.live.compare_exchange_weak(
                    observed,
                    next,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => {
                        self.peak.fetch_max(next, Ordering::SeqCst);
                        return Ok(());
                    }
                    Err(actual) => observed = actual,
                }
            }
        }

        fn allocation_failed(&self, requested_capacity: usize) {
            self.allocation_failed_capacity
                .store(requested_capacity, Ordering::SeqCst);
            self.live_at_allocation_failure
                .store(self.live.load(Ordering::SeqCst), Ordering::SeqCst);
        }

        fn release(&self, bytes: usize) {
            let result = self
                .live
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |live| {
                    Some(live.saturating_sub(bytes))
                });
            let observed = result.unwrap_or(0);
            if bytes > observed {
                self.underflows.fetch_add(1, Ordering::SeqCst);
            }
            self.released
                .fetch_add(bytes.min(observed), Ordering::SeqCst);
        }
    }

    fn exact_body_budget(
        local_capacity: u64,
        external_capacity: usize,
        retention: BodyRetention,
    ) -> (BodyBudget, Arc<ExactBodyAccounting>) {
        let accounting = Arc::new(ExactBodyAccounting::new(external_capacity));
        let budget = BodyBudget::new(
            local_capacity,
            Arc::clone(&accounting) as Arc<dyn BodyStorageAccounting>,
            retention,
        )
        .unwrap();
        (budget, accounting)
    }

    impl FakeClock {
        fn new(monotonic: u64, unix: u64) -> Self {
            Self {
                monotonic: AtomicU64::new(monotonic),
                unix: AtomicU64::new(unix),
            }
        }

        fn set_monotonic(&self, value: u64) {
            self.monotonic.store(value, Ordering::SeqCst);
        }
    }

    impl Clock for FakeClock {
        fn monotonic_millis(&self) -> u64 {
            self.monotonic.load(Ordering::SeqCst)
        }

        fn unix_millis(&self) -> u64 {
            self.unix.load(Ordering::SeqCst)
        }

        fn sleep_until(&self, _deadline_millis: u64) -> BoxFuture<'static, ()> {
            Box::pin(std::future::pending())
        }
    }

    fn poll_body(body: &mut RuntimeBody) -> Poll<Result<Option<BodyChunk>, RuntimeError>> {
        body.poll_next_chunk(&mut Context::from_waker(std::task::Waker::noop()))
    }

    fn next_replay_bytes(body: &mut RuntimeBody) -> Vec<u8> {
        body.next_replay_chunk()
            .unwrap()
            .unwrap()
            .as_bytes()
            .to_vec()
    }

    fn body_budget() -> BodyBudget {
        test_body_budget(4_096).unwrap()
    }

    fn copy_test_trailers(
        budget: &BodyBudget,
        fields: &[HeaderField],
    ) -> Result<RuntimeTrailers, RuntimeError> {
        let payload = fields.iter().try_fold(0_u64, |total, field| {
            let length = field
                .name()
                .as_str()
                .len()
                .checked_add(field.value().as_bytes().len())?;
            total.checked_add(u64::try_from(length).ok()?)
        });
        let mut copy = budget.begin_trailer_copy(
            u64::try_from(fields.len()).map_err(|_| RuntimeError::LimitExceeded)?,
            payload.ok_or(RuntimeError::LimitExceeded)?,
        )?;
        for field in fields {
            copy.start_field(
                field.name().as_str(),
                u64::try_from(field.value().as_bytes().len())
                    .map_err(|_| RuntimeError::LimitExceeded)?,
            )?;
            copy.push_value_fragment(field.value().as_bytes())?;
            copy.finish_field()?;
        }
        loop {
            match copy.poll_finish(&mut Context::from_waker(std::task::Waker::noop())) {
                Poll::Ready(result) => return result,
                Poll::Pending => {}
            }
        }
    }

    struct ForeignBudgetSource {
        chunk: Option<BodyChunk>,
    }

    impl BodySource for ForeignBudgetSource {
        fn poll_next(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
            Poll::Ready(Ok(match self.get_mut().chunk.take() {
                Some(chunk) => BodySourceEvent::Chunk(chunk),
                None => BodySourceEvent::End,
            }))
        }

        fn poll_trailers(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
            Poll::Ready(Ok(None))
        }
    }

    struct TrailerSource {
        fields: Option<Vec<HeaderField>>,
    }

    impl BodySource for TrailerSource {
        fn poll_next(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
            Poll::Ready(Ok(BodySourceEvent::End))
        }

        fn poll_trailers(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            budget: &BodyBudget,
        ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
            Poll::Ready(
                self.get_mut()
                    .fields
                    .take()
                    .map(|fields| copy_test_trailers(budget, &fields))
                    .transpose(),
            )
        }
    }

    struct PendingTrailerSource;

    impl BodySource for PendingTrailerSource {
        fn poll_next(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
            Poll::Ready(Ok(BodySourceEvent::End))
        }

        fn poll_trailers(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
            Poll::Pending
        }
    }

    struct ProgressSource {
        remaining: usize,
        polls: Arc<AtomicU64>,
    }

    impl BodySource for ProgressSource {
        fn poll_next(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            if self.remaining == 0 {
                Poll::Ready(Ok(BodySourceEvent::End))
            } else {
                self.remaining -= 1;
                Poll::Ready(Ok(BodySourceEvent::Progress))
            }
        }

        fn poll_trailers(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
            Poll::Ready(Ok(None))
        }
    }

    struct DeadlineProgressSource {
        clock: Arc<FakeClock>,
        deadline: u64,
        polls: Arc<AtomicU64>,
    }

    struct DelayedChunkSource {
        stage: u8,
        ready: Arc<AtomicBool>,
    }

    impl BodySource for DelayedChunkSource {
        fn poll_next(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            budget: &BodyBudget,
        ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
            match self.stage {
                0 => {
                    self.stage = 1;
                    Poll::Ready(Ok(BodySourceEvent::Progress))
                }
                1 if !self.ready.load(Ordering::SeqCst) => Poll::Pending,
                1 => {
                    self.stage = 2;
                    Poll::Ready(budget.copy_chunk(b"data").map(BodySourceEvent::Chunk))
                }
                _ => Poll::Ready(Ok(BodySourceEvent::End)),
            }
        }

        fn poll_trailers(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
            Poll::Ready(Ok(None))
        }
    }

    impl BodySource for DeadlineProgressSource {
        fn poll_next(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            self.clock.set_monotonic(self.deadline);
            Poll::Ready(Ok(BodySourceEvent::Progress))
        }

        fn poll_trailers(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
            Poll::Ready(Ok(None))
        }
    }

    #[derive(Clone)]
    struct WakingClock {
        state: Arc<WakingClockState>,
    }

    struct WakingClockState {
        monotonic: AtomicU64,
        unix: AtomicU64,
        waiters: Mutex<Vec<std::task::Waker>>,
    }

    impl WakingClock {
        fn new(monotonic: u64) -> Self {
            Self {
                state: Arc::new(WakingClockState {
                    monotonic: AtomicU64::new(monotonic),
                    unix: AtomicU64::new(0),
                    waiters: Mutex::new(Vec::new()),
                }),
            }
        }

        fn set_monotonic(&self, value: u64) {
            self.state.monotonic.store(value, Ordering::SeqCst);
            let waiters = std::mem::take(&mut *self.state.waiters.lock().unwrap());
            for waiter in waiters {
                waiter.wake();
            }
        }
    }

    impl Clock for WakingClock {
        fn monotonic_millis(&self) -> u64 {
            self.state.monotonic.load(Ordering::SeqCst)
        }

        fn unix_millis(&self) -> u64 {
            self.state.unix.load(Ordering::SeqCst)
        }

        fn sleep_until(&self, deadline_millis: u64) -> BoxFuture<'static, ()> {
            Box::pin(WakingSleep {
                state: Arc::clone(&self.state),
                deadline_millis,
            })
        }
    }

    struct WakingSleep {
        state: Arc<WakingClockState>,
        deadline_millis: u64,
    }

    impl Future for WakingSleep {
        type Output = ();

        fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
            if self.state.monotonic.load(Ordering::SeqCst) >= self.deadline_millis {
                Poll::Ready(())
            } else {
                self.state
                    .waiters
                    .lock()
                    .unwrap()
                    .push(context.waker().clone());
                Poll::Pending
            }
        }
    }

    struct WakeCounter(AtomicU64);

    impl std::task::Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn resource_limits() -> RuntimeResourceLimits {
        RuntimeResourceLimits::new(1024 * 1024, 1024 * 1024, 1024 * 1024).unwrap()
    }

    fn test_managed_network_policy(generation: PolicyGeneration) -> Arc<ManagedNetworkPolicy> {
        Arc::new(ManagedNetworkPolicy::new(generation, Vec::new(), Vec::new(), Vec::new()).unwrap())
    }

    fn empty_snapshot_lease(
        identity: &SnapshotIdentity,
        generation: PolicyGeneration,
    ) -> SnapshotLease {
        SnapshotLease::new(SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(identity),
            managed_network_policies: Vec::new(),
            tls_trust: vec![test_system_tls_trust(generation)],
            resource_limits: resource_limits(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap()
    }

    fn ready<T>(mut future: BoxFuture<'_, T>) -> T {
        match future
            .as_mut()
            .poll(&mut Context::from_waker(std::task::Waker::noop()))
        {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("test future unexpectedly pending"),
        }
    }

    fn facts() -> InterceptedRequestFacts {
        InterceptedRequestFacts::new(
            IngressMode::ExplicitHttps,
            HttpVersion::Http11,
            HttpMethod::new("GET").unwrap(),
            canonical_url(),
            Vec::new(),
            BodyMetadata::new(BodyFraming::None),
            None,
        )
        .unwrap()
    }

    fn policy_headers(facts: &InterceptedRequestFacts) -> PolicyHeaderFacts {
        PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap()
    }

    fn canonical_url() -> CanonicalUrl {
        canonical_url_for("example.test")
    }

    fn canonical_url_for(host: &str) -> CanonicalUrl {
        let authority =
            CanonicalAuthority::new(HttpScheme::Https, CanonicalHost::new(host).unwrap(), 443)
                .unwrap();
        CanonicalUrl::new(HttpScheme::Https, authority, "/resource", None).unwrap()
    }

    fn request_with_chunks(
        clock: Arc<dyn Clock>,
        budget: BodyBudget,
        chunks: Vec<Vec<u8>>,
        bounds: BodyBounds,
    ) -> RuntimeRequest {
        let body = RuntimeBody::from_chunks(chunks, bounds, clock, budget, 1_000).unwrap();
        let base_facts = facts();
        let facts = InterceptedRequestFacts::new(
            base_facts.ingress_mode(),
            base_facts.version(),
            base_facts.method().clone(),
            base_facts.url().clone(),
            vec![HeaderField::new(
                HeaderName::new("content-encoding").unwrap(),
                HeaderValue::new(b"gzip".to_vec()).unwrap(),
            )],
            BodyMetadata::new(BodyFraming::Chunked),
            None,
        )
        .unwrap();
        let header_facts = policy_headers(&facts);
        RuntimeRequest::new(
            facts,
            "127.0.0.1".parse().unwrap(),
            header_facts,
            BodyRepresentation::PreservedContentCoded,
            body,
            1_000,
            Arc::new(access_identity::IdentityContext::Disabled),
            None,
            crate::HttpIdentityProvenance::default(),
        )
        .unwrap()
    }

    fn request(clock: Arc<dyn Clock>) -> RuntimeRequest {
        request_with_chunks(
            clock,
            body_budget(),
            Vec::new(),
            BodyBounds::new(1024, 1024, 512, 0, 0, 100).unwrap(),
        )
    }

    fn complete_request(request: &mut RuntimeRequest) {
        let mut context = Context::from_waker(std::task::Waker::noop());
        loop {
            match request.poll_body_chunk(&mut context) {
                Poll::Ready(Ok(Some(_))) => {}
                Poll::Ready(Ok(None)) => break,
                other => panic!("unexpected body result: {other:?}"),
            }
        }
        assert!(matches!(
            request.poll_trailers(&mut context),
            Poll::Ready(Ok(None))
        ));
    }

    #[test]
    fn private_header_policy_survives_body_promotion_and_replacement() {
        let budget = BodyBudget::new(
            4096,
            Arc::new(TestBodyStorageAccounting),
            BodyRetention::SinglePass,
        )
        .unwrap();
        let mut request = request_with_chunks(
            Arc::new(FakeClock::new(1, 10)),
            budget,
            vec![],
            BodyBounds::new(1024, 1024, 512, 0, 0, 100).unwrap(),
        );
        request.body.ingress_header_policy = HttpIngressHeaderPolicy::new(
            vec![],
            vec![],
            vec![HeaderName::new("x-private").unwrap()],
        )
        .unwrap();
        request.promote_body_to_replayable(512, 512, 4096).unwrap();
        assert!(request.body.ingress_header_policy.owns("x-private"));
        complete_request(&mut request);
        request.replace_body(b"changed").unwrap();
        assert!(request.body.ingress_header_policy.owns("x-private"));
        assert_eq!(
            request.body_representation(),
            BodyRepresentation::CanonicalIdentity
        );
    }

    #[test]
    fn recipient_trailer_restriction_rejects_even_empty_original_declarations() {
        let mut request = request(Arc::new(FakeClock::new(1, 10)));
        request.body.request_trailers.declared = true;
        assert!(request.request_trailers_declared());
        assert_eq!(
            request.forbid_request_trailers(),
            Err(RuntimeError::RequestRejected)
        );
    }

    #[test]
    fn recipient_trailer_restriction_is_permanent_and_tracks_seen_frames() {
        let mut request = request(Arc::new(FakeClock::new(1, 10)));
        request.body.bounds.trailer_count = 4;
        request.body.bounds.trailer_bytes = 128;
        request.body.transport_bounds_before_promotion = Some(request.body.bounds);
        let guard = Arc::new(HttpRequestTrailerGuard::default());
        request.body.request_trailers.guard = Some(guard.clone());
        request.forbid_request_trailers().unwrap();
        assert_eq!(request.body.bounds.trailer_count(), 0);
        assert_eq!(request.body.bounds.trailer_bytes(), 0);
        let saved = request.body.transport_bounds_before_promotion.unwrap();
        assert_eq!(saved.trailer_count(), 0);
        assert_eq!(saved.trailer_bytes(), 0);
        assert!(guard.forbidden.load(std::sync::atomic::Ordering::Acquire));
        assert!(request.body.request_trailers.forbidden);
        request.forbid_request_trailers().unwrap();
        guard.seen.store(true, std::sync::atomic::Ordering::Release);
        assert_eq!(
            request.forbid_request_trailers(),
            Err(RuntimeError::RequestRejected)
        );
    }

    #[test]
    fn stream_request_synthetic_authority_requires_an_unread_body() {
        let mut request = request(Arc::new(FakeClock::new(1, 10)));
        assert!(request.stream_request_synthetic_authority().is_ok());

        let mut context = Context::from_waker(std::task::Waker::noop());
        assert_eq!(request.poll_body_chunk(&mut context), Poll::Ready(Ok(None)));
        assert!(matches!(
            request.stream_request_synthetic_authority(),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[derive(Eq, PartialEq)]
    struct ReplacementState {
        facts: InterceptedRequestFacts,
        header_facts: PolicyHeaderFacts,
        representation: BodyRepresentation,
        revision: u64,
        bounds: BodyBounds,
        progress: BodyProgress,
        observed_chunks: Vec<Vec<u8>>,
        observed_chunk_reallocations: usize,
        observed_bytes: u64,
        trailers: Vec<(String, Vec<u8>)>,
        replay_chunk_index: usize,
        replay_offset: usize,
        replayed_trailers: bool,
        terminal_error: Option<RuntimeError>,
    }

    fn replacement_state(request: &RuntimeRequest) -> ReplacementState {
        ReplacementState {
            facts: request.facts.clone(),
            header_facts: request.header_facts.clone(),
            representation: request.representation,
            revision: request.revision,
            bounds: request.body.bounds,
            progress: request.body.progress,
            observed_chunks: request
                .body
                .observed_chunks
                .iter()
                .map(|chunk| chunk.as_bytes().to_vec())
                .collect(),
            observed_chunk_reallocations: request.body.observed_chunk_reallocations,
            observed_bytes: request.body.observed_bytes,
            trailers: request
                .body
                .trailers
                .iter()
                .flat_map(RuntimeTrailers::iter)
                .map(|field| (field.name().to_owned(), field.value().to_vec()))
                .collect(),
            replay_chunk_index: request.body.replay_chunk_index,
            replay_offset: request.body.replay_offset,
            replayed_trailers: request.body.replayed_trailers,
            terminal_error: request.body.terminal_error,
        }
    }

    fn provenance(generation: PolicyGeneration) -> DecisionProvenance {
        DecisionProvenance::new(
            generation,
            EffectivePolicy::Default,
            DecisionReason::new(DecisionReasonCategory::Policy, 1),
            None,
        )
    }

    fn forwarding_plan(
        identity: SnapshotIdentity,
        generation: PolicyGeneration,
        request_binding: RequestBinding,
    ) -> ForwardingPlan {
        forwarding_plan_with_representation(
            identity,
            generation,
            request_binding,
            BodyRepresentation::PreservedContentCoded,
        )
    }

    fn forwarding_plan_with_representation(
        identity: SnapshotIdentity,
        generation: PolicyGeneration,
        request_binding: RequestBinding,
        representation: BodyRepresentation,
    ) -> ForwardingPlan {
        let limits = BodyLimits::new(1024, 1024, 1, 1, 512, 0, 0).unwrap();
        ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity,
            request_binding,
            origin: canonical_url(),
            origin_protocol: http_access_types::HttpProtocol::Http1,
            route: Route::direct_origin(),
            origin_security: TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
                canonical_url().authority().host().clone(),
                TlsTrust::SystemRoots,
            )),
            managed_network_policy: None,
            timeouts: StageTimeouts::new(100, 100, 100, 100).unwrap(),
            request_body: RequestBodyPolicy::new(representation, limits, TrailerPolicy::Deny)
                .unwrap(),
            response: ResponsePolicy::new(limits, 100, RedirectPolicy::ReturnToCaller).unwrap(),
            request_mutation_batches: Vec::new(),
            response_mutation_batches: Vec::new(),
            redaction: None,
            capture: None,
            upgrade: UpgradePolicy::Deny,
            provenance: provenance(generation),
            credential_mutations: Vec::new(),
        })
        .unwrap()
    }

    fn protocol_matrix_request(
        version: HttpVersion,
        method: &str,
        upgrade: Option<UpgradeIntent>,
        identity: access_identity::IdentityContext,
    ) -> RuntimeRequest {
        let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(1, 10));
        let body = RuntimeBody::from_chunks(
            Vec::new(),
            BodyBounds::new(1_024, 1_024, 512, 0, 0, 100).unwrap(),
            clock,
            body_budget(),
            1_000,
        )
        .unwrap();
        let facts = InterceptedRequestFacts::new(
            IngressMode::ExplicitHttps,
            version,
            HttpMethod::new(method).unwrap(),
            canonical_url(),
            Vec::new(),
            BodyMetadata::new(match version {
                HttpVersion::Http2 => BodyFraming::Http2Stream,
                HttpVersion::Http10 | HttpVersion::Http11 => BodyFraming::None,
            }),
            upgrade,
        )
        .unwrap();
        let header_facts = policy_headers(&facts);
        RuntimeRequest::new(
            facts,
            "127.0.0.1".parse().unwrap(),
            header_facts,
            BodyRepresentation::PreservedContentCoded,
            body,
            1_000,
            Arc::new(identity),
            None,
            crate::HttpIdentityProvenance::default(),
        )
        .unwrap()
    }

    fn protocol_matrix_plan(
        identity: SnapshotIdentity,
        generation: PolicyGeneration,
        request_binding: RequestBinding,
        origin_protocol: http_access_types::HttpProtocol,
        upgrade: UpgradePolicy,
    ) -> ForwardingPlan {
        let base = forwarding_plan(identity.clone(), generation, request_binding);
        ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity,
            request_binding,
            origin: base.origin().clone(),
            origin_protocol,
            route: base.route().clone(),
            origin_security: base.origin_security().clone(),
            managed_network_policy: base.managed_network_policy().cloned(),
            timeouts: base.timeouts(),
            request_body: base.request_body(),
            response: base.response(),
            request_mutation_batches: base.request_mutation_batches().to_vec(),
            response_mutation_batches: base.response_mutation_batches().to_vec(),
            redaction: base.redaction().cloned(),
            capture: base.capture().cloned(),
            upgrade,
            provenance: base.provenance().clone(),
            credential_mutations: base.credential_mutations().to_vec(),
        })
        .unwrap()
    }

    fn forwarding_plan_with_managed_network_policy(
        identity: SnapshotIdentity,
        generation: PolicyGeneration,
        request_binding: RequestBinding,
        route: Route,
    ) -> (ForwardingPlan, ManagedNetworkPolicyRef) {
        let policy =
            ManagedNetworkPolicy::new(generation, Vec::new(), Vec::new(), Vec::new()).unwrap();
        forwarding_plan_with_managed_network_policy_binding(
            identity,
            generation,
            request_binding,
            route,
            1,
            policy.binding(),
        )
    }

    fn forwarding_plan_with_managed_network_policy_binding(
        identity: SnapshotIdentity,
        generation: PolicyGeneration,
        request_binding: RequestBinding,
        route: Route,
        version: u64,
        binding: ManagedNetworkPolicyBinding,
    ) -> (ForwardingPlan, ManagedNetworkPolicyRef) {
        let base = forwarding_plan(identity.clone(), generation, request_binding);
        let reference = ManagedNetworkPolicyRef::new(
            identity.clone(),
            StableId::new("managed-network").unwrap(),
            version,
            binding,
        )
        .unwrap();
        let plan = ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity,
            request_binding: base.request_binding(),
            origin: base.origin().clone(),
            origin_protocol: base.origin_protocol(),
            route,
            origin_security: base.origin_security().clone(),
            managed_network_policy: Some(reference.clone()),
            timeouts: base.timeouts(),
            request_body: base.request_body(),
            response: base.response(),
            request_mutation_batches: base.request_mutation_batches().to_vec(),
            response_mutation_batches: base.response_mutation_batches().to_vec(),
            redaction: base.redaction().cloned(),
            capture: base.capture().cloned(),
            upgrade: base.upgrade().clone(),
            provenance: base.provenance().clone(),
            credential_mutations: base.credential_mutations().to_vec(),
        })
        .unwrap();
        (plan, reference)
    }

    fn standalone_plan(request: &RuntimeRequest) -> StandalonePlan {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = forwarding_plan_with_representation(
            identity.clone(),
            generation,
            request.binding().unwrap(),
            request.body_representation(),
        );
        let lease = empty_snapshot_lease(&identity, generation);
        StandaloneTrusted::validate(plan, request, &lease).unwrap()
    }

    fn managed_wire_json(
        template_id: &str,
        request_binding: RequestBinding,
        plan_binding: PlanBinding,
        expires_at_unix_ms: u64,
    ) -> String {
        format!(
            concat!(
                r#"{{"schema_version":1,"decision":{{"kind":"forward","request_binding":"{}","plan_binding":"{}","plan_template_id":"{}","deployment_id":"deployment","workload_id":"workload","trusted_enforcer_id":"enforcer","policy_generation":1,"nonce":"{}","expires_at_unix_ms":{},"credential_handles":[]}}}}"#
            ),
            request_binding.to_wire(),
            plan_binding.to_wire(),
            template_id,
            "07".repeat(32),
            expires_at_unix_ms,
        )
    }

    fn forwarding_plan_with_credential(
        identity: SnapshotIdentity,
        generation: PolicyGeneration,
        request_binding: RequestBinding,
        credential: CredentialRef,
    ) -> ForwardingPlan {
        let template = forwarding_plan(identity.clone(), generation, request_binding);
        ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity,
            request_binding,
            origin: template.origin().clone(),
            origin_protocol: template.origin_protocol(),
            route: template.route().clone(),
            origin_security: template.origin_security().clone(),
            managed_network_policy: template.managed_network_policy().cloned(),
            timeouts: template.timeouts(),
            request_body: template.request_body(),
            response: template.response(),
            request_mutation_batches: template.request_mutation_batches().to_vec(),
            response_mutation_batches: template.response_mutation_batches().to_vec(),
            redaction: None,
            capture: None,
            upgrade: template.upgrade().clone(),
            provenance: template.provenance().clone(),
            credential_mutations: vec![CredentialMutation::bearer(
                credential,
                http_access_types::CredentialTransportRequirement::TlsRequired,
            )],
        })
        .unwrap()
    }

    #[test]
    fn body_enforces_chunk_aggregate_and_deadline_bounds() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let mut oversized = RuntimeBody::from_chunks(
            vec![vec![0; 5]],
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            clock.clone(),
            body_budget(),
            100,
        )
        .unwrap();
        assert_eq!(
            poll_body(&mut oversized),
            Poll::Ready(Err(RuntimeError::LimitExceeded))
        );

        let mut aggregate = RuntimeBody::from_chunks(
            vec![vec![0; 4], vec![0; 4], vec![0]],
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            clock.clone(),
            body_budget(),
            100,
        )
        .unwrap();
        assert!(matches!(
            poll_body(&mut aggregate),
            Poll::Ready(Ok(Some(_)))
        ));
        assert!(matches!(
            poll_body(&mut aggregate),
            Poll::Ready(Ok(Some(_)))
        ));
        assert_eq!(
            poll_body(&mut aggregate),
            Poll::Ready(Err(RuntimeError::LimitExceeded))
        );

        let mut expired = RuntimeBody::from_chunks(
            vec![vec![0]],
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            clock.clone(),
            body_budget(),
            100,
        )
        .unwrap();
        clock.set_monotonic(100);
        assert_eq!(
            poll_body(&mut expired),
            Poll::Ready(Err(RuntimeError::DeadlineExceeded))
        );

        let empty_capacity = BodyBudget::required_storage_bytes(0, 1).unwrap();
        let empty_budget = test_body_budget(empty_capacity).unwrap();
        let empty_chunk = empty_budget
            .reserve_body_allocation(usize::try_from(empty_capacity).unwrap())
            .unwrap()
            .finish(Vec::new());
        let mut empty = RuntimeBody::new(
            Box::pin(ForeignBudgetSource {
                chunk: Some(empty_chunk),
            }),
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            empty_budget,
            100,
        )
        .unwrap();
        assert_eq!(
            poll_body(&mut empty),
            Poll::Ready(Err(RuntimeError::LimitExceeded))
        );

        let mut empty_source = RuntimeBody::from_chunks(
            vec![Vec::new()],
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            body_budget(),
            100,
        )
        .unwrap();
        let initial_idle_deadline = empty_source.idle_deadline_millis;
        assert_eq!(
            poll_body(&mut empty_source),
            Poll::Ready(Err(RuntimeError::LimitExceeded))
        );
        assert_eq!(empty_source.consecutive_source_progress_events, 0);
        assert_eq!(empty_source.idle_deadline_millis, initial_idle_deadline);
    }

    #[test]
    fn body_bounds_distinguish_source_and_canonical_ceilings() {
        let bounds = BodyBounds::new(8, 16, 4, 1, 32, 10).unwrap();
        assert_eq!(bounds.current_source_bytes(), 8);
        assert_eq!(bounds.canonical_bytes(), 16);
        assert_eq!(
            BodyBounds::new(0, 16, 4, 0, 0, 10),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(
            BodyBounds::new(8, 0, 4, 0, 0, 10),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(
            BodyBounds::new(8, 16, 17, 0, 0, 10),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(
            BodyBounds::new(8, 16, 9, 0, 0, 10),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(
            BodyBounds::new(16, 8, 9, 0, 0, 10),
            Err(RuntimeError::InvalidInput)
        );

        let maximum = BodyBounds::new(
            MAX_RUNTIME_STREAMING_BODY_BYTES,
            MAX_RUNTIME_STREAMING_BODY_BYTES,
            MAX_RUNTIME_BODY_CHUNK_BYTES,
            0,
            0,
            10,
        )
        .unwrap();
        assert_eq!(maximum.current_source_bytes(), 64 * 1024 * 1024 * 1024);
        assert_eq!(maximum.canonical_bytes(), 64 * 1024 * 1024 * 1024);
        let maximum_idle = BodyBounds::new(1, 1, 1, 0, 0, MAX_FORWARDING_TIMEOUT_MS).unwrap();
        assert_eq!(maximum_idle.idle_millis(), MAX_FORWARDING_TIMEOUT_MS);
        assert_eq!(
            BodyBounds::new(1, 1, 1, 0, 0, MAX_FORWARDING_TIMEOUT_MS + 1),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(
            BodyBounds::new(
                MAX_RUNTIME_STREAMING_BODY_BYTES + 1,
                MAX_RUNTIME_STREAMING_BODY_BYTES,
                1,
                0,
                0,
                10,
            ),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(
            BodyBounds::new(
                MAX_RUNTIME_STREAMING_BODY_BYTES,
                MAX_RUNTIME_STREAMING_BODY_BYTES + 1,
                1,
                0,
                0,
                10,
            ),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(
            BodyBounds::new(
                MAX_RUNTIME_STREAMING_BODY_BYTES,
                MAX_RUNTIME_STREAMING_BODY_BYTES,
                MAX_RUNTIME_BODY_CHUNK_BYTES + 1,
                0,
                0,
                10,
            ),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(
            BodyBounds::new(1, 1, 1, 1, MAX_RUNTIME_TRAILER_BYTES + 1, 10),
            Err(RuntimeError::InvalidInput)
        );
    }

    #[test]
    fn retained_and_streaming_bodies_accept_independent_large_transfer_bounds() {
        for retention in [BodyRetention::SinglePass, BodyRetention::Replayable] {
            let accounting = PayloadBudget::new(8 * 1024 * 1024 * 1024).unwrap();
            let budget =
                BodyBudget::new(8 * 1024 * 1024 * 1024, accounting.clone(), retention).unwrap();
            let bounds = BodyBounds::new(
                16 * 1024 * 1024 * 1024,
                16 * 1024 * 1024 * 1024,
                65536,
                0,
                0,
                10,
            )
            .unwrap();
            assert!(
                RuntimeBody::from_chunks(
                    Vec::new(),
                    bounds,
                    Arc::new(FakeClock::new(1, 10)),
                    budget,
                    100
                )
                .is_ok()
            );
            assert_eq!(accounting.used_bytes(), 0);
        }
    }

    #[test]
    fn large_chunk_copy_is_cooperative_across_body_polls() {
        let length = 2 * BODY_REPLACEMENT_COPY_BLOCK_BYTES;
        let required =
            BodyBudget::required_storage_bytes(u64::try_from(length).unwrap(), 1).unwrap();
        let mut body = RuntimeBody::from_chunks(
            vec![vec![b'x'; length]],
            BodyBounds::new(
                u64::try_from(length).unwrap(),
                u64::try_from(length).unwrap(),
                u64::try_from(length).unwrap(),
                0,
                0,
                10,
            )
            .unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            test_body_budget(required).unwrap(),
            100,
        )
        .unwrap();
        let wake_counter = Arc::new(WakeCounter(AtomicU64::new(0)));
        let test_waker = std::task::Waker::from(wake_counter.clone());
        assert_eq!(
            body.poll_next_chunk(&mut Context::from_waker(&test_waker)),
            Poll::Pending
        );
        assert_eq!(wake_counter.0.load(Ordering::SeqCst), 1);
        let Poll::Ready(Ok(Some(chunk))) =
            body.poll_next_chunk(&mut Context::from_waker(&test_waker))
        else {
            panic!("expected completed large chunk")
        };
        assert_eq!(chunk.as_bytes().len(), length);
    }

    #[test]
    fn runtime_body_rejects_chunk_beyond_retained_chunk_cap() {
        let required = BodyBudget::required_storage_bytes(1, 1).unwrap();
        let budget = test_body_budget(required).unwrap();
        let chunk = budget.copy_chunk(b"x").unwrap();
        let mut body = RuntimeBody::new(
            Box::pin(ForeignBudgetSource {
                chunk: Some(chunk.clone()),
            }),
            BodyBounds::new(65_536, 65_536, 1, 0, 0, 10).unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            budget,
            100,
        )
        .unwrap();
        body.observed_chunks = vec![chunk; MAX_RUNTIME_BODY_CHUNKS];
        assert_eq!(
            poll_body(&mut body),
            Poll::Ready(Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::Unavailable
            )))
        );
    }

    #[test]
    fn deferred_budget_activation_is_single_use_same_budget_and_pre_poll_safe() {
        let polls = Arc::new(AtomicU64::new(0));
        let (budget, activation) = BodyBudget::unarmed(BodyRetention::Replayable);
        assert_eq!(budget.copy_chunk(b"x"), Err(RuntimeError::InvalidInput));
        let mut body = RuntimeBody::new(
            Box::pin(ProgressSource {
                remaining: 1,
                polls: polls.clone(),
            }),
            BodyBounds::new(8, 16, 4, 0, 0, 10).unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            budget.clone(),
            100,
        )
        .unwrap();
        assert_eq!(
            poll_body(&mut body),
            Poll::Ready(Err(RuntimeError::InvalidInput))
        );
        assert_eq!(polls.load(Ordering::SeqCst), 0);
        assert_eq!(
            activation.activate(&budget, 4_096, Arc::new(TestBodyStorageAccounting),),
            Ok(())
        );
        assert!(budget.copy_chunk(b"x").is_ok());

        let (foreign, foreign_activation) = BodyBudget::unarmed(BodyRetention::Replayable);
        assert_eq!(
            foreign_activation.activate(&budget, 4_096, Arc::new(TestBodyStorageAccounting),),
            Err(RuntimeError::BindingMismatch)
        );
        assert_eq!(foreign.copy_chunk(b"x"), Err(RuntimeError::InvalidInput));
    }

    #[test]
    fn zero_capacity_activation_allows_allocation_free_empty_body() {
        let required = BodyBudget::required_replay_storage_bytes(0, 4, 0, 0, None).unwrap();
        assert_eq!(required, 0);
        let (budget, activation) = BodyBudget::unarmed(BodyRetention::Replayable);
        activation
            .activate(&budget, required, Arc::new(TestBodyStorageAccounting))
            .unwrap();
        assert_eq!(
            budget.copy_chunk(b"x"),
            Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::RequestCapacityExceeded
            ))
        );

        let mut body = RuntimeBody::from_chunks(
            Vec::new(),
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            budget.clone(),
            100,
        )
        .unwrap();
        assert_eq!(poll_body(&mut body), Poll::Ready(Ok(None)));
        let mut context = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            body.poll_trailers(&mut context),
            Poll::Ready(Ok(None))
        ));
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn deferred_budget_drop_and_allocation_release_are_exact() {
        let (unarmed, activation) = BodyBudget::unarmed(BodyRetention::Replayable);
        drop(activation);
        assert_eq!(unarmed.copy_chunk(b"x"), Err(RuntimeError::InvalidInput));

        let (budget, activation) = BodyBudget::unarmed(BodyRetention::Replayable);
        let required = BodyBudget::required_storage_bytes(4, 1).unwrap();
        activation
            .activate(&budget, required, Arc::new(TestBodyStorageAccounting))
            .unwrap();
        let alias = budget.clone();
        let chunk = alias.copy_chunk(b"data").unwrap();
        assert_eq!(u64::try_from(budget.used_bytes()).unwrap(), required);
        drop(chunk);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn body_source_progress_is_work_capped_and_self_wakes() {
        let polls = Arc::new(AtomicU64::new(0));
        let mut body = RuntimeBody::new(
            Box::pin(ProgressSource {
                remaining: 65,
                polls: polls.clone(),
            }),
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            body_budget(),
            100,
        )
        .unwrap();
        let wake_counter = Arc::new(WakeCounter(AtomicU64::new(0)));
        let test_waker = std::task::Waker::from(wake_counter.clone());
        assert_eq!(
            body.poll_next_chunk(&mut Context::from_waker(&test_waker)),
            Poll::Pending
        );
        assert_eq!(polls.load(Ordering::SeqCst), 64);
        assert_eq!(wake_counter.0.load(Ordering::SeqCst), 1);
        assert_eq!(
            body.poll_next_chunk(&mut Context::from_waker(&test_waker)),
            Poll::Ready(Ok(None))
        );
        assert_eq!(polls.load(Ordering::SeqCst), 66);
    }

    #[test]
    fn source_progress_refreshes_idle_but_buffered_chunk_delivery_does_not() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let ready = Arc::new(AtomicBool::new(false));
        let mut body = RuntimeBody::new(
            Box::pin(DelayedChunkSource {
                stage: 0,
                ready: ready.clone(),
            }),
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            clock.clone(),
            body_budget(),
            100,
        )
        .unwrap();
        clock.set_monotonic(5);
        assert_eq!(poll_body(&mut body), Poll::Pending);
        ready.store(true, Ordering::SeqCst);
        clock.set_monotonic(10);
        assert!(matches!(poll_body(&mut body), Poll::Ready(Ok(Some(_)))));
        clock.set_monotonic(16);
        assert_eq!(
            poll_body(&mut body),
            Poll::Ready(Err(RuntimeError::RequestBodyIdleDeadlineExceeded))
        );
    }

    #[test]
    fn body_source_progress_cap_and_absolute_deadline_have_priority() {
        let polls = Arc::new(AtomicU64::new(0));
        let mut capped = RuntimeBody::new(
            Box::pin(ProgressSource {
                remaining: MAX_RUNTIME_CONSECUTIVE_BODY_SOURCE_PROGRESS_EVENTS + 1,
                polls,
            }),
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            body_budget(),
            100,
        )
        .unwrap();
        let mut result = Poll::Pending;
        for _ in 0..=MAX_RUNTIME_CONSECUTIVE_BODY_SOURCE_PROGRESS_EVENTS / 64 {
            result = poll_body(&mut capped);
            if result.is_ready() {
                break;
            }
        }
        assert_eq!(result, Poll::Ready(Err(RuntimeError::LimitExceeded)));

        let clock = Arc::new(FakeClock::new(1, 10));
        let polls = Arc::new(AtomicU64::new(0));
        let mut expired = RuntimeBody::new(
            Box::pin(DeadlineProgressSource {
                clock: clock.clone(),
                deadline: 100,
                polls: polls.clone(),
            }),
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            clock,
            body_budget(),
            100,
        )
        .unwrap();
        assert_eq!(
            poll_body(&mut expired),
            Poll::Ready(Err(RuntimeError::DeadlineExceeded))
        );
        assert_eq!(polls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn replay_projection_covers_chunks_trailers_replacement_and_quotient_cap() {
        let body_accounting = u64::try_from(BODY_CHUNK_ACCOUNTING_BYTES).unwrap();
        let trailer_accounting = u64::try_from(TRAILER_ALLOCATION_ACCOUNTING_BYTES).unwrap();
        let field_accounting = u64::try_from(TRAILER_FIELD_ACCOUNTING_BYTES).unwrap();
        assert_eq!(
            BodyBudget::required_replay_storage_bytes(9, 4, 2, 7, Some(11)),
            Ok(9 + 3 * body_accounting
                + 2 * 7
                + 2 * field_accounting
                + trailer_accounting
                + u64::try_from(TRAILER_TRANSPORT_CHARGE_ACCOUNTING_BYTES).unwrap()
                + 11
                + body_accounting)
        );
        assert_eq!(
            BodyBudget::required_replay_storage_bytes(0, 4, 0, 0, Some(0)),
            Ok(0)
        );
        assert!(BodyBudget::required_replay_storage_bytes(65_536, 1, 0, 0, None).is_ok());
        assert_eq!(
            BodyBudget::required_replay_storage_bytes(65_537, 1, 0, 0, None),
            Err(RuntimeError::LimitExceeded)
        );
        assert_eq!(
            BodyBudget::required_replay_storage_bytes(u64::MAX, 1, 0, 0, None),
            Err(RuntimeError::LimitExceeded)
        );
        assert_eq!(
            BodyBudget::required_replay_storage_bytes(
                0,
                MAX_RUNTIME_BODY_CHUNK_BYTES + 1,
                0,
                0,
                None,
            ),
            Err(RuntimeError::InvalidInput)
        );
    }

    #[test]
    fn chunk_copy_transaction_is_bounded_exact_and_transactional() {
        let required = BodyBudget::required_storage_bytes(6, 1).unwrap();
        let budget = test_body_budget(required).unwrap();
        let fragments: [&[u8]; 4] = [b"ab", b"", b"c", b"def"];
        let mut copy = budget.begin_chunk_copy(6).unwrap();
        for fragment in fragments {
            copy.push_fragment(fragment).unwrap();
        }
        let chunk = copy.finish().unwrap();
        assert_eq!(chunk.as_bytes(), b"abcdef");
        assert_eq!(u64::try_from(budget.used_bytes()).unwrap(), required);
        drop(chunk);
        assert_eq!(budget.used_bytes(), 0);

        let mut overrun = budget.begin_chunk_copy(4).unwrap();
        assert_eq!(
            overrun.push_fragment(b"too-long"),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(budget.copy_chunk(b""), Err(RuntimeError::InvalidInput));
        assert_eq!(
            budget.begin_chunk_copy(0).map(|_| ()),
            Err(RuntimeError::InvalidInput)
        );

        let partial = budget.begin_chunk_copy(6).unwrap();
        drop(partial);
        assert_eq!(budget.used_bytes(), 0);
        let mut short = budget.begin_chunk_copy(6).unwrap();
        short.push_fragment(b"abc").unwrap();
        assert_eq!(short.finish(), Err(RuntimeError::InvalidInput));
        assert_eq!(budget.used_bytes(), 0);

        let large_capacity = BodyBudget::required_storage_bytes(65_537, 1).unwrap();
        let large_budget = test_body_budget(large_capacity).unwrap();
        let mut bounded = large_budget.begin_chunk_copy(65_537).unwrap();
        assert_eq!(
            bounded.push_fragment(&vec![0; 65_537]),
            Err(RuntimeError::LimitExceeded)
        );
        assert_eq!(large_budget.used_bytes(), 0);

        let fragment_budget = test_body_budget(required).unwrap();
        let mut excessive = fragment_budget.begin_chunk_copy(1).unwrap();
        for _ in 0..MAX_BODY_REPLACEMENT_FRAGMENTS {
            excessive.push_fragment(b"").unwrap();
        }
        assert_eq!(
            excessive.push_fragment(b"x"),
            Err(RuntimeError::LimitExceeded)
        );
        assert_eq!(fragment_budget.used_bytes(), 0);
    }

    #[test]
    fn trailer_copy_is_exact_bounded_and_transactional() {
        let required = BodyBudget::required_replay_storage_bytes(0, 1, 2, 32, None).unwrap();
        let budget = test_body_budget(required).unwrap();
        let mut copy = budget.begin_trailer_copy(2, 32).unwrap();
        copy.start_field("x-first", 3).unwrap();
        copy.push_value_fragment(b"one").unwrap();
        copy.finish_field().unwrap();
        copy.start_field("x-empty", 0).unwrap();
        copy.finish_field().unwrap();
        let trailers = match copy.poll_finish(&mut Context::from_waker(std::task::Waker::noop())) {
            Poll::Ready(Ok(trailers)) => trailers,
            other => panic!("expected completed trailers, got {other:?}"),
        };
        assert_eq!(trailers.len(), 2);
        assert_eq!(trailers.payload_bytes(), 17);
        let fields = trailers.iter().collect::<Vec<_>>();
        assert_eq!(fields[0].name(), "x-first");
        assert_eq!(fields[0].value(), b"one");
        assert_eq!(fields[1].name(), "x-empty");
        assert_eq!(fields[1].value(), b"");
        drop(trailers);
        assert_eq!(budget.used_bytes(), 0);

        let mut forbidden = budget.begin_trailer_copy(1, 32).unwrap();
        assert_eq!(
            forbidden.start_field("authorization", 1),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(budget.used_bytes(), 0);

        let mut oversized = budget.begin_trailer_copy(1, 4).unwrap();
        assert_eq!(
            oversized.start_field("x-long", 1),
            Err(RuntimeError::LimitExceeded)
        );
        assert_eq!(budget.used_bytes(), 0);

        let mut incomplete = budget.begin_trailer_copy(2, 32).unwrap();
        incomplete.start_field("x-one", 0).unwrap();
        incomplete.finish_field().unwrap();
        assert!(matches!(
            incomplete.poll_finish(&mut Context::from_waker(std::task::Waker::noop())),
            Poll::Ready(Err(RuntimeError::InvalidInput))
        ));
        assert_eq!(budget.used_bytes(), 0);

        let dropped = budget.begin_trailer_copy(1, 32).unwrap();
        assert!(budget.used_bytes() > 0);
        drop(dropped);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn trailer_copy_reversal_and_fragment_work_are_bounded() {
        let field_count = u64::try_from(MAX_RUNTIME_BODY_SOURCE_EVENTS_PER_POLL + 1).unwrap();
        let required =
            BodyBudget::required_replay_storage_bytes(0, 1, field_count, field_count * 2, None)
                .unwrap();
        let budget = test_body_budget(required).unwrap();
        let mut copy = budget
            .begin_trailer_copy(field_count, field_count * 2)
            .unwrap();
        for _ in 0..field_count {
            copy.start_field("x", 1).unwrap();
            copy.push_value_fragment(b"v").unwrap();
            copy.finish_field().unwrap();
        }
        assert!(matches!(
            copy.poll_finish(&mut Context::from_waker(std::task::Waker::noop())),
            Poll::Pending
        ));
        let trailers = match copy.poll_finish(&mut Context::from_waker(std::task::Waker::noop())) {
            Poll::Ready(Ok(trailers)) => trailers,
            other => panic!("expected bounded reversal completion, got {other:?}"),
        };
        assert_eq!(trailers.len(), usize::try_from(field_count).unwrap());
        drop(trailers);
        assert_eq!(budget.used_bytes(), 0);

        let maximum_fields = u64::try_from(MAX_RUNTIME_BODY_CHUNKS).unwrap();
        let maximum = test_body_budget(TRAILER_ALLOCATION_ACCOUNTING_BYTES as u64).unwrap();
        drop(
            maximum
                .begin_trailer_copy(maximum_fields, MAX_RUNTIME_TRAILER_BYTES)
                .unwrap(),
        );
        assert_eq!(maximum.used_bytes(), 0);
        assert!(matches!(
            maximum.begin_trailer_copy(maximum_fields + 1, 1),
            Err(RuntimeError::InvalidInput)
        ));

        let fragment_required = BodyBudget::required_replay_storage_bytes(
            0,
            1,
            1,
            u64::try_from(MAX_BODY_REPLACEMENT_FRAGMENTS + 1).unwrap(),
            None,
        )
        .unwrap();
        let fragment_budget = test_body_budget(fragment_required).unwrap();
        let mut fragments = fragment_budget
            .begin_trailer_copy(
                1,
                u64::try_from(MAX_BODY_REPLACEMENT_FRAGMENTS + 1).unwrap(),
            )
            .unwrap();
        fragments
            .start_field("x", u64::try_from(MAX_BODY_REPLACEMENT_FRAGMENTS).unwrap())
            .unwrap();
        for _ in 0..MAX_BODY_REPLACEMENT_FRAGMENTS {
            fragments.push_value_fragment(b"v").unwrap();
        }
        assert_eq!(
            fragments.push_value_fragment(b"v"),
            Err(RuntimeError::LimitExceeded)
        );
        assert_eq!(fragment_budget.used_bytes(), 0);
    }

    #[test]
    fn body_rejects_chunk_charged_to_foreign_budget() {
        let capacity = u64::try_from(4 + BODY_CHUNK_ACCOUNTING_BYTES).unwrap();
        let foreign = test_body_budget(capacity).unwrap();
        let chunk = foreign.copy_chunk(b"data").unwrap();
        let mut body = RuntimeBody::new(
            Box::pin(ForeignBudgetSource { chunk: Some(chunk) }),
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            test_body_budget(capacity).unwrap(),
            100,
        )
        .unwrap();

        assert_eq!(
            poll_body(&mut body),
            Poll::Ready(Err(RuntimeError::InvalidInput))
        );
    }

    #[test]
    fn body_preserves_budgeted_trailers_after_data_eof() {
        let fields = vec![HeaderField::new(
            HeaderName::new("x-checksum").unwrap(),
            HeaderValue::new(b"complete".to_vec()).unwrap(),
        )];
        let mut body = RuntimeBody::new(
            Box::pin(TrailerSource {
                fields: Some(fields),
            }),
            BodyBounds::new(8, 8, 4, 1, 32, 10).unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            body_budget(),
            100,
        )
        .unwrap();
        let mut context = Context::from_waker(std::task::Waker::noop());
        assert_eq!(body.poll_next_chunk(&mut context), Poll::Ready(Ok(None)));
        assert_eq!(body.observation(), Err(RuntimeError::PartialBody));
        let Poll::Ready(Ok(Some(trailers))) = body.poll_trailers(&mut context) else {
            panic!("expected checked trailers")
        };
        assert_eq!(trailers.len(), 1);
        assert_eq!(trailers.iter().next().unwrap().name(), "x-checksum");
        assert_eq!(trailers.iter().next().unwrap().value(), b"complete");
        assert!(body.observation().is_ok());
        assert_eq!(body.next_replay_chunk().unwrap(), None);
        assert_eq!(body.replay_trailers().unwrap().unwrap().len(), 1);
    }

    #[test]
    fn identity_projection_trailers_are_rejected_before_copy() {
        let budget = test_body_budget(4096).unwrap();
        for name in ["x-aw-identity-token-sha256", "x-aw-proxy-authorization"] {
            assert!(matches!(
                copy_test_trailers(
                    &budget,
                    &[HeaderField::new(
                        HeaderName::new(name).unwrap(),
                        HeaderValue::new(b"spoofed".to_vec()).unwrap(),
                    )]
                ),
                Err(RuntimeError::InvalidInput)
            ));
        }
    }

    #[test]
    fn trailer_debug_is_redacted_and_forbidden_names_reject_before_copy() {
        let budget = body_budget();
        let trailers = copy_test_trailers(
            &budget,
            &[HeaderField::new(
                HeaderName::new("x-checksum").unwrap(),
                HeaderValue::new(b"secret-trailer-marker".to_vec()).unwrap(),
            )],
        )
        .unwrap();
        let debug = format!("{:?}", trailers.iter().next().unwrap());
        assert!(!debug.contains("secret-trailer-marker"));
        assert!(debug.contains("value_length"));
        assert!(matches!(
            copy_test_trailers(
                &budget,
                &[HeaderField::new(
                    HeaderName::new("authorization").unwrap(),
                    HeaderValue::new(b"not-retained".to_vec()).unwrap(),
                )]
            ),
            Err(RuntimeError::InvalidInput)
        ));
        assert!(matches!(
            copy_test_trailers(
                &budget,
                &[HeaderField::new(
                    HeaderName::new(HTTP_IDENTITY_TOKEN_HEADER).unwrap(),
                    HeaderValue::new(b"not-retained".to_vec()).unwrap(),
                )]
            ),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[test]
    fn trailer_poll_registers_current_waker_for_deadline() {
        let clock = WakingClock::new(1);
        let mut body = RuntimeBody::new(
            Box::pin(PendingTrailerSource),
            BodyBounds::new(8, 8, 4, 1, 32, 10).unwrap(),
            Arc::new(clock.clone()),
            body_budget(),
            100,
        )
        .unwrap();
        assert_eq!(poll_body(&mut body), Poll::Ready(Ok(None)));

        let counter = Arc::new(WakeCounter(AtomicU64::new(0)));
        let waker = std::task::Waker::from(Arc::clone(&counter));
        assert!(matches!(
            body.poll_trailers(&mut Context::from_waker(&waker)),
            Poll::Pending
        ));
        clock.set_monotonic(11);
        assert!(counter.0.load(Ordering::SeqCst) > 0);
        assert!(matches!(
            body.poll_trailers(&mut Context::from_waker(&waker)),
            Poll::Ready(Err(RuntimeError::RequestBodyIdleDeadlineExceeded))
        ));
    }

    #[test]
    fn request_rejects_configured_sensitive_trailer() {
        let fields = vec![HeaderField::new(
            HeaderName::new("x-sensitive").unwrap(),
            HeaderValue::new(b"secret-trailer-marker".to_vec()).unwrap(),
        )];
        let clock = Arc::new(FakeClock::new(1, 10));
        let body = RuntimeBody::new(
            Box::pin(TrailerSource {
                fields: Some(fields),
            }),
            BodyBounds::new(8, 8, 4, 1, 64, 10).unwrap(),
            clock,
            body_budget(),
            100,
        )
        .unwrap();
        let facts = facts();
        let header_facts = PolicyHeaderFacts::new(
            facts.headers().to_vec(),
            vec![HeaderName::new("x-sensitive").unwrap()],
        )
        .unwrap();
        let mut request = RuntimeRequest::new(
            facts,
            "127.0.0.1".parse().unwrap(),
            header_facts,
            BodyRepresentation::PreservedContentCoded,
            body,
            100,
            Arc::new(access_identity::IdentityContext::Disabled),
            None,
            crate::HttpIdentityProvenance::default(),
        )
        .unwrap();
        let mut context = Context::from_waker(std::task::Waker::noop());
        assert_eq!(request.poll_body_chunk(&mut context), Poll::Ready(Ok(None)));
        assert!(matches!(
            request.poll_trailers(&mut context),
            Poll::Ready(Err(RuntimeError::InvalidInput))
        ));
    }

    #[test]
    fn completed_and_replaced_bodies_remain_replayable() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let body = RuntimeBody::from_chunks(
            vec![b"abc".to_vec(), b"def".to_vec()],
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            clock,
            body_budget(),
            100,
        )
        .unwrap();
        let base_facts = facts();
        let facts = InterceptedRequestFacts::new(
            base_facts.ingress_mode(),
            base_facts.version(),
            base_facts.method().clone(),
            base_facts.url().clone(),
            vec![
                HeaderField::new(
                    HeaderName::new("content-encoding").unwrap(),
                    HeaderValue::new(b"gzip".to_vec()).unwrap(),
                ),
                HeaderField::new(
                    HeaderName::new("trailer").unwrap(),
                    HeaderValue::new(b"x-checksum".to_vec()).unwrap(),
                ),
            ],
            BodyMetadata::new(BodyFraming::Chunked),
            None,
        )
        .unwrap();
        let header_facts = policy_headers(&facts);
        let mut request = RuntimeRequest::new(
            facts,
            "127.0.0.1".parse().unwrap(),
            header_facts,
            BodyRepresentation::PreservedContentCoded,
            body,
            100,
            Arc::new(access_identity::IdentityContext::Disabled),
            None,
            crate::HttpIdentityProvenance::default(),
        )
        .unwrap();
        let mut context = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            request.poll_body_chunk(&mut context),
            Poll::Ready(Ok(Some(_)))
        ));
        assert!(matches!(
            request.poll_body_chunk(&mut context),
            Poll::Ready(Ok(Some(_)))
        ));
        assert_eq!(request.poll_body_chunk(&mut context), Poll::Ready(Ok(None)));
        assert!(matches!(
            request.poll_trailers(&mut context),
            Poll::Ready(Ok(None))
        ));
        assert_eq!(next_replay_bytes(&mut request.body), b"abc");
        assert_eq!(next_replay_bytes(&mut request.body), b"def");
        assert_eq!(request.body.next_replay_chunk().unwrap(), None);

        request.replace_body(b"123456").unwrap();
        assert_eq!(
            request.body_representation(),
            BodyRepresentation::CanonicalIdentity
        );
        assert!(request.facts().headers().iter().all(|field| !matches!(
            field.name().as_str(),
            "content-encoding" | "content-length" | "transfer-encoding" | "trailer"
        )));
        assert_eq!(
            request.facts().body().framing(),
            BodyFraming::ContentLength(6)
        );
        assert_eq!(next_replay_bytes(&mut request.body), b"1234");
        assert_eq!(next_replay_bytes(&mut request.body), b"56");
    }

    #[test]
    fn empty_replacement_has_no_replay_chunk() {
        let mut request = request(Arc::new(FakeClock::new(1, 10)));
        let mut context = Context::from_waker(std::task::Waker::noop());
        assert_eq!(request.poll_body_chunk(&mut context), Poll::Ready(Ok(None)));
        assert!(matches!(
            request.poll_trailers(&mut context),
            Poll::Ready(Ok(None))
        ));

        request.replace_body(b"").unwrap();
        assert_eq!(
            request.facts().body().framing(),
            BodyFraming::ContentLength(0)
        );
        assert_eq!(request.body.next_replay_chunk().unwrap(), None);
    }

    #[test]
    fn fragmented_replacement_is_canonical_single_revision_and_bounded_replay() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let mut request = request_with_chunks(
            clock,
            body_budget(),
            Vec::new(),
            BodyBounds::new(1024, 1024, 2, 0, 0, 100).unwrap(),
        );
        let mut headers = request.facts.headers().to_vec();
        headers.push(HeaderField::new(
            HeaderName::new("content-type").unwrap(),
            HeaderValue::new(b"application/octet-stream".to_vec()).unwrap(),
        ));
        headers.sort_by(|left, right| left.name().cmp(right.name()));
        request.facts = InterceptedRequestFacts::new(
            request.facts.ingress_mode(),
            request.facts.version(),
            request.facts.method().clone(),
            request.facts.url().clone(),
            headers,
            BodyMetadata::new(BodyFraming::Chunked),
            None,
        )
        .unwrap();
        request.header_facts = policy_headers(&request.facts);
        complete_request(&mut request);
        let revision = request.revision();
        let binding = request.binding().unwrap();
        let brand = Arc::clone(&request.brand);
        let fragments: [&[u8]; 5] = [b"a", b"", b"bc", b"d", b"ef"];

        request.replace_body_fragments(6, fragments).unwrap();

        assert_eq!(request.revision(), revision + 1);
        assert_eq!(
            request.body.observed_chunks[0].allocation.bytes.capacity(),
            6
        );
        assert!(Arc::ptr_eq(&brand, &request.brand));
        assert_ne!(request.binding().unwrap(), binding);
        assert_eq!(
            request.body_representation(),
            BodyRepresentation::CanonicalIdentity
        );
        assert_eq!(
            request.facts().body().framing(),
            BodyFraming::ContentLength(6)
        );
        assert!(request.facts().headers().iter().any(|field| {
            field.name().as_str() == "content-type"
                && field.value().as_bytes() == b"application/octet-stream"
        }));
        assert!(request.facts().headers().iter().all(|field| !matches!(
            field.name().as_str(),
            "content-encoding" | "content-length" | "transfer-encoding" | "trailer"
        )));
        assert_eq!(next_replay_bytes(&mut request.body), b"ab");
        assert_eq!(next_replay_bytes(&mut request.body), b"cd");
        assert_eq!(next_replay_bytes(&mut request.body), b"ef");
        assert_eq!(request.body.next_replay_chunk().unwrap(), None);
    }

    #[test]
    fn fragmented_replacement_accepts_empty_and_many_tiny_fragments() {
        let mut empty = request(Arc::new(FakeClock::new(1, 10)));
        complete_request(&mut empty);
        let empty_fragments: [&[u8]; 3] = [b"", b"", b""];
        empty.replace_body_fragments(0, empty_fragments).unwrap();
        assert_eq!(empty.body.observed_chunks, [] as [BodyChunk; 0]);

        let mut tiny = request(Arc::new(FakeClock::new(1, 10)));
        complete_request(&mut tiny);
        tiny.replace_body_fragments(1024, std::iter::repeat_n(&b"x"[..], 1024))
            .unwrap();
        assert_eq!(tiny.body.observed_chunks.len(), 1);
        assert_eq!(tiny.body.observed_chunks[0].as_bytes(), vec![b'x'; 1024]);
    }

    #[test]
    fn fragmented_replacement_caps_all_presented_fragments() {
        let mut request = request(Arc::new(FakeClock::new(1, 10)));
        complete_request(&mut request);
        let before = replacement_state(&request);
        let used_bytes = request.body.budget.used_bytes();

        assert_eq!(
            request.replace_body_fragments(
                0,
                std::iter::repeat_n(&b""[..], MAX_BODY_REPLACEMENT_FRAGMENTS + 1),
            ),
            Err(RuntimeError::LimitExceeded)
        );
        assert!(before == replacement_state(&request));
        assert_eq!(request.body.budget.used_bytes(), used_bytes);
    }

    #[test]
    fn fragmented_replacement_rolls_back_after_later_length_failure() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let mut request = request_with_chunks(
            clock,
            body_budget(),
            vec![b"old".to_vec()],
            BodyBounds::new(1024, 1024, 512, 0, 0, 100).unwrap(),
        );
        complete_request(&mut request);
        let before = replacement_state(&request);
        let brand = Arc::clone(&request.brand);
        let used_bytes = request.body.budget.used_bytes();
        let fragments: [&[u8]; 2] = [b"ab", b"cde"];

        assert_eq!(
            request.replace_body_fragments(4, fragments),
            Err(RuntimeError::InvalidInput)
        );
        assert!(before == replacement_state(&request));
        assert!(Arc::ptr_eq(&brand, &request.brand));
        assert_eq!(request.body.budget.used_bytes(), used_bytes);

        let short_fragments: [&[u8]; 2] = [b"a", b"bc"];
        assert_eq!(
            request.replace_body_fragments(4, short_fragments),
            Err(RuntimeError::InvalidInput)
        );
        assert!(before == replacement_state(&request));
        assert_eq!(request.body.budget.used_bytes(), used_bytes);
    }

    #[test]
    fn fragmented_replacement_rechecks_deadline_during_copy_and_before_start() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let mut active = request(clock.clone());
        complete_request(&mut active);
        let before = replacement_state(&active);
        let used_bytes = active.body.budget.used_bytes();
        let fragments: [&[u8]; 2] = [b"ab", b"cd"];
        let mut index = 0usize;
        let iterator = std::iter::from_fn(|| {
            if index == 1 {
                clock.set_monotonic(1_000);
            }
            let fragment = fragments.get(index).copied();
            index += usize::from(fragment.is_some());
            fragment
        });

        assert_eq!(
            active.replace_body_fragments(4, iterator),
            Err(RuntimeError::DeadlineExceeded)
        );
        assert!(before == replacement_state(&active));
        assert_eq!(active.body.budget.used_bytes(), used_bytes);

        let stale_clock = Arc::new(FakeClock::new(1, 10));
        let mut stale = request(stale_clock.clone());
        complete_request(&mut stale);
        let before = replacement_state(&stale);
        stale_clock.set_monotonic(1_000);
        assert_eq!(
            stale.replace_body_fragments(0, std::iter::empty()),
            Err(RuntimeError::DeadlineExceeded)
        );
        assert!(before == replacement_state(&stale));
    }

    #[test]
    fn fragmented_replacement_handles_budget_allocation_and_source_failures() {
        let required = BodyBudget::required_storage_bytes(1, 1).unwrap();
        let (allocation_budget, allocation_accounting) = exact_body_budget(
            required,
            usize::try_from(required).unwrap(),
            BodyRetention::Replayable,
        );
        let mut allocation_failure = request_with_chunks(
            Arc::new(FakeClock::new(1, 10)),
            allocation_budget,
            Vec::new(),
            BodyBounds::new(1024, 1024, 512, 0, 0, 100).unwrap(),
        );
        complete_request(&mut allocation_failure);
        let before = replacement_state(&allocation_failure);
        allocation_failure.body.budget.fail_next_body_allocation();
        assert_eq!(
            allocation_failure.replace_body_fragments(1, std::iter::once(&b"x"[..])),
            Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::Unavailable
            ))
        );
        assert!(before == replacement_state(&allocation_failure));
        assert_eq!(allocation_failure.body.budget.used_bytes(), 0);
        assert_eq!(allocation_accounting.live.load(Ordering::SeqCst), 0);
        assert_eq!(
            allocation_accounting
                .live_at_allocation_failure
                .load(Ordering::SeqCst),
            0
        );
        assert_eq!(
            allocation_accounting
                .allocation_failed_capacity
                .load(Ordering::SeqCst),
            1
        );

        let budget = test_body_budget(1).unwrap();
        let mut budget_failure = request_with_chunks(
            Arc::new(FakeClock::new(1, 10)),
            budget.clone(),
            Vec::new(),
            BodyBounds::new(1024, 1024, 512, 0, 0, 100).unwrap(),
        );
        complete_request(&mut budget_failure);
        let before = replacement_state(&budget_failure);
        assert_eq!(
            budget_failure.replace_body_fragments(1, std::iter::once(&b"x"[..])),
            Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::RequestCapacityExceeded
            ))
        );
        assert!(before == replacement_state(&budget_failure));
        assert_eq!(budget.used_bytes(), 0);

        let before = replacement_state(&budget_failure);
        assert_eq!(
            budget_failure.replace_body_fragments(1025, std::iter::empty()),
            Err(RuntimeError::LimitExceeded)
        );
        assert!(before == replacement_state(&budget_failure));

        // Keep the replacement allocation independently fail-closed even if a
        // caller somehow presents bounds that did not pass RuntimeBody::new.
        budget_failure.body.bounds.canonical_bytes = MAX_RUNTIME_STREAMING_BODY_BYTES;
        let before = replacement_state(&budget_failure);
        assert_eq!(
            budget_failure
                .replace_body_fragments(MAX_RUNTIME_STREAMING_BODY_BYTES + 1, std::iter::empty(),),
            Err(RuntimeError::LimitExceeded)
        );
        assert!(before == replacement_state(&budget_failure));

        let mut partial = request_with_chunks(
            Arc::new(FakeClock::new(1, 10)),
            body_budget(),
            vec![b"old".to_vec()],
            BodyBounds::new(1024, 1024, 512, 0, 0, 100).unwrap(),
        );
        let mut context = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            partial.poll_body_chunk(&mut context),
            Poll::Ready(Ok(Some(_)))
        ));
        let before = replacement_state(&partial);
        assert_eq!(
            partial.replace_body_fragments(0, std::iter::empty()),
            Err(RuntimeError::PartialBody)
        );
        assert!(before == replacement_state(&partial));
    }

    #[test]
    fn runtime_request_exposes_borrowed_checked_policy_header_facts() {
        let request = request(Arc::new(FakeClock::new(1, 10)));

        assert_eq!(request.revision(), RuntimeRequest::INITIAL_REVISION);
        assert_eq!(
            std::ptr::from_ref(request.policy_header_facts()),
            std::ptr::from_ref(&request.header_facts)
        );
        assert_eq!(
            request.policy_header_facts().ordinary_headers(),
            request.facts().headers()
        );
    }

    #[test]
    fn runtime_request_reports_only_checked_body_observation_states() {
        let mut request = request_with_chunks(
            Arc::new(FakeClock::new(1, 10)),
            body_budget(),
            vec![b"observed".to_vec()],
            BodyBounds::new(1024, 1024, 512, 0, 0, 100).unwrap(),
        );
        assert_eq!(
            request.body_observation().unwrap().state(),
            BodyObservationState::Unobserved
        );

        let mut context = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            request.poll_body_chunk(&mut context),
            Poll::Ready(Ok(Some(_)))
        ));
        assert_eq!(request.body_observation(), Err(RuntimeError::PartialBody));
        assert_eq!(request.poll_body_chunk(&mut context), Poll::Ready(Ok(None)));
        assert!(matches!(
            request.poll_trailers(&mut context),
            Poll::Ready(Ok(None))
        ));
        assert!(matches!(
            request.body_observation().unwrap().state(),
            BodyObservationState::Complete { length: 8, .. }
        ));
    }

    #[test]
    fn replacement_retains_old_alias_and_uses_one_new_allocation() {
        let old_charge = BodyBudget::required_storage_bytes(4, 1).unwrap();
        let new_charge = BodyBudget::required_storage_bytes(4, 1).unwrap();
        let budget = test_body_budget(old_charge.checked_add(new_charge).unwrap()).unwrap();
        let mut request = request_with_chunks(
            Arc::new(FakeClock::new(1, 10)),
            budget.clone(),
            vec![b"old!".to_vec()],
            BodyBounds::new(8, 8, 4, 0, 0, 100).unwrap(),
        );
        let mut context = Context::from_waker(std::task::Waker::noop());
        let old_alias = match request.poll_body_chunk(&mut context) {
            Poll::Ready(Ok(Some(chunk))) => chunk,
            other => panic!("unexpected body result: {other:?}"),
        };
        assert_eq!(request.poll_body_chunk(&mut context), Poll::Ready(Ok(None)));
        assert!(matches!(
            request.poll_trailers(&mut context),
            Poll::Ready(Ok(None))
        ));
        let fragments: [&[u8]; 2] = [b"ne", b"w!"];

        request.replace_body_fragments(4, fragments).unwrap();

        assert_eq!(old_alias.as_bytes(), b"old!");
        assert_eq!(
            u64::try_from(budget.used_bytes()).unwrap(),
            old_charge + new_charge
        );
        assert_eq!(request.body.observed_chunks.len(), 1);
        drop(old_alias);
        assert_eq!(u64::try_from(budget.used_bytes()).unwrap(), new_charge);
        assert_eq!(next_replay_bytes(&mut request.body), b"new!");
    }

    #[test]
    fn canonical_replacement_transitions_source_and_trailer_bounds_atomically() {
        let capacity = BodyBudget::required_replay_storage_bytes(0, 4, 1, 32, Some(16)).unwrap();
        let budget = test_body_budget(capacity).unwrap();
        let clock = Arc::new(FakeClock::new(1, 10));
        let mut request = request_with_chunks(
            clock,
            budget,
            Vec::new(),
            BodyBounds::new(8, 16, 4, 1, 32, 100).unwrap(),
        );
        request.body.source = Box::pin(TrailerSource {
            fields: Some(vec![HeaderField::new(
                HeaderName::new("x-checksum").unwrap(),
                HeaderValue::new(b"ok".to_vec()).unwrap(),
            )]),
        });
        let mut context = Context::from_waker(std::task::Waker::noop());
        assert_eq!(request.poll_body_chunk(&mut context), Poll::Ready(Ok(None)));
        let retained_trailers = match request.poll_trailers(&mut context) {
            Poll::Ready(Ok(Some(trailers))) => trailers,
            other => panic!("unexpected trailer result: {other:?}"),
        };
        let before = replacement_state(&request);

        assert_eq!(
            request.replace_body_fragments(17, std::iter::once(&b"too-large"[..])),
            Err(RuntimeError::LimitExceeded)
        );
        assert!(before == replacement_state(&request));

        request.replace_body(b"canonical-12").unwrap();
        assert_eq!(
            request.body_representation(),
            BodyRepresentation::CanonicalIdentity
        );
        assert_eq!(request.body.bounds.current_source_bytes(), 16);
        assert_eq!(request.body.bounds.canonical_bytes(), 16);
        // Admitted trailers and their bounds survive the replacement.
        assert_eq!(request.body.bounds.trailer_count(), 1);
        assert_eq!(request.body.bounds.trailer_bytes(), 32);
        let transitioned = request.body.bounds;
        assert_eq!(
            BodyBounds::new(
                transitioned.current_source_bytes(),
                transitioned.canonical_bytes(),
                transitioned.chunk_bytes(),
                transitioned.trailer_count(),
                transitioned.trailer_bytes(),
                transitioned.idle_millis(),
            ),
            Ok(transitioned)
        );
        let preserved = request.body.trailers.clone().expect("trailers preserved");
        assert_eq!(preserved.len(), 1);
        assert_eq!(preserved.iter().next().unwrap().value(), b"ok");
        assert_eq!(request.facts().body().framing(), BodyFraming::Chunked);
        assert_eq!(retained_trailers.iter().next().unwrap().value(), b"ok");
    }

    #[test]
    fn replacement_clears_sensitive_coding_and_trailer_presence() {
        let content_encoding = HeaderName::new("content-encoding").unwrap();
        let trailer = HeaderName::new("trailer").unwrap();
        let header_facts = PolicyHeaderFacts::new(
            vec![
                HeaderField::new(
                    content_encoding.clone(),
                    HeaderValue::new(b"not-retained".to_vec()).unwrap(),
                ),
                HeaderField::new(
                    trailer.clone(),
                    HeaderValue::new(b"x-checksum".to_vec()).unwrap(),
                ),
            ],
            vec![content_encoding, trailer],
        )
        .unwrap();
        let base = facts();
        let facts = InterceptedRequestFacts::new(
            base.ingress_mode(),
            base.version(),
            base.method().clone(),
            base.url().clone(),
            Vec::new(),
            BodyMetadata::new(BodyFraming::Chunked),
            None,
        )
        .unwrap();
        let mut request = RuntimeRequest::new(
            facts,
            "127.0.0.1".parse().unwrap(),
            header_facts,
            BodyRepresentation::PreservedContentCoded,
            RuntimeBody::from_chunks(
                Vec::new(),
                BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
                Arc::new(FakeClock::new(1, 10)),
                body_budget(),
                100,
            )
            .unwrap(),
            100,
            Arc::new(access_identity::IdentityContext::Disabled),
            None,
            crate::HttpIdentityProvenance::default(),
        )
        .unwrap();
        let mut context = Context::from_waker(std::task::Waker::noop());
        assert_eq!(request.poll_body_chunk(&mut context), Poll::Ready(Ok(None)));
        assert!(matches!(
            request.poll_trailers(&mut context),
            Poll::Ready(Ok(None))
        ));

        request.replace_body(b"").unwrap();
        assert_eq!(request.header_facts.sensitive_header_presence(), []);
        assert!(request.binding().is_ok());
    }

    #[test]
    fn canonical_identity_request_rejects_stale_coding_header() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let body = RuntimeBody::from_chunks(
            Vec::new(),
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            clock,
            body_budget(),
            100,
        )
        .unwrap();
        let base = facts();
        let stale_facts = InterceptedRequestFacts::new(
            base.ingress_mode(),
            base.version(),
            base.method().clone(),
            base.url().clone(),
            vec![HeaderField::new(
                HeaderName::new("content-encoding").unwrap(),
                HeaderValue::new(b"gzip".to_vec()).unwrap(),
            )],
            BodyMetadata::new(BodyFraming::ContentLength(0)),
            None,
        )
        .unwrap();
        let header_facts = policy_headers(&stale_facts);
        assert!(matches!(
            RuntimeRequest::new(
                stale_facts,
                "127.0.0.1".parse().unwrap(),
                header_facts,
                BodyRepresentation::CanonicalIdentity,
                body,
                100,
                Arc::new(access_identity::IdentityContext::Disabled),
                None,
                crate::HttpIdentityProvenance::default(),
            ),
            Err(RuntimeError::InvalidInput)
        ));

        let body = RuntimeBody::from_chunks(
            Vec::new(),
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            body_budget(),
            100,
        )
        .unwrap();
        let base = facts();
        let canonical_facts = InterceptedRequestFacts::new(
            base.ingress_mode(),
            base.version(),
            base.method().clone(),
            base.url().clone(),
            Vec::new(),
            BodyMetadata::new(BodyFraming::ContentLength(0)),
            None,
        )
        .unwrap();
        let content_encoding = HeaderName::new("content-encoding").unwrap();
        let sensitive_facts = PolicyHeaderFacts::new(
            vec![HeaderField::new(
                content_encoding.clone(),
                HeaderValue::new(b"not-retained".to_vec()).unwrap(),
            )],
            vec![content_encoding],
        )
        .unwrap();
        assert!(matches!(
            RuntimeRequest::new(
                canonical_facts,
                "127.0.0.1".parse().unwrap(),
                sensitive_facts,
                BodyRepresentation::CanonicalIdentity,
                body,
                100,
                Arc::new(access_identity::IdentityContext::Disabled),
                None,
                crate::HttpIdentityProvenance::default(),
            ),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[test]
    fn shared_body_budget_fails_closed_and_releases_on_drop() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let budget =
            test_body_budget(u64::try_from(4 + BODY_CHUNK_ACCOUNTING_BYTES).unwrap()).unwrap();
        let mut first = RuntimeBody::from_chunks(
            vec![b"1234".to_vec()],
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            clock.clone(),
            budget.clone(),
            100,
        )
        .unwrap();
        assert!(matches!(poll_body(&mut first), Poll::Ready(Ok(Some(_)))));
        let mut second = RuntimeBody::from_chunks(
            vec![b"x".to_vec()],
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            clock.clone(),
            budget.clone(),
            100,
        )
        .unwrap();
        assert_eq!(
            poll_body(&mut second),
            Poll::Ready(Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::RequestCapacityExceeded
            )))
        );
        drop(first);
        let mut after_drop = RuntimeBody::from_chunks(
            vec![b"x".to_vec()],
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            clock,
            budget,
            100,
        )
        .unwrap();
        assert!(matches!(
            poll_body(&mut after_drop),
            Poll::Ready(Ok(Some(_)))
        ));
    }

    #[test]
    fn body_budget_charges_each_chunk_allocation_metadata() {
        let capacity = u64::try_from(BODY_CHUNK_ACCOUNTING_BYTES + 2).unwrap();
        let budget = test_body_budget(capacity).unwrap();
        let first = budget.copy_chunk(b"a").unwrap();
        assert_eq!(
            budget.copy_chunk(b"b"),
            Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::RequestCapacityExceeded
            ))
        );
        drop(first);
        assert!(budget.copy_chunk(b"b").is_ok());
    }

    #[test]
    fn body_budget_mirrors_exact_external_capacity_and_releases_on_drop() {
        let charged = BODY_CHUNK_ACCOUNTING_BYTES + 4;
        let (budget, accounting) = exact_body_budget(
            u64::try_from(charged).unwrap(),
            charged,
            BodyRetention::Replayable,
        );

        let chunk = budget.copy_chunk(b"body").unwrap();
        assert_eq!(budget.used_bytes(), charged);
        assert_eq!(accounting.live.load(Ordering::SeqCst), charged);
        assert_eq!(accounting.peak.load(Ordering::SeqCst), charged);
        assert_eq!(
            budget.copy_chunk(b"more"),
            Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::QuotaSubjectCapacityExceeded
            ))
        );
        assert_eq!(budget.used_bytes(), charged);
        assert_eq!(accounting.live.load(Ordering::SeqCst), charged);

        drop(chunk);
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
        assert_eq!(accounting.released.load(Ordering::SeqCst), charged);
    }

    #[test]
    fn request_local_budget_rejection_rolls_back_shared_reservation() {
        let (budget, accounting) = exact_body_budget(32, 128, BodyRetention::Replayable);
        budget.try_adjust(0, 16).unwrap();
        assert_eq!(
            budget.try_adjust(0, 17),
            Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::RequestCapacityExceeded
            ))
        );
        assert_eq!(budget.used_bytes(), 16);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 16);
        budget.try_adjust(16, 0).unwrap();
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
        assert_eq!(accounting.underflows.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn body_copy_cancellation_releases_local_and_external_charges_once() {
        let charged = BODY_CHUNK_ACCOUNTING_BYTES + 4;
        let (budget, accounting) = exact_body_budget(
            u64::try_from(charged).unwrap(),
            charged,
            BodyRetention::Replayable,
        );
        let mut copy = budget.begin_chunk_copy(4).unwrap();
        copy.push_fragment(b"bo").unwrap();
        drop(copy);

        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
        assert_eq!(accounting.released.load(Ordering::SeqCst), charged);
        assert_eq!(accounting.underflows.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn allocator_failure_rolls_back_before_reporting_chunk_and_trailer_capacity() {
        let chunk_charge = BODY_CHUNK_ACCOUNTING_BYTES + 4;
        let (chunk_budget, chunk_accounting) = exact_body_budget(
            u64::try_from(chunk_charge).unwrap(),
            chunk_charge,
            BodyRetention::Replayable,
        );
        chunk_budget.fail_next_body_allocation();
        assert_eq!(
            chunk_budget.begin_chunk_copy(4).map(|_| ()),
            Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::Unavailable
            ))
        );
        assert_eq!(chunk_budget.used_bytes(), 0);
        assert_eq!(chunk_accounting.live.load(Ordering::SeqCst), 0);
        assert_eq!(
            chunk_accounting
                .live_at_allocation_failure
                .load(Ordering::SeqCst),
            0
        );
        assert_eq!(
            chunk_accounting
                .allocation_failed_capacity
                .load(Ordering::SeqCst),
            4
        );

        let trailer_charge =
            TRAILER_ALLOCATION_ACCOUNTING_BYTES + TRAILER_FIELD_ACCOUNTING_BYTES + 3;
        let (trailer_budget, trailer_accounting) = exact_body_budget(
            u64::try_from(trailer_charge).unwrap(),
            trailer_charge,
            BodyRetention::Replayable,
        );
        let mut trailers = trailer_budget.begin_trailer_copy(1, 3).unwrap();
        trailer_budget.fail_next_body_allocation();
        assert_eq!(
            trailers.start_field("x", 2),
            Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::Unavailable
            ))
        );
        assert_eq!(trailer_budget.used_bytes(), 0);
        assert_eq!(trailer_accounting.live.load(Ordering::SeqCst), 0);
        assert_eq!(
            trailer_accounting
                .live_at_allocation_failure
                .load(Ordering::SeqCst),
            0
        );
        assert_eq!(
            trailer_accounting
                .allocation_failed_capacity
                .load(Ordering::SeqCst),
            3
        );
    }

    #[test]
    fn trailer_copy_charges_exact_growth_and_releases_the_complete_allocation() {
        let charged = TRAILER_ALLOCATION_ACCOUNTING_BYTES + TRAILER_FIELD_ACCOUNTING_BYTES + 3;
        let (budget, accounting) = exact_body_budget(
            u64::try_from(charged).unwrap(),
            charged,
            BodyRetention::Replayable,
        );
        let mut copy = budget.begin_trailer_copy(1, 3).unwrap();
        assert_eq!(
            accounting.live.load(Ordering::SeqCst),
            TRAILER_ALLOCATION_ACCOUNTING_BYTES
        );
        copy.start_field("x", 2).unwrap();
        copy.push_value_fragment(b"ok").unwrap();
        copy.finish_field().unwrap();
        let trailers = loop {
            match copy.poll_finish(&mut Context::from_waker(std::task::Waker::noop())) {
                Poll::Pending => {}
                Poll::Ready(result) => break result.unwrap(),
            }
        };
        assert_eq!(accounting.live.load(Ordering::SeqCst), charged);
        assert_eq!(accounting.peak.load(Ordering::SeqCst), charged);
        drop(trailers);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
        assert_eq!(accounting.released.load(Ordering::SeqCst), charged);
    }

    #[test]
    fn failed_external_charge_does_not_publish_local_usage() {
        let charged = BODY_CHUNK_ACCOUNTING_BYTES + 1;
        let (budget, accounting) = exact_body_budget(
            u64::try_from(charged).unwrap(),
            charged - 1,
            BodyRetention::Replayable,
        );
        assert_eq!(
            budget.copy_chunk(b"x"),
            Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::QuotaSubjectCapacityExceeded
            ))
        );
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
        assert_eq!(accounting.released.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn local_release_underflow_saturates_and_reconciles_without_panic() {
        let (budget, accounting) = exact_body_budget(64, 64, BodyRetention::Replayable);
        budget.try_adjust(0, 2).unwrap();
        assert_eq!(budget.try_adjust(3, 0), Err(RuntimeError::InvalidInput));
        let state = budget
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.invariant_violations, 1);
        assert_eq!(state.used_bytes, 0);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
        assert_eq!(accounting.released.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn single_pass_releases_each_published_chunk_without_losing_observation() {
        let charged = BODY_CHUNK_ACCOUNTING_BYTES + 4;
        let (budget, accounting) = exact_body_budget(
            u64::try_from(charged).unwrap(),
            charged,
            BodyRetention::SinglePass,
        );
        let mut body = RuntimeBody::from_chunks(
            vec![b"abcd".to_vec(), b"efgh".to_vec()],
            BodyBounds::new(8, 8, 4, 0, 0, 100).unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            budget,
            1_000,
        )
        .unwrap();
        assert_eq!(body.retention(), BodyRetention::SinglePass);

        for expected in [b"abcd".as_slice(), b"efgh".as_slice()] {
            let chunk = match poll_body(&mut body) {
                Poll::Ready(Ok(Some(chunk))) => chunk,
                other => panic!("unexpected single-pass poll: {other:?}"),
            };
            assert_eq!(chunk.as_bytes(), expected);
            assert_eq!(accounting.live.load(Ordering::SeqCst), charged);
            drop(chunk);
            assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
        }
        assert_eq!(poll_body(&mut body), Poll::Ready(Ok(None)));
        let mut context = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            body.poll_trailers(&mut context),
            Poll::Ready(Ok(None))
        ));
        assert_eq!(body.observed_chunks, [] as [BodyChunk; 0]);
        assert_eq!(body.next_replay_chunk(), Err(RuntimeError::InvalidInput));
        assert_eq!(
            body.observation().unwrap(),
            BodyObservation::complete_fragments([b"abcd".as_slice(), b"efgh".as_slice()])
        );
        assert_eq!(accounting.peak.load(Ordering::SeqCst), charged);
    }

    #[test]
    fn single_pass_streams_beyond_replayable_chunk_count_ceiling() {
        let chunk_count = MAX_RUNTIME_BODY_CHUNKS + 1;
        let charged = BODY_CHUNK_ACCOUNTING_BYTES + 1;
        let (budget, accounting) = exact_body_budget(
            u64::try_from(charged).unwrap(),
            charged,
            BodyRetention::SinglePass,
        );
        let mut body = RuntimeBody::from_chunks(
            vec![vec![b'x']; chunk_count],
            BodyBounds::new(
                u64::try_from(chunk_count).unwrap(),
                u64::try_from(chunk_count).unwrap(),
                1,
                0,
                0,
                100,
            )
            .unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            budget,
            1_000,
        )
        .unwrap();

        for _ in 0..chunk_count {
            let chunk = match poll_body(&mut body) {
                Poll::Ready(Ok(Some(chunk))) => chunk,
                other => panic!("unexpected single-pass poll: {other:?}"),
            };
            drop(chunk);
        }
        assert_eq!(poll_body(&mut body), Poll::Ready(Ok(None)));
        assert_eq!(body.observed_chunks, [] as [BodyChunk; 0]);
        assert_eq!(accounting.peak.load(Ordering::SeqCst), charged);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn replayable_body_retains_source_charge_until_body_drop() {
        let charged = BODY_CHUNK_ACCOUNTING_BYTES + 4;
        let (budget, accounting) = exact_body_budget(
            u64::try_from(charged * 2).unwrap(),
            charged * 2,
            BodyRetention::Replayable,
        );
        let mut body = RuntimeBody::from_chunks(
            vec![b"abcd".to_vec(), b"efgh".to_vec()],
            BodyBounds::new(8, 8, 4, 0, 0, 100).unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            budget,
            1_000,
        )
        .unwrap();

        drop(match poll_body(&mut body) {
            Poll::Ready(Ok(Some(chunk))) => chunk,
            other => panic!("unexpected replayable poll: {other:?}"),
        });
        assert_eq!(accounting.live.load(Ordering::SeqCst), charged);
        drop(match poll_body(&mut body) {
            Poll::Ready(Ok(Some(chunk))) => chunk,
            other => panic!("unexpected replayable poll: {other:?}"),
        });
        assert_eq!(accounting.live.load(Ordering::SeqCst), charged * 2);
        drop(body);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
        assert_eq!(accounting.released.load(Ordering::SeqCst), charged * 2);
    }

    #[test]
    fn single_pass_request_cannot_transition_to_replay_or_replacement() {
        let charged = BODY_CHUNK_ACCOUNTING_BYTES + 4;
        let (budget, _accounting) = exact_body_budget(
            u64::try_from(charged).unwrap(),
            charged,
            BodyRetention::SinglePass,
        );
        let mut request = request_with_chunks(
            Arc::new(FakeClock::new(1, 10)),
            budget,
            vec![b"body".to_vec()],
            BodyBounds::new(4, 4, 4, 0, 0, 100).unwrap(),
        );
        complete_request(&mut request);

        assert_eq!(
            request.replace_body(b"next"),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(
            request.body.next_replay_chunk(),
            Err(RuntimeError::InvalidInput)
        );
    }

    #[test]
    fn body_budget_projects_zero_one_multiple_and_overflowing_allocations() {
        let accounting = u64::try_from(BODY_CHUNK_ACCOUNTING_BYTES).unwrap();
        assert_eq!(BodyBudget::required_storage_bytes(0, 0), Ok(0));
        assert_eq!(BodyBudget::required_storage_bytes(7, 1), Ok(7 + accounting));
        assert_eq!(
            BodyBudget::required_storage_bytes(7, 3),
            Ok(7 + 3 * accounting)
        );
        assert_eq!(
            BodyBudget::required_storage_bytes(u64::MAX, 1),
            Err(RuntimeError::LimitExceeded)
        );
        assert_eq!(
            BodyBudget::required_storage_bytes(0, u64::MAX),
            Err(RuntimeError::LimitExceeded)
        );
    }

    #[test]
    fn single_pass_projection_uses_one_chunk_or_mutually_exclusive_trailers() {
        let chunk = BodyBudget::required_storage_bytes(65_536, 1).unwrap();
        assert_eq!(
            BodyBudget::maximum_single_pass_live_storage_bytes(65_536, 0, 0),
            Ok(chunk)
        );

        let trailer_count = 4;
        let trailer_bytes = 65_536;
        let trailers = trailer_bytes * 2
            + trailer_count * u64::try_from(TRAILER_FIELD_ACCOUNTING_BYTES).unwrap()
            + u64::try_from(TRAILER_ALLOCATION_ACCOUNTING_BYTES).unwrap()
            + u64::try_from(TRAILER_TRANSPORT_CHARGE_ACCOUNTING_BYTES).unwrap();
        assert_eq!(
            BodyBudget::maximum_single_pass_live_storage_bytes(
                65_536,
                trailer_count,
                trailer_bytes,
            ),
            Ok(chunk.max(trailers))
        );
        assert_eq!(
            BodyBudget::maximum_single_pass_live_storage_bytes(65_536, 1, 0),
            Err(RuntimeError::InvalidInput)
        );
    }

    #[test]
    fn contiguous_and_fragmented_replacement_have_equal_capacity_cost() {
        let required = BodyBudget::required_storage_bytes(6, 1).unwrap();
        let contiguous_budget = test_body_budget(required).unwrap();
        let fragmented_budget = test_body_budget(required).unwrap();
        let mut contiguous = request_with_chunks(
            Arc::new(FakeClock::new(1, 10)),
            contiguous_budget.clone(),
            Vec::new(),
            BodyBounds::new(8, 8, 4, 0, 0, 100).unwrap(),
        );
        let mut fragmented = request_with_chunks(
            Arc::new(FakeClock::new(1, 10)),
            fragmented_budget.clone(),
            Vec::new(),
            BodyBounds::new(8, 8, 4, 0, 0, 100).unwrap(),
        );
        complete_request(&mut contiguous);
        complete_request(&mut fragmented);

        contiguous.replace_body(b"abcdef").unwrap();
        let fragments: [&[u8]; 4] = [b"a", b"bc", b"", b"def"];
        fragmented.replace_body_fragments(6, fragments).unwrap();

        assert_eq!(
            u64::try_from(contiguous_budget.used_bytes()).unwrap(),
            required
        );
        assert_eq!(
            contiguous_budget.used_bytes(),
            fragmented_budget.used_bytes()
        );
        assert_eq!(
            contiguous.body.observed_chunks[0],
            fragmented.body.observed_chunks[0]
        );
    }

    #[test]
    fn replay_index_growth_is_amortized_for_minimal_chunks() {
        let chunk_count = 1_024usize;
        let per_chunk = BODY_CHUNK_ACCOUNTING_BYTES + 1;
        let capacity = u64::try_from(chunk_count.checked_mul(per_chunk).unwrap()).unwrap();
        let mut body = RuntimeBody::from_chunks(
            vec![vec![b'x']; chunk_count],
            BodyBounds::new(chunk_count as u64, chunk_count as u64, 1, 0, 0, 100).unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            test_body_budget(capacity).unwrap(),
            1_000,
        )
        .unwrap();

        for _ in 0..chunk_count {
            assert!(matches!(poll_body(&mut body), Poll::Ready(Ok(Some(_)))));
        }
        assert_eq!(poll_body(&mut body), Poll::Ready(Ok(None)));
        assert!(body.observed_chunk_reallocations <= 11);
        assert!(body.observed_chunks.capacity() <= 2 * body.observed_chunks.len());
    }

    #[test]
    fn provider_request_lineage_accepts_untouched_request() {
        let request = request(Arc::new(FakeClock::new(1, 10)));
        let lineage = request.begin_provider_invocation();
        let plan = standalone_plan(&request);

        assert!(prepare_standalone_exchange(lineage, plan, request).is_ok());
    }

    #[test]
    fn provider_request_lineage_accepts_sanctioned_header_revision() {
        let mut request = request(Arc::new(FakeClock::new(1, 10)));
        let admitted_revision = request.revision();
        let lineage = request.begin_provider_invocation();
        let batch = HeaderMutationBatch::new(vec![
            HeaderMutation::set(
                HeaderMutationCondition::Always,
                HeaderName::new("x-provider-result").unwrap(),
                vec![HeaderValue::new(b"accepted".to_vec()).unwrap()],
            )
            .unwrap(),
        ])
        .unwrap();

        request.apply_header_mutation_batches(&[batch]).unwrap();

        assert!(request.revision() > admitted_revision);
        let plan = standalone_plan(&request);
        assert!(prepare_standalone_exchange(lineage, plan, request).is_ok());
    }

    #[test]
    fn provider_request_lineage_accepts_sanctioned_body_revision() {
        let mut request = request(Arc::new(FakeClock::new(1, 10)));
        let admitted_revision = request.revision();
        let lineage = request.begin_provider_invocation();
        let mut context = Context::from_waker(std::task::Waker::noop());
        assert_eq!(request.poll_body_chunk(&mut context), Poll::Ready(Ok(None)));
        assert!(matches!(
            request.poll_trailers(&mut context),
            Poll::Ready(Ok(None))
        ));

        request.replace_body(b"provider body").unwrap();

        assert!(request.revision() > admitted_revision);
        let plan = standalone_plan(&request);
        assert!(prepare_standalone_exchange(lineage, plan, request).is_ok());
    }

    #[test]
    fn provider_request_lineage_rejects_self_consistent_foreign_exchange() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let admitted = request(clock.clone());
        let returned = request(clock);
        assert_eq!(admitted.facts(), returned.facts());
        assert_eq!(admitted.binding(), returned.binding());
        let lineage = admitted.begin_provider_invocation();
        let foreign_plan = standalone_plan(&returned);

        assert!(matches!(
            prepare_standalone_exchange(lineage, foreign_plan, returned),
            Err(RuntimeError::BindingMismatch)
        ));
    }

    #[test]
    fn provider_request_lineage_rejects_revision_rollback() {
        let mut request = request(Arc::new(FakeClock::new(1, 10)));
        request.revision = 2;
        let lineage = request.begin_provider_invocation();
        request.revision = 1;
        let plan = standalone_plan(&request);

        assert!(matches!(
            prepare_standalone_exchange(lineage, plan, request),
            Err(RuntimeError::BindingMismatch)
        ));
    }

    #[test]
    fn standalone_plan_rejects_request_swap_and_foreign_snapshot() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let first = request(clock.clone());
        let lineage = first.begin_provider_invocation();
        let second = request(clock);
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = forwarding_plan(identity.clone(), generation, first.binding().unwrap());
        let registries = SnapshotRegistries::empty(&identity);
        let lease = SnapshotLease::new(SnapshotLeaseInput {
            identity,
            generation,
            sensitive_headers: Vec::new(),
            registries,
            managed_network_policies: Vec::new(),
            tls_trust: vec![test_system_tls_trust(generation)],
            resource_limits: resource_limits(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap();
        let validated = StandaloneTrusted::validate(plan, &first, &lease).unwrap();
        assert_eq!(
            validated.validate_request(&second),
            Err(RuntimeError::BindingMismatch)
        );

        let foreign = SnapshotIdentity::new();
        let foreign_plan = forwarding_plan(foreign, generation, first.binding().unwrap());
        assert!(matches!(
            StandaloneTrusted::validate(foreign_plan, &first, &lease),
            Err(RuntimeError::ForeignSnapshot)
        ));
        let exchange = prepare_standalone_exchange(lineage, validated, first).unwrap();
        assert_eq!(
            exchange.stage_deadline_millis(ExecutionStage::Connect),
            Ok(101)
        );
    }

    #[test]
    fn plan_revalidation_rejects_cross_identity_and_generation_for_protocol_matrix() {
        let opaque = http_access_types::UpgradeProtocol::new("test-echo/1").unwrap();
        let cases = [
            (
                "connect",
                HttpVersion::Http11,
                "CONNECT",
                None,
                http_access_types::HttpProtocol::Http1,
                UpgradePolicy::Deny,
            ),
            (
                "http2",
                HttpVersion::Http2,
                "GET",
                None,
                http_access_types::HttpProtocol::Http2,
                UpgradePolicy::Deny,
            ),
            (
                "opaque_upgrade",
                HttpVersion::Http11,
                "GET",
                Some(UpgradeIntent::Other(opaque.clone())),
                http_access_types::HttpProtocol::Http1,
                UpgradePolicy::Opaque(opaque),
            ),
            (
                "websocket",
                HttpVersion::Http11,
                "GET",
                Some(UpgradeIntent::WebSocket),
                http_access_types::HttpProtocol::Http1,
                UpgradePolicy::WebSocket,
            ),
        ];

        for (name, version, method, request_upgrade, origin_protocol, plan_upgrade) in cases {
            let mut request = protocol_matrix_request(
                version,
                method,
                request_upgrade,
                access_identity::authenticated_identity_context_fixture(),
            );
            let authenticated_binding = request.binding().unwrap();
            let snapshot = SnapshotIdentity::new();
            let generation = PolicyGeneration::new(1).unwrap();
            let plan = protocol_matrix_plan(
                snapshot.clone(),
                generation,
                authenticated_binding,
                origin_protocol,
                plan_upgrade,
            );
            let lease = empty_snapshot_lease(&snapshot, generation);
            let validated = StandaloneTrusted::validate(plan, &request, &lease).unwrap();
            assert!(validated.validate_request(&request).is_ok(), "{name}");

            request.identity = Arc::new(access_identity::IdentityContext::Anonymous);
            assert_ne!(request.binding().unwrap(), authenticated_binding, "{name}");
            for retry in 0..2 {
                assert_eq!(
                    validated.validate_request(&request),
                    Err(RuntimeError::BindingMismatch),
                    "{name} anonymous retry {retry}"
                );
            }

            request.identity = Arc::new(
                access_identity::authenticated_identity_context_generation_mutation_fixture(),
            );
            assert_ne!(request.binding().unwrap(), authenticated_binding, "{name}");
            for retry in 0..2 {
                assert_eq!(
                    validated.validate_request(&request),
                    Err(RuntimeError::BindingMismatch),
                    "{name} generation retry {retry}"
                );
            }
        }
    }

    #[test]
    fn standalone_validation_rejects_origin_substitution_before_network_io() {
        let request = request(Arc::new(FakeClock::new(1, 10)));
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let request_binding = request.binding().unwrap();
        let base = forwarding_plan(identity.clone(), generation, request_binding);
        let substituted_origin = canonical_url_for("other.test");
        let plan = ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity.clone(),
            request_binding,
            origin: substituted_origin.clone(),
            origin_protocol: base.origin_protocol(),
            route: base.route().clone(),
            origin_security: TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
                substituted_origin.authority().host().clone(),
                TlsTrust::SystemRoots,
            )),
            managed_network_policy: base.managed_network_policy().cloned(),
            timeouts: base.timeouts(),
            request_body: base.request_body(),
            response: base.response(),
            request_mutation_batches: base.request_mutation_batches().to_vec(),
            response_mutation_batches: base.response_mutation_batches().to_vec(),
            redaction: base.redaction().cloned(),
            capture: base.capture().cloned(),
            upgrade: base.upgrade().clone(),
            provenance: base.provenance().clone(),
            credential_mutations: base.credential_mutations().to_vec(),
        })
        .unwrap();
        let lease = empty_snapshot_lease(&identity, generation);

        assert!(matches!(
            StandaloneTrusted::validate(plan, &request, &lease),
            Err(RuntimeError::BindingMismatch)
        ));
    }

    #[test]
    fn standalone_plan_arc_accessors_retain_exact_allocation() {
        let request = request(Arc::new(FakeClock::new(1, 10)));
        let lineage = request.begin_provider_invocation();
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = forwarding_plan(identity.clone(), generation, request.binding().unwrap());
        let lease = empty_snapshot_lease(&identity, generation);
        let validated = StandaloneTrusted::validate(plan, &request, &lease).unwrap();
        let validated_plan = validated.forwarding_plan_arc();

        assert!(std::ptr::eq(
            validated.forwarding_plan(),
            Arc::as_ref(&validated_plan),
        ));

        let exchange = prepare_standalone_exchange(lineage, validated, request).unwrap();
        let exchange_plan = exchange.plan_arc();

        assert!(Arc::ptr_eq(&validated_plan, &exchange_plan));
        assert!(std::ptr::eq(exchange.plan(), Arc::as_ref(&exchange_plan)));
    }

    #[test]
    fn standalone_plan_retains_exact_snapshot_state() {
        let request = request(Arc::new(FakeClock::new(1, 10)));
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = forwarding_plan(identity.clone(), generation, request.binding().unwrap());
        let lease = empty_snapshot_lease(&identity, generation);
        let retained_state = Arc::downgrade(&lease.0);
        let validated = StandaloneTrusted::validate(plan, &request, &lease).unwrap();

        drop(lease);
        assert!(retained_state.upgrade().is_some());
        assert!(validated.validate_request(&request).is_ok());
        drop(validated);
        assert!(retained_state.upgrade().is_none());
    }

    #[test]
    fn standalone_validation_rejects_expiry_before_binding_work() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let mut request = request(clock.clone());
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = forwarding_plan(identity.clone(), generation, request.binding().unwrap());
        let lease = empty_snapshot_lease(&identity, generation);
        request.body.progress = BodyProgress::Failed;
        clock.set_monotonic(request.absolute_deadline_millis());

        assert!(matches!(
            StandaloneTrusted::validate(plan, &request, &lease),
            Err(RuntimeError::DeadlineExceeded)
        ));
    }

    #[test]
    fn standalone_plan_rejects_weaker_runtime_body_and_trailer_bounds() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let mut runtime_request = request(clock);
        runtime_request.body.bounds = BodyBounds::new(1_024, 2_048, 512, 0, 0, 100).unwrap();
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = forwarding_plan(
            identity.clone(),
            generation,
            runtime_request.binding().unwrap(),
        );
        let lease = SnapshotLease::new(SnapshotLeaseInput {
            identity,
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(plan.snapshot_identity()),
            managed_network_policies: Vec::new(),
            tls_trust: vec![test_system_tls_trust(generation)],
            resource_limits: resource_limits(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap();
        assert!(matches!(
            StandaloneTrusted::validate(plan, &runtime_request, &lease),
            Err(RuntimeError::BindingMismatch)
        ));
    }

    fn trailer_capable_plan(
        identity: SnapshotIdentity,
        generation: PolicyGeneration,
        request_binding: RequestBinding,
        origin_protocol: http_access_types::HttpProtocol,
        representation: BodyRepresentation,
    ) -> ForwardingPlan {
        let base = forwarding_plan_with_representation(
            identity.clone(),
            generation,
            request_binding,
            representation,
        );
        let limits = BodyLimits::new(1024, 1024, 1, 1, 512, 1, 32).unwrap();
        ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity,
            request_binding,
            origin: base.origin().clone(),
            origin_protocol,
            route: base.route().clone(),
            origin_security: base.origin_security().clone(),
            managed_network_policy: None,
            timeouts: base.timeouts(),
            request_body: RequestBodyPolicy::new(representation, limits, TrailerPolicy::Allow)
                .unwrap(),
            response: base.response(),
            request_mutation_batches: Vec::new(),
            response_mutation_batches: Vec::new(),
            redaction: None,
            capture: None,
            upgrade: UpgradePolicy::Deny,
            provenance: base.provenance().clone(),
            credential_mutations: Vec::new(),
        })
        .unwrap()
    }

    /// A complete replayable HTTP/1.1 chunked request whose admitted trailer
    /// set is retained, then replaced with a canonical-identity entity.
    fn replaced_request_retaining_trailers() -> RuntimeRequest {
        let capacity = BodyBudget::required_replay_storage_bytes(0, 4, 1, 32, Some(16)).unwrap();
        let budget = test_body_budget(capacity).unwrap();
        let clock = Arc::new(FakeClock::new(1, 10));
        let mut request = request_with_chunks(
            clock,
            budget,
            Vec::new(),
            BodyBounds::new(8, 16, 4, 1, 32, 100).unwrap(),
        );
        request.body.source = Box::pin(TrailerSource {
            fields: Some(vec![HeaderField::new(
                HeaderName::new("x-checksum").unwrap(),
                HeaderValue::new(b"ok".to_vec()).unwrap(),
            )]),
        });
        let mut context = Context::from_waker(std::task::Waker::noop());
        assert_eq!(request.poll_body_chunk(&mut context), Poll::Ready(Ok(None)));
        assert!(matches!(
            request.poll_trailers(&mut context),
            Poll::Ready(Ok(Some(_)))
        ));
        request.replace_body(b"canonical-12").unwrap();
        assert!(request.retains_trailers());
        assert_eq!(request.facts().body().framing(), BodyFraming::Chunked);
        request
    }

    struct RecordingUnitFence(Arc<Mutex<Vec<PublicationFenceOutcome>>>);

    impl PublicationFence for RecordingUnitFence {
        fn publication_outcome(self: Box<Self>, outcome: PublicationFenceOutcome) {
            self.0.lock().unwrap().push(outcome);
        }
    }

    fn recorded_unit_effects() -> (
        unit_processing::HttpUnitEffects,
        Arc<Mutex<Vec<PublicationFenceOutcome>>>,
    ) {
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let effects = unit_processing::HttpUnitEffects {
            outputs_suppressed: false,
            original_selected: false,
            original: None,
            fence: Some(publication_fence::SharedPublicationFence::new(Box::new(
                RecordingUnitFence(Arc::clone(&outcomes)),
            ))),
            outputs: HttpUnitStagedOutputs::new(),
            output_grants: Vec::new(),
        };
        (effects, outcomes)
    }

    #[test]
    fn rebind_after_unit_rejects_retained_trailers_for_http1_origin_before_the_fence() {
        // The pre-unit plan validates while the trailer set is still unknown;
        // once the complete unit retains trailers, an HTTP/1 origin (which
        // exposes no request trailers) is rejected at rebind, so the fence
        // reports `NotPublished` rather than a post-fence transfer failure.
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let lease = empty_snapshot_lease(&identity, generation);
        let capacity = BodyBudget::required_replay_storage_bytes(0, 4, 1, 32, Some(16)).unwrap();
        let pre_unit = request_with_chunks(
            Arc::new(FakeClock::new(1, 10)),
            test_body_budget(capacity).unwrap(),
            Vec::new(),
            BodyBounds::new(8, 16, 4, 1, 32, 100).unwrap(),
        );
        let prior = StandaloneTrusted::validate(
            trailer_capable_plan(
                identity.clone(),
                generation,
                pre_unit.binding().unwrap(),
                http_access_types::HttpProtocol::Http1,
                BodyRepresentation::PreservedContentCoded,
            ),
            &pre_unit,
            &lease,
        )
        .unwrap();
        drop(pre_unit);
        let request = replaced_request_retaining_trailers();
        let (effects, outcomes) = recorded_unit_effects();
        assert!(matches!(
            rebind_standalone_exchange_after_http_unit(&prior, request, effects),
            Err(RuntimeError::BindingMismatch)
        ));
        assert_eq!(
            *outcomes.lock().unwrap(),
            [PublicationFenceOutcome::NotPublished]
        );

        // The same plan validated directly against the complete unit is
        // rejected for the same reason.
        let request = replaced_request_retaining_trailers();
        assert!(matches!(
            StandaloneTrusted::validate(
                trailer_capable_plan(
                    identity.clone(),
                    generation,
                    request.binding().unwrap(),
                    http_access_types::HttpProtocol::Http1,
                    BodyRepresentation::CanonicalIdentity,
                ),
                &request,
                &lease,
            ),
            Err(RuntimeError::BindingMismatch)
        ));
    }

    #[test]
    fn rebind_after_unit_keeps_retained_trailers_for_http2_origin() {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let lease = empty_snapshot_lease(&identity, generation);
        let capacity = BodyBudget::required_replay_storage_bytes(0, 4, 1, 32, Some(16)).unwrap();
        let pre_unit = request_with_chunks(
            Arc::new(FakeClock::new(1, 10)),
            test_body_budget(capacity).unwrap(),
            Vec::new(),
            BodyBounds::new(8, 16, 4, 1, 32, 100).unwrap(),
        );
        let prior = StandaloneTrusted::validate(
            trailer_capable_plan(
                identity,
                generation,
                pre_unit.binding().unwrap(),
                http_access_types::HttpProtocol::Http2,
                BodyRepresentation::PreservedContentCoded,
            ),
            &pre_unit,
            &lease,
        )
        .unwrap();
        drop(pre_unit);
        let request = replaced_request_retaining_trailers();
        let (effects, outcomes) = recorded_unit_effects();
        let exchange = rebind_standalone_exchange_after_http_unit(&prior, request, effects)
            .expect("HTTP/2 origins carry request trailers");
        assert_eq!(
            exchange.plan().request_body().representation(),
            BodyRepresentation::CanonicalIdentity
        );
        assert_eq!(
            exchange.plan().request_body().trailer_policy(),
            TrailerPolicy::Allow
        );
        assert_eq!(exchange.facts().body().framing(), BodyFraming::Chunked);
        assert!(exchange.request.retains_trailers());
        assert!(
            outcomes.lock().unwrap().is_empty(),
            "the fence is still pending"
        );
        drop(exchange);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [PublicationFenceOutcome::NotPublished]
        );
    }

    #[test]
    fn rebind_rejects_staged_outputs_before_a_weaker_transport_can_forward() {
        let mut request = request(Arc::new(FakeClock::new(1, 10)));
        let http_authority = CanonicalAuthority::new(
            HttpScheme::Http,
            CanonicalHost::new("example.test").unwrap(),
            80,
        )
        .unwrap();
        let http_origin = CanonicalUrl::new(HttpScheme::Http, http_authority, "/", None).unwrap();
        request.facts = InterceptedRequestFacts::new(
            IngressMode::ExplicitHttp,
            request.facts().version(),
            request.facts().method().clone(),
            http_origin.clone(),
            request.facts().headers().to_vec(),
            request.facts().body(),
            None,
        )
        .unwrap();
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let limits = BodyLimits::new(1024, 1024, 1, 1, 512, 0, 0).unwrap();
        let cleartext = ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity.clone(),
            request_binding: request.binding().unwrap(),
            origin: http_origin,
            origin_protocol: http_access_types::HttpProtocol::Http1,
            route: Route::direct_origin(),
            origin_security: TransportSecurity::Cleartext,
            managed_network_policy: None,
            timeouts: StageTimeouts::new(100, 100, 100, 100).unwrap(),
            request_body: RequestBodyPolicy::new(
                BodyRepresentation::PreservedContentCoded,
                limits,
                TrailerPolicy::Deny,
            )
            .unwrap(),
            response: ResponsePolicy::new(limits, 100, RedirectPolicy::ReturnToCaller).unwrap(),
            request_mutation_batches: Vec::new(),
            response_mutation_batches: Vec::new(),
            redaction: None,
            capture: None,
            upgrade: UpgradePolicy::Deny,
            provenance: provenance(generation),
            credential_mutations: Vec::new(),
        })
        .unwrap();
        let lease = empty_snapshot_lease(&identity, generation);
        let prior = StandaloneTrusted::validate(cleartext, &request, &lease).unwrap();
        let output_slot =
            CredentialRef::new(identity, StableId::new("processor-output").unwrap(), 1).unwrap();
        let mut outputs = HttpUnitStagedOutputs::new();
        outputs
            .stage(
                output_slot.clone(),
                zeroize::Zeroizing::new(b"secret".to_vec()),
            )
            .unwrap();
        let effects = unit_processing::HttpUnitEffects {
            outputs_suppressed: false,
            original_selected: false,
            original: None,
            fence: None,
            outputs,
            output_grants: vec![HttpUnitOutputGrant::new(
                output_slot,
                64,
                CredentialTransportRequirement::TlsRequired,
            )],
        };

        assert!(matches!(
            rebind_standalone_exchange_after_http_unit(&prior, request, effects),
            Err(RuntimeError::BindingMismatch)
        ));
    }

    #[test]
    fn discarding_selected_credentials_preserves_independent_plan_authority() {
        let request = request(Arc::new(FakeClock::new(1, 10)));
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let base = forwarding_plan(identity.clone(), generation, request.binding().unwrap());
        let processor = CredentialRef::new(
            identity.clone(),
            StableId::new("processor-output").unwrap(),
            1,
        )
        .unwrap();
        let independent = CredentialRef::new(
            identity.clone(),
            StableId::new("independent-token").unwrap(),
            1,
        )
        .unwrap();
        let mutation = |name, reference| {
            http_access_types::CredentialMutation::custom_header(
                HeaderName::new(name).unwrap(),
                reference,
                CredentialTransportRequirement::TlsRequired,
            )
            .unwrap()
        };
        let plan = ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity.clone(),
            request_binding: base.request_binding(),
            origin: base.origin().clone(),
            origin_protocol: base.origin_protocol(),
            route: base.route().clone(),
            origin_security: base.origin_security().clone(),
            managed_network_policy: base.managed_network_policy().cloned(),
            timeouts: base.timeouts(),
            request_body: base.request_body(),
            response: base.response(),
            request_mutation_batches: base.request_mutation_batches().to_vec(),
            response_mutation_batches: base.response_mutation_batches().to_vec(),
            redaction: base.redaction().cloned(),
            capture: base.capture().cloned(),
            upgrade: base.upgrade().clone(),
            provenance: base.provenance().clone(),
            credential_mutations: vec![
                mutation("x-processor", processor.clone()),
                mutation("x-independent", independent.clone()),
            ],
        })
        .unwrap();
        let lease = SnapshotLease::new(SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::new(
                &identity,
                &[processor.clone(), independent.clone()],
                &[],
                &[],
            )
            .unwrap(),
            managed_network_policies: Vec::new(),
            tls_trust: vec![test_system_tls_trust(generation)],
            resource_limits: resource_limits(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap();
        let prior = StandaloneTrusted::validate(plan, &request, &lease).unwrap();
        let mut exchange = rebind_standalone_exchange_after_http_unit(
            &prior,
            request,
            unit_processing::HttpUnitEffects {
                fence: None,
                outputs: HttpUnitStagedOutputs::new(),
                output_grants: Vec::new(),
                outputs_suppressed: true,
                original_selected: true,
                original: None,
            },
        )
        .unwrap();
        let before = exchange.plan().binding();
        assert!(
            exchange
                .discard_credential_mutations(&[processor.clone(), processor.clone()])
                .is_err()
        );
        assert_eq!(exchange.plan().binding(), before);
        exchange
            .discard_credential_mutations(std::slice::from_ref(&processor))
            .unwrap();
        assert_ne!(exchange.plan().binding(), before);
        assert_eq!(exchange.plan().credential_mutations().len(), 1);
        assert_eq!(
            exchange.plan().credential_mutations()[0].credential(),
            &independent
        );
        assert_eq!(exchange.plan().origin(), base.origin());
        assert_eq!(exchange.plan().route(), base.route());
        assert_eq!(exchange.plan().request_binding(), base.request_binding());
        assert!(exchange.discard_credential_mutations(&[processor]).is_err());
        assert!(exchange.processing_outputs_suppressed());
    }

    #[test]
    fn staged_outputs_must_be_consumed_before_forwarding_ownership_transfers() {
        let request = request(Arc::new(FakeClock::new(1, 10)));
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = forwarding_plan(identity.clone(), generation, request.binding().unwrap());
        let lease = empty_snapshot_lease(&identity, generation);
        let prior = StandaloneTrusted::validate(plan, &request, &lease).unwrap();
        let output_slot =
            CredentialRef::new(identity, StableId::new("processor-output").unwrap(), 1).unwrap();
        let mut outputs = HttpUnitStagedOutputs::new();
        outputs
            .stage(
                output_slot.clone(),
                zeroize::Zeroizing::new(b"secret".to_vec()),
            )
            .unwrap();
        let effects = unit_processing::HttpUnitEffects {
            outputs_suppressed: false,
            original_selected: false,
            original: None,
            fence: None,
            outputs,
            output_grants: vec![HttpUnitOutputGrant::new(
                output_slot,
                64,
                CredentialTransportRequirement::TlsRequired,
            )],
        };
        let mut exchange =
            rebind_standalone_exchange_after_http_unit(&prior, request, effects).unwrap();

        assert!(exchange.has_unconsumed_staged_outputs());
        assert_eq!(exchange.take_staged_outputs().unwrap().unwrap().len(), 1);
        assert!(!exchange.has_unconsumed_staged_outputs());
    }

    #[test]
    fn standalone_plan_rejects_declared_trailers_under_deny_policy() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let facts = InterceptedRequestFacts::new(
            IngressMode::ExplicitHttps,
            HttpVersion::Http11,
            HttpMethod::new("POST").unwrap(),
            canonical_url(),
            vec![HeaderField::new(
                HeaderName::new("trailer").unwrap(),
                HeaderValue::new(b"x-checksum".to_vec()).unwrap(),
            )],
            BodyMetadata::new(BodyFraming::Chunked),
            None,
        )
        .unwrap();
        let header_facts = policy_headers(&facts);
        let body = RuntimeBody::from_chunks(
            Vec::new(),
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            clock,
            body_budget(),
            100,
        )
        .unwrap();
        let request = RuntimeRequest::new(
            facts,
            "127.0.0.1".parse().unwrap(),
            header_facts,
            BodyRepresentation::PreservedContentCoded,
            body,
            100,
            Arc::new(access_identity::IdentityContext::Disabled),
            None,
            crate::HttpIdentityProvenance::default(),
        )
        .unwrap();
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = forwarding_plan(identity.clone(), generation, request.binding().unwrap());
        let lease = empty_snapshot_lease(&identity, generation);
        assert!(matches!(
            StandaloneTrusted::validate(plan, &request, &lease),
            Err(RuntimeError::BindingMismatch)
        ));
    }

    #[test]
    fn standalone_exchange_rejects_progress_stale_generation_and_wrong_upgrade() {
        let clean = request(Arc::new(FakeClock::new(1, 10)));
        let body = RuntimeBody::from_chunks(
            vec![b"body".to_vec()],
            BodyBounds::new(8, 8, 4, 0, 0, 10).unwrap(),
            Arc::new(FakeClock::new(1, 10)),
            body_budget(),
            100,
        )
        .unwrap();
        let facts = facts();
        let header_facts = policy_headers(&facts);
        let mut runtime_request = RuntimeRequest::new(
            facts,
            "127.0.0.1".parse().unwrap(),
            header_facts,
            BodyRepresentation::PreservedContentCoded,
            body,
            100,
            Arc::new(access_identity::IdentityContext::Disabled),
            None,
            crate::HttpIdentityProvenance::default(),
        )
        .unwrap();
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let registries = SnapshotRegistries::empty(&identity);
        let lease = SnapshotLease::new(SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries,
            managed_network_policies: Vec::new(),
            tls_trust: vec![test_system_tls_trust(generation)],
            resource_limits: resource_limits(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap();
        let plan = forwarding_plan(
            identity.clone(),
            generation,
            runtime_request.binding().unwrap(),
        );
        let validated = StandaloneTrusted::validate(plan, &runtime_request, &lease).unwrap();
        let lineage = runtime_request.begin_provider_invocation();
        assert!(matches!(
            runtime_request.poll_body_chunk(&mut Context::from_waker(std::task::Waker::noop())),
            Poll::Ready(Ok(Some(_)))
        ));
        assert!(matches!(
            prepare_standalone_exchange(lineage, validated, runtime_request),
            Err(RuntimeError::BindingMismatch | RuntimeError::PartialBody)
        ));

        let stale = forwarding_plan(
            identity.clone(),
            PolicyGeneration::new(2).unwrap(),
            clean.binding().unwrap(),
        );
        assert!(matches!(
            StandaloneTrusted::validate(stale, &clean, &lease),
            Err(RuntimeError::BindingMismatch)
        ));

        let base = forwarding_plan(identity, generation, clean.binding().unwrap());
        let websocket = ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: base.snapshot_identity().clone(),
            request_binding: base.request_binding(),
            origin: base.origin().clone(),
            origin_protocol: base.origin_protocol(),
            route: base.route().clone(),
            origin_security: base.origin_security().clone(),
            managed_network_policy: base.managed_network_policy().cloned(),
            timeouts: base.timeouts(),
            request_body: base.request_body(),
            response: base.response(),
            request_mutation_batches: base.request_mutation_batches().to_vec(),
            response_mutation_batches: base.response_mutation_batches().to_vec(),
            redaction: base.redaction().cloned(),
            capture: base.capture().cloned(),
            upgrade: UpgradePolicy::WebSocket,
            provenance: base.provenance().clone(),
            credential_mutations: base.credential_mutations().to_vec(),
        })
        .unwrap();
        assert!(matches!(
            StandaloneTrusted::validate(websocket, &clean, &lease),
            Err(RuntimeError::BindingMismatch)
        ));
    }

    #[test]
    fn trusted_local_headers_share_response_limits_and_stay_private() {
        let field = |name: &str, value: &[u8]| {
            HeaderField::new(
                HeaderName::new(name).unwrap(),
                HeaderValue::new(value.to_vec()).unwrap(),
            )
        };
        let response = |count, bytes| {
            let clock = Arc::new(FakeClock::new(1, 10));
            let bounds = BodyBounds::new(16, 16, 8, 0, 0, 10).unwrap();
            let policy = request(clock.clone())
                .local_response_policy(bounds, count, bytes)
                .unwrap();
            let body =
                RuntimeBody::from_chunks(Vec::new(), bounds, clock, body_budget(), 11).unwrap();
            RuntimeResponse::new(403, vec![field("x-visible", b"safe")], body, policy).unwrap()
        };
        let trusted = vec![field("x-product-rejection", b"content_rejected")];
        let total = b"x-visible".len()
            + b"safe".len()
            + b"x-product-rejection".len()
            + b"content_rejected".len();
        let checked = response(2, total)
            .with_trusted_local_headers(trusted.clone())
            .unwrap();
        assert_eq!(checked.headers(), &[field("x-visible", b"safe")]);
        assert_eq!(checked.trusted_local_headers.as_ref().unwrap().0, trusted);
        assert!(
            response(1, total)
                .with_trusted_local_headers(trusted.clone())
                .is_err()
        );
        assert!(
            response(2, total - 1)
                .with_trusted_local_headers(trusted)
                .is_err()
        );
        assert!(checked.with_trusted_local_headers(Vec::new()).is_err());
    }

    #[test]
    fn trusted_local_headers_reject_ambiguous_or_transport_owned_fields() {
        let field = |name: &str, value: Vec<u8>| {
            HeaderField::new(
                HeaderName::new(name).unwrap(),
                HeaderValue::new(value).unwrap(),
            )
        };
        let attach = |headers| {
            let clock = Arc::new(FakeClock::new(1, 10));
            let bounds = BodyBounds::new(16, 16, 8, 0, 0, 10).unwrap();
            let policy = request(clock.clone())
                .local_response_policy(bounds, 16, MAX_LOCAL_RESPONSE_HEADER_BYTES)
                .unwrap();
            let body =
                RuntimeBody::from_chunks(Vec::new(), bounds, clock, body_budget(), 11).unwrap();
            RuntimeResponse::new(403, Vec::new(), body, policy)
                .unwrap()
                .with_trusted_local_headers(headers)
        };
        for names in [vec!["x-b", "x-a"], vec!["x-a", "x-a"]] {
            assert!(
                attach(
                    names
                        .into_iter()
                        .map(|name| field(name, b"value".to_vec()))
                        .collect()
                )
                .is_err()
            );
        }
        for name in [
            "connection",
            "proxy-authenticate",
            "proxy-authorization",
            "proxy-connection",
            "keep-alive",
            "transfer-encoding",
            "te",
            "trailer",
            "upgrade",
            "host",
            "content-length",
            "content-encoding",
        ] {
            assert!(
                attach(vec![field(name, b"value".to_vec())]).is_err(),
                "{name}"
            );
        }
        assert!(
            attach(vec![field(
                "x-product-rejection",
                vec![b'x'; MAX_LOCAL_RESPONSE_HEADER_VALUE_BYTES + 1]
            )])
            .is_err()
        );
        assert!(
            attach(vec![
                field("x-a", b"first".to_vec()),
                field("x-b", b"second".to_vec())
            ])
            .is_ok()
        );
    }

    #[test]
    fn local_response_policy_binds_header_limits_and_bounded_delivery() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let runtime_request = request(clock.clone());
        let bounds = BodyBounds::new(16, 16, 8, 0, 0, 10).unwrap();
        let policy = runtime_request
            .local_response_policy(bounds, 2, 16)
            .unwrap();
        let body = RuntimeBody::from_chunks(
            Vec::new(),
            bounds,
            clock.clone(),
            body_budget(),
            clock.monotonic_millis() + policy.max_delivery_millis(),
        )
        .unwrap();
        let oversized = vec![HeaderField::new(
            HeaderName::new("x-test").unwrap(),
            HeaderValue::new(vec![b'a'; 16]).unwrap(),
        )];
        assert!(matches!(
            RuntimeResponse::new(200, oversized, body, policy),
            Err(RuntimeError::InvalidInput)
        ));

        let policy = runtime_request
            .local_response_policy(bounds, 2, 16)
            .unwrap();
        let excessive_delivery_deadline = RuntimeBody::from_chunks(
            Vec::new(),
            bounds,
            clock.clone(),
            body_budget(),
            clock.monotonic_millis() + policy.max_delivery_millis() + 1,
        )
        .unwrap();
        assert!(matches!(
            RuntimeResponse::new(200, Vec::new(), excessive_delivery_deadline, policy),
            Err(RuntimeError::InvalidInput)
        ));

        let policy = runtime_request
            .local_response_policy(bounds, 2, 16)
            .unwrap();
        clock.set_monotonic(runtime_request.absolute_deadline_millis());
        let post_request_body = RuntimeBody::from_chunks(
            Vec::new(),
            bounds,
            clock.clone(),
            body_budget(),
            clock.monotonic_millis() + policy.max_delivery_millis(),
        )
        .unwrap();
        assert!(RuntimeResponse::new(504, Vec::new(), post_request_body, policy).is_ok());
    }

    #[test]
    fn managed_validation_requires_exact_retained_template() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let request = request(clock);
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let base = forwarding_plan(identity.clone(), generation, request.binding().unwrap());
        let policy =
            ManagedNetworkPolicy::new(generation, Vec::new(), Vec::new(), Vec::new()).unwrap();
        let policy_reference = ManagedNetworkPolicyRef::new(
            identity.clone(),
            StableId::new("managed-network").unwrap(),
            1,
            policy.binding(),
        )
        .unwrap();
        let plan = ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity.clone(),
            request_binding: base.request_binding(),
            origin: base.origin().clone(),
            origin_protocol: base.origin_protocol(),
            route: base.route().clone(),
            origin_security: base.origin_security().clone(),
            managed_network_policy: Some(policy_reference.clone()),
            timeouts: base.timeouts(),
            request_body: base.request_body(),
            response: base.response(),
            request_mutation_batches: base.request_mutation_batches().to_vec(),
            response_mutation_batches: base.response_mutation_batches().to_vec(),
            redaction: base.redaction().cloned(),
            capture: base.capture().cloned(),
            upgrade: base.upgrade().clone(),
            provenance: base.provenance().clone(),
            credential_mutations: base.credential_mutations().to_vec(),
        })
        .unwrap();
        let plan_binding = plan.binding();
        let registries = SnapshotRegistries::empty(&identity);
        let lease = SnapshotLease::new(SnapshotLeaseInput {
            identity,
            generation,
            sensitive_headers: Vec::new(),
            registries,
            managed_network_policies: vec![
                ManagedNetworkPolicyRegistration::new(policy_reference, policy).unwrap(),
            ],
            tls_trust: vec![test_system_tls_trust(generation)],
            resource_limits: resource_limits(),
            templates: vec![ManagedPlanTemplate::new(
                StableId::new("template").unwrap(),
                plan,
            )],
            handles: Vec::new(),
        })
        .unwrap();
        let context = ManagedValidationContext::new(
            StableId::new("deployment").unwrap(),
            StableId::new("workload").unwrap(),
            StableId::new("enforcer").unwrap(),
            [7; 32],
            100,
        )
        .unwrap();
        let expiry = FakeExpiry { now: 100 };
        let accepted = ManagedWireDecision::decode_json(
            managed_wire_json("template", request.binding().unwrap(), plan_binding, 150).as_bytes(),
        )
        .unwrap();
        let ManagedDecision::Forward(validated) =
            HostEnforcer::validate(accepted, &request, &lease, &context, &expiry).unwrap()
        else {
            panic!("expected managed forward")
        };

        let unknown = ManagedWireDecision::decode_json(
            managed_wire_json("unknown", request.binding().unwrap(), plan_binding, 150).as_bytes(),
        )
        .unwrap();
        assert!(matches!(
            HostEnforcer::validate(unknown, &request, &lease, &context, &expiry),
            Err(RuntimeError::UnknownReference)
        ));

        let retained_state = Arc::downgrade(&lease.0);
        drop(lease);
        assert!(retained_state.upgrade().is_some());
        assert!(validated.validate_request(&request).is_ok());
        drop(validated);
        assert!(retained_state.upgrade().is_none());
    }

    #[test]
    fn standalone_rejects_managed_network_policy_capability() {
        let request = request(Arc::new(FakeClock::new(1, 10)));
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let (plan, _) = forwarding_plan_with_managed_network_policy(
            identity.clone(),
            generation,
            request.binding().unwrap(),
            Route::direct_origin(),
        );
        let lease = empty_snapshot_lease(&identity, generation);
        assert!(matches!(
            StandaloneTrusted::validate(plan, &request, &lease),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[test]
    fn host_enforcer_requires_registered_policy_and_direct_route() {
        let request = request(Arc::new(FakeClock::new(1, 10)));
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let context = ManagedValidationContext::new(
            StableId::new("deployment").unwrap(),
            StableId::new("workload").unwrap(),
            StableId::new("enforcer").unwrap(),
            [7; 32],
            100,
        )
        .unwrap();
        let expiry = FakeExpiry { now: 100 };

        let missing = forwarding_plan(identity.clone(), generation, request.binding().unwrap());
        let missing_binding = missing.binding();
        let missing_lease = SnapshotLease::new(SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(&identity),
            managed_network_policies: Vec::new(),
            tls_trust: vec![test_system_tls_trust(generation)],
            resource_limits: resource_limits(),
            templates: vec![ManagedPlanTemplate::new(
                StableId::new("missing").unwrap(),
                missing,
            )],
            handles: Vec::new(),
        })
        .unwrap();
        let missing_decision = ManagedWireDecision::decode_json(
            managed_wire_json("missing", request.binding().unwrap(), missing_binding, 150)
                .as_bytes(),
        )
        .unwrap();
        assert!(matches!(
            HostEnforcer::validate(
                missing_decision,
                &request,
                &missing_lease,
                &context,
                &expiry,
            ),
            Err(RuntimeError::ManagedProfileViolation)
        ));

        let (parent, reference) = forwarding_plan_with_managed_network_policy(
            identity.clone(),
            generation,
            request.binding().unwrap(),
            Route::GenericParent {
                target: CanonicalUrl::new(
                    HttpScheme::Https,
                    canonical_url().authority().clone(),
                    "/",
                    None,
                )
                .unwrap(),
                security: TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
                    CanonicalHost::new("parent.test").unwrap(),
                    TlsTrust::SystemRoots,
                )),
            },
        );
        let parent_binding = parent.binding();
        let parent_lease = SnapshotLease::new(SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(&identity),
            managed_network_policies: vec![
                ManagedNetworkPolicyRegistration::new(
                    reference,
                    ManagedNetworkPolicy::new(generation, Vec::new(), Vec::new(), Vec::new())
                        .unwrap(),
                )
                .unwrap(),
            ],
            tls_trust: vec![test_system_tls_trust(generation)],
            resource_limits: resource_limits(),
            templates: vec![ManagedPlanTemplate::new(
                StableId::new("parent").unwrap(),
                parent,
            )],
            handles: Vec::new(),
        })
        .unwrap();
        let parent_decision = ManagedWireDecision::decode_json(
            managed_wire_json("parent", request.binding().unwrap(), parent_binding, 150).as_bytes(),
        )
        .unwrap();
        assert!(matches!(
            HostEnforcer::validate(parent_decision, &request, &parent_lease, &context, &expiry,),
            Err(RuntimeError::ManagedProfileViolation)
        ));
    }

    #[test]
    fn host_enforcer_rejects_a_rule_selected_direct_endpoint() {
        let request = request(Arc::new(FakeClock::new(1, 10)));
        let endpoint = http_access_types::DirectConnectEndpoint::new(
            CanonicalHost::new("physical.test").unwrap(),
            std::num::NonZeroU16::new(8443).unwrap(),
        )
        .unwrap();
        let (endpoint_plan, _) = forwarding_plan_with_managed_network_policy(
            SnapshotIdentity::new(),
            PolicyGeneration::new(1).unwrap(),
            request.binding().unwrap(),
            Route::direct_endpoint(http_access_types::NamedDirectConnectEndpoint::new(
                http_access_types::DirectEndpointId::new("physical-test").unwrap(),
                endpoint,
                http_access_types::DirectEndpointTransport::Https,
                None,
            )),
        );
        assert_eq!(
            validate_managed_profile(&endpoint_plan),
            Err(RuntimeError::ManagedProfileViolation)
        );
    }

    #[test]
    fn snapshot_rejects_foreign_generation_swapped_and_duplicate_managed_policies() {
        let identity = SnapshotIdentity::new();
        let foreign = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let policy =
            || ManagedNetworkPolicy::new(generation, Vec::new(), Vec::new(), Vec::new()).unwrap();
        let foreign_policy = policy();
        let foreign_reference = ManagedNetworkPolicyRef::new(
            foreign,
            StableId::new("managed-network").unwrap(),
            1,
            foreign_policy.binding(),
        )
        .unwrap();
        assert!(matches!(
            SnapshotLease::new(SnapshotLeaseInput {
                identity: identity.clone(),
                generation,
                sensitive_headers: Vec::new(),
                registries: SnapshotRegistries::empty(&identity),
                managed_network_policies: vec![
                    ManagedNetworkPolicyRegistration::new(foreign_reference, foreign_policy,)
                        .unwrap()
                ],
                tls_trust: vec![test_system_tls_trust(generation)],
                resource_limits: resource_limits(),
                templates: Vec::new(),
                handles: Vec::new(),
            }),
            Err(RuntimeError::ForeignSnapshot)
        ));

        let correct_policy = policy();
        let reference = ManagedNetworkPolicyRef::new(
            identity.clone(),
            StableId::new("managed-network").unwrap(),
            1,
            correct_policy.binding(),
        )
        .unwrap();
        let wrong_generation = ManagedNetworkPolicy::new(
            PolicyGeneration::new(2).unwrap(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let wrong_generation_reference = ManagedNetworkPolicyRef::new(
            identity.clone(),
            StableId::new("managed-network").unwrap(),
            2,
            wrong_generation.binding(),
        )
        .unwrap();
        assert!(matches!(
            SnapshotLease::new(SnapshotLeaseInput {
                identity: identity.clone(),
                generation,
                sensitive_headers: Vec::new(),
                registries: SnapshotRegistries::empty(&identity),
                managed_network_policies: vec![
                    ManagedNetworkPolicyRegistration::new(
                        wrong_generation_reference,
                        wrong_generation,
                    )
                    .unwrap()
                ],
                tls_trust: vec![test_system_tls_trust(generation)],
                resource_limits: resource_limits(),
                templates: Vec::new(),
                handles: Vec::new(),
            }),
            Err(RuntimeError::InvalidInput)
        ));
        assert!(matches!(
            SnapshotLease::new(SnapshotLeaseInput {
                identity: identity.clone(),
                generation,
                sensitive_headers: Vec::new(),
                registries: SnapshotRegistries::empty(&identity),
                managed_network_policies: vec![
                    ManagedNetworkPolicyRegistration::new(reference.clone(), correct_policy)
                        .unwrap(),
                    ManagedNetworkPolicyRegistration::new(reference.clone(), policy()).unwrap(),
                ],
                tls_trust: vec![test_system_tls_trust(generation)],
                resource_limits: resource_limits(),
                templates: Vec::new(),
                handles: Vec::new(),
            }),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[test]
    fn snapshot_rejects_managed_policy_id_version_equivocation() {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let empty =
            ManagedNetworkPolicy::new(generation, Vec::new(), Vec::new(), Vec::new()).unwrap();
        let widened = ManagedNetworkPolicy::new(
            generation,
            vec![AddressGrant::Class(NetworkAddressClass::Private)],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let empty_reference = ManagedNetworkPolicyRef::new(
            identity.clone(),
            StableId::new("equivocated-network").unwrap(),
            1,
            empty.binding(),
        )
        .unwrap();
        let widened_reference = ManagedNetworkPolicyRef::new(
            identity.clone(),
            StableId::new("equivocated-network").unwrap(),
            1,
            widened.binding(),
        )
        .unwrap();
        assert!(matches!(
            SnapshotLease::new(SnapshotLeaseInput {
                identity: identity.clone(),
                generation,
                sensitive_headers: Vec::new(),
                registries: SnapshotRegistries::empty(&identity),
                managed_network_policies: vec![
                    ManagedNetworkPolicyRegistration::new(empty_reference, empty).unwrap(),
                    ManagedNetworkPolicyRegistration::new(widened_reference, widened).unwrap(),
                ],
                tls_trust: vec![test_system_tls_trust(generation)],
                resource_limits: resource_limits(),
                templates: Vec::new(),
                handles: Vec::new(),
            }),
            Err(RuntimeError::InvalidInput)
        ));
    }

    fn test_prepared_tls_trust(
        mode: TlsClientTrustMode,
        generation: PolicyGeneration,
        system: &[Vec<u8>],
        custom: &[Vec<u8>],
    ) -> Arc<PreparedTlsClientTrust> {
        prepare_tls_client_trust_from_conformance_der(
            mode,
            TlsTrustGeneration::new(generation.get()).unwrap(),
            system,
            custom,
        )
        .unwrap()
    }

    fn test_tls_trust(
        identity: &SnapshotIdentity,
        generation: PolicyGeneration,
        id: &str,
        version: u64,
        name: &str,
    ) -> (TlsRootsRef, TlsTrustRegistration) {
        let der = crate::tls_trust::test_root_der(name.starts_with("two"));
        let system = crate::tls_trust::test_root_der(false);
        let registration = TlsTrustRegistration::system_plus_custom(
            identity.clone(),
            StableId::new(id).unwrap(),
            version,
            test_prepared_tls_trust(
                TlsClientTrustMode::SystemPlusCustom,
                generation,
                std::slice::from_ref(&system),
                std::slice::from_ref(&der),
            ),
        )
        .unwrap();
        let TlsTrust::SystemAndCustomRoots(reference) = registration.selector() else {
            unreachable!("combined registration derives a combined selector");
        };
        let reference = reference.clone();
        (reference, registration)
    }

    fn test_system_tls_trust(generation: PolicyGeneration) -> TlsTrustRegistration {
        let system = crate::tls_trust::test_root_der(false);
        TlsTrustRegistration::system(test_prepared_tls_trust(
            TlsClientTrustMode::System,
            generation,
            std::slice::from_ref(&system),
            &[],
        ))
        .unwrap()
    }

    fn forwarding_plan_with_tls_trust(
        identity: SnapshotIdentity,
        generation: PolicyGeneration,
        request_binding: RequestBinding,
        reference: TlsRootsRef,
    ) -> ForwardingPlan {
        let base = forwarding_plan(identity.clone(), generation, request_binding);
        ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity,
            request_binding: base.request_binding(),
            origin: base.origin().clone(),
            origin_protocol: base.origin_protocol(),
            route: base.route().clone(),
            origin_security: TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
                base.origin().authority().host().clone(),
                TlsTrust::SystemAndCustomRoots(reference),
            )),
            managed_network_policy: base.managed_network_policy().cloned(),
            timeouts: base.timeouts(),
            request_body: base.request_body(),
            response: base.response(),
            request_mutation_batches: base.request_mutation_batches().to_vec(),
            response_mutation_batches: base.response_mutation_batches().to_vec(),
            redaction: base.redaction().cloned(),
            capture: base.capture().cloned(),
            upgrade: base.upgrade().clone(),
            provenance: base.provenance().clone(),
            credential_mutations: base.credential_mutations().to_vec(),
        })
        .unwrap()
    }

    #[test]
    fn snapshot_templates_require_exact_tls_trust_membership() {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let request = request(Arc::new(FakeClock::new(1, 10)));
        let (reference, exact_registration) =
            test_tls_trust(&identity, generation, "origin-roots", 1, "one.example");
        let plan = forwarding_plan_with_tls_trust(
            identity.clone(),
            generation,
            request.binding().unwrap(),
            reference,
        );
        let template =
            || ManagedPlanTemplate::new(StableId::new("tls-template").unwrap(), plan.clone());
        let input = |tls_trust| SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(&identity),
            managed_network_policies: Vec::new(),
            tls_trust,
            resource_limits: resource_limits(),
            templates: vec![template()],
            handles: Vec::new(),
        };
        assert!(SnapshotLease::new(input(vec![exact_registration])).is_ok());
        assert!(matches!(
            SnapshotLease::new(input(Vec::new())),
            Err(RuntimeError::InvalidInput)
        ));

        let (_, wrong_version) =
            test_tls_trust(&identity, generation, "origin-roots", 2, "one.example");
        assert!(matches!(
            SnapshotLease::new(input(vec![wrong_version])),
            Err(RuntimeError::InvalidInput)
        ));

        let (_, wrong_binding) =
            test_tls_trust(&identity, generation, "origin-roots", 1, "two.example");
        assert!(matches!(
            SnapshotLease::new(input(vec![wrong_binding])),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[test]
    fn system_root_plans_require_generation_bound_snapshot_material() {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let request = request(Arc::new(FakeClock::new(1, 10)));
        let plan = forwarding_plan(identity.clone(), generation, request.binding().unwrap());
        let input = |system_tls_trust: Option<TlsTrustRegistration>,
                     templates: Vec<ManagedPlanTemplate>| SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(&identity),
            managed_network_policies: Vec::new(),
            tls_trust: system_tls_trust.into_iter().collect(),
            resource_limits: resource_limits(),
            templates,
            handles: Vec::new(),
        };

        assert!(
            SnapshotLease::new(input(
                Some(test_system_tls_trust(generation)),
                vec![ManagedPlanTemplate::new(
                    StableId::new("system-roots").unwrap(),
                    plan.clone(),
                )],
            ))
            .is_ok()
        );
        assert!(matches!(
            SnapshotLease::new(input(
                None,
                vec![ManagedPlanTemplate::new(
                    StableId::new("missing-system-roots").unwrap(),
                    plan.clone(),
                )],
            )),
            Err(RuntimeError::InvalidInput)
        ));
        assert!(matches!(
            SnapshotLease::new(input(
                Some(test_system_tls_trust(PolicyGeneration::new(2).unwrap())),
                Vec::new(),
            )),
            Err(RuntimeError::InvalidInput)
        ));

        let without_system_roots = SnapshotLease::new(input(None, Vec::new())).unwrap();
        assert!(matches!(
            StandaloneTrusted::validate(plan, &request, &without_system_roots),
            Err(RuntimeError::BindingMismatch)
        ));
    }

    #[test]
    fn snapshot_tls_trust_is_exact_and_snapshot_owned() {
        let identity = SnapshotIdentity::new();
        let foreign = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let (reference, registration) =
            test_tls_trust(&identity, generation, "origin-roots", 1, "one.example");
        let selector = TlsTrust::SystemAndCustomRoots(reference.clone());
        let lease = SnapshotLease::new(SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(&identity),
            managed_network_policies: Vec::new(),
            tls_trust: vec![registration],
            resource_limits: resource_limits(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap();
        assert_eq!(
            lease.prepared_tls_trust(&selector).unwrap().mode(),
            TlsClientTrustMode::SystemPlusCustom
        );
        let foreign_reference = TlsRootsRef::new(
            foreign,
            reference.id().clone(),
            reference.version(),
            reference.binding(),
        )
        .unwrap();
        assert!(
            lease
                .prepared_tls_trust(&TlsTrust::SystemAndCustomRoots(foreign_reference))
                .is_none()
        );
    }

    #[test]
    fn snapshot_rejects_foreign_stale_and_duplicate_tls_trust() {
        let identity = SnapshotIdentity::new();
        let foreign = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let (_, foreign_registration) =
            test_tls_trust(&foreign, generation, "foreign-roots", 1, "foreign.example");
        assert!(matches!(
            SnapshotLease::new(SnapshotLeaseInput {
                identity: identity.clone(),
                generation,
                sensitive_headers: Vec::new(),
                registries: SnapshotRegistries::empty(&identity),
                managed_network_policies: Vec::new(),
                tls_trust: vec![foreign_registration],
                resource_limits: resource_limits(),
                templates: Vec::new(),
                handles: Vec::new(),
            }),
            Err(RuntimeError::ForeignSnapshot)
        ));

        let (_, wrong_generation) = test_tls_trust(
            &identity,
            PolicyGeneration::new(2).unwrap(),
            "wrong-generation-roots",
            1,
            "generation.example",
        );
        assert!(matches!(
            SnapshotLease::new(SnapshotLeaseInput {
                identity: identity.clone(),
                generation,
                sensitive_headers: Vec::new(),
                registries: SnapshotRegistries::empty(&identity),
                managed_network_policies: Vec::new(),
                tls_trust: vec![wrong_generation],
                resource_limits: resource_limits(),
                templates: Vec::new(),
                handles: Vec::new(),
            }),
            Err(RuntimeError::InvalidInput)
        ));

        let (_, one) = test_tls_trust(&identity, generation, "duplicate-roots", 1, "one.example");
        let (_, two) = test_tls_trust(&identity, generation, "duplicate-roots", 1, "one.example");
        assert!(matches!(
            SnapshotLease::new(SnapshotLeaseInput {
                identity: identity.clone(),
                generation,
                sensitive_headers: Vec::new(),
                registries: SnapshotRegistries::empty(&identity),
                managed_network_policies: Vec::new(),
                tls_trust: vec![one, two],
                resource_limits: resource_limits(),
                templates: Vec::new(),
                handles: Vec::new(),
            }),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[test]
    fn tls_trust_registration_rejects_wrong_mode() {
        let generation = PolicyGeneration::new(1).unwrap();
        let prepared = test_prepared_tls_trust(TlsClientTrustMode::Insecure, generation, &[], &[]);
        assert!(matches!(
            TlsTrustRegistration::system(prepared),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[test]
    fn tls_trust_registration_derives_exact_material_binding() {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let one = crate::tls_trust::test_root_der(false);
        let two = crate::tls_trust::test_root_der(true);
        let registration = |der: &[u8]| {
            TlsTrustRegistration::custom(
                identity.clone(),
                StableId::new("derived-roots").unwrap(),
                1,
                test_prepared_tls_trust(
                    TlsClientTrustMode::Custom,
                    generation,
                    &[],
                    &[der.to_vec()],
                ),
            )
            .unwrap()
        };
        let first = registration(&one);
        let second = registration(&two);
        let TlsTrust::CustomRoots(first) = first.selector() else {
            unreachable!("custom registration derives a custom selector");
        };
        let TlsTrust::CustomRoots(second) = second.selector() else {
            unreachable!("custom registration derives a custom selector");
        };
        assert_ne!(first.binding(), second.binding());
    }

    #[test]
    fn snapshot_rejects_tls_reference_id_version_equivocation() {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let registration = |der: Vec<u8>| {
            TlsTrustRegistration::custom(
                identity.clone(),
                StableId::new("equivocated-roots").unwrap(),
                1,
                test_prepared_tls_trust(TlsClientTrustMode::Custom, generation, &[], &[der]),
            )
            .unwrap()
        };
        assert!(matches!(
            SnapshotLease::new(SnapshotLeaseInput {
                identity: identity.clone(),
                generation,
                sensitive_headers: Vec::new(),
                registries: SnapshotRegistries::empty(&identity),
                managed_network_policies: Vec::new(),
                tls_trust: vec![
                    registration(crate::tls_trust::test_root_der(false)),
                    registration(crate::tls_trust::test_root_der(true)),
                ],
                resource_limits: resource_limits(),
                templates: Vec::new(),
                handles: Vec::new(),
            }),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[test]
    fn snapshot_tls_trust_limits_accept_258_distinct_small_sources_and_reject_259() {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let root = crate::tls_trust::test_root_der(false);
        let registrations = |count: usize| {
            (0..count)
                .map(|index| {
                    let mut distinct_root = root.clone();
                    let serial = u16::try_from(index).unwrap().to_be_bytes();
                    distinct_root[33..35].copy_from_slice(&serial);
                    TlsTrustRegistration::custom(
                        identity.clone(),
                        StableId::new(format!("distinct-roots-{index}")).unwrap(),
                        1,
                        test_prepared_tls_trust(
                            TlsClientTrustMode::Custom,
                            generation,
                            &[],
                            &[distinct_root],
                        ),
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>()
        };
        let input = |tls_trust| SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(&identity),
            managed_network_policies: Vec::new(),
            tls_trust,
            resource_limits: resource_limits(),
            templates: Vec::new(),
            handles: Vec::new(),
        };

        SnapshotLease::new(input(registrations(258))).unwrap();
        assert!(matches!(
            SnapshotLease::new(input(registrations(259))),
            Err(RuntimeError::LimitExceeded)
        ));
    }

    #[test]
    fn snapshot_canonicalizes_equal_prepared_bindings() {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let root = crate::tls_trust::test_root_der(false);
        let registration = |id: &str| {
            TlsTrustRegistration::custom(
                identity.clone(),
                StableId::new(id).unwrap(),
                1,
                test_prepared_tls_trust(
                    TlsClientTrustMode::Custom,
                    generation,
                    &[],
                    std::slice::from_ref(&root),
                ),
            )
            .unwrap()
        };
        let lease = SnapshotLease::new(SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(&identity),
            managed_network_policies: Vec::new(),
            tls_trust: vec![registration("first-roots"), registration("second-roots")],
            resource_limits: resource_limits(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap();
        let mut retained = lease.0.tls_trust.values();
        let first = retained.next().unwrap();
        assert!(retained.all(|candidate| Arc::ptr_eq(first, candidate)));
    }

    #[test]
    fn snapshot_tls_trust_projection_boundaries_are_inclusive() {
        assert!(snapshot_tls_trust_projection_within_limits(
            MAX_SNAPSHOT_TLS_TRUST_ANCHORS,
            MAX_SNAPSHOT_TLS_TRUST_DER_BYTES,
            MAX_SNAPSHOT_TLS_TRUST_RETAINED_BYTES,
        ));
        assert!(!snapshot_tls_trust_projection_within_limits(
            MAX_SNAPSHOT_TLS_TRUST_ANCHORS + 1,
            0,
            0,
        ));
        assert!(!snapshot_tls_trust_projection_within_limits(
            0,
            MAX_SNAPSHOT_TLS_TRUST_DER_BYTES + 1,
            0,
        ));
        assert!(!snapshot_tls_trust_projection_within_limits(
            0,
            0,
            MAX_SNAPSHOT_TLS_TRUST_RETAINED_BYTES + 1,
        ));
    }

    #[test]
    fn snapshot_rejects_unregistered_managed_policy_reference() {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let request = request(Arc::new(FakeClock::new(1, 10)));
        let (unregistered_plan, _) = forwarding_plan_with_managed_network_policy(
            identity.clone(),
            generation,
            request.binding().unwrap(),
            Route::direct_origin(),
        );
        assert!(matches!(
            SnapshotLease::new(SnapshotLeaseInput {
                identity: identity.clone(),
                generation,
                sensitive_headers: Vec::new(),
                registries: SnapshotRegistries::empty(&identity),
                managed_network_policies: Vec::new(),
                tls_trust: vec![test_system_tls_trust(generation)],
                resource_limits: resource_limits(),
                templates: vec![ManagedPlanTemplate::new(
                    StableId::new("unregistered").unwrap(),
                    unregistered_plan,
                )],
                handles: Vec::new(),
            }),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[test]
    fn managed_policy_registration_rejects_grant_widening() {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let original =
            ManagedNetworkPolicy::new(generation, Vec::new(), Vec::new(), Vec::new()).unwrap();
        let reference = ManagedNetworkPolicyRef::new(
            identity,
            StableId::new("managed-network").unwrap(),
            1,
            original.binding(),
        )
        .unwrap();
        let widened = ManagedNetworkPolicy::new(
            generation,
            vec![AddressGrant::Class(NetworkAddressClass::Private)],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        assert_ne!(reference.binding(), widened.binding());
        assert!(matches!(
            ManagedNetworkPolicyRegistration::new(reference, widened),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[test]
    fn snapshot_selects_exact_managed_policy_reference_version() {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let request = request(Arc::new(FakeClock::new(1, 10)));
        let empty_policy =
            || ManagedNetworkPolicy::new(generation, Vec::new(), Vec::new(), Vec::new()).unwrap();
        let private_policy = || {
            ManagedNetworkPolicy::new(
                generation,
                vec![AddressGrant::Class(NetworkAddressClass::Private)],
                Vec::new(),
                Vec::new(),
            )
            .unwrap()
        };
        let empty_binding = empty_policy().binding();
        let private_binding = private_policy().binding();
        let (version_one_plan, version_one_ref) =
            forwarding_plan_with_managed_network_policy_binding(
                identity.clone(),
                generation,
                request.binding().unwrap(),
                Route::direct_origin(),
                1,
                empty_binding,
            );
        let (version_two_plan, version_two_ref) =
            forwarding_plan_with_managed_network_policy_binding(
                identity.clone(),
                generation,
                request.binding().unwrap(),
                Route::direct_origin(),
                2,
                private_binding,
            );

        SnapshotLease::new(SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(&identity),
            managed_network_policies: vec![
                ManagedNetworkPolicyRegistration::new(version_one_ref.clone(), empty_policy())
                    .unwrap(),
                ManagedNetworkPolicyRegistration::new(version_two_ref.clone(), private_policy())
                    .unwrap(),
            ],
            tls_trust: vec![test_system_tls_trust(generation)],
            resource_limits: resource_limits(),
            templates: vec![ManagedPlanTemplate::new(
                StableId::new("version-two").unwrap(),
                version_two_plan.clone(),
            )],
            handles: Vec::new(),
        })
        .unwrap();

        assert!(matches!(
            SnapshotLease::new(SnapshotLeaseInput {
                identity: identity.clone(),
                generation,
                sensitive_headers: Vec::new(),
                registries: SnapshotRegistries::empty(&identity),
                managed_network_policies: vec![
                    ManagedNetworkPolicyRegistration::new(version_one_ref, empty_policy(),)
                        .unwrap()
                ],
                tls_trust: vec![test_system_tls_trust(generation)],
                resource_limits: resource_limits(),
                templates: vec![ManagedPlanTemplate::new(
                    StableId::new("missing-version-two").unwrap(),
                    version_two_plan,
                )],
                handles: Vec::new(),
            }),
            Err(RuntimeError::InvalidInput)
        ));
        assert!(matches!(
            SnapshotLease::new(SnapshotLeaseInput {
                identity: identity.clone(),
                generation,
                sensitive_headers: Vec::new(),
                registries: SnapshotRegistries::empty(&identity),
                managed_network_policies: vec![
                    ManagedNetworkPolicyRegistration::new(version_two_ref, private_policy(),)
                        .unwrap()
                ],
                tls_trust: vec![test_system_tls_trust(generation)],
                resource_limits: resource_limits(),
                templates: vec![ManagedPlanTemplate::new(
                    StableId::new("missing-version-one").unwrap(),
                    version_one_plan,
                )],
                handles: Vec::new(),
            }),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[test]
    fn managed_wire_rejects_deny_reason_that_differs_from_provenance() {
        let decision = ManagedWireDecision::decode_json(
            br#"{"schema_version":1,"decision":{"kind":"deny","reason":{"category":"policy","code":2},"provenance":{"policy_generation":1,"effective_policy":{"kind":"default"},"reason":{"category":"policy","code":1}}}}"#,
        );

        assert!(decision.is_err());
    }

    #[test]
    fn snapshot_rejects_same_brand_reference_absent_from_registry() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let request = request(clock);
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let foreign_identity = SnapshotIdentity::new();
        let foreign_credential = CredentialRef::new(
            foreign_identity.clone(),
            StableId::new("credential").unwrap(),
            1,
        )
        .unwrap();
        let foreign_registries =
            SnapshotRegistries::new(&foreign_identity, &[foreign_credential], &[], &[]).unwrap();
        assert!(matches!(
            SnapshotLease::new(SnapshotLeaseInput {
                identity: identity.clone(),
                generation,
                sensitive_headers: Vec::new(),
                registries: foreign_registries,
                managed_network_policies: Vec::new(),
                tls_trust: vec![test_system_tls_trust(generation)],
                resource_limits: resource_limits(),
                templates: Vec::new(),
                handles: Vec::new(),
            }),
            Err(RuntimeError::ForeignSnapshot)
        ));
        let credential =
            CredentialRef::new(identity.clone(), StableId::new("credential").unwrap(), 1).unwrap();
        let plan = forwarding_plan_with_credential(
            identity.clone(),
            generation,
            request.binding().unwrap(),
            credential,
        );
        let registries = SnapshotRegistries::empty(&identity);
        assert!(matches!(
            SnapshotLease::new(SnapshotLeaseInput {
                identity,
                generation,
                sensitive_headers: Vec::new(),
                registries,
                managed_network_policies: Vec::new(),
                tls_trust: vec![test_system_tls_trust(generation)],
                resource_limits: resource_limits(),
                templates: vec![ManagedPlanTemplate::new(
                    StableId::new("template").unwrap(),
                    plan,
                )],
                handles: Vec::new(),
            }),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[test]
    fn snapshot_registry_accepts_product_credential_ceiling() {
        let identity = SnapshotIdentity::new();
        let credentials = (0..=MAX_CREDENTIAL_REGISTRY_ENTRIES)
            .map(|index| {
                CredentialRef::new(
                    identity.clone(),
                    StableId::new(format!("credential-{index}")).unwrap(),
                    1,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();

        assert!(
            SnapshotRegistries::new(
                &identity,
                &credentials[..MAX_CREDENTIAL_REGISTRY_ENTRIES],
                &[],
                &[],
            )
            .is_ok()
        );
        assert!(matches!(
            SnapshotRegistries::new(&identity, &credentials, &[], &[]),
            Err(RuntimeError::LimitExceeded)
        ));
    }

    #[test]
    fn managed_templates_align_with_shared_credential_handle_ceiling() {
        let request = request(Arc::new(FakeClock::new(1, 10)));
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let credentials = (0..=MAX_MANAGED_CREDENTIAL_HANDLES)
            .map(|index| {
                CredentialRef::new(
                    identity.clone(),
                    StableId::new(format!("credential-{index}")).unwrap(),
                    1,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let build_plan = |count: usize| {
            let template =
                forwarding_plan(identity.clone(), generation, request.binding().unwrap());
            ForwardingPlan::new(ForwardingPlanInput {
                snapshot_identity: identity.clone(),
                request_binding: request.binding().unwrap(),
                origin: template.origin().clone(),
                origin_protocol: template.origin_protocol(),
                route: template.route().clone(),
                origin_security: template.origin_security().clone(),
                managed_network_policy: template.managed_network_policy().cloned(),
                timeouts: template.timeouts(),
                request_body: template.request_body(),
                response: template.response(),
                request_mutation_batches: Vec::new(),
                response_mutation_batches: Vec::new(),
                redaction: None,
                capture: None,
                upgrade: template.upgrade().clone(),
                provenance: template.provenance().clone(),
                credential_mutations: credentials[..count]
                    .iter()
                    .enumerate()
                    .map(|(index, credential)| {
                        CredentialMutation::custom_header(
                            HeaderName::new(format!("x-credential-{index}")).unwrap(),
                            credential.clone(),
                            http_access_types::CredentialTransportRequirement::TlsRequired,
                        )
                        .unwrap()
                    })
                    .collect(),
            })
        };

        let accepted = SnapshotLease::new(SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::new(
                &identity,
                &credentials[..MAX_MANAGED_CREDENTIAL_HANDLES],
                &[],
                &[],
            )
            .unwrap(),
            managed_network_policies: Vec::new(),
            tls_trust: vec![test_system_tls_trust(generation)],
            resource_limits: resource_limits(),
            templates: vec![ManagedPlanTemplate::new(
                StableId::new("accepted").unwrap(),
                build_plan(MAX_MANAGED_CREDENTIAL_HANDLES).unwrap(),
            )],
            handles: Vec::new(),
        });
        assert!(accepted.is_ok());

        assert!(matches!(
            build_plan(MAX_MANAGED_CREDENTIAL_HANDLES + 1),
            Err(http_access_types::ContractError::InvalidCollection)
        ));
    }

    #[test]
    fn standalone_validation_rejects_projection_above_runtime_pool() {
        let runtime_request = request(Arc::new(FakeClock::new(1, 10)));
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = forwarding_plan(
            identity.clone(),
            generation,
            runtime_request.binding().unwrap(),
        );
        let registries = SnapshotRegistries::empty(&identity);
        let lease = SnapshotLease::new(SnapshotLeaseInput {
            identity,
            generation,
            sensitive_headers: Vec::new(),
            registries,
            managed_network_policies: Vec::new(),
            tls_trust: vec![test_system_tls_trust(generation)],
            resource_limits: RuntimeResourceLimits::new(1, 1, 0).unwrap(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap();
        assert!(matches!(
            StandaloneTrusted::validate(plan, &runtime_request, &lease),
            Err(RuntimeError::LimitExceeded)
        ));
    }

    struct BlockingSink {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    }

    fn decision_audit_facts() -> DecisionAuditFacts {
        let request_id = StableId::new("observation-request").unwrap();
        let method = HttpMethod::new("GET").unwrap();
        let url = canonical_url();
        let source = http_access_types::DecisionAuditSource::Policy(provenance(
            PolicyGeneration::new(1).unwrap(),
        ));
        let identity_attribution =
            access_identity::IdentityAttribution::from(&access_identity::IdentityContext::Disabled);
        DecisionAuditFacts::new(http_access_types::DecisionAuditFactsInput {
            request_id: &request_id,
            disposition: http_access_types::DecisionDisposition::Deny,
            method: Some(&method),
            url: Some(&url),
            peer_ip: Some("192.0.2.1".parse().unwrap()),
            source: &source,
            identity_attribution: Some(&identity_attribution),
            execution_context: None,
            sensitive_header_presence: &[],
        })
        .unwrap()
    }

    impl ObservationSink for BlockingSink {
        fn record(&mut self, _facts: &DecisionAuditFacts) {
            self.entered.send(()).unwrap();
            self.release.recv().unwrap();
        }
    }

    struct NoopObservationSink;

    impl ObservationSink for NoopObservationSink {
        fn record(&mut self, _facts: &DecisionAuditFacts) {}
    }

    struct PersistentlyBlockingSink {
        entered: mpsc::Sender<()>,
        release: Arc<(Mutex<bool>, Condvar)>,
    }

    impl ObservationSink for PersistentlyBlockingSink {
        fn record(&mut self, _facts: &DecisionAuditFacts) {
            self.entered.send(()).unwrap();
            let (lock, available) = &*self.release;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = available.wait(released).unwrap();
            }
        }
    }

    struct PanickingObservationSink;

    impl ObservationSink for PanickingObservationSink {
        fn record(&mut self, _facts: &DecisionAuditFacts) {
            panic!("intentional sink panic");
        }
    }

    fn wait_for_best_effort_budget(predicate: impl Fn(BestEffortWorkerBudget) -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let current = *BEST_EFFORT_WORKER_BUDGET
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if predicate(current) {
                return;
            }
            assert!(std::time::Instant::now() < deadline);
            thread::yield_now();
        }
    }

    fn submit_first_best_effort_event(queue: &ObservationQueue) {
        assert_eq!(
            queue.try_submit(decision_audit_facts()),
            BestEffortAdmission::Accepted,
            "an empty queue must accept its first event"
        );
    }

    #[test]
    fn queue_full_closed_and_blocking_sink_do_not_block_admission() {
        let _serial = BEST_EFFORT_TEST_LOCK.lock().unwrap();
        wait_for_best_effort_budget(|current| current.workers == 0 && current.pool_bytes == 0);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let queue = ObservationQueue::new(
            1,
            8_192,
            16_384,
            Box::new(BlockingSink {
                entered: entered_tx,
                release: release_rx,
            }),
        )
        .unwrap();
        submit_first_best_effort_event(&queue);
        entered_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(
            queue.try_submit(decision_audit_facts()),
            BestEffortAdmission::Accepted
        );
        assert_eq!(
            queue.try_submit(decision_audit_facts()),
            BestEffortAdmission::DroppedFull
        );
        queue.close_admission();
        assert_eq!(
            queue.try_submit(decision_audit_facts()),
            BestEffortAdmission::DroppedClosed
        );
        release_tx.send(()).unwrap();
        // The second event also blocks; release the detached worker.
        release_tx.send(()).unwrap();
        drop(queue);
        wait_for_best_effort_budget(|current| current.workers == 0 && current.pool_bytes == 0);
    }

    #[test]
    fn producer_and_consumer_contention_cannot_report_false_full() {
        const SUBMITTERS: usize = 4;
        const EVENTS_PER_SUBMITTER: usize = 1_024;
        const TOTAL_EVENTS: usize = SUBMITTERS * EVENTS_PER_SUBMITTER;
        const MAX_FACT_BYTES: usize = 8_192;

        struct CountingSink(Arc<AtomicUsize>);

        impl ObservationSink for CountingSink {
            fn record(&mut self, _facts: &DecisionAuditFacts) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let _serial = BEST_EFFORT_TEST_LOCK.lock().unwrap();
        wait_for_best_effort_budget(|current| current.workers == 0 && current.pool_bytes == 0);
        let processed = Arc::new(AtomicUsize::new(0));
        let queue = Arc::new(
            ObservationQueue::new(
                TOTAL_EVENTS,
                MAX_FACT_BYTES,
                (TOTAL_EVENTS + 1) * MAX_FACT_BYTES,
                Box::new(CountingSink(Arc::clone(&processed))),
            )
            .unwrap(),
        );
        let start = Arc::new(std::sync::Barrier::new(SUBMITTERS + 1));
        let submitters = (0..SUBMITTERS)
            .map(|_| {
                let queue = Arc::clone(&queue);
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    start.wait();
                    for _ in 0..EVENTS_PER_SUBMITTER {
                        assert_eq!(
                            queue.try_submit(decision_audit_facts()),
                            BestEffortAdmission::Accepted,
                            "configured capacity covers every submitted event"
                        );
                    }
                })
            })
            .collect::<Vec<_>>();
        start.wait();
        for submitter in submitters {
            submitter.join().unwrap();
        }

        queue.close_admission();
        wait_for_best_effort_budget(|current| current.workers == 0);
        assert_eq!(processed.load(Ordering::Relaxed), TOTAL_EVENTS);
        drop(queue);
        wait_for_best_effort_budget(|current| current.workers == 0 && current.pool_bytes == 0);
    }

    #[test]
    fn preclose_admission_keeps_the_worker_alive_until_its_event_drains() {
        struct ReportingSink(mpsc::Sender<()>);

        impl ObservationSink for ReportingSink {
            fn record(&mut self, _facts: &DecisionAuditFacts) {
                self.0.send(()).unwrap();
            }
        }

        let _serial = BEST_EFFORT_TEST_LOCK.lock().unwrap();
        wait_for_best_effort_budget(|current| current.workers == 0 && current.pool_bytes == 0);
        let (seen_tx, seen_rx) = mpsc::channel();
        let queue =
            ObservationQueue::new(1, 8_192, 16_384, Box::new(ReportingSink(seen_tx))).unwrap();
        let admission = queue
            .0
            .shared
            .try_enter()
            .expect("submission crosses admission before closure");

        queue.close_admission();
        assert_eq!(
            queue.try_submit(decision_audit_facts()),
            BestEffortAdmission::DroppedClosed
        );
        queue
            .0
            .sender
            .try_send(decision_audit_facts())
            .expect("preclose submission retains bounded queue access");
        queue.0.shared.wake_worker();
        drop(admission);

        seen_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        wait_for_best_effort_budget(|current| current.workers == 0);
        drop(queue);
        wait_for_best_effort_budget(|current| current.workers == 0 && current.pool_bytes == 0);
    }

    #[test]
    fn quiescent_shutdown_rechecks_after_an_initial_empty_observation() {
        struct ReportingSink(mpsc::Sender<()>);

        impl ObservationSink for ReportingSink {
            fn record(&mut self, _facts: &DecisionAuditFacts) {
                self.0.send(()).unwrap();
            }
        }

        let _serial = BEST_EFFORT_TEST_LOCK.lock().unwrap();
        wait_for_best_effort_budget(|current| current.workers == 0 && current.pool_bytes == 0);
        let (seen_tx, seen_rx) = mpsc::channel();
        let queue =
            ObservationQueue::new(1, 8_192, 16_384, Box::new(ReportingSink(seen_tx))).unwrap();
        let hook = Arc::new(BestEffortEmptyObservationHook {
            observed: std::sync::Barrier::new(2),
            release: std::sync::Barrier::new(2),
        });
        *queue
            .0
            .shared
            .empty_observation_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::clone(&hook));
        queue.0.shared.wake_worker();
        hook.observed.wait();

        let admission = queue
            .0
            .shared
            .try_enter()
            .expect("submission crosses admission before closure");
        queue
            .0
            .sender
            .try_send(decision_audit_facts())
            .expect("preclose submission retains bounded queue access");
        drop(admission);
        queue.close_admission();
        assert!(queue.0.shared.is_closed_and_quiescent());
        hook.release.wait();

        seen_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        wait_for_best_effort_budget(|current| current.workers == 0);
        drop(queue);
        wait_for_best_effort_budget(|current| current.workers == 0 && current.pool_bytes == 0);
    }

    #[test]
    fn queue_rejects_pool_without_worker_in_flight_slot() {
        let _serial = BEST_EFFORT_TEST_LOCK.lock().unwrap();
        assert!(matches!(
            ObservationQueue::new(2, 8_192, 16_384, Box::new(NoopObservationSink)),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[test]
    fn blocked_sink_retirement_is_process_wide_bounded() {
        let _serial = BEST_EFFORT_TEST_LOCK.lock().unwrap();
        wait_for_best_effort_budget(|current| current.workers == 0 && current.pool_bytes == 0);
        let baseline = *BEST_EFFORT_WORKER_BUDGET
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let (entered_tx, entered_rx) = mpsc::channel();
        let mut created = 0usize;
        for _ in 0..MAX_BEST_EFFORT_WORKERS {
            let queue = match ObservationQueue::new(
                1,
                8_192,
                16_384,
                Box::new(PersistentlyBlockingSink {
                    entered: entered_tx.clone(),
                    release: Arc::clone(&release),
                }),
            ) {
                Ok(queue) => queue,
                Err(RuntimeError::LimitExceeded) => break,
                Err(error) => panic!("unexpected queue error: {error}"),
            };
            submit_first_best_effort_event(&queue);
            entered_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            drop(queue);
            created += 1;
        }
        assert!(created > 0);
        assert!(matches!(
            ObservationQueue::new(1, 8_192, 16_384, Box::new(NoopObservationSink)),
            Err(RuntimeError::LimitExceeded)
        ));
        let bounded = *BEST_EFFORT_WORKER_BUDGET
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(bounded.workers <= MAX_BEST_EFFORT_WORKERS);
        assert!(bounded.pool_bytes <= MAX_BEST_EFFORT_POOL_BYTES);

        let (lock, available) = &*release;
        *lock.lock().unwrap() = true;
        available.notify_all();
        wait_for_best_effort_budget(|current| current == baseline);
    }

    #[test]
    fn retained_closed_and_panicked_queues_keep_pool_budget_charged() {
        let _serial = BEST_EFFORT_TEST_LOCK.lock().unwrap();
        wait_for_best_effort_budget(|current| current.workers == 0 && current.pool_bytes == 0);
        let baseline = *BEST_EFFORT_WORKER_BUDGET
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut retained = Vec::new();
        for expected_pools in 1..=4 {
            let queue =
                ObservationQueue::new(1, 8_192, 16_384, Box::new(NoopObservationSink)).unwrap();
            queue.close_admission();
            retained.push(queue);
            wait_for_best_effort_budget(|current| current.workers == baseline.workers);
            let current = *BEST_EFFORT_WORKER_BUDGET
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(
                current.pool_bytes,
                baseline.pool_bytes + expected_pools * 16_384
            );
        }
        drop(retained);
        wait_for_best_effort_budget(|current| current.pool_bytes == baseline.pool_bytes);

        let queue =
            ObservationQueue::new(1, 8_192, 16_384, Box::new(PanickingObservationSink)).unwrap();
        submit_first_best_effort_event(&queue);
        wait_for_best_effort_budget(|current| current.workers == baseline.workers);
        let current = *BEST_EFFORT_WORKER_BUDGET
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(current.pool_bytes, baseline.pool_bytes + 16_384);
        drop(queue);
        wait_for_best_effort_budget(|current| current.pool_bytes == baseline.pool_bytes);
    }

    struct FakeExpiry {
        now: u64,
    }

    impl ManagedExpiryAuthority for FakeExpiry {
        fn validate(&self, check: &ManagedAuthorityCheck<'_>) -> Result<(), RuntimeError> {
            if check.expires_at_unix_millis() <= self.now
                || check.expires_at_unix_millis() - self.now > check.maximum_lease_millis()
            {
                Err(RuntimeError::DeadlineExceeded)
            } else {
                Ok(())
            }
        }
    }

    struct HighWaterExpiry {
        wall_now: u64,
        high_water: Arc<AtomicU64>,
    }

    impl ManagedExpiryAuthority for HighWaterExpiry {
        fn validate(&self, check: &ManagedAuthorityCheck<'_>) -> Result<(), RuntimeError> {
            let effective_now = self
                .high_water
                .fetch_max(self.wall_now, Ordering::SeqCst)
                .max(self.wall_now);
            if check.expires_at_unix_millis() <= effective_now
                || check.expires_at_unix_millis() - effective_now > check.maximum_lease_millis()
            {
                Err(RuntimeError::DeadlineExceeded)
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn expiry_authority_rejects_expired_and_overlong_leases() {
        let authority = FakeExpiry { now: 100 };
        let deployment = StableId::new("deployment").unwrap();
        let workload = StableId::new("workload").unwrap();
        let enforcer = StableId::new("enforcer").unwrap();
        let check = |expires_at_unix_millis, maximum_lease_millis| ManagedAuthorityCheck {
            request_binding: RequestBinding::from_wire(&"00".repeat(32)).unwrap(),
            plan_binding: PlanBinding::from_wire(&"00".repeat(32)).unwrap(),
            release_handles: &[],
            deployment_id: &deployment,
            workload_id: &workload,
            trusted_enforcer_id: &enforcer,
            policy_generation: PolicyGeneration::new(1).unwrap(),
            nonce: [0; 32],
            expires_at_unix_millis,
            maximum_lease_millis,
        };
        assert_eq!(
            authority.validate(&check(100, 50)),
            Err(RuntimeError::DeadlineExceeded)
        );
        assert_eq!(
            authority.validate(&check(151, 50)),
            Err(RuntimeError::DeadlineExceeded)
        );
        assert_eq!(authority.validate(&check(150, 50)), Ok(()));
    }

    #[test]
    fn expiry_high_water_survives_wall_clock_rollback_and_restart() {
        let high_water = Arc::new(AtomicU64::new(0));
        let deployment = StableId::new("deployment").unwrap();
        let workload = StableId::new("workload").unwrap();
        let enforcer = StableId::new("enforcer").unwrap();
        let check = ManagedAuthorityCheck {
            request_binding: RequestBinding::from_wire(&"00".repeat(32)).unwrap(),
            plan_binding: PlanBinding::from_wire(&"00".repeat(32)).unwrap(),
            release_handles: &[],
            deployment_id: &deployment,
            workload_id: &workload,
            trusted_enforcer_id: &enforcer,
            policy_generation: PolicyGeneration::new(1).unwrap(),
            nonce: [0; 32],
            expires_at_unix_millis: 90,
            maximum_lease_millis: 100,
        };
        let before_restart = HighWaterExpiry {
            wall_now: 100,
            high_water: Arc::clone(&high_water),
        };
        assert_eq!(
            before_restart.validate(&check),
            Err(RuntimeError::DeadlineExceeded)
        );

        let after_restart = HighWaterExpiry {
            wall_now: 50,
            high_water,
        };
        assert_eq!(
            after_restart.validate(&check),
            Err(RuntimeError::DeadlineExceeded)
        );
    }

    struct AcceptingAuditSink;

    impl DurableAuditSink for AcceptingAuditSink {
        fn commit_started<'a>(
            &'a self,
            _event: &'a DurableAuditEvent,
            challenge: DurableAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableAuditReservation, RuntimeError>> {
            Box::pin(std::future::ready(Ok(challenge.acknowledge())))
        }

        fn commit_terminal<'a>(
            &'a self,
            _event: &'a DurableTerminalAuditEvent,
            challenge: DurableTerminalAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableTerminalAuditReceipt, RuntimeError>> {
            Box::pin(std::future::ready(Ok(challenge.acknowledge())))
        }

        fn reconcile_terminal(
            &self,
            _pending: PendingTerminalAuditRecord,
            _result: TerminalAuditResult,
        ) -> BoxFuture<'_, Result<TerminalAuditReconciliation, RuntimeError>> {
            Box::pin(std::future::ready(Err(RuntimeError::ServiceFailure)))
        }
    }

    type LedgerRows = Vec<(AuditEventBinding, Option<TerminalAuditEventBinding>)>;

    #[derive(Clone)]
    struct LedgerAuditSink {
        rows: Arc<Mutex<LedgerRows>>,
        capacity: usize,
    }

    impl LedgerAuditSink {
        fn new(capacity: usize) -> Self {
            Self {
                rows: Arc::new(Mutex::new(Vec::new())),
                capacity,
            }
        }

        fn pending(&self, binding: AuditEventBinding) -> bool {
            self.rows
                .lock()
                .unwrap()
                .iter()
                .any(|(started, terminal)| *started == binding && terminal.is_none())
        }

        fn first_started_binding(&self) -> Option<AuditEventBinding> {
            self.rows
                .lock()
                .unwrap()
                .first()
                .map(|(started, _)| *started)
        }
    }

    impl Default for LedgerAuditSink {
        fn default() -> Self {
            Self::new(16)
        }
    }

    impl DurableAuditSink for LedgerAuditSink {
        fn commit_started<'a>(
            &'a self,
            event: &'a DurableAuditEvent,
            challenge: DurableAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableAuditReservation, RuntimeError>> {
            let result = {
                let mut rows = self.rows.lock().unwrap();
                if rows.iter().any(|(started, _)| *started == event.binding()) {
                    Err(RuntimeError::AuditConflict)
                } else if rows
                    .iter()
                    .filter(|(_, terminal)| terminal.is_none())
                    .count()
                    >= self.capacity
                {
                    Err(RuntimeError::LimitExceeded)
                } else {
                    rows.push((event.binding(), None));
                    Ok(challenge.acknowledge())
                }
            };
            Box::pin(std::future::ready(result))
        }

        fn commit_terminal<'a>(
            &'a self,
            event: &'a DurableTerminalAuditEvent,
            challenge: DurableTerminalAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableTerminalAuditReceipt, RuntimeError>> {
            let result = {
                let mut rows = self.rows.lock().unwrap();
                let Some((_, stored)) = rows
                    .iter_mut()
                    .find(|(started, _)| *started == event.pending().started_event_binding())
                else {
                    return Box::pin(std::future::ready(Err(RuntimeError::ServiceFailure)));
                };
                match *stored {
                    None => {
                        *stored = Some(event.binding());
                        Ok(challenge.acknowledge())
                    }
                    Some(binding) if binding == event.binding() => Ok(challenge.acknowledge()),
                    Some(_) => Err(RuntimeError::AuditConflict),
                }
            };
            Box::pin(std::future::ready(result))
        }

        fn reconcile_terminal(
            &self,
            pending: PendingTerminalAuditRecord,
            result: TerminalAuditResult,
        ) -> BoxFuture<'_, Result<TerminalAuditReconciliation, RuntimeError>> {
            let result = pending.terminal_binding(result).and_then(|binding| {
                let mut rows = self.rows.lock().unwrap();
                let Some((_, stored)) = rows
                    .iter_mut()
                    .find(|(started, _)| *started == pending.started_event_binding())
                else {
                    return Err(RuntimeError::ServiceFailure);
                };
                match *stored {
                    None => {
                        *stored = Some(binding);
                        Ok(TerminalAuditReconciliation::Committed)
                    }
                    Some(stored) if stored == binding => {
                        Ok(TerminalAuditReconciliation::AlreadyCommitted)
                    }
                    Some(_) => Err(RuntimeError::AuditConflict),
                }
            });
            Box::pin(std::future::ready(result))
        }
    }

    struct FailingLedgerAuditSink {
        ledger: LedgerAuditSink,
        fail_started_after_insert: bool,
        fail_terminal_after_commit: bool,
    }

    impl DurableAuditSink for FailingLedgerAuditSink {
        fn commit_started<'a>(
            &'a self,
            event: &'a DurableAuditEvent,
            challenge: DurableAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableAuditReservation, RuntimeError>> {
            if !self.fail_started_after_insert {
                return self.ledger.commit_started(event, challenge);
            }
            let result = {
                let mut rows = self.ledger.rows.lock().unwrap();
                if rows
                    .iter()
                    .filter(|(_, terminal)| terminal.is_none())
                    .count()
                    >= self.ledger.capacity
                {
                    Err(RuntimeError::LimitExceeded)
                } else {
                    rows.push((event.binding(), None));
                    drop(challenge);
                    Err(RuntimeError::ServiceFailure)
                }
            };
            Box::pin(std::future::ready(result))
        }

        fn commit_terminal<'a>(
            &'a self,
            event: &'a DurableTerminalAuditEvent,
            challenge: DurableTerminalAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableTerminalAuditReceipt, RuntimeError>> {
            if !self.fail_terminal_after_commit {
                return self.ledger.commit_terminal(event, challenge);
            }
            let result = {
                let mut rows = self.ledger.rows.lock().unwrap();
                let Some((_, terminal)) = rows
                    .iter_mut()
                    .find(|(started, _)| *started == event.pending().started_event_binding())
                else {
                    return Box::pin(std::future::ready(Err(RuntimeError::ServiceFailure)));
                };
                *terminal = Some(event.binding());
                drop(challenge);
                Err(RuntimeError::ServiceFailure)
            };
            Box::pin(std::future::ready(result))
        }

        fn reconcile_terminal(
            &self,
            pending: PendingTerminalAuditRecord,
            result: TerminalAuditResult,
        ) -> BoxFuture<'_, Result<TerminalAuditReconciliation, RuntimeError>> {
            self.ledger.reconcile_terminal(pending, result)
        }
    }

    struct SubstitutingReceiptAuditSink {
        ledger: LedgerAuditSink,
        started: bool,
        terminal: bool,
    }

    impl DurableAuditSink for SubstitutingReceiptAuditSink {
        fn commit_started<'a>(
            &'a self,
            event: &'a DurableAuditEvent,
            challenge: DurableAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableAuditReservation, RuntimeError>> {
            Box::pin(async move {
                let mut reservation = self.ledger.commit_started(event, challenge).await?;
                if self.started {
                    reservation.started_receipt.event_binding =
                        AuditEventBinding::from_wire(&"22".repeat(32)).unwrap();
                }
                Ok(reservation)
            })
        }

        fn commit_terminal<'a>(
            &'a self,
            event: &'a DurableTerminalAuditEvent,
            challenge: DurableTerminalAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableTerminalAuditReceipt, RuntimeError>> {
            Box::pin(async move {
                let mut receipt = self.ledger.commit_terminal(event, challenge).await?;
                if self.terminal {
                    receipt.terminal_capability = Arc::new(());
                }
                Ok(receipt)
            })
        }

        fn reconcile_terminal(
            &self,
            pending: PendingTerminalAuditRecord,
            result: TerminalAuditResult,
        ) -> BoxFuture<'_, Result<TerminalAuditReconciliation, RuntimeError>> {
            self.ledger.reconcile_terminal(pending, result)
        }
    }

    struct InsertThenPendingAuditSink {
        ledger: LedgerAuditSink,
    }

    impl DurableAuditSink for InsertThenPendingAuditSink {
        fn commit_started<'a>(
            &'a self,
            event: &'a DurableAuditEvent,
            challenge: DurableAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableAuditReservation, RuntimeError>> {
            self.ledger
                .rows
                .lock()
                .unwrap()
                .push((event.binding(), None));
            Box::pin(async move {
                let _challenge = challenge;
                std::future::pending().await
            })
        }

        fn commit_terminal<'a>(
            &'a self,
            event: &'a DurableTerminalAuditEvent,
            challenge: DurableTerminalAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableTerminalAuditReceipt, RuntimeError>> {
            self.ledger.commit_terminal(event, challenge)
        }

        fn reconcile_terminal(
            &self,
            pending: PendingTerminalAuditRecord,
            result: TerminalAuditResult,
        ) -> BoxFuture<'_, Result<TerminalAuditReconciliation, RuntimeError>> {
            self.ledger.reconcile_terminal(pending, result)
        }
    }

    struct CrossCallTerminalReceiptSink {
        ledger: LedgerAuditSink,
        first_receipt: Mutex<Option<(TerminalAuditEventBinding, Arc<()>)>>,
    }

    impl DurableAuditSink for CrossCallTerminalReceiptSink {
        fn commit_started<'a>(
            &'a self,
            event: &'a DurableAuditEvent,
            challenge: DurableAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableAuditReservation, RuntimeError>> {
            self.ledger.commit_started(event, challenge)
        }

        fn commit_terminal<'a>(
            &'a self,
            event: &'a DurableTerminalAuditEvent,
            challenge: DurableTerminalAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableTerminalAuditReceipt, RuntimeError>> {
            Box::pin(async move {
                let mut receipt = self.ledger.commit_terminal(event, challenge).await?;
                let mut first = self.first_receipt.lock().unwrap();
                if let Some((binding, capability)) = first.as_ref() {
                    receipt.binding = *binding;
                    receipt.terminal_capability = Arc::clone(capability);
                } else {
                    *first = Some((receipt.binding, Arc::clone(&receipt.terminal_capability)));
                }
                Ok(receipt)
            })
        }

        fn reconcile_terminal(
            &self,
            pending: PendingTerminalAuditRecord,
            result: TerminalAuditResult,
        ) -> BoxFuture<'_, Result<TerminalAuditReconciliation, RuntimeError>> {
            self.ledger.reconcile_terminal(pending, result)
        }
    }

    struct PendingAuditSink;

    impl DurableAuditSink for PendingAuditSink {
        fn commit_started<'a>(
            &'a self,
            _event: &'a DurableAuditEvent,
            _challenge: DurableAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableAuditReservation, RuntimeError>> {
            Box::pin(std::future::pending())
        }

        fn commit_terminal<'a>(
            &'a self,
            _event: &'a DurableTerminalAuditEvent,
            _challenge: DurableTerminalAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableTerminalAuditReceipt, RuntimeError>> {
            Box::pin(std::future::pending())
        }

        fn reconcile_terminal(
            &self,
            _pending: PendingTerminalAuditRecord,
            _result: TerminalAuditResult,
        ) -> BoxFuture<'_, Result<TerminalAuditReconciliation, RuntimeError>> {
            Box::pin(std::future::pending())
        }
    }

    struct DropNotifyingAuditSink {
        drops: Arc<AtomicU64>,
    }

    struct DropNotifyingPending {
        _challenge: DurableAuditChallenge,
        drops: Arc<AtomicU64>,
    }

    impl Future for DropNotifyingPending {
        type Output = Result<DurableAuditReservation, RuntimeError>;

        fn poll(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<Self::Output> {
            Poll::Pending
        }
    }

    impl Drop for DropNotifyingPending {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl DurableAuditSink for DropNotifyingAuditSink {
        fn commit_started<'a>(
            &'a self,
            _event: &'a DurableAuditEvent,
            challenge: DurableAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableAuditReservation, RuntimeError>> {
            Box::pin(DropNotifyingPending {
                _challenge: challenge,
                drops: Arc::clone(&self.drops),
            })
        }

        fn commit_terminal<'a>(
            &'a self,
            _event: &'a DurableTerminalAuditEvent,
            _challenge: DurableTerminalAuditChallenge,
        ) -> BoxFuture<'a, Result<DurableTerminalAuditReceipt, RuntimeError>> {
            Box::pin(std::future::pending())
        }

        fn reconcile_terminal(
            &self,
            _pending: PendingTerminalAuditRecord,
            _result: TerminalAuditResult,
        ) -> BoxFuture<'_, Result<TerminalAuditReconciliation, RuntimeError>> {
            Box::pin(std::future::pending())
        }
    }

    fn validated_managed_plan_for_audit(
        request: &RuntimeRequest,
        identity: &SnapshotIdentity,
        generation: PolicyGeneration,
        clock: Arc<dyn Clock>,
    ) -> ValidatedManagedPlan {
        let credential_id = StableId::new("credential").unwrap();
        let credential_ref =
            CredentialRef::new(identity.clone(), credential_id.clone(), 1).unwrap();
        let plan = forwarding_plan_with_credential(
            identity.clone(),
            generation,
            request.binding().unwrap(),
            credential_ref,
        );
        let handle_id = StableId::new("handle").unwrap();
        let deployment_id = StableId::new("deployment").unwrap();
        let workload_id = StableId::new("workload").unwrap();
        let trusted_enforcer_id = StableId::new("enforcer").unwrap();
        let nonce = [7; 32];
        let expires_at_unix_millis = 500;
        let binding = ReleaseHandleBinding::compute(ReleaseHandleBindingInput {
            request_binding: request.binding().unwrap(),
            plan_binding: plan.binding(),
            deployment_id: &deployment_id,
            workload_id: &workload_id,
            trusted_enforcer_id: &trusted_enforcer_id,
            policy_generation: generation,
            credential_id: &credential_id,
            material_version: 1,
            handle_id: &handle_id,
            handle_version: 1,
            origin: plan.origin(),
            route: plan.route(),
            origin_security: plan.origin_security(),
            nonce,
            expires_at_unix_ms: expires_at_unix_millis,
        })
        .unwrap();
        ValidatedManagedPlan {
            plan,
            snapshot_lease: empty_snapshot_lease(identity, generation),
            request_brand: Arc::clone(&request.brand),
            request_revision: request.revision,
            body_representation: request.representation,
            request_binding: request.binding().unwrap(),
            release_handles: vec![ManagedReleaseHandle {
                credential_id,
                material_version: 1,
                handle_id,
                handle_version: 1,
                binding,
            }],
            deployment_id,
            workload_id,
            trusted_enforcer_id,
            nonce,
            expires_at_unix_millis,
            generation,
            capability: Arc::new(()),
            maximum_lease_millis: 1_000,
            request_clock: clock,
            absolute_deadline_millis: request.absolute_deadline_millis,
            managed_network_policy: test_managed_network_policy(generation),
        }
    }

    #[test]
    fn terminal_audit_live_and_recovery_paths_enforce_exact_once_cas() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let runtime_request = request(clock.clone());
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = validated_managed_plan_for_audit(
            &runtime_request,
            &identity,
            generation,
            clock.clone(),
        );
        let sink = Arc::new(LedgerAuditSink::default());
        let acceptance = ready(plan.commit_audit(
            StableId::new("terminal-live").unwrap(),
            &runtime_request,
            &FakeExpiry { now: 100 },
            sink.clone(),
        ))
        .unwrap();
        let pending = acceptance.event.pending_terminal_record();
        assert!(sink.pending(pending.started_event_binding()));
        let permit = plan
            .accept_audit_receipt(&runtime_request, acceptance, &FakeExpiry { now: 100 })
            .unwrap();
        let unrelated_sink = Arc::new(LedgerAuditSink::default());
        let receipt = ready(permit.commit_terminal(TerminalAuditResult::Completed)).unwrap();
        assert_eq!(
            receipt.binding(),
            pending
                .terminal_binding(TerminalAuditResult::Completed)
                .unwrap()
        );
        assert!(unrelated_sink.rows.lock().unwrap().is_empty());

        let restarted = sink.clone();
        let pending =
            PendingTerminalAuditRecord::from_started_event_binding(pending.started_event_binding());
        assert_eq!(
            ready(restarted.reconcile_terminal(pending, TerminalAuditResult::Completed)).unwrap(),
            TerminalAuditReconciliation::AlreadyCommitted
        );
        let conflicting = TerminalAuditResult::Failed {
            reason: DecisionReason::new(DecisionReasonCategory::Transport, 9),
        };
        assert_eq!(
            ready(restarted.reconcile_terminal(pending, conflicting)),
            Err(RuntimeError::AuditConflict)
        );
        let absent = PendingTerminalAuditRecord {
            started_event_binding: AuditEventBinding::from_wire(&"11".repeat(32)).unwrap(),
        };
        assert_eq!(
            ready(restarted.reconcile_terminal(absent, TerminalAuditResult::Completed)),
            Err(RuntimeError::ServiceFailure)
        );
        assert_eq!(
            ready(
                LedgerAuditSink::default()
                    .reconcile_terminal(pending, TerminalAuditResult::Completed,)
            ),
            Err(RuntimeError::ServiceFailure)
        );
    }

    #[test]
    fn dropped_obligation_leaves_pending_for_restart_reconciliation() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let runtime_request = request(clock.clone());
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = validated_managed_plan_for_audit(&runtime_request, &identity, generation, clock);
        let sink = Arc::new(LedgerAuditSink::default());
        let acceptance = ready(plan.commit_audit(
            StableId::new("terminal-dropped").unwrap(),
            &runtime_request,
            &FakeExpiry { now: 100 },
            sink.clone(),
        ))
        .unwrap();
        let pending = acceptance.event.pending_terminal_record();
        drop(
            plan.accept_audit_receipt(&runtime_request, acceptance, &FakeExpiry { now: 100 })
                .unwrap(),
        );
        assert!(sink.pending(pending.started_event_binding()));
        assert_eq!(
            ready(sink.reconcile_terminal(
                pending,
                TerminalAuditResult::Cancelled {
                    reason: DecisionReason::new(DecisionReasonCategory::Audit, 1),
                }
            ))
            .unwrap(),
            TerminalAuditReconciliation::Committed
        );
    }

    #[test]
    fn terminal_obligation_rejects_wrong_request_and_foreign_snapshot() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let runtime_request = request(clock.clone());
        let wrong_request = request(clock.clone());
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = validated_managed_plan_for_audit(&runtime_request, &identity, generation, clock);

        let wrong_sink = Arc::new(LedgerAuditSink::default());
        let acceptance = ready(plan.commit_audit(
            StableId::new("terminal-wrong-request").unwrap(),
            &runtime_request,
            &FakeExpiry { now: 100 },
            wrong_sink.clone(),
        ))
        .unwrap();
        let pending = acceptance.event.pending_terminal_record();
        assert!(matches!(
            plan.accept_audit_receipt(&wrong_request, acceptance, &FakeExpiry { now: 100 },),
            Err(RuntimeError::BindingMismatch)
        ));
        assert!(wrong_sink.pending(pending.started_event_binding()));

        let foreign_sink = Arc::new(LedgerAuditSink::default());
        let acceptance = ready(plan.commit_audit(
            StableId::new("terminal-foreign-snapshot").unwrap(),
            &runtime_request,
            &FakeExpiry { now: 100 },
            foreign_sink.clone(),
        ))
        .unwrap();
        let mut permit = plan
            .accept_audit_receipt(&runtime_request, acceptance, &FakeExpiry { now: 100 })
            .unwrap();
        permit.terminal_obligation.snapshot_identity = SnapshotIdentity::new();
        assert!(matches!(
            ready(permit.commit_terminal(TerminalAuditResult::Completed)),
            Err(RuntimeError::AuditMismatch)
        ));
    }

    #[test]
    fn terminal_commit_uses_fresh_bounded_window_after_request_deadline() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let runtime_request = request(clock.clone());
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = validated_managed_plan_for_audit(
            &runtime_request,
            &identity,
            generation,
            clock.clone(),
        );
        let sink = Arc::new(LedgerAuditSink::default());
        let acceptance = ready(plan.commit_audit(
            StableId::new("terminal-after-request-deadline").unwrap(),
            &runtime_request,
            &FakeExpiry { now: 100 },
            sink.clone(),
        ))
        .unwrap();
        let permit = plan
            .accept_audit_receipt(&runtime_request, acceptance, &FakeExpiry { now: 100 })
            .unwrap();
        clock.set_monotonic(runtime_request.absolute_deadline_millis());

        let result = TerminalAuditResult::Failed {
            reason: DecisionReason::new(DecisionReasonCategory::Expired, 1),
        };
        assert!(ready(permit.commit_terminal(result)).is_ok());
        assert_eq!(
            terminal_audit_deadline(clock.as_ref()),
            runtime_request
                .absolute_deadline_millis()
                .saturating_add(TERMINAL_AUDIT_COMMIT_MILLIS)
        );
        clock.set_monotonic(u64::MAX);
        assert_eq!(terminal_audit_deadline(clock.as_ref()), u64::MAX);
    }

    #[test]
    fn terminal_pending_capacity_denies_before_redemption_and_never_evicts() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let runtime_request = request(clock.clone());
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = validated_managed_plan_for_audit(&runtime_request, &identity, generation, clock);
        let sink = Arc::new(LedgerAuditSink::new(1));
        let first = ready(plan.commit_audit(
            StableId::new("capacity-first").unwrap(),
            &runtime_request,
            &FakeExpiry { now: 100 },
            sink.clone(),
        ))
        .unwrap();
        let first_pending = first.event.pending_terminal_record();
        assert!(matches!(
            ready(plan.commit_audit(
                StableId::new("capacity-second").unwrap(),
                &runtime_request,
                &FakeExpiry { now: 100 },
                sink.clone(),
            )),
            Err(RuntimeError::LimitExceeded)
        ));
        assert!(sink.pending(first_pending.started_event_binding()));
        let permit = plan
            .accept_audit_receipt(&runtime_request, first, &FakeExpiry { now: 100 })
            .unwrap();
        ready(permit.commit_terminal(TerminalAuditResult::Completed)).unwrap();
        assert!(!sink.pending(first_pending.started_event_binding()));

        let second = ready(plan.commit_audit(
            StableId::new("capacity-after-completion").unwrap(),
            &runtime_request,
            &FakeExpiry { now: 100 },
            sink.clone(),
        ))
        .unwrap();
        let second_pending = second.event.pending_terminal_record();
        assert!(sink.pending(second_pending.started_event_binding()));
        let rows = sink.rows.lock().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows[0].1.is_some());
    }

    #[test]
    fn durable_failpoints_leave_reconcilable_started_and_terminal_rows() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let runtime_request = request(clock.clone());
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = validated_managed_plan_for_audit(&runtime_request, &identity, generation, clock);

        let started_ledger = LedgerAuditSink::new(1);
        let started_failure = Arc::new(FailingLedgerAuditSink {
            ledger: started_ledger.clone(),
            fail_started_after_insert: true,
            fail_terminal_after_commit: false,
        });
        assert!(matches!(
            ready(plan.commit_audit(
                StableId::new("started-failpoint").unwrap(),
                &runtime_request,
                &FakeExpiry { now: 100 },
                started_failure,
            )),
            Err(RuntimeError::ServiceFailure)
        ));
        let recovered = PendingTerminalAuditRecord::from_started_event_binding(
            started_ledger.first_started_binding().unwrap(),
        );
        assert_eq!(
            ready(started_ledger.reconcile_terminal(
                recovered,
                TerminalAuditResult::Cancelled {
                    reason: DecisionReason::new(DecisionReasonCategory::Audit, 2),
                },
            ))
            .unwrap(),
            TerminalAuditReconciliation::Committed
        );

        let terminal_ledger = LedgerAuditSink::new(1);
        let terminal_failure = Arc::new(FailingLedgerAuditSink {
            ledger: terminal_ledger.clone(),
            fail_started_after_insert: false,
            fail_terminal_after_commit: true,
        });
        let acceptance = ready(plan.commit_audit(
            StableId::new("terminal-failpoint").unwrap(),
            &runtime_request,
            &FakeExpiry { now: 100 },
            terminal_failure,
        ))
        .unwrap();
        let recovered =
            PendingTerminalAuditRecord::from_started_event_binding(acceptance.event.binding());
        let permit = plan
            .accept_audit_receipt(&runtime_request, acceptance, &FakeExpiry { now: 100 })
            .unwrap();
        assert!(matches!(
            ready(permit.commit_terminal(TerminalAuditResult::Completed)),
            Err(RuntimeError::ServiceFailure)
        ));
        assert_eq!(
            ready(terminal_ledger.reconcile_terminal(recovered, TerminalAuditResult::Completed,))
                .unwrap(),
            TerminalAuditReconciliation::AlreadyCommitted
        );
    }

    #[test]
    fn durable_receipt_substitution_fails_closed_after_commit() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let runtime_request = request(clock.clone());
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = validated_managed_plan_for_audit(&runtime_request, &identity, generation, clock);

        let started_ledger = LedgerAuditSink::default();
        let started_sink = Arc::new(SubstitutingReceiptAuditSink {
            ledger: started_ledger.clone(),
            started: true,
            terminal: false,
        });
        assert!(matches!(
            ready(plan.commit_audit(
                StableId::new("substituted-started-receipt").unwrap(),
                &runtime_request,
                &FakeExpiry { now: 100 },
                started_sink,
            )),
            Err(RuntimeError::AuditMismatch)
        ));
        let started_pending = PendingTerminalAuditRecord::from_started_event_binding(
            started_ledger.first_started_binding().unwrap(),
        );
        assert_eq!(
            ready(started_ledger.reconcile_terminal(
                started_pending,
                TerminalAuditResult::Cancelled {
                    reason: DecisionReason::new(DecisionReasonCategory::Audit, 3),
                },
            ))
            .unwrap(),
            TerminalAuditReconciliation::Committed
        );

        let terminal_ledger = LedgerAuditSink::default();
        let terminal_sink = Arc::new(SubstitutingReceiptAuditSink {
            ledger: terminal_ledger.clone(),
            started: false,
            terminal: true,
        });
        let acceptance = ready(plan.commit_audit(
            StableId::new("substituted-terminal-receipt").unwrap(),
            &runtime_request,
            &FakeExpiry { now: 100 },
            terminal_sink,
        ))
        .unwrap();
        let pending = acceptance.event.pending_terminal_record();
        let permit = plan
            .accept_audit_receipt(&runtime_request, acceptance, &FakeExpiry { now: 100 })
            .unwrap();
        assert!(matches!(
            ready(permit.commit_terminal(TerminalAuditResult::Completed)),
            Err(RuntimeError::AuditMismatch)
        ));
        assert_eq!(
            ready(terminal_ledger.reconcile_terminal(pending, TerminalAuditResult::Completed,))
                .unwrap(),
            TerminalAuditReconciliation::AlreadyCommitted
        );
    }

    #[test]
    fn cross_call_terminal_receipt_swap_is_rejected() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let runtime_request = request(clock.clone());
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = validated_managed_plan_for_audit(&runtime_request, &identity, generation, clock);
        let ledger = LedgerAuditSink::default();
        let sink = Arc::new(CrossCallTerminalReceiptSink {
            ledger: ledger.clone(),
            first_receipt: Mutex::new(None),
        });

        let first = ready(plan.commit_audit(
            StableId::new("terminal-swap-first").unwrap(),
            &runtime_request,
            &FakeExpiry { now: 100 },
            sink.clone(),
        ))
        .unwrap();
        let second = ready(plan.commit_audit(
            StableId::new("terminal-swap-second").unwrap(),
            &runtime_request,
            &FakeExpiry { now: 100 },
            sink,
        ))
        .unwrap();
        let second_pending = second.event.pending_terminal_record();
        let first_permit = plan
            .accept_audit_receipt(&runtime_request, first, &FakeExpiry { now: 100 })
            .unwrap();
        let second_permit = plan
            .accept_audit_receipt(&runtime_request, second, &FakeExpiry { now: 100 })
            .unwrap();
        ready(first_permit.commit_terminal(TerminalAuditResult::Completed)).unwrap();
        assert!(matches!(
            ready(second_permit.commit_terminal(TerminalAuditResult::Completed)),
            Err(RuntimeError::AuditMismatch)
        ));
        assert_eq!(
            ready(ledger.reconcile_terminal(second_pending, TerminalAuditResult::Completed,))
                .unwrap(),
            TerminalAuditReconciliation::AlreadyCommitted
        );
    }

    #[test]
    fn cancelling_after_started_insert_leaves_reconcilable_pending_row() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let runtime_request = request(clock.clone());
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = validated_managed_plan_for_audit(&runtime_request, &identity, generation, clock);
        let ledger = LedgerAuditSink::default();
        let sink = Arc::new(InsertThenPendingAuditSink {
            ledger: ledger.clone(),
        });
        let mut commit = plan.commit_audit(
            StableId::new("cancel-after-started-insert").unwrap(),
            &runtime_request,
            &FakeExpiry { now: 100 },
            sink,
        );
        assert!(
            commit
                .as_mut()
                .poll(&mut Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        drop(commit);
        let pending = PendingTerminalAuditRecord::from_started_event_binding(
            ledger.first_started_binding().unwrap(),
        );
        assert_eq!(
            ready(ledger.reconcile_terminal(
                pending,
                TerminalAuditResult::Cancelled {
                    reason: DecisionReason::new(DecisionReasonCategory::Audit, 4),
                },
            ))
            .unwrap(),
            TerminalAuditReconciliation::Committed
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn audit_receipt_rejects_plan_and_request_swap() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let first_request = request(clock.clone());
        let second_request = request(clock.clone());
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let base = forwarding_plan(
            identity.clone(),
            generation,
            first_request.binding().unwrap(),
        );
        let release_handle = || ManagedReleaseHandle {
            credential_id: StableId::new("credential").unwrap(),
            material_version: 1,
            handle_id: StableId::new("handle").unwrap(),
            handle_version: 1,
            binding: ReleaseHandleBinding::from_wire(&"00".repeat(32)).unwrap(),
        };
        let first = ValidatedManagedPlan {
            plan: base.clone(),
            snapshot_lease: empty_snapshot_lease(&identity, generation),
            request_brand: Arc::clone(&first_request.brand),
            request_revision: first_request.revision,
            body_representation: first_request.representation,
            request_binding: first_request.binding().unwrap(),
            release_handles: vec![release_handle()],
            deployment_id: StableId::new("deployment").unwrap(),
            workload_id: StableId::new("workload").unwrap(),
            trusted_enforcer_id: StableId::new("enforcer").unwrap(),
            nonce: [7; 32],
            expires_at_unix_millis: 500,
            generation,
            capability: Arc::new(()),
            maximum_lease_millis: 1_000,
            request_clock: clock.clone(),
            absolute_deadline_millis: first_request.absolute_deadline_millis,
            managed_network_policy: test_managed_network_policy(generation),
        };
        assert_eq!(
            first.stage_deadline_millis(ExecutionStage::Connect),
            Ok(101)
        );
        let second = ValidatedManagedPlan {
            plan: base,
            snapshot_lease: empty_snapshot_lease(&identity, generation),
            request_brand: Arc::clone(&second_request.brand),
            request_revision: second_request.revision,
            body_representation: second_request.representation,
            request_binding: second_request.binding().unwrap(),
            release_handles: vec![release_handle()],
            deployment_id: StableId::new("deployment").unwrap(),
            workload_id: StableId::new("workload").unwrap(),
            trusted_enforcer_id: StableId::new("enforcer").unwrap(),
            nonce: [7; 32],
            expires_at_unix_millis: 500,
            generation,
            capability: Arc::new(()),
            maximum_lease_millis: 1_000,
            request_clock: clock.clone(),
            absolute_deadline_millis: second_request.absolute_deadline_millis,
            managed_network_policy: test_managed_network_policy(generation),
        };
        let accepting_sink: Arc<dyn DurableAuditSink> = Arc::new(AcceptingAuditSink);
        let acceptance = ready(first.commit_audit(
            StableId::new("accepted-event").unwrap(),
            &first_request,
            &FakeExpiry { now: 100 },
            Arc::clone(&accepting_sink),
        ))
        .unwrap();
        let permit = first
            .accept_audit_receipt(&first_request, acceptance, &FakeExpiry { now: 100 })
            .unwrap();
        assert!(permit.belongs_to(&first));
        assert_eq!(permit.validate_authority(&FakeExpiry { now: 499 }), Ok(()));
        assert_eq!(
            permit.validate_authority(&FakeExpiry { now: 500 }),
            Err(RuntimeError::DeadlineExceeded)
        );

        let held_acceptance = ready(first.commit_audit(
            StableId::new("held-event").unwrap(),
            &first_request,
            &FakeExpiry { now: 100 },
            Arc::clone(&accepting_sink),
        ))
        .unwrap();
        assert!(matches!(
            first.accept_audit_receipt(&first_request, held_acceptance, &FakeExpiry { now: 500 },),
            Err(RuntimeError::DeadlineExceeded)
        ));

        let (event, challenge) = first
            .audit_challenge(
                StableId::new("event").unwrap(),
                &first_request,
                Arc::clone(&accepting_sink),
            )
            .unwrap();
        let reservation = challenge.acknowledge();
        let (other_event, _) = first
            .audit_challenge(
                StableId::new("other-event").unwrap(),
                &first_request,
                Arc::clone(&accepting_sink),
            )
            .unwrap();
        assert!(matches!(
            first.accept_audit_receipt(
                &first_request,
                DurableAuditAcceptance {
                    event: other_event,
                    receipt: reservation.started_receipt,
                    terminal_obligation: reservation.terminal_obligation,
                },
                &FakeExpiry { now: 100 },
            ),
            Err(RuntimeError::AuditMismatch)
        ));

        let (_, challenge) = first
            .audit_challenge(
                StableId::new("event").unwrap(),
                &first_request,
                Arc::clone(&accepting_sink),
            )
            .unwrap();
        let reservation = challenge.acknowledge();
        assert!(matches!(
            second.accept_audit_receipt(
                &second_request,
                DurableAuditAcceptance {
                    event,
                    receipt: reservation.started_receipt,
                    terminal_obligation: reservation.terminal_obligation,
                },
                &FakeExpiry { now: 100 },
            ),
            Err(RuntimeError::AuditMismatch)
        ));

        let empty_plan = forwarding_plan(
            identity.clone(),
            generation,
            first_request.binding().unwrap(),
        );
        let empty = ValidatedManagedPlan {
            plan: empty_plan,
            snapshot_lease: empty_snapshot_lease(&identity, generation),
            request_brand: Arc::clone(&first_request.brand),
            request_revision: first_request.revision,
            body_representation: first_request.representation,
            request_binding: first_request.binding().unwrap(),
            release_handles: Vec::new(),
            deployment_id: StableId::new("deployment").unwrap(),
            workload_id: StableId::new("workload").unwrap(),
            trusted_enforcer_id: StableId::new("enforcer").unwrap(),
            nonce: [7; 32],
            expires_at_unix_millis: 500,
            generation,
            capability: Arc::new(()),
            maximum_lease_millis: 1_000,
            request_clock: clock.clone(),
            absolute_deadline_millis: first_request.absolute_deadline_millis,
            managed_network_policy: test_managed_network_policy(generation),
        };
        let empty_acceptance = ready(empty.commit_audit(
            StableId::new("empty-event").unwrap(),
            &first_request,
            &FakeExpiry { now: 100 },
            Arc::clone(&accepting_sink),
        ))
        .unwrap();
        assert!(matches!(
            empty.accept_audit_receipt(&first_request, empty_acceptance, &FakeExpiry { now: 100 },),
            Err(RuntimeError::InvalidInput)
        ));

        let mut pending = first.commit_audit(
            StableId::new("timeout-event").unwrap(),
            &first_request,
            &FakeExpiry { now: 100 },
            Arc::new(PendingAuditSink),
        );
        clock.set_monotonic(first_request.absolute_deadline_millis());
        assert!(matches!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(std::task::Waker::noop())),
            Poll::Ready(Err(RuntimeError::DeadlineExceeded))
        ));
        assert_eq!(
            permit.validate_authority(&FakeExpiry { now: 100 }),
            Err(RuntimeError::DeadlineExceeded)
        );
    }

    #[test]
    fn cancelling_audit_commit_drops_pending_sink_capability() {
        let clock = Arc::new(FakeClock::new(1, 10));
        let runtime_request = request(clock.clone());
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = ValidatedManagedPlan {
            plan: forwarding_plan(
                identity.clone(),
                generation,
                runtime_request.binding().unwrap(),
            ),
            snapshot_lease: empty_snapshot_lease(&identity, generation),
            request_brand: Arc::clone(&runtime_request.brand),
            request_revision: runtime_request.revision,
            body_representation: runtime_request.representation,
            request_binding: runtime_request.binding().unwrap(),
            release_handles: Vec::new(),
            deployment_id: StableId::new("deployment").unwrap(),
            workload_id: StableId::new("workload").unwrap(),
            trusted_enforcer_id: StableId::new("enforcer").unwrap(),
            nonce: [9; 32],
            expires_at_unix_millis: 500,
            generation,
            capability: Arc::new(()),
            maximum_lease_millis: 1_000,
            request_clock: clock,
            absolute_deadline_millis: runtime_request.absolute_deadline_millis,
            managed_network_policy: test_managed_network_policy(generation),
        };
        let drops = Arc::new(AtomicU64::new(0));
        let sink = Arc::new(DropNotifyingAuditSink {
            drops: Arc::clone(&drops),
        });
        let mut pending = plan.commit_audit(
            StableId::new("cancelled-event").unwrap(),
            &runtime_request,
            &FakeExpiry { now: 100 },
            sink,
        );
        assert!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        drop(pending);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }
}
