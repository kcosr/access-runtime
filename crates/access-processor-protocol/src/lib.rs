//! Strict semantic processor protocol v2 metadata contracts.
//!
//! This crate owns the JSON metadata data-transfer objects, attachment
//! descriptors, capability negotiation, and invocation/result/finalization
//! validation for the unified processor protocol. It does not own sockets,
//! subprocesses, session framing, product configuration, or application
//! schemas.
//!
//! Every message is decoded strictly: unknown and duplicate JSON object keys,
//! `null` in place of an absent optional field, unknown discriminants, and
//! out-of-bound identifiers, codes, lists, and integers are rejected before
//! any semantic validation runs. The fixed ceilings live in [`bounds`];
//! negotiated session limits can only lower them.
//!
//! Errors never carry payloads, header values, identities, or raw parser
//! text; every [`ProtocolError`] is a fixed classification.

use std::error::Error;
use std::fmt::{self, Display, Formatter};

mod applicability;
mod attachments;
pub mod bounds;
mod codec;
mod control;
mod cross;
mod finalization;
mod invocation;
pub mod jsonl;
mod registry;
mod result;
mod sequence;
mod session;

pub use applicability::{
    AcceptedScopeContract, ActiveProfileSelection, ApplicabilityContext, ApplicabilityDecision,
    ApplicabilityScopeBinding, ApplicabilityUnitKind, ConnectionContext, ScopeParserContract,
    ScopeTransportGrant, UnknownPolicy,
};
pub use attachments::{
    AttachmentDescriptor, AttachmentKind, AttachmentReferences, SensitiveAttachments,
    SensitiveBytes, validate_descriptors,
};
pub use codec::{Message, Nullable, decode, encode};
pub use control::{
    Cancel, CancelReason, OperationCounts, ProtocolErrorCode, ProtocolErrorMessage, Shutdown,
    ShutdownAck, ShutdownMode,
};
pub use cross::{
    AcceptedEffects, ProtocolLimits, ValidatedInvocation, ValidatedResult,
    validate_allowed_narrowing, validate_invocation, validate_result,
    validate_result_attachment_region, validate_result_attachments,
};
pub use finalization::{
    AbortReason, Finalize, FinalizeAck, FinalizeAction, FinalizeState, FinalizeTag,
    ForwardingOutcome,
};
pub use invocation::{
    AccessContextPayload, Completeness, ContentDescriptor, DeliveryCompletePayload,
    DeliveryOutcome, Destination, EndStream, EndStreamError, EnvelopeKind, Framing, FramingProfile,
    GroupProjection, Header, HttpBodyChunkPayload, HttpDirection, HttpHeadPayload,
    HttpRequestPayload, HttpResponsePayload, HttpTrailersPayload, HttpVersion, IdentityProjection,
    Invocation, InvocationInput, LogicalMessagePayload, MessageType, ObservationIntegrity, Origin,
    Payload, Peer, PrincipalKindProjection, PrincipalProjection, Provenance, PublicationState,
    RepresentationFacts, Revision, Scheme, SourceCompletePayload, SourceOutcome, StreamDirection,
    StreamSourceCompletePayload, StreamViewCompletePayload, StreamViewOutcome, TrailerProjection,
    UpgradeFact, ViewCompletePayload, ViewOutcome,
};
pub use registry::{
    CodeClass, KnownErrorCode, KnownReasonCode, classify_error_code, classify_reason_code,
    error_code_label, reason_code_label,
};
pub use result::{
    Connection, Coverage, CoverageStatus, FORBIDDEN_SYNTHETIC_HEADERS, FailureError,
    ObservationRejection, OutputValue, Replacement, ResultMessage, ResultTag, StreamDisposition,
    Synthetic, SyntheticHttpResponse, SyntheticMessage, SyntheticServerMessages,
};
pub use sequence::{SequenceError, SequenceKey, SequenceTracker};
pub use session::{
    Acknowledgement, ActiveBinding, AllowedEffects, Binding, CallerIdentity, CoverageRequirement,
    Delivery, Direction, Enforcement, Event, Feature, FinalizationGrant, Flow, Hello, HelloAck,
    MAX_SYNTHETIC_SERVER_MESSAGES, NegotiatedSession, ObservationLimits, ObservationView,
    ObserveBinding, Operation, OutputGrant, OutputType, ReplacementGrant, ReplacementTarget,
    Representation, SessionClass, SessionIdentity, SessionLimits, Stage, SyntheticKind, ViewClass,
    derive_required_features, negotiate, validate_reconnect,
};

/// Semantic processing protocol version implemented by this crate.
pub const PROCESSING_PROTOCOL_VERSION: u16 = 2;

/// A fixed, secret-free protocol failure classification.
///
/// Variants are stable wire-independent classes; their snake-case names are
/// the `expected_error` vocabulary of the shared golden corpus.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum ProtocolError {
    /// Metadata exceeds its byte bound.
    MetadataTooLarge,
    /// Metadata is not well-formed UTF-8 JSON.
    InvalidJson,
    /// A JSON object repeats a key.
    DuplicateKey,
    /// A JSON object carries a key the message does not define.
    UnknownField,
    /// A required field is absent.
    MissingField,
    /// A discriminant is outside its closed set.
    UnknownDiscriminant,
    /// A field has the wrong JSON type, an out-of-range number, or `null`
    /// where a value is required.
    InvalidValue,
    /// The message `type` does not match the expected message.
    WrongMessageType,
    /// The processing protocol version is not the negotiated version.
    UnsupportedVersion,
    /// An identifier is empty, oversized, or outside printable ASCII.
    InvalidIdentifier,
    /// A registered code is outside its exact grammar or bound.
    InvalidCode,
    /// A header name or value is invalid or oversized.
    InvalidHeader,
    /// A checked identity, execution-context, peer, or destination value is
    /// invalid.
    InvalidCheckedValue,
    /// A list, count, or byte value exceeds its ceiling.
    LimitExceeded,
    /// A list repeats an element that must be unique.
    DuplicateEntry,
    /// Session limits are incoherent or exceed fixed ceilings.
    InvalidLimits,
    /// A binding declaration is inconsistent with its operation or class.
    InvalidBinding,
    /// Required features differ from the union derived from binding grants
    /// or were not echoed exactly.
    FeatureMismatch,
    /// A hello acknowledgement raised a limit or accepted an unknown binding.
    InvalidNegotiation,
    /// A reduced limit does not cover an accepted binding's maxima.
    LimitNotCovered,
    /// A reconnect did not reproduce the activated effective contract.
    ContractMismatch,
    /// Invocation fields form an impossible or unsupported combination.
    InvalidInvocation,
    /// The payload variant is not compatible with the event.
    PayloadEventMismatch,
    /// The stage is not compatible with the event or synthetic output.
    InvalidStage,
    /// The observation view is missing, forbidden, or incompatible.
    InvalidView,
    /// The invocation names a binding, operation, event, or stage the session
    /// did not negotiate.
    UnknownBinding,
    /// Invocation authority is wider than its session binding, or a result
    /// effect is wider than its negotiated authority.
    CapabilityElevation,
    /// An attachment descriptor, reference, or kind is invalid.
    InvalidAttachment,
    /// Attachment descriptors do not consume the raw region exactly.
    AttachmentLengthMismatch,
    /// Attachment count or byte bounds were exceeded.
    AttachmentLimitExceeded,
    /// Result fields form an illegal combination.
    InvalidResult,
    /// A result's event, operation, or unit identity does not match the
    /// pending invocation.
    IdentityMismatch,
    /// A result's basis revision does not match the current revision.
    StaleRevision,
    /// A result belongs to the other operation family.
    WrongResultClass,
    /// A finalization-required result omitted `prepared`, or a result
    /// declared it without the grant.
    InvalidPrepared,
    /// Coverage is missing when required or present when forbidden.
    InvalidCoverage,
    /// A synthetic output is malformed, not granted, or not stage-valid.
    InvalidSynthetic,
    /// A synthetic text message is not UTF-8.
    InvalidText,
    /// Finalization message fields form an illegal combination.
    InvalidFinalization,
    /// JSON output serialization failed or exceeded the metadata bound.
    EncodingFailed,
}

impl ProtocolError {
    /// Returns the stable snake-case class name used by the golden corpus.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::MetadataTooLarge => "metadata_too_large",
            Self::InvalidJson => "invalid_json",
            Self::DuplicateKey => "duplicate_key",
            Self::UnknownField => "unknown_field",
            Self::MissingField => "missing_field",
            Self::UnknownDiscriminant => "unknown_discriminant",
            Self::InvalidValue => "invalid_value",
            Self::WrongMessageType => "wrong_message_type",
            Self::UnsupportedVersion => "unsupported_version",
            Self::InvalidIdentifier => "invalid_identifier",
            Self::InvalidCode => "invalid_code",
            Self::InvalidHeader => "invalid_header",
            Self::InvalidCheckedValue => "invalid_checked_value",
            Self::LimitExceeded => "limit_exceeded",
            Self::DuplicateEntry => "duplicate_entry",
            Self::InvalidLimits => "invalid_limits",
            Self::InvalidBinding => "invalid_binding",
            Self::FeatureMismatch => "feature_mismatch",
            Self::InvalidNegotiation => "invalid_negotiation",
            Self::LimitNotCovered => "limit_not_covered",
            Self::ContractMismatch => "contract_mismatch",
            Self::InvalidInvocation => "invalid_invocation",
            Self::PayloadEventMismatch => "payload_event_mismatch",
            Self::InvalidStage => "invalid_stage",
            Self::InvalidView => "invalid_view",
            Self::UnknownBinding => "unknown_binding",
            Self::CapabilityElevation => "capability_elevation",
            Self::InvalidAttachment => "invalid_attachment",
            Self::AttachmentLengthMismatch => "attachment_length_mismatch",
            Self::AttachmentLimitExceeded => "attachment_limit_exceeded",
            Self::InvalidResult => "invalid_result",
            Self::IdentityMismatch => "identity_mismatch",
            Self::StaleRevision => "stale_revision",
            Self::WrongResultClass => "wrong_result_class",
            Self::InvalidPrepared => "invalid_prepared",
            Self::InvalidCoverage => "invalid_coverage",
            Self::InvalidSynthetic => "invalid_synthetic",
            Self::InvalidText => "invalid_text",
            Self::InvalidFinalization => "invalid_finalization",
            Self::EncodingFailed => "encoding_failed",
        }
    }
}

impl Display for ProtocolError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(formatter, "processor protocol error: {}", self.class())
    }
}

impl Error for ProtocolError {}

#[cfg(test)]
mod tests;
