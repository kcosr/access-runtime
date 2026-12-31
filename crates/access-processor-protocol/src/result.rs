//! Active and observation result unions and synthetic outputs.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::attachments::{AttachmentDescriptor, AttachmentKind, AttachmentReferences};
use crate::codec::{Message, Nullable, optional};
use crate::invocation::{FramingProfile, MessageType, Revision};
use crate::session::{Flow, ReplacementTarget, Representation, Stage, SyntheticKind};
use crate::{PROCESSING_PROTOCOL_VERSION, ProtocolError, bounds};

/// The fixed `result` type discriminant.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum ResultTag {
    /// Exactly `result`.
    #[serde(rename = "result")]
    Result,
}

/// Whole-unit replacement effect.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Replacement {
    /// Replacement target.
    pub target: ReplacementTarget,
    /// Attachment carrying the complete replacement.
    pub attachment: String,
    /// Replacement representation.
    pub representation: Representation,
}

/// Declared output value.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OutputValue {
    /// Declared slot.
    pub slot: String,
    /// Attachment carrying the raw value.
    pub attachment: String,
}

/// Application coverage assessment.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    /// The adapter inspected all relevant supported content.
    Complete,
    /// Some recognized content remained opaque or unsupported.
    Partial,
    /// The adapter could not safely interpret the content.
    Opaque,
    /// Content claimed a configured format but failed validation.
    Malformed,
    /// No configured adapter supports the representation.
    Unsupported,
}

/// Coverage assessment.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    /// Coverage status.
    pub status: CoverageStatus,
    /// Adapter profile that produced the assessment.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub profile: Option<String>,
}

/// Connection disposition after a synthetic HTTP response.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Connection {
    /// Keep the connection open where the stage permits.
    KeepAlive,
    /// Close after the response.
    Close,
}

impl Connection {
    /// Reports whether this disposition is legal for a synthetic HTTP
    /// response at `stage`.
    ///
    /// A synthetic response at `connect_request` refuses the tunnel and one
    /// at `held_stream_head` refuses the upgrade or stream, so the
    /// connection cannot continue in either case: only `close` is legal
    /// there. Ordinary HTTP and an uncommitted response head may keep the
    /// connection alive or close it.
    #[must_use]
    pub const fn allows_stage(self, stage: Stage) -> bool {
        match self {
            Self::Close => true,
            Self::KeepAlive => {
                matches!(stage, Stage::OrdinaryHttp | Stage::ResponseHeadUncommitted)
            }
        }
    }
}

/// Synthetic HTTP response.
///
/// `Debug` reports the status, header count, body attachment identifier,
/// and disposition only; header values are never revealed.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SyntheticHttpResponse {
    /// Status code.
    pub status: u16,
    /// Validated ordered headers.
    pub headers: Vec<(String, String)>,
    /// Optional body attachment.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub body: Option<String>,
    /// Connection disposition.
    pub connection: Connection,
}

impl fmt::Debug for SyntheticHttpResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SyntheticHttpResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field("body", &self.body)
            .field("connection", &self.connection)
            .finish()
    }
}

/// Header names the runtime owns; a synthetic response may not set them.
pub const FORBIDDEN_SYNTHETIC_HEADERS: [&str; 11] = [
    "connection",
    "content-encoding",
    "content-length",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// One synthetic server message.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SyntheticMessage {
    /// Attachment carrying the inner logical message.
    pub attachment: String,
    /// WebSocket message type; required for `websocket`, forbidden
    /// otherwise.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub message_type: Option<MessageType>,
}

/// Close disposition after synthetic server messages.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamDisposition {
    /// Leave the stream open.
    KeepOpen,
    /// Terminate the stream with the profile-native terminal after the
    /// batch.
    Close,
}

/// Synthetic server-direction logical messages.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SyntheticServerMessages {
    /// Framing profile matching the current stream.
    pub profile: FramingProfile,
    /// Bounded nonempty message descriptors in delivery order.
    pub messages: Vec<SyntheticMessage>,
    /// Stream disposition after the batch.
    pub after: StreamDisposition,
}

/// Synthetic output union.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Synthetic {
    /// One complete HTTP response.
    #[serde(rename = "http.response")]
    HttpResponse(SyntheticHttpResponse),
    /// One or more server logical messages.
    #[serde(rename = "stream.server_messages")]
    StreamServerMessages(SyntheticServerMessages),
}

impl Synthetic {
    /// Returns the synthetic kind.
    #[must_use]
    pub const fn kind(&self) -> SyntheticKind {
        match self {
            Self::HttpResponse(_) => SyntheticKind::HttpResponse,
            Self::StreamServerMessages(_) => SyntheticKind::StreamServerMessages,
        }
    }

    fn collect_references(&self, references: &mut AttachmentReferences) {
        match self {
            Self::HttpResponse(response) => {
                references.reference_optional(response.body.as_deref(), AttachmentKind::Synthetic);
            }
            Self::StreamServerMessages(messages) => {
                for message in &messages.messages {
                    references.reference(&message.attachment, AttachmentKind::Synthetic);
                }
            }
        }
    }

    fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::HttpResponse(response) => {
                if !(200..=599).contains(&response.status) {
                    return Err(ProtocolError::InvalidSynthetic);
                }
                bounds::check_headers(&response.headers)?;
                if response
                    .headers
                    .iter()
                    .any(|(name, _)| FORBIDDEN_SYNTHETIC_HEADERS.contains(&name.as_str()))
                {
                    return Err(ProtocolError::InvalidSynthetic);
                }
                if let Some(body) = &response.body {
                    bounds::check_identifier(body)?;
                }
                Ok(())
            }
            Self::StreamServerMessages(messages) => {
                bounds::check_list_len(&messages.messages)?;
                if messages.messages.is_empty() {
                    return Err(ProtocolError::InvalidSynthetic);
                }
                let websocket = messages.profile == FramingProfile::Websocket;
                for message in &messages.messages {
                    bounds::check_identifier(&message.attachment)?;
                    if websocket != message.message_type.is_some() {
                        return Err(ProtocolError::InvalidSynthetic);
                    }
                }
                Ok(())
            }
        }
    }
}

/// Receiver-declared failure.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FailureError {
    /// Bounded registered error code.
    pub code: String,
    /// Advisory retry hint; never authorizes a retry.
    pub retryable: bool,
}

/// Observation rejection details.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationRejection {
    /// Bounded registered error code.
    pub code: String,
    /// Optional retry hint for a future durable spool, in milliseconds.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub retry_after_ms: Option<u64>,
}

/// Result union for both operation families.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResultMessage {
    /// Active result with a control outcome and optional effects.
    Effects {
        /// Exactly `result`.
        #[serde(rename = "type")]
        tag: ResultTag,
        /// Negotiated semantic version.
        processing_protocol_version: u16,
        /// Pending invocation's event.
        event_id: String,
        /// Pending invocation's operation.
        operation_id: String,
        /// Exact revision the result is based on; required for content.
        #[serde(
            default,
            deserialize_with = "optional",
            skip_serializing_if = "Option::is_none"
        )]
        basis_revision: Option<Revision>,
        /// Control outcome.
        flow: Flow,
        /// Optional complete replacement.
        #[serde(
            default,
            deserialize_with = "optional",
            skip_serializing_if = "Option::is_none"
        )]
        replacement: Option<Replacement>,
        /// Declared output values; absent means none.
        #[serde(
            default,
            deserialize_with = "optional",
            skip_serializing_if = "Option::is_none"
        )]
        outputs: Option<Vec<OutputValue>>,
        /// Provisional-state declaration; required only for
        /// finalization-required invocations.
        #[serde(
            default,
            deserialize_with = "optional",
            skip_serializing_if = "Option::is_none"
        )]
        prepared: Option<bool>,
        /// Application coverage assessment.
        #[serde(
            default,
            deserialize_with = "optional",
            skip_serializing_if = "Option::is_none"
        )]
        coverage: Option<Coverage>,
        /// Bounded reason code.
        #[serde(
            default,
            deserialize_with = "optional",
            skip_serializing_if = "Option::is_none"
        )]
        reason_code: Option<String>,
        /// Exactly one synthetic output for `synthesize`.
        #[serde(
            default,
            deserialize_with = "optional",
            skip_serializing_if = "Option::is_none"
        )]
        synthetic: Option<Synthetic>,
        /// Scoped classification for this exact invocation; forbidden for unscoped results.
        #[serde(
            default,
            deserialize_with = "optional",
            skip_serializing_if = "Option::is_none"
        )]
        applicability: Option<crate::ApplicabilityDecision>,
        /// Ordered exact attachment descriptors.
        attachments: Vec<AttachmentDescriptor>,
    },
    /// Active receiver-declared failure.
    Failure {
        /// Exactly `result`.
        #[serde(rename = "type")]
        tag: ResultTag,
        /// Negotiated semantic version.
        processing_protocol_version: u16,
        /// Pending invocation's event.
        event_id: String,
        /// Pending invocation's operation.
        operation_id: String,
        /// Exact revision when content was supplied.
        #[serde(
            default,
            deserialize_with = "optional",
            skip_serializing_if = "Option::is_none"
        )]
        basis_revision: Option<Revision>,
        /// Failure details.
        error: FailureError,
        /// Always empty.
        attachments: Vec<AttachmentDescriptor>,
    },
    /// Observation processed.
    Processed {
        /// Exactly `result`.
        #[serde(rename = "type")]
        tag: ResultTag,
        /// Negotiated semantic version.
        processing_protocol_version: u16,
        /// Pending observation's event.
        event_id: String,
        /// Pending observation's operation.
        operation_id: String,
        /// Bounded reason code or `null`.
        reason_code: Nullable<String>,
        /// Always empty.
        attachments: Vec<AttachmentDescriptor>,
    },
    /// Observation rejected; a future spool may retry.
    RejectedRetryable {
        /// Exactly `result`.
        #[serde(rename = "type")]
        tag: ResultTag,
        /// Negotiated semantic version.
        processing_protocol_version: u16,
        /// Pending observation's event.
        event_id: String,
        /// Pending observation's operation.
        operation_id: String,
        /// Rejection details.
        error: ObservationRejection,
        /// Always empty.
        attachments: Vec<AttachmentDescriptor>,
    },
    /// Observation rejected permanently.
    RejectedPermanent {
        /// Exactly `result`.
        #[serde(rename = "type")]
        tag: ResultTag,
        /// Negotiated semantic version.
        processing_protocol_version: u16,
        /// Pending observation's event.
        event_id: String,
        /// Pending observation's operation.
        operation_id: String,
        /// Rejection details.
        error: ObservationRejection,
        /// Always empty.
        attachments: Vec<AttachmentDescriptor>,
    },
}

impl ResultMessage {
    /// Returns the event identifier.
    #[must_use]
    pub fn event_id(&self) -> &str {
        match self {
            Self::Effects { event_id, .. }
            | Self::Failure { event_id, .. }
            | Self::Processed { event_id, .. }
            | Self::RejectedRetryable { event_id, .. }
            | Self::RejectedPermanent { event_id, .. } => event_id,
        }
    }

    /// Returns the operation identifier.
    #[must_use]
    pub fn operation_id(&self) -> &str {
        match self {
            Self::Effects { operation_id, .. }
            | Self::Failure { operation_id, .. }
            | Self::Processed { operation_id, .. }
            | Self::RejectedRetryable { operation_id, .. }
            | Self::RejectedPermanent { operation_id, .. } => operation_id,
        }
    }

    /// Returns the attachment descriptors.
    #[must_use]
    pub fn attachments(&self) -> &[AttachmentDescriptor] {
        match self {
            Self::Effects { attachments, .. }
            | Self::Failure { attachments, .. }
            | Self::Processed { attachments, .. }
            | Self::RejectedRetryable { attachments, .. }
            | Self::RejectedPermanent { attachments, .. } => attachments,
        }
    }

    /// Returns the basis revision of an active result.
    #[must_use]
    pub const fn basis_revision(&self) -> Option<&Revision> {
        match self {
            Self::Effects { basis_revision, .. } | Self::Failure { basis_revision, .. } => {
                basis_revision.as_ref()
            }
            _ => None,
        }
    }

    /// Reports whether this is an active-family result.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Effects { .. } | Self::Failure { .. })
    }

    /// Returns the outcome discriminant.
    #[must_use]
    pub const fn outcome(&self) -> &'static str {
        match self {
            Self::Effects { .. } => "effects",
            Self::Failure { .. } => "failure",
            Self::Processed { .. } => "processed",
            Self::RejectedRetryable { .. } => "rejected_retryable",
            Self::RejectedPermanent { .. } => "rejected_permanent",
        }
    }

    fn validate_effects(&self) -> Result<(), ProtocolError> {
        let Self::Effects {
            basis_revision,
            flow,
            replacement,
            outputs,
            coverage,
            reason_code,
            synthetic,
            applicability,
            attachments,
            ..
        } = self
        else {
            return Err(ProtocolError::InvalidResult);
        };
        if let Some(decision) = applicability {
            decision.validate()?;
        }
        if let Some(revision) = basis_revision {
            revision.validate()?;
        }
        let outputs = outputs.as_deref().unwrap_or_default();
        bounds::check_list_len(outputs)?;
        let mut references = AttachmentReferences::new();
        if let Some(replacement) = replacement {
            bounds::check_identifier(&replacement.attachment)?;
            references.reference(&replacement.attachment, AttachmentKind::Content);
        }
        let slots: Vec<&str> = outputs.iter().map(|output| output.slot.as_str()).collect();
        bounds::check_unique(&slots)?;
        for output in outputs {
            bounds::check_identifier(&output.slot)?;
            bounds::check_identifier(&output.attachment)?;
            references.reference(&output.attachment, AttachmentKind::SensitiveOutput);
        }
        if let Some(coverage) = coverage
            && let Some(profile) = &coverage.profile
        {
            bounds::check_identifier(profile)?;
        }
        if let Some(reason) = reason_code {
            bounds::check_code(reason)?;
        }
        match flow {
            Flow::Continue | Flow::AllowTerminal => {
                if synthetic.is_some() {
                    return Err(ProtocolError::InvalidResult);
                }
            }
            Flow::Deny => {
                if replacement.is_some() || !outputs.is_empty() || synthetic.is_some() {
                    return Err(ProtocolError::InvalidResult);
                }
            }
            Flow::Synthesize => {
                if replacement.is_some() || !outputs.is_empty() {
                    return Err(ProtocolError::InvalidResult);
                }
                let Some(synthetic) = synthetic else {
                    return Err(ProtocolError::InvalidResult);
                };
                synthetic.validate()?;
                synthetic.collect_references(&mut references);
            }
        }
        references.finish(attachments)?;
        Ok(())
    }

    fn version(&self) -> u16 {
        match self {
            Self::Effects {
                processing_protocol_version,
                ..
            }
            | Self::Failure {
                processing_protocol_version,
                ..
            }
            | Self::Processed {
                processing_protocol_version,
                ..
            }
            | Self::RejectedRetryable {
                processing_protocol_version,
                ..
            }
            | Self::RejectedPermanent {
                processing_protocol_version,
                ..
            } => *processing_protocol_version,
        }
    }
}

impl Message for ResultMessage {
    const TYPE: &'static str = "result";

    fn validate(&self) -> Result<(), ProtocolError> {
        if self.version() != PROCESSING_PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        bounds::check_identifier(self.event_id())?;
        bounds::check_identifier(self.operation_id())?;
        crate::attachments::validate_descriptors(
            self.attachments(),
            bounds::MAX_LIST_LEN as u64,
            bounds::MAX_SAFE_INTEGER,
            bounds::MAX_SAFE_INTEGER,
        )?;
        match self {
            Self::Effects { .. } => self.validate_effects(),
            Self::Failure {
                basis_revision,
                error,
                attachments,
                ..
            } => {
                if let Some(revision) = basis_revision {
                    revision.validate()?;
                }
                bounds::check_code(&error.code)?;
                if !attachments.is_empty() {
                    return Err(ProtocolError::InvalidResult);
                }
                Ok(())
            }
            Self::Processed {
                reason_code,
                attachments,
                ..
            } => {
                if let Some(reason) = &reason_code.0 {
                    bounds::check_code(reason)?;
                }
                if !attachments.is_empty() {
                    return Err(ProtocolError::InvalidResult);
                }
                Ok(())
            }
            Self::RejectedRetryable {
                error, attachments, ..
            } => {
                bounds::check_code(&error.code)?;
                if let Some(retry) = error.retry_after_ms {
                    bounds::check_safe_integer(retry)?;
                }
                if !attachments.is_empty() {
                    return Err(ProtocolError::InvalidResult);
                }
                Ok(())
            }
            Self::RejectedPermanent {
                error, attachments, ..
            } => {
                bounds::check_code(&error.code)?;
                if error.retry_after_ms.is_some() || !attachments.is_empty() {
                    return Err(ProtocolError::InvalidResult);
                }
                Ok(())
            }
        }
    }
}
