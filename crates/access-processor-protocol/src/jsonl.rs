//! Restricted persistent JSON-lines stdio profile.
//!
//! `processor_jsonl_v1` is an omission-only projection of semantic protocol
//! v2 for sequential, request-only authorizers. It admits metadata-only access
//! context and complete canonical UTF-8 HTTP request entities. It deliberately
//! excludes framing, multiplexing, observation, synthesis, outputs, binary
//! attachments, finalization, and scoped applicability.
//!
//! # Sensitive-data handling
//!
//! Encoded records are sized without materializing an intermediate record and
//! are serialized once into an exactly reserved, zeroizing buffer. Incremental
//! framing likewise reuses and wipes its retained storage. Decoding necessarily
//! uses `serde_json`'s private scratch storage while unescaping JSON strings;
//! that dependency does not expose a zeroization hook. The returned inline text
//! is zeroized, but callers requiring a guarantee that no allocator residue can
//! remain from escaped input must provide process isolation around this codec.

use std::fmt::{self, Debug, Formatter};
use std::io::{self, Write};

use access_execution_context::ExecutionContext;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::codec::{optional, reject_duplicate_keys};
use crate::{
    AllowedEffects, AttachmentDescriptor, AttachmentKind, Completeness, Coverage,
    CoverageRequirement, Event, FailureError, FinalizationGrant, Flow, HttpVersion,
    IdentityProjection, Invocation, Message, Nullable, OutputGrant, PROCESSING_PROTOCOL_VERSION,
    Payload, ProtocolError, Replacement, ReplacementGrant, ReplacementTarget, Representation,
    ResultMessage, ResultTag, Revision, SensitiveAttachments, SensitiveBytes, Stage, bounds,
};

/// Wire profile name used in the startup exchange.
pub const PROFILE: &str = "processor_jsonl_v1";

/// Fixed allowance for the non-content portion of an invocation or result.
pub const LINE_ENVELOPE_BYTES: u64 = 4 * 1024;

/// JSON-lines profile limits advertised by the caller.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Maximum non-inline JSON metadata bytes.
    pub max_metadata_bytes: u64,
    /// Maximum decoded inline request entity bytes.
    pub max_inline_body_bytes: u64,
    /// Maximum decoded inline replacement bytes.
    pub max_replacement_bytes: u64,
    /// Maximum encoded invocation bytes, excluding LF.
    pub max_request_line_bytes: u64,
    /// Maximum encoded result bytes, excluding LF.
    pub max_result_line_bytes: u64,
}

impl Limits {
    /// Builds limits with line ceilings derived from decoded-content bounds.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLimits`] on overflow or an invalid bound.
    pub fn new(
        max_metadata_bytes: u64,
        max_inline_body_bytes: u64,
        max_replacement_bytes: u64,
    ) -> Result<Self, Error> {
        let limits = Self {
            max_metadata_bytes,
            max_inline_body_bytes,
            max_replacement_bytes,
            max_request_line_bytes: line_ceiling(max_metadata_bytes, max_inline_body_bytes)?,
            max_result_line_bytes: line_ceiling(max_metadata_bytes, max_replacement_bytes)?,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// Validates all bounds and the exact line-ceiling derivation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLimits`] when a bound is zero, exceeds the
    /// common protocol ceilings, cannot fit in memory, or has an inconsistent
    /// line ceiling.
    pub fn validate(self) -> Result<(), Error> {
        let positive_safe = [
            self.max_metadata_bytes,
            self.max_inline_body_bytes,
            self.max_replacement_bytes,
            self.max_request_line_bytes,
            self.max_result_line_bytes,
        ]
        .into_iter()
        .all(bounds::is_positive_safe_integer);
        let representable = usize::try_from(self.max_request_line_bytes).is_ok()
            && usize::try_from(self.max_result_line_bytes).is_ok();
        let content_bounded = self.max_metadata_bytes <= bounds::MAX_METADATA_BYTES as u64
            && self.max_inline_body_bytes <= bounds::MAX_ATTACHMENT_BYTES
            && self.max_replacement_bytes <= bounds::MAX_ATTACHMENT_BYTES;
        let exact = line_ceiling(self.max_metadata_bytes, self.max_inline_body_bytes).ok()
            == Some(self.max_request_line_bytes)
            && line_ceiling(self.max_metadata_bytes, self.max_replacement_bytes).ok()
                == Some(self.max_result_line_bytes);
        if positive_safe && representable && content_bounded && exact {
            Ok(())
        } else {
            Err(Error::InvalidLimits)
        }
    }

    fn request_line_bytes(self) -> Result<usize, Error> {
        self.validate()?;
        usize::try_from(self.max_request_line_bytes).map_err(|_| Error::InvalidLimits)
    }

    fn result_line_bytes(self) -> Result<usize, Error> {
        self.validate()?;
        usize::try_from(self.max_result_line_bytes).map_err(|_| Error::InvalidLimits)
    }
}

fn line_ceiling(metadata: u64, content: u64) -> Result<u64, Error> {
    content
        .checked_mul(6)
        .and_then(|bytes| bytes.checked_add(metadata))
        .and_then(|bytes| bytes.checked_add(LINE_ENVELOPE_BYTES))
        .filter(|bytes| bounds::is_positive_safe_integer(*bytes))
        .ok_or(Error::InvalidLimits)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum HelloTag {
    #[serde(rename = "hello")]
    Hello,
}

/// Caller startup record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    #[serde(rename = "type")]
    tag: HelloTag,
    /// Semantic protocol version.
    pub processing_protocol_version: u16,
    /// Exact profile name.
    pub profile: String,
    /// Exact caller-selected ceilings.
    pub limits: Limits,
}

impl Hello {
    /// Creates a valid startup record.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLimits`] when the limits are invalid.
    pub fn new(limits: Limits) -> Result<Self, Error> {
        limits.validate()?;
        Ok(Self {
            tag: HelloTag::Hello,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            profile: PROFILE.to_owned(),
            limits,
        })
    }

    fn validate(&self) -> Result<(), Error> {
        if self.processing_protocol_version != PROCESSING_PROTOCOL_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        if self.profile != PROFILE {
            return Err(Error::UnsupportedProfile);
        }
        self.limits.validate()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum ReadyTag {
    #[serde(rename = "ready")]
    Ready,
}

/// Child startup acknowledgement.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    #[serde(rename = "type")]
    tag: ReadyTag,
    /// Semantic protocol version.
    pub processing_protocol_version: u16,
    /// Exact profile name.
    pub profile: String,
}

impl Ready {
    /// Creates the single valid ready record.
    #[must_use]
    pub fn new() -> Self {
        Self {
            tag: ReadyTag::Ready,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            profile: PROFILE.to_owned(),
        }
    }

    fn validate(&self) -> Result<(), Error> {
        if self.processing_protocol_version != PROCESSING_PROTOCOL_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        if self.profile != PROFILE {
            return Err(Error::UnsupportedProfile);
        }
        Ok(())
    }
}

impl Default for Ready {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
enum InvokeTag {
    #[serde(rename = "invoke")]
    Invoke,
}

/// Complete inline canonical-identity HTTP content.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InlineContent {
    /// Admitted media type.
    pub media_type: String,
    /// Always canonical identity.
    pub representation: Representation,
    /// Always complete.
    pub completeness: Completeness,
    /// Optional content codings; if present every entry is `identity`.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub content_codings: Option<Vec<String>>,
    /// Compiled generic payload profile.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub payload_profile: Option<String>,
    /// Exact decoded UTF-8 entity text.
    pub text: String,
}

impl Drop for InlineContent {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

impl Debug for InlineContent {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InlineContent")
            .field("media_type", &self.media_type)
            .field("representation", &self.representation)
            .field("completeness", &self.completeness)
            .field("content_codings", &self.content_codings)
            .field("payload_profile", &self.payload_profile)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

/// Complete HTTP request payload with inline content.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpRequestPayload {
    /// HTTP method.
    pub method: String,
    /// Canonical URL.
    pub url: String,
    /// HTTP version.
    pub http_version: HttpVersion,
    /// Selected ordered headers.
    pub headers: Vec<(String, String)>,
    /// Ordered admitted trailers.
    pub trailers: Vec<(String, String)>,
    /// Complete inline content.
    pub content: InlineContent,
}

impl Debug for HttpRequestPayload {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpRequestPayload")
            .field("method", &self.method)
            .field("url_len", &self.url.len())
            .field("http_version", &self.http_version)
            .field("header_count", &self.headers.len())
            .field("trailer_count", &self.trailers.len())
            .field("content", &self.content)
            .finish()
    }
}

/// Restricted request payload union.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RequestPayload {
    /// Metadata-only access context.
    AccessContext(crate::AccessContextPayload),
    /// Complete HTTP request with inline canonical UTF-8 content.
    HttpRequest(HttpRequestPayload),
}

impl Debug for RequestPayload {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessContext(payload) => payload.fmt(formatter),
            Self::HttpRequest(payload) => payload.fmt(formatter),
        }
    }
}

/// Exact restricted projection of the common allowed-effects object.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Allowed {
    /// Nonempty granted flows.
    pub flows: Vec<Flow>,
    /// Optional canonical-identity content replacement grant.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub replacement: Option<ReplacementGrant>,
    /// Required and always empty.
    pub outputs: Vec<OutputGrant>,
    /// Required and always `none`.
    pub finalization: FinalizationGrant,
    /// Common coverage obligation.
    pub coverage: CoverageRequirement,
    /// Required true for access context and absent for HTTP units.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub metadata_only_unit: Option<bool>,
}

impl Allowed {
    fn from_common(value: AllowedEffects) -> Result<Self, Error> {
        let finalization = value.finalization();
        let projected = Self {
            flows: value.flows,
            replacement: value.replacement,
            outputs: value.outputs.unwrap_or_default(),
            finalization,
            coverage: value.coverage,
            metadata_only_unit: value.metadata_only_unit,
        };
        projected.validate()?;
        Ok(projected)
    }

    /// Converts to the common semantic grant without widening authority.
    #[must_use]
    pub fn to_common(&self) -> AllowedEffects {
        AllowedEffects {
            flows: self.flows.clone(),
            replacement: self.replacement,
            synthetic: None,
            outputs: Some(self.outputs.clone()),
            finalization: Some(self.finalization),
            coverage: self.coverage,
            metadata_only_unit: self.metadata_only_unit,
        }
    }

    /// Reports whether metadata-only access context is granted.
    #[must_use]
    pub fn metadata_only_unit(&self) -> bool {
        self.metadata_only_unit.unwrap_or(false)
    }

    fn validate(&self) -> Result<(), Error> {
        let common = self.to_common();
        common.validate()?;
        validate_profile_grant(&common)?;
        if !self.outputs.is_empty() || self.finalization != FinalizationGrant::None {
            return Err(ProtocolError::InvalidBinding.into());
        }
        Ok(())
    }
}

/// Restricted semantic invocation projection.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(rename = "type")]
    tag: InvokeTag,
    /// Semantic protocol version.
    pub processing_protocol_version: u16,
    /// Sole wire correlation key.
    pub operation_id: String,
    /// Admitted event.
    pub event: Event,
    /// Runtime stage.
    pub stage: Stage,
    /// Authored rule identifier.
    pub rule_id: String,
    /// Checked identity projection.
    pub identity: IdentityProjection,
    /// Required nullable execution context.
    pub execution_context: Nullable<String>,
    /// Positive remaining budget hint.
    pub remaining_budget_ms: u64,
    /// Current content revision, only for HTTP request units.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub current_revision: Option<Revision>,
    /// Event-compatible restricted payload.
    pub payload: RequestPayload,
    /// Exact invocation-specific grant.
    pub allowed: Allowed,
}

impl Request {
    /// Returns the correlation key.
    #[must_use]
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    fn inline_text(&self) -> Option<&str> {
        match &self.payload {
            RequestPayload::HttpRequest(payload) => Some(&payload.content.text),
            RequestPayload::AccessContext(_) => None,
        }
    }

    fn validate(&self, limits: Limits) -> Result<(), Error> {
        limits.validate()?;
        if self.processing_protocol_version != PROCESSING_PROTOCOL_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        bounds::check_identifier(&self.operation_id)?;
        bounds::check_identifier(&self.rule_id)?;
        self.identity.checked()?;
        if let Some(context) = self.execution_context.as_ref() {
            ExecutionContext::new(context).map_err(|_| ProtocolError::InvalidCheckedValue)?;
        }
        bounds::check_positive_safe_integer(self.remaining_budget_ms)?;
        self.allowed.validate()?;
        match (&self.payload, self.event) {
            (RequestPayload::AccessContext(payload), Event::AccessRequestContext) => {
                if self.current_revision.is_some()
                    || self.allowed.metadata_only_unit != Some(true)
                    || self.allowed.replacement.is_some()
                    || self.allowed.coverage != CoverageRequirement::Forbidden
                {
                    return Err(ProtocolError::InvalidInvocation.into());
                }
                validate_access_payload(payload)?;
            }
            (RequestPayload::HttpRequest(payload), Event::HttpRequestUnit) => {
                let Some(revision) = &self.current_revision else {
                    return Err(ProtocolError::InvalidInvocation.into());
                };
                revision.validate()?;
                if self.allowed.metadata_only_unit.is_some() {
                    return Err(ProtocolError::InvalidInvocation.into());
                }
                validate_http_payload(payload, limits)?;
                if self.allowed.replacement.is_some_and(|grant| {
                    grant.target != ReplacementTarget::Content
                        || grant.representation != Representation::CanonicalIdentity
                        || grant.max_bytes > limits.max_replacement_bytes
                }) {
                    return Err(ProtocolError::InvalidInvocation.into());
                }
            }
            _ => return Err(ProtocolError::PayloadEventMismatch.into()),
        }
        if !self.event.allows_stage(self.stage) {
            return Err(ProtocolError::InvalidStage.into());
        }
        Ok(())
    }
}

impl Debug for Request {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Request")
            .field("tag", &"invoke")
            .field(
                "processing_protocol_version",
                &self.processing_protocol_version,
            )
            .field("operation_id", &self.operation_id)
            .field("event", &self.event)
            .field("stage", &self.stage)
            .field("rule_id", &self.rule_id)
            .field("identity", &self.identity)
            .field(
                "execution_context_present",
                &self.execution_context.0.is_some(),
            )
            .field("remaining_budget_ms", &self.remaining_budget_ms)
            .field("current_revision", &self.current_revision)
            .field("payload", &self.payload)
            .field("allowed", &self.allowed)
            .finish()
    }
}

fn validate_profile_grant(allowed: &AllowedEffects) -> Result<(), Error> {
    if allowed
        .flows
        .iter()
        .any(|flow| !matches!(flow, Flow::Continue | Flow::Deny | Flow::AllowTerminal))
        || !allowed.synthetic().is_empty()
        || !allowed.outputs().is_empty()
        || allowed.finalization().is_required()
    {
        return Err(ProtocolError::InvalidBinding.into());
    }
    Ok(())
}

fn validate_access_payload(payload: &crate::AccessContextPayload) -> Result<(), Error> {
    validate_method_url_headers(&payload.method, &payload.url, &payload.headers)?;
    if payload.body_availability != Completeness::Omitted
        || payload
            .upgrade
            .as_ref()
            .is_some_and(|upgrade| !bounds::is_coding(&upgrade.protocol))
    {
        return Err(ProtocolError::InvalidInvocation.into());
    }
    Ok(())
}

fn validate_http_payload(payload: &HttpRequestPayload, limits: Limits) -> Result<(), Error> {
    validate_method_url_headers(&payload.method, &payload.url, &payload.headers)?;
    bounds::check_headers(&payload.trailers)?;
    let content = &payload.content;
    if !bounds::is_media_type(&content.media_type)
        || content.representation != Representation::CanonicalIdentity
        || content.completeness != Completeness::Complete
        || content.text.len() as u64 > limits.max_inline_body_bytes
        || content.content_codings.as_ref().is_some_and(|codings| {
            codings.len() > bounds::MAX_LIST_LEN
                || codings.iter().any(|coding| coding != "identity")
        })
        || content
            .payload_profile
            .as_ref()
            .is_some_and(|profile| !bounds::is_identifier(profile))
    {
        return Err(ProtocolError::InvalidInvocation.into());
    }
    Ok(())
}

fn validate_method_url_headers(
    method: &str,
    url: &str,
    headers: &[(String, String)],
) -> Result<(), Error> {
    if !bounds::is_method(method)
        || url.is_empty()
        || url.len() > bounds::MAX_URL_LEN
        || !url.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return Err(ProtocolError::InvalidCheckedValue.into());
    }
    bounds::check_headers(headers)?;
    Ok(())
}

/// Inline complete replacement.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InlineReplacement {
    /// Replacement target.
    pub target: ReplacementTarget,
    /// Replacement representation.
    pub representation: Representation,
    /// Exact replacement text.
    pub text: String,
}

impl Drop for InlineReplacement {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

impl Debug for InlineReplacement {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InlineReplacement")
            .field("target", &self.target)
            .field("representation", &self.representation)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

/// Restricted active result projection.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResultRecord {
    /// Active control result and optional replacement.
    Effects {
        /// Exactly `result`.
        #[serde(rename = "type")]
        tag: ResultTag,
        /// Semantic protocol version.
        processing_protocol_version: u16,
        /// Exact pending operation.
        operation_id: String,
        /// Content basis revision when applicable.
        #[serde(
            default,
            deserialize_with = "optional",
            skip_serializing_if = "Option::is_none"
        )]
        basis_revision: Option<Revision>,
        /// Granted control flow.
        flow: Flow,
        /// Optional complete inline replacement.
        #[serde(
            default,
            deserialize_with = "optional",
            skip_serializing_if = "Option::is_none"
        )]
        replacement: Option<InlineReplacement>,
        /// Always empty.
        outputs: Vec<crate::OutputValue>,
        /// Coverage according to the invocation grant.
        #[serde(
            default,
            deserialize_with = "optional",
            skip_serializing_if = "Option::is_none"
        )]
        coverage: Option<Coverage>,
        /// Optional bounded reason code.
        #[serde(
            default,
            deserialize_with = "optional",
            skip_serializing_if = "Option::is_none"
        )]
        reason_code: Option<String>,
    },
    /// Receiver-declared application failure.
    Failure {
        /// Exactly `result`.
        #[serde(rename = "type")]
        tag: ResultTag,
        /// Semantic protocol version.
        processing_protocol_version: u16,
        /// Exact pending operation.
        operation_id: String,
        /// Content basis revision when applicable.
        #[serde(
            default,
            deserialize_with = "optional",
            skip_serializing_if = "Option::is_none"
        )]
        basis_revision: Option<Revision>,
        /// Bounded failure classification.
        error: FailureError,
    },
}

impl ResultRecord {
    /// Builds a no-effect result for a request.
    #[must_use]
    pub fn effects(request: &Request, flow: Flow) -> Self {
        Self::Effects {
            tag: ResultTag::Result,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            operation_id: request.operation_id.clone(),
            basis_revision: request.current_revision.clone(),
            flow,
            replacement: None,
            outputs: Vec::new(),
            coverage: None,
            reason_code: None,
        }
    }

    /// Builds a receiver-declared failure for a request.
    #[must_use]
    pub fn failure(request: &Request, code: &str, retryable: bool) -> Self {
        Self::Failure {
            tag: ResultTag::Result,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            operation_id: request.operation_id.clone(),
            basis_revision: request.current_revision.clone(),
            error: FailureError {
                code: code.to_owned(),
                retryable,
            },
        }
    }

    /// Returns the correlation key.
    #[must_use]
    pub fn operation_id(&self) -> &str {
        match self {
            Self::Effects { operation_id, .. } | Self::Failure { operation_id, .. } => operation_id,
        }
    }

    fn inline_text(&self) -> Option<&str> {
        match self {
            Self::Effects {
                replacement: Some(replacement),
                ..
            } => Some(&replacement.text),
            Self::Effects {
                replacement: None, ..
            }
            | Self::Failure { .. } => None,
        }
    }

    /// Sets an inline replacement on an effects result.
    ///
    /// Returns `false` for a failure result.
    pub fn set_replacement(&mut self, replacement: InlineReplacement) -> bool {
        match self {
            Self::Effects {
                replacement: slot, ..
            } => {
                *slot = Some(replacement);
                true
            }
            Self::Failure { .. } => false,
        }
    }

    /// Sets coverage on an effects result.
    ///
    /// Returns `false` for a failure result.
    pub fn set_coverage(&mut self, value: Coverage) -> bool {
        match self {
            Self::Effects { coverage, .. } => {
                *coverage = Some(value);
                true
            }
            Self::Failure { .. } => false,
        }
    }

    /// Sets a bounded reason code on an effects result.
    ///
    /// Returns `false` for a failure result.
    pub fn set_reason_code(&mut self, value: String) -> bool {
        match self {
            Self::Effects { reason_code, .. } => {
                *reason_code = Some(value);
                true
            }
            Self::Failure { .. } => false,
        }
    }

    fn validate_wire(&self, limits: Limits) -> Result<(), Error> {
        limits.validate()?;
        let (version, operation_id, basis_revision) = match self {
            Self::Effects {
                processing_protocol_version,
                operation_id,
                basis_revision,
                flow: _,
                replacement: _,
                outputs,
                coverage,
                reason_code,
                ..
            } => {
                bounds::check_list_len(outputs)?;
                for output in outputs {
                    bounds::check_identifier(&output.slot)?;
                    bounds::check_identifier(&output.attachment)?;
                }
                if let Some(coverage) = coverage
                    && coverage
                        .profile
                        .as_ref()
                        .is_some_and(|profile| !bounds::is_identifier(profile))
                {
                    return Err(ProtocolError::InvalidCoverage.into());
                }
                if reason_code
                    .as_ref()
                    .is_some_and(|reason| !bounds::is_code(reason))
                {
                    return Err(ProtocolError::InvalidCode.into());
                }
                (*processing_protocol_version, operation_id, basis_revision)
            }
            Self::Failure {
                processing_protocol_version,
                operation_id,
                basis_revision,
                error,
                ..
            } => {
                bounds::check_code(&error.code)?;
                (*processing_protocol_version, operation_id, basis_revision)
            }
        };
        if version != PROCESSING_PROTOCOL_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        bounds::check_identifier(operation_id)?;
        if let Some(revision) = basis_revision {
            revision.validate()?;
        }
        Ok(())
    }

    /// Expands this projection into the common semantic result and attachment.
    ///
    /// The returned result must still pass [`crate::validate_result`] against
    /// the retained invocation and binding; grant violations are application
    /// errors, not JSON-lines codec failures.
    ///
    /// # Errors
    ///
    /// Returns [`Error::WrongOperationId`] when correlation differs, a fatal
    /// wire-validation error for an invalid projection, or
    /// [`Error::Application`] when the expanded common result is internally
    /// inconsistent. Invocation-specific grant validation remains the caller's
    /// required next step through [`crate::validate_result`].
    pub fn expand(self, pending: &Invocation, limits: Limits) -> Result<ExpandedResult, Error> {
        self.validate_wire(limits)?;
        if self.operation_id() != pending.operation_id {
            return Err(Error::WrongOperationId);
        }
        let event_id = pending.event_id.clone();
        let (result, replacement_bytes) = match self {
            Self::Effects {
                operation_id,
                basis_revision,
                flow,
                replacement,
                outputs,
                coverage,
                reason_code,
                ..
            } => {
                let (replacement, descriptor, bytes) = replacement.map_or_else(
                    || (None, Vec::new(), None),
                    |mut replacement| {
                        let bytes = std::mem::take(&mut replacement.text).into_bytes();
                        let descriptor = AttachmentDescriptor {
                            id: "replacement".to_owned(),
                            kind: AttachmentKind::Content,
                            length: bytes.len() as u64,
                        };
                        (
                            Some(Replacement {
                                target: replacement.target,
                                attachment: descriptor.id.clone(),
                                representation: replacement.representation,
                            }),
                            vec![descriptor],
                            Some(SensitiveBytes::new(bytes)),
                        )
                    },
                );
                let result = ResultMessage::Effects {
                    tag: ResultTag::Result,
                    processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
                    event_id,
                    operation_id,
                    basis_revision,
                    flow,
                    replacement,
                    outputs: Some(outputs),
                    prepared: None,
                    applicability: None,
                    coverage,
                    reason_code,
                    synthetic: None,
                    attachments: descriptor,
                };
                (result, bytes)
            }
            Self::Failure {
                operation_id,
                basis_revision,
                error,
                ..
            } => (
                ResultMessage::Failure {
                    tag: ResultTag::Result,
                    processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
                    event_id,
                    operation_id,
                    basis_revision,
                    error,
                    attachments: Vec::new(),
                },
                None,
            ),
        };
        result.validate().map_err(Error::Application)?;
        Ok(ExpandedResult {
            result,
            replacement: replacement_bytes,
        })
    }
}

impl Debug for ResultRecord {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Effects {
                operation_id,
                basis_revision,
                flow,
                replacement,
                outputs,
                coverage,
                reason_code,
                ..
            } => formatter
                .debug_struct("ResultRecord::Effects")
                .field("operation_id", operation_id)
                .field("basis_revision", basis_revision)
                .field("flow", flow)
                .field("replacement", replacement)
                .field("output_count", &outputs.len())
                .field("coverage", coverage)
                .field("reason_code", reason_code)
                .finish(),
            Self::Failure {
                operation_id,
                basis_revision,
                error,
                ..
            } => formatter
                .debug_struct("ResultRecord::Failure")
                .field("operation_id", operation_id)
                .field("basis_revision", basis_revision)
                .field("error", error)
                .finish(),
        }
    }
}

/// Common result plus its optional generated replacement attachment.
pub struct ExpandedResult {
    /// Expanded common semantic result.
    pub result: ResultMessage,
    replacement: Option<SensitiveBytes>,
}

impl ExpandedResult {
    /// Exposes the contiguous attachment region for common validation.
    pub fn expose_attachments<T>(&self, operation: impl FnOnce(&[u8]) -> T) -> T {
        match &self.replacement {
            Some(bytes) => bytes.expose(operation),
            None => operation(&[]),
        }
    }

    /// Consumes the expansion into the common result and optional attachment.
    #[must_use]
    pub fn into_parts(self) -> (ResultMessage, Option<SensitiveBytes>) {
        (self.result, self.replacement)
    }
}

impl Debug for ExpandedResult {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExpandedResult")
            .field("outcome", &self.result.outcome())
            .field(
                "replacement_bytes",
                &self.replacement.as_ref().map_or(0, SensitiveBytes::len),
            )
            .finish()
    }
}

/// Projects a common invocation into the restricted JSON-lines profile.
///
/// # Errors
///
/// Returns [`Error::IneligibleInvocation`] for a semantic invocation outside
/// the fixed profile, invalid UTF-8 content, or content/metadata that exceeds
/// the negotiated projection limits, and a fixed protocol error for malformed
/// common input.
pub fn project_request(
    invocation: &Invocation,
    attachments: &SensitiveAttachments,
    limits: Limits,
) -> Result<Request, Error> {
    if invocation.applicability.is_some() || invocation.connection_context.is_some() {
        return Err(Error::IneligibleInvocation);
    }
    invocation.validate()?;
    limits.validate()?;
    if !invocation.is_active() {
        return Err(Error::IneligibleInvocation);
    }
    let allowed = invocation
        .allowed
        .clone()
        .ok_or(Error::IneligibleInvocation)?;
    validate_profile_grant(&allowed).map_err(|_| Error::IneligibleInvocation)?;
    let payload = match &invocation.payload {
        Payload::AccessContext(payload) => {
            if !attachments.is_empty() {
                return Err(Error::IneligibleInvocation);
            }
            RequestPayload::AccessContext(payload.clone())
        }
        Payload::HttpRequest(payload) => {
            let content = &payload.content;
            if content.representation != Representation::CanonicalIdentity
                || content.completeness != Completeness::Complete
                || content.media_type.is_none()
                || content
                    .content_codings
                    .as_ref()
                    .is_some_and(|codings| codings.iter().any(|coding| coding != "identity"))
            {
                return Err(Error::IneligibleInvocation);
            }
            let text = match content.attachment.as_deref() {
                Some(id) => attachments
                    .expose(id, |bytes| std::str::from_utf8(bytes).map(str::to_owned))
                    .ok_or(Error::IneligibleInvocation)?
                    .map_err(|_| Error::IneligibleInvocation)?,
                None if attachments.is_empty() => String::new(),
                None => return Err(Error::IneligibleInvocation),
            };
            RequestPayload::HttpRequest(HttpRequestPayload {
                method: payload.method.clone(),
                url: payload.url.clone(),
                http_version: payload.http_version,
                headers: payload.headers.clone(),
                trailers: payload.trailers.clone(),
                content: InlineContent {
                    media_type: content
                        .media_type
                        .clone()
                        .ok_or(Error::IneligibleInvocation)?,
                    representation: content.representation,
                    completeness: content.completeness,
                    content_codings: content.content_codings.clone(),
                    payload_profile: content.payload_profile.clone(),
                    text,
                },
            })
        }
        _ => return Err(Error::IneligibleInvocation),
    };
    let request = Request {
        tag: InvokeTag::Invoke,
        processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
        operation_id: invocation.operation_id.clone(),
        event: invocation.event,
        stage: invocation.stage,
        rule_id: invocation.rule_id.clone(),
        identity: invocation.identity.clone(),
        execution_context: invocation.execution_context.clone(),
        remaining_budget_ms: invocation
            .remaining_budget_ms
            .ok_or(Error::IneligibleInvocation)?,
        current_revision: invocation.current_revision.clone(),
        payload,
        allowed: Allowed::from_common(allowed).map_err(|_| Error::IneligibleInvocation)?,
    };
    if request
        .inline_text()
        .is_some_and(|text| text.len() as u64 > limits.max_inline_body_bytes)
    {
        return Err(Error::IneligibleInvocation);
    }
    request.validate(limits)?;
    match request_line_size(&request, limits) {
        Ok(_) => {}
        Err(Error::LineTooLong | Error::Codec(ProtocolError::MetadataTooLarge)) => {
            return Err(Error::IneligibleInvocation);
        }
        Err(error) => return Err(error),
    }
    Ok(request)
}

/// Encodes a hello record without its LF delimiter.
///
/// # Errors
///
/// Returns a strict validation or serialization error.
pub fn encode_hello(hello: &Hello) -> Result<Zeroizing<Vec<u8>>, Error> {
    hello.validate()?;
    encode_value(hello, bounds::MAX_METADATA_BYTES)
}

/// Decodes a strict hello record without its LF delimiter.
///
/// # Errors
///
/// Returns a strict codec or startup-contract error.
pub fn decode_hello(bytes: &[u8]) -> Result<Hello, Error> {
    let hello: Hello = decode_value(bytes, bounds::MAX_METADATA_BYTES)?;
    hello.validate()?;
    Ok(hello)
}

/// Encodes a ready record without its LF delimiter.
///
/// # Errors
///
/// Returns a strict validation or serialization error.
pub fn encode_ready(ready: &Ready) -> Result<Zeroizing<Vec<u8>>, Error> {
    ready.validate()?;
    encode_value(ready, bounds::MAX_METADATA_BYTES)
}

/// Decodes a strict ready record without its LF delimiter.
///
/// # Errors
///
/// Returns a strict codec or startup-contract error.
pub fn decode_ready(bytes: &[u8]) -> Result<Ready, Error> {
    let ready: Ready = decode_value(bytes, bounds::MAX_METADATA_BYTES)?;
    ready.validate()?;
    Ok(ready)
}

/// Encodes one request without its LF delimiter.
///
/// # Errors
///
/// Returns a strict validation, bound, or serialization error.
pub fn encode_request(request: &Request, limits: Limits) -> Result<Zeroizing<Vec<u8>>, Error> {
    let size = request_line_size(request, limits)?;
    encode_exact(request, size)
}

/// Computes the exact encoded request size without materializing a record.
///
/// # Errors
///
/// Returns a strict validation or negotiated-bound error.
pub fn request_line_size(request: &Request, limits: Limits) -> Result<usize, Error> {
    request.validate(limits)?;
    let size = encoded_size(request)?;
    check_metadata_size(size, request.inline_text(), limits)?;
    check_line_size(size, limits.request_line_bytes()?)?;
    Ok(size)
}

/// Decodes one strict request without its LF delimiter.
///
/// # Errors
///
/// Returns a strict codec, profile, or bound error.
pub fn decode_request(bytes: &[u8], limits: Limits) -> Result<Request, Error> {
    let request: Request = decode_value(bytes, limits.request_line_bytes()?)?;
    request.validate(limits)?;
    check_metadata_size(encoded_size(&request)?, request.inline_text(), limits)?;
    Ok(request)
}

/// Encodes one result without its LF delimiter.
///
/// Encoding deliberately accepts structurally valid application results whose
/// effects may later fail common semantic or grant validation.
///
/// # Errors
///
/// Returns a strict validation, bound, or serialization error.
pub fn encode_result(result: &ResultRecord, limits: Limits) -> Result<Zeroizing<Vec<u8>>, Error> {
    let size = result_line_size(result, limits)?;
    encode_exact(result, size)
}

/// Computes the exact encoded result size without materializing a record.
///
/// Application-invalid effects are intentionally measurable and encodable so
/// they can follow the same common expansion/validation path as received
/// results.
///
/// # Errors
///
/// Returns a strict wire-validation or negotiated-bound error.
pub fn result_line_size(result: &ResultRecord, limits: Limits) -> Result<usize, Error> {
    result.validate_wire(limits)?;
    let size = encoded_size(result)?;
    check_metadata_size(size, result.inline_text(), limits)?;
    check_line_size(size, limits.result_line_bytes()?)?;
    Ok(size)
}

/// Decodes one strict result without its LF delimiter.
///
/// This validates only worker-fatal wire constraints. The result must then be
/// passed through [`ResultRecord::expand`] and [`crate::validate_result`]; those
/// application failures do not terminate the worker.
///
/// # Errors
///
/// Returns a strict codec, profile, or bound error.
pub fn decode_result(bytes: &[u8], limits: Limits) -> Result<ResultRecord, Error> {
    let result: ResultRecord = decode_value(bytes, limits.result_line_bytes()?)?;
    result.validate_wire(limits)?;
    check_metadata_size(encoded_size(&result)?, result.inline_text(), limits)?;
    Ok(result)
}

fn decode_value<T: DeserializeOwned>(bytes: &[u8], max: usize) -> Result<T, Error> {
    if bytes.is_empty() {
        return Err(Error::InvalidRecord);
    }
    if bytes.len() > max {
        return Err(Error::LineTooLong);
    }
    if bytes.last() == Some(&b'\r') || std::str::from_utf8(bytes).is_err() {
        return Err(Error::InvalidRecord);
    }
    if !has_valid_unicode_escapes(bytes) {
        return Err(Error::InvalidRecord);
    }
    reject_duplicate_keys(bytes)?;
    let value = serde_json::from_slice(bytes).map_err(|_| Error::InvalidRecord)?;
    Ok(value)
}

fn has_valid_unicode_escapes(bytes: &[u8]) -> bool {
    let mut index = 0;
    let mut in_string = false;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                in_string = !in_string;
                index += 1;
            }
            b'\\' if in_string => {
                let Some(&escape) = bytes.get(index + 1) else {
                    return false;
                };
                if escape != b'u' {
                    index += 2;
                    continue;
                }
                let Some(first) = unicode_escape(bytes, index) else {
                    return false;
                };
                if (0xd800..=0xdbff).contains(&first) {
                    let second_index = index + 6;
                    let Some(second) = unicode_escape(bytes, second_index) else {
                        return false;
                    };
                    if !(0xdc00..=0xdfff).contains(&second) {
                        return false;
                    }
                    index += 12;
                } else if (0xdc00..=0xdfff).contains(&first) {
                    return false;
                } else {
                    index += 6;
                }
            }
            _ => index += 1,
        }
    }
    true
}

fn unicode_escape(bytes: &[u8], index: usize) -> Option<u16> {
    if bytes.get(index..index + 2)? != b"\\u" {
        return None;
    }
    let digits = bytes.get(index + 2..index + 6)?;
    digits.iter().try_fold(0_u16, |value, byte| {
        let digit = match byte {
            b'0'..=b'9' => u16::from(*byte - b'0'),
            b'a'..=b'f' => u16::from(*byte - b'a' + 10),
            b'A'..=b'F' => u16::from(*byte - b'A' + 10),
            _ => return None,
        };
        Some((value << 4) | digit)
    })
}

fn encode_value<T: Serialize>(value: &T, max: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let size = encoded_size(value)?;
    check_line_size(size, max)?;
    encode_exact(value, size)
}

fn encoded_size(value: &impl Serialize) -> Result<usize, Error> {
    let mut writer = CountingWriter::default();
    serde_json::to_writer(&mut writer, value).map_err(|_| Error::EncodingFailed)?;
    Ok(writer.len)
}

fn encode_exact<T: Serialize>(value: &T, size: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size)
        .map_err(|_| Error::AllocationFailed)?;
    let mut writer = ExactWriter {
        bytes: Zeroizing::new(bytes),
        expected: size,
    };
    serde_json::to_writer(&mut writer, value).map_err(|_| Error::EncodingFailed)?;
    if writer.bytes.len() != size {
        return Err(Error::EncodingFailed);
    }
    Ok(writer.bytes)
}

fn check_line_size(size: usize, max: usize) -> Result<(), Error> {
    if size > max {
        Err(Error::LineTooLong)
    } else {
        Ok(())
    }
}

fn check_metadata_size(
    total_size: usize,
    inline_text: Option<&str>,
    limits: Limits,
) -> Result<(), Error> {
    let metadata_size = if let Some(text) = inline_text {
        total_size
            .checked_sub(encoded_size(&text)?)
            .and_then(|size| size.checked_add(2))
            .ok_or(Error::EncodingFailed)?
    } else {
        total_size
    };
    let ceiling = limits
        .max_metadata_bytes
        .checked_add(LINE_ENVELOPE_BYTES)
        .ok_or(Error::InvalidLimits)?;
    if metadata_size as u64 > ceiling {
        Err(ProtocolError::MetadataTooLarge.into())
    } else {
        Ok(())
    }
}

#[derive(Default)]
struct CountingWriter {
    len: usize,
}

impl Write for CountingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.len = self
            .len
            .checked_add(bytes.len())
            .ok_or_else(|| io::Error::other("encoded size overflow"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ExactWriter {
    bytes: Zeroizing<Vec<u8>>,
    expected: usize,
}

impl Write for ExactWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.bytes.len().saturating_add(bytes.len()) > self.expected {
            return Err(io::Error::other("encoded size changed"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Incremental bounded LF record decoder.
///
/// The decoder reserves `max_line_bytes` once, reuses and wipes that retained
/// storage after each record, and becomes permanently failed after its first
/// error. Returned records use separately owned zeroizing storage.
pub struct LineDecoder {
    max_line_bytes: usize,
    pending: Zeroizing<Vec<u8>>,
    failed: bool,
}

impl LineDecoder {
    /// Creates a decoder for one configured line ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLimits`] when the ceiling is zero or
    /// [`Error::AllocationFailed`] when its retained buffer cannot be reserved.
    pub fn new(max_line_bytes: usize) -> Result<Self, Error> {
        if max_line_bytes == 0 {
            return Err(Error::InvalidLimits);
        }
        let mut pending = Vec::new();
        pending
            .try_reserve_exact(max_line_bytes)
            .map_err(|_| Error::AllocationFailed)?;
        Ok(Self {
            max_line_bytes,
            pending: Zeroizing::new(pending),
            failed: false,
        })
    }

    /// Consumes a stream fragment and returns every complete record.
    ///
    /// # Errors
    ///
    /// Rejects blank records, CRLF, or a line that crosses its ceiling before
    /// LF arrives. After an error every later call returns
    /// [`Error::DecoderFailed`].
    pub fn push(&mut self, fragment: &[u8]) -> Result<Vec<Zeroizing<Vec<u8>>>, Error> {
        if self.failed {
            return Err(Error::DecoderFailed);
        }
        let mut records = Vec::new();
        for &byte in fragment {
            if byte == b'\n' {
                if self.pending.is_empty() || self.pending.last() == Some(&b'\r') {
                    self.fail();
                    return Err(Error::InvalidRecord);
                }
                let mut record = Vec::new();
                record.try_reserve_exact(self.pending.len()).map_err(|_| {
                    self.fail();
                    Error::AllocationFailed
                })?;
                record.extend_from_slice(&self.pending);
                self.wipe_pending();
                records.push(Zeroizing::new(record));
            } else {
                if self.pending.len() == self.max_line_bytes {
                    self.fail();
                    return Err(Error::LineTooLong);
                }
                self.pending.push(byte);
            }
        }
        Ok(records)
    }

    /// Finishes the stream, accepting only an empty record buffer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnexpectedEof`] for an unterminated record.
    pub fn finish(&mut self) -> Result<(), Error> {
        if self.failed {
            return Err(Error::DecoderFailed);
        }
        if self.pending.is_empty() {
            Ok(())
        } else {
            self.fail();
            Err(Error::UnexpectedEof)
        }
    }

    fn fail(&mut self) {
        self.wipe_pending();
        self.failed = true;
    }

    fn wipe_pending(&mut self) {
        self.pending.as_mut_slice().zeroize();
        self.pending.clear();
    }
}

impl Debug for LineDecoder {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LineDecoder")
            .field("max_line_bytes", &self.max_line_bytes)
            .field("pending_bytes", &self.pending.len())
            .field("failed", &self.failed)
            .finish()
    }
}

/// Fixed, non-revealing JSON-lines error classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// The advertised limits are invalid or inconsistent.
    InvalidLimits,
    /// A record crossed its configured byte ceiling.
    LineTooLong,
    /// A record is malformed JSON, invalid UTF-8, blank, CRLF, or has an
    /// otherwise invalid wire shape.
    InvalidRecord,
    /// A required bounded buffer could not be allocated.
    AllocationFailed,
    /// A value could not be serialized deterministically.
    EncodingFailed,
    /// EOF interrupted a record.
    UnexpectedEof,
    /// The incremental decoder was used after a fatal error.
    DecoderFailed,
    /// Startup used another semantic version.
    UnsupportedVersion,
    /// Startup used another profile.
    UnsupportedProfile,
    /// A common invocation cannot be represented by this restricted profile.
    IneligibleInvocation,
    /// A result does not name the sole pending operation.
    WrongOperationId,
    /// Strict codec, startup, or request validation failed. A received record
    /// with this class terminates the worker.
    Codec(ProtocolError),
    /// A structurally valid result violated common result semantics. The
    /// caller applies the configured step failure action and keeps the worker.
    Application(ProtocolError),
}

impl From<ProtocolError> for Error {
    fn from(error: ProtocolError) -> Self {
        Self::Codec(error)
    }
}

impl Error {
    /// Reports whether this error from processing a received record requires
    /// terminating the worker.
    #[must_use]
    pub const fn terminates_worker(self) -> bool {
        !matches!(self, Self::Application(_) | Self::IneligibleInvocation)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let class = match self {
            Self::InvalidLimits => "invalid_limits",
            Self::LineTooLong => "line_too_long",
            Self::InvalidRecord => "invalid_record",
            Self::AllocationFailed => "allocation_failed",
            Self::EncodingFailed => "encoding_failed",
            Self::UnexpectedEof => "unexpected_eof",
            Self::DecoderFailed => "decoder_failed",
            Self::UnsupportedVersion => "unsupported_version",
            Self::UnsupportedProfile => "unsupported_profile",
            Self::IneligibleInvocation => "ineligible_invocation",
            Self::WrongOperationId => "wrong_operation_id",
            Self::Codec(error) | Self::Application(error) => error.class(),
        };
        write!(formatter, "processor JSON-lines error: {class}")
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits::new(32 * 1024, 1024 * 1024, 1024 * 1024).expect("limits")
    }

    #[test]
    fn projection_rejects_scoped_applicability_and_connection_context() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../fixtures/access-processor-protocol/vectors/invoke/active-access-request-context.json"
        )).unwrap();
        let mut invocation: Invocation = crate::decode(
            &serde_json::to_vec(&fixture["metadata"]).unwrap(),
            bounds::MAX_METADATA_BYTES,
        )
        .unwrap();
        let allowed = invocation.allowed.as_mut().unwrap();
        allowed.flows = vec![Flow::Continue, Flow::Deny];
        allowed.synthetic = None;
        let attachments = SensitiveAttachments::split(&[], Zeroizing::new(Vec::new())).unwrap();
        assert!(project_request(&invocation, &attachments, limits()).is_ok());
        invocation.applicability = Some(crate::ApplicabilityContext {
            scope_binding_id: "scope".to_owned(),
            receiver_policy_generation: "generation".to_owned(),
            unit_kind: crate::ApplicabilityUnitKind::HttpRequest,
        });
        assert!(matches!(
            project_request(&invocation, &attachments, limits()),
            Err(Error::IneligibleInvocation)
        ));
        invocation.applicability = None;
        invocation.connection_context = Some(crate::ConnectionContext {
            method: "GET".to_owned(),
            destination: invocation.destination.clone(),
            headers: Vec::new(),
        });
        assert!(matches!(
            project_request(&invocation, &attachments, limits()),
            Err(Error::IneligibleInvocation)
        ));
    }

    #[test]
    fn startup_is_exact_and_strict() {
        let hello = Hello::new(limits()).expect("hello");
        let encoded = encode_hello(&hello).expect("encode");
        assert_eq!(decode_hello(&encoded).expect("decode"), hello);
        assert!(matches!(
            decode_ready(br#"{"type":"ready","processing_protocol_version":2,"profile":"processor_jsonl_v1","extra":true}"#),
            Err(Error::InvalidRecord)
        ));
        assert!(matches!(
            decode_ready(br#"{"type":"ready","type":"ready","processing_protocol_version":2,"profile":"processor_jsonl_v1"}"#),
            Err(Error::Codec(ProtocolError::DuplicateKey))
        ));
    }

    #[test]
    fn incremental_lines_are_bounded_and_lf_only() {
        let mut decoder = LineDecoder::new(4).expect("decoder");
        let reserved = decoder.pending.capacity();
        assert!(reserved >= 4);
        let records = decoder.push(b"{}\n[]\n[").expect("records");
        assert_eq!(records.len(), 2);
        assert_eq!(decoder.pending.capacity(), reserved);
        assert_eq!(decoder.finish(), Err(Error::UnexpectedEof));

        let mut overflow = LineDecoder::new(4).expect("decoder");
        assert_eq!(overflow.push(b"12345"), Err(Error::LineTooLong));
        assert_eq!(overflow.push(b"\n"), Err(Error::DecoderFailed));

        let mut crlf = LineDecoder::new(4).expect("decoder");
        assert_eq!(crlf.push(b"{}\r\n"), Err(Error::InvalidRecord));

        let mut exact = LineDecoder::new(4).expect("decoder");
        let exact_reserved = exact.pending.capacity();
        let records = exact.push(b"1234\n").expect("exact ceiling");
        assert_eq!(records.len(), 1);
        assert_eq!(exact.pending.capacity(), exact_reserved);
    }

    #[test]
    fn multiline_and_json_source_text_round_trip() {
        let json = format!(
            "{{\"type\":\"invoke\",\"processing_protocol_version\":2,\"operation_id\":\"op_1\",\"event\":\"http.request.unit\",\"stage\":\"ordinary_http\",\"rule_id\":\"rule\",\"identity\":{{\"state\":\"anonymous\"}},\"execution_context\":null,\"remaining_budget_ms\":1000,\"current_revision\":{{\"unit_id\":\"unit\",\"number\":0,\"revision_token\":\"00000000000000000000000000000000\"}},\"payload\":{{\"kind\":\"http_request\",\"method\":\"POST\",\"url\":\"https://example.invalid/v1\",\"http_version\":\"2\",\"headers\":[],\"trailers\":[],\"content\":{{\"media_type\":\"application/json\",\"representation\":\"canonical_identity\",\"completeness\":\"complete\",\"payload_profile\":\"generic.json@1\",\"text\":{}}}}},\"allowed\":{{\"flows\":[\"continue\",\"deny\"],\"replacement\":{{\"target\":\"content\",\"representation\":\"canonical_identity\",\"max_bytes\":1048576}},\"outputs\":[],\"finalization\":\"none\",\"coverage\":\"required\"}}}}",
            serde_json::to_string("{\n  \"message\": \"hello\"\n}").expect("string")
        );
        let request = decode_request(json.as_bytes(), limits()).expect("decode");
        let RequestPayload::HttpRequest(payload) = &request.payload else {
            panic!("http payload")
        };
        assert_eq!(payload.content.text, "{\n  \"message\": \"hello\"\n}");
        assert!(!format!("{request:?}").contains("hello"));
        let encoded = encode_request(&request, limits()).expect("encode");
        assert_eq!(
            request_line_size(&request, limits()).expect("size"),
            encoded.len()
        );
        let decoded = decode_request(&encoded, limits()).expect("decode again");
        assert_eq!(decoded, request);
    }

    #[test]
    fn unpaired_surrogate_is_rejected() {
        let json = br#"{"type":"result","processing_protocol_version":2,"operation_id":"op","outcome":"effects","flow":"continue","outputs":[],"reason_code":"\ud800"}"#;
        assert!(matches!(
            decode_result(json, limits()),
            Err(Error::InvalidRecord)
        ));
    }

    #[test]
    fn result_codec_defers_application_effect_validation() {
        let deny_with_replacement = br#"{"type":"result","processing_protocol_version":2,"operation_id":"op","outcome":"effects","flow":"deny","replacement":{"target":"content","representation":"canonical_identity","text":"blocked"},"outputs":[]}"#;
        let result = decode_result(deny_with_replacement, limits()).expect("wire-valid result");
        assert_eq!(
            result_line_size(&result, limits()).expect("size"),
            deny_with_replacement.len()
        );

        let duplicate = br#"{"type":"result","processing_protocol_version":2,"operation_id":"op","operation_id":"op","outcome":"effects","flow":"continue","outputs":[]}"#;
        let error = decode_result(duplicate, limits()).expect_err("duplicate key");
        assert!(error.terminates_worker());
        assert!(!Error::Application(ProtocolError::InvalidResult).terminates_worker());
    }

    #[test]
    fn optional_members_reject_explicit_null() {
        let result = br#"{"type":"result","processing_protocol_version":2,"operation_id":"op","outcome":"effects","basis_revision":null,"flow":"continue","outputs":[]}"#;
        assert!(matches!(
            decode_result(result, limits()),
            Err(Error::InvalidRecord)
        ));

        let request = br#"{"type":"invoke","processing_protocol_version":2,"operation_id":"op","event":"access.request.context","stage":"ordinary_http","rule_id":"rule","identity":{"state":"anonymous"},"execution_context":null,"remaining_budget_ms":100,"current_revision":null,"payload":{"kind":"access_context","method":"GET","url":"https://example.invalid/","http_version":"1.1","headers":[],"body_availability":"omitted"},"allowed":{"flows":["continue"],"outputs":[],"finalization":"none","coverage":"forbidden","metadata_only_unit":true}}"#;
        assert!(matches!(
            decode_request(request, limits()),
            Err(Error::InvalidRecord)
        ));
    }

    #[test]
    fn escaped_content_and_metadata_have_independent_bounds() {
        let limits = Limits::new(4096, 16, 16).expect("limits");
        let baseline = br#"{"type":"invoke","processing_protocol_version":2,"operation_id":"op","event":"http.request.unit","stage":"ordinary_http","rule_id":"rule","identity":{"state":"anonymous"},"execution_context":null,"remaining_budget_ms":100,"current_revision":{"unit_id":"unit","number":0,"revision_token":"00000000000000000000000000000000"},"payload":{"kind":"http_request","method":"POST","url":"https://example.invalid/","http_version":"2","headers":[],"trailers":[],"content":{"media_type":"application/json","representation":"canonical_identity","completeness":"complete","text":""}},"allowed":{"flows":["continue"],"outputs":[],"finalization":"none","coverage":"required"}}"#;
        let mut request = decode_request(baseline, limits).expect("request");
        if let RequestPayload::HttpRequest(payload) = &mut request.payload {
            payload.content.text = "\0".repeat(16);
        }
        let encoded = encode_request(&request, limits).expect("worst-case escaping");
        assert!(encoded.len() as u64 <= limits.max_request_line_bytes);
        if let RequestPayload::HttpRequest(payload) = &mut request.payload {
            payload.content.text.push('\0');
        }
        assert!(matches!(
            encode_request(&request, limits),
            Err(Error::Codec(ProtocolError::InvalidInvocation))
        ));

        if let RequestPayload::HttpRequest(payload) = &mut request.payload {
            payload.content.text.clear();
            payload.headers = (0..bounds::MAX_LIST_LEN)
                .map(|_| {
                    (
                        "x-test".to_owned(),
                        "x".repeat(bounds::MAX_HEADER_VALUE_LEN),
                    )
                })
                .collect();
        }
        assert!(matches!(
            encode_request(&request, limits),
            Err(Error::Codec(ProtocolError::MetadataTooLarge))
        ));
    }
}
