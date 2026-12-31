//! Cross-message validation: invocations against the negotiated session and
//! results against their pending invocation.

mod scoped;

use crate::attachments::{SensitiveAttachments, validate_descriptors};
use crate::codec::Message;
use crate::invocation::{FramingProfile, Invocation, MessageType, Origin, Payload};
use crate::result::{Coverage, FailureError, OutputValue, Replacement, ResultMessage, Synthetic};
use crate::session::{
    AllowedEffects, Binding, CoverageRequirement, Flow, NegotiatedSession, ObservationView,
    SessionLimits,
};
use crate::{ProtocolError, bounds};

/// Effective metadata and attachment bounds for one session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtocolLimits {
    /// Maximum metadata bytes.
    pub metadata_bytes: usize,
    /// Maximum attachment descriptors per message.
    pub attachment_count: u64,
    /// Maximum bytes of one attachment.
    pub attachment_bytes_each: u64,
    /// Maximum aggregate attachment bytes per message.
    pub attachment_bytes_total: u64,
}

impl ProtocolLimits {
    /// The fixed protocol ceilings.
    pub const CEILING: Self = Self {
        metadata_bytes: bounds::MAX_METADATA_BYTES,
        attachment_count: bounds::MAX_LIST_LEN as u64,
        attachment_bytes_each: bounds::MAX_ATTACHMENT_BYTES,
        attachment_bytes_total: bounds::MAX_ATTACHMENT_BYTES,
    };

    /// Derives effective bounds from negotiated session limits, lowering the
    /// fixed ceilings only.
    #[must_use]
    pub fn from_session(limits: SessionLimits) -> Self {
        Self {
            metadata_bytes: usize::try_from(limits.metadata_bytes)
                .map_or(bounds::MAX_METADATA_BYTES, |bytes| {
                    bytes.min(bounds::MAX_METADATA_BYTES)
                }),
            attachment_count: limits.attachment_count.min(bounds::MAX_LIST_LEN as u64),
            attachment_bytes_each: limits
                .attachment_bytes_each
                .min(bounds::MAX_ATTACHMENT_BYTES),
            attachment_bytes_total: limits
                .attachment_bytes_total
                .min(bounds::MAX_ATTACHMENT_BYTES),
        }
    }
}

/// An invocation validated against its negotiated binding.
#[derive(Clone, Copy, Debug)]
pub struct ValidatedInvocation<'a> {
    /// The invocation.
    pub invocation: &'a Invocation,
    /// The negotiated binding it was dispatched under.
    pub binding: &'a Binding,
    /// Immutable receiver scope contract, present only after scoped admission.
    pub accepted_scope: Option<&'a crate::AcceptedScopeContract>,
}

/// Checks that `narrow` grants no authority beyond `wide`.
///
/// # Errors
///
/// Returns [`ProtocolError::CapabilityElevation`] when any flow,
/// replacement, synthetic kind, output slot, finalization, coverage, or
/// metadata-only grant exceeds `wide`.
pub fn validate_allowed_narrowing(
    narrow: &AllowedEffects,
    wide: &AllowedEffects,
) -> Result<(), ProtocolError> {
    if narrow.narrows(wide) {
        Ok(())
    } else {
        Err(ProtocolError::CapabilityElevation)
    }
}

/// Validates an invocation against the negotiated session and effective
/// limits.
///
/// # Errors
///
/// Returns [`ProtocolError::UnknownBinding`] when the binding, operation,
/// event, or stage was not negotiated; [`ProtocolError::CapabilityElevation`]
/// when the invocation's allowed set is wider than the binding;
/// [`ProtocolError::InvalidView`] or [`ProtocolError::InvalidInvocation`]
/// for observation view/linkage/synthetic mismatches; and
/// [`ProtocolError::AttachmentLimitExceeded`] when descriptors exceed the
/// limits.
pub fn validate_invocation<'a>(
    invocation: &'a Invocation,
    session: &'a NegotiatedSession,
    limits: ProtocolLimits,
) -> Result<ValidatedInvocation<'a>, ProtocolError> {
    invocation.validate()?;
    let binding = session
        .binding(&invocation.binding_id)
        .ok_or(ProtocolError::UnknownBinding)?;
    if invocation.operation != binding.operation()
        || invocation.operation != session.class().operation()
        || !binding.events().contains(&invocation.event)
        || !binding.stages().contains(&invocation.stage)
    {
        return Err(ProtocolError::UnknownBinding);
    }
    let accepted_scope = scoped::validate_invocation(invocation, session, binding)?;
    if let Some(content) = invocation.payload.content()
        && content.payload_profile.as_deref() != binding.payload_profile()
    {
        return Err(ProtocolError::UnknownBinding);
    }
    for headers in selected_payload_headers(&invocation.payload)
        .into_iter()
        .flatten()
    {
        if headers.iter().any(|(name, _)| {
            !binding
                .selected_headers()
                .iter()
                .any(|selected| selected == name)
        }) {
            return Err(ProtocolError::UnknownBinding);
        }
    }
    match binding {
        Binding::ContentProcess(active) => {
            let allowed = invocation
                .allowed
                .as_ref()
                .ok_or(ProtocolError::InvalidInvocation)?;
            validate_allowed_narrowing(allowed, &active.allowed)?;
        }
        Binding::TrafficObserve(observer) => {
            if invocation.event.is_view_event() && invocation.view != observer.view {
                return Err(ProtocolError::InvalidView);
            }
            if observer.metadata_only {
                if invocation.event.is_content_unit()
                    && invocation.related_active_operation_id.is_none()
                {
                    return Err(ProtocolError::InvalidInvocation);
                }
                if !invocation.attachments.is_empty() {
                    return Err(ProtocolError::InvalidInvocation);
                }
            } else if invocation.related_active_operation_id.is_some()
                && (observer.view != Some(ObservationView::EffectiveUpstream)
                    || !matches!(
                        invocation.event,
                        crate::Event::HttpRequestUnit | crate::Event::StreamMessageClient
                    ))
            {
                return Err(ProtocolError::InvalidInvocation);
            }
            if invocation.origin == Origin::Proxy
                && invocation.event.is_content_unit()
                && !observer.include_synthetic
            {
                return Err(ProtocolError::InvalidInvocation);
            }
        }
    }
    validate_descriptors(
        &invocation.attachments,
        limits.attachment_count,
        limits.attachment_bytes_each,
        limits.attachment_bytes_total,
    )?;
    Ok(ValidatedInvocation {
        invocation,
        binding,
        accepted_scope,
    })
}

fn selected_payload_headers(payload: &Payload) -> [Option<&[(String, String)]>; 2] {
    match payload {
        Payload::AccessContext(payload) => [Some(&payload.headers), None],
        Payload::HttpRequest(payload) => [Some(&payload.headers), Some(&payload.trailers)],
        Payload::HttpResponse(payload) => [Some(&payload.headers), Some(&payload.trailers)],
        Payload::HttpHead(payload) => [Some(&payload.headers), None],
        Payload::HttpTrailers(payload) => match &payload.trailers {
            crate::invocation::TrailerProjection::Selected { headers } => [Some(headers), None],
            crate::invocation::TrailerProjection::Omitted { .. } => [None, None],
        },
        Payload::LogicalMessage(payload) => [
            payload
                .end_stream
                .as_ref()
                .map(|end_stream| end_stream.trailers.as_slice()),
            None,
        ],
        _ => [None, None],
    }
}

/// Accepted active effects of a validated result.
#[derive(Clone, Copy, Debug)]
pub struct AcceptedEffects<'a> {
    /// Control outcome.
    pub flow: Flow,
    /// Accepted replacement.
    pub replacement: Option<&'a Replacement>,
    /// Accepted output values.
    pub outputs: &'a [OutputValue],
    /// Accepted synthetic output.
    pub synthetic: Option<&'a Synthetic>,
    /// Provisional-state declaration for finalization-required operations.
    pub prepared: Option<bool>,
    /// Coverage assessment.
    pub coverage: Option<&'a Coverage>,
    /// Receiver classification bound to this exact admitted invocation.
    pub applicability: Option<&'a crate::ApplicabilityDecision>,
}

impl AcceptedEffects<'_> {
    /// Reports whether the proxy must finalize the operation: `prepared` was
    /// declared true.
    #[must_use]
    pub fn requires_finalization(&self) -> bool {
        self.prepared == Some(true)
    }
}

/// A result validated against its pending invocation.
#[derive(Clone, Copy, Debug)]
pub struct ValidatedResult<'a> {
    /// The result.
    pub result: &'a ResultMessage,
    /// Accepted effects for an `effects` outcome.
    pub effects: Option<AcceptedEffects<'a>>,
    /// Failure details for a `failure` outcome.
    pub failure: Option<&'a FailureError>,
}

/// Validates a result against its pending invocation, binding, and the
/// session's effective limits.
///
/// The event, operation, unit, and basis revision must match exactly; every
/// attachment descriptor must fit the negotiated count, per-attachment, and
/// aggregate byte limits before any effect is accepted (so synthetic bodies
/// and server messages, which carry no per-grant byte bound, are bounded by
/// the session contract); every effect must be permitted by both the
/// negotiated binding and the invocation's allowed set; synthesis must be
/// stage-valid, including the declared close/keep-alive disposition of a
/// synthetic HTTP response; `prepared` is required exactly when the
/// invocation requires finalization; and coverage follows the binding.
///
/// # Errors
///
/// Returns [`ProtocolError::WrongResultClass`],
/// [`ProtocolError::IdentityMismatch`], [`ProtocolError::StaleRevision`],
/// [`ProtocolError::CapabilityElevation`],
/// [`ProtocolError::AttachmentLimitExceeded`],
/// [`ProtocolError::InvalidStage`], [`ProtocolError::InvalidSynthetic`],
/// [`ProtocolError::InvalidPrepared`], [`ProtocolError::InvalidCoverage`], or
/// [`ProtocolError::InvalidResult`].
pub fn validate_result<'a>(
    result: &'a ResultMessage,
    pending: ValidatedInvocation<'_>,
    limits: ProtocolLimits,
) -> Result<ValidatedResult<'a>, ProtocolError> {
    result.validate()?;
    validate_descriptors(
        result.attachments(),
        limits.attachment_count,
        limits.attachment_bytes_each,
        limits.attachment_bytes_total,
    )?;
    let invocation = pending.invocation;
    if result.is_active() != invocation.is_active() {
        return Err(ProtocolError::WrongResultClass);
    }
    if result.event_id() != invocation.event_id || result.operation_id() != invocation.operation_id
    {
        return Err(ProtocolError::IdentityMismatch);
    }
    if result.is_active() {
        match (&invocation.current_revision, result.basis_revision()) {
            (Some(current), Some(basis)) => {
                if current.unit_id != basis.unit_id {
                    return Err(ProtocolError::IdentityMismatch);
                }
                if current.number != basis.number || current.revision_token != basis.revision_token
                {
                    return Err(ProtocolError::StaleRevision);
                }
            }
            (Some(_), None) => return Err(ProtocolError::StaleRevision),
            (None, Some(_)) => return Err(ProtocolError::InvalidResult),
            (None, None) => {}
        }
    }
    match result {
        ResultMessage::Effects { .. } => validate_effects(result, pending),
        ResultMessage::Failure { error, .. } => Ok(ValidatedResult {
            result,
            effects: None,
            failure: Some(error),
        }),
        ResultMessage::Processed { .. }
        | ResultMessage::RejectedRetryable { .. }
        | ResultMessage::RejectedPermanent { .. } => Ok(ValidatedResult {
            result,
            effects: None,
            failure: None,
        }),
    }
}

/// Validates the raw attachment bytes of an accepted result: text
/// replacements and synthetic text messages must be UTF-8.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidAttachment`] when a referenced attachment
/// is missing and [`ProtocolError::InvalidText`] when a text attachment is
/// not UTF-8.
pub fn validate_result_attachments(
    validated: &ValidatedResult<'_>,
    pending: ValidatedInvocation<'_>,
    attachments: &SensitiveAttachments,
) -> Result<(), ProtocolError> {
    validate_result_attachment_facts(validated, pending, |id| {
        attachments.expose(id, |bytes| std::str::from_utf8(bytes).is_ok())
    })
}

/// Validates one result's contiguous raw attachment region without splitting
/// or copying it.
///
/// # Errors
///
/// Returns [`ProtocolError::AttachmentLengthMismatch`] when descriptor
/// lengths do not consume `raw` exactly, [`ProtocolError::InvalidAttachment`]
/// when a referenced attachment is unavailable, and
/// [`ProtocolError::InvalidText`] when a text attachment is not UTF-8.
pub fn validate_result_attachment_region(
    validated: &ValidatedResult<'_>,
    pending: ValidatedInvocation<'_>,
    raw: &[u8],
) -> Result<(), ProtocolError> {
    let descriptors = validated.result.attachments();
    let expected = descriptors.iter().try_fold(0_u64, |total, descriptor| {
        total.checked_add(descriptor.length)
    });
    if expected != Some(raw.len() as u64) {
        return Err(ProtocolError::AttachmentLengthMismatch);
    }
    validate_result_attachment_facts(validated, pending, |id| {
        raw_attachment(descriptors, raw, id).map(|bytes| std::str::from_utf8(bytes).is_ok())
    })
}

fn validate_result_attachment_facts(
    validated: &ValidatedResult<'_>,
    pending: ValidatedInvocation<'_>,
    mut utf8_for: impl FnMut(&str) -> Option<bool>,
) -> Result<(), ProtocolError> {
    let Some(effects) = &validated.effects else {
        return Ok(());
    };
    let text_unit = matches!(
        &pending.invocation.payload,
        Payload::LogicalMessage(message)
            if message.message_type == Some(MessageType::Text)
                || message.framing.profile == FramingProfile::Sse
    );
    if let Some(replacement) = effects.replacement {
        let utf8 = utf8_for(&replacement.attachment).ok_or(ProtocolError::InvalidAttachment)?;
        if text_unit && !utf8 {
            return Err(ProtocolError::InvalidText);
        }
    }
    if let Some(Synthetic::StreamServerMessages(messages)) = effects.synthetic {
        for message in &messages.messages {
            let utf8 = utf8_for(&message.attachment).ok_or(ProtocolError::InvalidAttachment)?;
            if (message.message_type == Some(MessageType::Text)
                || messages.profile == FramingProfile::Sse)
                && !utf8
            {
                return Err(ProtocolError::InvalidText);
            }
        }
    }
    if let Some(Synthetic::HttpResponse(response)) = effects.synthetic
        && response
            .body
            .as_ref()
            .is_some_and(|body| utf8_for(body).is_none())
    {
        return Err(ProtocolError::InvalidAttachment);
    }
    for output in effects.outputs {
        if utf8_for(&output.attachment).is_none() {
            return Err(ProtocolError::InvalidAttachment);
        }
    }
    Ok(())
}

fn raw_attachment<'a>(
    descriptors: &[crate::AttachmentDescriptor],
    raw: &'a [u8],
    id: &str,
) -> Option<&'a [u8]> {
    let mut offset = 0_usize;
    for descriptor in descriptors {
        let length = usize::try_from(descriptor.length).ok()?;
        let end = offset.checked_add(length)?;
        if descriptor.id == id {
            return raw.get(offset..end);
        }
        offset = end;
    }
    None
}

fn validate_effects<'a>(
    result: &'a ResultMessage,
    pending: ValidatedInvocation<'_>,
) -> Result<ValidatedResult<'a>, ProtocolError> {
    let invocation = pending.invocation;
    let ResultMessage::Effects {
        flow,
        replacement,
        outputs,
        prepared,
        coverage,
        applicability,
        synthetic,
        attachments,
        ..
    } = result
    else {
        return Err(ProtocolError::InvalidResult);
    };
    scoped::validate_effects(result, pending)?;
    let invocation_allowed = invocation
        .allowed
        .as_ref()
        .ok_or(ProtocolError::InvalidInvocation)?;
    let binding_allowed = &pending
        .binding
        .active()
        .ok_or(ProtocolError::WrongResultClass)?
        .allowed;
    let grants = [invocation_allowed, binding_allowed];
    if !grants.iter().all(|grant| grant.allows_flow(*flow)) {
        return Err(ProtocolError::CapabilityElevation);
    }
    let length_of = |id: &str| {
        attachments
            .iter()
            .find(|descriptor| descriptor.id == id)
            .map(|descriptor| descriptor.length)
    };
    if let Some(replacement) = replacement {
        for grant in grants {
            let Some(granted) = grant.replacement else {
                return Err(ProtocolError::CapabilityElevation);
            };
            if granted.target != replacement.target
                || granted.representation != replacement.representation
            {
                return Err(ProtocolError::CapabilityElevation);
            }
            if length_of(&replacement.attachment).is_none_or(|length| length > granted.max_bytes) {
                return Err(ProtocolError::AttachmentLimitExceeded);
            }
        }
    }
    let outputs = outputs.as_deref().unwrap_or_default();
    for output in outputs {
        for grant in grants {
            let Some(granted) = grant.output(&output.slot) else {
                return Err(ProtocolError::CapabilityElevation);
            };
            if length_of(&output.attachment).is_none_or(|length| length > granted.max_bytes) {
                return Err(ProtocolError::AttachmentLimitExceeded);
            }
        }
    }
    if let Some(synthetic) = synthetic {
        validate_synthetic(synthetic, invocation, &grants)?;
    }
    let finalization_required = invocation_allowed.finalization().is_required();
    if finalization_required != prepared.is_some() {
        return Err(ProtocolError::InvalidPrepared);
    }
    let coverage_ok = match binding_allowed.coverage {
        CoverageRequirement::WhenSupported => {
            coverage.is_some()
                == matches!(
                    applicability,
                    Some(crate::ApplicabilityDecision::Supported { .. })
                )
        }
        CoverageRequirement::Required => coverage.is_some(),
        CoverageRequirement::Optional => true,
        CoverageRequirement::Forbidden => coverage.is_none(),
    };
    if !coverage_ok || (invocation.current_revision.is_none() && coverage.is_some()) {
        return Err(ProtocolError::InvalidCoverage);
    }
    Ok(ValidatedResult {
        result,
        effects: Some(AcceptedEffects {
            flow: *flow,
            replacement: replacement.as_ref(),
            outputs,
            synthetic: synthetic.as_ref(),
            prepared: *prepared,
            coverage: coverage.as_ref(),
            applicability: applicability.as_ref(),
        }),
        failure: None,
    })
}

/// Checks a synthetic output against the grants, the invocation stage, and
/// the stream profile or connection disposition rules.
fn validate_synthetic(
    synthetic: &Synthetic,
    invocation: &Invocation,
    grants: &[&AllowedEffects; 2],
) -> Result<(), ProtocolError> {
    let kind = synthetic.kind();
    if !grants.iter().all(|grant| grant.synthetic().contains(&kind)) {
        return Err(ProtocolError::CapabilityElevation);
    }
    // `validate_active` already rejects an invocation whose granted synthetic
    // kinds are not stage-valid, so a granted kind is always stage-valid
    // here; the check is kept as defense in depth so a result is never
    // accepted on the strength of an invalid grant.
    if !kind.allows_stage(invocation.stage) {
        return Err(ProtocolError::InvalidStage);
    }
    match synthetic {
        Synthetic::StreamServerMessages(messages) => {
            if invocation.payload.framing_profile() != Some(messages.profile) {
                return Err(ProtocolError::InvalidSynthetic);
            }
        }
        Synthetic::HttpResponse(response) => {
            if !response.connection.allows_stage(invocation.stage) {
                return Err(ProtocolError::InvalidSynthetic);
            }
        }
    }
    Ok(())
}
