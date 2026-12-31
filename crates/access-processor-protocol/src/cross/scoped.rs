//! Scope validation adds no authority beyond the admitted caller contract.

use crate::{
    AcceptedScopeContract, ApplicabilityDecision, ApplicabilityUnitKind, Binding, Completeness,
    CoverageStatus, Event, Flow, Invocation, NegotiatedSession, Payload, ProtocolError,
    ResultMessage, ScopeParserContract, UnknownPolicy,
};

use super::ValidatedInvocation;

pub(super) fn validate_invocation<'a>(
    invocation: &Invocation,
    session: &'a NegotiatedSession,
    binding: &Binding,
) -> Result<Option<&'a AcceptedScopeContract>, ProtocolError> {
    let scope_binding = session.scope_for_binding(binding.id());
    let (scope_binding, context) = match (scope_binding, invocation.applicability.as_ref()) {
        (None, None) => {
            if invocation.connection_context.is_some() {
                return Err(ProtocolError::InvalidInvocation);
            }
            return Ok(None);
        }
        (Some(scope), Some(context)) if context.scope_binding_id == scope.id => (scope, context),
        _ => return Err(ProtocolError::UnknownBinding),
    };
    let accepted = session
        .scope_contract(&scope_binding.id)
        .ok_or(ProtocolError::UnknownBinding)?;
    if context.receiver_policy_generation != accepted.receiver_policy_generation {
        return Err(ProtocolError::IdentityMismatch);
    }
    match (invocation.event, context.unit_kind) {
        (
            Event::AccessRequestContext,
            ApplicabilityUnitKind::HttpRequest | ApplicabilityUnitKind::StreamHead,
        ) if invocation.binding_id == scope_binding.context_binding_id => {}
        (Event::HttpRequestUnit, ApplicabilityUnitKind::HttpRequest)
        | (Event::HttpResponseUnit, ApplicabilityUnitKind::HttpResponse)
        | (Event::StreamMessageClient, ApplicabilityUnitKind::StreamMessage)
            if scope_binding
                .content_binding_ids
                .contains(&invocation.binding_id) => {}
        _ => return Err(ProtocolError::InvalidInvocation),
    }
    let stage_matches = match context.unit_kind {
        ApplicabilityUnitKind::HttpRequest => invocation.stage == crate::Stage::OrdinaryHttp,
        ApplicabilityUnitKind::HttpResponse => {
            invocation.stage == crate::Stage::ResponseHeadUncommitted
        }
        ApplicabilityUnitKind::StreamHead => matches!(
            invocation.stage,
            crate::Stage::ConnectRequest | crate::Stage::HeldStreamHead
        ),
        ApplicabilityUnitKind::StreamMessage => matches!(
            invocation.stage,
            crate::Stage::HeldStreamHead | crate::Stage::EstablishedStream
        ),
    };
    if !stage_matches {
        return Err(ProtocolError::InvalidStage);
    }
    if let Some(connection) = &invocation.connection_context {
        let context_binding = session
            .binding(&scope_binding.context_binding_id)
            .ok_or(ProtocolError::UnknownBinding)?;
        if connection.destination != invocation.destination
            || connection
                .headers
                .iter()
                .any(|(name, _)| !context_binding.selected_headers().contains(name))
        {
            return Err(ProtocolError::UnknownBinding);
        }
    } else if matches!(
        invocation.event,
        Event::StreamMessageClient | Event::HttpResponseUnit
    ) {
        return Err(ProtocolError::InvalidInvocation);
    }
    if invocation.event != Event::AccessRequestContext && invocation.payload.content().is_none() {
        return Err(ProtocolError::InvalidInvocation);
    }
    if let Some(content) = invocation.payload.content() {
        if content.completeness != Completeness::Complete || content.payload_profile.is_some() {
            return Err(ProtocolError::InvalidInvocation);
        }
        let input_bytes = input_bytes(invocation)?;
        if input_bytes > accepted.classification_max_bytes
            || !scope_binding.transport.iter().any(|grant| {
                transport_matches(
                    grant.event,
                    grant.representation,
                    grant.framing,
                    grant.message_type,
                    grant.message_coding.as_deref(),
                    invocation,
                ) && input_bytes <= grant.max_input_bytes
            })
        {
            return Err(ProtocolError::AttachmentLimitExceeded);
        }
    }
    Ok(Some(accepted))
}

fn input_bytes(invocation: &Invocation) -> Result<u64, ProtocolError> {
    let Some(attachment) = invocation
        .payload
        .content()
        .and_then(|content| content.attachment.as_ref())
    else {
        return Ok(0);
    };
    invocation
        .attachments
        .iter()
        .find(|descriptor| &descriptor.id == attachment)
        .map(|descriptor| descriptor.length)
        .ok_or(ProtocolError::InvalidAttachment)
}

fn transport_matches(
    event: Event,
    representation: crate::Representation,
    framing: Option<crate::FramingProfile>,
    message_type: Option<crate::MessageType>,
    coding: Option<&str>,
    invocation: &Invocation,
) -> bool {
    if event != invocation.event
        || invocation
            .payload
            .content()
            .is_none_or(|content| content.representation != representation)
    {
        return false;
    }
    match &invocation.payload {
        Payload::HttpRequest(_) | Payload::HttpResponse(_) => {
            framing.is_none() && message_type.is_none() && coding.is_none()
        }
        Payload::LogicalMessage(message) => {
            framing == Some(message.framing.profile)
                && message_type == message.message_type
                && coding == Some(message.framing.message_encoding.as_str())
        }
        _ => false,
    }
}

fn parser_matches(parser: &ScopeParserContract, invocation: &Invocation) -> bool {
    transport_matches(
        parser.event,
        parser.representation,
        parser.framing,
        parser.message_type,
        parser.message_coding.as_deref(),
        invocation,
    )
}

fn required_headers_present(parser: &ScopeParserContract, invocation: &Invocation) -> bool {
    let headers = match &invocation.payload {
        Payload::HttpRequest(payload) => Some(payload.headers.as_slice()),
        Payload::HttpResponse(payload) => Some(payload.headers.as_slice()),
        Payload::AccessContext(payload) => Some(payload.headers.as_slice()),
        Payload::LogicalMessage(_) => invocation
            .connection_context
            .as_ref()
            .map(|context| context.headers.as_slice()),
        _ => None,
    };
    parser
        .required_headers
        .iter()
        .all(|name| headers.is_some_and(|headers| headers.iter().any(|(actual, _)| actual == name)))
}

pub(super) fn validate_effects(
    result: &ResultMessage,
    pending: ValidatedInvocation<'_>,
) -> Result<(), ProtocolError> {
    let ResultMessage::Effects {
        applicability,
        flow,
        replacement,
        outputs,
        synthetic,
        prepared,
        coverage,
        ..
    } = result
    else {
        return Err(ProtocolError::InvalidResult);
    };
    let (contract, decision) = match (pending.accepted_scope, applicability) {
        (None, None) => return Ok(()),
        (Some(contract), Some(decision)) => (contract, decision),
        _ => return Err(ProtocolError::InvalidResult),
    };
    let invocation = pending.invocation;
    let context = invocation
        .applicability
        .as_ref()
        .ok_or(ProtocolError::InvalidInvocation)?;
    let metadata = invocation.event == Event::AccessRequestContext;
    if prepared.is_some()
        || synthetic.is_some()
        || outputs.as_ref().is_some_and(|values| !values.is_empty())
        || !matches!(flow, Flow::Continue | Flow::Deny)
    {
        return Err(ProtocolError::CapabilityElevation);
    }
    if context.unit_kind == ApplicabilityUnitKind::StreamHead {
        return match (decision, flow) {
            (ApplicabilityDecision::NeedsContent { .. }, Flow::Continue)
                if coverage.is_none() && replacement.is_none() =>
            {
                Ok(())
            }
            (
                ApplicabilityDecision::Unknown {
                    action: UnknownPolicy::Deny,
                    ..
                },
                Flow::Deny,
            ) if contract.unknown == UnknownPolicy::Deny
                && coverage.is_none()
                && replacement.is_none() =>
            {
                Ok(())
            }
            _ => Err(ProtocolError::InvalidResult),
        };
    }
    match decision {
        ApplicabilityDecision::Supported { profile } => {
            validate_supported(result, invocation, contract, profile)?;
        }
        ApplicabilityDecision::OutsideScope { .. } => {
            if *flow != Flow::Continue || coverage.is_some() || replacement.is_some() {
                return Err(ProtocolError::InvalidResult);
            }
        }
        ApplicabilityDecision::NeedsContent { .. } => {
            if !metadata || *flow != Flow::Continue || coverage.is_some() || replacement.is_some() {
                return Err(ProtocolError::InvalidResult);
            }
        }
        ApplicabilityDecision::Unknown { action, .. } => {
            let expected = match contract.unknown {
                UnknownPolicy::Deny => Flow::Deny,
                UnknownPolicy::Continue => Flow::Continue,
            };
            if *action != contract.unknown
                || *flow != expected
                || coverage.is_some()
                || replacement.is_some()
            {
                return Err(ProtocolError::InvalidResult);
            }
        }
    }
    Ok(())
}

fn validate_supported(
    result: &ResultMessage,
    invocation: &Invocation,
    contract: &AcceptedScopeContract,
    profile: &str,
) -> Result<(), ProtocolError> {
    let ResultMessage::Effects {
        flow,
        replacement,
        coverage,
        attachments,
        ..
    } = result
    else {
        return Err(ProtocolError::InvalidResult);
    };
    let metadata = invocation.event == Event::AccessRequestContext;
    let parser = contract
        .parsers
        .iter()
        .find(|parser| {
            parser.profile == profile
                && if metadata {
                    parser.event == Event::HttpRequestUnit
                        && required_headers_present(parser, invocation)
                } else {
                    parser_matches(parser, invocation)
                }
        })
        .ok_or(ProtocolError::UnknownBinding)?;
    if !required_headers_present(parser, invocation) {
        return Err(ProtocolError::UnknownBinding);
    }
    if metadata {
        if parser.event != Event::HttpRequestUnit
            || coverage.is_some()
            || replacement.is_some()
            || *flow != Flow::Continue
        {
            return Err(ProtocolError::InvalidResult);
        }
    } else {
        if !parser_matches(parser, invocation) || input_bytes(invocation)? > parser.max_input_bytes
        {
            return Err(ProtocolError::UnknownBinding);
        }
        let coverage = coverage.as_ref().ok_or(ProtocolError::InvalidCoverage)?;
        if coverage.profile.as_deref() != Some(profile)
            || (coverage.status != CoverageStatus::Complete && *flow != Flow::Deny)
        {
            return Err(ProtocolError::InvalidCoverage);
        }
        if let Some(replacement) = replacement {
            let bytes = attachments
                .iter()
                .find(|descriptor| descriptor.id == replacement.attachment)
                .ok_or(ProtocolError::InvalidAttachment)?
                .length;
            if bytes > parser.max_output_bytes
                || replacement.representation != parser.representation
            {
                return Err(ProtocolError::CapabilityElevation);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
