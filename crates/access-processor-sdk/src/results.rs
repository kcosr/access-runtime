//! Convenience constructors for active results answering one invocation.

use access_processor_protocol::{
    ApplicabilityDecision, Coverage, FailureError, Flow, Invocation, PROCESSING_PROTOCOL_VERSION,
    ProtocolError, ProtocolLimits, ResultMessage, ResultTag, UnknownPolicy, validate_invocation,
    validate_result,
};

use crate::{InvocationContext, SdkError};

/// Builds an `effects` result for `invocation` with `flow` and no other
/// effect; callers set replacement, outputs, synthetic, `prepared`, coverage,
/// and reason code on the returned message as their grant permits.
///
/// Scoped invocations must use [`supported`], [`outside_scope`], [`unknown`],
/// or [`needs_content`]. This constructor grants no applicability decision and
/// cannot satisfy a scoped binding by adding coverage alone.
#[must_use]
pub fn effects(invocation: &Invocation, flow: Flow) -> ResultMessage {
    ResultMessage::Effects {
        tag: ResultTag::Result,
        processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
        event_id: invocation.event_id.clone(),
        operation_id: invocation.operation_id.clone(),
        basis_revision: invocation.current_revision.clone(),
        flow,
        replacement: None,
        outputs: None,
        prepared: None,
        coverage: None,
        applicability: None,
        reason_code: None,
        synthetic: None,
        attachments: Vec::new(),
    }
}

/// Reports positive recognition outside this invocation's admitted scope.
///
/// This advances only the current scoped step and claims no coverage or effects.
///
/// # Errors
///
/// Refuses a cancelled, expired, unscoped, or mismatched invocation, an invalid
/// reason, or a decision not allowed by the negotiated contract.
pub fn outside_scope(
    context: &InvocationContext,
    invocation: &Invocation,
    reason: &str,
) -> Result<ResultMessage, SdkError> {
    access_processor_protocol::bounds::check_code(reason)?;
    scoped_effects(
        context,
        invocation,
        ApplicabilityDecision::OutsideScope {
            reason: reason.to_owned(),
        },
        None,
        Flow::Continue,
    )
}

/// Reports unknown operation identity under the receiver's admitted policy.
///
/// The caller cannot choose the unknown action here: a deny contract produces
/// `Deny`, and a discovery contract produces `Continue` without coverage.
///
/// # Errors
///
/// Refuses a cancelled, expired, unscoped, or mismatched invocation, an invalid
/// reason, or an outcome not allowed for this unit kind.
pub fn unknown(
    context: &InvocationContext,
    invocation: &Invocation,
    reason: &str,
) -> Result<ResultMessage, SdkError> {
    access_processor_protocol::bounds::check_code(reason)?;
    let action = context
        .scope_contract()
        .ok_or(ProtocolError::UnknownBinding)?
        .unknown;
    scoped_effects(
        context,
        invocation,
        ApplicabilityDecision::Unknown {
            reason: reason.to_owned(),
            action,
        },
        None,
        match action {
            UnknownPolicy::Deny => Flow::Deny,
            UnknownPolicy::Continue => Flow::Continue,
        },
    )
}

/// Requests bounded content classification from an admitted metadata call.
///
/// # Errors
///
/// Refuses content calls (which already supplied the complete unit), invalid
/// reasons, cancellation, expiry, or a mismatched pending invocation.
pub fn needs_content(
    context: &InvocationContext,
    invocation: &Invocation,
    reason: &str,
) -> Result<ResultMessage, SdkError> {
    access_processor_protocol::bounds::check_code(reason)?;
    scoped_effects(
        context,
        invocation,
        ApplicabilityDecision::NeedsContent {
            reason: reason.to_owned(),
        },
        None,
        Flow::Continue,
    )
}

/// Selects an exact parser from the receiver's admitted scope contract.
///
/// Metadata calls require `None` coverage. Content calls require truthful
/// coverage naming the same profile; only complete coverage permits continuing.
/// Callers may subsequently add their granted replacement to the result; the
/// SDK validates the final returned result again before writing it.
///
/// # Errors
///
/// Refuses a foreign parser, contradictory coverage or flow, a mismatched
/// pending invocation, cancellation, or expiry.
pub fn supported(
    context: &InvocationContext,
    invocation: &Invocation,
    profile: &str,
    coverage: Option<Coverage>,
    flow: Flow,
) -> Result<ResultMessage, SdkError> {
    access_processor_protocol::bounds::check_identifier(profile)?;
    scoped_effects(
        context,
        invocation,
        ApplicabilityDecision::Supported {
            profile: profile.to_owned(),
        },
        coverage,
        flow,
    )
}

fn scoped_effects(
    context: &InvocationContext,
    invocation: &Invocation,
    decision: ApplicabilityDecision,
    coverage: Option<Coverage>,
    flow: Flow,
) -> Result<ResultMessage, SdkError> {
    context.validate_pending(invocation)?;
    context
        .scope_contract()
        .ok_or(ProtocolError::UnknownBinding)?;
    let limits = ProtocolLimits::from_session(context.session().limits);
    let pending = validate_invocation(invocation, context.session(), limits)?;
    let mut result = effects(invocation, flow);
    if let ResultMessage::Effects {
        applicability,
        coverage: result_coverage,
        ..
    } = &mut result
    {
        *applicability = Some(decision);
        *result_coverage = coverage;
    }
    validate_result(&result, pending, limits)?;
    Ok(result)
}

/// Builds a receiver-declared `failure` result for `invocation`.
#[must_use]
pub fn failure(invocation: &Invocation, code: &str, retryable: bool) -> ResultMessage {
    ResultMessage::Failure {
        tag: ResultTag::Result,
        processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
        event_id: invocation.event_id.clone(),
        operation_id: invocation.operation_id.clone(),
        basis_revision: invocation.current_revision.clone(),
        error: FailureError {
            code: code.to_owned(),
            retryable,
        },
        attachments: Vec::new(),
    }
}
