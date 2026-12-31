//! Receiver-owned applicability contracts bounded by caller transport grants.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::codec::optional;
use crate::{
    Destination, Event, FramingProfile, Header, MessageType, ProtocolError, Representation, bounds,
};

/// Selection authority for an active binding.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ActiveProfileSelection {
    /// Metadata-only binding without content parser authority.
    Unprofiled,
    /// One caller-selected exact parser.
    Exact {
        /// Exact parser identifier.
        profile: String,
    },
    /// Parser selection delegated to one admitted receiver scope.
    ReceiverScope {
        /// Caller-owned scope binding identifier.
        scope_binding_id: String,
    },
}

impl ActiveProfileSelection {
    pub(crate) fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::Unprofiled => Ok(()),
            Self::Exact { profile } => bounds::check_identifier(profile),
            Self::ReceiverScope { scope_binding_id } => bounds::check_identifier(scope_binding_id),
        }
    }
}

/// Local receiver policy for unrecognized operations.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownPolicy {
    /// Suppress unrecognized traffic.
    #[default]
    Deny,
    /// Explicitly permit this scope's unrecognized traffic without screening.
    Continue,
}

/// The unit whose applicability is being evaluated.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicabilityUnitKind {
    /// One finite HTTP request.
    HttpRequest,
    /// One complete finite HTTP response before its head is published.
    HttpResponse,
    /// One independent logical stream message.
    StreamMessage,
    /// Held connection head; cannot exempt descendant messages.
    StreamHead,
}

/// Caller-created binding to an admitted immutable receiver scope.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicabilityContext {
    /// Caller-owned scope binding identifier.
    pub scope_binding_id: String,
    /// Accepted immutable receiver policy generation.
    pub receiver_policy_generation: String,
    /// Current unit classification boundary.
    pub unit_kind: ApplicabilityUnitKind,
}

impl ApplicabilityContext {
    pub(crate) fn validate(&self) -> Result<(), ProtocolError> {
        bounds::check_identifier(&self.scope_binding_id)?;
        bounds::check_identifier(&self.receiver_policy_generation)
    }
}

/// Selected, bounded original request-head facts for a scoped stream or finite response invocation.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionContext {
    /// Checked HTTP method.
    pub method: String,
    /// Checked connection destination.
    pub destination: Destination,
    /// Only negotiated selected request headers.
    pub headers: Vec<Header>,
}

impl fmt::Debug for ConnectionContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectionContext")
            .field("headers", &self.headers.len())
            .finish_non_exhaustive()
    }
}

impl ConnectionContext {
    pub(crate) fn validate(&self) -> Result<(), ProtocolError> {
        if !bounds::is_method(&self.method) {
            return Err(ProtocolError::InvalidCheckedValue);
        }
        self.destination.validate()?;
        bounds::check_headers(&self.headers)?;
        if self
            .headers
            .iter()
            .any(|(name, _)| name == "proxy-authorization")
        {
            return Err(ProtocolError::InvalidHeader);
        }
        Ok(())
    }
}

/// Receiver classification tied solely to the validated invocation context.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApplicabilityDecision {
    /// A parser in the admitted candidate set recognizes the unit.
    Supported {
        /// Exact admitted parser identifier.
        profile: String,
    },
    /// Positive recognition proves the current unit is outside this scope.
    OutsideScope {
        /// Bounded fixed reason code.
        reason: String,
    },
    /// Metadata alone cannot classify the complete bounded unit.
    NeedsContent {
        /// Bounded fixed reason code.
        reason: String,
    },
    /// Available valid evidence does not establish operation identity.
    Unknown {
        /// Bounded fixed reason code.
        reason: String,
        /// Must exactly match the admitted receiver policy.
        action: UnknownPolicy,
    },
}

impl ApplicabilityDecision {
    pub(crate) fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::Supported { profile } => bounds::check_identifier(profile),
            Self::OutsideScope { reason }
            | Self::NeedsContent { reason }
            | Self::Unknown { reason, .. } => bounds::check_code(reason),
        }
    }
}

/// Caller-authorized transport and byte ceilings.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeTransportGrant {
    /// Generic event.
    pub event: Event,
    /// Runtime-owned input representation.
    pub representation: Representation,
    /// Stream framing; absent for HTTP.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub framing: Option<FramingProfile>,
    /// Stream message type; absent for HTTP.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub message_type: Option<MessageType>,
    /// Stream message coding; absent for HTTP.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub message_coding: Option<String>,
    /// Maximum complete input bytes.
    pub max_input_bytes: u64,
    /// Maximum complete replacement bytes.
    pub max_output_bytes: u64,
}

/// One exact receiver parser candidate admitted for a scope.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeParserContract {
    /// Exact opaque parser identifier.
    pub profile: String,
    /// Generic event.
    pub event: Event,
    /// Runtime-owned input representation.
    pub representation: Representation,
    /// Stream framing; absent for HTTP.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub framing: Option<FramingProfile>,
    /// Stream message type; absent for HTTP.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub message_type: Option<MessageType>,
    /// Stream message coding; absent for HTTP.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub message_coding: Option<String>,
    /// Maximum complete input bytes.
    pub max_input_bytes: u64,
    /// Maximum complete replacement bytes.
    pub max_output_bytes: u64,
    /// Sorted exact header names required for recognition and parsing.
    pub required_headers: Vec<String>,
}

/// Caller-owned scope topology and transport authority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicabilityScopeBinding {
    /// Caller-owned scope identifier.
    pub id: String,
    /// Opaque configured receiver scope identifier.
    pub receiver_scope: String,
    /// Unique metadata classifier binding.
    pub context_binding_id: String,
    /// Compiler-derived content targets belonging only to this scope.
    pub content_binding_ids: Vec<String>,
    /// Nonempty offered generic transport grants.
    pub transport: Vec<ScopeTransportGrant>,
}

/// Immutable receiver policy and complete parser candidate set.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedScopeContract {
    /// Accepted caller-owned scope identifier.
    pub scope_binding_id: String,
    /// Immutable receiver policy generation.
    pub receiver_policy_generation: String,
    /// Explicit effective policy for unrecognized operations.
    pub unknown: UnknownPolicy,
    /// Complete nonempty exact parser candidate set.
    pub parsers: Vec<ScopeParserContract>,
    /// Maximum complete input available for classification.
    pub classification_max_bytes: u64,
}

impl ScopeTransportGrant {
    pub(crate) fn validate(&self) -> Result<(), ProtocolError> {
        bounds::check_positive_safe_integer(self.max_input_bytes)?;
        bounds::check_positive_safe_integer(self.max_output_bytes)?;
        let valid = match self.event {
            Event::HttpRequestUnit | Event::HttpResponseUnit => {
                matches!(
                    self.representation,
                    Representation::CanonicalIdentity | Representation::PreservedContentCoded
                ) && self.framing.is_none()
                    && self.message_type.is_none()
                    && self.message_coding.is_none()
            }
            Event::StreamMessageClient => {
                self.representation == Representation::LogicalMessage
                    && self
                        .framing
                        .is_some_and(|framing| framing != FramingProfile::Sse)
                    && (self.framing == Some(FramingProfile::Websocket))
                        == self.message_type.is_some()
                    && self
                        .message_coding
                        .as_deref()
                        .is_some_and(bounds::is_coding)
            }
            _ => false,
        };
        if !valid {
            return Err(ProtocolError::InvalidBinding);
        }
        Ok(())
    }

    fn same_transport(&self, other: &Self) -> bool {
        self.event == other.event
            && self.representation == other.representation
            && self.framing == other.framing
            && self.message_type == other.message_type
            && self.message_coding == other.message_coding
    }
}

impl ScopeParserContract {
    fn transport(&self) -> ScopeTransportGrant {
        ScopeTransportGrant {
            event: self.event,
            representation: self.representation,
            framing: self.framing,
            message_type: self.message_type,
            message_coding: self.message_coding.clone(),
            max_input_bytes: self.max_input_bytes,
            max_output_bytes: self.max_output_bytes,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), ProtocolError> {
        bounds::check_identifier(&self.profile)?;
        self.transport().validate()?;
        bounds::check_list_len(&self.required_headers)?;
        bounds::check_unique(&self.required_headers)?;
        if !self
            .required_headers
            .iter()
            .all(|name| bounds::is_header_name(name) && name != "proxy-authorization")
            || !self
                .required_headers
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        {
            return Err(ProtocolError::InvalidHeader);
        }
        Ok(())
    }
}

impl ApplicabilityScopeBinding {
    pub(crate) fn validate(&self) -> Result<(), ProtocolError> {
        bounds::check_identifier(&self.id)?;
        bounds::check_identifier(&self.receiver_scope)?;
        bounds::check_identifier(&self.context_binding_id)?;
        bounds::check_list_len(&self.content_binding_ids)?;
        bounds::check_unique(&self.content_binding_ids)?;
        bounds::check_list_len(&self.transport)?;
        if self.content_binding_ids.is_empty() || self.transport.is_empty() {
            return Err(ProtocolError::InvalidBinding);
        }
        for id in &self.content_binding_ids {
            bounds::check_identifier(id)?;
            if id == &self.context_binding_id {
                return Err(ProtocolError::InvalidBinding);
            }
        }
        for (index, grant) in self.transport.iter().enumerate() {
            grant.validate()?;
            if self.transport[..index]
                .iter()
                .any(|previous| previous.same_transport(grant))
            {
                return Err(ProtocolError::DuplicateEntry);
            }
        }
        Ok(())
    }
}

impl AcceptedScopeContract {
    /// Validates bounded, unique parser descriptors and receiver policy identifiers.
    ///
    /// # Errors
    ///
    /// Returns a fixed protocol error for malformed or oversized values,
    /// duplicate profile/transport identities, or an empty candidate set. Session negotiation
    /// additionally verifies these descriptors against caller authority.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        bounds::check_identifier(&self.scope_binding_id)?;
        bounds::check_identifier(&self.receiver_policy_generation)?;
        bounds::check_positive_safe_integer(self.classification_max_bytes)?;
        bounds::check_list_len(&self.parsers)?;
        if self.parsers.is_empty() {
            return Err(ProtocolError::InvalidNegotiation);
        }
        for (index, parser) in self.parsers.iter().enumerate() {
            parser.validate()?;
            if self.parsers[..index].iter().any(|previous| {
                previous.profile == parser.profile
                    && previous.event == parser.event
                    && previous.representation == parser.representation
                    && previous.framing == parser.framing
                    && previous.message_type == parser.message_type
                    && previous.message_coding == parser.message_coding
            }) {
                return Err(ProtocolError::DuplicateEntry);
            }
        }
        Ok(())
    }
}

fn restricted_scope_effects(binding: &crate::ActiveBinding) -> bool {
    !binding
        .selected_headers
        .iter()
        .any(|name| name == "proxy-authorization")
        && binding.allowed.outputs().is_empty()
        && binding.allowed.synthetic().is_empty()
        && !binding.allowed.finalization().is_required()
        && !binding.allowed.allows_flow(crate::Flow::AllowTerminal)
        && !binding.allowed.allows_flow(crate::Flow::Synthesize)
}

fn grant_fits_binding(grant: &ScopeTransportGrant, binding: &crate::ActiveBinding) -> bool {
    binding.events.contains(&grant.event)
        && binding.allowed.replacement.is_none_or(|replacement| {
            replacement.representation == grant.representation
                && grant.max_output_bytes <= replacement.max_bytes
        })
}

pub(crate) fn validate_scope_bindings(hello: &crate::Hello) -> Result<(), ProtocolError> {
    bounds::check_list_len(&hello.applicability_scopes)?;
    let mut scope_ids = Vec::new();
    let mut bound_ids = Vec::new();
    for scope in &hello.applicability_scopes {
        scope.validate()?;
        scope_ids.push(scope.id.as_str());
        bound_ids.push(scope.context_binding_id.as_str());
        let context = hello
            .binding(&scope.context_binding_id)
            .and_then(crate::Binding::active)
            .ok_or(ProtocolError::InvalidBinding)?;
        if context.events != [Event::AccessRequestContext]
            || context.profile_selection != ActiveProfileSelection::Unprofiled
            || context.allowed.coverage != crate::CoverageRequirement::Forbidden
            || !restricted_scope_effects(context)
        {
            return Err(ProtocolError::InvalidBinding);
        }
        for id in &scope.content_binding_ids {
            bound_ids.push(id.as_str());
            let binding = hello
                .binding(id)
                .and_then(crate::Binding::active)
                .ok_or(ProtocolError::InvalidBinding)?;
            if binding.profile_selection
                != (ActiveProfileSelection::ReceiverScope {
                    scope_binding_id: scope.id.clone(),
                })
                || binding.allowed.coverage != crate::CoverageRequirement::WhenSupported
                || !restricted_scope_effects(binding)
                || !binding.events.iter().all(|event| {
                    matches!(
                        event,
                        Event::HttpRequestUnit
                            | Event::HttpResponseUnit
                            | Event::StreamMessageClient
                    )
                })
                || binding.events.iter().any(|event| {
                    !scope
                        .transport
                        .iter()
                        .any(|grant| grant.event == *event && grant_fits_binding(grant, binding))
                })
            {
                return Err(ProtocolError::InvalidBinding);
            }
        }
        for grant in &scope.transport {
            if grant.max_input_bytes > hello.limits.attachment_bytes_each
                || grant.max_output_bytes > hello.limits.attachment_bytes_each
                || !scope.content_binding_ids.iter().any(|id| {
                    hello
                        .binding(id)
                        .and_then(crate::Binding::active)
                        .is_some_and(|binding| grant_fits_binding(grant, binding))
                })
            {
                return Err(ProtocolError::LimitNotCovered);
            }
        }
    }
    bounds::check_unique(&scope_ids)?;
    bounds::check_unique(&bound_ids)?;
    for binding in hello.bindings.iter().filter_map(crate::Binding::active) {
        if let ActiveProfileSelection::ReceiverScope { scope_binding_id } =
            &binding.profile_selection
            && !hello.applicability_scopes.iter().any(|scope| {
                scope.id == *scope_binding_id && scope.content_binding_ids.contains(&binding.id)
            })
        {
            return Err(ProtocolError::InvalidBinding);
        }
    }
    Ok(())
}

pub(crate) fn validate_scope_contracts(
    hello: &crate::Hello,
    ack: &crate::HelloAck,
) -> Result<(), ProtocolError> {
    if hello.applicability_scopes.len() != ack.accepted_scope_contracts.len() {
        return Err(ProtocolError::InvalidNegotiation);
    }
    for scope in &hello.applicability_scopes {
        let accepted = ack
            .accepted_scope_contracts
            .iter()
            .find(|contract| contract.scope_binding_id == scope.id)
            .ok_or(ProtocolError::InvalidNegotiation)?;
        if !ack.accepted_bindings.contains(&scope.context_binding_id)
            || scope
                .content_binding_ids
                .iter()
                .any(|id| !ack.accepted_bindings.contains(id))
        {
            return Err(ProtocolError::InvalidNegotiation);
        }
        if accepted.classification_max_bytes > ack.limits.attachment_bytes_each {
            return Err(ProtocolError::LimitNotCovered);
        }
        let context = hello
            .binding(&scope.context_binding_id)
            .ok_or(ProtocolError::InvalidBinding)?;
        for parser in &accepted.parsers {
            if parser.max_input_bytes > ack.limits.attachment_bytes_each
                || parser.max_output_bytes > ack.limits.attachment_bytes_each
                || !scope.transport.iter().any(|grant| {
                    grant.same_transport(&parser.transport())
                        && parser.max_input_bytes <= grant.max_input_bytes
                        && parser.max_output_bytes <= grant.max_output_bytes
                })
            {
                return Err(ProtocolError::LimitNotCovered);
            }
            let mut matching = false;
            for binding in scope
                .content_binding_ids
                .iter()
                .filter_map(|id| hello.binding(id))
                .filter_map(crate::Binding::active)
                .filter(|binding| binding.events.contains(&parser.event))
            {
                if !grant_fits_binding(&parser.transport(), binding) {
                    return Err(ProtocolError::LimitNotCovered);
                }
                let selected = if parser.event.is_stream_message() {
                    context.selected_headers()
                } else {
                    &binding.selected_headers
                };
                if parser
                    .required_headers
                    .iter()
                    .any(|name| !selected.contains(name))
                {
                    return Err(ProtocolError::InvalidNegotiation);
                }
                matching = true;
            }
            if !matching {
                return Err(ProtocolError::InvalidNegotiation);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ActiveBinding, AllowedEffects, Binding, CallerIdentity, CoverageRequirement, Flow, Hello,
        HelloAck, SessionClass, SessionIdentity, SessionLimits, Stage, negotiate,
    };

    fn screen_only_hello() -> Hello {
        Hello::new(
            SessionIdentity {
                family_id: "family".to_owned(),
                physical_id: "physical".to_owned(),
                class: SessionClass::Active,
            },
            CallerIdentity {
                instance_id: "caller".to_owned(),
                processor_configuration_id: "config".to_owned(),
                processor_instance_generation: "instance".to_owned(),
            },
            SessionLimits {
                metadata_bytes: 4096,
                attachment_count: 4,
                attachment_bytes_each: 8192,
                attachment_bytes_total: 16384,
                in_flight: 4,
                finalize_in_flight: 0,
                in_flight_bytes: 65536,
            },
            vec![
                Binding::ContentProcess(ActiveBinding {
                    enforcement: crate::Enforcement::Enforce,
                    id: "context".to_owned(),
                    events: vec![Event::AccessRequestContext],
                    stages: vec![Stage::OrdinaryHttp],
                    profile_selection: ActiveProfileSelection::Unprofiled,
                    selected_headers: Vec::new(),
                    allowed: AllowedEffects {
                        flows: vec![Flow::Continue, Flow::Deny],
                        replacement: None,
                        synthetic: None,
                        outputs: None,
                        finalization: None,
                        coverage: CoverageRequirement::Forbidden,
                        metadata_only_unit: Some(true),
                    },
                }),
                Binding::ContentProcess(ActiveBinding {
                    enforcement: crate::Enforcement::Enforce,
                    id: "screen".to_owned(),
                    events: vec![Event::HttpRequestUnit],
                    stages: vec![Stage::OrdinaryHttp],
                    profile_selection: ActiveProfileSelection::ReceiverScope {
                        scope_binding_id: "scope".to_owned(),
                    },
                    selected_headers: Vec::new(),
                    allowed: AllowedEffects {
                        flows: vec![Flow::Continue, Flow::Deny],
                        replacement: None,
                        synthetic: None,
                        outputs: None,
                        finalization: None,
                        coverage: CoverageRequirement::WhenSupported,
                        metadata_only_unit: None,
                    },
                }),
            ],
        )
    }

    #[test]
    fn scoped_screen_only_binding_admits_bounded_parser_outputs_without_replacement_authority() {
        let mut hello = screen_only_hello();
        hello.applicability_scopes.push(ApplicabilityScopeBinding {
            id: "scope".to_owned(),
            receiver_scope: "receiver-scope".to_owned(),
            context_binding_id: "context".to_owned(),
            content_binding_ids: vec!["screen".to_owned()],
            transport: vec![ScopeTransportGrant {
                event: Event::HttpRequestUnit,
                representation: Representation::CanonicalIdentity,
                framing: None,
                message_type: None,
                message_coding: None,
                max_input_bytes: 4096,
                max_output_bytes: 2048,
            }],
        });
        let mut ack = HelloAck::accept_all(&hello, "receiver");
        ack.accepted_scope_contracts.push(AcceptedScopeContract {
            scope_binding_id: "scope".to_owned(),
            receiver_policy_generation: "generation".to_owned(),
            unknown: UnknownPolicy::Deny,
            parsers: vec![ScopeParserContract {
                profile: "screening-parser".to_owned(),
                event: Event::HttpRequestUnit,
                representation: Representation::CanonicalIdentity,
                framing: None,
                required_headers: Vec::new(),
                message_type: None,
                message_coding: None,
                max_input_bytes: 4096,
                max_output_bytes: 2048,
            }],
            classification_max_bytes: 4096,
        });
        let session = negotiate(&hello, &ack).unwrap();
        assert!(
            session
                .binding("screen")
                .unwrap()
                .active()
                .unwrap()
                .allowed
                .replacement
                .is_none()
        );
        ack.accepted_scope_contracts[0].parsers[0].max_output_bytes = 2049;
        assert_eq!(negotiate(&hello, &ack), Err(ProtocolError::LimitNotCovered));
    }
}
