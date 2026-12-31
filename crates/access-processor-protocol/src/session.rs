//! Session negotiation: `hello`, `hello_ack`, bindings, grants, and limits.

use serde::{Deserialize, Serialize};

use crate::codec::{Message, optional};
use crate::{
    AcceptedScopeContract, ActiveProfileSelection, ApplicabilityScopeBinding,
    PROCESSING_PROTOCOL_VERSION, ProtocolError, bounds,
};

/// Operation family.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum Operation {
    /// Synchronous active decision on one unpublished logical unit.
    #[serde(rename = "content.process")]
    ContentProcess,
    /// Non-gating observation of traffic records.
    #[serde(rename = "traffic.observe")]
    TrafficObserve,
}

/// The immutable class of one physical session.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionClass {
    /// Active processing; maps to the framing `authorize` lane.
    Active,
    /// Observation; maps to the framing `observe` lane.
    Observe,
}

impl SessionClass {
    /// Returns the single operation family legal for this class.
    #[must_use]
    pub const fn operation(self) -> Operation {
        match self {
            Self::Active => Operation::ContentProcess,
            Self::Observe => Operation::TrafficObserve,
        }
    }
}

/// Direction of a request-side or response-side event.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Direction {
    /// Client-originated traffic toward the provider.
    Request,
    /// Provider-originated traffic toward the client.
    Response,
}

/// Semantic protocol v2 event set.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum Event {
    /// Metadata-only access context for body-free delegated decisions.
    #[serde(rename = "access.request.context")]
    AccessRequestContext,
    /// Complete retained HTTP request entity.
    #[serde(rename = "http.request.unit")]
    HttpRequestUnit,
    /// Request head observation record.
    #[serde(rename = "http.request.head")]
    HttpRequestHead,
    /// Request body chunk observation record.
    #[serde(rename = "http.request.body_chunk")]
    HttpRequestBodyChunk,
    /// Request trailers observation record.
    #[serde(rename = "http.request.trailers")]
    HttpRequestTrailers,
    /// Request source completion.
    #[serde(rename = "http.request.source_complete")]
    HttpRequestSourceComplete,
    /// Request effective-view completion.
    #[serde(rename = "http.request.view_complete")]
    HttpRequestViewComplete,
    /// Complete retained HTTP response entity before head publication.
    #[serde(rename = "http.response.unit")]
    HttpResponseUnit,
    /// Response head observation record.
    #[serde(rename = "http.response.head")]
    HttpResponseHead,
    /// Response body chunk observation record.
    #[serde(rename = "http.response.body_chunk")]
    HttpResponseBodyChunk,
    /// Response trailers observation record.
    #[serde(rename = "http.response.trailers")]
    HttpResponseTrailers,
    /// Response source completion.
    #[serde(rename = "http.response.source_complete")]
    HttpResponseSourceComplete,
    /// Response effective-view completion.
    #[serde(rename = "http.response.view_complete")]
    HttpResponseViewComplete,
    /// Complete client-originated logical stream message.
    #[serde(rename = "stream.message.client")]
    StreamMessageClient,
    /// Complete server-originated logical stream message.
    #[serde(rename = "stream.message.server")]
    StreamMessageServer,
    /// Client-direction stream source completion.
    #[serde(rename = "stream.source_complete.client")]
    StreamSourceCompleteClient,
    /// Server-direction stream source completion.
    #[serde(rename = "stream.source_complete.server")]
    StreamSourceCompleteServer,
    /// Client-direction logical stream effective-view completion.
    #[serde(rename = "stream.view_complete.client")]
    StreamViewCompleteClient,
    /// Server-direction logical stream effective-view completion.
    #[serde(rename = "stream.view_complete.server")]
    StreamViewCompleteServer,
    /// Final downstream delivery outcome of the exchange.
    #[serde(rename = "exchange.delivery_complete")]
    ExchangeDeliveryComplete,
}

impl Event {
    /// Every event in registry order.
    pub const ALL: [Self; 20] = [
        Self::AccessRequestContext,
        Self::HttpRequestUnit,
        Self::HttpRequestHead,
        Self::HttpRequestBodyChunk,
        Self::HttpRequestTrailers,
        Self::HttpRequestSourceComplete,
        Self::HttpRequestViewComplete,
        Self::HttpResponseUnit,
        Self::HttpResponseHead,
        Self::HttpResponseBodyChunk,
        Self::HttpResponseTrailers,
        Self::HttpResponseSourceComplete,
        Self::HttpResponseViewComplete,
        Self::StreamMessageClient,
        Self::StreamMessageServer,
        Self::StreamSourceCompleteClient,
        Self::StreamSourceCompleteServer,
        Self::StreamViewCompleteClient,
        Self::StreamViewCompleteServer,
        Self::ExchangeDeliveryComplete,
    ];

    /// Returns the exact wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccessRequestContext => "access.request.context",
            Self::HttpRequestUnit => "http.request.unit",
            Self::HttpRequestHead => "http.request.head",
            Self::HttpRequestBodyChunk => "http.request.body_chunk",
            Self::HttpRequestTrailers => "http.request.trailers",
            Self::HttpRequestSourceComplete => "http.request.source_complete",
            Self::HttpRequestViewComplete => "http.request.view_complete",
            Self::HttpResponseUnit => "http.response.unit",
            Self::HttpResponseHead => "http.response.head",
            Self::HttpResponseBodyChunk => "http.response.body_chunk",
            Self::HttpResponseTrailers => "http.response.trailers",
            Self::HttpResponseSourceComplete => "http.response.source_complete",
            Self::HttpResponseViewComplete => "http.response.view_complete",
            Self::StreamMessageClient => "stream.message.client",
            Self::StreamMessageServer => "stream.message.server",
            Self::StreamSourceCompleteClient => "stream.source_complete.client",
            Self::StreamSourceCompleteServer => "stream.source_complete.server",
            Self::StreamViewCompleteClient => "stream.view_complete.client",
            Self::StreamViewCompleteServer => "stream.view_complete.server",
            Self::ExchangeDeliveryComplete => "exchange.delivery_complete",
        }
    }

    /// Returns the traffic direction, or `None` for the view-independent
    /// exchange delivery record.
    #[must_use]
    pub const fn direction(self) -> Option<Direction> {
        match self {
            Self::AccessRequestContext
            | Self::HttpRequestUnit
            | Self::HttpRequestHead
            | Self::HttpRequestBodyChunk
            | Self::HttpRequestTrailers
            | Self::HttpRequestSourceComplete
            | Self::HttpRequestViewComplete
            | Self::StreamMessageClient
            | Self::StreamSourceCompleteClient
            | Self::StreamViewCompleteClient => Some(Direction::Request),
            Self::HttpResponseUnit
            | Self::HttpResponseHead
            | Self::HttpResponseBodyChunk
            | Self::HttpResponseTrailers
            | Self::HttpResponseSourceComplete
            | Self::HttpResponseViewComplete
            | Self::StreamMessageServer
            | Self::StreamSourceCompleteServer
            | Self::StreamViewCompleteServer => Some(Direction::Response),
            Self::ExchangeDeliveryComplete => None,
        }
    }

    /// Reports whether the event is a processable active unit.
    #[must_use]
    pub const fn is_active_unit(self) -> bool {
        matches!(
            self,
            Self::AccessRequestContext
                | Self::HttpRequestUnit
                | Self::HttpResponseUnit
                | Self::StreamMessageClient
                | Self::StreamMessageServer
        )
    }

    /// Reports whether the event is a complete retained content unit
    /// (HTTP entity or logical stream message).
    #[must_use]
    pub const fn is_content_unit(self) -> bool {
        matches!(
            self,
            Self::HttpRequestUnit
                | Self::HttpResponseUnit
                | Self::StreamMessageClient
                | Self::StreamMessageServer
        )
    }

    /// Reports whether the event is a logical stream message.
    #[must_use]
    pub const fn is_stream_message(self) -> bool {
        matches!(self, Self::StreamMessageClient | Self::StreamMessageServer)
    }

    /// Reports whether the event is a phased head/chunk/trailer record.
    #[must_use]
    pub const fn is_phase(self) -> bool {
        matches!(
            self,
            Self::HttpRequestHead
                | Self::HttpRequestBodyChunk
                | Self::HttpRequestTrailers
                | Self::HttpResponseHead
                | Self::HttpResponseBodyChunk
                | Self::HttpResponseTrailers
        )
    }

    /// Reports whether the event is an effective-view completion.
    #[must_use]
    pub const fn is_view_complete(self) -> bool {
        matches!(
            self,
            Self::HttpRequestViewComplete
                | Self::HttpResponseViewComplete
                | Self::StreamViewCompleteClient
                | Self::StreamViewCompleteServer
        )
    }

    /// Reports whether the event is a view-independent lifecycle record.
    #[must_use]
    pub const fn is_lifecycle(self) -> bool {
        matches!(
            self,
            Self::HttpRequestSourceComplete
                | Self::HttpResponseSourceComplete
                | Self::StreamSourceCompleteClient
                | Self::StreamSourceCompleteServer
                | Self::ExchangeDeliveryComplete
        )
    }

    /// Reports whether the event carries a negotiated observation view.
    #[must_use]
    pub const fn is_view_event(self) -> bool {
        !self.is_lifecycle()
    }

    /// Reports whether the event is a source completion record.
    #[must_use]
    pub const fn is_source_complete(self) -> bool {
        matches!(
            self,
            Self::HttpRequestSourceComplete
                | Self::HttpResponseSourceComplete
                | Self::StreamSourceCompleteClient
                | Self::StreamSourceCompleteServer
        )
    }

    /// Reports whether `stage` is a checked runtime stage for this event.
    #[must_use]
    pub const fn allows_stage(self, stage: Stage) -> bool {
        match self {
            Self::AccessRequestContext => matches!(
                stage,
                Stage::ConnectRequest | Stage::OrdinaryHttp | Stage::HeldStreamHead
            ),
            Self::HttpRequestUnit => matches!(stage, Stage::OrdinaryHttp),
            Self::HttpRequestHead
            | Self::HttpRequestBodyChunk
            | Self::HttpRequestTrailers
            | Self::HttpRequestSourceComplete
            | Self::HttpRequestViewComplete => matches!(
                stage,
                Stage::OrdinaryHttp | Stage::HeldStreamHead | Stage::EstablishedStream
            ),
            Self::HttpResponseUnit => matches!(stage, Stage::ResponseHeadUncommitted),
            Self::HttpResponseHead
            | Self::HttpResponseBodyChunk
            | Self::HttpResponseTrailers
            | Self::HttpResponseSourceComplete
            | Self::HttpResponseViewComplete => matches!(
                stage,
                Stage::OrdinaryHttp | Stage::ResponseHeadUncommitted | Stage::EstablishedStream
            ),
            Self::StreamMessageClient
            | Self::StreamSourceCompleteClient
            | Self::StreamViewCompleteClient
            | Self::StreamSourceCompleteServer => {
                matches!(stage, Stage::HeldStreamHead | Stage::EstablishedStream)
            }
            Self::StreamMessageServer | Self::StreamViewCompleteServer => {
                matches!(stage, Stage::EstablishedStream)
            }
            Self::ExchangeDeliveryComplete => true,
        }
    }
}

/// Checked runtime stage at which an event is delivered.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Outer CONNECT or other body-free request decision before any tunnel
    /// or entity exists.
    ConnectRequest,
    /// Ordinary finite HTTP request before upstream head publication.
    OrdinaryHttp,
    /// Streaming request whose upstream head is held until message zero
    /// resolves.
    HeldStreamHead,
    /// Established upgraded or streaming connection with the head committed.
    EstablishedStream,
    /// Finite retained response before its head is published.
    ResponseHeadUncommitted,
}

impl Stage {
    /// Every stage in registry order.
    pub const ALL: [Self; 5] = [
        Self::ConnectRequest,
        Self::OrdinaryHttp,
        Self::HeldStreamHead,
        Self::EstablishedStream,
        Self::ResponseHeadUncommitted,
    ];
}

/// Active control outcome.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Flow {
    /// Advance to the next compiled step.
    Continue,
    /// Finish the chain without visiting later optional steps.
    AllowTerminal,
    /// Suppress the unit with product denial behavior.
    Deny,
    /// Suppress the unit and emit one stage-valid synthetic output.
    Synthesize,
}

/// Replacement target.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplacementTarget {
    /// The complete current content of the unit.
    Content,
}

/// Content representation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Representation {
    /// Decoded HTTP entity bytes.
    CanonicalIdentity,
    /// HTTP entity bytes with original content codings preserved.
    PreservedContentCoded,
    /// One complete inner logical stream message.
    LogicalMessage,
}

/// Whole-unit replacement grant.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplacementGrant {
    /// Replacement target.
    pub target: ReplacementTarget,
    /// Required replacement representation.
    pub representation: Representation,
    /// Maximum replacement bytes.
    pub max_bytes: u64,
}

impl ReplacementGrant {
    fn validate(self) -> Result<(), ProtocolError> {
        if self.representation == Representation::PreservedContentCoded {
            return Err(ProtocolError::InvalidBinding);
        }
        bounds::check_positive_safe_integer(self.max_bytes)
    }
}

/// Server-direction logical messages one `stream.server_messages` result
/// may carry; each one is a separate result attachment.
pub const MAX_SYNTHETIC_SERVER_MESSAGES: u64 = 16;

/// Synthetic output kinds.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum SyntheticKind {
    /// One complete HTTP response.
    #[serde(rename = "http.response")]
    HttpResponse,
    /// One or more server-direction logical stream messages.
    #[serde(rename = "stream.server_messages")]
    StreamServerMessages,
}

impl SyntheticKind {
    /// Reports whether this synthetic output is legal at `stage`.
    #[must_use]
    pub const fn allows_stage(self, stage: Stage) -> bool {
        match self {
            Self::HttpResponse => matches!(
                stage,
                Stage::ConnectRequest
                    | Stage::OrdinaryHttp
                    | Stage::HeldStreamHead
                    | Stage::ResponseHeadUncommitted
            ),
            Self::StreamServerMessages => matches!(stage, Stage::EstablishedStream),
        }
    }
}

/// Declared output slot type.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputType {
    /// Bearer credential bytes.
    Bearer,
    /// One basic-credential component.
    BasicComponent,
    /// Custom header value bytes.
    CustomHeader,
    /// Non-credential opaque bytes.
    Opaque,
}

/// Output slot grant.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OutputGrant {
    /// Stable slot name.
    pub slot: String,
    /// Slot type.
    #[serde(rename = "type")]
    pub output_type: OutputType,
    /// Sensitive classification.
    pub sensitive: bool,
    /// Maximum value bytes.
    pub max_bytes: u64,
}

impl OutputGrant {
    fn validate(&self) -> Result<(), ProtocolError> {
        bounds::check_identifier(&self.slot)?;
        bounds::check_positive_safe_integer(self.max_bytes)
    }
}

/// Finalization grant.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalizationGrant {
    /// No operation-keyed provisional state.
    None,
    /// The invocation is keyed provisional state that the proxy finalizes.
    Required {
        /// Maximum protected durable-section duration.
        max_durable_section_ms: u64,
    },
}

impl FinalizationGrant {
    /// Reports whether finalization is required.
    #[must_use]
    pub const fn is_required(self) -> bool {
        matches!(self, Self::Required { .. })
    }
}

/// Coverage requirement negotiated per binding.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageRequirement {
    /// Coverage is required exactly when scoped applicability is supported.
    WhenSupported,
    /// Omitting coverage is an invalid result.
    Required,
    /// Coverage may be omitted.
    Optional,
    /// Coverage must be omitted.
    Forbidden,
}

/// Active allowed-effects object shared by session bindings and invocations.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedEffects {
    /// Nonempty set of gate-valid flows.
    pub flows: Vec<Flow>,
    /// Optional whole-unit replacement grant.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub replacement: Option<ReplacementGrant>,
    /// Allowed synthetic output kinds; absent means none.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub synthetic: Option<Vec<SyntheticKind>>,
    /// Declared output slots; absent means none.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub outputs: Option<Vec<OutputGrant>>,
    /// Finalization grant; absent means `none`.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub finalization: Option<FinalizationGrant>,
    /// Coverage requirement.
    pub coverage: CoverageRequirement,
    /// Grant to receive metadata-only `access.request.context` units;
    /// absent means false.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub metadata_only_unit: Option<bool>,
}

impl AllowedEffects {
    /// Returns the effective finalization grant.
    #[must_use]
    pub fn finalization(&self) -> FinalizationGrant {
        self.finalization.unwrap_or(FinalizationGrant::None)
    }

    /// Returns the granted synthetic kinds.
    #[must_use]
    pub fn synthetic(&self) -> &[SyntheticKind] {
        self.synthetic.as_deref().unwrap_or_default()
    }

    /// Returns the granted output slots.
    #[must_use]
    pub fn outputs(&self) -> &[OutputGrant] {
        self.outputs.as_deref().unwrap_or_default()
    }

    /// Reports whether metadata-only units are granted.
    #[must_use]
    pub fn metadata_only_unit(&self) -> bool {
        self.metadata_only_unit.unwrap_or(false)
    }

    /// Reports whether `flow` is granted.
    #[must_use]
    pub fn allows_flow(&self, flow: Flow) -> bool {
        self.flows.contains(&flow)
    }

    /// Returns the grant for `slot`, if declared.
    #[must_use]
    pub fn output(&self, slot: &str) -> Option<&OutputGrant> {
        self.outputs().iter().find(|grant| grant.slot == slot)
    }

    /// Validates the object's own bounds and internal consistency.
    ///
    /// # Errors
    ///
    /// Returns a fixed classification for empty or duplicated flows,
    /// inconsistent synthesis grants, invalid slots, or invalid bounds.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        bounds::check_list_len(&self.flows)?;
        bounds::check_unique(&self.flows)?;
        if self.flows.is_empty() {
            return Err(ProtocolError::InvalidBinding);
        }
        if let Some(replacement) = self.replacement {
            replacement.validate()?;
        }
        let synthetic = self.synthetic();
        bounds::check_list_len(synthetic)?;
        bounds::check_unique(synthetic)?;
        if self.allows_flow(Flow::Synthesize) == synthetic.is_empty() {
            return Err(ProtocolError::InvalidBinding);
        }
        let outputs = self.outputs();
        bounds::check_list_len(outputs)?;
        for grant in outputs {
            grant.validate()?;
        }
        let slots: Vec<&str> = outputs.iter().map(|grant| grant.slot.as_str()).collect();
        bounds::check_unique(&slots)?;
        if let FinalizationGrant::Required {
            max_durable_section_ms,
        } = self.finalization()
        {
            bounds::check_positive_safe_integer(max_durable_section_ms)?;
            if self.replacement.is_some() {
                return Err(ProtocolError::InvalidBinding);
            }
        }
        Ok(())
    }

    /// Validates the grants against the events they apply to.
    fn validate_for_events(&self, events: &[Event]) -> Result<(), ProtocolError> {
        self.validate()?;
        let metadata_only = events.contains(&Event::AccessRequestContext);
        if metadata_only && !self.metadata_only_unit() {
            return Err(ProtocolError::InvalidBinding);
        }
        if !metadata_only && self.metadata_only_unit() {
            return Err(ProtocolError::InvalidBinding);
        }
        let response_direction = events
            .iter()
            .any(|event| event.direction() == Some(Direction::Response));
        if response_direction && (!self.outputs().is_empty() || self.finalization().is_required()) {
            return Err(ProtocolError::InvalidBinding);
        }
        // A binding that bounds `access.request.context` declares the grant
        // shape that unit requires: no replacement, `coverage =
        // forbidden`, and no finalization. The invocation authority for the
        // metadata-only event must narrow this object exactly, so a binding
        // that mixes it with content events under wider coverage could never
        // dispatch the metadata-only event.
        if metadata_only
            && (self.replacement.is_some()
                || self.coverage != CoverageRequirement::Forbidden
                || self.finalization().is_required())
        {
            return Err(ProtocolError::InvalidBinding);
        }
        if let Some(replacement) = self.replacement {
            let suits = events.iter().any(|event| match replacement.representation {
                Representation::CanonicalIdentity => {
                    matches!(event, Event::HttpRequestUnit | Event::HttpResponseUnit)
                }
                Representation::LogicalMessage => event.is_stream_message(),
                Representation::PreservedContentCoded => false,
            });
            if !suits {
                return Err(ProtocolError::InvalidBinding);
            }
        }
        for kind in self.synthetic() {
            let suits = events.iter().any(|event| match kind {
                SyntheticKind::HttpResponse => {
                    !event.is_stream_message() || *event == Event::StreamMessageClient
                }
                SyntheticKind::StreamServerMessages => *event == Event::StreamMessageClient,
            });
            if !suits {
                return Err(ProtocolError::InvalidBinding);
            }
        }
        Ok(())
    }

    /// Reports whether `self` is a narrowing (subset) of `wider`.
    #[must_use]
    pub fn narrows(&self, wider: &Self) -> bool {
        let flows = self.flows.iter().all(|flow| wider.allows_flow(*flow));
        let replacement = match (self.replacement, wider.replacement) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(inner), Some(outer)) => {
                inner.target == outer.target
                    && inner.representation == outer.representation
                    && inner.max_bytes <= outer.max_bytes
            }
        };
        let synthetic = self
            .synthetic()
            .iter()
            .all(|kind| wider.synthetic().contains(kind));
        let outputs = self.outputs().iter().all(|grant| {
            wider.output(&grant.slot).is_some_and(|outer| {
                outer.output_type == grant.output_type
                    && outer.sensitive == grant.sensitive
                    && grant.max_bytes <= outer.max_bytes
            })
        });
        let finalization = match (self.finalization(), wider.finalization()) {
            (FinalizationGrant::None, _) => true,
            (FinalizationGrant::Required { .. }, FinalizationGrant::None) => false,
            (
                FinalizationGrant::Required {
                    max_durable_section_ms: inner,
                },
                FinalizationGrant::Required {
                    max_durable_section_ms: outer,
                },
            ) => inner <= outer,
        };
        let coverage = self.coverage == wider.coverage;
        let metadata_only = !self.metadata_only_unit() || wider.metadata_only_unit();
        flows && replacement && synthetic && outputs && finalization && coverage && metadata_only
    }
}

/// Negotiated observation view.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationView {
    /// Admitted client content after native redaction, before external
    /// active transformations.
    NormalizedDownstream,
    /// Final content selected for the provider before credential injection.
    EffectiveUpstream,
    /// Provider-originated content after transport validation; privileged.
    ProviderSource,
    /// Provider-originated content after an optional native response
    /// profile.
    RedactedUpstream,
    /// Final content selected for the client.
    EffectiveDownstream,
}

/// Whether a view streams source records or projects a retained unit.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ViewClass {
    /// Streaming source records keyed by source attempt.
    Source,
    /// Selected content plus view completion keyed by observation stream.
    /// Effective upstream HTTP requests may stream checked head/body/trailer
    /// records without retaining a whole unit.
    Projection,
}

impl ObservationView {
    /// Every view in registry order.
    pub const ALL: [Self; 5] = [
        Self::NormalizedDownstream,
        Self::EffectiveUpstream,
        Self::ProviderSource,
        Self::RedactedUpstream,
        Self::EffectiveDownstream,
    ];

    /// Returns the traffic direction the view observes.
    #[must_use]
    pub const fn direction(self) -> Direction {
        match self {
            Self::NormalizedDownstream | Self::EffectiveUpstream => Direction::Request,
            Self::ProviderSource | Self::RedactedUpstream | Self::EffectiveDownstream => {
                Direction::Response
            }
        }
    }

    /// Returns the view class.
    #[must_use]
    pub const fn class(self) -> ViewClass {
        match self {
            Self::NormalizedDownstream | Self::ProviderSource | Self::RedactedUpstream => {
                ViewClass::Source
            }
            Self::EffectiveUpstream | Self::EffectiveDownstream => ViewClass::Projection,
        }
    }

    /// Reports whether `event` may be observed through this view.
    #[must_use]
    pub const fn allows_event(self, event: Event) -> bool {
        if event.is_lifecycle() {
            return false;
        }
        let Some(direction) = event.direction() else {
            return false;
        };
        if !matches!(
            (direction, self.direction()),
            (Direction::Request, Direction::Request) | (Direction::Response, Direction::Response)
        ) {
            return false;
        }
        match self.class() {
            ViewClass::Source => {
                !event.is_view_complete() && !matches!(event, Event::AccessRequestContext)
            }
            ViewClass::Projection => {
                (!event.is_phase()
                    || (matches!(self, Self::EffectiveUpstream)
                        && matches!(
                            event,
                            Event::HttpRequestHead
                                | Event::HttpRequestBodyChunk
                                | Event::HttpRequestTrailers
                        )))
                    && !matches!(event, Event::AccessRequestContext)
            }
        }
    }
}

/// Observation delivery semantics.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Delivery {
    /// One bounded nonblocking delivery attempt.
    BestEffort,
}

/// Observation acknowledgement semantics.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Acknowledgement {
    /// `processed` means application-processed.
    Processed,
    /// `processed` means durably committed.
    Durable,
}

/// Observation event/byte admission limits.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationLimits {
    /// Maximum queued observation events.
    pub events: u64,
    /// Maximum queued observation bytes.
    pub bytes: u64,
}

/// Caller-owned enforcement for an active binding. Receivers return their normal
/// decisions in either mode; audit changes disposition only at the caller.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Enforcement {
    /// Apply the checked receiver decision.
    #[default]
    Enforce,
    /// Record the checked decision without applying its enforcement effects.
    Audit,
}

/// Active (`content.process`) binding.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveBinding {
    /// Caller-owned enforcement mode, pinned for the session binding.
    #[serde(default)]
    pub enforcement: Enforcement,
    /// Binding identifier.
    pub id: String,
    /// Bound active-unit events.
    pub events: Vec<Event>,
    /// Bound runtime stages.
    pub stages: Vec<Stage>,
    /// Explicit exact or receiver-owned parser selection authority.
    pub profile_selection: ActiveProfileSelection,
    /// Exact lowercase header names selected for invocations under this
    /// binding. Empty when no headers are selected.
    pub selected_headers: Vec<String>,
    /// Configuration-authorized maxima.
    pub allowed: AllowedEffects,
}

impl ActiveBinding {
    fn validate_profile_selection(&self) -> Result<(), ProtocolError> {
        self.profile_selection.validate()?;
        let valid = match self.profile_selection {
            ActiveProfileSelection::Unprofiled => self.events == [Event::AccessRequestContext],
            ActiveProfileSelection::Exact { .. } => {
                !self.events.contains(&Event::AccessRequestContext)
                    && self.allowed.coverage != CoverageRequirement::WhenSupported
            }
            ActiveProfileSelection::ReceiverScope { .. } => {
                !self.events.contains(&Event::AccessRequestContext)
                    && self.allowed.coverage == CoverageRequirement::WhenSupported
            }
        };
        if valid {
            Ok(())
        } else {
            Err(ProtocolError::InvalidBinding)
        }
    }
}

/// Observe (`traffic.observe`) binding.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObserveBinding {
    /// Binding identifier.
    pub id: String,
    /// Bound events.
    pub events: Vec<Event>,
    /// Bound runtime stages.
    pub stages: Vec<Stage>,
    /// Exact configured payload profile, when this binding carries profiled
    /// content.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub payload_profile: Option<String>,
    /// Exact lowercase header names selected for observations under this
    /// binding. Empty when no headers are selected.
    pub selected_headers: Vec<String>,
    /// Content view; required when any bound event is a view event and
    /// forbidden otherwise.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub view: Option<ObservationView>,
    /// Delivery semantics.
    pub delivery: Delivery,
    /// Metadata-only linkage to a same-family terminal active step.
    pub metadata_only: bool,
    /// Whether proxy-synthesized server messages are delivered.
    pub include_synthetic: bool,
    /// Acknowledgement semantics.
    pub acknowledgement: Acknowledgement,
    /// Event/byte admission limits.
    pub limits: ObservationLimits,
}

/// One hello binding.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "operation")]
pub enum Binding {
    /// Active binding.
    #[serde(rename = "content.process")]
    ContentProcess(ActiveBinding),
    /// Observe binding.
    #[serde(rename = "traffic.observe")]
    TrafficObserve(ObserveBinding),
}

impl Binding {
    /// Returns the binding identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::ContentProcess(binding) => &binding.id,
            Self::TrafficObserve(binding) => &binding.id,
        }
    }

    /// Returns the operation family.
    #[must_use]
    pub const fn operation(&self) -> Operation {
        match self {
            Self::ContentProcess(_) => Operation::ContentProcess,
            Self::TrafficObserve(_) => Operation::TrafficObserve,
        }
    }

    /// Returns the bound events.
    #[must_use]
    pub fn events(&self) -> &[Event] {
        match self {
            Self::ContentProcess(binding) => &binding.events,
            Self::TrafficObserve(binding) => &binding.events,
        }
    }

    /// Returns the bound stages.
    #[must_use]
    pub fn stages(&self) -> &[Stage] {
        match self {
            Self::ContentProcess(binding) => &binding.stages,
            Self::TrafficObserve(binding) => &binding.stages,
        }
    }

    /// Returns the exact configured payload profile.
    #[must_use]
    pub fn payload_profile(&self) -> Option<&str> {
        match self {
            Self::ContentProcess(binding) => match &binding.profile_selection {
                ActiveProfileSelection::Exact { profile } => Some(profile),
                ActiveProfileSelection::Unprofiled
                | ActiveProfileSelection::ReceiverScope { .. } => None,
            },
            Self::TrafficObserve(binding) => binding.payload_profile.as_deref(),
        }
    }

    /// Returns the exact selected header names.
    #[must_use]
    pub fn selected_headers(&self) -> &[String] {
        match self {
            Self::ContentProcess(binding) => &binding.selected_headers,
            Self::TrafficObserve(binding) => &binding.selected_headers,
        }
    }

    /// Returns the active binding, if this is one.
    #[must_use]
    pub const fn active(&self) -> Option<&ActiveBinding> {
        match self {
            Self::ContentProcess(binding) => Some(binding),
            Self::TrafficObserve(_) => None,
        }
    }

    /// Returns the observe binding, if this is one.
    #[must_use]
    pub const fn observe(&self) -> Option<&ObserveBinding> {
        match self {
            Self::ContentProcess(_) => None,
            Self::TrafficObserve(binding) => Some(binding),
        }
    }

    /// Validates the binding declaration.
    ///
    /// # Errors
    ///
    /// Returns a fixed classification for invalid identifiers, empty or
    /// duplicated lists, event/stage/view incompatibilities, or grants that
    /// do not suit the bound events.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        bounds::check_identifier(self.id())?;
        let events = self.events();
        let stages = self.stages();
        bounds::check_list_len(events)?;
        bounds::check_unique(events)?;
        bounds::check_list_len(stages)?;
        bounds::check_unique(stages)?;
        if events.is_empty() || stages.is_empty() {
            return Err(ProtocolError::InvalidBinding);
        }
        if let Some(profile) = self.payload_profile() {
            bounds::check_identifier(profile)?;
        }
        let selected_headers = self.selected_headers();
        bounds::check_list_len(selected_headers)?;
        bounds::check_unique(selected_headers)?;
        if !selected_headers
            .iter()
            .all(|name| bounds::is_header_name(name))
            || !selected_headers.windows(2).all(|pair| pair[0] < pair[1])
        {
            return Err(ProtocolError::InvalidCheckedValue);
        }
        let stage_reachable = events
            .iter()
            .all(|event| stages.iter().any(|stage| event.allows_stage(*stage)))
            && stages
                .iter()
                .all(|stage| events.iter().any(|event| event.allows_stage(*stage)));
        if !stage_reachable {
            return Err(ProtocolError::InvalidStage);
        }
        match self {
            Self::ContentProcess(binding) => {
                binding.validate_profile_selection()?;
                if !events.iter().all(|event| event.is_active_unit()) {
                    return Err(ProtocolError::InvalidBinding);
                }
                binding.allowed.validate_for_events(events)?;
                // Every granted synthetic kind must be legal at some bound
                // stage; otherwise the `synthesize` authority could
                // never be exercised by any invocation under this binding.
                if binding
                    .allowed
                    .synthetic()
                    .iter()
                    .any(|kind| !stages.iter().any(|stage| kind.allows_stage(*stage)))
                {
                    return Err(ProtocolError::InvalidStage);
                }
                Ok(())
            }
            Self::TrafficObserve(binding) => {
                let view_events: Vec<Event> = events
                    .iter()
                    .copied()
                    .filter(|event| event.is_view_event())
                    .collect();
                match binding.view {
                    Some(view) => {
                        if view_events.is_empty()
                            || !view_events.iter().all(|event| view.allows_event(*event))
                        {
                            return Err(ProtocolError::InvalidView);
                        }
                        if binding.metadata_only && view.class() != ViewClass::Projection {
                            return Err(ProtocolError::InvalidBinding);
                        }
                    }
                    None => {
                        if !view_events.is_empty() || binding.metadata_only {
                            return Err(ProtocolError::InvalidView);
                        }
                    }
                }
                bounds::check_positive_safe_integer(binding.limits.events)?;
                bounds::check_positive_safe_integer(binding.limits.bytes)?;
                Ok(())
            }
        }
    }
}

/// Session features the receiver must support, derived from binding grants.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Feature {
    /// Active audit bindings, including preparation for overridden denials.
    AuditEnforcement,
    /// Receiver-owned selection under an immutable admitted scope.
    ScopedApplicability,
    /// Correlated `cancel` frames.
    Cancellation,
    /// `shutdown`/`shutdown_ack` drain and cancel modes.
    GracefulShutdown,
    /// Whole-unit replacement results.
    WholeUnitReplacement,
    /// `allow_terminal` results.
    TerminalAllow,
    /// Declared output slots.
    TypedOutputs,
    /// Operation-keyed finalization.
    OperationFinalization,
    /// Metadata-only `access.request.context` units.
    MetadataOnlyUnit,
    /// Best-effort observation delivery.
    BestEffortObservation,
    /// Durable observation acknowledgement.
    DurableAcknowledgement,
    /// Metadata-only observation linkage.
    MetadataOnlyObservation,
    /// Delivery of proxy-synthesized server messages.
    SyntheticObservation,
}

/// Derives the required feature set from the union of binding grants, in
/// canonical order.
#[must_use]
pub fn derive_required_features(class: SessionClass, bindings: &[Binding]) -> Vec<Feature> {
    let mut features = Vec::new();
    match class {
        SessionClass::Active => {
            features.push(Feature::Cancellation);
            features.push(Feature::GracefulShutdown);
            let actives = bindings.iter().filter_map(Binding::active);
            let mut replacement = false;
            let mut terminal = false;
            let mut outputs = false;
            let mut finalization = false;
            let mut metadata_only = false;
            let mut scoped = false;
            let mut audit = false;
            for binding in actives {
                audit |= binding.enforcement == Enforcement::Audit;
                scoped |= matches!(
                    binding.profile_selection,
                    ActiveProfileSelection::ReceiverScope { .. }
                );
                replacement |= binding.allowed.replacement.is_some();
                terminal |= binding.allowed.allows_flow(Flow::AllowTerminal);
                outputs |= !binding.allowed.outputs().is_empty();
                finalization |= binding.allowed.finalization().is_required();
                metadata_only |= binding.allowed.metadata_only_unit();
            }
            if audit {
                features.push(Feature::AuditEnforcement);
            }
            if replacement {
                features.push(Feature::WholeUnitReplacement);
            }
            if terminal {
                features.push(Feature::TerminalAllow);
            }
            if outputs {
                features.push(Feature::TypedOutputs);
            }
            if finalization {
                features.push(Feature::OperationFinalization);
            }
            if metadata_only {
                features.push(Feature::MetadataOnlyUnit);
            }
            if scoped {
                features.push(Feature::ScopedApplicability);
            }
        }
        SessionClass::Observe => {
            features.push(Feature::GracefulShutdown);
            features.push(Feature::BestEffortObservation);
            let observers = bindings.iter().filter_map(Binding::observe);
            let mut durable = false;
            let mut metadata_only = false;
            let mut synthetic = false;
            for binding in observers {
                durable |= binding.acknowledgement == Acknowledgement::Durable;
                metadata_only |= binding.metadata_only;
                synthetic |= binding.include_synthetic;
            }
            if durable {
                features.push(Feature::DurableAcknowledgement);
            }
            if metadata_only {
                features.push(Feature::MetadataOnlyObservation);
            }
            if synthetic {
                features.push(Feature::SyntheticObservation);
            }
        }
    }
    features
}

/// Session family, physical, and class identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionIdentity {
    /// Processor-configuration-scoped family identifier.
    pub family_id: String,
    /// Connection-unique physical session identifier.
    pub physical_id: String,
    /// Immutable session class.
    pub class: SessionClass,
}

/// Caller instance and processor configuration/instance identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CallerIdentity {
    /// Proxy instance identifier.
    pub instance_id: String,
    /// Processor configuration identity including the full negotiated
    /// contract.
    pub processor_configuration_id: String,
    /// Processor instance generation.
    pub processor_instance_generation: String,
}

/// Session limits.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionLimits {
    /// Maximum metadata bytes per frame.
    pub metadata_bytes: u64,
    /// Maximum attachment descriptors per message.
    pub attachment_count: u64,
    /// Maximum bytes of one attachment.
    pub attachment_bytes_each: u64,
    /// Maximum aggregate attachment bytes per message.
    pub attachment_bytes_total: u64,
    /// Maximum in-flight invocations.
    pub in_flight: u64,
    /// Dedicated in-flight finalization budget.
    pub finalize_in_flight: u64,
    /// Maximum aggregate in-flight bytes.
    pub in_flight_bytes: u64,
}

impl SessionLimits {
    /// Validates positivity, coherence, fixed ceilings, frame-header
    /// representability, and room for one maximum legal frame in the
    /// aggregate in-flight byte pool.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidLimits`] otherwise.
    pub fn validate(self) -> Result<(), ProtocolError> {
        let metadata_ok =
            self.metadata_bytes >= 1 && self.metadata_bytes <= bounds::MAX_METADATA_BYTES as u64;
        let count_ok =
            self.attachment_count >= 1 && self.attachment_count <= bounds::MAX_LIST_LEN as u64;
        let bytes_ok = self.attachment_bytes_each >= 1
            && self.attachment_bytes_each <= self.attachment_bytes_total
            && self.attachment_bytes_total <= bounds::MAX_ATTACHMENT_BYTES;
        let flight_ok = bounds::is_positive_safe_integer(self.in_flight)
            && bounds::is_safe_integer(self.finalize_in_flight)
            && bounds::is_positive_safe_integer(self.in_flight_bytes)
            && u32::try_from(self.in_flight_bytes).is_ok();
        let frame_body = self.metadata_bytes.checked_add(self.attachment_bytes_total);
        let body_ok = frame_body
            .is_some_and(|body| u32::try_from(body).is_ok() && body <= self.in_flight_bytes);
        if metadata_ok && count_ok && bytes_ok && flight_ok && body_ok {
            Ok(())
        } else {
            Err(ProtocolError::InvalidLimits)
        }
    }

    /// Reports whether every limit in `self` is at most the matching limit
    /// in `ceiling`.
    #[must_use]
    pub const fn within(self, ceiling: Self) -> bool {
        self.metadata_bytes <= ceiling.metadata_bytes
            && self.attachment_count <= ceiling.attachment_count
            && self.attachment_bytes_each <= ceiling.attachment_bytes_each
            && self.attachment_bytes_total <= ceiling.attachment_bytes_total
            && self.in_flight <= ceiling.in_flight
            && self.finalize_in_flight <= ceiling.finalize_in_flight
            && self.in_flight_bytes <= ceiling.in_flight_bytes
    }

    /// Reports whether the limits cover `binding`'s replacement, output,
    /// attachment, and finalization maxima, or an observe binding's byte
    /// ceiling.
    #[must_use]
    pub fn covers(self, binding: &Binding) -> bool {
        match binding {
            Binding::ContentProcess(binding) => {
                let allowed = &binding.allowed;
                let mut total: u64 = 0;
                let mut count: u64 = 1;
                if let Some(replacement) = allowed.replacement {
                    if replacement.max_bytes > self.attachment_bytes_each {
                        return false;
                    }
                    total = total.saturating_add(replacement.max_bytes);
                    count += 1;
                }
                for output in allowed.outputs() {
                    if output.max_bytes > self.attachment_bytes_each {
                        return false;
                    }
                    total = total.saturating_add(output.max_bytes);
                    count += 1;
                }
                // Every synthesized server message travels as its own
                // attachment; an HTTP response synthesis is one attachment.
                if allowed
                    .synthetic()
                    .contains(&SyntheticKind::StreamServerMessages)
                {
                    count += MAX_SYNTHETIC_SERVER_MESSAGES;
                } else if !allowed.synthetic().is_empty() {
                    count += 1;
                }
                if allowed.finalization().is_required() && self.finalize_in_flight == 0 {
                    return false;
                }
                total <= self.attachment_bytes_total && count <= self.attachment_count
            }
            // An observe binding's `events` ceiling is a per-binding
            // admission bound that the session `in_flight` pool narrows
            // further at dispatch; it is not a per-message maximum the
            // session must carry, so only its byte ceiling must fit the
            // aggregate byte pool.
            Binding::TrafficObserve(binding) => binding.limits.bytes <= self.in_flight_bytes,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum HelloTag {
    #[serde(rename = "hello")]
    Hello,
}

/// Proxy-initiated session introduction.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    #[serde(rename = "type")]
    tag: HelloTag,
    /// Offered semantic processing versions.
    pub processing_protocol_versions: Vec<u16>,
    /// Session identity.
    pub session: SessionIdentity,
    /// Caller identity.
    pub caller: CallerIdentity,
    /// Configuration-authorized maxima.
    pub limits: SessionLimits,
    /// Features derived from the union of binding grants.
    pub required_features: Vec<Feature>,
    /// Bindings, each with least-authority grants.
    pub bindings: Vec<Binding>,
    /// Complete caller-owned applicability scope offers.
    pub applicability_scopes: Vec<ApplicabilityScopeBinding>,
}

impl Hello {
    /// Builds a hello whose required features are derived from `bindings`.
    /// Populate `applicability_scopes` before validation when bindings delegate
    /// parser selection to a receiver scope.
    #[must_use]
    pub fn new(
        session: SessionIdentity,
        caller: CallerIdentity,
        limits: SessionLimits,
        bindings: Vec<Binding>,
    ) -> Self {
        let required_features = derive_required_features(session.class, &bindings);
        Self {
            tag: HelloTag::Hello,
            processing_protocol_versions: vec![PROCESSING_PROTOCOL_VERSION],
            session,
            caller,
            limits,
            required_features,
            bindings,
            applicability_scopes: Vec::new(),
        }
    }

    /// Returns the binding with `id`.
    #[must_use]
    pub fn binding(&self, id: &str) -> Option<&Binding> {
        self.bindings.iter().find(|binding| binding.id() == id)
    }
}

impl Message for Hello {
    const TYPE: &'static str = "hello";

    fn validate(&self) -> Result<(), ProtocolError> {
        bounds::check_list_len(&self.processing_protocol_versions)?;
        bounds::check_unique(&self.processing_protocol_versions)?;
        if self.processing_protocol_versions != [PROCESSING_PROTOCOL_VERSION] {
            return Err(ProtocolError::UnsupportedVersion);
        }
        bounds::check_identifier(&self.session.family_id)?;
        bounds::check_identifier(&self.session.physical_id)?;
        bounds::check_identifier(&self.caller.instance_id)?;
        bounds::check_identifier(&self.caller.processor_configuration_id)?;
        bounds::check_identifier(&self.caller.processor_instance_generation)?;
        self.limits.validate()?;
        bounds::check_list_len(&self.bindings)?;
        if self.bindings.is_empty() {
            return Err(ProtocolError::InvalidBinding);
        }
        let ids: Vec<&str> = self.bindings.iter().map(Binding::id).collect();
        bounds::check_unique(&ids)?;
        for binding in &self.bindings {
            binding.validate()?;
            if binding.operation() != self.session.class.operation() {
                return Err(ProtocolError::InvalidBinding);
            }
        }
        crate::applicability::validate_scope_bindings(self)?;
        bounds::check_list_len(&self.required_features)?;
        if self.required_features != derive_required_features(self.session.class, &self.bindings) {
            return Err(ProtocolError::FeatureMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum HelloAckTag {
    #[serde(rename = "hello_ack")]
    HelloAck,
}

/// Receiver acceptance of a session introduction.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HelloAck {
    #[serde(rename = "type")]
    tag: HelloAckTag,
    /// Selected semantic processing version.
    pub processing_protocol_version: u16,
    /// Echoed session family identifier.
    pub session_family_id: String,
    /// Echoed physical session identifier.
    pub physical_session_id: String,
    /// Receiver instance identifier.
    pub receiver_instance_id: String,
    /// Accepted binding identifiers.
    pub accepted_bindings: Vec<String>,
    /// Effective limits; each may only be lower than offered.
    pub limits: SessionLimits,
    /// Exact echo of the required features.
    pub accepted_required_features: Vec<Feature>,
    /// Complete receiver contracts for every offered applicability scope.
    pub accepted_scope_contracts: Vec<AcceptedScopeContract>,
}

impl HelloAck {
    /// Builds an acknowledgement for `hello` that accepts every binding at
    /// the offered limits. Receiver-owned `accepted_scope_contracts` start
    /// empty and must be populated before negotiating offered scopes.
    #[must_use]
    pub fn accept_all(hello: &Hello, receiver_instance_id: impl Into<String>) -> Self {
        Self {
            tag: HelloAckTag::HelloAck,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            session_family_id: hello.session.family_id.clone(),
            physical_session_id: hello.session.physical_id.clone(),
            receiver_instance_id: receiver_instance_id.into(),
            accepted_bindings: hello
                .bindings
                .iter()
                .map(|binding| binding.id().to_owned())
                .collect(),
            limits: hello.limits,
            accepted_required_features: hello.required_features.clone(),
            accepted_scope_contracts: Vec::new(),
        }
    }
}

impl Message for HelloAck {
    const TYPE: &'static str = "hello_ack";

    fn validate(&self) -> Result<(), ProtocolError> {
        if self.processing_protocol_version != PROCESSING_PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        bounds::check_identifier(&self.session_family_id)?;
        bounds::check_identifier(&self.physical_session_id)?;
        bounds::check_identifier(&self.receiver_instance_id)?;
        bounds::check_list_len(&self.accepted_bindings)?;
        bounds::check_unique(&self.accepted_bindings)?;
        for id in &self.accepted_bindings {
            bounds::check_identifier(id)?;
        }
        self.limits.validate()?;
        bounds::check_list_len(&self.accepted_required_features)?;
        bounds::check_unique(&self.accepted_required_features)?;
        bounds::check_list_len(&self.accepted_scope_contracts)?;
        let ids: Vec<&str> = self
            .accepted_scope_contracts
            .iter()
            .map(|contract| contract.scope_binding_id.as_str())
            .collect();
        bounds::check_unique(&ids)?;
        for contract in &self.accepted_scope_contracts {
            contract.validate()?;
        }
        Ok(())
    }
}

/// The activated effective contract of one physical session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NegotiatedSession {
    /// Negotiated semantic version.
    pub version: u16,
    /// Session identity.
    pub session: SessionIdentity,
    /// Caller identity.
    pub caller: CallerIdentity,
    /// Receiver instance identifier.
    pub receiver_instance_id: String,
    /// Effective limits.
    pub limits: SessionLimits,
    /// Accepted bindings in hello order.
    pub bindings: Vec<Binding>,
    /// Activated required features.
    pub features: Vec<Feature>,
    /// Caller-owned applicability scope offers in hello order.
    pub applicability_scopes: Vec<ApplicabilityScopeBinding>,
    /// Accepted immutable receiver contracts in scope offer order.
    pub accepted_scope_contracts: Vec<AcceptedScopeContract>,
}

impl NegotiatedSession {
    /// Returns the caller-owned scope offer with `id`.
    #[must_use]
    pub fn scope_binding(&self, id: &str) -> Option<&ApplicabilityScopeBinding> {
        self.applicability_scopes
            .iter()
            .find(|scope| scope.id == id)
    }

    /// Returns the admitted receiver contract with scope binding `id`.
    #[must_use]
    pub fn scope_contract(&self, id: &str) -> Option<&AcceptedScopeContract> {
        self.accepted_scope_contracts
            .iter()
            .find(|scope| scope.scope_binding_id == id)
    }

    /// Returns the unique scope owning this classifier or content binding.
    #[must_use]
    pub fn scope_for_binding(&self, binding_id: &str) -> Option<&ApplicabilityScopeBinding> {
        self.applicability_scopes.iter().find(|scope| {
            scope.context_binding_id == binding_id
                || scope.content_binding_ids.iter().any(|id| id == binding_id)
        })
    }

    /// Returns the accepted binding with `id`.
    #[must_use]
    pub fn binding(&self, id: &str) -> Option<&Binding> {
        self.bindings.iter().find(|binding| binding.id() == id)
    }

    /// Returns the session class.
    #[must_use]
    pub const fn class(&self) -> SessionClass {
        self.session.class
    }
}

/// Validates `ack` against `hello` and produces the activated contract.
///
/// The receiver may lower limits and reject bindings but may not raise a
/// limit, accept an unknown binding, select an unoffered version, or echo the
/// required features inexactly. Every accepted binding's replacement, output,
/// attachment, and finalization maxima must fit the effective limits.
///
/// # Errors
///
/// Returns [`ProtocolError::UnsupportedVersion`],
/// [`ProtocolError::InvalidNegotiation`], [`ProtocolError::FeatureMismatch`],
/// or [`ProtocolError::LimitNotCovered`].
pub fn negotiate(hello: &Hello, ack: &HelloAck) -> Result<NegotiatedSession, ProtocolError> {
    hello.validate()?;
    ack.validate()?;
    if !hello
        .processing_protocol_versions
        .contains(&ack.processing_protocol_version)
    {
        return Err(ProtocolError::UnsupportedVersion);
    }
    if ack.session_family_id != hello.session.family_id
        || ack.physical_session_id != hello.session.physical_id
        || !ack.limits.within(hello.limits)
    {
        return Err(ProtocolError::InvalidNegotiation);
    }
    if ack.accepted_required_features != hello.required_features {
        return Err(ProtocolError::FeatureMismatch);
    }
    for id in &ack.accepted_bindings {
        let binding = hello.binding(id).ok_or(ProtocolError::InvalidNegotiation)?;
        if !ack.limits.covers(binding) {
            return Err(ProtocolError::LimitNotCovered);
        }
    }
    crate::applicability::validate_scope_contracts(hello, ack)?;
    // The activated contract lists bindings in hello order regardless of the
    // acknowledgement's listing order, so a reconnect that accepts the same
    // set in a different order reproduces the same contract.
    let bindings = hello
        .bindings
        .iter()
        .filter(|binding| ack.accepted_bindings.iter().any(|id| id == binding.id()))
        .cloned()
        .collect();
    Ok(NegotiatedSession {
        version: ack.processing_protocol_version,
        session: hello.session.clone(),
        caller: hello.caller.clone(),
        receiver_instance_id: ack.receiver_instance_id.clone(),
        limits: ack.limits,
        bindings,
        features: hello.required_features.clone(),
        applicability_scopes: hello.applicability_scopes.clone(),
        accepted_scope_contracts: hello
            .applicability_scopes
            .iter()
            .map(|scope| {
                ack.accepted_scope_contracts
                    .iter()
                    .find(|contract| contract.scope_binding_id == scope.id)
                    .cloned()
                    .ok_or(ProtocolError::InvalidNegotiation)
            })
            .collect::<Result<Vec<_>, _>>()?,
    })
}

/// Checks that a reconnect in a live family reproduces the activated
/// effective contract.
///
/// The physical session identifier must change; the family, class, caller
/// identity, version, effective limits, accepted bindings, and features must
/// be identical.
///
/// # Errors
///
/// Returns [`ProtocolError::ContractMismatch`] on any difference.
pub fn validate_reconnect(
    activated: &NegotiatedSession,
    candidate: &NegotiatedSession,
) -> Result<(), ProtocolError> {
    let same = activated.version == candidate.version
        && activated.session.family_id == candidate.session.family_id
        && activated.session.physical_id != candidate.session.physical_id
        && activated.session.class == candidate.session.class
        && activated.caller == candidate.caller
        && activated.limits == candidate.limits
        && activated.bindings == candidate.bindings
        && activated.features == candidate.features
        && activated.applicability_scopes == candidate.applicability_scopes
        && activated.accepted_scope_contracts == candidate.accepted_scope_contracts;
    if same {
        Ok(())
    } else {
        Err(ProtocolError::ContractMismatch)
    }
}
