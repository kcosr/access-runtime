//! Declarative, serde-loadable exerciser scenarios.
//!
//! A [`Scenario`] fixes the receiver's ceilings and session admission, an
//! ordered list of [`Rule`]s that map invocation matchers to scripted
//! [`Action`]s, the finalization plan, and static wire faults applied to
//! outgoing frames. Scenarios carry no vendor, application, or model
//! behavior: every action is a protocol-level effect or a deliberate
//! protocol violation used to exercise the caller.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use access_processor_protocol::{
    Connection, CoverageStatus, Event, FORBIDDEN_SYNTHETIC_HEADERS, FinalizeState, FramingProfile,
    MessageType, Operation, SessionClass, SessionLimits, StreamDisposition, bounds,
};
use serde::{Deserialize, Serialize};

/// Ceiling applied to every scripted delay, durable duration, and hold so a
/// scenario can never park a child process for an unbounded time.
pub const MAX_DELAY_MS: u64 = 60_000;

/// One complete exerciser scenario.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// Receiver instance identifier echoed in every acknowledgement.
    pub receiver_instance_id: String,
    /// Receiver ceilings; every acknowledged limit is the minimum of the
    /// offered and configured values.
    pub limits: SessionLimits,
    /// Drain budget of a locally requested shutdown.
    #[serde(default = "default_shutdown_grace_ms")]
    pub shutdown_grace_ms: u64,
    /// Session admission policy.
    #[serde(default)]
    pub admission: Admission,
    /// Ordered invocation rules; the first match wins.
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// Operation-keyed finalization behavior.
    #[serde(default)]
    pub finalize: FinalizePlan,
    /// Static faults applied to outgoing frames.
    #[serde(default)]
    pub wire_faults: Vec<WireFault>,
}

const fn default_shutdown_grace_ms() -> u64 {
    1_000
}

impl Scenario {
    /// Builds a scenario that continues every unit and processes every
    /// observation at the given ceilings.
    #[must_use]
    pub fn permissive(receiver_instance_id: impl Into<String>, limits: SessionLimits) -> Self {
        Self {
            receiver_instance_id: receiver_instance_id.into(),
            limits,
            shutdown_grace_ms: default_shutdown_grace_ms(),
            admission: Admission::default(),
            rules: Vec::new(),
            finalize: FinalizePlan::default(),
            wire_faults: Vec::new(),
        }
    }

    /// Validates identifiers, limits, codes, and delay ceilings.
    ///
    /// # Errors
    ///
    /// Returns the first violated constraint.
    pub fn validate(&self) -> Result<(), ScenarioError> {
        bounds::check_identifier(&self.receiver_instance_id)
            .map_err(|_| ScenarioError::InvalidIdentifier)?;
        self.limits
            .validate()
            .map_err(|_| ScenarioError::InvalidLimits)?;
        if let Some(limits) = self.admission.limits {
            limits
                .validate()
                .map_err(|_| ScenarioError::InvalidLimits)?;
        }
        check_delay(self.shutdown_grace_ms)?;
        check_delay(self.finalize.delay_ms)?;
        if let Some(expiry) = self.finalize.expiry_ms {
            check_delay(expiry)?;
        }
        let effective_limits = self
            .admission
            .limits
            .map_or(self.limits, |limits| intersect_limits(self.limits, limits));
        if let Some(accept) = &self.admission.accept {
            bounds::check_list_len(accept).map_err(|_| ScenarioError::InvalidIdentifier)?;
            bounds::check_unique(accept).map_err(|_| ScenarioError::InvalidIdentifier)?;
            for binding_id in accept {
                bounds::check_identifier(binding_id)
                    .map_err(|_| ScenarioError::InvalidIdentifier)?;
            }
        }
        for rule in &self.rules {
            rule.matcher.validate(effective_limits)?;
            rule.action.validate(effective_limits)?;
        }
        let override_ids: Vec<&str> = self
            .finalize
            .overrides
            .iter()
            .map(|entry| entry.operation_id.as_str())
            .collect();
        bounds::check_unique(&override_ids).map_err(|_| ScenarioError::InvalidIdentifier)?;
        for operation_id in override_ids {
            bounds::check_identifier(operation_id).map_err(|_| ScenarioError::InvalidIdentifier)?;
        }
        for fault in &self.wire_faults {
            fault.effect.validate()?;
        }
        Ok(())
    }

    /// Returns the first rule whose matcher accepts the invocation facts.
    #[must_use]
    pub fn select(&self, facts: &MatchFacts<'_>) -> Option<&Rule> {
        self.rules.iter().find(|rule| rule.matcher.accepts(facts))
    }
}

/// Scenario validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScenarioError {
    /// An identifier is outside the protocol grammar.
    InvalidIdentifier,
    /// Session limits are incoherent.
    InvalidLimits,
    /// A registered code is outside its grammar.
    InvalidCode,
    /// A delay, durable duration, hold, or expiry exceeds [`MAX_DELAY_MS`].
    DelayTooLong,
    /// Hex content is malformed.
    InvalidHex,
    /// A synthetic response status is outside the legal range.
    InvalidStatus,
    /// A wire fault effect is internally inconsistent.
    InvalidFault,
    /// A normal action cannot produce a valid bounded result.
    InvalidAction,
    /// Declared content exceeds the receiver's effective attachment ceilings.
    ContentTooLarge,
    /// Declared content could not be allocated.
    AllocationFailed,
}

impl Display for ScenarioError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidIdentifier => "scenario identifier is invalid",
            Self::InvalidLimits => "scenario session limits are invalid",
            Self::InvalidCode => "scenario code is outside the registered grammar",
            Self::DelayTooLong => "scenario delay exceeds the ceiling",
            Self::InvalidHex => "scenario hex content is malformed",
            Self::InvalidStatus => "scenario synthetic status is invalid",
            Self::InvalidFault => "scenario wire fault is inconsistent",
            Self::InvalidAction => "scenario action is invalid",
            Self::ContentTooLarge => "scenario content exceeds the effective limits",
            Self::AllocationFailed => "scenario content allocation failed",
        })
    }
}

impl Error for ScenarioError {}

fn check_delay(ms: u64) -> Result<(), ScenarioError> {
    if ms > MAX_DELAY_MS {
        return Err(ScenarioError::DelayTooLong);
    }
    Ok(())
}

fn check_code(code: &str) -> Result<(), ScenarioError> {
    if bounds::is_code(code) {
        Ok(())
    } else {
        Err(ScenarioError::InvalidCode)
    }
}

fn intersect_limits(left: SessionLimits, right: SessionLimits) -> SessionLimits {
    SessionLimits {
        metadata_bytes: left.metadata_bytes.min(right.metadata_bytes),
        attachment_count: left.attachment_count.min(right.attachment_count),
        attachment_bytes_each: left.attachment_bytes_each.min(right.attachment_bytes_each),
        attachment_bytes_total: left
            .attachment_bytes_total
            .min(right.attachment_bytes_total),
        in_flight: left.in_flight.min(right.in_flight),
        finalize_in_flight: left.finalize_in_flight.min(right.finalize_in_flight),
        in_flight_bytes: left.in_flight_bytes.min(right.in_flight_bytes),
    }
}

/// Session admission policy.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    /// Refuse every session.
    #[serde(default)]
    pub reject: bool,
    /// Accept only the named bindings; absent accepts every offered binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept: Option<Vec<String>>,
    /// Lower the acknowledged limits further than the scenario ceilings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<SessionLimits>,
}

/// One matcher/action pair.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Invocation matcher; an empty matcher accepts everything.
    #[serde(rename = "match", default)]
    pub matcher: Matcher,
    /// Scripted action.
    pub action: Action,
}

/// Invocation facts a matcher inspects.
#[derive(Clone, Copy, Debug)]
pub struct MatchFacts<'a> {
    /// Operation identifier.
    pub operation_id: &'a str,
    /// Event identifier.
    pub event_id: &'a str,
    /// Authored rule identifier.
    pub rule_id: &'a str,
    /// Binding identifier.
    pub binding_id: &'a str,
    /// Event.
    pub event: Event,
    /// Operation family.
    pub operation: Operation,
    /// Current content revision number, when the invocation carries content.
    pub revision_number: Option<u64>,
    /// Exact current content bytes, when the invocation carries content.
    pub content: Option<&'a [u8]>,
}

/// Conjunctive invocation matcher; absent fields match anything.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Matcher {
    /// Exact operation identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    /// Operation identifier prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id_prefix: Option<String>,
    /// Exact event identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    /// Exact authored rule identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Exact binding identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_id: Option<String>,
    /// Exact event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<Event>,
    /// Operation family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<Operation>,
    /// Exact current content revision number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_number: Option<u64>,
    /// Exact current content bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<Content>,
}

impl Matcher {
    /// Matches an exact operation identifier.
    #[must_use]
    pub fn operation_id(operation_id: impl Into<String>) -> Self {
        Self {
            operation_id: Some(operation_id.into()),
            ..Self::default()
        }
    }

    /// Matches an exact authored rule identifier.
    #[must_use]
    pub fn rule_id(rule_id: impl Into<String>) -> Self {
        Self {
            rule_id: Some(rule_id.into()),
            ..Self::default()
        }
    }

    fn validate(&self, limits: SessionLimits) -> Result<(), ScenarioError> {
        for identifier in [
            self.operation_id.as_deref(),
            self.operation_id_prefix.as_deref(),
            self.event_id.as_deref(),
            self.rule_id.as_deref(),
            self.binding_id.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            bounds::check_identifier(identifier).map_err(|_| ScenarioError::InvalidIdentifier)?;
        }
        if self
            .revision_number
            .is_some_and(|revision| !bounds::is_safe_integer(revision))
        {
            return Err(ScenarioError::InvalidAction);
        }
        if let Some(content) = &self.content {
            validate_content(content, limits)?;
        }
        Ok(())
    }

    /// Reports whether every present field matches.
    #[must_use]
    pub fn accepts(&self, facts: &MatchFacts<'_>) -> bool {
        self.operation_id
            .as_deref()
            .is_none_or(|expected| expected == facts.operation_id)
            && self
                .operation_id_prefix
                .as_deref()
                .is_none_or(|prefix| facts.operation_id.starts_with(prefix))
            && self
                .event_id
                .as_deref()
                .is_none_or(|expected| expected == facts.event_id)
            && self
                .rule_id
                .as_deref()
                .is_none_or(|expected| expected == facts.rule_id)
            && self
                .binding_id
                .as_deref()
                .is_none_or(|expected| expected == facts.binding_id)
            && self.event.is_none_or(|expected| expected == facts.event)
            && self
                .operation
                .is_none_or(|expected| expected == facts.operation)
            && self
                .revision_number
                .is_none_or(|expected| Some(expected) == facts.revision_number)
            && self.content.as_ref().is_none_or(|expected| {
                facts
                    .content
                    .is_some_and(|content| expected.matches(content))
            })
    }
}

/// Bytes declared inline in a scenario.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Content {
    /// UTF-8 text.
    Text(String),
    /// Lowercase or uppercase hex.
    Hex(String),
    /// `len` copies of `byte`.
    Fill {
        /// Repeated byte.
        byte: u8,
        /// Length.
        len: u64,
    },
}

impl Content {
    fn encoded_len(&self) -> Result<u64, ScenarioError> {
        match self {
            Self::Text(text) => {
                u64::try_from(text.len()).map_err(|_| ScenarioError::ContentTooLarge)
            }
            Self::Hex(hex) => {
                validate_hex(hex)?;
                u64::try_from(hex.len() / 2).map_err(|_| ScenarioError::ContentTooLarge)
            }
            Self::Fill { len, .. } if bounds::is_safe_integer(*len) => Ok(*len),
            Self::Fill { .. } => Err(ScenarioError::ContentTooLarge),
        }
    }

    fn matches(&self, actual: &[u8]) -> bool {
        match self {
            Self::Text(text) => text.as_bytes() == actual,
            Self::Hex(hex) => {
                hex.len() / 2 == actual.len()
                    && hex
                        .as_bytes()
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .zip(actual)
                        .all(|(pair, byte)| decode_hex_pair(pair) == Some(*byte))
            }
            Self::Fill { byte, len } => {
                usize::try_from(*len).is_ok_and(|len| len == actual.len())
                    && actual.iter().all(|actual| actual == byte)
            }
        }
    }

    /// Materializes the bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ScenarioError::InvalidHex`] for malformed hex,
    /// [`ScenarioError::ContentTooLarge`] when a fill length cannot be
    /// represented, or [`ScenarioError::AllocationFailed`] when the bounded
    /// allocation fails.
    pub fn bytes(&self) -> Result<Vec<u8>, ScenarioError> {
        match self {
            Self::Text(text) => {
                let mut bytes = Vec::new();
                bytes
                    .try_reserve_exact(text.len())
                    .map_err(|_| ScenarioError::AllocationFailed)?;
                bytes.extend_from_slice(text.as_bytes());
                Ok(bytes)
            }
            Self::Hex(hex) => decode_hex(hex),
            Self::Fill { byte, len } => {
                let len = usize::try_from(*len).map_err(|_| ScenarioError::ContentTooLarge)?;
                let mut bytes = Vec::new();
                bytes
                    .try_reserve_exact(len)
                    .map_err(|_| ScenarioError::AllocationFailed)?;
                bytes.resize(len, *byte);
                Ok(bytes)
            }
        }
    }
}

fn validate_content(content: &Content, limits: SessionLimits) -> Result<u64, ScenarioError> {
    let len = content.encoded_len()?;
    usize::try_from(len).map_err(|_| ScenarioError::ContentTooLarge)?;
    if len > limits.attachment_bytes_each || len > limits.attachment_bytes_total {
        return Err(ScenarioError::ContentTooLarge);
    }
    Ok(len)
}

fn decode_hex_nibble(nibble: u8) -> Option<u8> {
    match nibble {
        b'0'..=b'9' => Some(nibble - b'0'),
        b'a'..=b'f' => Some(nibble - b'a' + 10),
        b'A'..=b'F' => Some(nibble - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_pair(pair: &[u8]) -> Option<u8> {
    let [high, low] = pair else {
        return None;
    };
    Some(decode_hex_nibble(*high)? << 4 | decode_hex_nibble(*low)?)
}

fn validate_hex(hex: &str) -> Result<(), ScenarioError> {
    if !hex.len().is_multiple_of(2)
        || !hex.is_ascii()
        || !hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .all(|pair| decode_hex_pair(pair).is_some())
    {
        return Err(ScenarioError::InvalidHex);
    }
    Ok(())
}

/// Decodes a hex string.
///
/// # Errors
///
/// Returns [`ScenarioError::InvalidHex`] for odd length or non-hex digits, or
/// [`ScenarioError::AllocationFailed`] when the decoded buffer cannot be
/// allocated.
pub fn decode_hex(hex: &str) -> Result<Vec<u8>, ScenarioError> {
    validate_hex(hex)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(hex.len() / 2)
        .map_err(|_| ScenarioError::AllocationFailed)?;
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        bytes.push(decode_hex_pair(pair).ok_or(ScenarioError::InvalidHex)?);
    }
    Ok(bytes)
}

/// Metadata literal emitted verbatim on the wire.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Literal {
    /// A JSON document, serialized compactly.
    Json(serde_json::Value),
    /// Raw text, which need not be well-formed JSON.
    Text(String),
}

impl Literal {
    /// Returns the exact metadata bytes.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Json(value) => serde_json::to_vec(value).unwrap_or_default(),
            Self::Text(text) => text.as_bytes().to_vec(),
        }
    }
}

/// Options shared by every effect-producing action.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EffectOptions {
    /// Delay before the result, in milliseconds (virtual when embedded
    /// under paused time, real when the exerciser is a child process).
    #[serde(default)]
    pub delay_ms: u64,
    /// Enter the durable section (when granted) and hold it for this many
    /// milliseconds before answering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable_ms: Option<u64>,
    /// `prepared` declaration for finalization-required invocations;
    /// defaults to `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared: Option<bool>,
    /// Coverage status when the binding permits coverage; defaults to
    /// `complete` for content units.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CoverageStatus>,
    /// Bounded reason code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
}

impl EffectOptions {
    fn validate(&self) -> Result<(), ScenarioError> {
        check_delay(self.delay_ms)?;
        if let Some(durable) = self.durable_ms {
            check_delay(durable)?;
        }
        if let Some(reason) = &self.reason_code {
            check_code(reason)?;
        }
        Ok(())
    }
}

/// One declared output value.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OutputSpec {
    /// Declared slot.
    pub slot: String,
    /// Raw value bytes.
    pub value: Content,
}

/// One synthetic server message.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SyntheticMessageSpec {
    /// Inner logical message bytes.
    pub content: Content,
    /// WebSocket message type; required for the `websocket` profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_type: Option<MessageType>,
}

struct AttachmentBudget {
    limits: SessionLimits,
    count: u64,
    bytes: u64,
}

impl AttachmentBudget {
    const fn new(limits: SessionLimits) -> Self {
        Self {
            limits,
            count: 0,
            bytes: 0,
        }
    }

    fn add(&mut self, content: &Content) -> Result<(), ScenarioError> {
        let len = validate_content(content, self.limits)?;
        self.count = self
            .count
            .checked_add(1)
            .ok_or(ScenarioError::ContentTooLarge)?;
        self.bytes = self
            .bytes
            .checked_add(len)
            .ok_or(ScenarioError::ContentTooLarge)?;
        if self.count > self.limits.attachment_count
            || self.bytes > self.limits.attachment_bytes_total
        {
            return Err(ScenarioError::ContentTooLarge);
        }
        Ok(())
    }
}

fn validate_outputs(
    outputs: &[OutputSpec],
    budget: &mut AttachmentBudget,
) -> Result<(), ScenarioError> {
    bounds::check_list_len(outputs).map_err(|_| ScenarioError::InvalidAction)?;
    let slots: Vec<&str> = outputs.iter().map(|output| output.slot.as_str()).collect();
    bounds::check_unique(&slots).map_err(|_| ScenarioError::InvalidAction)?;
    for output in outputs {
        bounds::check_identifier(&output.slot).map_err(|_| ScenarioError::InvalidIdentifier)?;
        bounds::check_identifier(&format!("out_{}", output.slot))
            .map_err(|_| ScenarioError::InvalidIdentifier)?;
        budget.add(&output.value)?;
    }
    Ok(())
}

fn validate_synthetic_http(
    status: u16,
    headers: &[(String, String)],
    body: Option<&Content>,
    limits: SessionLimits,
) -> Result<(), ScenarioError> {
    if !(200..=599).contains(&status) {
        return Err(ScenarioError::InvalidStatus);
    }
    bounds::check_headers(headers).map_err(|_| ScenarioError::InvalidAction)?;
    if headers
        .iter()
        .any(|(name, _)| FORBIDDEN_SYNTHETIC_HEADERS.contains(&name.as_str()))
    {
        return Err(ScenarioError::InvalidAction);
    }
    if let Some(body) = body {
        AttachmentBudget::new(limits).add(body)?;
    }
    Ok(())
}

fn validate_synthetic_messages(
    profile: FramingProfile,
    messages: &[SyntheticMessageSpec],
    limits: SessionLimits,
) -> Result<(), ScenarioError> {
    bounds::check_list_len(messages).map_err(|_| ScenarioError::InvalidAction)?;
    if messages.is_empty() {
        return Err(ScenarioError::InvalidAction);
    }
    let websocket = profile == FramingProfile::Websocket;
    let mut budget = AttachmentBudget::new(limits);
    for message in messages {
        if websocket != message.message_type.is_some() {
            return Err(ScenarioError::InvalidAction);
        }
        budget.add(&message.content)?;
    }
    Ok(())
}

/// Scripted behavior for one matched invocation.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    /// `effects { flow: continue }` without replacement or outputs.
    Continue(EffectOptions),
    /// Replace the unit content and continue.
    Replace {
        /// Complete replacement bytes.
        content: Content,
        /// Shared options.
        #[serde(default)]
        options: EffectOptions,
    },
    /// Continue with declared output values.
    Outputs {
        /// Output values.
        outputs: Vec<OutputSpec>,
        /// Shared options.
        #[serde(default)]
        options: EffectOptions,
    },
    /// Replace the unit content and continue with declared outputs.
    ReplaceAndOutputs {
        /// Complete replacement bytes.
        content: Content,
        /// Output values.
        outputs: Vec<OutputSpec>,
        /// Shared options.
        #[serde(default)]
        options: EffectOptions,
    },
    /// `effects { flow: deny }`.
    Deny(EffectOptions),
    /// `effects { flow: allow_terminal }`.
    AllowTerminal(EffectOptions),
    /// `effects { flow: synthesize }` with one HTTP response.
    SynthesizeHttpResponse {
        /// Status code.
        status: u16,
        /// Ordered headers.
        #[serde(default)]
        headers: Vec<(String, String)>,
        /// Optional body bytes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<Content>,
        /// Connection disposition.
        connection: Connection,
        /// Shared options.
        #[serde(default)]
        options: EffectOptions,
    },
    /// `effects { flow: synthesize }` with a server-message batch.
    SynthesizeServerMessages {
        /// Framing profile of the current stream.
        profile: FramingProfile,
        /// Ordered messages.
        messages: Vec<SyntheticMessageSpec>,
        /// Stream disposition after the batch.
        after: StreamDisposition,
        /// Shared options.
        #[serde(default)]
        options: EffectOptions,
    },
    /// Receiver-declared `failure`.
    Fail {
        /// Registered code.
        code: String,
        /// Advisory retry hint.
        retryable: bool,
        /// Delay before the failure.
        #[serde(default)]
        delay_ms: u64,
    },
    /// Immediate `failure { code: receiver_overloaded, retryable: true }`.
    Overload,
    /// Never answer; the handler waits for cancellation.
    NeverRespond,
    /// Answer normally but hold the result frame on the wire for
    /// `hold_ms` so it arrives after the caller has moved on.
    LateResult {
        /// Hold duration in milliseconds.
        hold_ms: u64,
    },
    /// Tear the physical stream instead of answering.
    Disconnect,
    /// Emit the result inside a frame with a corrupt header.
    MalformedFrame,
    /// Emit a result whose metadata is not a well-formed message.
    MalformedResult,
    /// Emit an otherwise valid result naming a stale basis revision.
    StaleRevision,
    /// Emit an otherwise valid result with a flow the invocation did not
    /// grant (`allow_terminal`).
    Elevate,
    /// Emit a literal result verbatim, bypassing the SDK's guard.
    LiteralResult {
        /// Metadata literal.
        metadata: Literal,
        /// Raw attachment region as hex.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attachments_hex: Option<String>,
    },
    /// Observation `processed`.
    Processed {
        /// Optional bounded reason code.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason_code: Option<String>,
        /// Delay before the acknowledgement.
        #[serde(default)]
        delay_ms: u64,
    },
    /// Observation `rejected_retryable`.
    RejectedRetryable {
        /// Registered code.
        code: String,
        /// Retry hint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry_after_ms: Option<u64>,
        /// Delay before the acknowledgement.
        #[serde(default)]
        delay_ms: u64,
    },
    /// Observation `rejected_permanent`.
    RejectedPermanent {
        /// Registered code.
        code: String,
        /// Delay before the acknowledgement.
        #[serde(default)]
        delay_ms: u64,
    },
}

impl Action {
    fn validate(&self, limits: SessionLimits) -> Result<(), ScenarioError> {
        match self {
            Self::Continue(options) | Self::Deny(options) | Self::AllowTerminal(options) => {
                options.validate()
            }
            Self::Replace { content, options } => {
                AttachmentBudget::new(limits).add(content)?;
                options.validate()
            }
            Self::Outputs { outputs, options } => {
                validate_outputs(outputs, &mut AttachmentBudget::new(limits))?;
                options.validate()
            }
            Self::ReplaceAndOutputs {
                content,
                outputs,
                options,
            } => {
                let mut budget = AttachmentBudget::new(limits);
                budget.add(content)?;
                validate_outputs(outputs, &mut budget)?;
                options.validate()
            }
            Self::SynthesizeHttpResponse {
                status,
                headers,
                body,
                options,
                ..
            } => {
                validate_synthetic_http(*status, headers, body.as_ref(), limits)?;
                options.validate()
            }
            Self::SynthesizeServerMessages {
                profile,
                messages,
                options,
                ..
            } => {
                validate_synthetic_messages(*profile, messages, limits)?;
                options.validate()
            }
            Self::LateResult { hold_ms } => check_delay(*hold_ms),
            Self::LiteralResult {
                attachments_hex, ..
            } => {
                if let Some(hex) = attachments_hex {
                    decode_hex(hex)?;
                }
                Ok(())
            }
            Self::Processed {
                reason_code,
                delay_ms,
            } => {
                if let Some(reason) = reason_code {
                    check_code(reason)?;
                }
                check_delay(*delay_ms)
            }
            Self::RejectedRetryable {
                code,
                retry_after_ms,
                delay_ms,
            } => {
                check_code(code)?;
                if retry_after_ms.is_some_and(|retry| !bounds::is_safe_integer(retry)) {
                    return Err(ScenarioError::InvalidAction);
                }
                check_delay(*delay_ms)
            }
            Self::Fail { code, delay_ms, .. } | Self::RejectedPermanent { code, delay_ms } => {
                check_code(code)?;
                check_delay(*delay_ms)
            }
            Self::Overload
            | Self::NeverRespond
            | Self::Disconnect
            | Self::MalformedFrame
            | Self::MalformedResult
            | Self::StaleRevision
            | Self::Elevate => Ok(()),
        }
    }
}

/// How unknown and prepared operations are finalized.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalizeMode {
    /// Every operation is finalizable: the first commit or abort records
    /// it, repeats answer `already_*`, and the opposite action conflicts.
    #[default]
    Lenient,
    /// Only operations answered with `prepared = true` are finalizable;
    /// `prepared = false` answers `not_prepared` and never-seen operations
    /// answer `unknown_operation`.
    Strict,
}

/// One forced finalization state.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FinalizeOverride {
    /// Operation identifier.
    pub operation_id: String,
    /// State answered for every attempt.
    pub state: FinalizeState,
}

/// Operation-keyed finalization behavior.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FinalizePlan {
    /// Mode.
    #[serde(default)]
    pub mode: FinalizeMode,
    /// Delay before every acknowledgement.
    #[serde(default)]
    pub delay_ms: u64,
    /// Receiver-owned expiry of prepared state, in milliseconds after the
    /// prepared result; an expired operation answers `expired`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry_ms: Option<u64>,
    /// Forced states by operation identifier.
    #[serde(default)]
    pub overrides: Vec<FinalizeOverride>,
}

/// Outgoing frame kinds a wire fault can select.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WireFrameKind {
    /// `hello_ack`.
    HelloAck,
    /// `result`.
    Result,
    /// `finalize_ack`.
    FinalizeAck,
    /// `shutdown_ack`.
    ShutdownAck,
    /// `protocol_error`.
    ProtocolError,
    /// `pong`.
    Pong,
}

/// Selects outgoing frames by kind and top-level metadata string fields.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FrameSelector {
    /// Frame kind.
    pub kind: WireFrameKind,
    /// Every listed top-level metadata field must equal the given string.
    #[serde(default, rename = "where")]
    pub fields: BTreeMap<String, String>,
}

/// Mutation applied to a selected outgoing frame.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "effect", rename_all = "snake_case", deny_unknown_fields)]
pub enum WireEffect {
    /// Replace the metadata (and attachments) verbatim.
    Replace {
        /// Metadata literal.
        metadata: Literal,
        /// Raw attachment region as hex.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attachments_hex: Option<String>,
    },
    /// Corrupt the frame magic.
    CorruptHeader,
    /// Emit only the first `keep` bytes of the frame and then sever the
    /// stream.
    Truncate {
        /// Bytes kept.
        keep: u32,
    },
    /// Drop the frame silently.
    Drop,
    /// Hold the frame for `hold_ms` before letting it reach the wire.
    Hold {
        /// Hold duration in milliseconds.
        hold_ms: u64,
    },
    /// Emit the selected frame and then an additional literal frame.
    InjectAfter {
        /// Injected frame kind.
        kind: WireFrameKind,
        /// Injected metadata literal.
        metadata: Literal,
    },
}

impl WireEffect {
    fn validate(&self) -> Result<(), ScenarioError> {
        match self {
            Self::Replace {
                attachments_hex, ..
            } => {
                if let Some(hex) = attachments_hex {
                    decode_hex(hex)?;
                }
                Ok(())
            }
            Self::Hold { hold_ms } => check_delay(*hold_ms),
            Self::InjectAfter { kind, .. } => {
                if *kind == WireFrameKind::Pong {
                    return Err(ScenarioError::InvalidFault);
                }
                Ok(())
            }
            Self::CorruptHeader | Self::Truncate { .. } | Self::Drop => Ok(()),
        }
    }
}

/// One static wire fault.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireFault {
    /// Frame selector.
    pub on: FrameSelector,
    /// Applied mutation.
    pub effect: WireEffect,
    /// Apply at most once; the default applies to every match.
    #[serde(default)]
    pub once: bool,
}

/// Session classes an exerciser binding admits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClassPolicy {
    /// Active and observe sessions.
    Any,
    /// Exactly one class.
    Only(SessionClass),
}

impl ClassPolicy {
    /// Reports whether `class` is admitted.
    #[must_use]
    pub fn admits(self, class: SessionClass) -> bool {
        match self {
            Self::Any => true,
            Self::Only(only) => only == class,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validation_limits() -> SessionLimits {
        SessionLimits {
            metadata_bytes: 65_536,
            attachment_count: 4,
            attachment_bytes_each: 16,
            attachment_bytes_total: 24,
            in_flight: 4,
            finalize_in_flight: 2,
            in_flight_bytes: 131_072,
        }
    }

    fn scenario_with_action(action: Action) -> Scenario {
        let mut scenario = Scenario::permissive("exerciser", validation_limits());
        scenario.rules.push(Rule {
            matcher: Matcher::default(),
            action,
        });
        scenario
    }

    fn every_action() -> Vec<Action> {
        let options = EffectOptions {
            delay_ms: 5,
            durable_ms: Some(10),
            prepared: Some(true),
            coverage: Some(CoverageStatus::Partial),
            reason_code: Some("clean".to_owned()),
        };
        vec![
            Action::Continue(options.clone()),
            Action::Replace {
                content: Content::Text("x".to_owned()),
                options: options.clone(),
            },
            Action::Outputs {
                outputs: vec![OutputSpec {
                    slot: "origin_bearer".to_owned(),
                    value: Content::Hex("00ff".to_owned()),
                }],
                options: options.clone(),
            },
            Action::ReplaceAndOutputs {
                content: Content::Fill { byte: 1, len: 4 },
                outputs: Vec::new(),
                options: options.clone(),
            },
            Action::Deny(options.clone()),
            Action::AllowTerminal(options.clone()),
            Action::SynthesizeHttpResponse {
                status: 403,
                headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
                body: Some(Content::Text("denied".to_owned())),
                connection: Connection::Close,
                options: options.clone(),
            },
            Action::SynthesizeServerMessages {
                profile: FramingProfile::Websocket,
                messages: vec![SyntheticMessageSpec {
                    content: Content::Text("bye".to_owned()),
                    message_type: Some(MessageType::Text),
                }],
                after: StreamDisposition::Close,
                options,
            },
            Action::Fail {
                code: "store_unavailable".to_owned(),
                retryable: true,
                delay_ms: 0,
            },
            Action::Overload,
            Action::NeverRespond,
            Action::LateResult { hold_ms: 50 },
            Action::Disconnect,
            Action::MalformedFrame,
            Action::MalformedResult,
            Action::StaleRevision,
            Action::Elevate,
            Action::LiteralResult {
                metadata: Literal::Text("{".to_owned()),
                attachments_hex: Some("ab".to_owned()),
            },
            Action::Processed {
                reason_code: Some("accounted".to_owned()),
                delay_ms: 1,
            },
            Action::RejectedRetryable {
                code: "store_unavailable".to_owned(),
                retry_after_ms: Some(5),
                delay_ms: 0,
            },
            Action::RejectedPermanent {
                code: "malformed_content".to_owned(),
                delay_ms: 0,
            },
        ]
    }

    fn every_fault() -> Vec<WireFault> {
        let selector = |kind| FrameSelector {
            kind,
            fields: [("operation_id".to_owned(), "op".to_owned())]
                .into_iter()
                .collect(),
        };
        vec![
            WireFault {
                on: selector(WireFrameKind::Result),
                effect: WireEffect::Replace {
                    metadata: Literal::Json(serde_json::json!({"type": "result"})),
                    attachments_hex: Some("00".to_owned()),
                },
                once: true,
            },
            WireFault {
                on: selector(WireFrameKind::FinalizeAck),
                effect: WireEffect::CorruptHeader,
                once: false,
            },
            WireFault {
                on: selector(WireFrameKind::ShutdownAck),
                effect: WireEffect::Truncate { keep: 10 },
                once: false,
            },
            WireFault {
                on: selector(WireFrameKind::Pong),
                effect: WireEffect::Drop,
                once: false,
            },
            WireFault {
                on: selector(WireFrameKind::HelloAck),
                effect: WireEffect::Hold { hold_ms: 5 },
                once: false,
            },
            WireFault {
                on: selector(WireFrameKind::HelloAck),
                effect: WireEffect::InjectAfter {
                    kind: WireFrameKind::ProtocolError,
                    metadata: Literal::Text("x".to_owned()),
                },
                once: true,
            },
        ]
    }

    #[test]
    fn scenarios_round_trip_through_json() {
        let limits = SessionLimits {
            metadata_bytes: 65_536,
            attachment_count: 32,
            attachment_bytes_each: 1 << 20,
            attachment_bytes_total: 1 << 21,
            in_flight: 16,
            finalize_in_flight: 4,
            in_flight_bytes: 1 << 24,
        };
        let mut scenario = Scenario::permissive("exerciser", limits);
        scenario.admission.accept = Some(vec!["http-screen".to_owned()]);
        scenario.admission.limits = Some(limits);
        scenario.finalize = FinalizePlan {
            mode: FinalizeMode::Strict,
            delay_ms: 1,
            expiry_ms: Some(10),
            overrides: vec![FinalizeOverride {
                operation_id: "op".to_owned(),
                state: FinalizeState::Expired,
            }],
        };
        for (index, action) in every_action().into_iter().enumerate() {
            scenario.rules.push(Rule {
                matcher: Matcher {
                    operation_id: Some(format!("op_{index}")),
                    operation_id_prefix: Some("op".to_owned()),
                    event_id: None,
                    rule_id: Some("rule".to_owned()),
                    binding_id: None,
                    event: Some(Event::HttpRequestUnit),
                    operation: Some(Operation::ContentProcess),
                    revision_number: (index == 0).then_some(1),
                    content: (index == 0).then(|| Content::Text("expected-content".to_owned())),
                },
                action,
            });
        }
        scenario.wire_faults = every_fault();
        scenario.validate().expect("valid scenario");
        let text = serde_json::to_string(&scenario).expect("serialize");
        let loaded: Scenario = serde_json::from_str(&text).expect("deserialize");
        loaded.validate().expect("valid after round trip");
        assert_eq!(
            serde_json::to_string(&loaded).expect("serialize"),
            text,
            "round trip is exact"
        );
        assert_eq!(loaded.rules.len(), every_action().len());
        assert_eq!(loaded.wire_faults.len(), every_fault().len());
    }

    #[test]
    fn scenarios_reject_unbounded_delays_and_bad_codes() {
        let limits = SessionLimits {
            metadata_bytes: 1024,
            attachment_count: 1,
            attachment_bytes_each: 1,
            attachment_bytes_total: 1,
            in_flight: 1,
            finalize_in_flight: 0,
            in_flight_bytes: 2_048,
        };
        let mut scenario = Scenario::permissive("exerciser", limits);
        scenario.rules.push(Rule {
            matcher: Matcher::default(),
            action: Action::Continue(EffectOptions {
                delay_ms: MAX_DELAY_MS + 1,
                ..EffectOptions::default()
            }),
        });
        assert_eq!(scenario.validate(), Err(ScenarioError::DelayTooLong));
        scenario.rules[0].action = Action::Fail {
            code: "Not A Code".to_owned(),
            retryable: false,
            delay_ms: 0,
        };
        assert_eq!(scenario.validate(), Err(ScenarioError::InvalidCode));
        scenario.rules.clear();
        scenario.receiver_instance_id = String::new();
        assert_eq!(scenario.validate(), Err(ScenarioError::InvalidIdentifier));
    }

    #[test]
    fn scenarios_reject_invalid_normal_result_shapes() {
        let options = EffectOptions::default();
        let duplicate = OutputSpec {
            slot: "credential".to_owned(),
            value: Content::Text("secret".to_owned()),
        };
        let scenario = scenario_with_action(Action::Outputs {
            outputs: vec![duplicate.clone(), duplicate],
            options: options.clone(),
        });
        assert_eq!(scenario.validate(), Err(ScenarioError::InvalidAction));

        for header in ["content-length", "content-encoding"] {
            let scenario = scenario_with_action(Action::SynthesizeHttpResponse {
                status: 403,
                headers: vec![(header.to_owned(), "0".to_owned())],
                body: None,
                connection: Connection::Close,
                options: options.clone(),
            });
            assert_eq!(scenario.validate(), Err(ScenarioError::InvalidAction));
        }

        let scenario = scenario_with_action(Action::SynthesizeServerMessages {
            profile: FramingProfile::Websocket,
            messages: Vec::new(),
            after: StreamDisposition::Close,
            options: options.clone(),
        });
        assert_eq!(scenario.validate(), Err(ScenarioError::InvalidAction));

        let scenario = scenario_with_action(Action::SynthesizeServerMessages {
            profile: FramingProfile::Grpc,
            messages: vec![SyntheticMessageSpec {
                content: Content::Text("message".to_owned()),
                message_type: Some(MessageType::Binary),
            }],
            after: StreamDisposition::Close,
            options,
        });
        assert_eq!(scenario.validate(), Err(ScenarioError::InvalidAction));

        let scenario = scenario_with_action(Action::RejectedRetryable {
            code: "store_unavailable".to_owned(),
            retry_after_ms: Some(bounds::MAX_SAFE_INTEGER + 1),
            delay_ms: 0,
        });
        assert_eq!(scenario.validate(), Err(ScenarioError::InvalidAction));
    }

    #[test]
    fn scenarios_reject_content_outside_effective_attachment_limits() {
        let scenario = scenario_with_action(Action::Replace {
            content: Content::Fill { byte: 0, len: 17 },
            options: EffectOptions::default(),
        });
        assert_eq!(scenario.validate(), Err(ScenarioError::ContentTooLarge));

        let mut scenario = scenario_with_action(Action::ReplaceAndOutputs {
            content: Content::Fill { byte: 0, len: 16 },
            outputs: vec![OutputSpec {
                slot: "credential".to_owned(),
                value: Content::Fill { byte: 1, len: 9 },
            }],
            options: EffectOptions::default(),
        });
        assert_eq!(scenario.validate(), Err(ScenarioError::ContentTooLarge));

        scenario.rules[0].action = Action::Replace {
            content: Content::Fill {
                byte: 0,
                len: bounds::MAX_SAFE_INTEGER + 1,
            },
            options: EffectOptions::default(),
        };
        assert_eq!(scenario.validate(), Err(ScenarioError::ContentTooLarge));

        scenario.rules[0].action = Action::Replace {
            content: Content::Fill { byte: 0, len: 9 },
            options: EffectOptions::default(),
        };
        scenario.admission.limits = Some(SessionLimits {
            attachment_bytes_each: 8,
            attachment_bytes_total: 8,
            ..validation_limits()
        });
        assert_eq!(scenario.validate(), Err(ScenarioError::ContentTooLarge));
    }

    #[test]
    fn scenarios_validate_matcher_content_and_revision_predicates() {
        let mut scenario = Scenario::permissive("exerciser", validation_limits());
        scenario.rules.push(Rule {
            matcher: Matcher {
                revision_number: Some(bounds::MAX_SAFE_INTEGER + 1),
                ..Matcher::default()
            },
            action: Action::Continue(EffectOptions::default()),
        });
        assert_eq!(scenario.validate(), Err(ScenarioError::InvalidAction));

        scenario.rules[0].matcher = Matcher {
            content: Some(Content::Hex("not-hex".to_owned())),
            ..Matcher::default()
        };
        assert_eq!(scenario.validate(), Err(ScenarioError::InvalidHex));

        scenario.rules[0].matcher = Matcher {
            content: Some(Content::Fill { byte: 1, len: 17 }),
            ..Matcher::default()
        };
        assert_eq!(scenario.validate(), Err(ScenarioError::ContentTooLarge));
    }

    #[test]
    fn matchers_are_conjunctive() {
        let facts = MatchFacts {
            operation_id: "op_1",
            event_id: "ev_1",
            rule_id: "rule",
            binding_id: "http-screen",
            event: Event::HttpRequestUnit,
            operation: Operation::ContentProcess,
            revision_number: Some(1),
            content: Some(b"replacement"),
        };
        assert!(Matcher::default().accepts(&facts));
        assert!(Matcher::operation_id("op_1").accepts(&facts));
        assert!(!Matcher::operation_id("op_2").accepts(&facts));
        let mut matcher = Matcher::rule_id("rule");
        matcher.event = Some(Event::StreamMessageClient);
        assert!(!matcher.accepts(&facts));
        matcher.event = Some(Event::HttpRequestUnit);
        assert!(matcher.accepts(&facts));
        matcher.revision_number = Some(1);
        matcher.content = Some(Content::Text("replacement".to_owned()));
        assert!(matcher.accepts(&facts));
        matcher.revision_number = Some(2);
        assert!(!matcher.accepts(&facts));
        matcher.revision_number = Some(1);
        matcher.content = Some(Content::Hex("7265706c6163656d656e74".to_owned()));
        assert!(matcher.accepts(&facts));
        matcher.content = Some(Content::Fill {
            byte: b'x',
            len: 11,
        });
        assert!(!matcher.accepts(&facts));
        assert_eq!(decode_hex("0aff"), Ok(vec![0x0a, 0xff]));
        assert_eq!(decode_hex("0"), Err(ScenarioError::InvalidHex));
    }
}
