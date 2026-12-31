use std::fmt;
use std::sync::Arc;

use http_access_types::StableId;
use zeroize::Zeroizing;

/// Maximum number of profiles accepted in one prepared snapshot.
pub const MAX_PROFILES: usize = 256;
/// Maximum number of rules accepted in one profile.
pub const MAX_RULES_PER_PROFILE: usize = 1_024;
/// Maximum number of expressions accepted in one profile.
pub const MAX_EXPRESSIONS_PER_PROFILE: usize = 1_024;
/// Maximum authored expression input bytes in one profile.
pub const MAX_EXPRESSION_BYTES_PER_PROFILE: usize = 10 * 1024 * 1024;
/// Maximum compiled matcher state retained by one profile.
pub const MAX_MATCHER_BYTES_PER_PROFILE: usize = 16 * 1024 * 1024;
/// Maximum compiled matcher state retained by one snapshot.
pub const MAX_MATCHER_BYTES_PER_SNAPSHOT: usize = 64 * 1024 * 1024;
/// Maximum request-owned literal matcher scratch.
pub const MAX_MATCHER_SCRATCH_BYTES: usize = 1024 * 1024;
/// Maximum bytes accepted from one authored literal while its interval scratch
/// remains within [`MAX_MATCHER_SCRATCH_BYTES`].
pub const MAX_AUTHORED_LITERAL_BYTES: usize =
    MAX_MATCHER_SCRATCH_BYTES / (2 * std::mem::size_of::<usize>());
/// Maximum anonymous external literal slots in one profile.
pub const MAX_EXTERNAL_SLOTS_PER_PROFILE: usize = 1_024;
/// Maximum anonymous external literal slots in one snapshot.
pub const MAX_EXTERNAL_SLOTS_PER_SNAPSHOT: usize = 4_096;
/// Maximum bytes accepted from one external literal source while its interval
/// scratch remains within [`MAX_MATCHER_SCRATCH_BYTES`].
pub const MAX_EXTERNAL_LITERAL_BYTES: usize =
    MAX_MATCHER_SCRATCH_BYTES / (2 * std::mem::size_of::<usize>());
/// Maximum resolved external literal bytes in one profile.
pub const MAX_EXTERNAL_LITERAL_BYTES_PER_PROFILE: usize = 16 * 1024 * 1024;
/// Maximum resolved external literal bytes in one snapshot.
pub const MAX_EXTERNAL_LITERAL_BYTES_PER_SNAPSHOT: usize = 64 * 1024 * 1024;
/// Maximum authored literals in one profile.
pub const MAX_AUTHORED_LITERALS_PER_PROFILE: usize = 4_096;
/// Maximum authored literal bytes in one profile.
pub const MAX_AUTHORED_LITERAL_BYTES_PER_PROFILE: usize = 16 * 1024 * 1024;
/// Maximum bytes in one replacement literal, matching the config input ceiling.
pub const MAX_REPLACEMENT_BYTES: usize = 10 * 1024 * 1024;
/// Maximum authored snapshot input accepted by the neutral compiler.
pub const MAX_AUTHORED_INPUT_BYTES_PER_SNAPSHOT: usize = 64 * 1024 * 1024;
/// Maximum conservative candidate-build projection across preparation and activation.
///
/// The projection sums at most 64 MiB of authored input, compiled authored
/// matcher state, and the larger of exact-reference staging or an exact-storage
/// rehome. Activation separately checks actual external storage and matcher
/// construction. This is a phase-composed admission ceiling, not an exact
/// process-RSS measurement.
pub const MAX_PREPARATION_BYTES_PER_SNAPSHOT: usize = 128 * 1024 * 1024;
/// Maximum container nesting accepted by the bounded JSON string-leaf walker.
pub const MAX_JSON_DEPTH: usize = 4_096;
/// Maximum JSON values plus object keys accepted by the bounded JSON walker.
pub const MAX_JSON_NODES: usize = 1 << 30;

/// The semantic class of a complete redaction payload.
///
/// Every profile is compiled for exactly one [`ProfileRepresentation`], and
/// that representation fixes the payload class: [`Self::Text`] for JSON and
/// text representations, [`Self::Binary`] for every other representation.
/// Nothing is classified automatically at redaction time; a text payload that
/// is not valid UTF-8 is a typed failure, never a silent binary pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PayloadClass {
    /// Valid UTF-8 text; Text or Both literal rules and expression rules apply.
    Text,
    /// Arbitrary bytes; only Binary or Both literal rules apply.
    Binary,
}

/// The representation class of one complete logical unit.
///
/// A compiled native-redaction plan is keyed by this class. A class with no
/// mapped profile receives no native pass, and that absence is visible in the
/// plan; a profile compiled for one class can never run on another.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum RepresentationClass {
    /// A complete UTF-8 JSON text; rules apply only inside string values.
    Json,
    /// Complete UTF-8 text; rules apply to the whole payload.
    Text,
    /// A complete protobuf logical message; only fixed-length byte literals.
    Protobuf,
    /// A complete binary WebSocket message; only fixed-length byte literals.
    BinaryWebSocket,
    /// Explicitly opaque bytes whose contract may declare length changes safe.
    OpaqueBinary,
}

impl RepresentationClass {
    /// Every representation class in stable plan order.
    pub const ALL: [Self; 5] = [
        Self::Json,
        Self::Text,
        Self::Protobuf,
        Self::BinaryWebSocket,
        Self::OpaqueBinary,
    ];

    /// Returns the stable plan ordinal of this class.
    #[must_use]
    pub const fn ordinal(self) -> usize {
        match self {
            Self::Json => 0,
            Self::Text => 1,
            Self::Protobuf => 2,
            Self::BinaryWebSocket => 3,
            Self::OpaqueBinary => 4,
        }
    }

    /// Returns the payload class whose rules run for this representation.
    #[must_use]
    pub const fn payload_class(self) -> PayloadClass {
        match self {
            Self::Json | Self::Text => PayloadClass::Text,
            Self::Protobuf | Self::BinaryWebSocket | Self::OpaqueBinary => PayloadClass::Binary,
        }
    }
}

impl fmt::Display for RepresentationClass {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Json => "json",
            Self::Text => "text",
            Self::Protobuf => "protobuf",
            Self::BinaryWebSocket => "binary_websocket",
            Self::OpaqueBinary => "opaque_binary",
        })
    }
}

/// Checked bounds for the JSON string-leaf walker of one profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JsonBounds {
    max_depth: usize,
    max_nodes: usize,
}

impl JsonBounds {
    /// Checks and constructs walker bounds.
    ///
    /// # Errors
    ///
    /// Returns [`PrepareErrorKind::InvalidLimit`] when a bound is zero or
    /// exceeds [`MAX_JSON_DEPTH`] or [`MAX_JSON_NODES`].
    pub const fn new(max_depth: usize, max_nodes: usize) -> Result<Self, PrepareErrorKind> {
        if max_depth == 0
            || max_depth > MAX_JSON_DEPTH
            || max_nodes == 0
            || max_nodes > MAX_JSON_NODES
        {
            return Err(PrepareErrorKind::InvalidLimit);
        }
        Ok(Self {
            max_depth,
            max_nodes,
        })
    }
    /// Returns the maximum accepted container nesting.
    #[must_use]
    pub const fn max_depth(self) -> usize {
        self.max_depth
    }
    /// Returns the maximum accepted number of values plus object keys.
    #[must_use]
    pub const fn max_nodes(self) -> usize {
        self.max_nodes
    }
}

/// The representation contract one profile is compiled against.
///
/// The contract selects which rules may apply, which compile-time safety
/// checks run, and how the compiled profile is applied:
///
/// - [`Self::Json`]: Text and Both rules, including expressions and external
///   literals, applied by the bounded string-leaf walker to decoded string
///   values only.
/// - [`Self::Text`]: the same rules applied to the whole UTF-8 payload.
/// - [`Self::Protobuf`] and [`Self::BinaryWebSocket`]: Binary and Both
///   authored literals whose length equals the replacement length, applied
///   as in-place fixed-length substitution. Expressions, external literals,
///   and any length-changing literal are compile-rejected.
/// - [`Self::OpaqueBinary`]: Binary and Both literal rules. Length-changing
///   literals and external literals are accepted only when the contract
///   declares `length_changes_safe`; otherwise the fixed-length rules apply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileRepresentation {
    /// Complete UTF-8 JSON walked under explicit bounds.
    Json(JsonBounds),
    /// Complete UTF-8 text.
    Text,
    /// Complete protobuf logical message.
    Protobuf,
    /// Complete binary WebSocket message.
    BinaryWebSocket,
    /// Explicitly opaque bytes.
    OpaqueBinary {
        /// Whether the product contract declares whole-byte length changes safe.
        length_changes_safe: bool,
    },
}

impl ProfileRepresentation {
    /// Returns the representation class this contract compiles for.
    #[must_use]
    pub const fn class(self) -> RepresentationClass {
        match self {
            Self::Json(_) => RepresentationClass::Json,
            Self::Text => RepresentationClass::Text,
            Self::Protobuf => RepresentationClass::Protobuf,
            Self::BinaryWebSocket => RepresentationClass::BinaryWebSocket,
            Self::OpaqueBinary { .. } => RepresentationClass::OpaqueBinary,
        }
    }
    /// Returns the payload class whose rules run under this contract.
    #[must_use]
    pub const fn payload_class(self) -> PayloadClass {
        self.class().payload_class()
    }
    /// Reports whether every accepted rule must preserve payload length.
    #[must_use]
    pub const fn requires_fixed_length(self) -> bool {
        match self {
            Self::Json(_) | Self::Text => false,
            Self::Protobuf | Self::BinaryWebSocket => true,
            Self::OpaqueBinary {
                length_changes_safe,
            } => !length_changes_safe,
        }
    }
}

/// A closed reason the JSON walker rejected a payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsonFault {
    /// The payload is not a single complete RFC 8259 JSON text.
    Syntax,
    /// A string contained invalid UTF-8.
    InvalidUtf8,
    /// A `\u` escape encoded an unpaired surrogate.
    LoneSurrogate,
    /// Container nesting exceeded the profile depth bound.
    DepthExceeded,
    /// Values plus keys exceeded the profile node bound.
    NodeCountExceeded,
}

impl fmt::Display for JsonFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Syntax => "invalid JSON syntax",
            Self::InvalidUtf8 => "invalid UTF-8 in JSON string",
            Self::LoneSurrogate => "unpaired surrogate escape in JSON string",
            Self::DepthExceeded => "JSON nesting depth exceeded",
            Self::NodeCountExceeded => "JSON node count exceeded",
        })
    }
}

/// The bounded protocol payload being checked or transformed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PayloadKind {
    /// An encoded HTTP request body before content decoding.
    EncodedHttpBody,
    /// A complete identity-coded HTTP request body.
    DecodedHttpBody,
    /// One encoded WebSocket frame.
    WebSocketFrame,
    /// One complete decoded WebSocket message.
    WebSocketMessage,
}

/// Payload classes selected by one authored rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RulePayloads {
    /// Apply only to text payloads.
    ///
    /// An automatically classified HTTP body containing any invalid UTF-8 byte
    /// is Binary, so this rule does not apply to that body. Use [`Self::Both`]
    /// for literals that must also protect arbitrary bytes.
    Text,
    /// Apply only to binary payloads.
    Binary,
    /// Apply to both text and binary payloads.
    Both,
}

/// Handling for syntactically valid WebSocket extension offers that the
/// protected relay cannot process safely.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnsupportedWebSocketExtensions {
    /// Reject the protected upgrade before forwarding it upstream.
    Deny,
    /// Remove all extension offers before forwarding the protected upgrade.
    Strip,
}

impl RulePayloads {
    pub(crate) const fn applies_to(self, class: PayloadClass) -> bool {
        matches!(
            (self, class),
            (Self::Text, PayloadClass::Text)
                | (Self::Binary, PayloadClass::Binary)
                | (Self::Both, _)
        )
    }
}

/// Checked protocol and matcher limits for one redaction profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RedactionLimits {
    max_body_bytes: usize,
    max_decoded_body_bytes: usize,
    max_frame_bytes: usize,
    max_message_bytes: usize,
    allow_permessage_deflate: bool,
    unsupported_websocket_extensions: UnsupportedWebSocketExtensions,
    max_external_literal_sources: usize,
    max_external_literal_bytes: usize,
    max_external_literal_total_bytes: usize,
}

/// Exact generation-resident and per-operation matcher accounting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RedactionMetrics {
    matcher_scratch_bytes: usize,
    compiled_matcher_resident_bytes: usize,
    selects_original_matches: bool,
}

/// Checked authored-state and worst-case scratch accounting before source activation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RedactionProjection {
    matcher_scratch_bytes: usize,
    matcher_resident_bytes: usize,
    selects_original_matches: bool,
}

impl RedactionProjection {
    pub(crate) const fn new(
        matcher_scratch_bytes: usize,
        matcher_resident_bytes: usize,
        selects_original_matches: bool,
    ) -> Self {
        Self {
            matcher_scratch_bytes,
            matcher_resident_bytes,
            selects_original_matches,
        }
    }
    /// Returns caller scratch projected with each external slot at its maximum size.
    #[must_use]
    pub const fn matcher_scratch_bytes(self) -> usize {
        self.matcher_scratch_bytes
    }
    /// Returns prepared authored matcher state projected without shared prefixes.
    #[must_use]
    pub const fn matcher_resident_bytes(self) -> usize {
        self.matcher_resident_bytes
    }
    /// Returns caller-owned selection bytes for an input of `input_bytes`.
    ///
    /// Profiles with expressions retain one byte per original input byte while
    /// choosing non-overlapping matches. Literal-only profiles need no such
    /// allocation.
    #[must_use]
    pub const fn match_selection_bytes(self, input_bytes: usize) -> usize {
        if self.selects_original_matches {
            input_bytes
        } else {
            0
        }
    }
}

impl RedactionMetrics {
    pub(crate) const fn new(
        matcher_scratch_bytes: usize,
        compiled_matcher_resident_bytes: usize,
        selects_original_matches: bool,
    ) -> Self {
        Self {
            matcher_scratch_bytes,
            compiled_matcher_resident_bytes,
            selects_original_matches,
        }
    }
    /// Returns exact caller-charged literal interval scratch.
    #[must_use]
    pub const fn matcher_scratch_bytes(self) -> usize {
        self.matcher_scratch_bytes
    }
    /// Returns exact retained literal and expression matcher state.
    #[must_use]
    pub const fn compiled_matcher_resident_bytes(self) -> usize {
        self.compiled_matcher_resident_bytes
    }
    /// Returns exact caller-owned selection bytes for an input of `input_bytes`.
    ///
    /// Profiles with expressions retain one byte per original input byte while
    /// choosing non-overlapping matches. Literal-only profiles need no such
    /// allocation.
    #[must_use]
    pub const fn match_selection_bytes(self, input_bytes: usize) -> usize {
        if self.selects_original_matches {
            input_bytes
        } else {
            0
        }
    }
}

impl RedactionLimits {
    /// Checks and constructs profile limits.
    ///
    /// # Errors
    ///
    /// Returns [`PrepareErrorKind::InvalidLimit`] when a limit is zero, the
    /// decoded/message ordering is inconsistent, or a limit exceeds the
    /// neutral hard ceiling.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        max_body_bytes: usize,
        max_decoded_body_bytes: usize,
        max_frame_bytes: usize,
        max_message_bytes: usize,
        allow_permessage_deflate: bool,
        max_external_literal_sources: usize,
        max_external_literal_bytes: usize,
        max_external_literal_total_bytes: usize,
    ) -> Result<Self, PrepareErrorKind> {
        const MAX_BODY: usize = 1024 * 1024 * 1024;
        const MAX_FRAME: usize = 16 * 1024 * 1024;
        const MAX_MESSAGE: usize = 256 * 1024 * 1024;
        if max_body_bytes == 0
            || max_decoded_body_bytes < max_body_bytes
            || max_decoded_body_bytes > MAX_BODY
            || max_frame_bytes == 0
            || max_frame_bytes > MAX_FRAME
            || max_message_bytes < max_frame_bytes
            || max_message_bytes > MAX_MESSAGE
            || max_external_literal_sources == 0
            || max_external_literal_sources > MAX_EXTERNAL_SLOTS_PER_PROFILE
            || max_external_literal_bytes == 0
            || max_external_literal_bytes > MAX_EXTERNAL_LITERAL_BYTES
            || max_external_literal_total_bytes == 0
            || max_external_literal_total_bytes > MAX_EXTERNAL_LITERAL_BYTES_PER_PROFILE
        {
            return Err(PrepareErrorKind::InvalidLimit);
        }
        Ok(Self {
            max_body_bytes,
            max_decoded_body_bytes,
            max_frame_bytes,
            max_message_bytes,
            allow_permessage_deflate,
            unsupported_websocket_extensions: UnsupportedWebSocketExtensions::Deny,
            max_external_literal_sources,
            max_external_literal_bytes,
            max_external_literal_total_bytes,
        })
    }

    /// Returns the encoded HTTP body limit.
    #[must_use]
    pub const fn max_body_bytes(self) -> usize {
        self.max_body_bytes
    }
    /// Returns the decoded HTTP body limit.
    #[must_use]
    pub const fn max_decoded_body_bytes(self) -> usize {
        self.max_decoded_body_bytes
    }
    /// Returns the encoded WebSocket frame limit.
    #[must_use]
    pub const fn max_frame_bytes(self) -> usize {
        self.max_frame_bytes
    }
    /// Returns the decoded WebSocket message limit.
    #[must_use]
    pub const fn max_message_bytes(self) -> usize {
        self.max_message_bytes
    }
    /// Reports whether negotiated per-message deflate is supported.
    #[must_use]
    pub const fn allow_permessage_deflate(self) -> bool {
        self.allow_permessage_deflate
    }
    /// Returns how unsupported WebSocket extension offers are handled.
    #[must_use]
    pub const fn unsupported_websocket_extensions(self) -> UnsupportedWebSocketExtensions {
        self.unsupported_websocket_extensions
    }
    /// Selects how unsupported WebSocket extension offers are handled.
    #[must_use]
    pub const fn with_unsupported_websocket_extensions(
        mut self,
        policy: UnsupportedWebSocketExtensions,
    ) -> Self {
        self.unsupported_websocket_extensions = policy;
        self
    }
    /// Returns the authored per-profile external slot limit.
    #[must_use]
    pub const fn max_external_literal_sources(self) -> usize {
        self.max_external_literal_sources
    }
    /// Returns the maximum bytes in one external literal.
    #[must_use]
    pub const fn max_external_literal_bytes(self) -> usize {
        self.max_external_literal_bytes
    }
    /// Returns the aggregate external-literal byte limit.
    #[must_use]
    pub const fn max_external_literal_total_bytes(self) -> usize {
        self.max_external_literal_total_bytes
    }
}

/// An anonymous unforgeable slot for one activation-time literal.
#[derive(Clone)]
pub struct ExternalLiteralSlot(Arc<()>);

impl ExternalLiteralSlot {
    /// Creates a fresh slot. Clone the returned value to retain the product
    /// source mapping while moving the other clone into a rule specification.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(()))
    }

    pub(crate) fn same_slot(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Default for ExternalLiteralSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ExternalLiteralSlot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ExternalLiteralSlot { .. }")
    }
}

/// A non-cloneable, exactly sized, zeroizing activation-time literal.
pub struct SecretLiteral(Zeroizing<Box<[u8]>>);

impl SecretLiteral {
    /// Checks and rehomes one literal into exact zeroizing storage.
    ///
    /// # Errors
    ///
    /// Returns [`SecretLiteralError`] for an empty, oversized, non-UTF-8, or
    /// unallocatable value. The source allocation is zeroized on every exit.
    pub fn new(value: Vec<u8>) -> Result<Self, SecretLiteralError> {
        let source = Zeroizing::new(value);
        if source.is_empty() {
            return Err(SecretLiteralError::Empty);
        }
        if source.len() > MAX_EXTERNAL_LITERAL_BYTES {
            return Err(SecretLiteralError::TooLarge);
        }
        if std::str::from_utf8(&source).is_err() {
            return Err(SecretLiteralError::InvalidText);
        }
        let mut exact = Zeroizing::new(Vec::new());
        exact
            .try_reserve_exact(source.len())
            .map_err(|_| SecretLiteralError::AllocationFailed)?;
        exact.extend_from_slice(&source);
        if exact.capacity() != exact.len() {
            return Err(SecretLiteralError::AllocationFailed);
        }
        Ok(Self(Zeroizing::new(
            std::mem::take(&mut *exact).into_boxed_slice(),
        )))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[cfg(test)]
    pub(crate) fn zeroize_for_test(&mut self) -> bool {
        use zeroize::Zeroize as _;
        self.0.zeroize();
        self.0.iter().all(|byte| *byte == 0)
    }
}

/// A sanitized secret-literal construction failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SecretLiteralError {
    /// The literal contained no bytes.
    #[error("external redaction literal is empty")]
    Empty,
    /// The literal was not valid UTF-8.
    #[error("external redaction literal is not valid UTF-8")]
    InvalidText,
    /// The literal exceeded the neutral per-source hard ceiling.
    #[error("external redaction literal exceeds the hard byte limit")]
    TooLarge,
    /// Exact secret storage could not be allocated.
    #[error("external redaction literal allocation failed")]
    AllocationFailed,
}

/// One activation-time slot binding.
pub struct ExternalLiteralBinding {
    pub(crate) slot: ExternalLiteralSlot,
    pub(crate) literal: SecretLiteral,
}

impl ExternalLiteralBinding {
    /// Binds an opaque slot to one secret literal.
    #[must_use]
    pub fn new(slot: ExternalLiteralSlot, literal: SecretLiteral) -> Self {
        Self { slot, literal }
    }
}

/// A neutral rule specification prepared independently of product config.
pub struct RedactionRuleSpec {
    pub(crate) literals: Vec<Vec<u8>>,
    pub(crate) external_slots: Vec<ExternalLiteralSlot>,
    pub(crate) expressions: Vec<String>,
    pub(crate) payloads: RulePayloads,
}

impl RedactionRuleSpec {
    /// Creates one rule specification. Structural and expression checks occur
    /// when the containing snapshot is prepared.
    #[must_use]
    pub fn new(
        literals: Vec<Vec<u8>>,
        external_slots: Vec<ExternalLiteralSlot>,
        expressions: Vec<String>,
        payloads: RulePayloads,
    ) -> Self {
        Self {
            literals,
            external_slots,
            expressions,
            payloads,
        }
    }
}

/// A neutral profile specification compiled for one representation contract.
pub struct RedactionProfileSpec {
    pub(crate) id: StableId,
    pub(crate) representation: ProfileRepresentation,
    pub(crate) replacement: Vec<u8>,
    pub(crate) limits: RedactionLimits,
    pub(crate) rules: Vec<RedactionRuleSpec>,
}

impl RedactionProfileSpec {
    /// Creates one profile specification.
    ///
    /// Rules whose payload selection does not include the representation's
    /// payload class are ignored by this profile. Every applicable rule must
    /// satisfy the representation's safety checks. All match intervals are
    /// selected from original content; `replacement` is inserted once and is
    /// never itself scanned during that operation.
    #[must_use]
    pub fn new(
        id: StableId,
        representation: ProfileRepresentation,
        replacement: Vec<u8>,
        limits: RedactionLimits,
        rules: Vec<RedactionRuleSpec>,
    ) -> Self {
        Self {
            id,
            representation,
            replacement,
            limits,
            rules,
        }
    }
}

/// A neutral snapshot specification.
pub struct RedactionSnapshotSpec(pub(crate) Vec<RedactionProfileSpec>);

impl RedactionSnapshotSpec {
    /// Creates a snapshot specification.
    #[must_use]
    pub fn new(profiles: Vec<RedactionProfileSpec>) -> Self {
        Self(profiles)
    }
}

/// A closed preparation-error category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrepareErrorKind {
    /// A collection was empty, duplicated, or exceeded its hard bound.
    InvalidCollection,
    /// A configured size or relationship was invalid.
    InvalidLimit,
    /// An authored literal was empty.
    InvalidLiteral,
    /// An expression was invalid or required unsupported matcher state.
    InvalidExpression,
    /// An applicable rule cannot be applied safely under the profile's
    /// representation contract: an expression or external literal in a
    /// binary representation, or a literal whose length differs from the
    /// replacement in a fixed-length representation.
    UnsafeForRepresentation,
    /// Matcher allocation failed.
    AllocationFailed,
    /// Preparation was cancelled.
    Cancelled,
}

impl fmt::Display for PrepareErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidCollection => "invalid redaction collection",
            Self::InvalidLimit => "invalid redaction limit",
            Self::InvalidLiteral => "invalid redaction literal",
            Self::InvalidExpression => "invalid bounded redaction expression",
            Self::UnsafeForRepresentation => {
                "redaction rule is unsafe for the profile representation"
            }
            Self::AllocationFailed => "redaction preparation allocation failed",
            Self::Cancelled => "redaction preparation cancelled",
        })
    }
}

/// A sanitized preparation failure with only neutral ordinals.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("redaction preparation failed at profile {profile}, rule {rule:?}, item {item:?}: {kind}")]
pub struct PrepareError {
    /// Zero-based profile ordinal.
    pub profile: usize,
    /// Optional zero-based rule ordinal.
    pub rule: Option<usize>,
    /// Optional zero-based literal or expression ordinal.
    pub item: Option<usize>,
    /// Closed failure category.
    pub kind: PrepareErrorKind,
}

/// A closed activation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ActivationError {
    /// Activation was cancelled.
    #[error("redaction activation was cancelled")]
    Cancelled,
    /// An expected external slot was missing.
    #[error("redaction activation is missing external slot {slot}")]
    MissingSlot {
        /// Zero-based prepared slot ordinal.
        slot: usize,
    },
    /// A slot was supplied more than once or was not prepared by this snapshot.
    #[error("redaction activation contains an invalid external slot")]
    InvalidSlot,
    /// One profile exceeded its external-literal aggregate limit.
    #[error("redaction profile {profile} exceeds its external literal limit")]
    ExternalLiteralLimit {
        /// Zero-based profile ordinal.
        profile: usize,
    },
    /// Matcher state exceeded its hard resident or scratch ceiling.
    #[error("redaction profile {profile} exceeds its matcher limit")]
    MatcherLimit {
        /// Zero-based profile ordinal.
        profile: usize,
    },
    /// Exact matcher state could not be allocated.
    #[error("redaction matcher allocation failed")]
    AllocationFailed,
    /// The supplied reference version was zero.
    #[error("redaction snapshot version is invalid")]
    InvalidVersion,
}

/// A sanitized caller-owned buffer failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BufferFailure {
    /// The body belongs to another allocation authority.
    #[error("redaction body belongs to another buffer context")]
    ForeignBody,
    /// The caller-owned capacity ceiling was exhausted.
    #[error("redaction buffer capacity exhausted")]
    CapacityExhausted,
    /// The request-local retained-payload budget is exhausted.
    #[error("redaction request payload budget exhausted")]
    RequestCapacityExceeded,
    /// The process-wide retained-payload budget is exhausted.
    #[error("redaction global payload budget exhausted")]
    GlobalCapacityExceeded,
    /// The quota subject's retained-payload budget is exhausted.
    #[error("redaction quota subject payload budget exhausted")]
    QuotaSubjectCapacityExceeded,
    /// Exact allocation failed.
    #[error("redaction buffer allocation failed")]
    AllocationFailed,
    /// An exact output reservation was not satisfied.
    #[error("redaction output reservation was not satisfied")]
    ReservationMismatch,
}

/// A segmented caller-owned body.
pub trait RedactionBody {
    /// Fallible sequential traversal over borrowed body segments.
    type Segments<'a>: Iterator<Item = Result<&'a [u8], BufferFailure>>
    where
        Self: 'a;

    /// Returns the complete logical byte length.
    fn len(&self) -> usize;
    /// Reports whether the body contains no bytes.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Returns an independent traversal of ordered non-overlapping segments.
    ///
    /// The yielded slices must remain stable for the body borrow and concatenate
    /// to exactly [`Self::len`] bytes. Advancing the iterator must take amortized
    /// constant time. Each iterator is independent of every other traversal.
    fn segments(&self) -> Self::Segments<'_>;
}

/// Caller-owned exact contiguous zeroizing bytes.
pub trait RedactionExactBytes {
    /// Returns initialized bytes.
    fn as_bytes(&self) -> &[u8];
    /// Returns initialized writable bytes.
    fn as_mut_bytes(&mut self) -> &mut [u8];
}

/// A caller-owned exact output reservation.
pub trait RedactionOutput {
    /// Completed body type.
    type Body: RedactionBody;
    /// Extends the reservation without reallocating.
    ///
    /// # Errors
    ///
    /// Returns a sanitized failure if the reservation cannot accept the bytes.
    fn try_extend(&mut self, bytes: &[u8]) -> Result<(), BufferFailure>;
    /// Finishes the exact reservation.
    ///
    /// # Errors
    ///
    /// Returns [`BufferFailure::ReservationMismatch`] unless its declared
    /// length was filled exactly.
    fn finish(self) -> Result<Self::Body, BufferFailure>;
}

/// Caller-owned, already allocated matcher interval workspace.
///
/// Implementations retain the allocation authority for the complete redaction
/// call. The engine never allocates matcher scratch after this workspace has
/// been acquired. Every slot returned by [`Self::interval_capacity`] must be
/// initialized and remain readable and writable until the charge is dropped.
/// The engine overwrites every interval it initialized with `(0, 0)` before
/// releasing the charge, including when matching or output callbacks fail.
pub trait RedactionMatcherScratch {
    /// Returns the number of intervals the workspace can retain.
    fn interval_capacity(&self) -> usize;
    /// Reads one initialized interval slot.
    fn interval(&self, index: usize) -> (usize, usize);
    /// Replaces one initialized interval slot.
    fn set_interval(&mut self, index: usize, start: usize, end: usize);
}

/// Product-supplied allocation and authority context for one redaction call.
pub trait RedactionBufferContext {
    /// Segmented input and completed output body.
    type Body: RedactionBody;
    /// Exact output reservation.
    type Output: RedactionOutput<Body = Self::Body>;
    /// Exact contiguous temporary bytes.
    type ExactBytes: RedactionExactBytes;
    /// Preallocated matcher scratch retained for the redaction call.
    type ScratchCharge: RedactionMatcherScratch;
    /// Validates that a body belongs to this context.
    ///
    /// # Errors
    ///
    /// Returns [`BufferFailure::ForeignBody`] for another authority.
    fn validate_body(&self, body: &Self::Body) -> Result<(), BufferFailure>;
    /// Reserves an exact output body before copying.
    ///
    /// # Errors
    ///
    /// Returns a closed capacity or allocation failure.
    fn reserve_output(&self, len: usize) -> Result<Self::Output, BufferFailure>;
    /// Allocates exact contiguous zeroizing temporary bytes.
    ///
    /// # Errors
    ///
    /// Returns a closed capacity or allocation failure.
    fn allocate_exact_bytes(&self, len: usize) -> Result<Self::ExactBytes, BufferFailure>;
    /// Acquires exact, already allocated matcher scratch.
    ///
    /// # Errors
    ///
    /// Returns [`BufferFailure::CapacityExhausted`] when the caller-owned
    /// resource pool cannot accept the exact charge.
    fn charge_scratch(&self, bytes: usize) -> Result<Self::ScratchCharge, BufferFailure>;
}

/// One completed redaction operation.
///
/// Its [`fmt::Debug`] representation deliberately omits the transformed body
/// because the body can still contain sensitive caller-owned bytes.
pub struct RedactionOutcome<B> {
    body: B,
    replacements: usize,
    class: PayloadClass,
}

impl<B> RedactionOutcome<B> {
    pub(crate) const fn new(body: B, replacements: usize, class: PayloadClass) -> Self {
        Self {
            body,
            replacements,
            class,
        }
    }
    /// Returns the transformed caller-owned body.
    #[must_use]
    pub fn into_body(self) -> B {
        self.body
    }
    /// Returns the number of merged literal and expression replacements.
    #[must_use]
    pub const fn replacements(&self) -> usize {
        self.replacements
    }
    /// Returns the payload class fixed by the profile representation.
    #[must_use]
    pub const fn class(&self) -> PayloadClass {
        self.class
    }
}

impl<B> fmt::Debug for RedactionOutcome<B> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedactionOutcome")
            .field("replacements", &self.replacements)
            .field("class", &self.class)
            .finish_non_exhaustive()
    }
}

/// A sanitized runtime transformation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RedactionError {
    /// The payload exceeded its applicable profile limit.
    #[error("redaction {payload:?} exceeds its {limit}-byte limit")]
    PayloadTooLarge {
        /// Payload kind being checked.
        payload: PayloadKind,
        /// Applicable limit.
        limit: usize,
    },
    /// A text payload was not valid UTF-8.
    #[error("redaction text payload is not valid UTF-8")]
    InvalidText,
    /// A JSON payload was rejected by the bounded walker.
    #[error("redaction JSON payload was rejected: {fault}")]
    MalformedJson {
        /// Closed rejection reason.
        fault: JsonFault,
    },
    /// The payload's wire class does not match the profile representation.
    #[error("redaction payload does not match the profile representation")]
    RepresentationMismatch,
    /// Replacement-size arithmetic overflowed.
    #[error("redaction replacement size exceeds its payload limit")]
    OutputTooLarge,
    /// Caller-owned storage failed.
    #[error(transparent)]
    Buffer(#[from] BufferFailure),
    /// Safe matcher scratch allocation failed after its caller charge.
    #[error("redaction matcher scratch allocation failed")]
    ScratchAllocationFailed,
}

/// A sanitized profile-reference binding failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ReferenceError {
    /// The reference belongs to another snapshot identity.
    #[error("redaction reference belongs to another snapshot")]
    ForeignSnapshot,
    /// The reference version differs from the activated snapshot version.
    #[error("redaction reference version does not match the snapshot")]
    VersionMismatch,
    /// The stable profile identifier is not present.
    #[error("redaction reference does not name an activated profile")]
    MissingProfile,
}
