//! Versioned conformance data for product-neutral HTTP access contracts.
//!
//! The committed corpus describes inputs and expected results. Raw HTTP/1 and
//! HTTP/2 fixtures deliberately do not parse wire data; transport adapters use
//! the ordered evidence to prove their own parsing and translation behavior.

use std::collections::HashSet;
use std::error::Error;
use std::fmt;
use std::net::IpAddr;

use serde::de::{self, DeserializeOwned};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The fixture schema revision accepted by this crate.
pub const CONTRACT_VERSION: u16 = 7;

const MAX_FIXTURE_DOCUMENT_BYTES: usize = 2 * 1024 * 1024;
const MAX_FIXTURE_CASES: usize = 1024;
const MAX_CASE_ID_BYTES: usize = 128;
const MAX_FIXTURE_FIELDS: usize = 1024;
const MAX_FIXTURE_MUTATIONS: usize = 1024;
const MAX_FIXTURE_VALUE_BYTES: usize = 64 * 1024;
const MAX_FIXTURE_CANONICAL_BYTES: usize = 256 * 1024;

/// A strict, versioned suite of conformance cases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FixtureSuite<C> {
    /// The fixture schema revision. Loaders require [`CONTRACT_VERSION`].
    contract_version: u16,
    /// Ordered cases with stable identifiers.
    cases: Vec<C>,
}

impl<C> FixtureSuite<C> {
    /// Returns the validated fixture contract revision.
    #[must_use]
    pub const fn contract_version(&self) -> u16 {
        self.contract_version
    }

    /// Returns the validated ordered cases.
    #[must_use]
    pub fn cases(&self) -> &[C] {
        &self.cases
    }

    /// Consumes the suite and returns its validated ordered cases.
    #[must_use]
    pub fn into_cases(self) -> Vec<C> {
        self.cases
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureDocument<C> {
    contract_version: u16,
    cases: Vec<C>,
}

#[derive(Deserialize)]
struct FixtureContractVersion {
    contract_version: u16,
}

/// An error returned while loading embedded conformance data.
#[derive(Debug)]
pub enum FixtureError {
    /// The JSON document does not match its strict fixture DTO.
    Json(serde_json::Error),
    /// The document uses an unsupported fixture schema revision.
    ContractVersion {
        /// The only revision accepted by this crate.
        expected: u16,
        /// The revision found in the document.
        actual: u16,
    },
    /// A case identifier is empty or appears more than once in a suite.
    CaseId {
        /// The invalid or repeated identifier.
        id: String,
    },
    /// The document or a collection exceeded its fixture bound.
    ResourceLimit {
        /// The bounded fixture field.
        field: &'static str,
    },
    /// One case contains structurally invalid checked fixture data.
    CaseData {
        /// The stable case identifier.
        id: String,
        /// The invalid fixture field.
        field: &'static str,
    },
}

impl fmt::Display for FixtureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "invalid conformance JSON: {error}"),
            Self::ContractVersion { expected, actual } => write!(
                formatter,
                "unsupported conformance contract version {actual}; expected {expected}"
            ),
            Self::CaseId { id } => write!(formatter, "invalid or duplicate case id {id:?}"),
            Self::ResourceLimit { field } => {
                write!(formatter, "conformance fixture exceeds the {field} bound")
            }
            Self::CaseData { id, field } => {
                write!(formatter, "invalid {field} in conformance case {id:?}")
            }
        }
    }
}

impl Error for FixtureError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            Self::ContractVersion { .. }
            | Self::CaseId { .. }
            | Self::ResourceLimit { .. }
            | Self::CaseData { .. } => None,
        }
    }
}

impl From<serde_json::Error> for FixtureError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

/// Bytes authored as an even-length uppercase hexadecimal JSON string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpperHex {
    encoded: String,
    bytes: Vec<u8>,
}

/// A fixed SHA-256 digest authored as 64 lower-case hexadecimal characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LowerHexDigest(String);

impl LowerHexDigest {
    /// Returns the canonical lower-case wire spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn to_bytes(&self) -> [u8; 32] {
        let mut bytes = [0; 32];
        for (index, pair) in self.0.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            bytes[index] = (lower_hex_nibble(pair[0]) << 4) | lower_hex_nibble(pair[1]);
        }
        bytes
    }
}

fn lower_hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => unreachable!("lower-case digest was validated before decoding"),
    }
}

impl Serialize for LowerHexDigest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for LowerHexDigest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        if encoded.len() != 64
            || !encoded
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(de::Error::custom(
                "digest must contain exactly 64 lower-case hexadecimal characters",
            ));
        }
        Ok(Self(encoded))
    }
}

impl UpperHex {
    /// Returns the decoded bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the canonical uppercase hexadecimal representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.encoded
    }
}

impl Serialize for UpperHex {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.encoded)
    }
}

impl<'de> Deserialize<'de> for UpperHex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        if encoded.len() % 2 != 0
            || !encoded
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
        {
            return Err(de::Error::custom(
                "hex value must contain uppercase hexadecimal byte pairs",
            ));
        }

        let bytes = encoded
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]))
            .collect();
        Ok(Self { encoded, bytes })
    }
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'A'..=b'F' => byte - b'A' + 10,
        _ => unreachable!("uppercase hex was validated before decoding"),
    }
}

/// An expected canonical URL value.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalUrlValue {
    /// The complete canonical absolute URL.
    pub url: String,
    /// The lowercase HTTP scheme.
    pub scheme: String,
    /// The canonical authority, with a non-default port when authored.
    pub authority: String,
    /// The canonical host without IPv6 brackets.
    pub host: String,
    /// The host representation suitable for authority rendering.
    pub host_for_authority: String,
    /// The effective port.
    pub port: u16,
    /// The canonical absolute path.
    pub path: String,
    /// The canonical query, excluding `?`, when one was present.
    pub query: Option<String>,
}

/// Stable URL and pattern rejection categories used by conformance fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UrlErrorCode {
    /// The input did not have a supported URL shape.
    Parse,
    /// The input scheme was not HTTP or HTTPS.
    Scheme,
    /// User information was present.
    UserInfo,
    /// A fragment was present.
    Fragment,
    /// The host was absent or invalid.
    Host,
    /// The port was absent, zero, or invalid.
    Port,
    /// A percent escape was malformed.
    PercentEscape,
    /// A raw or decoded component byte was forbidden.
    ComponentByte,
    /// A second decoding pass could change meaning.
    AmbiguousDoubleEncoding,
    /// A component-aware glob was invalid.
    Pattern,
}

/// A URL input form.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "form", rename_all = "snake_case", deny_unknown_fields)]
pub enum UrlInput {
    /// A complete absolute-form URL.
    Absolute {
        /// The authored URL.
        url: String,
    },
    /// Separately obtained scheme, authority, and origin-form target.
    Origin {
        /// The request scheme evidence.
        scheme: String,
        /// The request authority evidence.
        authority: String,
        /// The origin-form path and optional query.
        target: String,
    },
}

/// A canonical URL expectation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum UrlOutcome {
    /// Canonicalization succeeds with the exact expected value.
    Accepted {
        /// The expected canonical value.
        value: CanonicalUrlValue,
    },
    /// Canonicalization fails closed in the named category.
    Rejected {
        /// The stable error category, rather than display text.
        error: UrlErrorCode,
    },
}

/// One URL canonicalization conformance case.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UrlCase {
    /// The stable case identifier.
    pub id: String,
    /// The input form and authored components.
    pub input: UrlInput,
    /// The required result.
    pub expected: UrlOutcome,
}

/// The supported request ingress modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureIngressMode {
    /// An explicit cleartext proxy request.
    ExplicitHttp,
    /// A request received by a TLS-protected explicit proxy listener.
    ExplicitHttps,
    /// A transparent cleartext request.
    TransparentHttp,
    /// An inner request intercepted from a CONNECT tunnel.
    ConnectMitmInner,
    /// A transparently intercepted TLS request.
    TransparentHttps,
    /// A cleartext request addressed to an origin-facing listener.
    OriginHttp,
    /// A TLS-protected request addressed to an origin-facing listener.
    OriginHttps,
}

/// The request protocol supplying authority evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureHttpVersion {
    /// HTTP/1.0 framing and request-target rules.
    Http10,
    /// HTTP/1.1 framing and request-target rules.
    Http11,
    /// HTTP/2 pseudo-header rules.
    Http2,
}

/// Request method evidence relevant to authority reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureRequestMethod {
    /// The CONNECT method.
    Connect,
    /// Any method other than CONNECT.
    Other,
}

/// Stable authority-reconciliation rejection categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityErrorCode {
    /// The request target form does not belong to the ingress contract.
    RequestTargetForm,
    /// The request target scheme conflicts with the ingress contract.
    SchemeMismatch,
    /// Required authority evidence was absent.
    MissingAuthority,
    /// Authority evidence appeared more than once.
    DuplicateAuthority,
    /// Canonical authority evidence disagreed.
    AuthorityMismatch,
    /// An ordinary Host field was required and absent.
    MissingHost,
    /// An ordinary Host field appeared more than once.
    DuplicateHost,
    /// An authority field was syntactically invalid.
    InvalidAuthority,
    /// The request target could not be canonicalized.
    InvalidRequestTarget,
    /// TLS server-name evidence disagreed.
    TlsServerNameMismatch,
    /// Outer CONNECT and inner request evidence disagreed.
    OuterConnectMismatch,
    /// The intercepted destination port disagreed.
    DestinationPortMismatch,
    /// CONNECT was supplied to ordinary request reconciliation.
    ConnectMethod,
    /// Outer CONNECT used an unsupported protocol version.
    UnsupportedConnectVersion,
}

/// Evidence from the CONNECT request outside an intercepted inner request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OuterConnectEvidence {
    /// The outer request's protocol version.
    pub http_version: FixtureHttpVersion,
    /// The CONNECT authority-form target.
    pub target: String,
    /// Ordered Host field values, preserving duplicates.
    pub host_fields: Vec<String>,
}

/// Authority evidence obtained before canonical reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityEvidence {
    /// The request ingress mode.
    pub ingress_mode: FixtureIngressMode,
    /// The request protocol.
    pub http_version: FixtureHttpVersion,
    /// Whether the request method is CONNECT.
    pub method: FixtureRequestMethod,
    /// The HTTP/1 request target or HTTP/2 `:path` value.
    pub request_target: String,
    /// Ordered Host field values, preserving duplicates.
    pub host_fields: Vec<String>,
    /// Ordered HTTP/2 `:authority` values, preserving duplicates.
    pub authority_fields: Vec<String>,
    /// Ordered HTTP/2 `:scheme` values, preserving duplicates.
    pub scheme_fields: Vec<String>,
    /// TLS server-name evidence, when TLS supplied it.
    pub tls_server_name: Option<String>,
    /// The listener or intercepted destination port, when known.
    pub destination_port: Option<u16>,
    /// Separate outer CONNECT evidence for an inner request.
    pub outer_connect: Option<OuterConnectEvidence>,
}

/// The canonical authority chosen after evidence reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciledAuthority {
    /// The canonical scheme.
    pub scheme: String,
    /// The canonical authority.
    pub authority: String,
    /// The canonical host without IPv6 brackets.
    pub host: String,
    /// The effective destination port.
    pub port: u16,
}

/// An authority-reconciliation expectation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthorityOutcome {
    /// Reconciliation succeeds.
    Accepted {
        /// The expected canonical authority facts.
        value: ReconciledAuthority,
    },
    /// Reconciliation fails closed.
    Rejected {
        /// The stable rejection category.
        error: AuthorityErrorCode,
    },
}

/// One authority-reconciliation conformance case.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityCase {
    /// The stable case identifier.
    pub id: String,
    /// The independent sources of authority evidence.
    pub input: AuthorityEvidence,
    /// The required reconciliation result.
    pub expected: AuthorityOutcome,
}

/// A URL-pattern matching input.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MatchInput {
    /// The authored canonical URL pattern.
    pub pattern: String,
    /// The absolute URL to canonicalize and match.
    pub url: String,
}

/// A URL-pattern matching expectation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum MatchOutcome {
    /// Pattern compilation and URL canonicalization succeed.
    Accepted {
        /// Whether the compiled pattern must match the canonical URL.
        matches: bool,
    },
    /// Pattern compilation or URL canonicalization fails closed.
    Rejected {
        /// The stable error category.
        error: UrlErrorCode,
    },
}

/// One canonical URL-pattern matching case.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MatchCase {
    /// The stable case identifier.
    pub id: String,
    /// The authored pattern and target URL.
    pub input: MatchInput,
    /// The required matching result.
    pub expected: MatchOutcome,
}

/// An accepted request summarized at an adapter or product boundary.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RawAccepted {
    /// The normalized request method bytes.
    pub method_hex: UpperHex,
    /// The normalized request target bytes.
    pub target_hex: UpperHex,
    /// Ordered fields with duplicates preserved.
    pub fields: Vec<RawField>,
    /// Ordered body bytes after framing, when the fixture supplies them.
    pub body_hex: UpperHex,
    /// Ordered trailer fields with duplicates preserved.
    pub trailers: Vec<RawField>,
}

/// One byte-exact ordered field at an adapter or product boundary.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RawField {
    /// The field name bytes.
    pub name_hex: UpperHex,
    /// The field value bytes.
    pub value_hex: UpperHex,
}

/// Stable framing rejection categories used by raw protocol fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FramingErrorCode {
    /// Body framing sources were combined ambiguously.
    AmbiguousBodyFraming,
    /// Content-Length values disagreed.
    ConflictingContentLength,
    /// Content-Length appeared more than once, even with equal values.
    DuplicateContentLength,
    /// Host was duplicated.
    DuplicateHost,
    /// Authority sources disagreed.
    AuthorityMismatch,
    /// Obsolete folded field syntax was used.
    ObsoleteLineFolding,
    /// An HTTP/1 Transfer-Encoding was unsupported or structurally ambiguous.
    UnsupportedTransferCoding,
    /// An HTTP/2 pseudo-header appeared more than once.
    DuplicatePseudoHeader,
    /// A required HTTP/2 pseudo-header was absent.
    MissingPseudoHeader,
    /// A pseudo-header followed an ordinary field.
    PseudoHeaderOrder,
    /// A pseudo-header appeared in trailers.
    PseudoHeaderInTrailers,
    /// A connection-specific field appeared in HTTP/2.
    ConnectionSpecificField,
    /// A Connection field nominated another HTTP/2 field.
    ConnectionNominatedField,
}

/// A raw-framing expectation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum RawOutcome {
    /// An adapter must expose exactly the ordered boundary evidence.
    Accepted {
        /// The expected normalized, byte-exact request evidence.
        value: RawAccepted,
    },
    /// A parser must reject the input before normalization.
    Rejected {
        /// The stable framing rejection category.
        error: FramingErrorCode,
    },
}

/// One HTTP/1 wire-byte conformance case.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RawH1Case {
    /// The stable case identifier.
    pub id: String,
    /// Product ingress context used for request-target and authority reconciliation.
    pub ingress_mode: FixtureIngressMode,
    /// Complete HTTP/1 request bytes.
    pub wire_hex: UpperHex,
    /// The required normalized product-boundary result.
    pub expected: RawOutcome,
}

/// One ordered HTTP/2 header field, including pseudo-fields.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct H2Field {
    /// The field name bytes.
    pub name_hex: UpperHex,
    /// The field value bytes.
    pub value_hex: UpperHex,
}

/// One decoded HTTP/2 header-block conformance case.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RawH2Case {
    /// The stable case identifier.
    pub id: String,
    /// Ordered decoded fields, preserving pseudo-fields and duplicates.
    pub fields: Vec<H2Field>,
    /// DATA payload bytes supplied after the header block.
    pub body_hex: UpperHex,
    /// Ordered trailer fields.
    pub trailers: Vec<H2Field>,
    /// The required adapter result.
    pub expected: RawOutcome,
}

/// An HTTP translation input represented as ordered normalized evidence.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TranslationInput {
    /// The source protocol.
    pub from: FixtureHttpVersion,
    /// The destination protocol.
    pub to: FixtureHttpVersion,
    /// The canonical request method.
    pub method: String,
    /// The canonical request target before destination-specific rendering.
    pub target: String,
    /// Ordered source fields, preserving duplicates.
    pub fields: Vec<RawField>,
    /// Ordered body bytes.
    pub body_hex: UpperHex,
    /// Ordered source trailers.
    pub trailers: Vec<RawField>,
}

/// The exact destination representation expected after translation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TranslationValue {
    /// The destination request target.
    pub target: String,
    /// Ordered destination fields.
    pub fields: Vec<RawField>,
    /// Ordered destination body bytes.
    pub body_hex: UpperHex,
    /// Ordered destination trailers.
    pub trailers: Vec<RawField>,
}

/// A protocol-translation expectation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum TranslationOutcome {
    /// Translation succeeds with the exact expected representation.
    Accepted {
        /// The expected destination representation.
        value: TranslationValue,
    },
    /// Translation fails closed.
    Rejected {
        /// The stable translation rejection category.
        error: TranslationErrorCode,
    },
}

/// Stable translation rejection categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TranslationErrorCode {
    /// A TE field was not valid for translation.
    InvalidTeField,
}

/// One protocol-translation conformance case.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TranslationCase {
    /// The stable case identifier.
    pub id: String,
    /// The source and destination representations.
    pub input: TranslationInput,
    /// The required translation result.
    pub expected: TranslationOutcome,
}

/// One ordered checked header field used by mutation and binding fixtures.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureHeaderField {
    /// Canonical lower-case header name.
    pub name: String,
    /// Exact field value bytes.
    pub value_hex: UpperHex,
}

/// A header-mutation operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureMutationOperation {
    /// Replace all values.
    Set,
    /// Append values.
    Append,
    /// Remove all values.
    Remove,
    /// Replace every byte-exact occurrence in every value.
    Replace,
}

/// A condition evaluated against the one original-presence snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureMutationCondition {
    /// Apply unconditionally.
    Always,
    /// Apply only when the field existed before the first mutation.
    IfPresent,
    /// Apply only when the field did not exist before the first mutation.
    IfAbsent,
}

/// One authored ordinary header mutation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureHeaderMutation {
    /// The mutation operation.
    pub operation: FixtureMutationOperation,
    /// The original-presence condition.
    pub condition: FixtureMutationCondition,
    /// Canonical lower-case destination name.
    pub name: String,
    /// Exact set/append values; empty for remove/replace.
    pub values_hex: Vec<UpperHex>,
    /// Exact nonempty replace search bytes.
    pub search_hex: Option<UpperHex>,
    /// Exact replace output bytes, including an allowed empty value.
    pub replacement_hex: Option<UpperHex>,
}

/// Expected mutation application result.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum HeaderMutationOutcome {
    /// Application succeeds with the exact canonical ordered field sequence.
    Accepted {
        /// Expected fields after every authored mutation.
        fields: Vec<FixtureHeaderField>,
    },
    /// Construction or application rejects the case transactionally.
    Rejected {
        /// Stable sanitized mutation error category.
        error: FixtureMutationError,
    },
}

/// Stable mutation rejection categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureMutationError {
    /// The authored operation has an invalid field combination.
    InvalidShape,
    /// The mutation targets a centrally forbidden field.
    ForbiddenHeader,
    /// A field or aggregate result exceeds its bound.
    LimitExceeded,
    /// Produced bytes are not a legal field value.
    InvalidValue,
}

/// One authored-order and original-presence mutation case.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderMutationCase {
    /// Stable case identifier.
    pub id: String,
    /// Canonical ordered fields before mutation.
    pub initial: Vec<FixtureHeaderField>,
    /// Mutations in exact authored order.
    pub mutations: Vec<FixtureHeaderMutation>,
    /// Required transactional result.
    pub expected: HeaderMutationOutcome,
}

/// A terminal or delegate ACL decision used by cursor scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixturePolicyDecision {
    /// Permit forwarding.
    Allow,
    /// Deny forwarding.
    Deny,
    /// Dispatch an opaque product action.
    Delegate,
}

/// One descriptive ordered rule in a cursor scenario.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureCursorRule {
    /// Stable rule identifier.
    pub rule_id: String,
    /// Zero-based rule ordinal.
    pub ordinal: u32,
    /// Effective rule decision.
    pub decision: FixturePolicyDecision,
}

/// The immutable policy snapshot relevant to a cursor scenario.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureCursorSnapshot {
    /// Descriptive identity label. Equal generation numbers do not imply equality.
    pub identity: String,
    /// Published nonzero policy generation.
    pub policy_generation: u64,
    /// Terminal snapshot default.
    pub default: FixturePolicyDecision,
    /// Ordered rules available after compilation.
    pub rules: Vec<FixtureCursorRule>,
}

/// A generation- and identity-bound resume cursor.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureRuleCursor {
    /// Snapshot identity captured by the cursor.
    pub snapshot_identity: String,
    /// Published generation captured by the cursor.
    pub policy_generation: u64,
    /// First rule ordinal eligible after pass.
    pub next_ordinal: u32,
}

/// Inputs supplied when consuming a cursor.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureCursorResume {
    /// Snapshot identity performing resume.
    pub snapshot_identity: String,
    /// Published generation performing resume.
    pub policy_generation: u64,
    /// Ordered matching ordinals in the resumed evaluation.
    pub matching_rule_ordinals: Vec<u32>,
}

/// Effective policy expected from a terminal cursor result.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureEffectivePolicy {
    /// The snapshot default was effective.
    Default,
    /// One ordered rule was effective.
    Rule {
        /// Stable rule identifier.
        rule_id: String,
        /// Zero-based ordinal.
        ordinal: u32,
    },
}

/// Stable fail-closed cursor rejection categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureCursorError {
    /// Cursor and selected snapshot identities differ.
    ForeignSnapshot,
    /// Cursor and selected published generations differ.
    GenerationMismatch,
    /// Cursor structure is inconsistent with the selected snapshot.
    InvalidCursor,
}

/// Required cursor resolution result.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum CursorScenarioOutcome {
    /// Resume reaches an allow or deny terminal.
    Terminal {
        /// Terminal decision; delegate is invalid here.
        decision: FixturePolicyDecision,
        /// Exact effective rule/default identity.
        effective_policy: FixtureEffectivePolicy,
    },
    /// Resume reaches another delegate rule.
    Delegate {
        /// Stable delegate rule identifier.
        rule_id: String,
        /// Zero-based delegate ordinal.
        ordinal: u32,
    },
    /// Resume fails closed before evaluating rules.
    Rejected {
        /// Stable cursor error category.
        error: FixtureCursorError,
    },
}

/// One adapter-neutral snapshot/cursor generation scenario.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CursorScenarioCase {
    /// Stable case identifier.
    pub id: String,
    /// Snapshot selected for resumed evaluation.
    pub snapshot: FixtureCursorSnapshot,
    /// Cursor returned by the prior delegate match.
    pub cursor: FixtureRuleCursor,
    /// Exact resume inputs.
    pub resume: FixtureCursorResume,
    /// Required result.
    pub expected: CursorScenarioOutcome,
}

/// A provider result consumed while resolving one delegated ACL rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureProviderDisposition {
    /// Commit the delegated rule's effects.
    Allow,
    /// Deny and discard the delegated rule's effects.
    Deny,
    /// Discard the delegated effects and continue with the next rule.
    Pass,
}

/// One provider step in an ACL evaluation scenario.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureProviderStep {
    /// Rule ordinal whose delegate result is being consumed.
    pub rule_ordinal: u32,
    /// Snapshot identity used to consume the delegated result.
    pub snapshot_identity: String,
    /// Request binding used to consume the delegated result.
    pub request_binding: String,
    /// Normalized provider result.
    pub disposition: FixtureProviderDisposition,
}

/// Sanitized provenance expected from an ACL decision.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureAclProvenance {
    /// Published policy generation.
    pub policy_generation: u64,
    /// Exact effective rule or default.
    pub effective_policy: FixtureEffectivePolicy,
    /// Stable neutral reason category.
    pub reason_category: FixtureReasonCategory,
    /// Stable category-specific reason code.
    pub reason_code: u16,
}

/// Fail-closed ACL scenario rejection category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureAclError {
    /// A delegated result was consumed by another snapshot.
    ForeignSnapshot,
    /// A delegated result was consumed with different request facts.
    InputBindingMismatch,
    /// Provider steps did not correspond to the current delegated rule.
    InvalidCursor,
}

/// Required final state of one complete ACL evaluation scenario.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum AclEvaluationOutcome {
    /// Evaluation reached an allow or deny terminal.
    Terminal {
        /// Terminal decision; delegate is invalid here.
        decision: FixturePolicyDecision,
        /// Rule whose effects are released, or none for deny/default allow.
        released_effect_rule_id: Option<String>,
        /// Exact sanitized terminal provenance.
        provenance: FixtureAclProvenance,
    },
    /// Evaluation remains suspended at a delegate rule.
    Delegate {
        /// Stable delegate rule identifier.
        rule_id: String,
        /// Zero-based delegate ordinal.
        ordinal: u32,
        /// Exact sanitized matched-rule provenance.
        provenance: FixtureAclProvenance,
    },
    /// Delegate consumption failed closed.
    Rejected {
        /// Stable sanitized rejection category.
        error: FixtureAclError,
    },
}

/// One complete ordered ACL evaluation, provider, and pass-resume scenario.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AclEvaluationCase {
    /// Stable case identifier.
    pub id: String,
    /// Immutable snapshot evaluated by the scenario.
    pub snapshot: FixtureCursorSnapshot,
    /// Exact request binding captured at initial admission.
    pub request_binding: String,
    /// Ordered rule ordinals whose predicates match the request.
    pub matching_rule_ordinals: Vec<u32>,
    /// Ordered consuming provider results, one per resolved delegate.
    pub provider_steps: Vec<FixtureProviderStep>,
    /// Required final outcome and provenance.
    pub expected: AclEvaluationOutcome,
}

/// Request body framing in a canonical binding fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureBodyFraming {
    /// No body framing.
    None,
    /// One accepted Content-Length.
    ContentLength {
        /// Declared length.
        length: u64,
    },
    /// HTTP/1.1 chunked framing.
    Chunked,
    /// HTTP/2 stream framing.
    Http2Stream,
}

/// Upgrade evidence in a canonical binding fixture.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureUpgrade {
    /// No requested protocol switch.
    None,
    /// WebSocket upgrade.
    Websocket,
    /// Exact checked opaque protocol.
    Other {
        /// Case-preserving `name[/version]` spelling.
        protocol: String,
    },
}

/// Request body byte representation used by canonical binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureBodyRepresentation {
    /// Preserve original content-coded bytes.
    PreservedContentCoded,
    /// Complete identity-coded bytes after mandatory transformation.
    CanonicalIdentity,
}

/// Complete/unobserved request body state used by canonical binding.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureBodyObservation {
    /// No body byte has been consumed.
    Unobserved,
    /// The supplied bytes are the complete replayable current representation.
    Complete {
        /// Exact complete body bytes, including an allowed empty value.
        body_hex: UpperHex,
    },
    /// A forbidden partial observation used only by negative fixtures.
    Partial {
        /// Bytes consumed before the complete body became unavailable.
        observed_hex: UpperHex,
    },
}

impl FixtureBodyObservation {
    fn complete_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Unobserved => None,
            Self::Complete { body_hex } => Some(body_hex.as_bytes()),
            Self::Partial { observed_hex } => Some(observed_hex.as_bytes()),
        }
    }
}

/// Policy-visible identity in a request-binding fixture.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureRequestIdentity {
    /// Identity is disabled.
    Disabled,
    /// The request was explicitly admitted anonymously.
    Anonymous,
    /// A resolver generation admitted one complete authenticated identity.
    Authenticated {
        /// Complete authority-qualified principal.
        principal: FixtureIdentityPrincipal,
        /// Sorted, duplicate-free authority-qualified group membership.
        groups: Vec<FixtureIdentityGroup>,
        /// Optional absolute identity expiry.
        valid_until: Option<FixtureIdentityExpiry>,
        /// Exact opaque resolver-generation bytes.
        resolver_generation: LowerHexDigest,
    },
    /// A dynamic resolver admitted one complete authenticated identity.
    ///
    /// The identity stamp stands where a resolver generation stands in
    /// [`Self::Authenticated`]; the two are never interchangeable.
    AuthenticatedDynamic {
        /// Complete authority-qualified principal.
        principal: FixtureIdentityPrincipal,
        /// Sorted, duplicate-free authority-qualified group membership.
        groups: Vec<FixtureIdentityGroup>,
        /// Optional absolute identity expiry.
        valid_until: Option<FixtureIdentityExpiry>,
        /// Exact opaque identity-stamp bytes.
        stamp: LowerHexDigest,
    },
}

/// Canonical principal kind in an authenticated request fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureIdentityPrincipalKind {
    /// A human user.
    User,
    /// A non-human application or workload account.
    ServiceAccount,
    /// A trusted system identity.
    System,
}

/// Complete authority-qualified principal in an authenticated request fixture.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureIdentityPrincipal {
    /// Identity authority.
    pub authority: String,
    /// Authority-local principal identifier.
    pub id: String,
    /// Exact principal kind.
    pub kind: FixtureIdentityPrincipalKind,
}

/// One authority-qualified group in an authenticated request fixture.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureIdentityGroup {
    /// Identity authority.
    pub authority: String,
    /// Authority-local group identifier.
    pub id: String,
}

/// Absolute expiry in an authenticated request fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureIdentityExpiry {
    /// Whole seconds since the Unix epoch.
    pub unix_seconds: u64,
    /// Fractional nanoseconds.
    pub nanoseconds: u32,
}

/// Complete checked input to a request-binding fixture.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureRequestBindingInput {
    /// Concrete ingress mode.
    pub ingress_mode: FixtureIngressMode,
    /// Ingress HTTP version.
    pub http_version: FixtureHttpVersion,
    /// Canonical upper-case method.
    pub method: String,
    /// Complete canonical absolute URL.
    pub url: String,
    /// Current canonical-name-ordered headers.
    pub headers: Vec<FixtureHeaderField>,
    /// Accepted body framing.
    pub body_framing: FixtureBodyFraming,
    /// Accepted upgrade evidence.
    pub upgrade: FixtureUpgrade,
    /// Canonical policy peer IP.
    pub peer_ip: String,
    /// Sorted duplicate-free value-omitted sensitive field names.
    pub sensitive_header_presence: Vec<String>,
    /// Current request revision.
    pub revision: u64,
    /// Current body representation.
    pub body_representation: FixtureBodyRepresentation,
    /// Current body observation state.
    pub body_observation: FixtureBodyObservation,
    /// Complete checked identity admitted for this request.
    pub identity: FixtureRequestIdentity,
    /// Optional checked execution context admitted for this request.
    pub execution_context: Option<String>,
    /// Whether the ingress carried an original Trailer declaration.
    pub request_trailers_declared: bool,
    /// Optional private assertion fixture bound to the effective identity.
    pub asserted_subject: Option<FixtureAssertedSubject>,
}

/// Private subject assertion input used only by deterministic conformance data.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureAssertedSubject {
    /// Admitted service-account caller facts.
    pub caller: FixtureRequestIdentity,
    /// Exact ingress scope.
    pub scope: String,
    /// Exact trusted subject namespace.
    pub namespace: String,
    /// Exact asserted name; fixture values are synthetic.
    pub name: String,
    /// Effective principal selection.
    pub disposition: FixtureAssertedSubjectDisposition,
    /// Fixed 32-byte security snapshot generation.
    pub security_generation: LowerHexDigest,
}

/// How a fixture assertion selects its effective principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureAssertedSubjectDisposition {
    /// A locally resolved human is effective.
    Subject,
    /// The service-account caller remains effective.
    Caller,
}

/// Independent expected canonical request bytes and SHA-256 binding.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureRequestBindingExpected {
    /// Full canonical bytes, including the exact domain prefix.
    pub canonical_hex: UpperHex,
    /// SHA-256 over exactly `canonical_hex`.
    pub digest: LowerHexDigest,
}

/// One canonical request-binding case.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestBindingCase {
    /// Stable case identifier.
    pub id: String,
    /// Complete checked request binding input.
    pub input: FixtureRequestBindingInput,
    /// Independent literal canonical bytes and digest.
    pub expected: FixtureRequestBindingExpected,
}

/// Expected request body-state conformance result.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum RequestBodyStateOutcome {
    /// Complete replayable bytes bind successfully.
    Accepted {
        /// Independent canonical bytes and digest.
        expected: FixtureRequestBindingExpected,
        /// Original bounded chunks whose exact concatenation was observed.
        replay_chunks_hex: Vec<UpperHex>,
    },
    /// Partial observation is not bindable.
    Rejected {
        /// Stable rejection category.
        error: FixtureRequestStateError,
    },
}

/// Stable request body-state rejection categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureRequestStateError {
    /// Some bytes were consumed without complete replayable observation.
    PartialBody,
}

/// One complete replay or forbidden partial request-binding scenario.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestBodyStateCase {
    /// Stable case identifier.
    pub id: String,
    /// Complete checked request state, including observation state.
    pub input: FixtureRequestBindingInput,
    /// Required binding or rejection result.
    pub expected: RequestBodyStateOutcome,
}

/// A stable opaque-reference value used only as neutral binding input.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureOpaqueRef {
    /// Stable identifier.
    pub id: String,
    /// Nonzero material or configuration version.
    pub version: u64,
}

/// One managed network-policy reference with an exact material binding.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureManagedNetworkPolicyRef {
    /// Stable identifier.
    pub id: String,
    /// Nonzero policy version.
    pub version: u64,
    /// Canonical binding of the immutable policy material.
    pub binding: LowerHexDigest,
}

/// One custom TLS-root reference with an exact material binding.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureTlsRootsRef {
    /// Stable identifier.
    pub id: String,
    /// Nonzero material version.
    pub version: u64,
    /// Canonical binding of immutable root material.
    pub binding: LowerHexDigest,
}

/// Outbound HTTP protocol in a forwarding-plan binding fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureHttpProtocol {
    /// HTTP/1.1.
    Http1,
    /// HTTP/2.
    Http2,
}

/// Transport security in a forwarding-plan binding fixture.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureTransportSecurity {
    /// Cleartext transport.
    Cleartext,
    /// Checked system roots.
    SystemRoots {
        /// Exact authenticated TLS name.
        authenticated_name: String,
    },
    /// Snapshot-owned custom roots.
    CustomRoots {
        /// Exact authenticated TLS name.
        authenticated_name: String,
        /// Content-bound roots reference.
        reference: FixtureTlsRootsRef,
    },
    /// Checked system roots plus snapshot-owned custom roots.
    SystemAndCustomRoots {
        /// Exact authenticated TLS name.
        authenticated_name: String,
        /// Content-bound roots reference.
        reference: FixtureTlsRootsRef,
    },
    /// Deliberately insecure TLS.
    Insecure {
        /// Exact authenticated TLS name.
        authenticated_name: String,
    },
}

/// Explicit route in a forwarding-plan binding fixture.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureRoute {
    /// Direct origin route.
    Direct {
        /// Origin-derived or exact endpoint physical target.
        target: FixtureDirectConnectTarget,
    },
    /// Explicit parent proxy route.
    Parent {
        /// Canonical parent URL.
        target: String,
        /// Exact parent transport security.
        security: FixtureTransportSecurity,
    },
}

/// Scheme-free physical target in a direct-route fixture.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureDirectConnectTarget {
    /// Derive the physical destination from the logical origin.
    Origin,
    /// Use one exact named endpoint capability.
    Endpoint {
        /// Stable configured endpoint identity.
        id: String,
        /// Canonical DNS name or IP literal.
        host: String,
        /// Exact nonzero TCP port.
        port: u16,
        /// Required origin-hop transport class.
        transport: FixtureDirectEndpointTransport,
        /// Optional configuration-owned application authority.
        upstream_authority: Option<String>,
    },
    /// Use one exact selected endpoint-pool member capability.
    SelectedPoolMember {
        /// Stable configured pool identity.
        pool_id: String,
        /// Stable configured distribution-policy identity.
        distribution_policy_id: String,
        /// Stable configured endpoint identity.
        id: String,
        /// Canonical DNS name or IP literal.
        host: String,
        /// Exact nonzero TCP port.
        port: u16,
        /// Required origin-hop transport class.
        transport: FixtureDirectEndpointTransport,
        /// Optional configuration-owned application authority.
        upstream_authority: Option<String>,
    },
}

/// Required wire transport for one named direct endpoint fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureDirectEndpointTransport {
    /// Cleartext HTTP.
    Http,
    /// HTTP protected by TLS.
    Https,
}

/// Positive stage timeouts in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureStageTimeouts {
    /// Connect timeout.
    pub connect_ms: u64,
    /// Response-head timeout.
    pub response_head_ms: u64,
    /// Body idle timeout.
    pub body_idle_ms: u64,
    /// Upgrade idle timeout.
    pub upgrade_idle_ms: u64,
}

/// Complete request/response body limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureBodyLimits {
    /// Maximum wire bytes.
    pub wire_bytes: u64,
    /// Maximum decoded bytes.
    pub decoded_bytes: u64,
    /// Expansion ratio numerator.
    pub expansion_numerator: u64,
    /// Expansion ratio denominator.
    pub expansion_denominator: u64,
    /// Maximum chunk bytes.
    pub chunk_bytes: u64,
    /// Maximum trailer count.
    pub trailer_count: u64,
    /// Maximum trailer bytes.
    pub trailer_bytes: u64,
}

/// Trailer behavior in a request body policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureTrailerPolicy {
    /// Deny declared and nonempty trailers.
    Deny,
    /// Preserve checked trailers.
    Allow,
}

/// Complete request body policy input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureRequestBodyPolicy {
    /// Current request representation.
    pub representation: FixtureBodyRepresentation,
    /// Complete body limits.
    pub limits: FixtureBodyLimits,
    /// Trailer behavior.
    pub trailer_policy: FixtureTrailerPolicy,
}

/// Complete response policy input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureResponsePolicy {
    /// Complete response body limits.
    pub limits: FixtureBodyLimits,
    /// Response body idle bound.
    pub idle_ms: u64,
}

/// Snapshot-bound capture input.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureCaptureIntent {
    /// Opaque capture reference.
    pub reference: FixtureOpaqueRef,
    /// Limits used to derive the capture projection.
    pub limits: FixtureBodyLimits,
}

/// A terminal decision reason in binding input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureReasonCategory {
    /// Local policy.
    Policy,
    /// Explicit provider result.
    Provider,
    /// Provider failure.
    ProviderFailure,
    /// Loop prevention.
    Loop,
    /// Invalid plan.
    InvalidPlan,
    /// Expiry.
    Expired,
    /// Durable audit.
    Audit,
    /// Transport.
    Transport,
}

/// One stable sanitized decision reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureDecisionReason {
    /// Stable reason category.
    pub category: FixtureReasonCategory,
    /// Product-independent reason code.
    pub code: u16,
}

/// Complete decision provenance in binding input.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureDecisionProvenance {
    /// Nonzero published generation.
    pub policy_generation: u64,
    /// Effective default/rule identity.
    pub effective_policy: FixtureEffectivePolicy,
    /// Stable reason category.
    pub reason_category: FixtureReasonCategory,
    /// Stable sanitized reason code.
    pub reason_code: u16,
    /// Optional sanitized trace identifier.
    pub trace_id: Option<String>,
}

/// Minimum origin-hop protection for credential publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureCredentialTransportRequirement {
    /// Require TLS, including when certificate verification is disabled.
    TlsRequired,
    /// Require TLS with certificate and hostname verification enabled.
    TlsVerified,
    /// Permit either cleartext or TLS.
    CleartextAllowed,
}

impl FixtureCredentialTransportRequirement {
    fn checked(self) -> http_access_types::CredentialTransportRequirement {
        match self {
            Self::TlsRequired => http_access_types::CredentialTransportRequirement::TlsRequired,
            Self::TlsVerified => http_access_types::CredentialTransportRequirement::TlsVerified,
            Self::CleartextAllowed => {
                http_access_types::CredentialTransportRequirement::CleartextAllowed
            }
        }
    }
}

/// One typed late credential mutation in binding input.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureCredentialMutation {
    /// Bearer authorization.
    Bearer {
        /// Opaque credential reference.
        credential: FixtureOpaqueRef,
        /// Minimum origin-hop protection.
        transport_requirement: FixtureCredentialTransportRequirement,
    },
    /// Basic authorization.
    Basic {
        /// Non-secret username.
        username: String,
        /// Opaque password reference.
        password: FixtureOpaqueRef,
        /// Minimum origin-hop protection.
        transport_requirement: FixtureCredentialTransportRequirement,
    },
    /// Constrained custom credential header.
    CustomHeader {
        /// Canonical header destination.
        name: String,
        /// Opaque credential reference.
        credential: FixtureOpaqueRef,
        /// Minimum origin-hop protection.
        transport_requirement: FixtureCredentialTransportRequirement,
    },
}

/// Complete representative forwarding-plan binding input.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureForwardingPlanInput {
    /// Existing canonical request binding.
    pub request_binding: LowerHexDigest,
    /// Canonical origin URL.
    pub origin: String,
    /// Exact selected outbound origin protocol.
    pub origin_protocol: FixtureHttpProtocol,
    /// Explicit route.
    pub route: FixtureRoute,
    /// Exact origin transport security.
    pub origin_security: FixtureTransportSecurity,
    /// Optional snapshot-bound managed network policy.
    pub managed_network_policy: Option<FixtureManagedNetworkPolicyRef>,
    /// Positive stage timeouts.
    pub timeouts: FixtureStageTimeouts,
    /// Request body policy.
    pub request_body: FixtureRequestBodyPolicy,
    /// Response policy.
    pub response: FixtureResponsePolicy,
    /// Ordered ordinary request mutations.
    pub request_mutations: Vec<FixtureHeaderMutation>,
    /// Ordered ordinary response mutations.
    pub response_mutations: Vec<FixtureHeaderMutation>,
    /// Optional redaction reference.
    pub redaction: Option<FixtureOpaqueRef>,
    /// Optional capture intent.
    pub capture: Option<FixtureCaptureIntent>,
    /// Explicit upgrade policy.
    pub upgrade: FixtureUpgrade,
    /// Decision and audit provenance.
    pub provenance: FixtureDecisionProvenance,
    /// Ordered late credential mutations.
    pub credential_mutations: Vec<FixtureCredentialMutation>,
}

/// Forwarding-plan fields covered by mutation cases.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixturePlanField {
    /// Request binding digest.
    RequestBinding,
    /// Origin target.
    Origin,
    /// Exact selected origin protocol.
    OriginProtocol,
    /// Route.
    Route,
    /// Origin transport security.
    OriginSecurity,
    /// Managed network policy reference.
    ManagedNetworkPolicy,
    /// Stage timeouts.
    Timeouts,
    /// Request body policy and projection.
    RequestBody,
    /// Response policy and projection.
    Response,
    /// Request mutations.
    RequestMutations,
    /// Response mutations.
    ResponseMutations,
    /// Optional redaction reference.
    Redaction,
    /// Optional capture reference and projection.
    Capture,
    /// Upgrade policy.
    Upgrade,
    /// Decision provenance.
    Provenance,
    /// Credential mutations.
    CredentialMutations,
}

impl FixturePlanField {
    const ALL: [Self; 16] = [
        Self::RequestBinding,
        Self::Origin,
        Self::OriginProtocol,
        Self::Route,
        Self::OriginSecurity,
        Self::ManagedNetworkPolicy,
        Self::Timeouts,
        Self::RequestBody,
        Self::Response,
        Self::RequestMutations,
        Self::ResponseMutations,
        Self::Redaction,
        Self::Capture,
        Self::Upgrade,
        Self::Provenance,
        Self::CredentialMutations,
    ];
}

/// Reviewed nested forwarding-plan variant used by canonical tag fixtures.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixturePlanVariant {
    /// Cleartext HTTP with disabled TLS.
    TlsDisabledHttp,
    /// Direct HTTPS with system roots.
    TlsSystemRootsDirect,
    /// Direct HTTPS with an exact physical endpoint.
    DirectEndpoint,
    /// Direct HTTPS with the same endpoint facts under a distinct stable ID.
    DirectEndpointAlias,
    /// Direct cleartext HTTP through a named endpoint.
    DirectEndpointHttp,
    /// Direct HTTPS with an independent upstream application authority.
    DirectEndpointUpstreamAuthority,
    /// Direct HTTPS through one exact selected endpoint-pool member.
    SelectedPoolMember,
    /// Direct HTTPS through an exact transport pool path.
    DirectTransportPath,
    /// Direct HTTPS through an outer pool member and a selected transport path.
    SelectedTransportPath,
    /// Direct HTTPS with system and exact custom roots.
    TlsSystemAndCustomRootsDirect,
    /// Standalone HTTPS with deliberately insecure TLS.
    TlsInsecureHttps,
    /// Preserved body representation with allowed trailers.
    TrailerAllowPreserved,
    /// Canonical identity body representation without protocol upgrade.
    BodyCanonicalIdentityNoUpgrade,
    /// Explicit WebSocket forwarding.
    UpgradeWebsocket,
    /// Basic authorization credential mutation.
    CredentialBasic,
    /// Append and replace ordinary mutation tags.
    MutationAppendReplace,
    /// Default effective-policy tag.
    EffectiveDefault,
    /// Policy reason tag.
    ReasonPolicy,
    /// Provider-failure reason tag.
    ReasonProviderFailure,
    /// Loop reason tag.
    ReasonLoop,
    /// Invalid-plan reason tag.
    ReasonInvalidPlan,
    /// Expired reason tag.
    ReasonExpired,
    /// Audit reason tag.
    ReasonAudit,
    /// Transport reason tag.
    ReasonTransport,
}

impl FixturePlanVariant {
    const ALL: [Self; 24] = [
        Self::TlsDisabledHttp,
        Self::TlsSystemRootsDirect,
        Self::DirectEndpoint,
        Self::DirectEndpointAlias,
        Self::DirectEndpointHttp,
        Self::DirectEndpointUpstreamAuthority,
        Self::SelectedPoolMember,
        Self::DirectTransportPath,
        Self::SelectedTransportPath,
        Self::TlsSystemAndCustomRootsDirect,
        Self::TlsInsecureHttps,
        Self::TrailerAllowPreserved,
        Self::BodyCanonicalIdentityNoUpgrade,
        Self::UpgradeWebsocket,
        Self::CredentialBasic,
        Self::MutationAppendReplace,
        Self::EffectiveDefault,
        Self::ReasonPolicy,
        Self::ReasonProviderFailure,
        Self::ReasonLoop,
        Self::ReasonInvalidPlan,
        Self::ReasonExpired,
        Self::ReasonAudit,
        Self::ReasonTransport,
    ];
}

/// One independent canonical literal for a reviewed nested plan variant.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanVariantCase {
    /// Stable case identifier.
    pub id: String,
    /// Representative base plan case to mutate.
    pub base_case_id: String,
    /// The exact reviewed nested variant.
    pub variant: FixturePlanVariant,
    /// Independent canonical bytes and digest.
    pub expected: FixtureRequestBindingExpected,
}

/// Expected binding after applying the reviewed alternate for one plan field.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixturePlanFieldMutation {
    /// The one changed plan field.
    pub field: FixturePlanField,
    /// Independent expected binding after that change.
    pub digest: LowerHexDigest,
}

/// One representative plan-binding case and its per-field sensitivity corpus.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlanBindingCase {
    /// Stable case identifier.
    pub id: String,
    /// Complete representative plan input.
    pub input: FixtureForwardingPlanInput,
    /// Independent canonical bytes and digest for the base plan.
    pub expected: FixtureRequestBindingExpected,
    /// One expected digest for every canonical plan field.
    pub field_mutations: Vec<FixturePlanFieldMutation>,
}

/// Shared managed identity inputs for release-handle and audit bindings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureManagedBindingContext {
    /// Request binding.
    pub request_binding: LowerHexDigest,
    /// Plan binding.
    pub plan_binding: LowerHexDigest,
    /// Deployment identity.
    pub deployment_id: String,
    /// Workload identity.
    pub workload_id: String,
    /// Trusted enforcer identity.
    pub trusted_enforcer_id: String,
    /// Nonzero policy generation.
    pub policy_generation: u64,
    /// Replay nonce.
    pub nonce: LowerHexDigest,
    /// Canonical origin URL.
    pub origin: String,
    /// Explicit route.
    pub route: FixtureRoute,
    /// Exact origin transport security.
    pub origin_security: FixtureTransportSecurity,
    /// Absolute Unix-millisecond expiry.
    pub expires_at_unix_ms: u64,
}

/// Managed release-handle binding input.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureReleaseHandleInput {
    /// Shared bound request/plan/identity context.
    pub context: FixtureManagedBindingContext,
    /// Managed credential identifier.
    pub credential_id: String,
    /// Credential material version.
    pub material_version: u64,
    /// Managed release-handle identifier.
    pub handle_id: String,
    /// Handle version.
    pub handle_version: u64,
}

/// Durable audit-event binding input.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureAuditEventInput {
    /// Shared bound request/plan/identity context.
    pub context: FixtureManagedBindingContext,
    /// Stable event identifier.
    pub event_id: String,
    /// Release bindings in credential-mutation order.
    pub release_handle_bindings: Vec<LowerHexDigest>,
    /// Current request revision.
    pub request_revision: u64,
    /// Current body representation.
    pub body_representation: FixtureBodyRepresentation,
}

/// One exact neutral terminal-audit result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureTerminalAuditResult {
    /// Normal completion.
    Completed,
    /// Sanitized failure.
    Failed {
        /// Stable failure reason.
        reason: FixtureDecisionReason,
    },
    /// Sanitized cancellation.
    Cancelled {
        /// Stable cancellation reason.
        reason: FixtureDecisionReason,
    },
}

/// Domain and field-order security fixture for release/audit bindings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityBindingCase {
    /// Stable case identifier.
    pub id: String,
    /// Representative release-handle input.
    pub release_handle: FixtureReleaseHandleInput,
    /// Independent release canonical bytes and digest.
    pub release_expected: FixtureRequestBindingExpected,
    /// Digest produced with the wrong audit domain over the release payload.
    pub release_wrong_domain: FixtureRequestBindingExpected,
    /// Digest produced with credential and handle identifiers swapped.
    pub release_wrong_order: FixtureRequestBindingExpected,
    /// Representative audit-event input.
    pub audit_event: FixtureAuditEventInput,
    /// Independent audit canonical bytes and digest.
    pub audit_expected: FixtureRequestBindingExpected,
    /// Digest produced with the wrong release domain over the audit payload.
    pub audit_wrong_domain: FixtureRequestBindingExpected,
    /// Digest produced with request and plan bindings swapped.
    pub audit_wrong_order: FixtureRequestBindingExpected,
    /// Representative terminal result bound to the started event.
    pub terminal_result: FixtureTerminalAuditResult,
    /// Independent terminal canonical bytes and digest.
    pub terminal_expected: FixtureRequestBindingExpected,
    /// Digest produced with the started-event domain over terminal payload.
    pub terminal_wrong_domain: FixtureRequestBindingExpected,
    /// Digest for a different terminal result under the correct domain.
    pub terminal_changed_result: FixtureRequestBindingExpected,
}

/// Accepted managed wire terminal kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManagedWireAccepted {
    /// Strict deny decision.
    Deny,
    /// Strict unvalidated forward plan.
    Forward {
        /// Exact number of ordered credential handles.
        credential_handle_count: usize,
    },
}

/// Stable managed wire decoder errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureManagedWireError {
    /// A digest is not exactly lower-case SHA-256 hexadecimal.
    InvalidDigest,
    /// The strict version-1 shape or checked value is invalid.
    InvalidManagedWire,
    /// A JSON envelope, depth, collection, or string exceeds its bound.
    ResourceLimit,
}

/// Required managed wire decode result.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManagedWireOutcome {
    /// Strict decode succeeds.
    Accepted {
        /// Exact terminal shape summary.
        decision: ManagedWireAccepted,
    },
    /// Strict decode fails in the named category.
    Rejected {
        /// Stable decoder error.
        error: FixtureManagedWireError,
    },
}

/// Exact managed wire bytes without JSON normalization.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "encoding", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureManagedWireInput {
    /// Reviewable exact UTF-8 JSON or deliberately malformed text.
    Utf8 {
        /// Exact bytes supplied to the decoder.
        text: String,
    },
    /// Arbitrary exact bytes, including invalid UTF-8.
    Hex {
        /// Exact bytes supplied to the decoder.
        bytes: UpperHex,
    },
}

impl FixtureManagedWireInput {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Utf8 { text } => text.as_bytes(),
            Self::Hex { bytes } => bytes.as_bytes(),
        }
    }
}

/// One strict managed JSON accept/reject shape.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedWireCase {
    /// Stable case identifier.
    pub id: String,
    /// Exact untrusted managed wire bytes. Invalid syntax and shapes are intentional.
    pub input: FixtureManagedWireInput,
    /// Required strict decode result.
    pub expected: ManagedWireOutcome,
}

/// Canonical binding family used by malformed byte fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureCanonicalSource {
    /// First accepted request-binding case.
    Request,
    /// Representative plan-binding case.
    Plan,
    /// Representative release-handle case.
    ReleaseHandle,
    /// Representative audit-event case.
    AuditEvent,
    /// Representative terminal-audit event.
    TerminalAuditEvent,
}

/// Reviewed canonical corruption kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureCanonicalCorruption {
    /// Remove one terminal byte.
    Truncated,
    /// Append one unframed terminal byte.
    TrailingByte,
    /// Replace one reviewed enum tag with an unassigned tag.
    InvalidTag {
        /// Exact byte offset of the replaced tag.
        offset: usize,
    },
}

/// One malformed canonical byte string that must never equal accepted bytes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalNegativeCase {
    /// Stable case identifier.
    pub id: String,
    /// Accepted canonical family being corrupted.
    pub source: FixtureCanonicalSource,
    /// Exact corruption operation.
    pub corruption: FixtureCanonicalCorruption,
    /// Independent malformed bytes.
    pub candidate_hex: UpperHex,
}

/// Redaction payload class used by neutral matcher fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureRedactionClass {
    /// Valid UTF-8 text.
    Text,
    /// Arbitrary binary bytes.
    Binary,
}

/// Payload selection for one neutral redaction rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureRedactionPayloads {
    /// Text payloads only.
    Text,
    /// Binary payloads only.
    Binary,
    /// Text and binary payloads.
    Both,
}

/// One neutral authored rule and its anonymous activation-time literals.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureRedactionRule {
    /// Authored literal bytes.
    pub literals: Vec<UpperHex>,
    /// Literal bytes supplied through anonymous activation slots.
    pub external_literals: Vec<UpperHex>,
    /// Ordered text expressions.
    pub expressions: Vec<String>,
    /// Applicable payload classes.
    pub payloads: FixtureRedactionPayloads,
}

/// Expected neutral redaction result.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum FixtureRedactionExpected {
    /// Successful bounded replacement.
    Redacted {
        /// Exact output bytes.
        bytes: UpperHex,
        /// Merged literal and expression replacement count.
        replacements: usize,
    },
    /// Text classification rejected invalid UTF-8.
    InvalidText,
    /// Replacement expansion exceeded the payload limit.
    PayloadTooLarge,
}

/// One product-neutral redaction conformance case.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RedactionCase {
    /// Stable case identifier.
    pub id: String,
    /// Replacement bytes.
    pub replacement: UpperHex,
    /// Ordered rules.
    pub rules: Vec<FixtureRedactionRule>,
    /// Complete input bytes.
    pub input: UpperHex,
    /// Explicit complete-message payload class.
    pub class: FixtureRedactionClass,
    /// Decoded payload bound used by the fixture.
    pub limit: usize,
    /// Required result.
    pub expected: FixtureRedactionExpected,
}

/// Stable entity-decoding rejection categories used by decoder fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureEntityDecodeError {
    /// A `Content-Encoding` token is not a recognized coding.
    UnknownCoding,
    /// A recognized coding has no linked decoder.
    UnsupportedCoding,
    /// A linked coding is not enabled for the pipeline.
    DecoderDisabled,
    /// The coding declaration is syntactically or semantically ambiguous.
    AmbiguousCoding,
    /// The entity does not match its declared coding.
    Malformed,
    /// The decoded entity exceeds the configured ceiling.
    DecodedTooLarge,
}

/// Expected bounded entity-decoding result.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum EntityDecodingOutcome {
    /// Decoding succeeds with exactly these identity bytes.
    Decoded {
        /// The complete decoded entity.
        bytes: UpperHex,
    },
    /// Decoding fails closed in the named category.
    Rejected {
        /// The stable error category, rather than display text.
        error: FixtureEntityDecodeError,
    },
}

/// One bounded HTTP entity-decoding conformance case.
///
/// `content_encoding` lists the `Content-Encoding` field values in wire
/// order; `enabled_codings` names the decoders the pipeline enables.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EntityDecodingCase {
    /// Stable case identifier.
    pub id: String,
    /// Ordered `content-encoding` field values.
    pub content_encoding: Vec<String>,
    /// Coding tokens enabled for the decoding pipeline.
    pub enabled_codings: Vec<String>,
    /// Decoded-size ceiling in bytes.
    pub decoded_limit: u64,
    /// Complete content-coded input bytes.
    pub input: UpperHex,
    /// Required result.
    pub expected: EntityDecodingOutcome,
}

trait HasCaseId {
    fn case_id(&self) -> &str;
}

macro_rules! impl_case_id {
    ($($case:ty),+ $(,)?) => {
        $(
            impl HasCaseId for $case {
                fn case_id(&self) -> &str {
                    &self.id
                }
            }
        )+
    };
}

impl_case_id!(
    UrlCase,
    AuthorityCase,
    MatchCase,
    RawH1Case,
    RawH2Case,
    TranslationCase,
    HeaderMutationCase,
    CursorScenarioCase,
    AclEvaluationCase,
    RequestBindingCase,
    RequestBodyStateCase,
    PlanBindingCase,
    PlanVariantCase,
    SecurityBindingCase,
    ManagedWireCase,
    CanonicalNegativeCase,
    RedactionCase,
    EntityDecodingCase,
);

trait ValidateFixture {
    fn validate(&self) -> Result<(), &'static str>;
}

fn load<C>(json: &str) -> Result<FixtureSuite<C>, FixtureError>
where
    C: DeserializeOwned + HasCaseId,
{
    if json.len() > MAX_FIXTURE_DOCUMENT_BYTES {
        return Err(FixtureError::ResourceLimit { field: "document" });
    }
    let version: FixtureContractVersion = serde_json::from_str(json)?;
    if version.contract_version != CONTRACT_VERSION {
        return Err(FixtureError::ContractVersion {
            expected: CONTRACT_VERSION,
            actual: version.contract_version,
        });
    }
    let document: FixtureDocument<C> = serde_json::from_str(json)?;

    if document.cases.len() > MAX_FIXTURE_CASES {
        return Err(FixtureError::ResourceLimit {
            field: "case count",
        });
    }
    let mut ids = HashSet::with_capacity(document.cases.len());
    for case in &document.cases {
        let id = case.case_id();
        if id.is_empty()
            || id.len() > MAX_CASE_ID_BYTES
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            || !ids.insert(id)
        {
            return Err(FixtureError::CaseId { id: id.to_owned() });
        }
    }
    Ok(FixtureSuite {
        contract_version: document.contract_version,
        cases: document.cases,
    })
}

fn load_validated<C>(json: &str) -> Result<FixtureSuite<C>, FixtureError>
where
    C: DeserializeOwned + HasCaseId + ValidateFixture,
{
    let suite: FixtureSuite<C> = load(json)?;
    for case in suite.cases() {
        if let Err(field) = case.validate() {
            return Err(FixtureError::CaseData {
                id: case.case_id().to_owned(),
                field,
            });
        }
    }
    Ok(suite)
}

fn bounded_fields(fields: &[FixtureHeaderField]) -> Result<(), &'static str> {
    if fields.len() > MAX_FIXTURE_FIELDS {
        return Err("header field count");
    }
    for field in fields {
        if field.value_hex.as_bytes().len() > MAX_FIXTURE_VALUE_BYTES
            || http_access_types::HeaderName::new(field.name.clone()).is_err()
            || http_access_types::HeaderValue::new(field.value_hex.as_bytes().to_vec()).is_err()
        {
            return Err("header field");
        }
    }
    Ok(())
}

fn bounded_mutations(mutations: &[FixtureHeaderMutation]) -> Result<(), &'static str> {
    if mutations.len() > MAX_FIXTURE_MUTATIONS {
        return Err("mutation count");
    }
    for mutation in mutations {
        if mutation.values_hex.len() > MAX_FIXTURE_FIELDS
            || mutation
                .values_hex
                .iter()
                .any(|value| value.as_bytes().len() > MAX_FIXTURE_VALUE_BYTES)
            || mutation
                .search_hex
                .as_ref()
                .is_some_and(|value| value.as_bytes().len() > MAX_FIXTURE_VALUE_BYTES)
            || mutation
                .replacement_hex
                .as_ref()
                .is_some_and(|value| value.as_bytes().len() > MAX_FIXTURE_VALUE_BYTES)
            || http_access_types::HeaderName::new(mutation.name.clone()).is_err()
        {
            return Err("mutation");
        }
    }
    Ok(())
}

impl ValidateFixture for HeaderMutationCase {
    fn validate(&self) -> Result<(), &'static str> {
        bounded_fields(&self.initial)?;
        bounded_mutations(&self.mutations)?;
        if let HeaderMutationOutcome::Accepted { fields } = &self.expected {
            bounded_fields(fields)?;
        }
        Ok(())
    }
}

impl ValidateFixture for CursorScenarioCase {
    fn validate(&self) -> Result<(), &'static str> {
        if self.snapshot.identity.is_empty()
            || self.snapshot.identity.len() > MAX_FIXTURE_VALUE_BYTES
            || self.snapshot.policy_generation == 0
            || self.snapshot.rules.len() > MAX_FIXTURE_FIELDS
            || self.cursor.snapshot_identity.is_empty()
            || self.cursor.policy_generation == 0
            || self.cursor.next_ordinal == 0
            || usize::try_from(self.cursor.next_ordinal)
                .map_or(true, |next| next > MAX_FIXTURE_FIELDS)
            || self.resume.snapshot_identity.is_empty()
            || self.resume.policy_generation == 0
            || self.resume.snapshot_identity != self.snapshot.identity
            || self.resume.policy_generation != self.snapshot.policy_generation
            || self.resume.matching_rule_ordinals.len() > MAX_FIXTURE_FIELDS
            || matches!(self.snapshot.default, FixturePolicyDecision::Delegate)
        {
            return Err("cursor structure");
        }
        let mut rule_ids = HashSet::with_capacity(self.snapshot.rules.len());
        let mut ordinals = HashSet::with_capacity(self.snapshot.rules.len());
        for (index, rule) in self.snapshot.rules.iter().enumerate() {
            if rule.rule_id.is_empty()
                || rule.rule_id.len() > MAX_FIXTURE_VALUE_BYTES
                || http_access_types::StableId::new(rule.rule_id.clone()).is_err()
                || rule.ordinal != u32::try_from(index).map_err(|_| "cursor rule ordinal")?
                || !rule_ids.insert(rule.rule_id.as_str())
                || !ordinals.insert(rule.ordinal)
            {
                return Err("cursor rules");
            }
        }
        if self
            .resume
            .matching_rule_ordinals
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
            || self.resume.matching_rule_ordinals.iter().any(|ordinal| {
                usize::try_from(*ordinal).map_or(true, |index| index >= self.snapshot.rules.len())
            })
        {
            return Err("matching rule ordinals");
        }
        Ok(())
    }
}

impl ValidateFixture for AclEvaluationCase {
    fn validate(&self) -> Result<(), &'static str> {
        if self.snapshot.identity.is_empty()
            || self.snapshot.identity.len() > MAX_FIXTURE_VALUE_BYTES
            || self.snapshot.policy_generation == 0
            || self.snapshot.rules.len() > MAX_FIXTURE_FIELDS
            || self.request_binding.is_empty()
            || self.request_binding.len() > MAX_FIXTURE_VALUE_BYTES
            || self.matching_rule_ordinals.len() > MAX_FIXTURE_FIELDS
            || self.provider_steps.len() > MAX_FIXTURE_FIELDS
            || matches!(self.snapshot.default, FixturePolicyDecision::Delegate)
        {
            return Err("ACL scenario structure");
        }
        let mut rule_ids = HashSet::with_capacity(self.snapshot.rules.len());
        for (index, rule) in self.snapshot.rules.iter().enumerate() {
            if rule.rule_id.is_empty()
                || rule.rule_id.len() > MAX_FIXTURE_VALUE_BYTES
                || http_access_types::StableId::new(rule.rule_id.clone()).is_err()
                || rule.ordinal != u32::try_from(index).map_err(|_| "ACL rule ordinal")?
                || !rule_ids.insert(rule.rule_id.as_str())
            {
                return Err("ACL rules");
            }
        }
        if self
            .matching_rule_ordinals
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
            || self.matching_rule_ordinals.iter().any(|ordinal| {
                usize::try_from(*ordinal).map_or(true, |index| index >= self.snapshot.rules.len())
            })
        {
            return Err("ACL matching rule ordinals");
        }
        for step in &self.provider_steps {
            if step.snapshot_identity.is_empty()
                || step.snapshot_identity.len() > MAX_FIXTURE_VALUE_BYTES
                || step.request_binding.is_empty()
                || step.request_binding.len() > MAX_FIXTURE_VALUE_BYTES
            {
                return Err("ACL provider step");
            }
        }
        Ok(())
    }
}

impl ValidateFixture for RequestBindingCase {
    fn validate(&self) -> Result<(), &'static str> {
        bounded_fields(&self.input.headers)?;
        if self.input.sensitive_header_presence.len() > MAX_FIXTURE_FIELDS
            || self
                .input
                .sensitive_header_presence
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            || self
                .input
                .sensitive_header_presence
                .iter()
                .any(|name| http_access_types::HeaderName::new(name.clone()).is_err())
            || self
                .input
                .body_observation
                .complete_bytes()
                .is_some_and(|bytes| bytes.len() > MAX_FIXTURE_CANONICAL_BYTES)
            || self
                .input
                .execution_context
                .as_ref()
                .is_some_and(|context| {
                    access_execution_context::ExecutionContext::new(context.clone()).is_err()
                })
            || self.expected.canonical_hex.as_bytes().len() > MAX_FIXTURE_CANONICAL_BYTES
        {
            return Err("request binding");
        }
        let (bytes, binding) = build_request_binding(&self.input)?;
        if bytes != self.expected.canonical_hex.as_bytes()
            || binding.to_wire() != self.expected.digest.as_str()
        {
            return Err("request binding literal");
        }
        Ok(())
    }
}

impl ValidateFixture for EntityDecodingCase {
    fn validate(&self) -> Result<(), &'static str> {
        if self.content_encoding.len() > MAX_FIXTURE_FIELDS
            || self
                .content_encoding
                .iter()
                .any(|value| value.len() > MAX_FIXTURE_VALUE_BYTES)
        {
            return Err("content encoding");
        }
        if self.enabled_codings.is_empty()
            || self.enabled_codings.len() > MAX_FIXTURE_FIELDS
            || self
                .enabled_codings
                .iter()
                .any(|token| token.is_empty() || !token.is_ascii())
        {
            return Err("enabled codings");
        }
        if self.decoded_limit == 0 {
            return Err("decoded limit");
        }
        if self.input.as_bytes().len() > MAX_FIXTURE_CANONICAL_BYTES {
            return Err("input");
        }
        if let EntityDecodingOutcome::Decoded { bytes } = &self.expected
            && (bytes.as_bytes().len() > MAX_FIXTURE_CANONICAL_BYTES
                || u64::try_from(bytes.as_bytes().len()).is_ok_and(|len| len > self.decoded_limit))
        {
            return Err("expected bytes");
        }
        Ok(())
    }
}

impl ValidateFixture for RequestBodyStateCase {
    fn validate(&self) -> Result<(), &'static str> {
        bounded_fields(&self.input.headers)?;
        match (&self.input.body_observation, &self.expected) {
            (
                FixtureBodyObservation::Partial { observed_hex },
                RequestBodyStateOutcome::Rejected {
                    error: FixtureRequestStateError::PartialBody,
                },
            ) if !observed_hex.as_bytes().is_empty() => Ok(()),
            (
                FixtureBodyObservation::Complete { body_hex },
                RequestBodyStateOutcome::Accepted {
                    expected,
                    replay_chunks_hex,
                },
            ) => {
                if replay_chunks_hex.len() > MAX_FIXTURE_FIELDS
                    || replay_chunks_hex
                        .iter()
                        .any(|chunk| chunk.as_bytes().len() > MAX_FIXTURE_VALUE_BYTES)
                    || replay_chunks_hex
                        .iter()
                        .flat_map(UpperHex::as_bytes)
                        .copied()
                        .ne(body_hex.as_bytes().iter().copied())
                    || expected.canonical_hex.as_bytes().len() > MAX_FIXTURE_CANONICAL_BYTES
                {
                    return Err("replay body state");
                }
                let (bytes, binding) = build_request_binding(&self.input)?;
                if bytes != expected.canonical_hex.as_bytes()
                    || binding.to_wire() != expected.digest.as_str()
                {
                    return Err("replay binding literal");
                }
                Ok(())
            }
            _ => Err("request body state outcome"),
        }
    }
}

impl ValidateFixture for PlanBindingCase {
    fn validate(&self) -> Result<(), &'static str> {
        if self.expected.canonical_hex.as_bytes().len() > MAX_FIXTURE_CANONICAL_BYTES
            || self.field_mutations.len() != FixturePlanField::ALL.len()
        {
            return Err("plan binding");
        }
        let mut fields = HashSet::with_capacity(self.field_mutations.len());
        if self
            .field_mutations
            .iter()
            .any(|mutation| !fields.insert(mutation.field))
        {
            return Err("plan field mutations");
        }
        let plan = build_plan(&self.input, None)?;
        if plan
            .canonical_binding_bytes()
            .map_err(|_| "plan canonical bytes")?
            != self.expected.canonical_hex.as_bytes()
            || plan.binding().to_wire() != self.expected.digest.as_str()
        {
            return Err("plan binding literal");
        }
        for mutation in &self.field_mutations {
            let changed = build_plan(&self.input, Some(mutation.field))?;
            if changed.binding() == plan.binding()
                || changed.binding().to_wire() != mutation.digest.as_str()
            {
                return Err("plan field mutation literal");
            }
        }
        Ok(())
    }
}

impl ValidateFixture for SecurityBindingCase {
    fn validate(&self) -> Result<(), &'static str> {
        if self.release_expected.canonical_hex.as_bytes().len() > MAX_FIXTURE_CANONICAL_BYTES
            || self.release_wrong_domain.canonical_hex.as_bytes().len()
                > MAX_FIXTURE_CANONICAL_BYTES
            || self.release_wrong_order.canonical_hex.as_bytes().len() > MAX_FIXTURE_CANONICAL_BYTES
            || self.audit_expected.canonical_hex.as_bytes().len() > MAX_FIXTURE_CANONICAL_BYTES
            || self.audit_wrong_domain.canonical_hex.as_bytes().len() > MAX_FIXTURE_CANONICAL_BYTES
            || self.audit_wrong_order.canonical_hex.as_bytes().len() > MAX_FIXTURE_CANONICAL_BYTES
            || self.audit_event.release_handle_bindings.len() > MAX_FIXTURE_FIELDS
        {
            return Err("security binding");
        }
        let (release_bytes, release) = build_release_binding(&self.release_handle)?;
        let (audit_bytes, audit) = build_audit_binding(&self.audit_event)?;
        if release_bytes != self.release_expected.canonical_hex.as_bytes()
            || release.to_wire() != self.release_expected.digest.as_str()
            || audit_bytes != self.audit_expected.canonical_hex.as_bytes()
            || audit.to_wire() != self.audit_expected.digest.as_str()
            || release.to_wire() == self.release_wrong_domain.digest.as_str()
            || release.to_wire() == self.release_wrong_order.digest.as_str()
            || audit.to_wire() == self.audit_wrong_domain.digest.as_str()
            || audit.to_wire() == self.audit_wrong_order.digest.as_str()
        {
            return Err("security binding literal");
        }
        Ok(())
    }
}

impl ValidateFixture for ManagedWireCase {
    fn validate(&self) -> Result<(), &'static str> {
        if self.input.bytes().len() > MAX_FIXTURE_DOCUMENT_BYTES {
            return Err("managed wire input");
        }
        Ok(())
    }
}

impl ValidateFixture for PlanVariantCase {
    fn validate(&self) -> Result<(), &'static str> {
        if self.base_case_id.is_empty()
            || self.base_case_id.len() > MAX_CASE_ID_BYTES
            || self.expected.canonical_hex.as_bytes().len() > MAX_FIXTURE_CANONICAL_BYTES
        {
            return Err("plan variant");
        }
        Ok(())
    }
}

impl ValidateFixture for CanonicalNegativeCase {
    fn validate(&self) -> Result<(), &'static str> {
        if self.candidate_hex.as_bytes().len() > MAX_FIXTURE_CANONICAL_BYTES {
            return Err("canonical corruption");
        }
        Ok(())
    }
}

fn fixture_ingress(value: FixtureIngressMode) -> http_access_types::IngressMode {
    match value {
        FixtureIngressMode::ExplicitHttp => http_access_types::IngressMode::ExplicitHttp,
        FixtureIngressMode::ExplicitHttps => http_access_types::IngressMode::ExplicitHttps,
        FixtureIngressMode::TransparentHttp => http_access_types::IngressMode::TransparentHttp,
        FixtureIngressMode::ConnectMitmInner => http_access_types::IngressMode::ConnectMitmInner,
        FixtureIngressMode::TransparentHttps => http_access_types::IngressMode::TransparentHttps,
        FixtureIngressMode::OriginHttp => http_access_types::IngressMode::OriginHttp,
        FixtureIngressMode::OriginHttps => http_access_types::IngressMode::OriginHttps,
    }
}

fn fixture_http_version(value: FixtureHttpVersion) -> http_access_types::HttpVersion {
    match value {
        FixtureHttpVersion::Http10 => http_access_types::HttpVersion::Http10,
        FixtureHttpVersion::Http11 => http_access_types::HttpVersion::Http11,
        FixtureHttpVersion::Http2 => http_access_types::HttpVersion::Http2,
    }
}

fn fixture_body_representation(
    value: FixtureBodyRepresentation,
) -> http_access_types::BodyRepresentation {
    match value {
        FixtureBodyRepresentation::PreservedContentCoded => {
            http_access_types::BodyRepresentation::PreservedContentCoded
        }
        FixtureBodyRepresentation::CanonicalIdentity => {
            http_access_types::BodyRepresentation::CanonicalIdentity
        }
    }
}

fn checked_fields(
    values: &[FixtureHeaderField],
) -> Result<Vec<http_access_types::HeaderField>, &'static str> {
    values
        .iter()
        .map(|value| {
            let name = http_access_types::HeaderName::new(value.name.clone())
                .map_err(|_| "header name")?;
            let value = http_access_types::HeaderValue::new(value.value_hex.as_bytes().to_vec())
                .map_err(|_| "header value")?;
            Ok(http_access_types::HeaderField::new(name, value))
        })
        .collect()
}

fn checked_mutation(
    value: &FixtureHeaderMutation,
) -> Result<http_access_types::HeaderMutation, http_access_types::MutationError> {
    let condition = match value.condition {
        FixtureMutationCondition::Always => http_access_types::HeaderMutationCondition::Always,
        FixtureMutationCondition::IfPresent => {
            http_access_types::HeaderMutationCondition::IfPresent
        }
        FixtureMutationCondition::IfAbsent => http_access_types::HeaderMutationCondition::IfAbsent,
    };
    let name = http_access_types::HeaderName::new(value.name.clone())
        .map_err(|_| http_access_types::MutationError::InvalidShape)?;
    let values = value
        .values_hex
        .iter()
        .map(|value| {
            http_access_types::HeaderValue::new(value.as_bytes().to_vec())
                .map_err(|_| http_access_types::MutationError::InvalidValue)
        })
        .collect::<Result<Vec<_>, _>>()?;
    match value.operation {
        FixtureMutationOperation::Set => {
            http_access_types::HeaderMutation::set(condition, name, values)
        }
        FixtureMutationOperation::Append => {
            http_access_types::HeaderMutation::append(condition, name, values)
        }
        FixtureMutationOperation::Remove => {
            if !values.is_empty() || value.search_hex.is_some() || value.replacement_hex.is_some() {
                return Err(http_access_types::MutationError::InvalidShape);
            }
            http_access_types::HeaderMutation::remove(condition, name)
        }
        FixtureMutationOperation::Replace => http_access_types::HeaderMutation::replace(
            condition,
            name,
            value
                .search_hex
                .as_ref()
                .map(|value| value.as_bytes().to_vec())
                .unwrap_or_default(),
            value
                .replacement_hex
                .as_ref()
                .map(|value| value.as_bytes().to_vec())
                .unwrap_or_default(),
        ),
    }
}

fn checked_mutations(
    values: &[FixtureHeaderMutation],
) -> Result<Vec<http_access_types::HeaderMutation>, &'static str> {
    values
        .iter()
        .map(|value| checked_mutation(value).map_err(|_| "header mutation"))
        .collect()
}

fn checked_mutation_batches(
    values: &[FixtureHeaderMutation],
) -> Result<Vec<http_access_types::HeaderMutationBatch>, &'static str> {
    let mutations = checked_mutations(values)?;
    if mutations.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(vec![
            http_access_types::HeaderMutationBatch::new(mutations)
                .map_err(|_| "header mutation batch")?,
        ])
    }
}

/// The opaque value that completes an authenticated fixture identity.
enum FixtureIdentitySource<'a> {
    ResolverGeneration(&'a LowerHexDigest),
    Stamp(&'a LowerHexDigest),
}

fn checked_request_identity(
    value: &FixtureRequestIdentity,
) -> Result<access_identity::IdentityContext, &'static str> {
    let (principal, groups, valid_until, source) = match value {
        FixtureRequestIdentity::Disabled => {
            return Ok(access_identity::IdentityContext::Disabled);
        }
        FixtureRequestIdentity::Anonymous => {
            return Ok(access_identity::IdentityContext::Anonymous);
        }
        FixtureRequestIdentity::Authenticated {
            principal,
            groups,
            valid_until,
            resolver_generation,
        } => (
            principal,
            groups,
            valid_until,
            FixtureIdentitySource::ResolverGeneration(resolver_generation),
        ),
        FixtureRequestIdentity::AuthenticatedDynamic {
            principal,
            groups,
            valid_until,
            stamp,
        } => (
            principal,
            groups,
            valid_until,
            FixtureIdentitySource::Stamp(stamp),
        ),
    };
    let (principal, groups, valid_until) = checked_identity_facts(principal, groups, *valid_until)?;
    let identity = match source {
        FixtureIdentitySource::ResolverGeneration(resolver_generation) => {
            access_identity::AuthenticatedIdentity::new(
                principal,
                groups,
                valid_until,
                access_identity::ResolverGeneration::from_conformance_fixture(
                    resolver_generation.to_bytes(),
                ),
            )
        }
        FixtureIdentitySource::Stamp(stamp) => {
            // The corpus fixes the binding, not one resolver's declared
            // ceilings, so every identity within the shared hard bounds fits.
            let limits = access_identity::DynamicIdentityLimits::new(
                principal.authority().clone(),
                256,
                256,
                128,
            )
            .map_err(|_| "identity limits")?;
            access_identity::AuthenticatedIdentity::dynamic(
                principal,
                groups,
                valid_until,
                access_identity::IdentityStamp::new(stamp.to_bytes()),
                None,
                &limits,
            )
        }
    };
    Ok(access_identity::IdentityContext::Authenticated(
        identity.map_err(|_| "authenticated identity")?,
    ))
}

type CheckedIdentityFacts = (
    access_identity::PrincipalRef,
    Vec<access_identity::GroupRef>,
    Option<access_identity::IdentityExpiry>,
);

fn checked_identity_facts(
    principal: &FixtureIdentityPrincipal,
    groups: &[FixtureIdentityGroup],
    valid_until: Option<FixtureIdentityExpiry>,
) -> Result<CheckedIdentityFacts, &'static str> {
    if groups.len() > 256 || groups.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("identity groups");
    }
    let principal = access_identity::PrincipalRef::new(
        access_identity::AuthorityId::new(principal.authority.clone())
            .map_err(|_| "identity principal authority")?,
        access_identity::PrincipalId::new(principal.id.clone())
            .map_err(|_| "identity principal id")?,
        match principal.kind {
            FixtureIdentityPrincipalKind::User => access_identity::PrincipalKind::User,
            FixtureIdentityPrincipalKind::ServiceAccount => {
                access_identity::PrincipalKind::ServiceAccount
            }
            FixtureIdentityPrincipalKind::System => access_identity::PrincipalKind::System,
        },
    );
    let groups = groups
        .iter()
        .map(|group| {
            Ok(access_identity::GroupRef::new(
                access_identity::AuthorityId::new(group.authority.clone())
                    .map_err(|_| "identity group authority")?,
                access_identity::GroupId::new(group.id.clone()).map_err(|_| "identity group id")?,
            ))
        })
        .collect::<Result<Vec<_>, &'static str>>()?;
    let valid_until = valid_until
        .map(|expiry| {
            let wall_now = std::time::UNIX_EPOCH
                .checked_add(std::time::Duration::from_secs(
                    expiry.unix_seconds.saturating_sub(1),
                ))
                .ok_or("identity expiry")?;
            access_identity::IdentityExpiry::checked_from_unix(
                expiry.unix_seconds,
                expiry.nanoseconds,
                wall_now,
                std::time::Instant::now(),
            )
            .map_err(|_| "identity expiry")
        })
        .transpose()?;

    Ok((principal, groups, valid_until))
}

fn build_request_binding(
    input: &FixtureRequestBindingInput,
) -> Result<(Vec<u8>, http_access_types::RequestBinding), &'static str> {
    let framing = match input.body_framing {
        FixtureBodyFraming::None => http_access_types::BodyFraming::None,
        FixtureBodyFraming::ContentLength { length } => {
            http_access_types::BodyFraming::ContentLength(length)
        }
        FixtureBodyFraming::Chunked => http_access_types::BodyFraming::Chunked,
        FixtureBodyFraming::Http2Stream => http_access_types::BodyFraming::Http2Stream,
    };
    let upgrade = match &input.upgrade {
        FixtureUpgrade::None => None,
        FixtureUpgrade::Websocket => Some(http_access_types::UpgradeIntent::WebSocket),
        FixtureUpgrade::Other { protocol } => Some(http_access_types::UpgradeIntent::Other(
            http_access_types::UpgradeProtocol::new(protocol.clone()).map_err(|_| "upgrade")?,
        )),
    };
    let facts = http_access_types::InterceptedRequestFacts::new(
        fixture_ingress(input.ingress_mode),
        fixture_http_version(input.http_version),
        http_access_types::HttpMethod::new(input.method.clone()).map_err(|_| "method")?,
        http_access_url::canonicalize_http_url(&input.url).map_err(|_| "url")?,
        checked_fields(&input.headers)?,
        http_access_types::BodyMetadata::new(framing),
        upgrade,
    )
    .map_err(|_| "request facts")?;
    let peer_ip = input.peer_ip.parse::<IpAddr>().map_err(|_| "peer ip")?;
    if peer_ip.to_string() != input.peer_ip
        || matches!(peer_ip, IpAddr::V6(address) if address.to_ipv4_mapped().is_some())
    {
        return Err("peer ip");
    }
    let sensitive = input
        .sensitive_header_presence
        .iter()
        .map(|name| http_access_types::HeaderName::new(name.clone()).map_err(|_| "sensitive name"))
        .collect::<Result<Vec<_>, _>>()?;
    let body_observation = match &input.body_observation {
        FixtureBodyObservation::Unobserved => http_access_types::BodyObservation::unobserved(),
        FixtureBodyObservation::Complete { body_hex } => {
            http_access_types::BodyObservation::complete(body_hex.as_bytes())
        }
        FixtureBodyObservation::Partial { .. } => return Err("partial body"),
    };
    let identity = checked_request_identity(&input.identity)?;
    let identity_binding =
        access_identity::identity_binding(&identity).map_err(|_| "identity binding")?;
    let execution_context = input
        .execution_context
        .as_ref()
        .map(|context| access_execution_context::ExecutionContext::new(context.clone()))
        .transpose()
        .map_err(|_| "execution context")?;
    let asserted_subject = input
        .asserted_subject
        .as_ref()
        .map(|assertion| checked_request_assertion(assertion, &identity))
        .transpose()?;
    let binding_input = http_access_types::RequestBindingInput {
        facts: &facts,
        peer_ip,
        sensitive_header_presence: &sensitive,
        revision: input.revision,
        body_representation: fixture_body_representation(input.body_representation),
        body_observation,
        identity_binding: &identity_binding,
        execution_context: execution_context.as_ref(),
        request_trailers_declared: input.request_trailers_declared,
        asserted_subject: asserted_subject.as_ref(),
    };
    let bytes = http_access_types::RequestBinding::canonical_bytes(binding_input)
        .map_err(|_| "request canonical bytes")?;
    let binding =
        http_access_types::RequestBinding::compute(binding_input).map_err(|_| "request binding")?;
    Ok((bytes, binding))
}

struct FixtureIdentityRetirement;

impl access_async_contracts::AccessCancellation for FixtureIdentityRetirement {
    fn is_cancelled(&self) -> bool {
        false
    }

    fn cancelled(&self) -> access_async_contracts::BoxAccessFuture<'_, ()> {
        Box::pin(std::future::pending())
    }
}

fn checked_request_assertion(
    assertion: &FixtureAssertedSubject,
    effective: &access_identity::IdentityContext,
) -> Result<access_identity::AssertedSubjectEvidence, &'static str> {
    let caller = checked_request_identity(&assertion.caller)?;
    let admission = |context: &access_identity::IdentityContext| {
        context
            .authenticated()
            .cloned()
            .map(|identity| {
                access_identity::AdmittedIdentity::authenticated(
                    identity,
                    std::sync::Arc::new(FixtureIdentityRetirement),
                )
            })
            .ok_or("assertion requires authenticated identity")
    };
    access_identity::AssertedSubjectEvidence::new(
        &admission(&caller)?,
        &admission(effective)?,
        access_identity::AuthorityId::new(assertion.scope.clone())
            .map_err(|_| "assertion scope")?,
        access_identity::AuthorityId::new(assertion.namespace.clone())
            .map_err(|_| "assertion namespace")?,
        access_identity::AssertedSubjectName::new(assertion.name.clone())
            .map_err(|_| "assertion name")?,
        match assertion.disposition {
            FixtureAssertedSubjectDisposition::Subject => {
                access_identity::AssertedSubjectDisposition::Subject
            }
            FixtureAssertedSubjectDisposition::Caller => {
                access_identity::AssertedSubjectDisposition::Caller
            }
        },
        access_identity::AssertedSubjectGeneration::from_conformance_fixture(
            assertion.security_generation.to_bytes(),
        ),
    )
    .map_err(|_| "assertion evidence")
}

fn checked_limits(value: FixtureBodyLimits) -> Result<http_access_types::BodyLimits, &'static str> {
    http_access_types::BodyLimits::new(
        value.wire_bytes,
        value.decoded_bytes,
        value.expansion_numerator,
        value.expansion_denominator,
        value.chunk_bytes,
        value.trailer_count,
        value.trailer_bytes,
    )
    .map_err(|_| "body limits")
}

fn checked_reference<R>(
    identity: &http_access_types::SnapshotIdentity,
    value: &FixtureOpaqueRef,
    constructor: impl FnOnce(
        http_access_types::SnapshotIdentity,
        http_access_types::StableId,
        u64,
    ) -> Result<R, http_access_types::ContractError>,
) -> Result<R, &'static str> {
    constructor(
        identity.clone(),
        http_access_types::StableId::new(value.id.clone()).map_err(|_| "reference id")?,
        value.version,
    )
    .map_err(|_| "reference")
}

fn mutate_plan_input(input: &mut FixtureForwardingPlanInput, changed: Option<FixturePlanField>) {
    match changed {
        None | Some(FixturePlanField::RequestBinding) => {}
        Some(FixturePlanField::Origin) => {
            input.origin = "https://api.example.test:8443/v2/items?mode=full".into();
        }
        Some(FixturePlanField::OriginProtocol) => {
            input.origin_protocol = match input.origin_protocol {
                FixtureHttpProtocol::Http1 => FixtureHttpProtocol::Http2,
                FixtureHttpProtocol::Http2 => FixtureHttpProtocol::Http1,
            };
            input.upgrade = FixtureUpgrade::None;
        }
        Some(FixturePlanField::Route) => {
            input.route = FixtureRoute::Direct {
                target: FixtureDirectConnectTarget::Origin,
            };
        }
        Some(FixturePlanField::OriginSecurity) => {
            input.origin_security = FixtureTransportSecurity::SystemRoots {
                authenticated_name: "api.example.test".into(),
            };
        }
        Some(FixturePlanField::ManagedNetworkPolicy) => {
            input.managed_network_policy = None;
        }
        Some(FixturePlanField::Timeouts) => input.timeouts.connect_ms += 1,
        Some(FixturePlanField::RequestBody) => input.request_body.limits.wire_bytes += 1,
        Some(FixturePlanField::Response) => input.response.idle_ms += 1,
        Some(FixturePlanField::RequestMutations) => input.request_mutations.clear(),
        Some(FixturePlanField::ResponseMutations) => input.response_mutations.clear(),
        Some(FixturePlanField::Redaction) => input.redaction = None,
        Some(FixturePlanField::Capture) => input.capture = None,
        Some(FixturePlanField::Upgrade) => input.upgrade = FixtureUpgrade::None,
        Some(FixturePlanField::Provenance) => input.provenance.reason_code += 1,
        Some(FixturePlanField::CredentialMutations) => {
            input.credential_mutations.pop();
        }
    }
}

fn checked_transport_security(
    identity: &http_access_types::SnapshotIdentity,
    value: &FixtureTransportSecurity,
) -> Result<http_access_types::TransportSecurity, &'static str> {
    Ok(match value {
        FixtureTransportSecurity::Cleartext => http_access_types::TransportSecurity::Cleartext,
        FixtureTransportSecurity::SystemRoots { authenticated_name } => {
            http_access_types::TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
                http_access_url::canonicalize_tls_server_name(authenticated_name)
                    .map_err(|_| "TLS authenticated name")?,
                http_access_types::TlsTrust::SystemRoots,
            ))
        }
        FixtureTransportSecurity::CustomRoots {
            authenticated_name,
            reference,
        }
        | FixtureTransportSecurity::SystemAndCustomRoots {
            authenticated_name,
            reference,
        } => {
            let reference = http_access_types::TlsRootsRef::new(
                identity.clone(),
                http_access_types::StableId::new(reference.id.clone())
                    .map_err(|_| "reference id")?,
                reference.version,
                http_access_types::TlsRootsBinding::from_bytes(reference.binding.to_bytes()),
            )
            .map_err(|_| "reference")?;
            let trust = if matches!(value, FixtureTransportSecurity::CustomRoots { .. }) {
                http_access_types::TlsTrust::CustomRoots(reference)
            } else {
                http_access_types::TlsTrust::SystemAndCustomRoots(reference)
            };
            http_access_types::TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
                http_access_url::canonicalize_tls_server_name(authenticated_name)
                    .map_err(|_| "TLS authenticated name")?,
                trust,
            ))
        }
        FixtureTransportSecurity::Insecure { authenticated_name } => {
            http_access_types::TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
                http_access_url::canonicalize_tls_server_name(authenticated_name)
                    .map_err(|_| "TLS authenticated name")?,
                http_access_types::TlsTrust::Insecure,
            ))
        }
    })
}

fn checked_route(
    identity: &http_access_types::SnapshotIdentity,
    value: &FixtureRoute,
) -> Result<http_access_types::Route, &'static str> {
    Ok(match value {
        FixtureRoute::Direct { target } => {
            let target = match target {
                FixtureDirectConnectTarget::Origin => {
                    http_access_types::DirectConnectTarget::Origin
                }
                FixtureDirectConnectTarget::Endpoint {
                    id,
                    host,
                    port,
                    transport,
                    upstream_authority,
                } => http_access_types::DirectConnectTarget::Endpoint(checked_named_endpoint(
                    id,
                    host,
                    *port,
                    *transport,
                    upstream_authority.as_ref(),
                )?),
                FixtureDirectConnectTarget::SelectedPoolMember {
                    pool_id,
                    distribution_policy_id,
                    id,
                    host,
                    port,
                    transport,
                    upstream_authority,
                } => http_access_types::DirectConnectTarget::SelectedPoolMember(
                    http_access_types::SelectedDirectEndpoint::new(
                        http_access_types::EndpointPoolId::new(pool_id.clone())
                            .map_err(|_| "endpoint pool id")?,
                        http_access_types::EndpointDistributionPolicyId::new(
                            distribution_policy_id.clone(),
                        )
                        .map_err(|_| "endpoint distribution policy id")?,
                        checked_named_endpoint(
                            id,
                            host,
                            *port,
                            *transport,
                            upstream_authority.as_ref(),
                        )?,
                    ),
                ),
            };
            http_access_types::Route::Direct { target }
        }
        FixtureRoute::Parent { target, security } => http_access_types::Route::GenericParent {
            target: http_access_url::canonicalize_http_url(target).map_err(|_| "parent target")?,
            security: checked_transport_security(identity, security)?,
        },
    })
}

fn checked_named_endpoint(
    id: &str,
    host: &str,
    port: u16,
    transport: FixtureDirectEndpointTransport,
    upstream_authority: Option<&String>,
) -> Result<http_access_types::NamedDirectConnectEndpoint, &'static str> {
    Ok(http_access_types::NamedDirectConnectEndpoint::new(
        http_access_types::DirectEndpointId::new(id.to_owned())
            .map_err(|_| "direct endpoint id")?,
        http_access_types::DirectConnectEndpoint::new(
            http_access_types::CanonicalHost::new(host.to_owned())
                .map_err(|_| "direct endpoint host")?,
            std::num::NonZeroU16::new(port).ok_or("direct endpoint port")?,
        )
        .map_err(|_| "direct endpoint")?,
        match transport {
            FixtureDirectEndpointTransport::Http => {
                http_access_types::DirectEndpointTransport::Http
            }
            FixtureDirectEndpointTransport::Https => {
                http_access_types::DirectEndpointTransport::Https
            }
        },
        upstream_authority
            .map(|host| {
                http_access_types::CanonicalHost::new(host.clone())
                    .map_err(|_| "direct endpoint upstream authority host")
                    .and_then(|host| {
                        http_access_types::DirectEndpointUpstreamAuthority::new(host)
                            .map_err(|_| "direct endpoint upstream authority")
                    })
            })
            .transpose()?,
    ))
}

fn direct_origin_fixture_route() -> FixtureRoute {
    FixtureRoute::Direct {
        target: FixtureDirectConnectTarget::Origin,
    }
}

fn direct_endpoint_fixture_route(
    id: &str,
    host: &str,
    port: u16,
    transport: FixtureDirectEndpointTransport,
) -> FixtureRoute {
    FixtureRoute::Direct {
        target: FixtureDirectConnectTarget::Endpoint {
            id: id.into(),
            host: host.into(),
            port,
            transport,
            upstream_authority: None,
        },
    }
}

fn use_direct_endpoint(input: &mut FixtureForwardingPlanInput, id: &str) {
    use_system_roots(input);
    input.route = direct_endpoint_fixture_route(
        id,
        "10.40.0.17",
        8443,
        FixtureDirectEndpointTransport::Https,
    );
}

fn use_direct_endpoint_upstream_authority(input: &mut FixtureForwardingPlanInput) {
    use_direct_endpoint(input, "mutated-upstream-authority-endpoint");
    let FixtureRoute::Direct {
        target: FixtureDirectConnectTarget::Endpoint {
            upstream_authority, ..
        },
    } = &mut input.route
    else {
        unreachable!("direct endpoint helper installs endpoint route")
    };
    *upstream_authority = Some("upstream.example.test".into());
    input.origin_security = FixtureTransportSecurity::SystemRoots {
        authenticated_name: "upstream.example.test".into(),
    };
}

fn use_selected_pool_member(input: &mut FixtureForwardingPlanInput) {
    use_system_roots(input);
    input.route = FixtureRoute::Direct {
        target: FixtureDirectConnectTarget::SelectedPoolMember {
            pool_id: "llm-pool".into(),
            distribution_policy_id: "sticky".into(),
            id: "selected-backend".into(),
            host: "10.40.0.18".into(),
            port: 8443,
            transport: FixtureDirectEndpointTransport::Https,
            upstream_authority: Some("upstream.example.test".into()),
        },
    };
    input.origin_security = FixtureTransportSecurity::SystemRoots {
        authenticated_name: "upstream.example.test".into(),
    };
}

fn use_insecure_tls(input: &mut FixtureForwardingPlanInput) {
    input.route = direct_origin_fixture_route();
    input.origin_security = FixtureTransportSecurity::Insecure {
        authenticated_name: "api.example.test".into(),
    };
}

fn checked_effective_policy(
    value: &FixtureEffectivePolicy,
) -> Result<http_access_types::EffectivePolicy, &'static str> {
    Ok(match value {
        FixtureEffectivePolicy::Default => http_access_types::EffectivePolicy::Default,
        FixtureEffectivePolicy::Rule { rule_id, ordinal } => {
            http_access_types::EffectivePolicy::Rule {
                id: http_access_types::StableId::new(rule_id.clone())
                    .map_err(|_| "effective policy")?,
                ordinal: *ordinal,
            }
        }
    })
}

fn checked_reason_category(
    value: FixtureReasonCategory,
) -> http_access_types::DecisionReasonCategory {
    match value {
        FixtureReasonCategory::Policy => http_access_types::DecisionReasonCategory::Policy,
        FixtureReasonCategory::Provider => http_access_types::DecisionReasonCategory::Provider,
        FixtureReasonCategory::ProviderFailure => {
            http_access_types::DecisionReasonCategory::ProviderFailure
        }
        FixtureReasonCategory::Loop => http_access_types::DecisionReasonCategory::Loop,
        FixtureReasonCategory::InvalidPlan => {
            http_access_types::DecisionReasonCategory::InvalidPlan
        }
        FixtureReasonCategory::Expired => http_access_types::DecisionReasonCategory::Expired,
        FixtureReasonCategory::Audit => http_access_types::DecisionReasonCategory::Audit,
        FixtureReasonCategory::Transport => http_access_types::DecisionReasonCategory::Transport,
    }
}

fn checked_provenance(
    value: &FixtureDecisionProvenance,
) -> Result<http_access_types::DecisionProvenance, &'static str> {
    Ok(http_access_types::DecisionProvenance::new(
        http_access_types::PolicyGeneration::new(value.policy_generation)
            .map_err(|_| "policy generation")?,
        checked_effective_policy(&value.effective_policy)?,
        http_access_types::DecisionReason::new(
            checked_reason_category(value.reason_category),
            value.reason_code,
        ),
        value
            .trace_id
            .as_ref()
            .map(|id| http_access_types::StableId::new(id.clone()))
            .transpose()
            .map_err(|_| "trace id")?,
    ))
}

fn checked_credentials(
    identity: &http_access_types::SnapshotIdentity,
    values: &[FixtureCredentialMutation],
) -> Result<Vec<http_access_types::CredentialMutation>, &'static str> {
    values
        .iter()
        .map(|value| match value {
            FixtureCredentialMutation::Bearer {
                credential,
                transport_requirement,
            } => Ok(http_access_types::CredentialMutation::bearer(
                checked_reference(identity, credential, http_access_types::CredentialRef::new)?,
                transport_requirement.checked(),
            )),
            FixtureCredentialMutation::Basic {
                username,
                password,
                transport_requirement,
            } => http_access_types::CredentialMutation::basic(
                username.clone(),
                checked_reference(identity, password, http_access_types::CredentialRef::new)?,
                transport_requirement.checked(),
            )
            .map_err(|_| "basic credential mutation"),
            FixtureCredentialMutation::CustomHeader {
                name,
                credential,
                transport_requirement,
            } => http_access_types::CredentialMutation::custom_header(
                http_access_types::HeaderName::new(name.clone())
                    .map_err(|_| "credential header")?,
                checked_reference(identity, credential, http_access_types::CredentialRef::new)?,
                transport_requirement.checked(),
            )
            .map_err(|_| "custom credential mutation"),
        })
        .collect()
}

fn build_plan(
    input: &FixtureForwardingPlanInput,
    changed: Option<FixturePlanField>,
) -> Result<http_access_types::ForwardingPlan, &'static str> {
    http_access_types::ForwardingPlan::new(checked_plan_input(input, changed)?)
        .map_err(|_| "forwarding plan")
}

fn checked_plan_input(
    input: &FixtureForwardingPlanInput,
    changed: Option<FixturePlanField>,
) -> Result<http_access_types::ForwardingPlanInput, &'static str> {
    let mut input = input.clone();
    mutate_plan_input(&mut input, changed);

    let identity = http_access_types::SnapshotIdentity::new();
    let request_binding = if changed == Some(FixturePlanField::RequestBinding) {
        http_access_types::RequestBinding::from_wire(&"0".repeat(64))
    } else {
        http_access_types::RequestBinding::from_wire(input.request_binding.as_str())
    }
    .map_err(|_| "request binding")?;
    let request_limits = checked_limits(input.request_body.limits)?;
    let response_limits = checked_limits(input.response.limits)?;
    let request_body = http_access_types::RequestBodyPolicy::new(
        fixture_body_representation(input.request_body.representation),
        request_limits,
        match input.request_body.trailer_policy {
            FixtureTrailerPolicy::Deny => http_access_types::TrailerPolicy::Deny,
            FixtureTrailerPolicy::Allow => http_access_types::TrailerPolicy::Allow,
        },
    )
    .map_err(|_| "request body")?;
    let response = http_access_types::ResponsePolicy::new(
        response_limits,
        input.response.idle_ms,
        http_access_types::RedirectPolicy::ReturnToCaller,
    )
    .map_err(|_| "response")?;
    let redaction = input
        .redaction
        .as_ref()
        .map(|value| checked_reference(&identity, value, http_access_types::RedactionRef::new))
        .transpose()?;
    let capture = input
        .capture
        .as_ref()
        .map(|value| {
            http_access_types::CaptureIntent::new(
                checked_reference(
                    &identity,
                    &value.reference,
                    http_access_types::CaptureRef::new,
                )?,
                checked_limits(value.limits)?,
            )
            .map_err(|_| "capture")
        })
        .transpose()?;
    let upgrade = match &input.upgrade {
        FixtureUpgrade::None => http_access_types::UpgradePolicy::Deny,
        FixtureUpgrade::Websocket => http_access_types::UpgradePolicy::WebSocket,
        FixtureUpgrade::Other { protocol } => http_access_types::UpgradePolicy::Opaque(
            http_access_types::UpgradeProtocol::new(protocol.clone()).map_err(|_| "upgrade")?,
        ),
    };
    Ok(http_access_types::ForwardingPlanInput {
        snapshot_identity: identity.clone(),
        request_binding,
        origin: http_access_url::canonicalize_http_url(&input.origin).map_err(|_| "origin")?,
        origin_protocol: match input.origin_protocol {
            FixtureHttpProtocol::Http1 => http_access_types::HttpProtocol::Http1,
            FixtureHttpProtocol::Http2 => http_access_types::HttpProtocol::Http2,
        },
        route: checked_route(&identity, &input.route)?,
        origin_security: checked_transport_security(&identity, &input.origin_security)?,
        managed_network_policy: input
            .managed_network_policy
            .as_ref()
            .map(|value| {
                http_access_types::ManagedNetworkPolicyRef::new(
                    identity.clone(),
                    http_access_types::StableId::new(value.id.clone())
                        .map_err(|_| "reference id")?,
                    value.version,
                    http_access_types::ManagedNetworkPolicyBinding::from_bytes(
                        value.binding.to_bytes(),
                    ),
                )
                .map_err(|_| "reference")
            })
            .transpose()?,
        timeouts: http_access_types::StageTimeouts::new(
            input.timeouts.connect_ms,
            input.timeouts.response_head_ms,
            input.timeouts.body_idle_ms,
            input.timeouts.upgrade_idle_ms,
        )
        .map_err(|_| "timeouts")?,
        request_body,
        response,
        request_mutation_batches: checked_mutation_batches(&input.request_mutations)?,
        response_mutation_batches: checked_mutation_batches(&input.response_mutations)?,
        redaction,
        capture,
        upgrade,
        provenance: checked_provenance(&input.provenance)?,
        credential_mutations: checked_credentials(&identity, &input.credential_mutations)?,
    })
}

fn transport_path_variant(
    route: &http_access_types::Route,
) -> Result<http_access_types::Route, &'static str> {
    use http_access_types::{
        DirectConnectTarget, DirectEndpointDefinition, Route, SelectedDirectEndpoint,
        TransportMember, TransportMemberId, TransportPool, TransportPoolId,
    };
    let target = route.direct_target().ok_or("direct route")?;
    let endpoint = target.named_endpoint().ok_or("named endpoint")?;
    let member = TransportMember::new(
        TransportMemberId::new("edge-2").map_err(|_| "transport member")?,
        endpoint.endpoint().clone(),
        false,
    );
    let pool = TransportPool::new(
        TransportPoolId::new("cluster").map_err(|_| "transport pool")?,
        vec![member],
    )
    .map_err(|_| "transport pool")?;
    let definition = DirectEndpointDefinition::pooled(
        endpoint.id().clone(),
        pool,
        endpoint.transport(),
        endpoint.upstream_authority().ok_or("authority")?.clone(),
    );
    let path = definition.paths()[0].clone();
    Ok(match target {
        DirectConnectTarget::SelectedPoolMember(selected) => {
            Route::selected_pool_member(SelectedDirectEndpoint::new(
                selected.pool_id().clone(),
                selected.distribution_policy_id().clone(),
                path,
            ))
        }
        DirectConnectTarget::Endpoint(_) => Route::direct_endpoint(path),
        DirectConnectTarget::Origin => return Err("named endpoint"),
    })
}

fn use_mutation_append_replace(input: &mut FixtureForwardingPlanInput) {
    input.request_mutations = vec![FixtureHeaderMutation {
        operation: FixtureMutationOperation::Append,
        condition: FixtureMutationCondition::IfAbsent,
        name: "x-mode".into(),
        values_hex: vec![UpperHex {
            encoded: "617070656E646564".into(),
            bytes: b"appended".to_vec(),
        }],
        search_hex: None,
        replacement_hex: None,
    }];
    input.response_mutations = vec![FixtureHeaderMutation {
        operation: FixtureMutationOperation::Replace,
        condition: FixtureMutationCondition::Always,
        name: "server".into(),
        values_hex: Vec::new(),
        search_hex: Some(UpperHex {
            encoded: "70726976617465".into(),
            bytes: b"private".to_vec(),
        }),
        replacement_hex: Some(UpperHex {
            encoded: "7075626C6963".into(),
            bytes: b"public".to_vec(),
        }),
    }];
}

fn build_plan_variant(
    base: &FixtureForwardingPlanInput,
    variant: FixturePlanVariant,
) -> Result<http_access_types::ForwardingPlan, &'static str> {
    let mut input = base.clone();
    match variant {
        FixturePlanVariant::TlsDisabledHttp => use_cleartext_http(&mut input),
        FixturePlanVariant::TlsSystemRootsDirect => use_system_roots(&mut input),
        FixturePlanVariant::DirectEndpoint => {
            use_direct_endpoint(&mut input, "mutated-direct-endpoint");
        }
        FixturePlanVariant::DirectEndpointAlias => {
            use_direct_endpoint(&mut input, "mutated-direct-endpoint-alias");
        }
        FixturePlanVariant::DirectEndpointHttp => use_http_direct_endpoint(&mut input),
        FixturePlanVariant::DirectEndpointUpstreamAuthority
        | FixturePlanVariant::DirectTransportPath => {
            use_direct_endpoint_upstream_authority(&mut input);
        }
        FixturePlanVariant::SelectedPoolMember | FixturePlanVariant::SelectedTransportPath => {
            use_selected_pool_member(&mut input);
        }
        FixturePlanVariant::TlsSystemAndCustomRootsDirect => {
            input.route = direct_origin_fixture_route();
            use_system_and_custom_roots(&mut input)?;
        }
        FixturePlanVariant::TlsInsecureHttps => use_insecure_tls(&mut input),
        FixturePlanVariant::TrailerAllowPreserved => {
            input.request_body.representation = FixtureBodyRepresentation::PreservedContentCoded;
            input.request_body.trailer_policy = FixtureTrailerPolicy::Allow;
            input.request_body.limits.trailer_count = 4;
            input.request_body.limits.trailer_bytes = 128;
            input.upgrade = FixtureUpgrade::None;
        }
        FixturePlanVariant::BodyCanonicalIdentityNoUpgrade => {
            input.request_body.representation = FixtureBodyRepresentation::CanonicalIdentity;
            input.request_body.trailer_policy = FixtureTrailerPolicy::Deny;
            input.upgrade = FixtureUpgrade::None;
        }
        FixturePlanVariant::UpgradeWebsocket => {
            input.origin_protocol = FixtureHttpProtocol::Http1;
            input.upgrade = FixtureUpgrade::Websocket;
        }
        FixturePlanVariant::CredentialBasic => {
            input.credential_mutations = vec![FixtureCredentialMutation::Basic {
                username: "service-user".into(),
                password: FixtureOpaqueRef {
                    id: "cred-password".into(),
                    version: 13,
                },
                transport_requirement: FixtureCredentialTransportRequirement::TlsRequired,
            }];
        }
        FixturePlanVariant::MutationAppendReplace => use_mutation_append_replace(&mut input),
        FixturePlanVariant::EffectiveDefault => {
            input.provenance.effective_policy = FixtureEffectivePolicy::Default;
        }
        FixturePlanVariant::ReasonPolicy => {
            input.provenance.reason_category = FixtureReasonCategory::Policy;
        }
        FixturePlanVariant::ReasonProviderFailure => {
            input.provenance.reason_category = FixtureReasonCategory::ProviderFailure;
        }
        FixturePlanVariant::ReasonLoop => {
            input.provenance.reason_category = FixtureReasonCategory::Loop;
        }
        FixturePlanVariant::ReasonInvalidPlan => {
            input.provenance.reason_category = FixtureReasonCategory::InvalidPlan;
        }
        FixturePlanVariant::ReasonExpired => {
            input.provenance.reason_category = FixtureReasonCategory::Expired;
        }
        FixturePlanVariant::ReasonAudit => {
            input.provenance.reason_category = FixtureReasonCategory::Audit;
        }
        FixturePlanVariant::ReasonTransport => {
            input.provenance.reason_category = FixtureReasonCategory::Transport;
        }
    }
    let mut checked = checked_plan_input(&input, None)?;
    if matches!(
        variant,
        FixturePlanVariant::DirectTransportPath | FixturePlanVariant::SelectedTransportPath
    ) {
        checked.route = transport_path_variant(&checked.route)?;
    }
    http_access_types::ForwardingPlan::new(checked).map_err(|_| "forwarding plan")
}

fn use_cleartext_http(input: &mut FixtureForwardingPlanInput) {
    input.origin = "http://api.example.test/v1/items?mode=full".into();
    input.route = direct_origin_fixture_route();
    input.origin_security = FixtureTransportSecurity::Cleartext;
    for mutation in &mut input.credential_mutations {
        let transport_requirement = match mutation {
            FixtureCredentialMutation::Bearer {
                transport_requirement,
                ..
            }
            | FixtureCredentialMutation::Basic {
                transport_requirement,
                ..
            }
            | FixtureCredentialMutation::CustomHeader {
                transport_requirement,
                ..
            } => transport_requirement,
        };
        *transport_requirement = FixtureCredentialTransportRequirement::CleartextAllowed;
    }
}

fn use_http_direct_endpoint(input: &mut FixtureForwardingPlanInput) {
    use_cleartext_http(input);
    input.route = direct_endpoint_fixture_route(
        "mutated-http-endpoint",
        "10.40.0.17",
        8080,
        FixtureDirectEndpointTransport::Http,
    );
}

fn use_system_roots(input: &mut FixtureForwardingPlanInput) {
    input.route = direct_origin_fixture_route();
    input.origin_security = FixtureTransportSecurity::SystemRoots {
        authenticated_name: "api.example.test".into(),
    };
}

fn use_system_and_custom_roots(input: &mut FixtureForwardingPlanInput) -> Result<(), &'static str> {
    let FixtureTransportSecurity::CustomRoots {
        authenticated_name,
        reference,
    } = input.origin_security.clone()
    else {
        return Err("system and custom roots base");
    };
    input.origin_security = FixtureTransportSecurity::SystemAndCustomRoots {
        authenticated_name,
        reference,
    };
    Ok(())
}

fn build_release_binding(
    input: &FixtureReleaseHandleInput,
) -> Result<(Vec<u8>, http_access_types::ReleaseHandleBinding), &'static str> {
    let context = &input.context;
    let identity = http_access_types::SnapshotIdentity::new();
    let origin = http_access_url::canonicalize_http_url(&context.origin).map_err(|_| "origin")?;
    let route = checked_route(&identity, &context.route)?;
    let origin_security = checked_transport_security(&identity, &context.origin_security)?;
    let nonce = *http_access_types::RequestBinding::from_wire(context.nonce.as_str())
        .map_err(|_| "nonce")?
        .as_bytes();
    let deployment_id = http_access_types::StableId::new(context.deployment_id.clone())
        .map_err(|_| "deployment ID")?;
    let workload_id =
        http_access_types::StableId::new(context.workload_id.clone()).map_err(|_| "workload ID")?;
    let trusted_enforcer_id = http_access_types::StableId::new(context.trusted_enforcer_id.clone())
        .map_err(|_| "trusted enforcer ID")?;
    let credential_id = http_access_types::StableId::new(input.credential_id.clone())
        .map_err(|_| "credential ID")?;
    let handle_id =
        http_access_types::StableId::new(input.handle_id.clone()).map_err(|_| "handle ID")?;
    let binding_input = http_access_types::ReleaseHandleBindingInput {
        request_binding: http_access_types::RequestBinding::from_wire(
            context.request_binding.as_str(),
        )
        .map_err(|_| "request binding")?,
        plan_binding: http_access_types::PlanBinding::from_wire(context.plan_binding.as_str())
            .map_err(|_| "plan binding")?,
        deployment_id: &deployment_id,
        workload_id: &workload_id,
        trusted_enforcer_id: &trusted_enforcer_id,
        policy_generation: http_access_types::PolicyGeneration::new(context.policy_generation)
            .map_err(|_| "policy generation")?,
        credential_id: &credential_id,
        material_version: input.material_version,
        handle_id: &handle_id,
        handle_version: input.handle_version,
        origin: &origin,
        route: &route,
        origin_security: &origin_security,
        nonce,
        expires_at_unix_ms: context.expires_at_unix_ms,
    };
    let bytes = http_access_types::ReleaseHandleBinding::canonical_bytes(binding_input)
        .map_err(|_| "release canonical bytes")?;
    let binding = http_access_types::ReleaseHandleBinding::compute(binding_input)
        .map_err(|_| "release binding")?;
    Ok((bytes, binding))
}

fn build_audit_binding(
    input: &FixtureAuditEventInput,
) -> Result<(Vec<u8>, http_access_types::AuditEventBinding), &'static str> {
    let context = &input.context;
    let identity = http_access_types::SnapshotIdentity::new();
    let origin = http_access_url::canonicalize_http_url(&context.origin).map_err(|_| "origin")?;
    let route = checked_route(&identity, &context.route)?;
    let origin_security = checked_transport_security(&identity, &context.origin_security)?;
    let releases = input
        .release_handle_bindings
        .iter()
        .map(|binding| {
            http_access_types::ReleaseHandleBinding::from_wire(binding.as_str())
                .map_err(|_| "release binding")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let nonce = *http_access_types::RequestBinding::from_wire(context.nonce.as_str())
        .map_err(|_| "nonce")?
        .as_bytes();
    let event_id =
        http_access_types::StableId::new(input.event_id.clone()).map_err(|_| "event ID")?;
    let deployment_id = http_access_types::StableId::new(context.deployment_id.clone())
        .map_err(|_| "deployment ID")?;
    let workload_id =
        http_access_types::StableId::new(context.workload_id.clone()).map_err(|_| "workload ID")?;
    let trusted_enforcer_id = http_access_types::StableId::new(context.trusted_enforcer_id.clone())
        .map_err(|_| "trusted enforcer ID")?;
    let binding_input = http_access_types::AuditEventBindingInput {
        event_id: &event_id,
        request_binding: http_access_types::RequestBinding::from_wire(
            context.request_binding.as_str(),
        )
        .map_err(|_| "request binding")?,
        plan_binding: http_access_types::PlanBinding::from_wire(context.plan_binding.as_str())
            .map_err(|_| "plan binding")?,
        release_handle_bindings: &releases,
        policy_generation: http_access_types::PolicyGeneration::new(context.policy_generation)
            .map_err(|_| "policy generation")?,
        deployment_id: &deployment_id,
        workload_id: &workload_id,
        trusted_enforcer_id: &trusted_enforcer_id,
        nonce,
        origin: &origin,
        route: &route,
        origin_security: &origin_security,
        expires_at_unix_ms: context.expires_at_unix_ms,
        request_revision: input.request_revision,
        body_representation: fixture_body_representation(input.body_representation),
    };
    let bytes = http_access_types::AuditEventBinding::canonical_bytes(binding_input)
        .map_err(|_| "audit canonical bytes")?;
    let binding = http_access_types::AuditEventBinding::compute(binding_input)
        .map_err(|_| "audit binding")?;
    Ok((bytes, binding))
}

#[cfg(test)]
fn checked_terminal_result(
    result: FixtureTerminalAuditResult,
) -> http_access_types::TerminalAuditResult {
    let reason = |reason: FixtureDecisionReason| {
        http_access_types::DecisionReason::new(
            checked_reason_category(reason.category),
            reason.code,
        )
    };
    match result {
        FixtureTerminalAuditResult::Completed => http_access_types::TerminalAuditResult::Completed,
        FixtureTerminalAuditResult::Failed { reason: value } => {
            http_access_types::TerminalAuditResult::Failed {
                reason: reason(value),
            }
        }
        FixtureTerminalAuditResult::Cancelled { reason: value } => {
            http_access_types::TerminalAuditResult::Cancelled {
                reason: reason(value),
            }
        }
    }
}

#[cfg(test)]
fn build_terminal_audit_binding(
    started_event_binding: http_access_types::AuditEventBinding,
    result: FixtureTerminalAuditResult,
) -> Result<(Vec<u8>, http_access_types::TerminalAuditEventBinding), &'static str> {
    let input = http_access_types::TerminalAuditEventBindingInput {
        started_event_binding,
        result: checked_terminal_result(result),
    };
    let bytes = http_access_types::TerminalAuditEventBinding::canonical_bytes(input)
        .map_err(|_| "terminal canonical bytes")?;
    let binding = http_access_types::TerminalAuditEventBinding::compute(input)
        .map_err(|_| "terminal binding")?;
    Ok((bytes, binding))
}

/// Loads the embedded URL canonicalization suite.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema.
pub fn load_url_suite() -> Result<FixtureSuite<UrlCase>, FixtureError> {
    load(include_str!("../data/url.json"))
}

/// Loads the embedded authority-reconciliation suite.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema.
pub fn load_authority_suite() -> Result<FixtureSuite<AuthorityCase>, FixtureError> {
    load(include_str!("../data/authority.json"))
}

/// Loads the embedded canonical matching suite.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema.
pub fn load_matching_suite() -> Result<FixtureSuite<MatchCase>, FixtureError> {
    load(include_str!("../data/matching.json"))
}

/// Loads the embedded raw HTTP/1 framing suite.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema.
pub fn load_raw_h1_suite() -> Result<FixtureSuite<RawH1Case>, FixtureError> {
    load(include_str!("../data/raw-h1.json"))
}

/// Loads the embedded raw HTTP/2 field suite.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema.
pub fn load_raw_h2_suite() -> Result<FixtureSuite<RawH2Case>, FixtureError> {
    load(include_str!("../data/raw-h2.json"))
}

/// Loads the embedded HTTP translation suite.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema.
pub fn load_translation_suite() -> Result<FixtureSuite<TranslationCase>, FixtureError> {
    load(include_str!("../data/translation.json"))
}

/// Loads authored-order header-mutation cases.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema or bounds.
pub fn load_header_mutation_suite() -> Result<FixtureSuite<HeaderMutationCase>, FixtureError> {
    load_validated(include_str!("../data/header-mutations.json"))
}

/// Loads adapter-neutral policy cursor scenarios.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema or bounds.
pub fn load_cursor_scenario_suite() -> Result<FixtureSuite<CursorScenarioCase>, FixtureError> {
    load_validated(include_str!("../data/cursor-scenarios.json"))
}

/// Loads complete adapter-neutral ACL decision and pass-resume scenarios.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema or bounds.
pub fn load_acl_evaluation_suite() -> Result<FixtureSuite<AclEvaluationCase>, FixtureError> {
    load_validated(include_str!("../data/acl-evaluation.json"))
}

/// Loads canonical request-binding literals.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema or bounds.
pub fn load_request_binding_suite() -> Result<FixtureSuite<RequestBindingCase>, FixtureError> {
    load_validated(include_str!("../data/request-bindings.json"))
}

/// Loads complete replay and forbidden partial request body states.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema or bounds.
pub fn load_request_body_state_suite() -> Result<FixtureSuite<RequestBodyStateCase>, FixtureError> {
    load_validated(include_str!("../data/request-body-states.json"))
}

/// Loads the representative forwarding-plan binding and field-sensitivity corpus.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema or bounds.
pub fn load_plan_binding_suite() -> Result<FixtureSuite<PlanBindingCase>, FixtureError> {
    load_validated(include_str!("../data/plan-bindings.json"))
}

/// Loads canonical literals for every reviewed nested forwarding-plan variant.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture is invalid or omits a reviewed variant.
pub fn load_plan_variant_suite() -> Result<FixtureSuite<PlanVariantCase>, FixtureError> {
    let suite: FixtureSuite<PlanVariantCase> =
        load_validated(include_str!("../data/plan-variants.json"))?;
    let mut variants = HashSet::with_capacity(suite.cases().len());
    if suite.cases().len() != FixturePlanVariant::ALL.len()
        || suite
            .cases()
            .iter()
            .any(|case| !variants.insert(case.variant))
        || FixturePlanVariant::ALL
            .iter()
            .any(|variant| !variants.contains(variant))
    {
        return Err(FixtureError::CaseData {
            id: "plan-variants".into(),
            field: "complete unique variant set",
        });
    }
    let bases = load_plan_binding_suite()?;
    for case in suite.cases() {
        let base = bases
            .cases()
            .iter()
            .find(|base| base.id == case.base_case_id)
            .ok_or_else(|| FixtureError::CaseData {
                id: case.id.clone(),
                field: "plan variant base",
            })?;
        let plan = build_plan_variant(&base.input, case.variant).map_err(|field| {
            FixtureError::CaseData {
                id: case.id.clone(),
                field,
            }
        })?;
        if plan
            .canonical_binding_bytes()
            .map_err(|_| FixtureError::CaseData {
                id: case.id.clone(),
                field: "plan variant canonical bytes",
            })?
            != case.expected.canonical_hex.as_bytes()
            || plan.binding().to_wire() != case.expected.digest.as_str()
        {
            return Err(FixtureError::CaseData {
                id: case.id.clone(),
                field: "plan variant literal",
            });
        }
    }
    Ok(suite)
}

/// Loads release-handle and audit-event binding security literals.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema or bounds.
pub fn load_security_binding_suite() -> Result<FixtureSuite<SecurityBindingCase>, FixtureError> {
    load_validated(include_str!("../data/security-bindings.json"))
}

/// Loads strict managed-wire accept/reject shapes.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema or bounds.
pub fn load_managed_wire_suite() -> Result<FixtureSuite<ManagedWireCase>, FixtureError> {
    load_validated(include_str!("../data/managed-wire.json"))
}

/// Loads malformed canonical byte vectors.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema or bounds.
pub fn load_canonical_negative_suite() -> Result<FixtureSuite<CanonicalNegativeCase>, FixtureError>
{
    load_validated(include_str!("../data/canonical-negatives.json"))
}

/// Loads the authoritative bounded redaction corpus.
///
/// # Errors
///
/// Returns [`FixtureError`] if the committed fixture violates its strict schema or bounds.
pub fn load_redaction_suite() -> Result<FixtureSuite<RedactionCase>, FixtureError> {
    load(include_str!("../data/redaction.json"))
}

/// Loads the embedded bounded entity-decoding suite.
///
/// # Errors
///
/// Returns [`FixtureError`] when the embedded document is invalid.
pub fn load_entity_decoding_suite() -> Result<FixtureSuite<EntityDecodingCase>, FixtureError> {
    load_validated(include_str!("../data/entity-decoding.json"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_access_types::{HttpScheme, HttpVersion, IngressMode};
    use http_access_url::{
        AuthorityError, CanonicalConnectTarget, CanonicalRequestTarget, CompiledUrlPattern,
        ConnectTargetEvidence, RequestAuthorityEvidence, RequestMethod, RequestTargetEvidence,
        UrlError, canonicalize_http_url, canonicalize_http_url_from_parts,
        canonicalize_tls_server_name, reconcile_connect_sni, reconcile_connect_target,
        reconcile_request_target,
    };

    #[allow(clippy::many_single_char_names, clippy::unreadable_literal)]
    fn sha256_reference(input: &[u8]) -> [u8; 32] {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut state = [
            0x6a09e667_u32,
            0xbb67ae85,
            0x3c6ef372,
            0xa54ff53a,
            0x510e527f,
            0x9b05688c,
            0x1f83d9ab,
            0x5be0cd19,
        ];
        let bit_len = (input.len() as u64) * 8;
        let mut padded = input.to_vec();
        padded.push(0x80);
        while padded.len() % 64 != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in padded.as_chunks::<64>().0 {
            let mut schedule = [0_u32; 64];
            for (word, bytes) in schedule.iter_mut().zip(chunk.as_chunks::<4>().0) {
                *word = u32::from_be_bytes(*bytes);
            }
            let mut index = 16;
            while index < 64 {
                let s0 = schedule[index - 15].rotate_right(7)
                    ^ schedule[index - 15].rotate_right(18)
                    ^ (schedule[index - 15] >> 3);
                let s1 = schedule[index - 2].rotate_right(17)
                    ^ schedule[index - 2].rotate_right(19)
                    ^ (schedule[index - 2] >> 10);
                schedule[index] = schedule[index - 16]
                    .wrapping_add(s0)
                    .wrapping_add(schedule[index - 7])
                    .wrapping_add(s1);
                index += 1;
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
            for (&word, &constant) in schedule.iter().zip(&K) {
                let sum1 = h
                    .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                    .wrapping_add((e & f) ^ ((!e) & g))
                    .wrapping_add(constant)
                    .wrapping_add(word);
                let sum0 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                    .wrapping_add((a & b) ^ (a & c) ^ (b & c));
                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(sum1);
                d = c;
                c = b;
                b = a;
                a = sum1.wrapping_add(sum0);
            }
            for (target, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
                *target = target.wrapping_add(value);
            }
        }
        let mut digest = [0_u8; 32];
        for (bytes, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(state) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        digest
    }

    fn lower_hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;

        bytes.iter().fold(
            String::with_capacity(bytes.len() * 2),
            |mut encoded, byte| {
                write!(encoded, "{byte:02x}").unwrap();
                encoded
            },
        )
    }

    fn assert_expected_sha(expected: &FixtureRequestBindingExpected) {
        assert_eq!(
            lower_hex(&sha256_reference(expected.canonical_hex.as_bytes())),
            expected.digest.as_str()
        );
    }

    #[test]
    fn every_embedded_suite_loads_with_unique_stable_ids() {
        assert_ne!(load_url_suite().unwrap().cases(), []);
        assert_ne!(load_authority_suite().unwrap().cases(), []);
        assert_ne!(load_matching_suite().unwrap().cases(), []);
        assert_ne!(load_raw_h1_suite().unwrap().cases(), []);
        assert_ne!(load_raw_h2_suite().unwrap().cases(), []);
        assert_ne!(load_translation_suite().unwrap().cases(), []);
        assert_ne!(load_header_mutation_suite().unwrap().cases(), []);
        assert_ne!(load_cursor_scenario_suite().unwrap().cases(), []);
        assert_ne!(load_acl_evaluation_suite().unwrap().cases(), []);
        assert_ne!(load_request_binding_suite().unwrap().cases(), []);
        assert_ne!(load_request_body_state_suite().unwrap().cases(), []);
        assert_ne!(load_plan_binding_suite().unwrap().cases(), []);
        assert_ne!(load_plan_variant_suite().unwrap().cases(), []);
        assert_ne!(load_security_binding_suite().unwrap().cases(), []);
        assert_ne!(load_managed_wire_suite().unwrap().cases(), []);
        assert_ne!(load_canonical_negative_suite().unwrap().cases(), []);
        assert_ne!(load_redaction_suite().unwrap().cases(), []);
        assert_ne!(load_entity_decoding_suite().unwrap().cases(), []);
    }

    #[test]
    fn asserted_subject_fields_bind_exactly_and_cannot_move_to_another_identity() {
        let cases = load_request_binding_suite().unwrap().into_cases();
        let assertions: Vec<_> = cases
            .iter()
            .filter(|case| case.id.starts_with("asserted_subject_"))
            .collect();
        assert_eq!(assertions.len(), 10);
        let mut bindings = HashSet::new();
        for case in &assertions {
            assert!(
                bindings.insert(case.expected.digest.as_str()),
                "{}",
                case.id
            );
            assert!(
                case.expected
                    .canonical_hex
                    .as_bytes()
                    .starts_with(b"access-runtime/request-binding/v4\0")
            );
        }
        let base = assertions
            .iter()
            .find(|case| case.id == "asserted_subject_human")
            .unwrap();
        let identity = checked_request_identity(&base.input.identity).unwrap();
        let evidence =
            checked_request_assertion(base.input.asserted_subject.as_ref().unwrap(), &identity)
                .unwrap();
        let facts = http_access_types::InterceptedRequestFacts::new(
            http_access_types::IngressMode::OriginHttps,
            http_access_types::HttpVersion::Http11,
            http_access_types::HttpMethod::new("GET").unwrap(),
            http_access_url::canonicalize_http_url("https://example.test/").unwrap(),
            vec![],
            http_access_types::BodyMetadata::new(http_access_types::BodyFraming::None),
            None,
        )
        .unwrap();
        let wrong_identity =
            access_identity::identity_binding(&access_identity::IdentityContext::Anonymous)
                .unwrap();
        assert_eq!(
            http_access_types::RequestBinding::compute(http_access_types::RequestBindingInput {
                facts: &facts,
                peer_ip: "192.0.2.1".parse().unwrap(),
                sensitive_header_presence: &[],
                revision: 0,
                body_representation: http_access_types::BodyRepresentation::PreservedContentCoded,
                body_observation: http_access_types::BodyObservation::unobserved(),
                identity_binding: &wrong_identity,
                execution_context: None,
                asserted_subject: Some(&evidence),
                request_trailers_declared: false,
            }),
            Err(http_access_types::BindingError::InvalidInput)
        );
    }

    #[test]
    fn header_mutation_corpus_matches_transactional_contract() {
        for case in load_header_mutation_suite().unwrap().into_cases() {
            let fields = checked_fields(&case.initial).unwrap();
            let mutations = case
                .mutations
                .iter()
                .map(checked_mutation)
                .collect::<Result<Vec<_>, _>>();
            let actual = mutations.and_then(|mutations| {
                let batches = if mutations.is_empty() {
                    Vec::new()
                } else {
                    vec![http_access_types::HeaderMutationBatch::new(mutations)?]
                };
                http_access_types::apply_header_mutation_batches(&fields, &batches)
            });
            match (actual, case.expected) {
                (Ok(actual), HeaderMutationOutcome::Accepted { fields }) => {
                    assert_eq!(actual, checked_fields(&fields).unwrap(), "{}", case.id);
                }
                (Err(actual), HeaderMutationOutcome::Rejected { error }) => {
                    assert_eq!(mutation_error(actual), error, "{}", case.id);
                }
                (Ok(_), HeaderMutationOutcome::Rejected { error }) => {
                    panic!("{}: expected {error:?}", case.id);
                }
                (Err(actual), HeaderMutationOutcome::Accepted { .. }) => {
                    panic!("{}: unexpected {actual:?}", case.id);
                }
            }
        }
    }

    fn mutation_error(error: http_access_types::MutationError) -> FixtureMutationError {
        match error {
            http_access_types::MutationError::InvalidShape => FixtureMutationError::InvalidShape,
            http_access_types::MutationError::ForbiddenHeader => {
                FixtureMutationError::ForbiddenHeader
            }
            http_access_types::MutationError::LimitExceeded => FixtureMutationError::LimitExceeded,
            http_access_types::MutationError::InvalidValue => FixtureMutationError::InvalidValue,
            _ => panic!("unrecognized mutation error"),
        }
    }

    #[test]
    fn request_binding_corpus_locks_canonical_bytes_and_digests() {
        for case in load_request_binding_suite().unwrap().into_cases() {
            assert_expected_sha(&case.expected);
            let (bytes, binding) = build_request_binding(&case.input).unwrap();
            assert_eq!(bytes, case.expected.canonical_hex.as_bytes(), "{}", case.id);
            assert_eq!(
                binding.to_wire(),
                case.expected.digest.as_str(),
                "{}",
                case.id
            );
        }
    }

    #[test]
    fn stale_version_three_binding_does_not_match_current_request() {
        let cases = load_request_binding_suite().unwrap().into_cases();
        let case = cases
            .iter()
            .find(|case| case.id == "http11_authenticated_identity")
            .unwrap();
        let (_, current) = build_request_binding(&case.input).unwrap();
        let stale = http_access_types::RequestBinding::from_wire(
            "a3d98a02a1315bf232aefb7835735cf27ff06fbbc529c598f1c14c751adbd09a",
        )
        .unwrap();
        assert_ne!(current, stale);
    }

    #[test]
    fn request_binding_identity_vectors_cover_every_security_fact() {
        const BASE_ID: &str = "http11_authenticated_identity";
        const IDENTITY_CASES: [&str; 11] = [
            "http11_unobserved_declared_body",
            "http11_anonymous_identity",
            BASE_ID,
            "http11_authenticated_principal_authority",
            "http11_authenticated_principal_id",
            "http11_authenticated_principal_kind",
            "http11_authenticated_groups",
            "http11_authenticated_expiry",
            "http11_authenticated_resolver_generation",
            "http11_dynamic_identity",
            "http11_dynamic_identity_stamp",
        ];

        let cases = load_request_binding_suite().unwrap().into_cases();
        let base = cases.iter().find(|case| case.id == BASE_ID).unwrap();
        let mut digests = HashSet::new();
        for id in IDENTITY_CASES {
            let case = cases.iter().find(|case| case.id == id).unwrap();
            let mut normalized = case.input.clone();
            normalized.identity = base.input.identity.clone();
            assert_eq!(
                normalized, base.input,
                "{id} must differ from the authenticated base only by identity"
            );
            assert!(digests.insert(case.expected.digest.as_str()));
        }
        assert_eq!(digests.len(), IDENTITY_CASES.len());

        let authority = cases
            .iter()
            .find(|case| case.id == "http11_authenticated_principal_authority")
            .unwrap();
        let FixtureRequestIdentity::Authenticated {
            principal, groups, ..
        } = &authority.input.identity
        else {
            panic!("authority mutation must remain authenticated");
        };
        assert_eq!(principal.authority, "corp");
        assert!(groups.iter().all(|group| group.authority == "corp"));

        let expiry = cases
            .iter()
            .find(|case| case.id == "http11_authenticated_expiry")
            .unwrap();
        let FixtureRequestIdentity::Authenticated {
            valid_until: Some(valid_until),
            ..
        } = expiry.input.identity
        else {
            panic!("expiry mutation must carry explicit absolute expiry");
        };
        assert_eq!(valid_until.unix_seconds, 2_000_000_000);
        assert_eq!(valid_until.nanoseconds, 123_456_789);
    }

    #[test]
    fn request_binding_dynamic_identity_vectors_are_bound_to_source_and_stamp() {
        fn differing_bytes(left: &[u8], right: &[u8]) -> Vec<usize> {
            assert_eq!(left.len(), right.len());
            (0..left.len())
                .filter(|index| left[*index] != right[*index])
                .collect()
        }

        let cases = load_request_binding_suite().unwrap().into_cases();
        let case = |id: &str| cases.iter().find(|case| case.id == id).unwrap();
        // The static twins are the existing resolver-generation vectors.
        let static_base = case("http11_authenticated_identity");
        let static_changed = case("http11_authenticated_resolver_generation");
        let dynamic_base = case("http11_dynamic_identity");
        let dynamic_changed = case("http11_dynamic_identity_stamp");

        // Each dynamic vector carries exactly the facts and the opaque bytes
        // of its static twin; only the source of those bytes differs.
        for (dynamic, twin) in [
            (dynamic_base, static_base),
            (dynamic_changed, static_changed),
        ] {
            let FixtureRequestIdentity::AuthenticatedDynamic {
                principal,
                groups,
                valid_until,
                stamp,
            } = &dynamic.input.identity
            else {
                panic!("{} must carry a dynamic identity", dynamic.id);
            };
            let FixtureRequestIdentity::Authenticated {
                principal: twin_principal,
                groups: twin_groups,
                valid_until: twin_valid_until,
                resolver_generation,
            } = &twin.input.identity
            else {
                panic!("{} must carry a resolver-generation identity", twin.id);
            };
            assert_eq!(principal, twin_principal);
            assert_eq!(groups, twin_groups);
            assert_eq!(valid_until, twin_valid_until);
            assert_eq!(stamp, resolver_generation);

            // Equal facts and equal opaque bytes still bind differently: the
            // canonical request differs in the one identity state tag byte.
            let dynamic_bytes = dynamic.expected.canonical_hex.as_bytes();
            let twin_bytes = twin.expected.canonical_hex.as_bytes();
            let differing = differing_bytes(dynamic_bytes, twin_bytes);
            assert_eq!(differing.len(), 1, "{}", dynamic.id);
            assert_eq!(
                (twin_bytes[differing[0]], dynamic_bytes[differing[0]]),
                (0x02, 0x03)
            );
            assert_ne!(dynamic.expected.digest, twin.expected.digest);
            assert_ne!(
                checked_request_identity(&dynamic.input.identity).unwrap(),
                checked_request_identity(&twin.input.identity).unwrap()
            );
        }

        // Changing only the stamp changes exactly the 32 opaque bytes.
        let mut same_facts = dynamic_changed.input.clone();
        same_facts.identity = dynamic_base.input.identity.clone();
        assert_eq!(same_facts, dynamic_base.input);
        let (
            FixtureRequestIdentity::AuthenticatedDynamic {
                principal,
                groups,
                valid_until,
                stamp,
            },
            FixtureRequestIdentity::AuthenticatedDynamic {
                principal: changed_principal,
                groups: changed_groups,
                valid_until: changed_valid_until,
                stamp: changed_stamp,
            },
        ) = (
            &dynamic_base.input.identity,
            &dynamic_changed.input.identity,
        )
        else {
            panic!("dynamic vectors must carry dynamic identities");
        };
        assert_eq!(principal, changed_principal);
        assert_eq!(groups, changed_groups);
        assert_eq!(valid_until, changed_valid_until);
        assert_ne!(stamp, changed_stamp);
        let differing = differing_bytes(
            dynamic_base.expected.canonical_hex.as_bytes(),
            dynamic_changed.expected.canonical_hex.as_bytes(),
        );
        assert_eq!(differing.len(), 32);
        assert!(differing.windows(2).all(|pair| pair[1] == pair[0] + 1));
        assert_ne!(
            dynamic_base.expected.digest,
            dynamic_changed.expected.digest
        );
    }

    #[test]
    fn request_identity_fixture_keeps_generation_and_stamp_in_separate_variants() {
        const FACTS: &str = r#""principal":{"authority":"aw","id":"container-a","kind":"service_account"},"groups":[],"valid_until":null"#;
        const OPAQUE: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
        let parse = |state: &str, member: &str| {
            serde_json::from_str::<FixtureRequestIdentity>(&format!(
                r#"{{"state":"{state}",{FACTS},"{member}":"{OPAQUE}"}}"#
            ))
        };
        assert!(matches!(
            parse("authenticated", "resolver_generation"),
            Ok(FixtureRequestIdentity::Authenticated { .. })
        ));
        assert!(matches!(
            parse("authenticated_dynamic", "stamp"),
            Ok(FixtureRequestIdentity::AuthenticatedDynamic { .. })
        ));
        assert!(parse("authenticated", "stamp").is_err());
        assert!(parse("authenticated_dynamic", "resolver_generation").is_err());
        let both = format!(
            r#"{{"state":"authenticated_dynamic",{FACTS},"stamp":"{OPAQUE}","resolver_generation":"{OPAQUE}"}}"#
        );
        assert!(serde_json::from_str::<FixtureRequestIdentity>(&both).is_err());
        let dynamic = parse("authenticated_dynamic", "stamp").unwrap();
        assert_eq!(
            serde_json::to_string(&dynamic).unwrap(),
            format!(r#"{{"state":"authenticated_dynamic",{FACTS},"stamp":"{OPAQUE}"}}"#)
        );
    }

    #[test]
    fn linked_binding_suites_form_one_authenticated_golden_chain() {
        const REQUEST_ID: &str = "http11_authenticated_identity";
        const PLAN_ID: &str = "representative_complete_plan";
        const SECURITY_ID: &str = "release_and_audit_domain_order";

        let request_cases = load_request_binding_suite().unwrap().into_cases();
        let request = request_cases
            .iter()
            .find(|case| case.id == REQUEST_ID)
            .unwrap();
        let (_, request_binding) = build_request_binding(&request.input).unwrap();
        assert_eq!(request_binding.to_wire(), request.expected.digest.as_str());

        let plan_cases = load_plan_binding_suite().unwrap().into_cases();
        let plan = plan_cases.iter().find(|case| case.id == PLAN_ID).unwrap();
        assert_eq!(
            plan.input.request_binding.as_str(),
            request.expected.digest.as_str()
        );
        let built_plan = build_plan(&plan.input, None).unwrap();
        assert_eq!(built_plan.request_binding(), request_binding);
        assert_eq!(
            built_plan.binding().to_wire(),
            plan.expected.digest.as_str()
        );

        for variant in load_plan_variant_suite().unwrap().into_cases() {
            assert_eq!(variant.base_case_id, PLAN_ID, "{}", variant.id);
            let built = build_plan_variant(&plan.input, variant.variant).unwrap();
            assert_eq!(built.request_binding(), request_binding, "{}", variant.id);
        }

        let security_cases = load_security_binding_suite().unwrap().into_cases();
        let security = security_cases
            .iter()
            .find(|case| case.id == SECURITY_ID)
            .unwrap();
        for context in [
            &security.release_handle.context,
            &security.audit_event.context,
        ] {
            assert_eq!(
                context.request_binding.as_str(),
                request.expected.digest.as_str()
            );
            assert_eq!(context.plan_binding.as_str(), plan.expected.digest.as_str());
        }
        let (_, release) = build_release_binding(&security.release_handle).unwrap();
        assert_eq!(
            security
                .audit_event
                .release_handle_bindings
                .iter()
                .map(LowerHexDigest::as_str)
                .collect::<Vec<_>>(),
            vec![release.to_wire()]
        );
        let (_, audit) = build_audit_binding(&security.audit_event).unwrap();
        assert_eq!(audit.to_wire(), security.audit_expected.digest.as_str());
        let (_, terminal) = build_terminal_audit_binding(audit, security.terminal_result).unwrap();
        assert_eq!(
            terminal.to_wire(),
            security.terminal_expected.digest.as_str()
        );
    }

    #[test]
    fn request_body_states_require_complete_replayable_observation() {
        for case in load_request_body_state_suite().unwrap().into_cases() {
            match case.expected {
                RequestBodyStateOutcome::Accepted {
                    expected,
                    replay_chunks_hex,
                } => {
                    assert_expected_sha(&expected);
                    let replay = replay_chunks_hex
                        .iter()
                        .flat_map(UpperHex::as_bytes)
                        .copied()
                        .collect::<Vec<_>>();
                    assert_eq!(
                        replay,
                        case.input.body_observation.complete_bytes().unwrap(),
                        "{}",
                        case.id
                    );
                    assert!(build_request_binding(&case.input).is_ok(), "{}", case.id);
                }
                RequestBodyStateOutcome::Rejected {
                    error: FixtureRequestStateError::PartialBody,
                } => assert_eq!(build_request_binding(&case.input), Err("partial body")),
            }
        }
    }

    #[test]
    fn plan_binding_corpus_covers_every_field() {
        for case in load_plan_binding_suite().unwrap().into_cases() {
            assert_expected_sha(&case.expected);
            let plan = build_plan(&case.input, None).unwrap();
            assert_eq!(
                plan.canonical_binding_bytes().unwrap(),
                case.expected.canonical_hex.as_bytes(),
                "{} canonical bytes",
                case.id
            );
            assert_eq!(plan.binding().to_wire(), case.expected.digest.as_str());
            for mutation in case.field_mutations {
                let changed = build_plan(&case.input, Some(mutation.field)).unwrap();
                assert_eq!(changed.binding().to_wire(), mutation.digest.as_str());
                assert_ne!(changed.binding(), plan.binding(), "{:?}", mutation.field);
            }
        }
    }

    #[test]
    fn plan_variant_corpus_locks_nested_tags_and_payloads() {
        let bases = load_plan_binding_suite().unwrap().into_cases();
        for case in load_plan_variant_suite().unwrap().into_cases() {
            assert_expected_sha(&case.expected);
            let base = bases
                .iter()
                .find(|base| base.id == case.base_case_id)
                .unwrap();
            let plan = build_plan_variant(&base.input, case.variant).unwrap();
            assert_eq!(
                plan.canonical_binding_bytes().unwrap(),
                case.expected.canonical_hex.as_bytes(),
                "{}",
                case.id
            );
            assert_eq!(plan.binding().to_wire(), case.expected.digest.as_str());
        }
    }

    #[test]
    fn direct_endpoint_variants_lock_transport_and_endpoint_identity() {
        fn named(
            plan: &http_access_types::ForwardingPlan,
        ) -> &http_access_types::NamedDirectConnectEndpoint {
            let http_access_types::Route::Direct {
                target: http_access_types::DirectConnectTarget::Endpoint(endpoint),
            } = plan.route()
            else {
                panic!("variant must use one named direct endpoint");
            };
            endpoint
        }

        let base = load_plan_binding_suite().unwrap().into_cases().remove(0);
        let build = |variant| build_plan_variant(&base.input, variant).unwrap();
        let primary = build(FixturePlanVariant::DirectEndpoint);
        let alias = build(FixturePlanVariant::DirectEndpointAlias);
        let http = build(FixturePlanVariant::DirectEndpointHttp);
        let authority = build(FixturePlanVariant::DirectEndpointUpstreamAuthority);
        let selected = build(FixturePlanVariant::SelectedPoolMember);

        let primary_endpoint = named(&primary);
        let alias_endpoint = named(&alias);
        assert_ne!(primary_endpoint.id(), alias_endpoint.id());
        assert_eq!(primary_endpoint.endpoint(), alias_endpoint.endpoint());
        assert_eq!(primary_endpoint.transport(), alias_endpoint.transport());
        assert_ne!(primary.binding(), alias.binding());

        assert_eq!(http.origin().scheme(), http_access_types::HttpScheme::Http);
        assert_eq!(
            named(&http).transport(),
            http_access_types::DirectEndpointTransport::Http
        );
        assert_eq!(
            http.origin_security(),
            &http_access_types::TransportSecurity::Cleartext
        );
        assert_eq!(
            named(&authority)
                .upstream_authority()
                .expect("authority variant must bind the configured override")
                .host()
                .as_str(),
            "upstream.example.test"
        );
        let http_access_types::TransportSecurity::Tls(tls) = authority.origin_security() else {
            panic!("authority variant uses authenticated TLS");
        };
        assert_eq!(tls.authenticated_name().as_str(), "upstream.example.test");

        let http_access_types::Route::Direct {
            target: http_access_types::DirectConnectTarget::SelectedPoolMember(selected),
        } = selected.route()
        else {
            panic!("selected member variant must use one exact pool member");
        };
        assert_eq!(selected.pool_id().as_str(), "llm-pool");
        assert_eq!(selected.distribution_policy_id().as_str(), "sticky");
        assert_eq!(selected.endpoint().id().as_str(), "selected-backend");
        assert_eq!(selected.endpoint().endpoint().host().as_str(), "10.40.0.18");
        assert_eq!(selected.endpoint().endpoint().port().get(), 8443);
        assert_eq!(
            selected
                .endpoint()
                .upstream_authority()
                .expect("selected member binds the configured upstream authority")
                .host()
                .as_str(),
            "upstream.example.test"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn release_and_audit_corpus_locks_domains_and_order() {
        for case in load_security_binding_suite().unwrap().into_cases() {
            for expected in [
                &case.release_expected,
                &case.release_wrong_domain,
                &case.release_wrong_order,
                &case.audit_expected,
                &case.audit_wrong_domain,
                &case.audit_wrong_order,
                &case.terminal_expected,
                &case.terminal_wrong_domain,
                &case.terminal_changed_result,
            ] {
                assert_expected_sha(expected);
            }
            let (release_bytes, release) = build_release_binding(&case.release_handle).unwrap();
            assert_eq!(
                release_bytes,
                case.release_expected.canonical_hex.as_bytes()
            );
            assert_eq!(release.to_wire(), case.release_expected.digest.as_str());
            assert_ne!(release.to_wire(), case.release_wrong_domain.digest.as_str());
            assert_ne!(release.to_wire(), case.release_wrong_order.digest.as_str());

            let release_domain = b"access-runtime/release-handle-binding/v6\0";
            let audit_domain = b"access-runtime/audit-event-binding/v6\0";
            let mut wrong_release_domain = audit_domain.to_vec();
            wrong_release_domain.extend_from_slice(&release_bytes[release_domain.len()..]);
            assert_eq!(
                wrong_release_domain,
                case.release_wrong_domain.canonical_hex.as_bytes()
            );
            let credential = [
                u32::try_from(case.release_handle.credential_id.len())
                    .unwrap()
                    .to_be_bytes()
                    .as_slice(),
                case.release_handle.credential_id.as_bytes(),
                case.release_handle
                    .material_version
                    .to_be_bytes()
                    .as_slice(),
            ]
            .concat();
            let handle = [
                u32::try_from(case.release_handle.handle_id.len())
                    .unwrap()
                    .to_be_bytes()
                    .as_slice(),
                case.release_handle.handle_id.as_bytes(),
                case.release_handle.handle_version.to_be_bytes().as_slice(),
            ]
            .concat();
            let credential_offset = release_bytes
                .windows(credential.len())
                .position(|window| window == credential)
                .unwrap();
            assert_eq!(
                &release_bytes[credential_offset + credential.len()
                    ..credential_offset + credential.len() + handle.len()],
                handle
            );
            let mut wrong_release_order = release_bytes[..credential_offset].to_vec();
            wrong_release_order.extend_from_slice(&handle);
            wrong_release_order.extend_from_slice(&credential);
            wrong_release_order.extend_from_slice(
                &release_bytes[credential_offset + credential.len() + handle.len()..],
            );
            assert_eq!(
                wrong_release_order,
                case.release_wrong_order.canonical_hex.as_bytes()
            );

            let (audit_bytes, audit) = build_audit_binding(&case.audit_event).unwrap();
            assert_eq!(audit_bytes, case.audit_expected.canonical_hex.as_bytes());
            assert_eq!(audit.to_wire(), case.audit_expected.digest.as_str());
            assert_ne!(audit.to_wire(), case.audit_wrong_domain.digest.as_str());
            assert_ne!(audit.to_wire(), case.audit_wrong_order.digest.as_str());

            let mut wrong_audit_domain = release_domain.to_vec();
            wrong_audit_domain.extend_from_slice(&audit_bytes[audit_domain.len()..]);
            assert_eq!(
                wrong_audit_domain,
                case.audit_wrong_domain.canonical_hex.as_bytes()
            );
            let request_offset = audit_domain.len() + 2 + 1 + 4 + case.audit_event.event_id.len();
            let mut wrong_audit_order = audit_bytes[..request_offset].to_vec();
            wrong_audit_order
                .extend_from_slice(&audit_bytes[request_offset + 32..request_offset + 64]);
            wrong_audit_order.extend_from_slice(&audit_bytes[request_offset..request_offset + 32]);
            wrong_audit_order.extend_from_slice(&audit_bytes[request_offset + 64..]);
            assert_eq!(
                wrong_audit_order,
                case.audit_wrong_order.canonical_hex.as_bytes()
            );

            let (terminal_bytes, terminal) =
                build_terminal_audit_binding(audit, case.terminal_result).unwrap();
            assert_eq!(
                terminal_bytes,
                case.terminal_expected.canonical_hex.as_bytes()
            );
            assert_eq!(terminal.to_wire(), case.terminal_expected.digest.as_str());
            assert_ne!(
                terminal.to_wire(),
                case.terminal_wrong_domain.digest.as_str()
            );
            assert_ne!(
                terminal.to_wire(),
                case.terminal_changed_result.digest.as_str()
            );
            let terminal_domain = b"access-runtime/terminal-audit-event-binding/v1\0";
            let mut wrong_terminal_domain = audit_domain.to_vec();
            wrong_terminal_domain.extend_from_slice(&terminal_bytes[terminal_domain.len()..]);
            assert_eq!(
                wrong_terminal_domain,
                case.terminal_wrong_domain.canonical_hex.as_bytes()
            );
            let changed =
                build_terminal_audit_binding(audit, FixtureTerminalAuditResult::Completed).unwrap();
            assert_eq!(
                changed.0,
                case.terminal_changed_result.canonical_hex.as_bytes()
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn security_bindings_change_for_every_authority_and_request_state_field() {
        let case = load_security_binding_suite()
            .unwrap()
            .into_cases()
            .remove(0);
        let release_base = build_release_binding(&case.release_handle).unwrap().1;
        macro_rules! release_changes {
            ($change:expr) => {{
                let mut input = case.release_handle.clone();
                $change(&mut input);
                assert_ne!(build_release_binding(&input).unwrap().1, release_base);
            }};
        }
        release_changes!(|input: &mut FixtureReleaseHandleInput| {
            input.context.request_binding = input.context.plan_binding.clone();
        });
        release_changes!(|input: &mut FixtureReleaseHandleInput| {
            input.context.plan_binding = input.context.request_binding.clone();
        });
        release_changes!(|input: &mut FixtureReleaseHandleInput| input
            .context
            .deployment_id
            .push('x'));
        release_changes!(|input: &mut FixtureReleaseHandleInput| input
            .context
            .workload_id
            .push('x'));
        release_changes!(|input: &mut FixtureReleaseHandleInput| input
            .context
            .trusted_enforcer_id
            .push('x'));
        release_changes!(|input: &mut FixtureReleaseHandleInput| input
            .context
            .policy_generation += 1);
        release_changes!(
            |input: &mut FixtureReleaseHandleInput| input.context.nonce =
                input.context.request_binding.clone()
        );
        release_changes!(
            |input: &mut FixtureReleaseHandleInput| input.context.origin =
                "https://api.example.test:8443/v1/other".to_owned()
        );
        release_changes!(|input: &mut FixtureReleaseHandleInput| {
            input.context.route = direct_origin_fixture_route();
        });
        release_changes!(
            |input: &mut FixtureReleaseHandleInput| input.context.origin_security =
                FixtureTransportSecurity::SystemRoots {
                    authenticated_name: "api.example.test".to_owned(),
                }
        );
        release_changes!(|input: &mut FixtureReleaseHandleInput| input
            .context
            .expires_at_unix_ms += 1);
        release_changes!(|input: &mut FixtureReleaseHandleInput| input.credential_id.push('x'));
        release_changes!(|input: &mut FixtureReleaseHandleInput| input.material_version += 1);
        release_changes!(|input: &mut FixtureReleaseHandleInput| input.handle_id.push('x'));
        release_changes!(|input: &mut FixtureReleaseHandleInput| input.handle_version += 1);

        let audit_base = build_audit_binding(&case.audit_event).unwrap().1;
        macro_rules! audit_changes {
            ($change:expr) => {{
                let mut input = case.audit_event.clone();
                $change(&mut input);
                assert_ne!(build_audit_binding(&input).unwrap().1, audit_base);
            }};
        }
        audit_changes!(|input: &mut FixtureAuditEventInput| {
            input.context.request_binding = input.context.plan_binding.clone();
        });
        audit_changes!(|input: &mut FixtureAuditEventInput| {
            input.context.plan_binding = input.context.request_binding.clone();
        });
        audit_changes!(|input: &mut FixtureAuditEventInput| input.context.deployment_id.push('x'));
        audit_changes!(|input: &mut FixtureAuditEventInput| input.context.workload_id.push('x'));
        audit_changes!(|input: &mut FixtureAuditEventInput| input
            .context
            .trusted_enforcer_id
            .push('x'));
        audit_changes!(|input: &mut FixtureAuditEventInput| input.context.policy_generation += 1);
        audit_changes!(|input: &mut FixtureAuditEventInput| input.context.nonce =
            input.context.request_binding.clone());
        audit_changes!(|input: &mut FixtureAuditEventInput| input.context.origin =
            "https://api.example.test:8443/v1/other".to_owned());
        audit_changes!(|input: &mut FixtureAuditEventInput| {
            input.context.route = direct_origin_fixture_route();
        });
        audit_changes!(
            |input: &mut FixtureAuditEventInput| input.context.origin_security =
                FixtureTransportSecurity::SystemRoots {
                    authenticated_name: "api.example.test".to_owned(),
                }
        );
        audit_changes!(|input: &mut FixtureAuditEventInput| input.context.expires_at_unix_ms += 1);
        audit_changes!(|input: &mut FixtureAuditEventInput| input.event_id.push('x'));
        audit_changes!(|input: &mut FixtureAuditEventInput| input
            .release_handle_bindings
            .push(input.release_handle_bindings[0].clone()));
        audit_changes!(|input: &mut FixtureAuditEventInput| input.request_revision += 1);
        audit_changes!(
            |input: &mut FixtureAuditEventInput| input.body_representation =
                FixtureBodyRepresentation::PreservedContentCoded
        );

        let terminal_base = build_terminal_audit_binding(audit_base, case.terminal_result)
            .unwrap()
            .1;
        for changed in [
            FixtureTerminalAuditResult::Completed,
            FixtureTerminalAuditResult::Cancelled {
                reason: FixtureDecisionReason {
                    category: FixtureReasonCategory::Transport,
                    code: 9,
                },
            },
            FixtureTerminalAuditResult::Failed {
                reason: FixtureDecisionReason {
                    category: FixtureReasonCategory::Audit,
                    code: 9,
                },
            },
            FixtureTerminalAuditResult::Failed {
                reason: FixtureDecisionReason {
                    category: FixtureReasonCategory::Transport,
                    code: 10,
                },
            },
        ] {
            assert_ne!(
                build_terminal_audit_binding(audit_base, changed).unwrap().1,
                terminal_base
            );
        }
        assert_ne!(
            build_terminal_audit_binding(
                http_access_types::AuditEventBinding::from_wire(&"22".repeat(32)).unwrap(),
                case.terminal_result,
            )
            .unwrap()
            .1,
            terminal_base
        );
    }

    #[test]
    fn malformed_canonical_vectors_are_exact_reviewed_corruptions() {
        let requests = load_request_binding_suite().unwrap().into_cases();
        let request = requests
            .iter()
            .find(|case| case.id == "http11_authenticated_identity")
            .unwrap();
        let plans = load_plan_binding_suite().unwrap().into_cases();
        let plan = plans
            .iter()
            .find(|case| case.id == "representative_complete_plan")
            .unwrap();
        let security_cases = load_security_binding_suite().unwrap().into_cases();
        let security = security_cases
            .iter()
            .find(|case| case.id == "release_and_audit_domain_order")
            .unwrap();
        for case in load_canonical_negative_suite().unwrap().into_cases() {
            let (accepted, digest) = match case.source {
                FixtureCanonicalSource::Request => {
                    (&request.expected.canonical_hex, &request.expected.digest)
                }
                FixtureCanonicalSource::Plan => {
                    (&plan.expected.canonical_hex, &plan.expected.digest)
                }
                FixtureCanonicalSource::ReleaseHandle => (
                    &security.release_expected.canonical_hex,
                    &security.release_expected.digest,
                ),
                FixtureCanonicalSource::AuditEvent => (
                    &security.audit_expected.canonical_hex,
                    &security.audit_expected.digest,
                ),
                FixtureCanonicalSource::TerminalAuditEvent => (
                    &security.terminal_expected.canonical_hex,
                    &security.terminal_expected.digest,
                ),
            };
            let accepted = accepted.as_bytes();
            let candidate = case.candidate_hex.as_bytes();
            match case.corruption {
                FixtureCanonicalCorruption::Truncated => {
                    assert_eq!(candidate.len() + 1, accepted.len());
                    assert!(accepted.starts_with(candidate));
                }
                FixtureCanonicalCorruption::TrailingByte => {
                    assert_eq!(candidate.len(), accepted.len() + 1);
                    assert!(candidate.starts_with(accepted));
                }
                FixtureCanonicalCorruption::InvalidTag { offset } => {
                    assert_eq!(candidate.len(), accepted.len());
                    assert_eq!(candidate[offset], 0xff);
                    assert_eq!(
                        accepted
                            .iter()
                            .zip(candidate)
                            .filter(|(left, right)| left != right)
                            .count(),
                        1
                    );
                }
            }
            assert_ne!(lower_hex(&sha256_reference(candidate)), digest.as_str());
        }

        let request_bytes = request.expected.canonical_hex.as_bytes();
        let request_domain = b"access-runtime/request-binding/v4\0";
        let mut invalid_version = request_bytes.to_vec();
        invalid_version[request_domain.len()] = 0xff;
        assert_ne!(
            lower_hex(&sha256_reference(&invalid_version)),
            request.expected.digest.as_str()
        );

        let mut length_overflow = request_bytes.to_vec();
        let method_length_offset = request_domain.len() + 2 + 1 + 1;
        length_overflow[method_length_offset..method_length_offset + 4]
            .copy_from_slice(&u32::MAX.to_be_bytes());
        assert_ne!(
            lower_hex(&sha256_reference(&length_overflow)),
            request.expected.digest.as_str()
        );
    }

    #[test]
    fn every_binding_wire_parser_rejects_noncanonical_digest_text() {
        macro_rules! assert_rejected {
            ($binding:ty) => {
                for wire in [
                    "A".repeat(64),
                    "0".repeat(63),
                    "0".repeat(65),
                    "g".repeat(64),
                ] {
                    assert!(<$binding>::from_wire(&wire).is_err(), "{wire}");
                }
            };
        }
        assert_rejected!(http_access_types::RequestBinding);
        assert_rejected!(http_access_types::PlanBinding);
        assert_rejected!(http_access_types::ReleaseHandleBinding);
        assert_rejected!(http_access_types::AuditEventBinding);
        assert_rejected!(http_access_types::TerminalAuditEventBinding);
    }

    #[test]
    fn managed_wire_corpus_matches_strict_decoder() {
        use http_access_types::{BindingError, ManagedWireDecisionKind};

        for case in load_managed_wire_suite().unwrap().into_cases() {
            let actual = http_access_types::ManagedWireDecision::decode_json(case.input.bytes());
            match (actual, case.expected) {
                (Ok(decision), ManagedWireOutcome::Accepted { decision: expected }) => {
                    let actual = match decision.into_kind() {
                        ManagedWireDecisionKind::Deny { .. } => ManagedWireAccepted::Deny,
                        ManagedWireDecisionKind::Forward(plan) => ManagedWireAccepted::Forward {
                            credential_handle_count: plan.credential_handles().len(),
                        },
                    };
                    assert_eq!(actual, expected, "{}", case.id);
                }
                (Err(actual), ManagedWireOutcome::Rejected { error }) => {
                    let actual = match actual {
                        BindingError::InvalidDigest => FixtureManagedWireError::InvalidDigest,
                        BindingError::ResourceLimit => FixtureManagedWireError::ResourceLimit,
                        _ => FixtureManagedWireError::InvalidManagedWire,
                    };
                    assert_eq!(actual, error, "{}", case.id);
                }
                (Ok(_), ManagedWireOutcome::Rejected { error }) => {
                    panic!("{}: expected {error:?}", case.id);
                }
                (Err(error), ManagedWireOutcome::Accepted { .. }) => {
                    panic!("{}: unexpected {error:?}", case.id);
                }
            }
        }
    }

    #[test]
    fn envelope_rejects_unknown_fields_and_contract_revisions() {
        let unknown = r#"{"contract_version":7,"cases":[],"extra":true}"#;
        assert!(matches!(
            load::<UrlCase>(unknown),
            Err(FixtureError::Json(_))
        ));

        let future = r#"{"contract_version":8,"cases":[true]}"#;
        assert!(matches!(
            load::<UrlCase>(future),
            Err(FixtureError::ContractVersion {
                expected: 7,
                actual: 8
            })
        ));

        let malformed_current = r#"{"contract_version":7,"cases":[true]}"#;
        assert!(matches!(
            load::<UrlCase>(malformed_current),
            Err(FixtureError::Json(_))
        ));
    }

    #[test]
    fn loader_rejects_duplicate_and_empty_ids() {
        let duplicate = r#"{
            "contract_version": 7,
            "cases": [
                {"id":"same","input":{"form":"absolute","url":"http://a/"},"expected":{"outcome":"rejected","error":"parse"}},
                {"id":"same","input":{"form":"absolute","url":"http://b/"},"expected":{"outcome":"rejected","error":"parse"}}
            ]
        }"#;
        assert!(matches!(
            load::<UrlCase>(duplicate),
            Err(FixtureError::CaseId { id }) if id == "same"
        ));
    }

    #[test]
    fn uppercase_hex_is_strict_and_round_trips() {
        let value: UpperHex = serde_json::from_str(r#""00ABFF""#).unwrap();
        assert_eq!(value.as_bytes(), &[0x00, 0xAB, 0xFF]);
        assert_eq!(serde_json::to_string(&value).unwrap(), r#""00ABFF""#);
        for invalid in [r#""0""#, r#""ab""#, r#""0G""#] {
            assert!(serde_json::from_str::<UpperHex>(invalid).is_err());
        }
    }

    #[test]
    fn binding_digest_hex_is_exact_lower_case_sha256() {
        let valid = "01".repeat(32);
        let digest: LowerHexDigest = serde_json::from_str(&format!("\"{valid}\"")).unwrap();
        assert_eq!(digest.as_str(), valid);
        for invalid in [
            "00".repeat(31),
            "AA".repeat(32),
            format!("{}g", "0".repeat(63)),
        ] {
            assert!(serde_json::from_str::<LowerHexDigest>(&format!("\"{invalid}\"")).is_err());
        }
    }

    #[test]
    fn nested_dtos_reject_unknown_fields() {
        let json = r#"{
            "contract_version": 7,
            "cases": [{
                "id": "strict",
                "input": {"form":"absolute","url":"http://example.test/","extra":true},
                "expected": {"outcome":"rejected","error":"parse"}
            }]
        }"#;
        assert!(matches!(load::<UrlCase>(json), Err(FixtureError::Json(_))));
    }

    #[test]
    fn url_corpus_matches_the_executable_contract() {
        for case in load_url_suite().unwrap().into_cases() {
            let actual = match &case.input {
                UrlInput::Absolute { url } => canonicalize_http_url(url),
                UrlInput::Origin {
                    scheme,
                    authority,
                    target,
                } => canonicalize_http_url_from_parts(parse_scheme(scheme), authority, target),
            };
            match (actual, case.expected) {
                (Ok(actual), UrlOutcome::Accepted { value }) => {
                    assert_eq!(actual.as_str(), value.url, "{}: URL", case.id);
                    assert_eq!(
                        actual.scheme().as_str(),
                        value.scheme,
                        "{}: scheme",
                        case.id
                    );
                    assert_eq!(
                        actual.authority().as_str(),
                        value.authority,
                        "{}: authority",
                        case.id
                    );
                    assert_eq!(
                        actual.authority().host().as_str(),
                        value.host,
                        "{}: host",
                        case.id
                    );
                    let host = actual.authority().connect_authority();
                    let host = host.rsplit_once(':').map_or(host, |(host, _)| host);
                    assert_eq!(
                        host, value.host_for_authority,
                        "{}: authority host",
                        case.id
                    );
                    assert_eq!(
                        actual.authority().effective_port(),
                        value.port,
                        "{}: port",
                        case.id
                    );
                    assert_eq!(actual.path(), value.path, "{}: path", case.id);
                    assert_eq!(actual.query(), value.query.as_deref(), "{}: query", case.id);
                }
                (Err(actual), UrlOutcome::Rejected { error }) => {
                    assert_eq!(error_key(actual), error, "{}: error", case.id);
                }
                (Ok(actual), UrlOutcome::Rejected { error }) => {
                    panic!(
                        "{}: expected {error:?}, accepted {}",
                        case.id,
                        actual.as_str()
                    );
                }
                (Err(actual), UrlOutcome::Accepted { .. }) => {
                    panic!("{}: expected acceptance, got {actual:?}", case.id);
                }
            }
        }
    }

    #[test]
    fn matching_corpus_matches_the_executable_contract() {
        for case in load_matching_suite().unwrap().into_cases() {
            let actual = CompiledUrlPattern::compile(&case.input.pattern).and_then(|pattern| {
                canonicalize_http_url(&case.input.url).map(|url| pattern.is_match(&url))
            });
            match (actual, case.expected) {
                (Ok(actual), MatchOutcome::Accepted { matches }) => {
                    assert_eq!(actual, matches, "{}: match", case.id);
                }
                (Err(actual), MatchOutcome::Rejected { error }) => {
                    assert_eq!(error_key(actual), error, "{}: error", case.id);
                }
                (Ok(actual), MatchOutcome::Rejected { error }) => {
                    panic!("{}: expected {error:?}, matched {actual}", case.id);
                }
                (Err(actual), MatchOutcome::Accepted { .. }) => {
                    panic!("{}: expected match result, got {actual:?}", case.id);
                }
            }
        }
    }

    #[test]
    fn authority_corpus_matches_the_executable_contract() {
        for case in load_authority_suite().unwrap().into_cases() {
            let actual = reconcile_fixture_authority(&case.input);
            match (actual, case.expected) {
                (Ok(actual), AuthorityOutcome::Accepted { value }) => {
                    let url = actual.url();
                    assert_eq!(url.scheme().as_str(), value.scheme, "{}: scheme", case.id);
                    assert_eq!(
                        url.authority().as_str(),
                        value.authority,
                        "{}: authority",
                        case.id
                    );
                    assert_eq!(
                        url.authority().host().as_str(),
                        value.host,
                        "{}: host",
                        case.id
                    );
                    assert_eq!(
                        url.authority().effective_port(),
                        value.port,
                        "{}: port",
                        case.id
                    );
                }
                (Err(actual), AuthorityOutcome::Rejected { error }) => {
                    assert_eq!(actual, error, "{}: error", case.id);
                }
                (Ok(actual), AuthorityOutcome::Rejected { error }) => {
                    panic!(
                        "{}: expected {error:?}, accepted {}",
                        case.id,
                        actual.url().as_str()
                    );
                }
                (Err(actual), AuthorityOutcome::Accepted { .. }) => {
                    panic!("{}: expected acceptance, got {actual:?}", case.id);
                }
            }
        }
    }

    fn reconcile_fixture_authority(
        input: &AuthorityEvidence,
    ) -> Result<CanonicalRequestTarget, AuthorityErrorCode> {
        let version = fixture_version(input.http_version);
        let method = match input.method {
            FixtureRequestMethod::Connect => RequestMethod::Connect,
            FixtureRequestMethod::Other => RequestMethod::Other,
        };
        let ingress_mode = match input.ingress_mode {
            FixtureIngressMode::ExplicitHttp => IngressMode::ExplicitHttp,
            FixtureIngressMode::ExplicitHttps => IngressMode::ExplicitHttps,
            FixtureIngressMode::TransparentHttp => IngressMode::TransparentHttp,
            FixtureIngressMode::ConnectMitmInner => IngressMode::ConnectMitmInner,
            FixtureIngressMode::TransparentHttps => IngressMode::TransparentHttps,
            FixtureIngressMode::OriginHttp => IngressMode::OriginHttp,
            FixtureIngressMode::OriginHttps => IngressMode::OriginHttps,
        };
        let target = if version == HttpVersion::Http2 {
            let scheme = exactly_one(&input.scheme_fields)?;
            let authority = exactly_one(&input.authority_fields)?;
            RequestTargetEvidence::Http2 {
                scheme,
                authority,
                path_and_query: &input.request_target,
            }
        } else if input.request_target.starts_with('/') {
            RequestTargetEvidence::Http1Origin {
                path_and_query: &input.request_target,
            }
        } else if input.request_target.contains("://") {
            RequestTargetEvidence::Http1Absolute {
                url: &input.request_target,
            }
        } else {
            RequestTargetEvidence::Http1Authority {
                authority: &input.request_target,
            }
        };

        let sni = input
            .tls_server_name
            .as_deref()
            .map(canonicalize_tls_server_name)
            .transpose()
            .map_err(|_| AuthorityErrorCode::TlsServerNameMismatch)?;
        let outer = input
            .outer_connect
            .as_ref()
            .map(|outer| {
                let hosts = string_refs(&outer.host_fields);
                reconcile_connect_target(ConnectTargetEvidence {
                    version: fixture_version(outer.http_version),
                    method: RequestMethod::Connect,
                    target: RequestTargetEvidence::Http1Authority {
                        authority: &outer.target,
                    },
                    hosts: &hosts,
                })
                .map_err(authority_error_code)
            })
            .transpose()?;
        if let Some(outer) = &outer {
            reconcile_connect_sni(outer, sni.as_ref()).map_err(authority_error_code)?;
        }
        let hosts = string_refs(&input.host_fields);
        reconcile_request_target(RequestAuthorityEvidence {
            ingress_mode,
            version,
            method,
            target,
            hosts: &hosts,
            connect_authority: outer.as_ref().map(CanonicalConnectTarget::authority),
            sni: sni.as_ref(),
            destination_port: input.destination_port,
        })
        .map_err(authority_error_code)
    }

    fn exactly_one(values: &[String]) -> Result<&str, AuthorityErrorCode> {
        match values {
            [] => Err(AuthorityErrorCode::MissingAuthority),
            [value] => Ok(value),
            [_, _, ..] => Err(AuthorityErrorCode::DuplicateAuthority),
        }
    }

    fn string_refs(values: &[String]) -> Vec<&str> {
        values.iter().map(String::as_str).collect()
    }

    const fn fixture_version(version: FixtureHttpVersion) -> HttpVersion {
        match version {
            FixtureHttpVersion::Http10 => HttpVersion::Http10,
            FixtureHttpVersion::Http11 => HttpVersion::Http11,
            FixtureHttpVersion::Http2 => HttpVersion::Http2,
        }
    }

    const fn authority_error_code(error: AuthorityError) -> AuthorityErrorCode {
        match error {
            AuthorityError::RequestTargetForm => AuthorityErrorCode::RequestTargetForm,
            AuthorityError::SchemeMismatch => AuthorityErrorCode::SchemeMismatch,
            AuthorityError::MissingAuthority => AuthorityErrorCode::MissingAuthority,
            AuthorityError::MissingHost => AuthorityErrorCode::MissingHost,
            AuthorityError::DuplicateHost => AuthorityErrorCode::DuplicateHost,
            AuthorityError::InvalidAuthority | AuthorityError::MissingConnectPort => {
                AuthorityErrorCode::InvalidAuthority
            }
            AuthorityError::InvalidRequestTarget(_) => AuthorityErrorCode::InvalidRequestTarget,
            AuthorityError::AuthorityMismatch => AuthorityErrorCode::AuthorityMismatch,
            AuthorityError::TlsServerNameMismatch | AuthorityError::MissingSni => {
                AuthorityErrorCode::TlsServerNameMismatch
            }
            AuthorityError::OuterConnectMismatch => AuthorityErrorCode::OuterConnectMismatch,
            AuthorityError::DestinationPortMismatch | AuthorityError::InvalidDestinationPort => {
                AuthorityErrorCode::DestinationPortMismatch
            }
            AuthorityError::UnsupportedConnectVersion => {
                AuthorityErrorCode::UnsupportedConnectVersion
            }
            AuthorityError::ConnectMethod => AuthorityErrorCode::ConnectMethod,
        }
    }

    fn parse_scheme(value: &str) -> HttpScheme {
        match value.to_ascii_lowercase().as_str() {
            "http" => HttpScheme::Http,
            "https" => HttpScheme::Https,
            _ => panic!("fixture has unsupported scheme {value:?}"),
        }
    }

    const fn error_key(error: UrlError) -> UrlErrorCode {
        match error {
            UrlError::Parse => UrlErrorCode::Parse,
            UrlError::Scheme => UrlErrorCode::Scheme,
            UrlError::UserInfo => UrlErrorCode::UserInfo,
            UrlError::Fragment => UrlErrorCode::Fragment,
            UrlError::Host => UrlErrorCode::Host,
            UrlError::Port => UrlErrorCode::Port,
            UrlError::PercentEscape => UrlErrorCode::PercentEscape,
            UrlError::ComponentByte => UrlErrorCode::ComponentByte,
            UrlError::AmbiguousDoubleEncoding => UrlErrorCode::AmbiguousDoubleEncoding,
            UrlError::Pattern => UrlErrorCode::Pattern,
        }
    }
}
