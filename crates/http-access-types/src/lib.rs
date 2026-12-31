//! Product-neutral, transport-independent HTTP request facts.
//!
//! The types in this crate own validated values. They deliberately avoid
//! exposing any concrete HTTP implementation in their public API.
//!
//! Managed decisions cannot express product pass/delegate/fallback states:
//!
//! ```compile_fail
//! use http_access_types::ManagedWireDecision;
//! let _ = ManagedWireDecision::Pass;
//! ```
//!
//! Capability-bearing intent is deliberately not serializable:
//!
//! ```compile_fail
//! use http_access_types::{ForwardingPlan, SnapshotIdentity};
//! fn requires_serialize<T: serde::Serialize>() {}
//! requires_serialize::<ForwardingPlan>();
//! requires_serialize::<SnapshotIdentity>();
//! ```
//!
//! Managed wire capabilities and the trusted header partition cannot be
//! deserialized by product code:
//!
//! ```compile_fail
//! use http_access_types::{ManagedWireDecision, PolicyHeaderFacts};
//! fn requires_deserialize<T: for<'de> serde::Deserialize<'de>>() {}
//! requires_deserialize::<ManagedWireDecision>();
//! requires_deserialize::<PolicyHeaderFacts>();
//! ```
//!
//! Credential references are snapshot capabilities, not serialized IDs:
//!
//! ```compile_fail
//! use http_access_types::CredentialRef;
//! fn requires_serialize<T: serde::Serialize>() {}
//! requires_serialize::<CredentialRef>();
//! ```
//!
//! Secret-bearing request observations have no generic wire projection. Each
//! trait absence is proved independently so reintroducing one cannot hide
//! behind another expected compilation failure:
//!
//! ```compile_fail
//! fn requires<T: serde::Serialize>() {}
//! requires::<http_access_types::HeaderValue>();
//! ```
//! ```compile_fail
//! fn requires<T: for<'de> serde::Deserialize<'de>>() {}
//! requires::<http_access_types::HeaderValue>();
//! ```
//! ```compile_fail
//! fn requires<T: serde::Serialize>() {}
//! requires::<http_access_types::HeaderField>();
//! ```
//! ```compile_fail
//! fn requires<T: for<'de> serde::Deserialize<'de>>() {}
//! requires::<http_access_types::HeaderField>();
//! ```
//! ```compile_fail
//! fn requires<T: serde::Serialize>() {}
//! requires::<http_access_types::CanonicalUrl>();
//! ```
//! ```compile_fail
//! fn requires<T: for<'de> serde::Deserialize<'de>>() {}
//! requires::<http_access_types::CanonicalUrl>();
//! ```
//! ```compile_fail
//! fn requires<T: serde::Serialize>() {}
//! requires::<http_access_types::InterceptedRequestFacts>();
//! ```
//! ```compile_fail
//! fn requires<T: for<'de> serde::Deserialize<'de>>() {}
//! requires::<http_access_types::InterceptedRequestFacts>();
//! ```

mod binding;
mod distribution;
mod identity;
mod mutation;
mod observation;
mod plan;
mod transport;

/// The protected HTTP request header carrying one identity bearer.
pub const HTTP_IDENTITY_TOKEN_HEADER: &str = "x-aw-identity-token";

pub use binding::{
    AuditEventBinding, AuditEventBindingInput, BINDING_VERSION, BindingError, BodyObservation,
    BodyObservationState, BodyRepresentation, ManagedCredentialHandle, ManagedWireDecision,
    ManagedWireDecisionKind, ManagedWirePlan, PlanBinding, PolicyHeaderFacts, ReleaseHandleBinding,
    ReleaseHandleBindingInput, RequestBinding, RequestBindingInput, TerminalAuditEventBinding,
    TerminalAuditEventBindingInput, TerminalAuditResult, WireId,
};
pub use distribution::{
    EndpointDistributionPolicy, EndpointDistributionPolicyId, EndpointDistributionPolicyKind,
    EndpointDistributionUnavailable, EndpointMemberWeight, EndpointPool, EndpointPoolId,
    EndpointPoolMember, MAX_ENDPOINT_AFFINITY_CACHE_CAPACITY, MAX_ENDPOINT_AFFINITY_DURATION_MS,
    MAX_ENDPOINT_DISTRIBUTION_POLICIES, MAX_ENDPOINT_MEMBER_WEIGHT,
    MAX_ENDPOINT_POOL_MEMBER_REFERENCES, MAX_ENDPOINT_POOL_MEMBERS, MAX_ENDPOINT_POOL_WEIGHT_SUM,
    MAX_ENDPOINT_POOLS, SelectedDirectEndpoint,
};
pub use identity::{
    CaptureRef, ContractError, CredentialRef, DecisionProvenance, DecisionReason,
    DecisionReasonCategory, EffectivePolicy, ManagedNetworkPolicyBinding, ManagedNetworkPolicyRef,
    PolicyGeneration, RedactionRef, SnapshotIdentity, StableId, TlsRootsBinding, TlsRootsRef,
};
pub use mutation::{
    HeaderMutation, HeaderMutationBatch, HeaderMutationCondition, HeaderMutationOperation,
    MutationError, apply_header_mutation_batches,
};
pub use observation::{
    CaptureEvent, CaptureEventPolicy, CaptureFacts, CaptureFactsInput, DecisionAuditFacts,
    DecisionAuditFactsInput, DecisionAuditSource, DecisionDisposition, SanitizedHeaderField,
    SanitizedHeaderValue, SensitiveHeaderPolicy, SinkSafeUrl,
};
pub use plan::{
    AllowedForwardingRouteSet, AllowedForwardingRoutes, BodyLimits, CaptureIntent, ClientTlsIntent,
    CredentialMutation, CredentialMutationKind, CredentialTransportRequirement,
    DirectConnectEndpoint, DirectConnectTarget, DirectEndpointId, DirectEndpointTransport,
    DirectEndpointUpstreamAuthority, ForwardingPlan, ForwardingPlanInput, HttpProtocol,
    HttpProtocolSet, MAX_DIRECT_CONNECT_ENDPOINTS, MAX_FORWARDING_TIMEOUT_MS,
    NamedDirectConnectEndpoint, RedirectPolicy, RequestBodyPolicy, ResourceProjection,
    ResponsePolicy, Route, StageTimeouts, StandaloneDecision, TlsTrust, TrailerPolicy,
    TransportSecurity, UpgradePolicy,
};

pub use transport::{
    DirectEndpointDefinition, MAX_TRANSPORT_MEMBERS, MAX_TRANSPORT_POOL_MEMBERS,
    MAX_TRANSPORT_POOLS, TransportMember, TransportMemberId, TransportPool, TransportPoolId,
};

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use idna::domain_to_ascii_strict;
use serde::{Deserialize, Serialize};

/// An error returned when an input cannot be represented by a checked value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ValueError {
    /// An HTTP method was empty, too long, non-ASCII, lowercase, or not a token.
    InvalidMethod,
    /// A header name was empty, too long, non-ASCII, uppercase, or not a token.
    InvalidHeaderName,
    /// A header value contained a forbidden HTTP field-value byte.
    InvalidHeaderValue,
    /// A host was not a canonical IP literal or lower-case ASCII DNS name.
    InvalidHost,
    /// An authority used port zero.
    InvalidPort,
    /// A canonical URL path was not an absolute, canonical path.
    InvalidPath,
    /// A canonical URL query was not canonical.
    InvalidQuery,
    /// Request facts contained an invalid combination of otherwise valid values.
    InvalidRequestFacts,
    /// An upgrade protocol name or optional version was not a checked token.
    InvalidUpgradeProtocol,
}

impl fmt::Display for ValueError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidMethod => "invalid canonical HTTP method",
            Self::InvalidHeaderName => "invalid canonical HTTP header name",
            Self::InvalidHeaderValue => "invalid HTTP header value",
            Self::InvalidHost => "invalid canonical host",
            Self::InvalidPort => "invalid authority port",
            Self::InvalidPath => "invalid canonical URL path",
            Self::InvalidQuery => "invalid canonical URL query",
            Self::InvalidRequestFacts => "inconsistent intercepted request facts",
            Self::InvalidUpgradeProtocol => "invalid HTTP upgrade protocol",
        })
    }
}

impl std::error::Error for ValueError {}

/// The normalized scheme of an intercepted HTTP request.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpScheme {
    /// Cleartext HTTP.
    Http,
    /// HTTP protected by TLS.
    Https,
}

impl HttpScheme {
    /// Returns the canonical lower-case scheme name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    /// Returns the default TCP port for the scheme.
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// The supported ingress HTTP protocol version.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpVersion {
    /// HTTP/1.0.
    Http10,
    /// HTTP/1.1.
    Http11,
    /// HTTP/2.
    Http2,
}

/// The concrete ingress path that produced an intercepted request.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IngressMode {
    /// A request received by a cleartext explicit proxy listener.
    ExplicitHttp,
    /// A request received by a TLS-protected explicit proxy listener.
    ExplicitHttps,
    /// A cleartext transparently intercepted request.
    TransparentHttp,
    /// A request decoded inside an accepted CONNECT MITM tunnel.
    ConnectMitmInner,
    /// A transparently intercepted TLS request.
    TransparentHttps,
    /// A cleartext request addressed to an origin-facing listener.
    OriginHttp,
    /// A TLS-protected request addressed to an origin-facing listener.
    OriginHttps,
}

/// A validated, canonical upper-case HTTP method.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(into = "String")]
pub struct HttpMethod(String);

impl HttpMethod {
    /// Creates a canonical method from an upper-case HTTP token.
    ///
    /// # Errors
    ///
    /// Returns [`ValueError::InvalidMethod`] when the value is not a supported
    /// canonical method token.
    pub fn new(value: impl Into<String>) -> Result<Self, ValueError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 64
            || !value
                .bytes()
                .all(|byte| is_token_byte(byte) && !byte.is_ascii_lowercase())
        {
            return Err(ValueError::InvalidMethod);
        }
        Ok(Self(value))
    }

    /// Returns the canonical method spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for HttpMethod {
    type Error = ValueError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<HttpMethod> for String {
    fn from(value: HttpMethod) -> Self {
        value.0
    }
}

impl<'de> Deserialize<'de> for HttpMethod {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .try_into()
            .map_err(serde::de::Error::custom)
    }
}

/// A validated, canonical lower-case HTTP header field name.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(into = "String")]
pub struct HeaderName(String);

impl HeaderName {
    /// Creates a header name from a lower-case HTTP token.
    ///
    /// # Errors
    ///
    /// Returns [`ValueError::InvalidHeaderName`] when the value is not a
    /// supported canonical field name.
    pub fn new(value: impl Into<String>) -> Result<Self, ValueError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 256
            || !value
                .bytes()
                .all(|byte| is_token_byte(byte) && !byte.is_ascii_uppercase())
        {
            return Err(ValueError::InvalidHeaderName);
        }
        Ok(Self(value))
    }

    /// Returns the canonical lower-case field name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns retained name string capacity for exact resource projection.
    #[must_use]
    pub fn retained_heap_bytes(&self) -> usize {
        self.0.capacity()
    }

    /// Clones this name with exact string capacity.
    #[must_use]
    pub fn compact_clone(&self) -> Self {
        Self(String::from(self.as_str()))
    }
}

impl TryFrom<String> for HeaderName {
    type Error = ValueError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<HeaderName> for String {
    fn from(value: HeaderName) -> Self {
        value.0
    }
}

impl<'de> Deserialize<'de> for HeaderName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .try_into()
            .map_err(serde::de::Error::custom)
    }
}

/// A byte-exact, validated HTTP header field value.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct HeaderValue(Vec<u8>);

impl HeaderValue {
    /// Creates a value containing only bytes permitted in an HTTP field value.
    ///
    /// # Errors
    ///
    /// Returns [`ValueError::InvalidHeaderValue`] when a byte is forbidden in
    /// an HTTP field value.
    pub fn new(value: impl Into<Vec<u8>>) -> Result<Self, ValueError> {
        let value = value.into();
        Self::validate(&value)?;
        Ok(Self(value))
    }

    /// Checks field-value bytes without taking ownership or copying them.
    ///
    /// Transport adapters use this before product-specific secret extraction
    /// so invalid request evidence is rejected without retaining secret bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ValueError::InvalidHeaderValue`] when a byte is forbidden in
    /// an HTTP field value.
    pub fn validate(value: &[u8]) -> Result<(), ValueError> {
        if value
            .iter()
            .any(|byte| !matches!(*byte, b'\t' | b' '..=b'~' | 0x80..=0xff))
        {
            return Err(ValueError::InvalidHeaderValue);
        }
        Ok(())
    }

    /// Returns the field value without a text conversion.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the value and returns its exact bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl fmt::Debug for HeaderValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeaderValue")
            .field("byte_length", &self.0.len())
            .finish_non_exhaustive()
    }
}

impl TryFrom<Vec<u8>> for HeaderValue {
    type Error = ValueError;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<HeaderValue> for Vec<u8> {
    fn from(value: HeaderValue) -> Self {
        value.0
    }
}

/// One ordered HTTP header field.
///
/// Repeated names remain separate fields in the containing sequence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeaderField {
    name: HeaderName,
    value: HeaderValue,
}

impl HeaderField {
    /// Creates a field from checked name and value objects.
    #[must_use]
    pub const fn new(name: HeaderName, value: HeaderValue) -> Self {
        Self { name, value }
    }

    /// Returns the field name.
    #[must_use]
    pub const fn name(&self) -> &HeaderName {
        &self.name
    }

    /// Returns the field value.
    #[must_use]
    pub const fn value(&self) -> &HeaderValue {
        &self.value
    }

    /// Consumes the field into its checked parts.
    #[must_use]
    pub fn into_parts(self) -> (HeaderName, HeaderValue) {
        (self.name, self.value)
    }
}

/// The accepted wire-level request body framing evidence.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyFraming {
    /// No request body framing was present.
    None,
    /// A single valid Content-Length value, including an explicit zero.
    ContentLength(u64),
    /// Valid HTTP/1.1 chunked transfer coding.
    Chunked,
    /// HTTP/2 stream framing.
    Http2Stream,
}

/// Checked metadata describing an intercepted request body.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BodyMetadata {
    framing: BodyFraming,
}

impl BodyMetadata {
    /// Creates body metadata from already validated framing evidence.
    #[must_use]
    pub const fn new(framing: BodyFraming) -> Self {
        Self { framing }
    }

    /// Returns the accepted body framing.
    #[must_use]
    pub const fn framing(self) -> BodyFraming {
        self.framing
    }
}

/// A checked case-preserving HTTP upgrade name and optional version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeProtocol {
    rendered: String,
    separator_index: Option<usize>,
}

impl UpgradeProtocol {
    /// Checks a `token` or `token/token` protocol spelling.
    ///
    /// # Errors
    ///
    /// Returns [`ValueError::InvalidUpgradeProtocol`] for invalid tokens,
    /// additional separators, or a spelling that cannot use the canonical
    /// binding grammar's 32-bit byte length.
    pub fn new(value: impl Into<String>) -> Result<Self, ValueError> {
        let rendered = value.into();
        if rendered.is_empty() || u32::try_from(rendered.len()).is_err() || !rendered.is_ascii() {
            return Err(ValueError::InvalidUpgradeProtocol);
        }
        let separator_index = rendered.find('/');
        let (name, version) = separator_index.map_or_else(
            || (rendered.as_str(), None),
            |index| (&rendered[..index], Some(&rendered[index + 1..])),
        );
        if !valid_http_token(name)
            || version.is_some_and(|value| !valid_http_token(value))
            || version.is_some_and(|value| value.contains('/'))
        {
            return Err(ValueError::InvalidUpgradeProtocol);
        }
        Ok(Self {
            rendered,
            separator_index,
        })
    }

    /// Returns the case-preserving protocol name.
    #[must_use]
    pub fn name(&self) -> &str {
        self.separator_index
            .map_or(self.rendered.as_str(), |index| &self.rendered[..index])
    }

    /// Returns the optional case-preserving protocol version.
    #[must_use]
    pub fn version(&self) -> Option<&str> {
        self.separator_index
            .map(|index| &self.rendered[index + 1..])
    }

    /// Returns the exact accepted `name[/version]` spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.rendered
    }
}

impl Serialize for UpgradeProtocol {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for UpgradeProtocol {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .try_into()
            .map_err(serde::de::Error::custom)
    }
}

impl TryFrom<String> for UpgradeProtocol {
    type Error = ValueError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// A supported HTTP protocol upgrade request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpgradeIntent {
    /// An HTTP/1.1 WebSocket upgrade.
    WebSocket,
    /// Another syntactically valid HTTP/1.1 upgrade protocol.
    Other(UpgradeProtocol),
}

/// A checked canonical host without authority brackets or a port.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(into = "String")]
pub struct CanonicalHost(String);

impl CanonicalHost {
    /// Creates a host from a canonical IP spelling or lower-case ASCII DNS name.
    ///
    /// # Errors
    ///
    /// Returns [`ValueError::InvalidHost`] when the input is not already in
    /// canonical host form.
    pub fn new(value: impl Into<String>) -> Result<Self, ValueError> {
        let value = value.into();
        if !valid_canonical_host(&value) {
            return Err(ValueError::InvalidHost);
        }
        Ok(Self(value))
    }

    /// Returns the host without IPv6 authority brackets.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the host as it appears inside an HTTP authority.
    ///
    /// IPv6 literals include brackets; DNS names and IPv4 literals do not.
    #[must_use]
    pub fn authority_form(&self) -> String {
        if self.0.contains(':') {
            format!("[{}]", self.0)
        } else {
            self.0.clone()
        }
    }
}

impl TryFrom<String> for CanonicalHost {
    type Error = ValueError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<CanonicalHost> for String {
    fn from(value: CanonicalHost) -> Self {
        value.0
    }
}

impl<'de> Deserialize<'de> for CanonicalHost {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .try_into()
            .map_err(serde::de::Error::custom)
    }
}

/// A canonical HTTP authority with its effective port.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CanonicalAuthority {
    rendered: String,
    scheme: HttpScheme,
    host: CanonicalHost,
    effective_port: u16,
    connect_authority: String,
}

impl CanonicalAuthority {
    /// Creates an authority from a canonical host and resolved effective port.
    ///
    /// # Errors
    ///
    /// Returns [`ValueError::InvalidPort`] when `effective_port` is zero.
    pub fn new(
        scheme: HttpScheme,
        host: CanonicalHost,
        effective_port: u16,
    ) -> Result<Self, ValueError> {
        if effective_port == 0 {
            return Err(ValueError::InvalidPort);
        }
        let authority_host = host.authority_form();
        let connect_authority = format!("{authority_host}:{effective_port}");
        let rendered = if effective_port == scheme.default_port() {
            authority_host
        } else {
            connect_authority.clone()
        };
        Ok(Self {
            rendered,
            scheme,
            host,
            effective_port,
            connect_authority,
        })
    }

    /// Returns the scheme under which this authority was canonicalized.
    #[must_use]
    pub const fn scheme(&self) -> HttpScheme {
        self.scheme
    }

    /// Returns the canonical rendered authority with a default port elided.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.rendered
    }

    /// Returns the canonical host.
    #[must_use]
    pub const fn host(&self) -> &CanonicalHost {
        &self.host
    }

    /// Returns the effective nonzero port.
    #[must_use]
    pub const fn effective_port(&self) -> u16 {
        self.effective_port
    }

    /// Returns an authority that always carries the effective port.
    #[must_use]
    pub fn connect_authority(&self) -> &str {
        &self.connect_authority
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CanonicalAuthorityWire {
    scheme: HttpScheme,
    host: CanonicalHost,
    effective_port: u16,
}

impl Serialize for CanonicalAuthority {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        CanonicalAuthorityWire {
            scheme: self.scheme,
            host: self.host.clone(),
            effective_port: self.effective_port,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CanonicalAuthority {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = CanonicalAuthorityWire::deserialize(deserializer)?;
        Self::new(wire.scheme, wire.host, wire.effective_port).map_err(serde::de::Error::custom)
    }
}

/// A checked canonical absolute HTTP URL and its canonical components.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalUrl {
    rendered: String,
    scheme: HttpScheme,
    authority: CanonicalAuthority,
    path: String,
    query: Option<String>,
}

impl fmt::Debug for CanonicalUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CanonicalUrl")
            .field("scheme", &self.scheme)
            .field("authority", &self.authority)
            .field("path", &"<redacted>")
            .field("query_present", &self.query.is_some())
            .finish_non_exhaustive()
    }
}

impl CanonicalUrl {
    /// Creates a canonical URL from checked authority and canonical path/query.
    ///
    /// # Errors
    ///
    /// Returns a [`ValueError`] when the authority scheme disagrees, or the
    /// path or query is not already canonical.
    pub fn new(
        scheme: HttpScheme,
        authority: CanonicalAuthority,
        path: impl Into<String>,
        query: Option<String>,
    ) -> Result<Self, ValueError> {
        let path = path.into();
        if authority.scheme() != scheme {
            return Err(ValueError::InvalidPort);
        }
        if !valid_canonical_path(&path) {
            return Err(ValueError::InvalidPath);
        }
        if query.as_deref().is_some_and(|value| !valid_query(value)) {
            return Err(ValueError::InvalidQuery);
        }
        let mut rendered = format!("{}://{}{}", scheme.as_str(), authority.as_str(), path);
        if let Some(value) = &query {
            rendered.push('?');
            rendered.push_str(value);
        }
        Ok(Self {
            rendered,
            scheme,
            authority,
            path,
            query,
        })
    }

    /// Returns the complete canonical absolute URL.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.rendered
    }

    /// Returns the normalized HTTP scheme.
    #[must_use]
    pub const fn scheme(&self) -> HttpScheme {
        self.scheme
    }

    /// Returns the canonical authority.
    #[must_use]
    pub const fn authority(&self) -> &CanonicalAuthority {
        &self.authority
    }

    /// Returns the canonical absolute path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the canonical query without a leading question mark.
    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }
}

/// Owned, canonical request facts assembled once at ingress.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterceptedRequestFacts {
    ingress_mode: IngressMode,
    version: HttpVersion,
    method: HttpMethod,
    url: CanonicalUrl,
    headers: Vec<HeaderField>,
    body: BodyMetadata,
    upgrade: Option<UpgradeIntent>,
}

impl InterceptedRequestFacts {
    /// Creates a complete set of request facts from checked values.
    ///
    /// # Errors
    ///
    /// Returns [`ValueError::InvalidRequestFacts`] when framing or upgrade
    /// metadata is inconsistent with the HTTP version.
    pub fn new(
        ingress_mode: IngressMode,
        version: HttpVersion,
        method: HttpMethod,
        url: CanonicalUrl,
        headers: Vec<HeaderField>,
        body: BodyMetadata,
        upgrade: Option<UpgradeIntent>,
    ) -> Result<Self, ValueError> {
        let framing_matches_version = match version {
            HttpVersion::Http10 => !matches!(
                body.framing(),
                BodyFraming::Chunked | BodyFraming::Http2Stream
            ),
            HttpVersion::Http11 => body.framing() != BodyFraming::Http2Stream,
            HttpVersion::Http2 => body.framing() == BodyFraming::Http2Stream,
        };
        let scheme_matches_ingress = match ingress_mode {
            IngressMode::ExplicitHttp | IngressMode::ExplicitHttps => true,
            IngressMode::TransparentHttp => url.scheme() == HttpScheme::Http,
            IngressMode::ConnectMitmInner | IngressMode::TransparentHttps => {
                url.scheme() == HttpScheme::Https
            }
            IngressMode::OriginHttp => {
                version != HttpVersion::Http10 && url.scheme() == HttpScheme::Http
            }
            IngressMode::OriginHttps => {
                version != HttpVersion::Http10 && url.scheme() == HttpScheme::Https
            }
        };
        let headers_are_canonical = headers
            .windows(2)
            .all(|pair| pair[0].name() <= pair[1].name());
        if !framing_matches_version
            || !scheme_matches_ingress
            || !headers_are_canonical
            || (upgrade.is_some() && version != HttpVersion::Http11)
        {
            return Err(ValueError::InvalidRequestFacts);
        }
        Ok(Self {
            ingress_mode,
            version,
            method,
            url,
            headers,
            body,
            upgrade,
        })
    }

    /// Returns the ingress mode.
    #[must_use]
    pub const fn ingress_mode(&self) -> IngressMode {
        self.ingress_mode
    }

    /// Returns the ingress HTTP version.
    #[must_use]
    pub const fn version(&self) -> HttpVersion {
        self.version
    }

    /// Returns the canonical method.
    #[must_use]
    pub const fn method(&self) -> &HttpMethod {
        &self.method
    }

    /// Returns the canonical URL.
    #[must_use]
    pub const fn url(&self) -> &CanonicalUrl {
        &self.url
    }

    /// Returns fields in canonical name order.
    ///
    /// Duplicate field values retain their accepted relative order.
    #[must_use]
    pub fn headers(&self) -> &[HeaderField] {
        &self.headers
    }

    /// Returns body metadata.
    #[must_use]
    pub const fn body(&self) -> BodyMetadata {
        self.body
    }

    /// Returns the supported upgrade intent, when one was accepted.
    #[must_use]
    pub const fn upgrade(&self) -> Option<&UpgradeIntent> {
        self.upgrade.as_ref()
    }
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn valid_http_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(is_token_byte)
}

fn valid_canonical_host(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 || !value.is_ascii() {
        return false;
    }
    if let Ok(address) = value.parse::<IpAddr>() {
        return match address {
            IpAddr::V4(address) => address.to_string() == value,
            IpAddr::V6(address) => {
                address.to_string() == value
                    && address.to_ipv4_mapped().is_none()
                    && !is_deprecated_ipv4_compatible(address)
            }
        };
    }
    if value.ends_with('.') || value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return false;
    }
    if is_strict_ipv4_shape(value) || is_legacy_ipv4_spelling(value) {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && label.as_bytes().first() != Some(&b'-')
            && label.as_bytes().last() != Some(&b'-')
    }) && domain_to_ascii_strict(value).is_ok_and(|canonical| canonical == value)
}

fn is_deprecated_ipv4_compatible(address: Ipv6Addr) -> bool {
    let octets = address.octets();
    octets[..12].iter().all(|octet| *octet == 0)
        && address != Ipv6Addr::UNSPECIFIED
        && address != Ipv6Addr::LOCALHOST
}

fn is_strict_ipv4_shape(host: &str) -> bool {
    host.split('.').count() == 4
        && host
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        && host.parse::<Ipv4Addr>().is_err()
}

fn is_legacy_ipv4_spelling(host: &str) -> bool {
    let parts: Vec<_> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    let Some(numbers) = parts
        .iter()
        .map(|part| parse_legacy_ipv4_number(part))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    if numbers[..numbers.len() - 1]
        .iter()
        .any(|number| *number > 255)
    {
        return false;
    }
    numbers[numbers.len() - 1] < (1u64 << (8 * (5 - numbers.len())))
}

fn parse_legacy_ipv4_number(raw: &str) -> Option<u64> {
    let (digits, radix) =
        if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            (hex, 16)
        } else if raw.len() > 1 && raw.starts_with('0') {
            (&raw[1..], 8)
        } else {
            (raw, 10)
        };
    if digits.is_empty() {
        return (raw == "0").then_some(0);
    }
    u64::from_str_radix(digits, radix).ok()
}

fn valid_canonical_path(value: &str) -> bool {
    value.starts_with('/')
        && value.is_ascii()
        && valid_canonical_component(value, false)
        && !value
            .split('/')
            .any(|segment| matches!(segment, "." | ".."))
}

fn valid_query(value: &str) -> bool {
    value.is_ascii() && valid_canonical_component(value, true)
}

fn valid_canonical_component(value: &str, query: bool) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !is_upper_hex(bytes[index + 1])
                || !is_upper_hex(bytes[index + 2])
            {
                return false;
            }
            let decoded = (hex_value(bytes[index + 1]) << 4) | hex_value(bytes[index + 2]);
            if decoded == 0
                || decoded == b'\\'
                || decoded.is_ascii_control()
                || is_unreserved(decoded)
                || (!query
                    && decoded == b'%'
                    && index + 4 < bytes.len()
                    && bytes[index + 3].is_ascii_hexdigit()
                    && bytes[index + 4].is_ascii_hexdigit())
            {
                return false;
            }
            index += 3;
        } else {
            if !is_allowed_raw_component_byte(bytes[index], query) {
                return false;
            }
            index += 1;
        }
    }
    true
}

fn is_allowed_raw_component_byte(byte: u8, query: bool) -> bool {
    is_unreserved(byte)
        || matches!(
            byte,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        )
        || byte == b'/'
        || (query && byte == b'?')
}

fn hex_value(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'A'..=b'F' => byte - b'A' + 10,
        _ => unreachable!("uppercase hexadecimal was checked before conversion"),
    }
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn is_upper_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || matches!(byte, b'A'..=b'F')
}

#[cfg(test)]
mod tests {
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    use super::*;

    fn example_url() -> CanonicalUrl {
        CanonicalUrl::new(
            HttpScheme::Https,
            CanonicalAuthority::new(
                HttpScheme::Https,
                CanonicalHost::new("xn--bcher-kva.example").unwrap(),
                443,
            )
            .unwrap(),
            "/a%2Fb",
            Some("x=1&x=2".to_owned()),
        )
        .unwrap()
    }

    fn example_facts() -> InterceptedRequestFacts {
        InterceptedRequestFacts::new(
            IngressMode::ConnectMitmInner,
            HttpVersion::Http11,
            HttpMethod::new("GET").unwrap(),
            example_url(),
            vec![
                HeaderField::new(
                    HeaderName::new("x-example").unwrap(),
                    HeaderValue::new(vec![b'a', 0x80]).unwrap(),
                ),
                HeaderField::new(
                    HeaderName::new("x-example").unwrap(),
                    HeaderValue::new(b"second".to_vec()).unwrap(),
                ),
            ],
            BodyMetadata::new(BodyFraming::ContentLength(0)),
            Some(UpgradeIntent::WebSocket),
        )
        .unwrap()
    }

    fn assert_unknown_field_rejected<T>(mut value: Value)
    where
        T: DeserializeOwned,
    {
        value
            .as_object_mut()
            .unwrap()
            .insert("unknown".to_owned(), Value::Null);
        assert!(serde_json::from_value::<T>(value).is_err());
    }

    #[test]
    fn schemes_and_versions_use_strict_wire_names() {
        assert_eq!(serde_json::to_value(HttpScheme::Https).unwrap(), "https");
        assert_eq!(serde_json::to_value(HttpVersion::Http11).unwrap(), "http11");
        assert!(serde_json::from_str::<HttpScheme>(r#""ftp""#).is_err());
        assert!(serde_json::from_str::<HttpVersion>(r#""http3""#).is_err());
    }

    #[test]
    fn ingress_has_exactly_the_supported_modes() {
        let modes = [
            IngressMode::ExplicitHttp,
            IngressMode::ExplicitHttps,
            IngressMode::TransparentHttp,
            IngressMode::ConnectMitmInner,
            IngressMode::TransparentHttps,
            IngressMode::OriginHttp,
            IngressMode::OriginHttps,
        ];
        let serialized = serde_json::to_value(modes).unwrap();
        assert_eq!(
            serialized,
            json!([
                "explicit_http",
                "explicit_https",
                "transparent_http",
                "connect_mitm_inner",
                "transparent_https",
                "origin_http",
                "origin_https"
            ])
        );
        assert!(serde_json::from_str::<IngressMode>(r#""reverse""#).is_err());
    }

    #[test]
    fn method_requires_an_uppercase_token() {
        for valid in ["GET", "M-SEARCH", "X_FOO", "123"] {
            assert_eq!(HttpMethod::new(valid).unwrap().as_str(), valid);
        }
        for invalid in ["", "get", "G ET", "G\nET", "MÉTHOD"] {
            assert_eq!(HttpMethod::new(invalid), Err(ValueError::InvalidMethod));
        }
        assert!(HttpMethod::new("X".repeat(65)).is_err());
        assert!(serde_json::from_str::<HttpMethod>(r#""get""#).is_err());
    }

    #[test]
    fn header_names_are_lowercase_tokens() {
        for valid in ["host", "x-example", "x_1"] {
            assert_eq!(HeaderName::new(valid).unwrap().as_str(), valid);
        }
        for invalid in ["", "Host", "bad name", ":authority", "naïve"] {
            assert_eq!(HeaderName::new(invalid), Err(ValueError::InvalidHeaderName));
        }
        assert!(serde_json::from_str::<HeaderName>(r#""Host""#).is_err());
    }

    #[test]
    fn header_values_preserve_exact_bytes_and_reject_line_controls() {
        let bytes = vec![b' ', b'\t', b'~', 0x80, 0xff];
        assert_eq!(HeaderValue::validate(&bytes), Ok(()));
        let value = HeaderValue::new(bytes.clone()).unwrap();
        assert_eq!(value.as_bytes(), bytes);
        for invalid in [vec![0], vec![b'\n'], vec![b'\r'], vec![0x7f]] {
            assert_eq!(
                HeaderValue::validate(&invalid),
                Err(ValueError::InvalidHeaderValue)
            );
            assert_eq!(
                HeaderValue::new(invalid),
                Err(ValueError::InvalidHeaderValue)
            );
        }
    }

    #[test]
    fn header_fields_preserve_order_and_duplicates() {
        let facts = example_facts();
        assert_eq!(facts.headers().len(), 2);
        assert_eq!(facts.headers()[0].value().as_bytes(), &[b'a', 0x80]);
        assert_eq!(facts.headers()[1].value().as_bytes(), b"second");
    }

    #[test]
    fn body_framing_keeps_explicit_zero_distinct() {
        assert_ne!(
            BodyMetadata::new(BodyFraming::None),
            BodyMetadata::new(BodyFraming::ContentLength(0))
        );
        assert_eq!(
            serde_json::to_value(BodyFraming::ContentLength(0)).unwrap(),
            json!({ "content_length": 0 })
        );
        assert!(serde_json::from_str::<BodyFraming>(r#""close_delimited""#).is_err());
        assert_unknown_field_rejected::<BodyMetadata>(json!({ "framing": "none" }));
        assert_eq!(
            serde_json::to_string(&UpgradeIntent::Other(
                UpgradeProtocol::new("test-echo/1").unwrap()
            ))
            .unwrap(),
            r#"{"other":"test-echo/1"}"#
        );
    }

    #[test]
    fn opaque_upgrade_protocol_preserves_large_transport_admitted_token() {
        let rendered = format!("test-{}", "x".repeat(64 * 1024 + 19));
        let protocol = UpgradeProtocol::new(rendered.clone()).unwrap();
        assert_eq!(protocol.as_str(), rendered);
        assert_eq!(protocol.name(), rendered);
        assert_eq!(protocol.version(), None);
    }

    #[test]
    fn canonical_hosts_accept_normalized_dns_and_ip_only() {
        for valid in [
            "example.test",
            "xn--bcher-kva.example",
            "127.0.0.1",
            "2001:db8::1",
        ] {
            assert_eq!(CanonicalHost::new(valid).unwrap().as_str(), valid);
        }
        for invalid in [
            "",
            "Example.test",
            "example.test.",
            "[2001:db8::1]",
            "2001:0db8::1",
            "::c000:201",
            "::ffff:192.0.2.1",
            "999.999.999.999",
            "xn--a",
            "-bad.test",
            "bad-.test",
            "bad..test",
            "éxample.test",
        ] {
            assert_eq!(CanonicalHost::new(invalid), Err(ValueError::InvalidHost));
        }
        assert!(serde_json::from_str::<CanonicalHost>(r#""Example.test""#).is_err());
    }

    #[test]
    fn authorities_render_origin_and_connect_forms() {
        let implicit = CanonicalAuthority::new(
            HttpScheme::Https,
            CanonicalHost::new("example.test").unwrap(),
            443,
        )
        .unwrap();
        assert_eq!(implicit.as_str(), "example.test");
        assert_eq!(implicit.connect_authority(), "example.test:443");
        assert_eq!(implicit.effective_port(), 443);

        let ipv6 = CanonicalAuthority::new(
            HttpScheme::Https,
            CanonicalHost::new("2001:db8::1").unwrap(),
            8443,
        )
        .unwrap();
        assert_eq!(ipv6.as_str(), "[2001:db8::1]:8443");
        assert_eq!(ipv6.connect_authority(), "[2001:db8::1]:8443");
        assert_eq!(ipv6.host().authority_form(), "[2001:db8::1]");
        assert_eq!(
            CanonicalAuthority::new(
                HttpScheme::Https,
                CanonicalHost::new("example.test").unwrap(),
                0,
            ),
            Err(ValueError::InvalidPort)
        );
    }

    #[test]
    fn authority_deserialization_recomputes_derived_forms() {
        let authority = CanonicalAuthority::new(
            HttpScheme::Https,
            CanonicalHost::new("example.test").unwrap(),
            443,
        )
        .unwrap();
        let value = serde_json::to_value(&authority).unwrap();
        assert_eq!(
            serde_json::from_value::<CanonicalAuthority>(value.clone()).unwrap(),
            authority
        );
        assert_unknown_field_rejected::<CanonicalAuthority>(value);
        assert!(
            serde_json::from_value::<CanonicalAuthority>(json!({
                "host": "example.test",
                "scheme": "https",
                "effective_port": 0
            }))
            .is_err()
        );
    }

    #[test]
    fn canonical_urls_are_composed_from_checked_parts() {
        let url = example_url();
        assert_eq!(url.as_str(), "https://xn--bcher-kva.example/a%2Fb?x=1&x=2");
        assert_eq!(url.scheme(), HttpScheme::Https);
        assert_eq!(url.authority().effective_port(), 443);
        assert_eq!(url.path(), "/a%2Fb");
        assert_eq!(url.query(), Some("x=1&x=2"));

        let authority = url.authority().clone();
        for invalid in [
            "", "relative", "/a b", "/a?b", "/a#b", "/a\\b", "/a%2f", "/a%", "/a[b", "/a`b",
        ] {
            assert!(
                CanonicalUrl::new(HttpScheme::Https, authority.clone(), invalid, None).is_err()
            );
        }
        assert!(CanonicalUrl::new(HttpScheme::Https, authority.clone(), "/a/../b", None).is_err());
        assert!(
            CanonicalUrl::new(
                HttpScheme::Https,
                authority,
                "/",
                Some("x=#fragment".to_owned())
            )
            .is_err()
        );
        let authority = CanonicalAuthority::new(
            HttpScheme::Https,
            CanonicalHost::new("example.test").unwrap(),
            443,
        )
        .unwrap();
        assert!(
            CanonicalUrl::new(
                HttpScheme::Https,
                authority,
                "/",
                Some("x=[raw]".to_owned())
            )
            .is_err()
        );
    }

    #[test]
    fn canonical_urls_allow_nested_encoding_only_in_queries() {
        let authority = CanonicalAuthority::new(
            HttpScheme::Https,
            CanonicalHost::new("example.test").unwrap(),
            443,
        )
        .unwrap();
        let query = "state=%257B%2522nonce%2522%253A%2522synthetic%2522%257D";

        let url = CanonicalUrl::new(
            HttpScheme::Https,
            authority.clone(),
            "/oauth/callback",
            Some(query.to_owned()),
        )
        .expect("canonical opaque query may contain nested encoding");
        assert_eq!(url.query(), Some(query));
        assert_eq!(
            url.as_str(),
            "https://example.test/oauth/callback?state=%257B%2522nonce%2522%253A%2522synthetic%2522%257D"
        );

        assert_eq!(
            CanonicalUrl::new(HttpScheme::Https, authority, "/%252Fadmin", None),
            Err(ValueError::InvalidPath)
        );
    }

    #[test]
    fn facts_preserve_checked_header_evidence() {
        let facts = example_facts();
        assert_eq!(facts.headers()[0].name().as_str(), "x-example");
        assert_eq!(facts.headers()[1].name().as_str(), "x-example");
        assert_eq!(facts.body().framing(), BodyFraming::ContentLength(0));
    }

    #[test]
    fn facts_reject_invalid_cross_field_shapes() {
        assert!(
            InterceptedRequestFacts::new(
                IngressMode::TransparentHttps,
                HttpVersion::Http2,
                HttpMethod::new("GET").unwrap(),
                example_url(),
                Vec::new(),
                BodyMetadata::new(BodyFraming::Http2Stream),
                Some(UpgradeIntent::WebSocket)
            )
            .is_err()
        );
        assert!(
            InterceptedRequestFacts::new(
                IngressMode::ExplicitHttps,
                HttpVersion::Http11,
                HttpMethod::new("GET").unwrap(),
                example_url(),
                vec![
                    HeaderField::new(
                        HeaderName::new("z-last").unwrap(),
                        HeaderValue::new(b"one".to_vec()).unwrap(),
                    ),
                    HeaderField::new(
                        HeaderName::new("a-first").unwrap(),
                        HeaderValue::new(b"two".to_vec()).unwrap(),
                    ),
                ],
                BodyMetadata::new(BodyFraming::None),
                None,
            )
            .is_err()
        );

        let http_url = CanonicalUrl::new(
            HttpScheme::Http,
            CanonicalAuthority::new(
                HttpScheme::Http,
                CanonicalHost::new("example.test").unwrap(),
                80,
            )
            .unwrap(),
            "/",
            None,
        )
        .unwrap();
        for mode in [IngressMode::ConnectMitmInner, IngressMode::TransparentHttps] {
            assert!(
                InterceptedRequestFacts::new(
                    mode,
                    HttpVersion::Http11,
                    HttpMethod::new("GET").unwrap(),
                    http_url.clone(),
                    Vec::new(),
                    BodyMetadata::new(BodyFraming::None),
                    None,
                )
                .is_err()
            );
        }
        assert!(
            InterceptedRequestFacts::new(
                IngressMode::TransparentHttp,
                HttpVersion::Http11,
                HttpMethod::new("GET").unwrap(),
                example_url(),
                Vec::new(),
                BodyMetadata::new(BodyFraming::None),
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn origin_facts_require_matching_scheme_and_reject_http10() {
        let http_url = CanonicalUrl::new(
            HttpScheme::Http,
            CanonicalAuthority::new(
                HttpScheme::Http,
                CanonicalHost::new("example.test").unwrap(),
                80,
            )
            .unwrap(),
            "/",
            None,
        )
        .unwrap();
        for (mode, mismatched_url) in [
            (IngressMode::OriginHttp, example_url()),
            (IngressMode::OriginHttps, http_url.clone()),
        ] {
            assert!(
                InterceptedRequestFacts::new(
                    mode,
                    HttpVersion::Http11,
                    HttpMethod::new("GET").unwrap(),
                    mismatched_url,
                    Vec::new(),
                    BodyMetadata::new(BodyFraming::None),
                    None,
                )
                .is_err()
            );
        }
        for mode in [IngressMode::OriginHttp, IngressMode::OriginHttps] {
            assert!(
                InterceptedRequestFacts::new(
                    mode,
                    HttpVersion::Http10,
                    HttpMethod::new("GET").unwrap(),
                    if mode == IngressMode::OriginHttp {
                        http_url.clone()
                    } else {
                        example_url()
                    },
                    Vec::new(),
                    BodyMetadata::new(BodyFraming::None),
                    None,
                )
                .is_err()
            );
        }
    }
}
