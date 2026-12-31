//! Sanitized, product-neutral observation facts.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

use access_execution_context::ExecutionContext;

use crate::{
    CanonicalAuthority, CanonicalUrl, ContractError, DecisionProvenance, DecisionReason,
    HeaderField, HeaderName, HeaderValue, HttpMethod, HttpVersion, IngressMode, StableId,
};

const MAX_SENSITIVE_HEADER_NAMES: usize = 4_096;
const MAX_SANITIZED_HEADER_FIELDS: usize = 4_096;
const MAX_OBSERVATION_FACT_BYTES: usize = 1024 * 1024;
const REDACTED_QUERY: &str = "REDACTED";

/// A canonical URL safe for operational sinks.
#[derive(Clone, Eq, PartialEq)]
pub struct SinkSafeUrl(CanonicalUrl);

impl SinkSafeUrl {
    /// Creates a sink-safe URL from an already canonical URL.
    ///
    /// An authored query is replaced by one fixed marker. The canonical path
    /// and every authority component are otherwise preserved exactly.
    #[must_use]
    pub fn from_canonical(url: &CanonicalUrl) -> Self {
        let query = url.query().map(|_| REDACTED_QUERY.to_owned());
        let mut rendered = format!(
            "{}://{}{}",
            url.scheme().as_str(),
            url.authority().as_str(),
            url.path()
        );
        if let Some(value) = &query {
            rendered.push('?');
            rendered.push_str(value);
        }
        let sanitized = CanonicalUrl {
            rendered,
            scheme: url.scheme(),
            authority: url.authority().clone(),
            path: url.path().to_owned(),
            query,
        };
        Self(sanitized)
    }

    /// Returns the complete sink-safe canonical URL.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Returns the sink-safe URL's canonical authority.
    #[must_use]
    pub const fn authority(&self) -> &CanonicalAuthority {
        self.0.authority()
    }

    /// Returns the unchanged canonical path.
    #[must_use]
    pub fn path(&self) -> &str {
        self.0.path()
    }

    /// Returns the fixed query marker when the source URL had a query.
    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.0.query()
    }
}

impl fmt::Debug for SinkSafeUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SinkSafeUrl")
            .field("scheme", &self.0.scheme())
            .field("authority", self.0.authority())
            .field("path", &self.0.path())
            .field("query_redacted", &self.0.query().is_some())
            .finish()
    }
}

/// The checked sensitive-header set shared by policy and observation adapters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SensitiveHeaderPolicy {
    names: Box<[HeaderName]>,
}

impl SensitiveHeaderPolicy {
    /// Builds the canonical union of fixed and configured sensitive names.
    ///
    /// The fixed set is `authorization`, `proxy-authorization`, `cookie`, and
    /// `set-cookie`. Duplicate configured names collapse into the one union.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidCollection`] when the union exceeds the
    /// shared header-name bound.
    pub fn new<I, C, D>(
        inbound_sensitive: I,
        internal_context: C,
        credential_destinations: D,
    ) -> Result<Self, ContractError>
    where
        I: IntoIterator<Item = HeaderName>,
        C: IntoIterator<Item = HeaderName>,
        D: IntoIterator<Item = HeaderName>,
    {
        let fixed = [
            "authorization",
            "proxy-authorization",
            "cookie",
            "set-cookie",
        ];
        let mut names = BTreeSet::new();
        for name in fixed {
            names.insert(HeaderName::new(name).map_err(|_| ContractError::InvalidContract)?);
        }
        for name in inbound_sensitive
            .into_iter()
            .chain(internal_context)
            .chain(credential_destinations)
        {
            names.insert(name);
            if names.len() > MAX_SENSITIVE_HEADER_NAMES {
                return Err(ContractError::InvalidCollection);
            }
        }
        Ok(Self {
            names: names.into_iter().collect(),
        })
    }

    /// Returns sorted, duplicate-free sensitive names.
    #[must_use]
    pub fn names(&self) -> &[HeaderName] {
        &self.names
    }

    /// Tests whether a canonical name is sensitive.
    #[must_use]
    pub fn contains(&self, name: &HeaderName) -> bool {
        self.names.binary_search(name).is_ok()
    }

    /// Returns sorted, duplicate-free sensitive names present in `headers`.
    #[must_use]
    pub fn sensitive_presence(&self, headers: &[HeaderField]) -> Box<[HeaderName]> {
        self.names
            .iter()
            .filter(|name| headers.iter().any(|field| field.name() == *name))
            .cloned()
            .collect()
    }

    /// Copies checked fields into a sink-specific value projection.
    ///
    /// Sensitive values are represented only by [`SanitizedHeaderValue::Redacted`].
    /// Duplicate fields and their original order are preserved.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidCollection`] when too many fields are
    /// supplied.
    pub fn sanitize_headers(
        &self,
        headers: &[HeaderField],
    ) -> Result<Box<[SanitizedHeaderField]>, ContractError> {
        if headers.len() > MAX_SANITIZED_HEADER_FIELDS {
            return Err(ContractError::InvalidCollection);
        }
        let retained_bytes = headers.iter().try_fold(
            headers
                .len()
                .checked_mul(std::mem::size_of::<SanitizedHeaderField>())
                .ok_or(ContractError::InvalidCollection)?,
            |total, field| {
                let value_bytes = if self.contains(field.name()) {
                    0
                } else {
                    field.value().as_bytes().len()
                };
                total
                    .checked_add(field.name().as_str().len())
                    .and_then(|value| value.checked_add(value_bytes))
                    .ok_or(ContractError::InvalidCollection)
            },
        )?;
        if retained_bytes > MAX_OBSERVATION_FACT_BYTES {
            return Err(ContractError::InvalidCollection);
        }
        let projected: Box<[SanitizedHeaderField]> = headers
            .iter()
            .map(|field| SanitizedHeaderField {
                name: field.name().clone(),
                value: if self.contains(field.name()) {
                    SanitizedHeaderValue::Redacted
                } else {
                    SanitizedHeaderValue::Visible(field.value().clone())
                },
            })
            .collect();
        if sanitized_headers_retained_bytes(&projected) > MAX_OBSERVATION_FACT_BYTES {
            return Err(ContractError::InvalidCollection);
        }
        Ok(projected)
    }
}

/// One checked header field safe for an observation adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SanitizedHeaderField {
    name: HeaderName,
    value: SanitizedHeaderValue,
}

impl SanitizedHeaderField {
    /// Creates a value-omitted sensitive field without accepting value bytes.
    #[must_use]
    pub const fn redacted(name: HeaderName) -> Self {
        Self {
            name,
            value: SanitizedHeaderValue::Redacted,
        }
    }

    /// Creates a visible checked field.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidContract`] when `name` is classified
    /// as sensitive by `policy`.
    pub fn visible(
        policy: &SensitiveHeaderPolicy,
        name: HeaderName,
        value: HeaderValue,
    ) -> Result<Self, ContractError> {
        if policy.contains(&name) {
            return Err(ContractError::InvalidContract);
        }
        Ok(Self {
            name,
            value: SanitizedHeaderValue::Visible(value),
        })
    }

    /// Returns the canonical field name.
    #[must_use]
    pub const fn name(&self) -> &HeaderName {
        &self.name
    }

    /// Returns either the visible checked value or an opaque redaction marker.
    #[must_use]
    pub const fn value(&self) -> &SanitizedHeaderValue {
        &self.value
    }
}

/// A value-bearing or value-omitted observation field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SanitizedHeaderValue {
    /// The field was classified as sensitive; no value byte was copied.
    Redacted,
    /// A checked field outside the exact sensitive-header policy.
    Visible(HeaderValue),
}

impl SanitizedHeaderValue {
    /// Returns visible bytes, or `None` when the field was redacted.
    #[must_use]
    pub fn visible_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Redacted => None,
            Self::Visible(value) => Some(value.as_bytes()),
        }
    }
}

/// The one final operational policy decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecisionDisposition {
    /// Forwarding was authorized.
    Allow,
    /// Forwarding was denied.
    Deny,
}

/// Sanitized source of one final decision event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecisionAuditSource {
    /// A final result from the sole neutral policy evaluation path.
    Policy(DecisionProvenance),
    /// A local denial before or outside policy evaluation.
    Local(DecisionReason),
}

impl DecisionAuditSource {
    /// Returns the stable terminal reason.
    #[must_use]
    pub const fn reason(&self) -> DecisionReason {
        match self {
            Self::Policy(provenance) => provenance.reason(),
            Self::Local(reason) => *reason,
        }
    }

    /// Returns neutral policy provenance when policy produced the decision.
    #[must_use]
    pub const fn provenance(&self) -> Option<&DecisionProvenance> {
        match self {
            Self::Policy(provenance) => Some(provenance),
            Self::Local(_) => None,
        }
    }
}

/// Borrowed inputs used to construct sanitized decision-audit facts.
#[derive(Clone, Copy)]
pub struct DecisionAuditFactsInput<'a> {
    /// Product-assigned stable request identifier.
    pub request_id: &'a StableId,
    /// Final decision after all local and delegated resolution.
    pub disposition: DecisionDisposition,
    /// Canonical method, absent only when normalization failed earlier.
    pub method: Option<&'a HttpMethod>,
    /// Canonical URL, absent only when normalization failed earlier.
    pub url: Option<&'a CanonicalUrl>,
    /// Canonical peer address when available.
    pub peer_ip: Option<IpAddr>,
    /// Checked policy provenance or local denial reason.
    pub source: &'a DecisionAuditSource,
    /// Sanitized checked identity attribution, required for policy decisions.
    pub identity_attribution: Option<&'a access_identity::IdentityAttribution>,
    /// Optional checked execution context admitted for this request.
    pub execution_context: Option<&'a ExecutionContext>,
    /// Sorted, duplicate-free sensitive names present on the request.
    pub sensitive_header_presence: &'a [HeaderName],
}

/// Owned sanitized facts submitted to the best-effort decision sink.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecisionAuditFacts {
    request_id: StableId,
    disposition: DecisionDisposition,
    method: Option<HttpMethod>,
    url: Option<SinkSafeUrl>,
    peer_ip: Option<IpAddr>,
    source: DecisionAuditSource,
    identity_attribution: Option<access_identity::IdentityAttribution>,
    execution_context: Option<ExecutionContext>,
    sensitive_header_presence: Box<[HeaderName]>,
}

impl DecisionAuditFacts {
    /// Checks and owns one final decision event.
    ///
    /// # Errors
    ///
    /// Rejects noncanonical or oversized sensitive-name presence. Policy facts
    /// require a canonical method, canonical URL, and sanitized checked identity
    /// attribution. A local source cannot report an allow disposition.
    pub fn new(input: DecisionAuditFactsInput<'_>) -> Result<Self, ContractError> {
        if input.sensitive_header_presence.len() > MAX_SENSITIVE_HEADER_NAMES
            || input
                .sensitive_header_presence
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(ContractError::InvalidCollection);
        }
        if input.disposition == DecisionDisposition::Allow
            && matches!(input.source, DecisionAuditSource::Local(_))
        {
            return Err(ContractError::InvalidContract);
        }
        if matches!(input.source, DecisionAuditSource::Policy(_))
            && (input.method.is_none()
                || input.url.is_none()
                || input.identity_attribution.is_none())
        {
            return Err(ContractError::InvalidContract);
        }
        let facts = Self {
            request_id: input.request_id.clone(),
            disposition: input.disposition,
            method: input.method.cloned(),
            url: input.url.map(SinkSafeUrl::from_canonical),
            peer_ip: input.peer_ip,
            source: input.source.clone(),
            identity_attribution: input.identity_attribution.cloned(),
            execution_context: input.execution_context.cloned(),
            sensitive_header_presence: input.sensitive_header_presence.into(),
        };
        if facts.retained_bytes() > MAX_OBSERVATION_FACT_BYTES {
            return Err(ContractError::InvalidCollection);
        }
        Ok(facts)
    }

    /// Returns the stable product request identifier.
    #[must_use]
    pub const fn request_id(&self) -> &StableId {
        &self.request_id
    }

    /// Returns the final allow or deny disposition.
    #[must_use]
    pub const fn disposition(&self) -> DecisionDisposition {
        self.disposition
    }

    /// Returns the canonical method when normalization reached that stage.
    #[must_use]
    pub const fn method(&self) -> Option<&HttpMethod> {
        self.method.as_ref()
    }

    /// Returns the sink-safe URL, never a raw failed normalization input.
    #[must_use]
    pub const fn url(&self) -> Option<&SinkSafeUrl> {
        self.url.as_ref()
    }

    /// Returns the canonical peer address when available.
    #[must_use]
    pub const fn peer_ip(&self) -> Option<IpAddr> {
        self.peer_ip
    }

    /// Returns the checked decision source.
    #[must_use]
    pub const fn source(&self) -> &DecisionAuditSource {
        &self.source
    }

    /// Returns sanitized checked identity attribution when admission reached
    /// that stage.
    #[must_use]
    pub const fn identity_attribution(&self) -> Option<&access_identity::IdentityAttribution> {
        self.identity_attribution.as_ref()
    }

    /// Returns the optional checked execution context admitted for this request.
    #[must_use]
    pub const fn execution_context(&self) -> Option<&ExecutionContext> {
        self.execution_context.as_ref()
    }

    /// Returns the stable terminal reason.
    #[must_use]
    pub const fn reason(&self) -> DecisionReason {
        self.source.reason()
    }

    /// Returns neutral policy provenance when policy produced the decision.
    #[must_use]
    pub const fn provenance(&self) -> Option<&DecisionProvenance> {
        self.source.provenance()
    }

    /// Returns canonical sensitive-name presence without value bytes.
    #[must_use]
    pub fn sensitive_header_presence(&self) -> &[HeaderName] {
        &self.sensitive_header_presence
    }

    /// Returns a conservative retained-byte charge for bounded queue admission.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        let dynamic = self
            .request_id
            .retained_heap_bytes()
            .saturating_add(self.method.as_ref().map_or(0, |value| value.0.capacity()))
            .saturating_add(self.url.as_ref().map_or(0, sink_safe_url_heap_bytes))
            .saturating_add(match &self.source {
                DecisionAuditSource::Policy(provenance) => provenance
                    .trace_id()
                    .map_or(0, StableId::retained_heap_bytes)
                    .saturating_add(match provenance.effective_policy() {
                        crate::EffectivePolicy::Default => 0,
                        crate::EffectivePolicy::Rule { id, .. } => id.retained_heap_bytes(),
                    }),
                DecisionAuditSource::Local(_) => 0,
            })
            .saturating_add(
                self.identity_attribution
                    .as_ref()
                    .map_or(0, access_identity::IdentityAttribution::retained_heap_bytes),
            )
            .saturating_add(
                self.execution_context
                    .as_ref()
                    .map_or(0, |context| context.as_str().len()),
            )
            .saturating_add(
                self.sensitive_header_presence
                    .iter()
                    .map(|name| name.0.capacity())
                    .fold(0_usize, usize::saturating_add),
            )
            .saturating_add(
                self.sensitive_header_presence
                    .len()
                    .saturating_mul(std::mem::size_of::<HeaderName>()),
            );
        std::mem::size_of::<Self>().saturating_add(dynamic)
    }
}

/// One capture selection point.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptureEvent {
    /// An authorized request.
    RequestAllowed,
    /// An authorized response.
    ResponseAllowed,
    /// A denied request.
    RequestDenied,
    /// A denied response.
    ResponseDenied,
}

impl CaptureEvent {
    const fn bit(self) -> u8 {
        match self {
            Self::RequestAllowed => 1 << 0,
            Self::ResponseAllowed => 1 << 1,
            Self::RequestDenied => 1 << 2,
            Self::ResponseDenied => 1 << 3,
        }
    }
}

/// A checked nonempty, duplicate-free capture event policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaptureEventPolicy(u8);

impl CaptureEventPolicy {
    /// Compiles one capture event set.
    ///
    /// # Errors
    ///
    /// Rejects an empty set or a duplicate event.
    pub fn new(events: impl IntoIterator<Item = CaptureEvent>) -> Result<Self, ContractError> {
        let mut bits = 0_u8;
        for event in events {
            let bit = event.bit();
            if bits & bit != 0 {
                return Err(ContractError::InvalidCollection);
            }
            bits |= bit;
        }
        if bits == 0 {
            return Err(ContractError::InvalidCollection);
        }
        Ok(Self(bits))
    }

    /// Tests whether this snapshot selects an event.
    #[must_use]
    pub const fn captures(self, event: CaptureEvent) -> bool {
        self.0 & event.bit() != 0
    }

    /// Returns the number of selected events.
    #[must_use]
    pub const fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    /// Reports whether the policy selects no events.
    ///
    /// A constructed policy is always nonempty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }
}

/// Borrowed inputs for neutral capture metadata.
#[derive(Clone, Copy)]
pub struct CaptureFactsInput<'a> {
    /// Stable product request identifier.
    pub request_id: &'a StableId,
    /// Selected capture point.
    pub event: CaptureEvent,
    /// Ingress mode.
    pub ingress_mode: IngressMode,
    /// Canonical method when available.
    pub method: Option<&'a HttpMethod>,
    /// Canonical request URL when available.
    pub url: Option<&'a CanonicalUrl>,
    /// Canonical client IP when available.
    pub client_ip: Option<IpAddr>,
    /// Canonical target authority when available.
    pub target: Option<&'a CanonicalAuthority>,
    /// HTTP version when applicable.
    pub version: Option<HttpVersion>,
    /// Response status when applicable.
    pub status: Option<u16>,
    /// Fields already projected without copying classified-sensitive values.
    pub headers: &'a [SanitizedHeaderField],
}

/// Owned sanitized capture metadata, excluding body and product artifact fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureFacts {
    request_id: StableId,
    event: CaptureEvent,
    ingress_mode: IngressMode,
    method: Option<HttpMethod>,
    url: Option<SinkSafeUrl>,
    client_ip: Option<IpAddr>,
    target: Option<CanonicalAuthority>,
    version: Option<HttpVersion>,
    status: Option<u16>,
    headers: Box<[SanitizedHeaderField]>,
}

impl CaptureFacts {
    /// Checks and owns sanitized capture metadata.
    ///
    /// # Errors
    ///
    /// Rejects an invalid response status or excessive header count.
    pub fn new(
        sensitive_headers: &SensitiveHeaderPolicy,
        input: CaptureFactsInput<'_>,
    ) -> Result<Self, ContractError> {
        if input
            .status
            .is_some_and(|status| !(100..=599).contains(&status))
        {
            return Err(ContractError::InvalidContract);
        }
        if input.headers.len() > MAX_SANITIZED_HEADER_FIELDS
            || sanitized_headers_retained_bytes(input.headers) > MAX_OBSERVATION_FACT_BYTES
        {
            return Err(ContractError::InvalidCollection);
        }
        if input.headers.iter().any(|field| {
            matches!(field.value(), SanitizedHeaderValue::Visible(_))
                && sensitive_headers.contains(field.name())
        }) {
            return Err(ContractError::InvalidContract);
        }
        let facts = Self {
            request_id: input.request_id.clone(),
            event: input.event,
            ingress_mode: input.ingress_mode,
            method: input.method.cloned(),
            url: input.url.map(SinkSafeUrl::from_canonical),
            client_ip: input.client_ip,
            target: input.target.cloned(),
            version: input.version,
            status: input.status,
            headers: input.headers.into(),
        };
        if facts.retained_bytes() > MAX_OBSERVATION_FACT_BYTES {
            return Err(ContractError::InvalidCollection);
        }
        Ok(facts)
    }

    /// Returns the stable request identifier.
    #[must_use]
    pub const fn request_id(&self) -> &StableId {
        &self.request_id
    }

    /// Returns the selected capture point.
    #[must_use]
    pub const fn event(&self) -> CaptureEvent {
        self.event
    }

    /// Returns the ingress mode.
    #[must_use]
    pub const fn ingress_mode(&self) -> IngressMode {
        self.ingress_mode
    }

    /// Returns the canonical method when available.
    #[must_use]
    pub const fn method(&self) -> Option<&HttpMethod> {
        self.method.as_ref()
    }

    /// Returns the sink-safe URL when normalization succeeded.
    #[must_use]
    pub const fn url(&self) -> Option<&SinkSafeUrl> {
        self.url.as_ref()
    }

    /// Returns the canonical client IP when available.
    #[must_use]
    pub const fn client_ip(&self) -> Option<IpAddr> {
        self.client_ip
    }

    /// Returns the canonical target authority when available.
    #[must_use]
    pub const fn target(&self) -> Option<&CanonicalAuthority> {
        self.target.as_ref()
    }

    /// Returns the protocol version when applicable.
    #[must_use]
    pub const fn version(&self) -> Option<HttpVersion> {
        self.version
    }

    /// Returns the response status when applicable.
    #[must_use]
    pub const fn status(&self) -> Option<u16> {
        self.status
    }

    /// Returns sanitized fields in original order.
    #[must_use]
    pub fn headers(&self) -> &[SanitizedHeaderField] {
        &self.headers
    }

    /// Returns a conservative retained-byte charge for product capture queues.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.request_id.retained_heap_bytes())
            .saturating_add(self.method.as_ref().map_or(0, |value| value.0.capacity()))
            .saturating_add(self.url.as_ref().map_or(0, sink_safe_url_heap_bytes))
            .saturating_add(self.target.as_ref().map_or(0, authority_heap_bytes))
            .saturating_add(sanitized_headers_retained_bytes(&self.headers))
    }
}

fn authority_heap_bytes(authority: &CanonicalAuthority) -> usize {
    authority
        .rendered
        .capacity()
        .saturating_add(authority.host.0.capacity())
        .saturating_add(authority.connect_authority.capacity())
}

fn sink_safe_url_heap_bytes(url: &SinkSafeUrl) -> usize {
    url.0
        .rendered
        .capacity()
        .saturating_add(authority_heap_bytes(&url.0.authority))
        .saturating_add(url.0.path.capacity())
        .saturating_add(url.0.query.as_ref().map_or(0, String::capacity))
}

fn sanitized_headers_retained_bytes(headers: &[SanitizedHeaderField]) -> usize {
    headers
        .len()
        .saturating_mul(std::mem::size_of::<SanitizedHeaderField>())
        .saturating_add(
            headers
                .iter()
                .map(|field| {
                    field.name.0.capacity().saturating_add(match &field.value {
                        SanitizedHeaderValue::Redacted => 0,
                        SanitizedHeaderValue::Visible(value) => value.0.capacity(),
                    })
                })
                .fold(0_usize, usize::saturating_add),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CanonicalHost, DecisionReason, DecisionReasonCategory, EffectivePolicy, HeaderValue,
        HttpScheme, PolicyGeneration,
    };

    fn url(query: Option<&str>) -> CanonicalUrl {
        CanonicalUrl::new(
            HttpScheme::Https,
            CanonicalAuthority::new(
                HttpScheme::Https,
                CanonicalHost::new("example.test").unwrap(),
                8443,
            )
            .unwrap(),
            "/private/path",
            query.map(str::to_owned),
        )
        .unwrap()
    }

    fn provenance() -> DecisionProvenance {
        DecisionProvenance::new(
            PolicyGeneration::new(1).unwrap(),
            EffectivePolicy::Default,
            DecisionReason::new(DecisionReasonCategory::Policy, 7),
            None,
        )
    }

    #[test]
    fn sink_safe_url_preserves_canonical_path_and_redacts_only_query() {
        let safe = SinkSafeUrl::from_canonical(&url(Some("token=secret&x=1")));
        assert_eq!(
            safe.as_str(),
            "https://example.test:8443/private/path?REDACTED"
        );
        assert_eq!(safe.path(), "/private/path");
        assert_eq!(safe.query(), Some("REDACTED"));
        assert_eq!(
            SinkSafeUrl::from_canonical(&url(None)).as_str(),
            "https://example.test:8443/private/path"
        );
    }

    #[test]
    fn sensitive_policy_unions_names_and_never_copies_sensitive_values() {
        let policy = SensitiveHeaderPolicy::new(
            [HeaderName::new("x-inbound").unwrap()],
            [HeaderName::new("x-context").unwrap()],
            [HeaderName::new("x-credential").unwrap()],
        )
        .unwrap();
        assert!(policy.contains(&HeaderName::new("authorization").unwrap()));
        assert!(policy.contains(&HeaderName::new("set-cookie").unwrap()));
        assert!(policy.contains(&HeaderName::new("x-credential").unwrap()));

        let fields = vec![
            HeaderField::new(
                HeaderName::new("authorization").unwrap(),
                HeaderValue::new(b"secret-marker".to_vec()).unwrap(),
            ),
            HeaderField::new(
                HeaderName::new("x-visible").unwrap(),
                HeaderValue::new(b"visible".to_vec()).unwrap(),
            ),
        ];
        let sanitized = policy.sanitize_headers(&fields).unwrap();
        assert_eq!(sanitized[0].value(), &SanitizedHeaderValue::Redacted);
        assert_eq!(
            sanitized[1].value().visible_bytes(),
            Some(b"visible".as_slice())
        );
        assert!(!format!("{sanitized:?}").contains("secret-marker"));

        let oversized = vec![b'x'; MAX_OBSERVATION_FACT_BYTES + 1];
        let oversized_fields = [HeaderField::new(
            HeaderName::new("x-visible").unwrap(),
            HeaderValue::new(oversized).unwrap(),
        )];
        assert_eq!(
            policy.sanitize_headers(&oversized_fields),
            Err(ContractError::InvalidCollection)
        );
    }

    #[test]
    fn decision_facts_require_canonical_sensitive_presence() {
        let request_id = StableId::new("request").unwrap();
        let method = HttpMethod::new("GET").unwrap();
        let url = url(Some("secret=yes"));
        let provenance = provenance();
        let source = DecisionAuditSource::Policy(provenance);
        let attribution =
            access_identity::IdentityAttribution::from(&access_identity::IdentityContext::Disabled);
        let first = HeaderName::new("x-first").unwrap();
        let second = HeaderName::new("x-second").unwrap();
        let facts = DecisionAuditFacts::new(DecisionAuditFactsInput {
            request_id: &request_id,
            disposition: DecisionDisposition::Deny,
            method: Some(&method),
            url: Some(&url),
            peer_ip: Some("192.0.2.1".parse().unwrap()),
            source: &source,
            identity_attribution: Some(&attribution),
            execution_context: None,
            sensitive_header_presence: &[first.clone(), second.clone()],
        })
        .unwrap();
        assert_eq!(facts.url().unwrap().query(), Some("REDACTED"));
        assert_eq!(facts.identity_attribution(), Some(&attribution));
        assert_eq!(facts.execution_context(), None);
        assert_eq!(
            facts.sensitive_header_presence(),
            &[first.clone(), second.clone()]
        );
        assert!(
            DecisionAuditFacts::new(DecisionAuditFactsInput {
                request_id: &request_id,
                disposition: DecisionDisposition::Deny,
                method: Some(&method),
                url: Some(&url),
                peer_ip: None,
                source: &source,
                identity_attribution: Some(&attribution),
                execution_context: None,
                sensitive_header_presence: &[second, first],
            })
            .is_err()
        );
        let local =
            DecisionAuditSource::Local(DecisionReason::new(DecisionReasonCategory::Transport, 1));
        let local_facts = DecisionAuditFacts::new(DecisionAuditFactsInput {
            request_id: &request_id,
            disposition: DecisionDisposition::Deny,
            method: None,
            url: None,
            peer_ip: None,
            source: &local,
            identity_attribution: None,
            execution_context: None,
            sensitive_header_presence: &[],
        })
        .unwrap();
        assert_eq!(local_facts.identity_attribution(), None);
        assert_eq!(local_facts.execution_context(), None);
        let authenticated_context = access_identity::authenticated_identity_context_fixture();
        let authenticated_attribution =
            access_identity::IdentityAttribution::from(&authenticated_context);
        let attributed_local_facts = DecisionAuditFacts::new(DecisionAuditFactsInput {
            request_id: &request_id,
            disposition: DecisionDisposition::Deny,
            method: None,
            url: None,
            peer_ip: None,
            source: &local,
            identity_attribution: Some(&authenticated_attribution),
            execution_context: None,
            sensitive_header_presence: &[],
        })
        .unwrap();
        assert_eq!(
            attributed_local_facts
                .retained_bytes()
                .checked_sub(local_facts.retained_bytes()),
            Some(authenticated_attribution.retained_heap_bytes())
        );
        assert!(
            DecisionAuditFacts::new(DecisionAuditFactsInput {
                request_id: &request_id,
                disposition: DecisionDisposition::Allow,
                method: Some(&method),
                url: None,
                peer_ip: None,
                source: &local,
                identity_attribution: None,
                execution_context: None,
                sensitive_header_presence: &[],
            })
            .is_err()
        );
    }

    #[test]
    fn decision_facts_retain_execution_context_and_charge_its_bytes() {
        let request_id = StableId::new("request").unwrap();
        let source =
            DecisionAuditSource::Local(DecisionReason::new(DecisionReasonCategory::Transport, 1));
        let execution_context = ExecutionContext::new("internal").unwrap();
        let facts = |execution_context| {
            DecisionAuditFacts::new(DecisionAuditFactsInput {
                request_id: &request_id,
                disposition: DecisionDisposition::Deny,
                method: None,
                url: None,
                peer_ip: None,
                source: &source,
                identity_attribution: None,
                execution_context,
                sensitive_header_presence: &[],
            })
            .unwrap()
        };

        let context_free = facts(None);
        let contextual = facts(Some(&execution_context));
        assert_eq!(contextual.execution_context(), Some(&execution_context));
        assert_eq!(
            contextual
                .retained_bytes()
                .checked_sub(context_free.retained_bytes()),
            Some(execution_context.as_str().len())
        );
    }

    #[test]
    fn policy_decision_facts_require_method_url_and_identity_attribution() {
        let request_id = StableId::new("request").unwrap();
        let method = HttpMethod::new("GET").unwrap();
        let url = url(None);
        let source = DecisionAuditSource::Policy(provenance());
        let attribution =
            access_identity::IdentityAttribution::from(&access_identity::IdentityContext::Disabled);

        for (method, url, attribution) in [
            (None, Some(&url), Some(&attribution)),
            (Some(&method), None, Some(&attribution)),
            (Some(&method), Some(&url), None),
        ] {
            assert!(
                DecisionAuditFacts::new(DecisionAuditFactsInput {
                    request_id: &request_id,
                    disposition: DecisionDisposition::Deny,
                    method,
                    url,
                    peer_ip: None,
                    source: &source,
                    identity_attribution: attribution,
                    execution_context: None,
                    sensitive_header_presence: &[],
                })
                .is_err()
            );
        }
    }

    #[test]
    fn capture_facts_accept_preprojected_headers_without_sensitive_values() {
        let request_id = StableId::new("capture").unwrap();
        let url = url(Some("token=secret"));
        let method = HttpMethod::new("GET").unwrap();
        let policy = SensitiveHeaderPolicy::new([], [], []).unwrap();
        let headers = [
            SanitizedHeaderField::redacted(HeaderName::new("authorization").unwrap()),
            SanitizedHeaderField::visible(
                &policy,
                HeaderName::new("x-visible").unwrap(),
                HeaderValue::new(b"visible".to_vec()).unwrap(),
            )
            .unwrap(),
        ];
        let facts = CaptureFacts::new(
            &policy,
            CaptureFactsInput {
                request_id: &request_id,
                event: CaptureEvent::RequestDenied,
                ingress_mode: IngressMode::ExplicitHttp,
                method: Some(&method),
                url: Some(&url),
                client_ip: Some("192.0.2.1".parse().unwrap()),
                target: Some(url.authority()),
                version: Some(HttpVersion::Http11),
                status: None,
                headers: &headers,
            },
        )
        .unwrap();
        assert_eq!(facts.url().unwrap().query(), Some("REDACTED"));
        assert_eq!(facts.headers()[0].value(), &SanitizedHeaderValue::Redacted);
        assert!(
            SanitizedHeaderField::visible(
                &policy,
                HeaderName::new("authorization").unwrap(),
                HeaderValue::new(b"never-retained".to_vec()).unwrap(),
            )
            .is_err()
        );

        let exact_policy =
            SensitiveHeaderPolicy::new([], [], [HeaderName::new("x-visible").unwrap()]).unwrap();
        assert_eq!(
            CaptureFacts::new(
                &exact_policy,
                CaptureFactsInput {
                    request_id: &request_id,
                    event: CaptureEvent::RequestDenied,
                    ingress_mode: IngressMode::ExplicitHttp,
                    method: Some(&method),
                    url: Some(&url),
                    client_ip: None,
                    target: Some(url.authority()),
                    version: Some(HttpVersion::Http11),
                    status: None,
                    headers: &headers,
                },
            ),
            Err(ContractError::InvalidContract)
        );
    }

    #[test]
    fn capture_facts_reject_excess_retained_capacity() {
        let request_id = StableId::new("capture-capacity").unwrap();
        let policy = SensitiveHeaderPolicy::new([], [], []).unwrap();
        let mut value = Vec::with_capacity(MAX_OBSERVATION_FACT_BYTES + 1);
        value.push(b'x');
        let headers = [SanitizedHeaderField::visible(
            &policy,
            HeaderName::new("x-visible").unwrap(),
            HeaderValue::new(value).unwrap(),
        )
        .unwrap()];
        assert_eq!(
            CaptureFacts::new(
                &policy,
                CaptureFactsInput {
                    request_id: &request_id,
                    event: CaptureEvent::RequestAllowed,
                    ingress_mode: IngressMode::ExplicitHttp,
                    method: None,
                    url: None,
                    client_ip: None,
                    target: None,
                    version: Some(HttpVersion::Http11),
                    status: None,
                    headers: &headers,
                },
            ),
            Err(ContractError::InvalidCollection)
        );
    }

    #[test]
    fn capture_event_policy_is_nonempty_and_duplicate_free() {
        assert!(CaptureEventPolicy::new([]).is_err());
        assert!(
            CaptureEventPolicy::new([CaptureEvent::RequestAllowed, CaptureEvent::RequestAllowed])
                .is_err()
        );
        let policy =
            CaptureEventPolicy::new([CaptureEvent::RequestAllowed, CaptureEvent::ResponseDenied])
                .unwrap();
        assert_eq!(policy.len(), 2);
        assert!(policy.captures(CaptureEvent::RequestAllowed));
        assert!(!policy.captures(CaptureEvent::ResponseAllowed));
    }
}
