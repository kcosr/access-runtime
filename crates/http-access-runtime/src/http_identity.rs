//! Transport-neutral HTTP identity admission contracts.

use access_execution_context::ExecutionContext;
use access_identity::{
    AssertedSubjectDisposition, AssertedSubjectEvidence, AssertedSubjectGeneration,
    AssertedSubjectName, AuthorityId, PrincipalId, VerifiedBearerFingerprint,
};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use access_identity::{AdmittedIdentity, AuthenticatedIdentity, IdentityContext, SensitiveBearer};

use crate::{BoxFuture, ListenerMode, ListenerTransport, RuntimeError};

pub use http_access_types::HTTP_IDENTITY_TOKEN_HEADER;

/// Identity requirement enforced at one listener boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListenerIdentityMode {
    /// No identity presentation is accepted.
    Disabled,
    /// A missing configured presentation is anonymous; a presentation is authenticated.
    Optional,
    /// Every request or already-admitted Access Flow must be authenticated.
    Required,
}

/// Protected request field used for request-scoped HTTP identity admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListenerIdentityCarrier {
    /// The globally reserved `X-AW-Identity-Token` field.
    XAwIdentityToken,
    /// Explicit-proxy Basic authentication: principal ID as username and bearer as password.
    ProxyAuthorizationBasic,
    /// An RFC 9110 `Authorization: Bearer <token>` field.
    AuthorizationBearer,
}

/// Evidence accepted at a direct HTTP listener.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListenerIdentitySource {
    /// A validated credential supplies identity.
    Token,
    /// An administrator maps the immediate kernel peer to identity.
    PeerIp,
    /// Either evidence suffices; both must agree when present.
    TokenOrPeerIp,
    /// Both credential and mapped peer must agree.
    TokenAndPeerIp,
}

/// A checked principal selector in the namespace of its identity resolver.
///
/// The product supplies both identifiers from its trusted peer binding and
/// resolves the principal kind and memberships in that selected catalog.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpIngressPrincipal {
    authority: AuthorityId,
    id: PrincipalId,
}

impl HttpIngressPrincipal {
    /// Selects a principal within its checked resolver namespace.
    #[must_use]
    pub const fn new(authority: AuthorityId, id: PrincipalId) -> Self {
        Self { authority, id }
    }

    /// Returns the resolver namespace that owns this principal identifier.
    #[must_use]
    pub const fn authority(&self) -> &AuthorityId {
        &self.authority
    }

    /// Returns the principal identifier within the selected namespace.
    #[must_use]
    pub const fn id(&self) -> &PrincipalId {
        &self.id
    }
}

/// A product's immutable lookup result for a trusted TCP peer.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HttpIngressBinding {
    principal: Option<HttpIngressPrincipal>,
    execution_context: Option<ExecutionContext>,
}

impl HttpIngressBinding {
    /// Builds independently matched principal and execution context evidence.
    #[must_use]
    pub const fn new(
        principal: Option<HttpIngressPrincipal>,
        execution_context: Option<ExecutionContext>,
    ) -> Self {
        Self {
            principal,
            execution_context,
        }
    }
    /// Returns the namespace-qualified mapped principal, before catalog admission.
    #[must_use]
    pub fn principal(&self) -> Option<&HttpIngressPrincipal> {
        self.principal.as_ref()
    }
    /// Returns the trusted mapped execution context.
    #[must_use]
    pub fn execution_context(&self) -> Option<&ExecutionContext> {
        self.execution_context.as_ref()
    }
}

/// Immutable product binding lookup, evaluated only on a kernel TCP peer.
pub trait HttpIngressBindingLookup: Send + Sync + fmt::Debug {
    /// Matches independently checked principal and context outputs.
    fn lookup(&self, peer: IpAddr) -> HttpIngressBinding;
}

/// Closed checked listener identity contract.
///
/// The private representation rejects disabled identity with evidence and
/// credential carriers without a token-capable source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListenerIdentityContract {
    mode: ListenerIdentityMode,
    carrier: Option<ListenerIdentityCarrier>,
    source: Option<ListenerIdentitySource>,
    subject_header: Option<&'static str>,
}

impl ListenerIdentityContract {
    /// Checks a listener-local evidence and carrier contract.
    ///
    /// # Errors
    /// Returns invalid input for disabled evidence, missing required sources,
    /// or a carrier inconsistent with the selected source.
    pub fn new(
        mode: ListenerIdentityMode,
        source: Option<ListenerIdentitySource>,
        carrier: Option<ListenerIdentityCarrier>,
    ) -> Result<Self, RuntimeError> {
        let token = matches!(
            source,
            Some(
                ListenerIdentitySource::Token
                    | ListenerIdentitySource::TokenOrPeerIp
                    | ListenerIdentitySource::TokenAndPeerIp
            )
        );
        if (mode == ListenerIdentityMode::Disabled && (source.is_some() || carrier.is_some()))
            || (mode == ListenerIdentityMode::Required && source.is_none())
            || token != carrier.is_some()
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            mode,
            carrier,
            source,
            subject_header: None,
        })
    }

    /// Requires an exact subject field alongside the request bearer.
    ///
    /// # Errors
    /// Rejects non-token, non-required, non-Authorization contracts and header names
    /// reserved for standard authentication, authority, framing, or hop-by-hop
    /// transport. Pseudo-headers are not valid field names.
    pub fn with_subject_header(mut self, name: &'static str) -> Result<Self, RuntimeError> {
        let checked =
            http_access_types::HeaderName::new(name).map_err(|_| RuntimeError::InvalidInput)?;
        if self.mode != ListenerIdentityMode::Required
            || self.source != Some(ListenerIdentitySource::Token)
            || self.carrier != Some(ListenerIdentityCarrier::AuthorizationBearer)
            || checked.as_str() != name
            || matches!(
                name,
                "authorization"
                    | "proxy-authorization"
                    | "host"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "te"
                    | "trailer"
                    | "upgrade"
                    | "x-aw-identity-token"
            )
        {
            return Err(RuntimeError::InvalidInput);
        }
        self.subject_header = Some(name);
        Ok(self)
    }

    /// Returns the mandatory asserted-subject header, when configured.
    #[must_use]
    pub const fn subject_header(self) -> Option<&'static str> {
        self.subject_header
    }

    /// Returns accepted identity evidence, independently of its HTTP carrier.
    #[must_use]
    pub const fn source(self) -> Option<ListenerIdentitySource> {
        self.source
    }

    /// Disables identity while retaining application `Authorization`.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            mode: ListenerIdentityMode::Disabled,
            carrier: None,
            source: None,
            subject_header: None,
        }
    }

    /// Admits an optional X-AW presentation for existing explicit listeners.
    #[must_use]
    pub const fn optional_x_aw_identity_token() -> Self {
        Self {
            mode: ListenerIdentityMode::Optional,
            source: Some(ListenerIdentitySource::Token),
            carrier: Some(ListenerIdentityCarrier::XAwIdentityToken),
            subject_header: None,
        }
    }

    /// Requires one X-AW presentation.
    #[must_use]
    pub const fn required_x_aw_identity_token() -> Self {
        Self {
            mode: ListenerIdentityMode::Required,
            source: Some(ListenerIdentitySource::Token),
            carrier: Some(ListenerIdentityCarrier::XAwIdentityToken),
            subject_header: None,
        }
    }

    /// Admits optional explicit-proxy Basic authentication.
    #[must_use]
    pub const fn optional_proxy_authorization_basic() -> Self {
        Self {
            mode: ListenerIdentityMode::Optional,
            source: Some(ListenerIdentitySource::Token),
            carrier: Some(ListenerIdentityCarrier::ProxyAuthorizationBasic),
            subject_header: None,
        }
    }

    /// Requires explicit-proxy Basic authentication.
    #[must_use]
    pub const fn required_proxy_authorization_basic() -> Self {
        Self {
            mode: ListenerIdentityMode::Required,
            source: Some(ListenerIdentitySource::Token),
            carrier: Some(ListenerIdentityCarrier::ProxyAuthorizationBasic),
            subject_header: None,
        }
    }

    /// Requires one Authorization bearer presentation.
    #[must_use]
    pub const fn required_authorization_bearer() -> Self {
        Self {
            mode: ListenerIdentityMode::Required,
            source: Some(ListenerIdentitySource::Token),
            carrier: Some(ListenerIdentityCarrier::AuthorizationBearer),
            subject_header: None,
        }
    }

    /// Returns the identity requirement.
    #[must_use]
    pub const fn mode(self) -> ListenerIdentityMode {
        self.mode
    }

    /// Returns the request carrier, when identity is enabled.
    #[must_use]
    pub const fn carrier(self) -> Option<ListenerIdentityCarrier> {
        self.carrier
    }
}

/// Product-supplied private-field rules enforced before request sanitization.
#[derive(Clone, Debug, Default)]
pub struct HttpIngressHeaderPolicy {
    rejected: Arc<[http_access_types::HeaderName]>,
    stripped: Arc<[http_access_types::HeaderName]>,
    protected: Arc<[http_access_types::HeaderName]>,
}

impl HttpIngressHeaderPolicy {
    /// Checks bounded private field sets. Rejected fields may only appear as the
    /// listener's selected subject; stripped fields are consumed before capture.
    ///
    /// # Errors
    /// Rejects more than 64 names in any category or duplicate names.
    pub fn new(
        rejected: Vec<http_access_types::HeaderName>,
        stripped: Vec<http_access_types::HeaderName>,
        protected: Vec<http_access_types::HeaderName>,
    ) -> Result<Self, RuntimeError> {
        for fields in [&rejected, &stripped, &protected] {
            if fields.len() > 64
                || fields
                    .iter()
                    .enumerate()
                    .any(|(i, name)| fields[..i].contains(name))
            {
                return Err(RuntimeError::InvalidInput);
            }
        }
        Ok(Self {
            rejected: rejected.into(),
            stripped: stripped.into(),
            protected: protected.into(),
        })
    }
    pub(crate) fn for_identity(mut self, identity: ListenerIdentityContract) -> Self {
        if let Some(name) = identity.subject_header()
            && !self.protects(name)
        {
            let mut protected = self.protected.to_vec();
            protected.push(
                http_access_types::HeaderName::new(name)
                    .expect("listener subject header was checked"),
            );
            self.protected = protected.into();
        }
        self
    }

    pub(crate) fn rejects(&self, name: &str) -> bool {
        self.rejected.iter().any(|n| n.as_str() == name)
    }
    pub(crate) fn strips(&self, name: &str) -> bool {
        self.stripped.iter().any(|n| n.as_str() == name)
    }
    pub(crate) fn owns(&self, name: &str) -> bool {
        self.protected
            .iter()
            .chain(self.rejected.iter())
            .chain(self.stripped.iter())
            .any(|n| n.as_str() == name)
    }
    pub(crate) fn protects(&self, name: &str) -> bool {
        matches!(name, "authorization" | "proxy-authorization")
            || name == HTTP_IDENTITY_TOKEN_HEADER
            || self.owns(name)
    }
}

/// Sanitized failures returned by a product's bearer admission implementation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpIdentityAdmissionError {
    /// A credential is required, or a supplied bearer is invalid or expired.
    /// The runtime distinguishes missing from invalid using the presentation.
    Invalid,
    /// Peer evidence or combined evidence is denied without a credential challenge.
    Forbidden,
    /// A configured authentication admission limit was exhausted.
    ResourceDenied(HttpAuthenticationAdmissionDenial),
    /// The resolver is unavailable, the request was cancelled, or its deadline elapsed.
    Unavailable,
}

impl fmt::Display for HttpIdentityAdmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Invalid | Self::Forbidden => "identity invalid",
            Self::ResourceDenied(_) => "identity authentication capacity is exhausted",
            Self::Unavailable => "identity service unavailable",
        })
    }
}

impl std::error::Error for HttpIdentityAdmissionError {}

/// Sanitized HTTP identity presentation failure detected before product admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpIdentityPresentationFailure {
    /// The required subject is absent, malformed, duplicated, or conflicts with a private field.
    SubjectInvalid,
    /// The caller credential is absent, malformed, duplicated, or conflicts with another carrier.
    CallerInvalid,
}

impl HttpIdentityPresentationFailure {
    /// Returns the bounded diagnostic reason without any request-supplied data.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SubjectInvalid => "subject_invalid",
            Self::CallerInvalid => "caller_invalid",
        }
    }
}

/// Scope of a configured bearer-authentication admission limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HttpAuthenticationResourceScope {
    /// Process-wide authentication capacity owned by the product.
    Global,
    /// Authentication capacity sampled and owned by one HTTP connection.
    Connection,
}

/// Sanitized facts captured by the failed authentication admission operation.
///
/// The closed contract intentionally contains no bearer, identity, request,
/// header, URL, peer, or product policy value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpAuthenticationAdmissionDenial {
    scope: HttpAuthenticationResourceScope,
    current_usage: usize,
    configured_limit: usize,
    requested: usize,
}

/// Closed listener facts available when HTTP authentication admission fails.
///
/// This context deliberately contains no bearer, identity, peer, request,
/// header, URL, or product policy value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpAuthenticationAdmissionContext {
    listener_mode: ListenerMode,
    listener_transport: ListenerTransport,
}

impl HttpAuthenticationAdmissionContext {
    /// Builds closed listener context for an authentication admission event.
    #[must_use]
    pub const fn new(listener_mode: ListenerMode, listener_transport: ListenerTransport) -> Self {
        Self {
            listener_mode,
            listener_transport,
        }
    }

    /// Returns the closed ingress mode known by the shared runtime.
    #[must_use]
    pub const fn listener_mode(self) -> ListenerMode {
        self.listener_mode
    }

    /// Returns the closed transport kind known by the shared runtime.
    #[must_use]
    pub const fn listener_transport(self) -> ListenerTransport {
        self.listener_transport
    }
}

impl HttpAuthenticationAdmissionDenial {
    /// Captures one failed process-global authentication admission operation.
    ///
    /// Product implementations use this constructor only when their own
    /// atomic admission operation has observed the supplied exact snapshot.
    #[must_use]
    pub const fn global(current_usage: usize, configured_limit: usize, requested: usize) -> Self {
        Self {
            scope: HttpAuthenticationResourceScope::Global,
            current_usage,
            configured_limit,
            requested,
        }
    }

    pub(crate) const fn connection(current_usage: usize, configured_limit: usize) -> Self {
        Self {
            scope: HttpAuthenticationResourceScope::Connection,
            current_usage,
            configured_limit,
            requested: 1,
        }
    }

    /// Returns the limiting scope.
    #[must_use]
    pub const fn scope(self) -> HttpAuthenticationResourceScope {
        self.scope
    }

    /// Returns usage observed by the failed admission operation.
    #[must_use]
    pub const fn current_usage(self) -> usize {
        self.current_usage
    }

    /// Returns the configured maximum.
    #[must_use]
    pub const fn configured_limit(self) -> usize {
        self.configured_limit
    }

    /// Returns the amount requested by the failed operation.
    #[must_use]
    pub const fn requested(self) -> usize {
        self.requested
    }
}

/// Checked bearer-authentication capacity retained by one explicit HTTP connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpConnectionAuthenticationCapacity(usize);

impl HttpConnectionAuthenticationCapacity {
    /// Builds a nonzero per-connection capacity within the shared hard ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidInput`] unless `capacity` is in `1..=256`.
    pub const fn new(capacity: usize) -> Result<Self, RuntimeError> {
        if capacity == 0 || capacity > 256 {
            Err(RuntimeError::InvalidInput)
        } else {
            Ok(Self(capacity))
        }
    }

    /// Returns the maximum in-flight bearer authentications for one connection.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

/// Cloneable checked lifetime bound to one admitted identity.
#[derive(Clone)]
pub(crate) struct HttpIdentityLifetime {
    retirement: [Option<Arc<dyn AccessCancellation>>; 3],
    valid_until: Option<Instant>,
}

impl HttpIdentityLifetime {
    pub(crate) const fn unbounded() -> Self {
        Self {
            retirement: [None, None, None],
            valid_until: None,
        }
    }

    pub(crate) fn admitted(
        identity: &AuthenticatedIdentity,
        retirement: std::sync::Arc<dyn AccessCancellation>,
    ) -> Self {
        Self {
            retirement: [Some(retirement), None, None],
            valid_until: identity
                .valid_until()
                .map(access_identity::IdentityExpiry::monotonic_deadline),
        }
    }

    pub(crate) fn from_admitted(
        identity: &IdentityContext,
        retirement: Option<Arc<dyn AccessCancellation>>,
    ) -> Option<Self> {
        match (identity, retirement) {
            (IdentityContext::Authenticated(identity), Some(retirement)) => {
                Some(Self::admitted(identity, retirement))
            }
            (IdentityContext::Disabled | IdentityContext::Anonymous, None) => {
                Some(Self::unbounded())
            }
            _ => None,
        }
    }

    pub(crate) fn is_unbounded(&self) -> bool {
        self.retirement.iter().all(Option::is_none) && self.valid_until.is_none()
    }

    #[cfg(test)]
    pub(crate) fn from_retirement_for_test(
        retirement: std::sync::Arc<dyn AccessCancellation>,
    ) -> Self {
        Self {
            retirement: [Some(retirement), None, None],
            valid_until: None,
        }
    }

    pub(crate) fn cancelled_owned(self) -> BoxAccessFuture<'static, ()> {
        Box::pin(async move { self.cancelled().await })
    }
}

impl AccessCancellation for HttpIdentityLifetime {
    fn is_cancelled(&self) -> bool {
        self.retirement
            .iter()
            .flatten()
            .any(|retirement| retirement.is_cancelled())
            || self
                .valid_until
                .is_some_and(|deadline| Instant::now() >= deadline)
    }

    fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
        Box::pin(async move {
            async fn retired(retirement: Option<&Arc<dyn AccessCancellation>>) {
                match retirement {
                    Some(retirement) => retirement.cancelled().await,
                    None => std::future::pending().await,
                }
            }
            tokio::select! {
                biased;
                () = retired(self.retirement[0].as_ref()) => {}
                () = retired(self.retirement[1].as_ref()) => {}
                () = retired(self.retirement[2].as_ref()) => {}
                () = async { match self.valid_until { Some(deadline) => tokio::time::sleep_until(deadline.into()).await, None => std::future::pending().await } } => {}
            }
        })
    }
}

/// Private request identity provenance retained before initial request binding.
#[derive(Clone, Debug, Default)]
pub struct HttpIdentityProvenance {
    bearer_fingerprint: Option<VerifiedBearerFingerprint>,
    asserted_subject: Option<AssertedSubjectEvidence>,
}

impl HttpIdentityProvenance {
    /// Builds ordinary exact-bearer provenance.
    #[must_use]
    pub fn ordinary(bearer_fingerprint: Option<VerifiedBearerFingerprint>) -> Self {
        Self {
            bearer_fingerprint,
            asserted_subject: None,
        }
    }
    /// Returns exact verified ordinary-bearer provenance.
    #[must_use]
    pub const fn bearer_fingerprint(&self) -> Option<&VerifiedBearerFingerprint> {
        self.bearer_fingerprint.as_ref()
    }
    /// Returns checked private asserted-subject evidence.
    #[must_use]
    pub fn asserted_subject(&self) -> Option<&AssertedSubjectEvidence> {
        self.asserted_subject.as_ref()
    }
}

/// Closed request evidence; subject admission cannot also carry a peer principal.
pub enum HttpIdentityEvidence {
    /// Existing token/peer evidence under the listener contract.
    Ordinary {
        /// The request's checked token presentation, when present.
        bearer: Option<SensitiveBearer>,
        /// The immediate peer's namespace-qualified configured principal, when present.
        peer_principal: Option<HttpIngressPrincipal>,
    },
    /// One checked subject and its mandatory bearer.
    AssertedSubject {
        /// The mandatory checked service-caller token presentation.
        bearer: SensitiveBearer,
        /// The exact checked subject asserted by that caller.
        subject: AssertedSubjectName,
    },
}

/// Checked HTTP-only admission result. Access Flow retains ordinary admissions.
pub struct HttpIdentityAdmissionResult {
    effective: AdmittedIdentity,
    caller: Option<AdmittedIdentity>,
    provenance: HttpIdentityProvenance,
    security_retirement: Option<Arc<dyn AccessCancellation>>,
}

impl HttpIdentityAdmissionResult {
    /// Retains an ordinary admission and its verified bearer provenance.
    #[must_use]
    pub fn ordinary(effective: AdmittedIdentity) -> Self {
        let provenance = HttpIdentityProvenance::ordinary(effective.bearer_fingerprint().cloned());
        Self {
            effective,
            caller: None,
            provenance,
            security_retirement: None,
        }
    }

    /// Certifies a product's checked caller, subject mapping and security snapshot.
    ///
    /// # Errors
    /// Rejects a non-service caller, incompatible effective identity or disposition.
    #[allow(clippy::too_many_arguments)]
    pub fn asserted(
        caller: AdmittedIdentity,
        effective: AdmittedIdentity,
        scope: AuthorityId,
        namespace: AuthorityId,
        subject: AssertedSubjectName,
        disposition: AssertedSubjectDisposition,
        generation: AssertedSubjectGeneration,
        security_retirement: Arc<dyn AccessCancellation>,
    ) -> Result<Self, RuntimeError> {
        let evidence = AssertedSubjectEvidence::new(
            &caller,
            &effective,
            scope,
            namespace,
            subject,
            disposition,
            generation,
        )
        .map_err(|_| RuntimeError::InvalidInput)?;
        Ok(Self {
            effective,
            caller: Some(caller),
            provenance: HttpIdentityProvenance {
                bearer_fingerprint: None,
                asserted_subject: Some(evidence),
            },
            security_retirement: Some(security_retirement),
        })
    }

    /// Returns the sole effective identity supplied to policy and processors.
    #[must_use]
    pub fn context(&self) -> &IdentityContext {
        self.effective.context()
    }

    /// Returns private checked provenance for controlled request construction.
    #[must_use]
    pub const fn provenance(&self) -> &HttpIdentityProvenance {
        &self.provenance
    }

    pub(crate) fn is_asserted(&self) -> bool {
        self.caller.is_some()
    }

    pub(crate) fn into_bound(
        self,
    ) -> Option<(
        IdentityContext,
        HttpIdentityLifetime,
        HttpIdentityProvenance,
    )> {
        let (effective, retirement) = self.effective.into_parts();
        let mut lifetime = HttpIdentityLifetime::from_admitted(&effective, retirement)?;
        if let Some(caller) = self.caller {
            let (caller, retirement) = caller.into_parts();
            let mut caller_lifetime = HttpIdentityLifetime::from_admitted(&caller, retirement)?;
            lifetime.retirement[1] = caller_lifetime.retirement[0].take();
            lifetime.retirement[2] = self.security_retirement;
            lifetime.valid_until = match (lifetime.valid_until, caller_lifetime.valid_until) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
        Some((effective, lifetime, self.provenance))
    }
}

impl From<AdmittedIdentity> for HttpIdentityAdmissionResult {
    fn from(value: AdmittedIdentity) -> Self {
        Self::ordinary(value)
    }
}

/// One move-only evidence resolution request from the HTTP runtime.
pub struct HttpIdentityAdmissionInput<'a> {
    identity: ListenerIdentityContract,
    evidence: HttpIdentityEvidence,
    deadline: Instant,
    cancellation: &'a dyn AccessCancellation,
}

impl<'a> HttpIdentityAdmissionInput<'a> {
    /// Builds inputs from already checked evidence and the selected listener contract.
    #[must_use]
    pub fn new(
        identity: ListenerIdentityContract,
        evidence: HttpIdentityEvidence,
        deadline: Instant,
        cancellation: &'a dyn AccessCancellation,
    ) -> Self {
        Self {
            identity,
            evidence,
            deadline,
            cancellation,
        }
    }
    /// Returns the checked listener evidence contract.
    #[must_use]
    pub const fn identity(&self) -> ListenerIdentityContract {
        self.identity
    }
    /// Returns the validated bearer when presented.
    #[must_use]
    pub fn bearer(&self) -> Option<&SensitiveBearer> {
        match &self.evidence {
            HttpIdentityEvidence::Ordinary { bearer, .. } => bearer.as_ref(),
            HttpIdentityEvidence::AssertedSubject { bearer, .. } => Some(bearer),
        }
    }
    /// Returns the namespace-qualified mapped peer principal on ordinary admission only.
    #[must_use]
    pub fn peer_principal(&self) -> Option<&HttpIngressPrincipal> {
        match &self.evidence {
            HttpIdentityEvidence::Ordinary { peer_principal, .. } => peer_principal.as_ref(),
            HttpIdentityEvidence::AssertedSubject { .. } => None,
        }
    }
    /// Returns the absolute authentication deadline.
    #[must_use]
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }
    /// Returns the request's cancellation scope.
    #[must_use]
    pub const fn cancellation(&self) -> &dyn AccessCancellation {
        self.cancellation
    }
    /// Consumes the checked evidence and lifetime inputs.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        ListenerIdentityContract,
        HttpIdentityEvidence,
        Instant,
        &'a dyn AccessCancellation,
    ) {
        (
            self.identity,
            self.evidence,
            self.deadline,
            self.cancellation,
        )
    }
}

/// Product-supplied admission of configured token and trusted peer evidence.
///
/// The product combines evidence under the checked listener source contract,
/// resolves complete principal facts in one catalog generation or one dynamic
/// resolution, and returns anonymous only when optional identity permits
/// absence of all evidence. The retirement capability bound to the returned
/// admission, whether shared by a generation or owned by one identity, requests
/// best-effort cancellation of its exchanges, tunnels, and upgrades at normal
/// runtime cancellation points. Admitted work and bytes in flight may finish;
/// exact retirement timing and outcome labels are not guaranteed.
/// The runtime acquires a non-queuing connection permit for a presented token;
/// the product shares its generation-owned credential capacity with Access Flow.
/// Peer-only catalog resolution does not consume credential-verification permits.
pub trait HttpIdentityAdmission: Send + Sync {
    /// Returns immutable product private-field hygiene for every HTTP surface,
    /// including disabled identity and already-admitted Access Flow requests.
    fn ingress_header_policy(&self) -> HttpIngressHeaderPolicy {
        HttpIngressHeaderPolicy::default()
    }

    /// Returns the capacity to sample for one new explicit HTTP connection.
    ///
    /// The runtime calls this exactly once while constructing each eligible
    /// explicit HTTP or HTTPS TCP connection. Existing connections retain their
    /// sampled capacity. Disabled, peer-only, already identity-bound,
    /// transparent, and Access Flow connections do not call this method.
    fn connection_authentication_capacity(&self) -> HttpConnectionAuthenticationCapacity;

    /// Observes one exact, sanitized configured-capacity denial.
    ///
    /// The runtime invokes this for both its connection-owned gate and a
    /// [`HttpIdentityAdmissionError::ResourceDenied`] returned by [`Self::admit`].
    /// Cancellation, deadline, invalid-token, and unavailable failures do not
    /// invoke this method.
    fn authentication_admission_denied(
        &self,
        _context: HttpAuthenticationAdmissionContext,
        _denial: HttpAuthenticationAdmissionDenial,
    ) {
    }

    /// Observes a sanitized presentation failure before [`Self::admit`] is called.
    ///
    /// This optional observer receives only closed listener context and a bounded
    /// reason. Product admission errors are not reported through this hook, so
    /// products can log those failures with their own checked identity context.
    fn identity_presentation_failed(
        &self,
        _context: HttpAuthenticationAdmissionContext,
        _failure: HttpIdentityPresentationFailure,
    ) {
    }

    /// Resolves request evidence before product request preparation begins.
    fn admit<'a>(
        &'a self,
        input: HttpIdentityAdmissionInput<'a>,
    ) -> BoxFuture<'a, Result<HttpIdentityAdmissionResult, HttpIdentityAdmissionError>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_and_carrier_contracts_are_checked() {
        use ListenerIdentityMode::{Disabled, Optional, Required};
        use ListenerIdentitySource::{PeerIp, Token, TokenAndPeerIp, TokenOrPeerIp};
        let basic = Some(ListenerIdentityCarrier::ProxyAuthorizationBasic);
        for (mode, source, carrier, valid) in [
            (Disabled, None, None, true),
            (Disabled, Some(PeerIp), None, false),
            (Disabled, None, basic, false),
            (Optional, None, None, true),
            (Required, None, None, false),
            (Required, Some(PeerIp), None, true),
            (Optional, Some(PeerIp), basic, false),
            (Required, Some(Token), None, false),
            (Optional, Some(Token), basic, true),
            (Required, Some(TokenOrPeerIp), basic, true),
            (Required, Some(TokenAndPeerIp), basic, true),
        ] {
            assert_eq!(
                ListenerIdentityContract::new(mode, source, carrier).is_ok(),
                valid
            );
        }
        assert!(
            ListenerIdentityContract::new(
                Optional,
                Some(Token),
                Some(ListenerIdentityCarrier::AuthorizationBearer)
            )
            .is_ok()
        );
    }

    #[test]
    fn connection_authentication_capacity_enforces_program_bounds() {
        assert_eq!(
            HttpConnectionAuthenticationCapacity::new(1).unwrap().get(),
            1
        );
        assert_eq!(
            HttpConnectionAuthenticationCapacity::new(256)
                .unwrap()
                .get(),
            256
        );
        assert_eq!(
            HttpConnectionAuthenticationCapacity::new(0),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(
            HttpConnectionAuthenticationCapacity::new(257),
            Err(RuntimeError::InvalidInput)
        );
    }

    #[test]
    fn disabled_and_anonymous_admissions_have_no_response_cancellation_owner() {
        for admitted in [AdmittedIdentity::disabled(), AdmittedIdentity::anonymous()] {
            let (context, retirement) = admitted.into_parts();
            let lifetime = HttpIdentityLifetime::from_admitted(&context, retirement).unwrap();
            assert!(lifetime.is_unbounded());
            assert!(!lifetime.is_cancelled());
        }
    }
    fn admitted_fixture(
        kind: access_identity::PrincipalKind,
        id: &str,
        expiry: Option<access_identity::IdentityExpiry>,
        cancellation: Arc<dyn AccessCancellation>,
    ) -> AdmittedIdentity {
        AdmittedIdentity::authenticated(
            AuthenticatedIdentity::new(
                access_identity::PrincipalRef::new(
                    AuthorityId::new("local").unwrap(),
                    PrincipalId::new(id).unwrap(),
                    kind,
                ),
                vec![],
                expiry,
                access_identity::ResolverGeneration::from_conformance_fixture([3; 32]),
            )
            .unwrap(),
            cancellation,
        )
    }

    #[test]
    fn subject_contract_requires_request_scoped_authorization_bearer() {
        assert!(
            ListenerIdentityContract::required_authorization_bearer()
                .with_subject_header("x-private-subject")
                .is_ok()
        );
        for contract in [
            ListenerIdentityContract::disabled(),
            ListenerIdentityContract::optional_x_aw_identity_token(),
            ListenerIdentityContract::required_x_aw_identity_token(),
            ListenerIdentityContract::optional_proxy_authorization_basic(),
            ListenerIdentityContract::required_proxy_authorization_basic(),
            ListenerIdentityContract::new(
                ListenerIdentityMode::Optional,
                Some(ListenerIdentitySource::Token),
                Some(ListenerIdentityCarrier::AuthorizationBearer),
            )
            .unwrap(),
            ListenerIdentityContract::new(
                ListenerIdentityMode::Required,
                Some(ListenerIdentitySource::TokenOrPeerIp),
                Some(ListenerIdentityCarrier::AuthorizationBearer),
            )
            .unwrap(),
            ListenerIdentityContract::new(
                ListenerIdentityMode::Required,
                Some(ListenerIdentitySource::TokenAndPeerIp),
                Some(ListenerIdentityCarrier::AuthorizationBearer),
            )
            .unwrap(),
        ] {
            assert!(contract.with_subject_header("x-private-subject").is_err());
        }
    }

    #[test]
    fn subject_contract_rejects_authentication_authority_framing_and_hop_by_hop_fields() {
        for header in [
            "Authorization",
            "authorization",
            "proxy-authorization",
            "x-aw-identity-token",
            "host",
            "content-length",
            "transfer-encoding",
            "connection",
            "keep-alive",
            "proxy-connection",
            "te",
            "trailer",
            "upgrade",
            ":authority",
            ":method",
            ":path",
            ":scheme",
            ":protocol",
            ":status",
            "x-subject:spoofed",
            "",
        ] {
            assert_eq!(
                ListenerIdentityContract::required_authorization_bearer()
                    .with_subject_header(header),
                Err(RuntimeError::InvalidInput),
                "{header}"
            );
        }
    }

    #[test]
    fn identity_presentation_failure_reasons_are_bounded() {
        assert_eq!(
            HttpIdentityPresentationFailure::SubjectInvalid.as_str(),
            "subject_invalid"
        );
        assert_eq!(
            HttpIdentityPresentationFailure::CallerInvalid.as_str(),
            "caller_invalid"
        );
    }

    #[tokio::test]
    async fn asserted_lifetime_retains_every_retirement_source_and_earliest_expiry() {
        use access_identity::PrincipalKind::{ServiceAccount, User};
        for retire in 0..3 {
            let sources: Vec<_> = (0..3)
                .map(|_| Arc::new(crate::ForwardingCancellation::new()))
                .collect();
            let caller_expiry = access_identity::IdentityExpiry::checked_from_wall(
                std::time::SystemTime::now() + std::time::Duration::from_secs(90),
                std::time::SystemTime::now(),
                Instant::now(),
            )
            .unwrap();
            let human_expiry = access_identity::IdentityExpiry::checked_from_wall(
                std::time::SystemTime::now() + std::time::Duration::from_secs(40),
                std::time::SystemTime::now(),
                Instant::now(),
            )
            .unwrap();
            let caller = admitted_fixture(
                ServiceAccount,
                "launcher",
                Some(caller_expiry),
                sources[0].clone(),
            );
            let human = admitted_fixture(
                User,
                "human",
                Some(human_expiry.clone()),
                sources[1].clone(),
            );
            let result = HttpIdentityAdmissionResult::asserted(
                caller,
                human,
                AuthorityId::new("listener").unwrap(),
                AuthorityId::new("managed").unwrap(),
                AssertedSubjectName::new("private-name").unwrap(),
                AssertedSubjectDisposition::Subject,
                AssertedSubjectGeneration::fresh().unwrap(),
                sources[2].clone(),
            )
            .unwrap();
            assert!(result.provenance().bearer_fingerprint().is_none());
            assert!(!format!("{:?}", result.provenance()).contains("private-name"));
            let (identity, lifetime, provenance) = result.into_bound().unwrap();
            assert_eq!(
                identity.authenticated().unwrap().principal().id().as_str(),
                "human"
            );
            assert_eq!(
                lifetime.valid_until,
                Some(human_expiry.monotonic_deadline())
            );
            assert!(provenance.asserted_subject().is_some());
            assert!(!lifetime.is_cancelled());
            sources[retire].cancel();
            assert!(lifetime.is_cancelled());
            tokio::time::timeout(std::time::Duration::from_secs(1), lifetime.cancelled())
                .await
                .unwrap();
        }
    }

    #[test]
    fn asserted_result_rejects_incompatible_effective_identity() {
        use access_identity::PrincipalKind::{ServiceAccount, User};
        let construct = |caller, effective, disposition| {
            HttpIdentityAdmissionResult::asserted(
                caller,
                effective,
                AuthorityId::new("listener").unwrap(),
                AuthorityId::new("managed").unwrap(),
                AssertedSubjectName::new("private-name").unwrap(),
                disposition,
                AssertedSubjectGeneration::fresh().unwrap(),
                Arc::new(crate::ForwardingCancellation::new()),
            )
        };
        let admission = |kind, id| {
            admitted_fixture(
                kind,
                id,
                None,
                Arc::new(crate::ForwardingCancellation::new()),
            )
        };
        assert!(
            construct(
                admission(User, "human"),
                admission(User, "human"),
                AssertedSubjectDisposition::Subject
            )
            .is_err()
        );
        assert!(
            construct(
                admission(ServiceAccount, "launcher"),
                admission(ServiceAccount, "other"),
                AssertedSubjectDisposition::Caller
            )
            .is_err()
        );
        assert!(
            construct(
                admission(ServiceAccount, "launcher"),
                admission(ServiceAccount, "launcher"),
                AssertedSubjectDisposition::Subject
            )
            .is_err()
        );
        assert!(
            construct(
                admission(ServiceAccount, "launcher"),
                admission(ServiceAccount, "launcher"),
                AssertedSubjectDisposition::Caller
            )
            .is_ok()
        );
    }
}
