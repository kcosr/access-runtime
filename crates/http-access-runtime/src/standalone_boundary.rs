//! Versionless product boundary for standalone listener classification.
//!
//! Prepared and forwarding states are single-owner values:
//!
//! ```compile_fail
//! use http_access_runtime::{PreparedStandaloneRequest, StandaloneForwarding};
//! fn requires_clone<T: Clone>() {}
//! requires_clone::<PreparedStandaloneRequest>();
//! requires_clone::<StandaloneForwarding>();
//! ```

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use access_execution_context::ExecutionContext;
use access_flow::AccessFlowIngressOrigin;
use access_identity::{IdentityAttribution, IdentityContext, PrincipalRef};
use http_access_mitm::MitmAdmissionDenial;
use http_access_types::{
    DecisionReason, DecisionReasonCategory, EffectivePolicy, HeaderField, HttpMethod,
    InterceptedRequestFacts, UpgradePolicy,
};
use http_access_url::UrlError;

use crate::endpoint_health::RequestHealthPermit;
use crate::listener::{ListenerMode, ListenerTransport};
use crate::{
    BoxFuture, ForwardingExecutor, ForwardingResources, HttpIdentityLifetime, RequestPipeline,
    ResolvedForwardingTarget, RuntimeError, RuntimeRequest, RuntimeResponse, StandaloneExchange,
    StandaloneIngressBody, StandaloneRequestContext, UpgradeAdmissionPlan, UpgradeCaptureFactory,
    validate_header_projection,
};

pub(crate) struct StandaloneIngressContext {
    projection: StandaloneIngressProjection,
    listener_transport: ListenerTransport,
    listener_connect_denied: bool,
    identity: Arc<IdentityContext>,
    identity_provenance: crate::HttpIdentityProvenance,
    execution_context: Option<ExecutionContext>,
    _identity_lifetime: HttpIdentityLifetime,
}

impl StandaloneIngressContext {
    pub(crate) fn new(
        projection: StandaloneIngressProjection,
        listener_transport: ListenerTransport,
        listener_connect_denied: bool,
        identity: Arc<IdentityContext>,
        identity_provenance: crate::HttpIdentityProvenance,
        identity_lifetime: HttpIdentityLifetime,
        execution_context: Option<ExecutionContext>,
    ) -> Self {
        Self {
            projection,
            listener_transport,
            listener_connect_denied,
            identity,
            identity_provenance,
            execution_context,
            _identity_lifetime: identity_lifetime,
        }
    }
}

/// Stable classification of one wire-body quota subject.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum WireBodyQuotaSubjectKind {
    /// All traffic admitted through the trusted local-host boundary.
    LocalHost,
    /// One canonical ordinary network peer address.
    PeerIp,
    /// One exact authority-qualified authenticated principal.
    Principal,
}

#[derive(Clone, Eq, Hash, PartialEq)]
enum WireBodyQuotaSubjectInner {
    LocalHost,
    PeerIp(IpAddr),
    Principal(PrincipalRef),
}

/// Owned neutral key for per-subject wire-body quota accounting.
///
/// A principal subject owns the complete authority-qualified [`PrincipalRef`],
/// so equal principals share quota while different authorities or identifiers
/// remain isolated. It is intentionally distinct from both [`Self::local_host`]
/// and [`Self::peer_ip`].
///
/// A quota owner may clone this value into active leases. Retained map entries
/// must be removed when their final active lease and charge are gone; this type
/// carries no process-global or generation lifetime of its own.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct WireBodyQuotaSubject(WireBodyQuotaSubjectInner);

impl WireBodyQuotaSubject {
    /// Returns the fixed local-host quota subject.
    #[must_use]
    pub const fn local_host() -> Self {
        Self(WireBodyQuotaSubjectInner::LocalHost)
    }

    /// Returns an ordinary canonical peer-IP quota subject.
    #[must_use]
    pub fn peer_ip(peer_ip: IpAddr) -> Self {
        Self(WireBodyQuotaSubjectInner::PeerIp(canonical_ip(peer_ip)))
    }

    /// Returns an owned authority-qualified principal quota subject.
    #[must_use]
    pub const fn principal(principal: PrincipalRef) -> Self {
        Self(WireBodyQuotaSubjectInner::Principal(principal))
    }

    /// Returns the stable subject classification.
    #[must_use]
    pub const fn kind(&self) -> WireBodyQuotaSubjectKind {
        match self.0 {
            WireBodyQuotaSubjectInner::LocalHost => WireBodyQuotaSubjectKind::LocalHost,
            WireBodyQuotaSubjectInner::PeerIp(_) => WireBodyQuotaSubjectKind::PeerIp,
            WireBodyQuotaSubjectInner::Principal(_) => WireBodyQuotaSubjectKind::Principal,
        }
    }

    /// Returns the canonical ordinary peer IP, when this is a peer subject.
    #[must_use]
    pub const fn as_peer_ip(&self) -> Option<IpAddr> {
        match self.0 {
            WireBodyQuotaSubjectInner::PeerIp(peer_ip) => Some(peer_ip),
            WireBodyQuotaSubjectInner::LocalHost | WireBodyQuotaSubjectInner::Principal(_) => None,
        }
    }

    /// Returns the exact authority-qualified principal, when present.
    #[must_use]
    pub const fn as_principal(&self) -> Option<&PrincipalRef> {
        match &self.0 {
            WireBodyQuotaSubjectInner::Principal(principal) => Some(principal),
            WireBodyQuotaSubjectInner::LocalHost | WireBodyQuotaSubjectInner::PeerIp(_) => None,
        }
    }
}

impl fmt::Debug for WireBodyQuotaSubject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.0 {
            WireBodyQuotaSubjectInner::LocalHost => "WireBodyQuotaSubject::LocalHost",
            WireBodyQuotaSubjectInner::PeerIp(_) => "WireBodyQuotaSubject::PeerIp(<redacted>)",
            WireBodyQuotaSubjectInner::Principal(_) => {
                "WireBodyQuotaSubject::Principal(<redacted>)"
            }
        })
    }
}

/// Checked ingress authority projected into the standalone HTTP boundary.
///
/// `client` is the existing product observation/delegate client value.
/// `policy_peer_ip` is separate and is the only source-address fact eligible
/// for source-CIDR authorization. Remote Access Flow deliberately uses the
/// fixed `0.0.0.0:0` client sentinel while exposing no policy peer IP.
#[derive(Clone, Eq, PartialEq)]
pub struct StandaloneIngressProjection {
    client: SocketAddr,
    peer_is_local: bool,
    policy_peer_ip: Option<IpAddr>,
    wire_body_quota_subject: WireBodyQuotaSubject,
}

impl fmt::Debug for StandaloneIngressProjection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StandaloneIngressProjection")
            .field("client", &self.client)
            .field("peer_is_local", &self.peer_is_local)
            .field("policy_peer_ip", &self.policy_peer_ip)
            .field("wire_body_quota_subject", &self.wire_body_quota_subject)
            .finish()
    }
}

impl StandaloneIngressProjection {
    /// Builds the checked projection for one admitted Access Flow.
    ///
    /// Local-workstation ingress retains the historical loopback/local
    /// projection and requires no remote peer. Remote ingress requires one
    /// exact peer, exposes no source-address authorization fact, and keys quota
    /// by either the authenticated principal or that peer for disabled and
    /// anonymous identity.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::BindingMismatch`] when the trusted caller pairs
    /// local ingress with a remote peer or remote ingress without one.
    pub fn from_access_flow(
        origin: AccessFlowIngressOrigin,
        remote_peer_ip: Option<IpAddr>,
        identity: &IdentityContext,
    ) -> Result<Self, RuntimeError> {
        match (origin, remote_peer_ip) {
            (AccessFlowIngressOrigin::LocalWorkstation, None) => Ok(Self {
                client: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                peer_is_local: true,
                policy_peer_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                wire_body_quota_subject: WireBodyQuotaSubject::local_host(),
            }),
            (AccessFlowIngressOrigin::RemoteAccessFlow, Some(remote_peer_ip)) => {
                let wire_body_quota_subject = identity.authenticated().map_or_else(
                    || WireBodyQuotaSubject::peer_ip(remote_peer_ip),
                    |authenticated| {
                        WireBodyQuotaSubject::principal(authenticated.principal().clone())
                    },
                );
                Ok(Self {
                    client: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                    peer_is_local: false,
                    policy_peer_ip: None,
                    wire_body_quota_subject,
                })
            }
            (AccessFlowIngressOrigin::LocalWorkstation, Some(_))
            | (AccessFlowIngressOrigin::RemoteAccessFlow, None) => {
                Err(RuntimeError::BindingMismatch)
            }
        }
    }

    pub(crate) fn from_tcp(client: SocketAddr, peer_is_local: bool) -> Self {
        let policy_peer_ip = canonical_ip(client.ip());
        let wire_body_quota_subject = if peer_is_local {
            WireBodyQuotaSubject::local_host()
        } else {
            WireBodyQuotaSubject::peer_ip(policy_peer_ip)
        };
        Self {
            client,
            peer_is_local,
            policy_peer_ip: Some(policy_peer_ip),
            wire_body_quota_subject,
        }
    }

    /// Returns the observation/delegate client value.
    ///
    /// Remote Access Flow returns the exact non-source sentinel `0.0.0.0:0`.
    #[must_use]
    pub const fn client(&self) -> SocketAddr {
        self.client
    }

    /// Reports whether this ingress crossed the trusted local-host boundary.
    #[must_use]
    pub const fn peer_is_local(&self) -> bool {
        self.peer_is_local
    }

    /// Returns the only peer IP eligible for source-address authorization.
    ///
    /// Remote Access Flow always returns `None`.
    #[must_use]
    pub const fn policy_peer_ip(&self) -> Option<IpAddr> {
        self.policy_peer_ip
    }

    /// Returns the checked peer value used to bind the runtime request.
    ///
    /// This value is for request/provider/capture binding and observation, not
    /// source-address authorization. Remote Access Flow returns the exact
    /// `0.0.0.0` sentinel while [`Self::policy_peer_ip`] remains `None`.
    ///
    /// Principal-keyed remote ingress is accepted only when `identity` is the
    /// same authenticated principal that established the quota subject.
    /// Peer-keyed remote Access Flow is accepted only with disabled or
    /// anonymous identity. Ordinary explicit-TCP peer-keyed projections remain
    /// eligible for later request authentication.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::BindingMismatch`] for either invalid remote
    /// Access Flow identity/quota pairing.
    pub fn checked_request_binding_peer_ip(
        &self,
        identity: &IdentityContext,
    ) -> Result<IpAddr, RuntimeError> {
        if self
            .wire_body_quota_subject
            .as_principal()
            .is_some_and(|principal| {
                identity
                    .authenticated()
                    .map(access_identity::AuthenticatedIdentity::principal)
                    != Some(principal)
            })
        {
            return Err(RuntimeError::BindingMismatch);
        }
        let is_remote_access_flow = self.client == SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            && !self.peer_is_local
            && self.policy_peer_ip.is_none();
        if is_remote_access_flow
            && self.wire_body_quota_subject.as_peer_ip().is_some()
            && identity.authenticated().is_some()
        {
            return Err(RuntimeError::BindingMismatch);
        }
        Ok(self.client.ip())
    }

    /// Returns the owned wire-body quota subject.
    #[must_use]
    pub const fn wire_body_quota_subject(&self) -> &WireBodyQuotaSubject {
        &self.wire_body_quota_subject
    }
}

fn canonical_ip(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(address), IpAddr::V4),
        address @ IpAddr::V4(_) => address,
    }
}

/// Connection-scoped pending authentication capacity shared by initial and
/// deferred authentication for requests on the same connection.
#[derive(Clone)]
pub struct RequestAuthenticationBudget(Arc<tokio::sync::Semaphore>);

impl RequestAuthenticationBudget {
    /// Claims a slot for the duration of one authentication wait.
    #[must_use]
    pub fn try_acquire(&self) -> Option<impl Drop + Send + Sync + 'static> {
        Arc::clone(&self.0).try_acquire_owned().ok()
    }
}

/// Checked neutral ingress consumed exactly once by the product request factory.
pub struct StandaloneIngress {
    authentication_permits: Option<RequestAuthenticationBudget>,
    facts: InterceptedRequestFacts,
    projection: StandaloneIngressProjection,
    listener_transport: ListenerTransport,
    listener_connect_denied: bool,
    identity: Arc<IdentityContext>,
    identity_provenance: crate::HttpIdentityProvenance,
    execution_context: Option<ExecutionContext>,
    _identity_lifetime: HttpIdentityLifetime,
    body: StandaloneIngressBody,
    private_fields: Vec<HeaderField>,
}

impl StandaloneIngress {
    /// Creates one checked neutral ingress before product header partitioning.
    ///
    /// `private_fields` contains validated fields removed from policy-visible
    /// facts, including nominated connection fields. The factory must move all
    /// credential, internal-context, nominated, and sensitive values into its
    /// request-scoped sidecar before constructing the returned `RuntimeRequest`.
    ///
    /// # Errors
    ///
    /// Rejects noncanonical or over-limit private fields.
    pub(crate) fn new(
        facts: InterceptedRequestFacts,
        context: StandaloneIngressContext,
        body: StandaloneIngressBody,
        private_fields: Vec<HeaderField>,
    ) -> Result<Self, RuntimeError> {
        let projected_bytes = private_fields.iter().try_fold(0usize, |total, field| {
            total
                .checked_add(field.name().as_str().len())?
                .checked_add(field.value().as_bytes().len())
        });
        if private_fields
            .windows(2)
            .any(|pair| pair[0].name() > pair[1].name())
            || validate_header_projection(
                private_fields.len(),
                projected_bytes.ok_or(RuntimeError::LimitExceeded)?,
            )
            .is_err()
        {
            return Err(RuntimeError::InvalidInput);
        }
        let StandaloneIngressContext {
            projection,
            listener_transport,
            listener_connect_denied,
            identity,
            identity_provenance,
            execution_context,
            _identity_lifetime: identity_lifetime,
        } = context;
        Ok(Self {
            authentication_permits: None,
            facts,
            projection,
            listener_transport,
            listener_connect_denied,
            identity,
            identity_provenance,
            execution_context,
            _identity_lifetime: identity_lifetime,
            body,
            private_fields,
        })
    }

    pub(crate) fn with_authentication_permits(
        mut self,
        permits: Option<Arc<tokio::sync::Semaphore>>,
    ) -> Self {
        self.authentication_permits = permits.map(RequestAuthenticationBudget);
        self
    }

    /// Connection budget for request-scoped authentication that is deferred
    /// until policy selection. A claimant holds one permit only while waiting.
    #[must_use]
    pub fn authentication_budget(&self) -> Option<RequestAuthenticationBudget> {
        self.authentication_permits.clone()
    }

    /// Returns the transport that delivered this request without changing its
    /// HTTP ingress mode.
    ///
    /// [`ListenerTransport::AccessFlow`] assigns the fixed workstation peer
    /// projection only for local-workstation Access Flow. Remote Access Flow
    /// uses a non-local sentinel projection with no source authorization fact.
    #[must_use]
    pub fn listener_transport(&self) -> ListenerTransport {
        self.listener_transport
    }

    /// Returns the checked identity selected before product preparation.
    ///
    /// An identity minted by a dynamic resolver keeps its product attachment
    /// here, for request-scoped admission, an outer CONNECT, requests inside
    /// its tunnel, upgrades, and Access Flow alike.
    #[must_use]
    pub fn identity(&self) -> &IdentityContext {
        self.identity.as_ref()
    }

    /// Reports any original Trailer declaration, including an empty one.
    #[must_use]
    pub const fn request_trailers_declared(&self) -> bool {
        self.body.trailer_declaration()
    }

    /// Returns private identity provenance before preparation and initial binding.
    #[must_use]
    pub const fn identity_provenance(&self) -> &crate::HttpIdentityProvenance {
        &self.identity_provenance
    }

    /// Returns the optional checked execution context admitted before HTTP parsing.
    #[must_use]
    pub const fn execution_context(&self) -> Option<&ExecutionContext> {
        self.execution_context.as_ref()
    }

    /// Consumes the complete neutral ingress for atomic product partitioning.
    ///
    /// The returned checked projection follows the contract
    /// documented by [`Self::listener_transport`].
    // The consuming boundary preserves independent checked facts without a second DTO.
    #[allow(clippy::type_complexity)]
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        InterceptedRequestFacts,
        StandaloneIngressProjection,
        bool,
        Arc<IdentityContext>,
        crate::HttpIdentityProvenance,
        Option<ExecutionContext>,
        StandaloneIngressBody,
        Vec<HeaderField>,
    ) {
        (
            self.facts,
            self.projection,
            self.listener_connect_denied,
            self.identity,
            self.identity_provenance,
            self.execution_context,
            self.body,
            self.private_fields,
        )
    }
}

/// Product factory that partitions one standalone ingress before policy sees it.
pub trait StandaloneRequestFactory: Send + Sync {
    /// Optional local service on this Origin listener. Claimed requests bypass
    /// upstream identity admission and policy, so the service must enforce its
    /// own authorization before reading private content or changing state.
    fn origin_service(&self) -> Option<&dyn crate::OriginService> {
        None
    }

    /// Observes one sanitized request rejection before product policy runs.
    ///
    /// Implementations must complete promptly and must not block request
    /// dispatch on durable logging. The context contains only independently
    /// checked ingress, method, identity, and execution-context facts. The raw
    /// request target, authority evidence, headers, and credentials are never
    /// exposed at this boundary.
    fn pre_policy_request_rejected(
        &self,
        _context: SharedPrePolicyRejectionContext,
        _rejection: SharedPrePolicyRejection,
    ) {
    }

    /// Observes one exact, sanitized configured-capacity denial owned by a
    /// shared pre-policy or connection adapter.
    ///
    /// The denial fact contains no request, credential, host, peer, or policy
    /// value. Context contains only closed listener facts and, after product
    /// policy evaluation, an optional validated request ID and effective policy.
    fn resource_admission_denied(
        &self,
        _context: SharedResourceAdmissionContext,
        _denial: SharedResourceAdmissionDenial,
    ) {
    }

    /// Consumes one checked ingress and returns its admitted request plus the
    /// only request-scoped decision/terminal context.
    fn prepare(
        &self,
        ingress: StandaloneIngress,
    ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>>;
}

/// Sanitized classification of one request rejected before product policy.
///
/// This outer classification is intentionally general so shared pre-policy
/// validation families can be added without creating one callback per gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SharedPrePolicyRejection {
    /// Request-target and authority reconciliation rejected the request.
    RequestTarget(SharedRequestTargetRejection),
}

impl SharedPrePolicyRejection {
    /// Returns the stable validation-stage label for structured observation.
    #[must_use]
    pub const fn stage(self) -> &'static str {
        match self {
            Self::RequestTarget(_) => "request_target_reconciliation",
        }
    }

    /// Returns the stable sanitized reason label for structured observation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RequestTarget(rejection) => rejection.as_str(),
        }
    }

    /// Returns the stable product-independent local denial reason.
    #[must_use]
    pub const fn decision_reason(self) -> DecisionReason {
        match self {
            Self::RequestTarget(rejection) => rejection.decision_reason(),
        }
    }

    /// Resolves a shared pre-policy reason back to its stable diagnostic
    /// labels. Reasons outside this contract return `None`.
    #[must_use]
    pub const fn diagnostic_for_decision_reason(
        reason: DecisionReason,
    ) -> Option<(&'static str, &'static str)> {
        if !matches!(reason.category(), DecisionReasonCategory::Transport) {
            return None;
        }
        let label = match reason.code() {
            1000 => "invalid_url_parse",
            1001 => "invalid_url_scheme",
            1002 => "invalid_url_userinfo",
            1003 => "invalid_url_fragment",
            1004 => "invalid_url_host",
            1005 => "invalid_url_port",
            1006 => "invalid_url_percent_escape",
            1007 => "invalid_url_component_byte",
            1008 => "invalid_url_ambiguous_double_encoding",
            1009 => "invalid_url_pattern",
            1100 => "request_target_form",
            1101 => "scheme_mismatch",
            1102 => "missing_authority",
            1103 => "missing_host",
            1104 => "duplicate_host",
            1105 => "invalid_authority",
            1106 => "authority_mismatch",
            1107 => "tls_server_name_mismatch",
            1108 => "outer_connect_mismatch",
            1109 => "destination_port_mismatch",
            1110 => "missing_connect_port",
            1111 => "unsupported_connect_version",
            1112 => "connect_method",
            1113 => "missing_sni",
            1114 => "invalid_destination_port",
            1115 => "unsupported_http_version",
            1116 => "missing_http2_pseudo_field",
            1117 => "invalid_host_field",
            1118 => "canonical_uri",
            1119 => "canonical_host_field",
            _ => return None,
        };
        Some(("request_target_reconciliation", label))
    }
}

/// Sanitized request-target and authority reconciliation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SharedRequestTargetRejection {
    /// URL normalization rejected the target with the retained exact class.
    InvalidUrl(UrlError),
    /// The request target has the wrong form for the listener contract.
    RequestTargetForm,
    /// The request target scheme conflicts with the listener contract.
    SchemeMismatch,
    /// Required authority evidence is missing.
    MissingAuthority,
    /// The required Host field is missing.
    MissingHost,
    /// More than one Host field was supplied.
    DuplicateHost,
    /// Authority syntax is invalid.
    InvalidAuthority,
    /// Canonical authority evidence conflicts.
    AuthorityMismatch,
    /// TLS server-name evidence conflicts with request authority.
    TlsServerNameMismatch,
    /// Inner authority conflicts with the outer CONNECT target.
    OuterConnectMismatch,
    /// Request authority conflicts with the intercepted destination port.
    DestinationPortMismatch,
    /// An outer CONNECT target omitted its required explicit port.
    MissingConnectPort,
    /// Outer CONNECT is unsupported for the framed HTTP version.
    UnsupportedConnectVersion,
    /// CONNECT reached ordinary request reconciliation.
    ConnectMethod,
    /// Required TLS server-name evidence is missing.
    MissingSni,
    /// The transparent TLS destination port is absent or invalid.
    InvalidDestinationPort,
    /// The HTTP framing version is unsupported by the adapter.
    UnsupportedHttpVersion,
    /// Required HTTP/2 pseudo-field evidence is missing.
    MissingHttp2PseudoField,
    /// A Host field is not valid HTTP text.
    InvalidHostField,
    /// The canonical target cannot be represented by the HTTP adapter.
    CanonicalUri,
    /// The canonical authority cannot be represented as a Host field.
    CanonicalHostField,
}

impl SharedRequestTargetRejection {
    /// Returns a stable symbolic label that contains no rejected input bytes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidUrl(error) => match error {
                UrlError::Parse => "invalid_url_parse",
                UrlError::Scheme => "invalid_url_scheme",
                UrlError::UserInfo => "invalid_url_userinfo",
                UrlError::Fragment => "invalid_url_fragment",
                UrlError::Host => "invalid_url_host",
                UrlError::Port => "invalid_url_port",
                UrlError::PercentEscape => "invalid_url_percent_escape",
                UrlError::ComponentByte => "invalid_url_component_byte",
                UrlError::AmbiguousDoubleEncoding => "invalid_url_ambiguous_double_encoding",
                UrlError::Pattern => "invalid_url_pattern",
            },
            Self::RequestTargetForm => "request_target_form",
            Self::SchemeMismatch => "scheme_mismatch",
            Self::MissingAuthority => "missing_authority",
            Self::MissingHost => "missing_host",
            Self::DuplicateHost => "duplicate_host",
            Self::InvalidAuthority => "invalid_authority",
            Self::AuthorityMismatch => "authority_mismatch",
            Self::TlsServerNameMismatch => "tls_server_name_mismatch",
            Self::OuterConnectMismatch => "outer_connect_mismatch",
            Self::DestinationPortMismatch => "destination_port_mismatch",
            Self::MissingConnectPort => "missing_connect_port",
            Self::UnsupportedConnectVersion => "unsupported_connect_version",
            Self::ConnectMethod => "connect_method",
            Self::MissingSni => "missing_sni",
            Self::InvalidDestinationPort => "invalid_destination_port",
            Self::UnsupportedHttpVersion => "unsupported_http_version",
            Self::MissingHttp2PseudoField => "missing_http2_pseudo_field",
            Self::InvalidHostField => "invalid_host_field",
            Self::CanonicalUri => "canonical_uri",
            Self::CanonicalHostField => "canonical_host_field",
        }
    }

    /// Returns the stable product-independent local denial reason.
    ///
    /// Codes 1000-1099 are reserved here for URL normalization classes and
    /// 1100-1199 for the surrounding authority adapter. Distinct codes retain
    /// the exact sanitized class after conversion to decision-audit facts.
    #[must_use]
    pub const fn decision_reason(self) -> DecisionReason {
        let code = match self {
            Self::InvalidUrl(error) => match error {
                UrlError::Parse => 1000,
                UrlError::Scheme => 1001,
                UrlError::UserInfo => 1002,
                UrlError::Fragment => 1003,
                UrlError::Host => 1004,
                UrlError::Port => 1005,
                UrlError::PercentEscape => 1006,
                UrlError::ComponentByte => 1007,
                UrlError::AmbiguousDoubleEncoding => 1008,
                UrlError::Pattern => 1009,
            },
            Self::RequestTargetForm => 1100,
            Self::SchemeMismatch => 1101,
            Self::MissingAuthority => 1102,
            Self::MissingHost => 1103,
            Self::DuplicateHost => 1104,
            Self::InvalidAuthority => 1105,
            Self::AuthorityMismatch => 1106,
            Self::TlsServerNameMismatch => 1107,
            Self::OuterConnectMismatch => 1108,
            Self::DestinationPortMismatch => 1109,
            Self::MissingConnectPort => 1110,
            Self::UnsupportedConnectVersion => 1111,
            Self::ConnectMethod => 1112,
            Self::MissingSni => 1113,
            Self::InvalidDestinationPort => 1114,
            Self::UnsupportedHttpVersion => 1115,
            Self::MissingHttp2PseudoField => 1116,
            Self::InvalidHostField => 1117,
            Self::CanonicalUri => 1118,
            Self::CanonicalHostField => 1119,
        };
        DecisionReason::new(DecisionReasonCategory::Transport, code)
    }
}

/// Checked, log-safe context available at a shared pre-policy rejection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedPrePolicyRejectionContext {
    listener_mode: ListenerMode,
    listener_transport: ListenerTransport,
    method: Option<HttpMethod>,
    projection: StandaloneIngressProjection,
    identity_attribution: IdentityAttribution,
    execution_context: Option<ExecutionContext>,
}

impl SharedPrePolicyRejectionContext {
    pub(crate) fn new(
        listener_mode: ListenerMode,
        listener_transport: ListenerTransport,
        method: Option<HttpMethod>,
        projection: StandaloneIngressProjection,
        identity_attribution: IdentityAttribution,
        execution_context: Option<ExecutionContext>,
    ) -> Self {
        Self {
            listener_mode,
            listener_transport,
            method,
            projection,
            identity_attribution,
            execution_context,
        }
    }

    /// Returns the closed listener mode known by the shared runtime.
    #[must_use]
    pub const fn listener_mode(&self) -> ListenerMode {
        self.listener_mode
    }

    /// Returns the closed listener transport known by the shared runtime.
    #[must_use]
    pub const fn listener_transport(&self) -> ListenerTransport {
        self.listener_transport
    }

    /// Returns the canonical method when framing reached that stage.
    #[must_use]
    pub const fn method(&self) -> Option<&HttpMethod> {
        self.method.as_ref()
    }

    /// Returns the checked peer and quota projection.
    #[must_use]
    pub const fn projection(&self) -> &StandaloneIngressProjection {
        &self.projection
    }

    /// Returns sanitized checked identity attribution.
    #[must_use]
    pub const fn identity_attribution(&self) -> &IdentityAttribution {
        &self.identity_attribution
    }

    /// Returns the checked execution-context label when admitted.
    #[must_use]
    pub const fn execution_context(&self) -> Option<&ExecutionContext> {
        self.execution_context.as_ref()
    }
}

/// Exact sanitized denial facts surfaced by shared connection adapters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SharedResourceAdmissionDenial {
    /// MITM identity preparation capacity was exhausted.
    Mitm(MitmAdmissionDenial),
}

/// Sanitized listener and optional post-policy request context available at a
/// shared admission denial boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedResourceAdmissionContext {
    listener_mode: ListenerMode,
    listener_transport: ListenerTransport,
    request: Option<SharedResourceAdmissionRequestContext>,
}

impl SharedResourceAdmissionContext {
    pub(crate) const fn new(
        listener_mode: ListenerMode,
        listener_transport: ListenerTransport,
    ) -> Self {
        Self {
            listener_mode,
            listener_transport,
            request: None,
        }
    }

    pub(crate) fn with_request(mut self, request: SharedResourceAdmissionRequestContext) -> Self {
        self.request = Some(request);
        self
    }

    /// Returns the closed ingress mode known by the shared runtime.
    #[must_use]
    pub const fn listener_mode(&self) -> ListenerMode {
        self.listener_mode
    }

    /// Returns the closed transport kind known by the shared runtime.
    #[must_use]
    pub const fn listener_transport(&self) -> ListenerTransport {
        self.listener_transport
    }

    /// Returns post-policy request facts when the failed gate ran after one
    /// product request was created and evaluated.
    #[must_use]
    pub const fn request(&self) -> Option<&SharedResourceAdmissionRequestContext> {
        self.request.as_ref()
    }
}

/// Sanitized post-policy request facts retained for a later shared admission gate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedResourceAdmissionRequestContext {
    request_id: String,
    effective_policy: EffectivePolicy,
}

impl SharedResourceAdmissionRequestContext {
    /// Builds a context from one log-safe product request identifier and the
    /// checked effective policy selected for that request.
    ///
    /// # Errors
    ///
    /// Rejects an empty, oversized, or non-token request identifier.
    pub fn new(request_id: &str, effective_policy: EffectivePolicy) -> Result<Self, RuntimeError> {
        if request_id.is_empty()
            || request_id.len() > 128
            || !request_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            request_id: request_id.to_owned(),
            effective_policy,
        })
    }

    /// Returns the validated request identifier.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// Returns the checked effective policy.
    #[must_use]
    pub const fn effective_policy(&self) -> &EffectivePolicy {
        &self.effective_policy
    }
}

type BoxStandaloneContext =
    Box<dyn StandaloneRequestContext<Output = StandaloneTerminal> + 'static>;

/// Non-cloneable admitted request and its only standalone decision context.
pub struct PreparedStandaloneRequest {
    request: RuntimeRequest,
    context: BoxStandaloneContext,
}

impl PreparedStandaloneRequest {
    /// Binds one admitted request to its request-scoped product context.
    #[must_use]
    pub fn new<C>(request: RuntimeRequest, context: C) -> Self
    where
        C: StandaloneRequestContext<Output = StandaloneTerminal> + 'static,
    {
        Self {
            request,
            context: Box::new(context),
        }
    }

    /// Consumes the admitted pair into exactly one local or forwarding terminal.
    pub async fn execute(self) -> StandaloneTerminal {
        RequestPipeline::new()
            .execute_ref(self.context.as_ref(), self.request)
            .await
    }
}

/// The only terminal states returned to the shared standalone listener.
pub enum StandaloneTerminal {
    /// One bounded local response and its checked connection-reuse decision.
    Local {
        /// The bounded response owned by shared serialization.
        response: Box<RuntimeResponse>,
        /// Whether shared must close HTTP/1 after publishing this response.
        ///
        /// HTTP/1 requires closure for an unread request body. For HTTP/2,
        /// `true` explicitly resets the current stream before response
        /// publication. Use `false` to deliver a local HTTP/2 response even
        /// when the client is still uploading. Sibling streams remain usable.
        close_connection: bool,
    },
    /// One fully checked forwarding execution.
    Forward(Box<StandaloneForwarding>),
}

/// Progress of an ordinary HTTP/1 exchange when its peer stops sending.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Http1PeerEofPhase {
    /// Forwarding has begun and the listener has yet to select its response.
    AwaitingResponse,
    /// The listener has selected a response and still owns its active body.
    ResponseBody,
}

pub(crate) type PeerEofObserver = Box<dyn FnOnce(Http1PeerEofPhase) + Send>;

/// Non-cloneable generation-owned standalone forwarding state.
pub struct StandaloneForwarding {
    pub(crate) peer_eof: Option<PeerEofObserver>,
    state: StandaloneForwardingState,
}

enum StandaloneForwardingState {
    Executable(Box<StandaloneForwardingExecutable>),
    #[cfg(test)]
    RejectionProbe {
        preparation_attempts: Arc<std::sync::atomic::AtomicUsize>,
    },
}

struct StandaloneForwardingExecutable {
    executor: Arc<ForwardingExecutor>,
    exchange: StandaloneExchange,
    target: ResolvedForwardingTarget,
    resources: ForwardingResources,
    sidecar: Box<dyn Send>,
    upgrade_admission: Option<UpgradeAdmissionPlan>,
    upgrade_capture: Option<Arc<dyn UpgradeCaptureFactory>>,
    health_permit: Option<RequestHealthPermit>,
    request_stream_processing: Option<crate::StreamRequestAttachment>,
    response_processing: Option<crate::ForwardingResponseProcessing>,
}

type StandaloneForwardingParts = (
    Arc<ForwardingExecutor>,
    StandaloneExchange,
    ResolvedForwardingTarget,
    ForwardingResources,
    Box<dyn Send>,
    Option<UpgradeAdmissionPlan>,
    Option<Arc<dyn UpgradeCaptureFactory>>,
    Option<RequestHealthPermit>,
    Option<crate::StreamRequestAttachment>,
    Option<crate::ForwardingResponseProcessing>,
);

pub(crate) fn health_permit_matches_route(
    route: &http_access_types::Route,
    protocol: http_access_types::HttpProtocol,
    health_permit: Option<&RequestHealthPermit>,
    verifier: Option<&crate::endpoint_health::EndpointHealthVerifier>,
) -> bool {
    let Some(endpoint) = route
        .direct_target()
        .and_then(http_access_types::DirectConnectTarget::named_endpoint)
    else {
        return health_permit.is_none();
    };
    let Some(permit) = health_permit else {
        return endpoint.transport_pool_id().is_none();
    };
    verifier.is_some_and(|verifier| verifier.matches(permit, endpoint, protocol))
}

impl StandaloneForwarding {
    /// Reports orderly peer EOF during ordinary HTTP/1 forwarding. The
    /// observer runs inline at most once and must return promptly. Clean EOF
    /// permits the peer to keep reading the reply. Transport errors cancel
    /// pending forwarding independently of this observer.
    ///
    /// The listener can read one HTTP byte ahead after request framing.
    /// Queued input can hide a disconnect. Idle closes, local and synthetic
    /// reply bodies, HTTP/2, handoffs and read errors produce no event.
    #[must_use]
    pub fn with_http1_peer_eof_observer(
        mut self,
        observer: impl FnOnce(Http1PeerEofPhase) + Send + 'static,
    ) -> Self {
        self.peer_eof = Some(Box::new(observer));
        self
    }

    pub(crate) fn listener_observation(
        &self,
    ) -> Option<(
        crate::forwarding_resources::SharedForwardingObservation,
        Arc<dyn crate::Clock>,
    )> {
        match &self.state {
            StandaloneForwardingState::Executable(executable) => executable
                .resources
                .observation()
                .map(|observation| (observation, executable.exchange.clock())),
            #[cfg(test)]
            StandaloneForwardingState::RejectionProbe { .. } => None,
        }
    }

    /// Creates the sole forwarding owner after product policy and partitioning.
    ///
    /// The opaque sidecar retains credential, internal-context, sensitive, and
    /// product generation state without exposing any value to shared policy,
    /// observation, or capture code. `upgrade_capture` is the separate neutral
    /// nonblocking capture capability retained after the opaque sidecar is
    /// dropped at a successful upgrade commit.
    ///
    /// # Errors
    ///
    /// Rejects a missing, foreign, or protocol-mismatched upgrade admission plan.
    #[allow(clippy::too_many_arguments)]
    pub fn new<T>(
        executor: Arc<ForwardingExecutor>,
        exchange: StandaloneExchange,
        target: ResolvedForwardingTarget,
        mut resources: ForwardingResources,
        sidecar: T,
        upgrade_admission: Option<UpgradeAdmissionPlan>,
        upgrade_capture: Option<Arc<dyn UpgradeCaptureFactory>>,
    ) -> Result<Self, RuntimeError>
    where
        T: Send + 'static,
    {
        if exchange.has_unconsumed_staged_outputs() {
            resources.close_terminal_lifecycle(crate::HttpTerminalCause::LocalError);
            return Err(RuntimeError::BindingMismatch);
        }
        let expects_upgrade = !matches!(exchange.plan().upgrade(), UpgradePolicy::Deny);
        if expects_upgrade
            != upgrade_admission.as_ref().is_some_and(|admission| {
                admission.plan_binding() == exchange.plan().binding()
                    && admission.protocol() == exchange.plan().upgrade()
            })
        {
            resources.close_terminal_lifecycle(crate::HttpTerminalCause::LocalError);
            return Err(RuntimeError::BindingMismatch);
        }
        Ok(Self {
            peer_eof: None,
            state: StandaloneForwardingState::Executable(Box::new(
                StandaloneForwardingExecutable {
                    executor,
                    exchange,
                    target,
                    resources,
                    sidecar: Box::new(sidecar),
                    upgrade_admission,
                    upgrade_capture,
                    health_permit: None,
                    request_stream_processing: None,
                    response_processing: None,
                },
            )),
        })
    }

    /// Attaches the reservation used at resolution. Only fixed and non-endpoint
    /// routes may omit a permit. The exact ordinary or upgrade attempt consumes it.
    ///
    /// # Errors
    ///
    /// Rejects a missing required permit, mismatched generation, reservation,
    /// endpoint or protocol, a permit on a non-endpoint route or a second permit.
    pub fn with_optional_health_permit(
        mut self,
        health_permit: Option<RequestHealthPermit>,
    ) -> Result<Self, RuntimeError> {
        #[cfg(not(test))]
        let StandaloneForwardingState::Executable(executable) = &mut self.state;
        #[cfg(test)]
        let executable = match &mut self.state {
            StandaloneForwardingState::Executable(executable) => executable,
            StandaloneForwardingState::RejectionProbe { .. } => {
                return Err(RuntimeError::BindingMismatch);
            }
        };
        if executable.health_permit.is_some() {
            executable
                .resources
                .close_terminal_lifecycle(crate::HttpTerminalCause::LocalError);
            return Err(RuntimeError::BindingMismatch);
        }
        let plan = executable.exchange.plan();
        if !executable
            .executor
            .allows_execution(plan, &executable.target, health_permit.as_ref())
        {
            executable
                .resources
                .close_terminal_lifecycle(crate::HttpTerminalCause::LocalError);
            return Err(RuntimeError::BindingMismatch);
        }
        executable.health_permit = health_permit;
        Ok(self)
    }

    /// Pins an optional response-processing selector to this forwarding
    /// exchange.
    ///
    /// Passing `None` leaves response forwarding streaming and unchanged.
    ///
    /// # Errors
    ///
    /// Rejects a second attachment or a non-executable test probe.
    pub fn with_optional_response_processing(
        mut self,
        response_processing: Option<crate::ForwardingResponseProcessing>,
    ) -> Result<Self, RuntimeError> {
        let Some(response_processing) = response_processing else {
            return Ok(self);
        };
        #[cfg(not(test))]
        let StandaloneForwardingState::Executable(executable) = &mut self.state;
        #[cfg(test)]
        let executable = match &mut self.state {
            StandaloneForwardingState::Executable(executable) => executable,
            StandaloneForwardingState::RejectionProbe { .. } => {
                return Err(RuntimeError::BindingMismatch);
            }
        };
        if executable.response_processing.is_some() {
            executable
                .resources
                .close_terminal_lifecycle(crate::HttpTerminalCause::LocalError);
            return Err(RuntimeError::BindingMismatch);
        }
        executable.response_processing = Some(response_processing);
        Ok(self)
    }

    /// Pins an explicitly selected Connect/gRPC request-stream processor to
    /// this exact forwarding exchange.
    ///
    /// Passing `None` preserves ordinary streaming unchanged. Once selected,
    /// invalid framing fails attachment instead of silently falling back.
    ///
    /// # Errors
    ///
    /// Rejects upgrades, header/profile mismatch, a second attachment, or a
    /// non-executable test probe.
    pub fn with_optional_request_stream_processing(
        mut self,
        processing: Option<crate::StreamRequestProcessing>,
    ) -> Result<Self, RuntimeError> {
        let Some(mut processing) = processing else {
            return Ok(self);
        };
        #[cfg(not(test))]
        let StandaloneForwardingState::Executable(executable) = &mut self.state;
        #[cfg(test)]
        let executable = match &mut self.state {
            StandaloneForwardingState::Executable(executable) => executable,
            StandaloneForwardingState::RejectionProbe { .. } => {
                return Err(RuntimeError::BindingMismatch);
            }
        };
        if executable.request_stream_processing.is_some()
            || !matches!(executable.exchange.plan().upgrade(), UpgradePolicy::Deny)
            || executable.exchange.plan().origin_protocol()
                != http_access_types::HttpProtocol::Http2
            || processing
                .validate_headers(executable.exchange.facts().headers())
                .is_err()
        {
            executable
                .resources
                .close_terminal_lifecycle(crate::HttpTerminalCause::LocalError);
            return Err(RuntimeError::BindingMismatch);
        }
        processing.bind_synthetic_validation(
            executable.exchange.clock(),
            executable.exchange.absolute_deadline_millis(),
            executable.exchange.facts().method().as_str() == "HEAD",
            executable.exchange.request_brand(),
        )?;
        executable.request_stream_processing =
            Some(crate::StreamRequestAttachment::Active(processing));
        Ok(self)
    }

    /// Attaches an optional passive-only Connect/gRPC client-stream observer.
    ///
    /// The expected profile is interpreted only by the detached observation
    /// tap. Header/framing mismatch gaps observation instead of rejecting or
    /// changing the request.
    ///
    /// # Errors
    ///
    /// Rejects upgrades, non-HTTP/2 forwarding, a second stream attachment,
    /// or a non-executable test probe.
    pub fn with_optional_request_stream_observation(
        mut self,
        observation: Option<crate::StreamRequestObservationProcessing>,
    ) -> Result<Self, RuntimeError> {
        let Some(observation) = observation else {
            return Ok(self);
        };
        #[cfg(not(test))]
        let StandaloneForwardingState::Executable(executable) = &mut self.state;
        #[cfg(test)]
        let executable = match &mut self.state {
            StandaloneForwardingState::Executable(executable) => executable,
            StandaloneForwardingState::RejectionProbe { .. } => {
                return Err(RuntimeError::BindingMismatch);
            }
        };
        if executable.request_stream_processing.is_some()
            || !matches!(executable.exchange.plan().upgrade(), UpgradePolicy::Deny)
            || executable.exchange.plan().origin_protocol()
                != http_access_types::HttpProtocol::Http2
        {
            executable
                .resources
                .close_terminal_lifecycle(crate::HttpTerminalCause::LocalError);
            return Err(RuntimeError::BindingMismatch);
        }
        executable.request_stream_processing =
            Some(crate::StreamRequestAttachment::Observe(observation));
        Ok(self)
    }

    #[cfg(test)]
    pub(crate) fn rejection_probe(
        preparation_attempts: Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        Self {
            peer_eof: None,
            state: StandaloneForwardingState::RejectionProbe {
                preparation_attempts,
            },
        }
    }

    pub(crate) fn into_parts(self) -> StandaloneForwardingParts {
        match self.state {
            StandaloneForwardingState::Executable(executable) => {
                let StandaloneForwardingExecutable {
                    executor,
                    exchange,
                    target,
                    resources,
                    sidecar,
                    upgrade_admission,
                    upgrade_capture,
                    health_permit,
                    request_stream_processing,
                    response_processing,
                } = *executable;
                (
                    executor,
                    exchange,
                    target,
                    resources,
                    sidecar,
                    upgrade_admission,
                    upgrade_capture,
                    health_permit,
                    request_stream_processing,
                    response_processing,
                )
            }
            #[cfg(test)]
            StandaloneForwardingState::RejectionProbe {
                preparation_attempts,
            } => {
                preparation_attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                panic!("outer CONNECT attempted forwarding preparation")
            }
        }
    }

    #[allow(clippy::unnecessary_box_returns)]
    pub(crate) fn with_identity_lifetime(
        mut self: Box<Self>,
        lifetime: HttpIdentityLifetime,
    ) -> Result<Box<Self>, Box<Self>> {
        match &mut self.state {
            StandaloneForwardingState::Executable(executable) => {
                if executable
                    .resources
                    .link_identity_lifetime(lifetime)
                    .is_err()
                {
                    return Err(self);
                }
            }
            #[cfg(test)]
            StandaloneForwardingState::RejectionProbe { .. } => {}
        }
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash as _, Hasher as _};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use access_identity::{
        AuthorityId, IdentityAudience, IdentityResolver as _, PrincipalId, PrincipalKind,
        SensitiveBearer, StaticPrincipal, StaticResolverBuilder, StaticToken, TokenId,
    };

    use super::*;
    use crate::endpoint_health::{EndpointHealthRegistry, NoopEndpointHealthObserver};
    use crate::{
        BodyBounds, Clock, DecisionProvider, ProviderOutcome, RequestPipelineError, RuntimeBody,
        StandaloneDispatch,
    };
    use http_access_types::{
        BodyFraming, BodyMetadata, BodyRepresentation, CanonicalAuthority, CanonicalHost,
        CanonicalUrl, DirectConnectEndpoint, DirectEndpointId, DirectEndpointTransport, HttpMethod,
        HttpProtocol, HttpScheme, HttpVersion, IngressMode, NamedDirectConnectEndpoint,
        PolicyHeaderFacts, Route,
    };

    #[test]
    fn deferred_authentication_uses_the_connections_existing_permits() {
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let budget = RequestAuthenticationBudget(Arc::clone(&permits));
        let initial = Arc::clone(&permits).try_acquire_owned().unwrap();
        assert!(budget.try_acquire().is_none());
        drop(initial);
        let late = budget.try_acquire().unwrap();
        assert!(budget.clone().try_acquire().is_none());
        drop(late);
        assert_eq!(permits.available_permits(), 1);
    }

    struct TestClock;

    #[test]
    fn pre_policy_request_target_reason_taxonomy_is_unique_and_round_trips() {
        let rejections = [
            SharedRequestTargetRejection::InvalidUrl(UrlError::Parse),
            SharedRequestTargetRejection::InvalidUrl(UrlError::Scheme),
            SharedRequestTargetRejection::InvalidUrl(UrlError::UserInfo),
            SharedRequestTargetRejection::InvalidUrl(UrlError::Fragment),
            SharedRequestTargetRejection::InvalidUrl(UrlError::Host),
            SharedRequestTargetRejection::InvalidUrl(UrlError::Port),
            SharedRequestTargetRejection::InvalidUrl(UrlError::PercentEscape),
            SharedRequestTargetRejection::InvalidUrl(UrlError::ComponentByte),
            SharedRequestTargetRejection::InvalidUrl(UrlError::AmbiguousDoubleEncoding),
            SharedRequestTargetRejection::InvalidUrl(UrlError::Pattern),
            SharedRequestTargetRejection::RequestTargetForm,
            SharedRequestTargetRejection::SchemeMismatch,
            SharedRequestTargetRejection::MissingAuthority,
            SharedRequestTargetRejection::MissingHost,
            SharedRequestTargetRejection::DuplicateHost,
            SharedRequestTargetRejection::InvalidAuthority,
            SharedRequestTargetRejection::AuthorityMismatch,
            SharedRequestTargetRejection::TlsServerNameMismatch,
            SharedRequestTargetRejection::OuterConnectMismatch,
            SharedRequestTargetRejection::DestinationPortMismatch,
            SharedRequestTargetRejection::MissingConnectPort,
            SharedRequestTargetRejection::UnsupportedConnectVersion,
            SharedRequestTargetRejection::ConnectMethod,
            SharedRequestTargetRejection::MissingSni,
            SharedRequestTargetRejection::InvalidDestinationPort,
            SharedRequestTargetRejection::UnsupportedHttpVersion,
            SharedRequestTargetRejection::MissingHttp2PseudoField,
            SharedRequestTargetRejection::InvalidHostField,
            SharedRequestTargetRejection::CanonicalUri,
            SharedRequestTargetRejection::CanonicalHostField,
        ];
        let mut codes = BTreeSet::new();

        for rejection in rejections {
            let reason = rejection.decision_reason();
            assert!(
                codes.insert(reason.code()),
                "duplicate request-target reason code {}",
                reason.code()
            );
            assert_eq!(
                SharedPrePolicyRejection::diagnostic_for_decision_reason(reason),
                Some(("request_target_reconciliation", rejection.as_str()))
            );
        }
        assert_eq!(codes.len(), rejections.len());
    }

    impl Clock for TestClock {
        fn monotonic_millis(&self) -> u64 {
            1
        }

        fn unix_millis(&self) -> u64 {
            1
        }

        fn sleep_until(&self, _deadline_millis: u64) -> BoxFuture<'static, ()> {
            Box::pin(std::future::pending())
        }
    }

    fn fixed_endpoint(id: &str, port: u16) -> NamedDirectConnectEndpoint {
        NamedDirectConnectEndpoint::new(
            DirectEndpointId::new(id).unwrap(),
            DirectConnectEndpoint::new(
                CanonicalHost::new("127.0.0.1").unwrap(),
                std::num::NonZeroU16::new(port).unwrap(),
            )
            .unwrap(),
            DirectEndpointTransport::Http,
            None,
        )
    }

    fn fixed_registry(
        snapshot: http_access_types::SnapshotIdentity,
        endpoint: &NamedDirectConnectEndpoint,
    ) -> EndpointHealthRegistry {
        let health = EndpointHealthRegistry::for_snapshot(
            Arc::new(TestClock),
            Arc::new(NoopEndpointHealthObserver),
            snapshot,
            [0; 16],
        );
        let definition =
            http_access_types::DirectEndpointDefinition::try_from(endpoint.clone()).unwrap();
        health
            .expect_endpoint(&definition, HttpProtocol::Http1)
            .unwrap();
        health
            .register_endpoint(endpoint.clone(), HttpProtocol::Http1, None)
            .unwrap();
        health.seal().unwrap();
        health
    }

    #[test]
    fn ordinary_health_permit_binding_requires_exact_endpoint() {
        let selected = fixed_endpoint("selected", 8080);
        let snapshot = http_access_types::SnapshotIdentity::new();
        let health = fixed_registry(snapshot.clone(), &selected);
        let permit = health
            .reserve_endpoint(selected.id(), HttpProtocol::Http1)
            .unwrap();
        let verifier = health.verifier();
        let route = Route::direct_endpoint(selected.clone());
        assert!(health_permit_matches_route(
            &route,
            HttpProtocol::Http1,
            None,
            None
        ));
        assert!(health_permit_matches_route(
            &route,
            HttpProtocol::Http1,
            Some(&permit),
            Some(&verifier)
        ));
        assert!(!health_permit_matches_route(
            &route,
            HttpProtocol::Http1,
            Some(&permit),
            None
        ));
        for foreign in [
            fixed_registry(snapshot, &selected),
            fixed_registry(http_access_types::SnapshotIdentity::new(), &selected),
        ] {
            assert!(!health_permit_matches_route(
                &route,
                HttpProtocol::Http1,
                Some(&permit),
                Some(&foreign.verifier())
            ));
        }
        for other in [
            fixed_endpoint("other", 8080),
            fixed_endpoint("selected", 8081),
        ] {
            assert!(!health_permit_matches_route(
                &Route::direct_endpoint(other),
                HttpProtocol::Http1,
                Some(&permit),
                Some(&verifier),
            ));
        }
    }

    #[test]
    fn upgrade_health_permit_binding_requires_exact_protocol() {
        let selected = fixed_endpoint("selected", 8080);
        let health = fixed_registry(http_access_types::SnapshotIdentity::new(), &selected);
        let permit = health
            .reserve_endpoint(selected.id(), HttpProtocol::Http1)
            .unwrap();
        let verifier = health.verifier();
        let route = Route::direct_endpoint(selected);
        assert!(health_permit_matches_route(
            &route,
            HttpProtocol::Http1,
            Some(&permit),
            Some(&verifier),
        ));
        assert!(!health_permit_matches_route(
            &route,
            HttpProtocol::Http2,
            Some(&permit),
            Some(&verifier),
        ));
    }

    struct DropProbe(Arc<AtomicUsize>);

    impl Drop for DropProbe {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct LocalFactory {
        drops: Arc<AtomicUsize>,
        clock: Arc<TestClock>,
    }

    impl StandaloneRequestFactory for LocalFactory {
        fn prepare(
            &self,
            ingress: StandaloneIngress,
        ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
            Box::pin(async move {
                assert_eq!(ingress.listener_transport(), ListenerTransport::Tcp);
                let (
                    facts,
                    projection,
                    listener_connect_denied,
                    identity,
                    identity_provenance,
                    execution_context,
                    body,
                    private_fields,
                ) = ingress.into_parts();
                let peer = projection.client();
                assert_eq!(peer, "127.0.0.1:43123".parse().unwrap());
                assert!(projection.peer_is_local());
                assert_eq!(projection.policy_peer_ip(), Some(peer.ip()));
                assert_eq!(
                    projection.wire_body_quota_subject().kind(),
                    WireBodyQuotaSubjectKind::LocalHost
                );
                assert!(!listener_connect_denied);
                assert_eq!(identity.as_ref(), &IdentityContext::Disabled);
                let request_binding_peer_ip =
                    projection.checked_request_binding_peer_ip(identity.as_ref())?;
                assert!(body.is_end_stream());
                let body = body.into_runtime_body(
                    body_bounds(),
                    self.clock.clone(),
                    crate::test_body_budget(4_096).unwrap(),
                    1_000,
                )?;
                let header_facts =
                    PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap();
                let request = RuntimeRequest::new(
                    facts,
                    request_binding_peer_ip,
                    header_facts,
                    BodyRepresentation::PreservedContentCoded,
                    body,
                    1_000,
                    identity,
                    execution_context,
                    identity_provenance,
                )?;
                Ok(PreparedStandaloneRequest::new(
                    request,
                    LocalContext {
                        _drops: DropProbe(Arc::clone(&self.drops)),
                        clock: Arc::clone(&self.clock),
                        private_fields,
                    },
                ))
            })
        }
    }

    struct LocalContext {
        _drops: DropProbe,
        clock: Arc<TestClock>,
        private_fields: Vec<HeaderField>,
    }

    impl DecisionProvider for LocalContext {
        fn decide<'a>(
            &'a self,
            _facts: &'a InterceptedRequestFacts,
            request: RuntimeRequest,
        ) -> BoxFuture<'a, ProviderOutcome> {
            assert_eq!(self.private_fields.len(), 1);
            assert_eq!(self.private_fields[0].name().as_str(), "x-nominal");
            assert_eq!(self.private_fields[0].value().as_bytes(), b"private-value");
            let policy = request
                .local_response_policy(body_bounds(), 8, 4_096)
                .unwrap();
            let body = RuntimeBody::from_chunks(
                Vec::new(),
                body_bounds(),
                self.clock.clone(),
                crate::test_body_budget(4_096).unwrap(),
                self.clock.monotonic_millis() + body_bounds().idle_millis(),
            )
            .unwrap();
            Box::pin(std::future::ready(ProviderOutcome::Respond(
                RuntimeResponse::new(204, Vec::new(), body, policy).unwrap(),
            )))
        }
    }

    impl StandaloneDispatch for LocalContext {
        type Output = StandaloneTerminal;

        fn fail_closed(&self, _error: RequestPipelineError) -> BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("valid local response must not fail closed") })
        }

        fn respond(&self, response: RuntimeResponse) -> BoxFuture<'_, Self::Output> {
            Box::pin(std::future::ready(StandaloneTerminal::Local {
                response: Box::new(response),
                close_connection: false,
            }))
        }

        fn synthesize(
            &self,
            response: crate::HttpUnitSyntheticResponse,
        ) -> BoxFuture<'_, Self::Output> {
            let (response, connection) = response.into_parts();
            Box::pin(std::future::ready(StandaloneTerminal::Local {
                response: Box::new(response),
                close_connection: matches!(connection, crate::HttpUnitConnectionDisposition::Close),
            }))
        }

        fn forward(&self, _exchange: StandaloneExchange) -> BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("local response must not forward") })
        }
    }

    #[tokio::test]
    async fn factory_preparation_selects_one_local_pipeline_terminal() {
        let drops = Arc::new(AtomicUsize::new(0));
        let clock = Arc::new(TestClock);
        let factory = LocalFactory {
            drops: Arc::clone(&drops),
            clock: Arc::clone(&clock),
        };
        let prepared = factory.prepare(ingress(clock)).await.unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        let terminal = prepared.execute().await;
        let StandaloneTerminal::Local {
            response,
            close_connection,
        } = terminal
        else {
            panic!("local provider selected forwarding")
        };
        assert!(!close_connection);
        assert_eq!(response.status(), 204);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn boundary_values_are_send_and_factory_is_object_safe() {
        fn assert_send<T: Send>() {}
        assert_send::<StandaloneIngress>();
        assert_send::<PreparedStandaloneRequest>();
        assert_send::<StandaloneTerminal>();
        assert_send::<StandaloneForwarding>();
        let factory: &dyn StandaloneRequestFactory = &LocalFactory {
            drops: Arc::new(AtomicUsize::new(0)),
            clock: Arc::new(TestClock),
        };
        let _ = factory;
    }

    #[test]
    fn ordinary_header_value_remains_private_until_factory_partition() {
        let ingress = ingress(Arc::new(TestClock));
        let (facts, _, _, identity, _, _, body, private_fields) = ingress.into_parts();
        assert_eq!(facts.headers(), []);
        assert_eq!(identity.as_ref(), &IdentityContext::Disabled);
        assert!(body.is_end_stream());
        assert_eq!(private_fields.len(), 1);
        assert_eq!(private_fields[0].name().as_str(), "x-nominal");
        assert_eq!(private_fields[0].value().as_bytes(), b"private-value");
    }

    #[test]
    fn remote_projection_keys_disabled_and_anonymous_quota_by_exact_peer() {
        let peer_ip: IpAddr = "2001:db8::41".parse().unwrap();
        for identity in [IdentityContext::Disabled, IdentityContext::Anonymous] {
            let projection = StandaloneIngressProjection::from_access_flow(
                AccessFlowIngressOrigin::RemoteAccessFlow,
                Some(peer_ip),
                &identity,
            )
            .unwrap();
            assert_eq!(projection.client(), SocketAddr::from(([0, 0, 0, 0], 0)));
            assert_eq!(projection.policy_peer_ip(), None);
            assert_eq!(
                projection.wire_body_quota_subject().as_peer_ip(),
                Some(peer_ip)
            );
            assert_eq!(
                projection.checked_request_binding_peer_ip(&identity),
                Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
            );
        }
    }

    #[test]
    fn access_flow_origin_and_remote_peer_must_agree() {
        let peer_ip = Some("192.0.2.41".parse().unwrap());
        assert_eq!(
            StandaloneIngressProjection::from_access_flow(
                AccessFlowIngressOrigin::LocalWorkstation,
                peer_ip,
                &IdentityContext::Disabled,
            ),
            Err(RuntimeError::BindingMismatch)
        );
        assert_eq!(
            StandaloneIngressProjection::from_access_flow(
                AccessFlowIngressOrigin::RemoteAccessFlow,
                None,
                &IdentityContext::Disabled,
            ),
            Err(RuntimeError::BindingMismatch)
        );
    }

    #[tokio::test]
    async fn remote_request_binding_uses_sentinel_and_checks_principal_coupling() {
        let identity =
            authenticated_identity("workload-a", b"abcdefghijklmnopqrstuvwxyzABCDEF").await;
        let projection = StandaloneIngressProjection::from_access_flow(
            AccessFlowIngressOrigin::RemoteAccessFlow,
            Some("192.0.2.41".parse().unwrap()),
            &IdentityContext::Authenticated(identity.clone()),
        )
        .unwrap();

        assert_eq!(projection.policy_peer_ip(), None);
        assert_eq!(
            projection
                .checked_request_binding_peer_ip(&IdentityContext::Authenticated(identity.clone())),
            Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );
        assert_eq!(
            projection.checked_request_binding_peer_ip(&IdentityContext::Disabled),
            Err(RuntimeError::BindingMismatch)
        );
        assert_eq!(
            projection.checked_request_binding_peer_ip(&IdentityContext::Anonymous),
            Err(RuntimeError::BindingMismatch)
        );

        let other = authenticated_identity("workload-b", b"0123456789abcdefghijklmnopqrstuv").await;
        assert_eq!(
            projection.checked_request_binding_peer_ip(&IdentityContext::Authenticated(other)),
            Err(RuntimeError::BindingMismatch)
        );

        let peer_projection = StandaloneIngressProjection::from_access_flow(
            AccessFlowIngressOrigin::RemoteAccessFlow,
            Some("192.0.2.41".parse().unwrap()),
            &IdentityContext::Anonymous,
        )
        .unwrap();
        assert_eq!(
            peer_projection
                .checked_request_binding_peer_ip(&IdentityContext::Authenticated(identity.clone())),
            Err(RuntimeError::BindingMismatch)
        );

        let ordinary_tcp =
            StandaloneIngressProjection::from_tcp("192.0.2.41:43123".parse().unwrap(), false);
        assert_eq!(
            ordinary_tcp.checked_request_binding_peer_ip(&IdentityContext::Authenticated(identity)),
            Ok("192.0.2.41".parse().unwrap())
        );
    }

    #[test]
    fn ordinary_request_binding_retains_canonical_client_ip() {
        let projection = StandaloneIngressProjection::from_tcp(
            "[::ffff:192.0.2.10]:43123".parse().unwrap(),
            false,
        );
        assert_eq!(
            projection.checked_request_binding_peer_ip(&IdentityContext::Disabled),
            Ok("::ffff:192.0.2.10".parse().unwrap())
        );
        assert_eq!(
            projection.policy_peer_ip(),
            Some("192.0.2.10".parse().unwrap())
        );
    }

    #[test]
    fn quota_subject_equality_hashing_and_debug_preserve_principal_isolation() {
        let authority = AuthorityId::new("aw").unwrap();
        let principal = PrincipalRef::new(
            authority.clone(),
            PrincipalId::new("workload-a").unwrap(),
            PrincipalKind::ServiceAccount,
        );
        let same = WireBodyQuotaSubject::principal(principal.clone());
        let same_again = WireBodyQuotaSubject::principal(principal);
        let different = WireBodyQuotaSubject::principal(PrincipalRef::new(
            authority,
            PrincipalId::new("workload-b").unwrap(),
            PrincipalKind::ServiceAccount,
        ));
        let local = WireBodyQuotaSubject::local_host();
        let peer = WireBodyQuotaSubject::peer_ip("192.0.2.10".parse().unwrap());

        assert_eq!(same, same_again);
        assert_ne!(same, different);
        assert_ne!(same, local);
        assert_ne!(same, peer);
        let mut first = DefaultHasher::new();
        same.hash(&mut first);
        let mut second = DefaultHasher::new();
        same_again.hash(&mut second);
        assert_eq!(first.finish(), second.finish());
        assert_eq!(
            format!("{same:?}"),
            "WireBodyQuotaSubject::Principal(<redacted>)"
        );
        assert_eq!(
            format!("{peer:?}"),
            "WireBodyQuotaSubject::PeerIp(<redacted>)"
        );
        assert_eq!(format!("{local:?}"), "WireBodyQuotaSubject::LocalHost");
    }

    #[test]
    fn shared_admission_request_context_accepts_only_log_safe_identifiers() {
        let request =
            SharedResourceAdmissionRequestContext::new("req-0123_abcd", EffectivePolicy::Default)
                .unwrap();
        let context = SharedResourceAdmissionContext::new(
            ListenerMode::ExplicitHttps,
            ListenerTransport::Tcp,
        )
        .with_request(request);
        let request = context.request().unwrap();
        assert_eq!(request.request_id(), "req-0123_abcd");
        assert_eq!(request.effective_policy(), &EffectivePolicy::Default);
        assert!(
            SharedResourceAdmissionRequestContext::new(
                "Bearer secret value",
                EffectivePolicy::Default,
            )
            .is_err()
        );
        assert!(
            SharedResourceAdmissionRequestContext::new(&"a".repeat(129), EffectivePolicy::Default,)
                .is_err()
        );
    }

    fn ingress(clock: Arc<TestClock>) -> StandaloneIngress {
        let facts = facts();
        drop(clock);
        StandaloneIngress::new(
            facts,
            StandaloneIngressContext::new(
                StandaloneIngressProjection::from_tcp("127.0.0.1:43123".parse().unwrap(), true),
                ListenerTransport::Tcp,
                false,
                Arc::new(IdentityContext::Disabled),
                crate::HttpIdentityProvenance::default(),
                HttpIdentityLifetime::unbounded(),
                None,
            ),
            StandaloneIngressBody::from_test_body(http_body_util::Empty::<bytes::Bytes>::new()),
            vec![HeaderField::new(
                http_access_types::HeaderName::new("x-nominal").unwrap(),
                http_access_types::HeaderValue::new(b"private-value".to_vec()).unwrap(),
            )],
        )
        .unwrap()
    }

    async fn authenticated_identity(
        principal: &str,
        bearer: &[u8],
    ) -> access_identity::AuthenticatedIdentity {
        let fingerprint_key = access_identity::IdentityFingerprintKey::generate().unwrap();
        let authority = AuthorityId::new("aw").unwrap();
        let audience = IdentityAudience::new("runtime-boundary-test").unwrap();
        let principal = PrincipalId::new(principal).unwrap();
        let resolver = StaticResolverBuilder::new(authority, audience.clone(), &fingerprint_key)
            .principals(vec![StaticPrincipal {
                id: principal.clone(),
                kind: PrincipalKind::ServiceAccount,
            }])
            .tokens(vec![StaticToken {
                id: TokenId::new("token").unwrap(),
                principal,
                bearer: SensitiveBearer::new(bearer).unwrap(),
            }])
            .build()
            .unwrap();
        resolver
            .resolve(
                SensitiveBearer::new(bearer).unwrap(),
                &audience,
                std::time::Instant::now() + std::time::Duration::from_secs(1),
                &crate::ForwardingCancellation::new(),
            )
            .await
            .unwrap()
    }

    fn facts() -> InterceptedRequestFacts {
        let authority = CanonicalAuthority::new(
            HttpScheme::Https,
            CanonicalHost::new("example.test").unwrap(),
            443,
        )
        .unwrap();
        InterceptedRequestFacts::new(
            IngressMode::ExplicitHttps,
            HttpVersion::Http11,
            HttpMethod::new("GET").unwrap(),
            CanonicalUrl::new(HttpScheme::Https, authority, "/resource", None).unwrap(),
            Vec::new(),
            BodyMetadata::new(BodyFraming::None),
            None,
        )
        .unwrap()
    }

    fn body_bounds() -> BodyBounds {
        BodyBounds::new(1_024, 1_024, 512, 0, 0, 100).unwrap()
    }
}
