//! Immutable forwarding intent and checked resource projections.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU16;
use std::sync::Arc;

use sha2::Digest;

#[cfg(test)]
use crate::binding::MAX_CANONICAL_BINDING_BYTES;
use crate::binding::{BINDING_VERSION, BindingError, CanonicalEncoder, body_representation_tag};
use crate::mutation::{MAX_HEADER_MUTATION_BATCHES, ordinary_forbidden_header};
use crate::{
    CanonicalHost, CaptureRef, ContractError, CredentialRef, DecisionProvenance, DecisionReason,
    DirectEndpointDefinition, EndpointPool, EndpointPoolId, HeaderMutation, HeaderMutationBatch,
    HeaderName, HttpVersion, MAX_ENDPOINT_DISTRIBUTION_POLICIES,
    MAX_ENDPOINT_POOL_MEMBER_REFERENCES, MAX_ENDPOINT_POOLS, MAX_TRANSPORT_MEMBERS,
    MAX_TRANSPORT_POOLS, ManagedNetworkPolicyRef, PlanBinding, RedactionRef, RequestBinding,
    SelectedDirectEndpoint, SnapshotIdentity, TlsRootsRef, TransportMember, TransportMemberId,
    TransportPoolId, UpgradeProtocol,
};

const MAX_CREDENTIAL_MUTATIONS: usize = 256;
/// Maximum distinct rule-selected direct endpoints in one activated snapshot.
pub const MAX_DIRECT_CONNECT_ENDPOINTS: usize = 4_096;
/// Maximum forwarding-stage timeout in milliseconds.
pub const MAX_FORWARDING_TIMEOUT_MS: u64 = 24 * 60 * 60 * 1000;
// Cumulative wire and decoded stream limits are semantic transfer bounds, not
// retained allocation sizes. Products may impose smaller direction-specific
// ceilings when constructing these neutral contracts.
const MAX_STREAMING_BODY_BYTES: u64 = 64 * 1024 * 1024 * 1024;
// Per-allocation and trailer bounds remain deliberately smaller because these
// values contribute directly to simultaneously live resource projections.
const MAX_RETAINED_BODY_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_BODY_CHUNK_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_TRAILER_BYTES: u64 = 1024 * 1024 * 1024;
// The supported 64-bit targets store four offsets per trailer range. The fixed
// overhead covers the charged trailer allocation and its Arc accounting.
const TRAILER_RANGE_METADATA_BYTES: u64 = 4 * 8;
const TRAILER_ALLOCATION_OVERHEAD_BYTES: u64 = 8 * 8;
const RESPONSE_TRAILER_OUTPUT_METADATA_BYTES: u64 = 8 * 8;
const H2_FIELD_OVERHEAD_BYTES: u64 = 32;
const H2_RESPONSE_HEADER_FIELDS: u64 = 4_096;
const H2_RESPONSE_HEADER_LOGICAL_BYTES: u64 = 1024 * 1024;
// `:status` contributes seven name bytes, three value bytes, and one field overhead.
const H2_STATUS_FIELD_BYTES: u64 = 42;

/// Concrete HTTP protocol selected for one ingress or origin exchange.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum HttpProtocol {
    /// HTTP/1.1 on the selected hop.
    Http1,
    /// HTTP/2 on the selected hop.
    Http2,
}

/// Ordered, nonempty set of enabled HTTP protocols.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpProtocolSet(Box<[HttpProtocol]>);

impl HttpProtocolSet {
    /// Creates an ordered protocol set, rejecting empty or duplicate input.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidCollection`] unless the input contains
    /// one or two distinct supported protocols.
    pub fn new(protocols: Vec<HttpProtocol>) -> Result<Self, ContractError> {
        if protocols.is_empty() || protocols.len() > 2 {
            return Err(ContractError::InvalidCollection);
        }
        let unique = protocols.iter().copied().collect::<BTreeSet<_>>();
        if unique.len() != protocols.len() {
            return Err(ContractError::InvalidCollection);
        }
        Ok(Self(protocols.into_boxed_slice()))
    }

    /// Returns the enabled protocols in authored preference order.
    #[must_use]
    pub fn protocols(&self) -> &[HttpProtocol] {
        &self.0
    }

    /// Selects the ingress-equivalent protocol when enabled, otherwise the
    /// first configured protocol.
    #[must_use]
    pub fn select(&self, ingress: HttpVersion) -> HttpProtocol {
        let ingress = match ingress {
            HttpVersion::Http10 | HttpVersion::Http11 => HttpProtocol::Http1,
            HttpVersion::Http2 => HttpProtocol::Http2,
        };
        if self.0.contains(&ingress) {
            ingress
        } else {
            self.0[0]
        }
    }
}

/// Trust policy for one TLS client connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TlsTrust {
    /// Verify with the runtime's checked system roots.
    SystemRoots,
    /// Verify only with snapshot-owned custom roots.
    CustomRoots(TlsRootsRef),
    /// Verify with checked system roots plus snapshot-owned custom roots.
    SystemAndCustomRoots(TlsRootsRef),
    /// Disable certificate verification; forbidden in managed plans.
    Insecure,
}

/// Checked TLS client intent with one exact authenticated name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientTlsIntent {
    authenticated_name: CanonicalHost,
    trust: TlsTrust,
}

impl ClientTlsIntent {
    /// Creates TLS client intent for an already-canonical authenticated name.
    #[must_use]
    pub const fn new(authenticated_name: CanonicalHost, trust: TlsTrust) -> Self {
        Self {
            authenticated_name,
            trust,
        }
    }

    /// Returns the exact certificate-verification and SNI name.
    #[must_use]
    pub const fn authenticated_name(&self) -> &CanonicalHost {
        &self.authenticated_name
    }

    /// Returns the exact trust policy.
    #[must_use]
    pub const fn trust(&self) -> &TlsTrust {
        &self.trust
    }
}

/// Cleartext or TLS transport security for one canonical endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransportSecurity {
    /// Cleartext transport; valid only for an HTTP target.
    Cleartext,
    /// TLS transport with exact authenticated-name and trust policy.
    Tls(ClientTlsIntent),
}

/// Checked, scheme-free physical destination for a direct connection.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct DirectConnectEndpoint {
    host: CanonicalHost,
    port: NonZeroU16,
}

/// Configuration-owned DNS host used as the application authority for one
/// named direct endpoint.
///
/// The value is deliberately host-only: it supplies TLS SNI and certificate
/// verification plus HTTP/1 `Host` and HTTP/2 `:authority`. The endpoint's
/// physical host and port remain independent connection facts.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct DirectEndpointUpstreamAuthority(CanonicalHost);

impl DirectEndpointUpstreamAuthority {
    /// Creates an upstream authority from an already-canonical DNS host.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidContract`] for an IP literal. Direct
    /// endpoint application authorities must be stable configured DNS names.
    pub fn new(host: CanonicalHost) -> Result<Self, ContractError> {
        if host.as_str().parse::<IpAddr>().is_ok() {
            return Err(ContractError::InvalidContract);
        }
        Ok(Self(host))
    }

    /// Returns the exact canonical DNS host.
    #[must_use]
    pub const fn host(&self) -> &CanonicalHost {
        &self.0
    }
}

impl DirectConnectEndpoint {
    /// Creates a direct endpoint from an already-canonical host and nonzero port.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidContract`] for an unspecified IP address.
    pub fn new(host: CanonicalHost, port: NonZeroU16) -> Result<Self, ContractError> {
        if host
            .as_str()
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_unspecified())
        {
            return Err(ContractError::InvalidContract);
        }
        Ok(Self { host, port })
    }

    /// Returns the exact physical DNS name or IP literal.
    #[must_use]
    pub const fn host(&self) -> &CanonicalHost {
        &self.host
    }

    /// Returns the exact nonzero physical port.
    #[must_use]
    pub const fn port(&self) -> NonZeroU16 {
        self.port
    }

    /// Renders the physical authority, bracketing IPv6 literals.
    #[must_use]
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host.authority_form(), self.port)
    }
}

/// Stable configured identity for one named direct endpoint.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DirectEndpointId(Arc<crate::StableId>);

impl DirectEndpointId {
    /// Checks and owns a direct-endpoint identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidIdentifier`] for empty, oversized, or
    /// control-containing values.
    pub fn new(value: impl Into<String>) -> Result<Self, ContractError> {
        crate::StableId::new(value).map(Arc::new).map(Self)
    }

    /// Returns the checked identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for DirectEndpointId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DirectEndpointId")
            .field("byte_length", &self.as_str().len())
            .finish_non_exhaustive()
    }
}

/// Required wire transport for one named direct endpoint.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DirectEndpointTransport {
    /// Cleartext HTTP.
    Http,
    /// HTTP protected by TLS.
    Https,
}

impl DirectEndpointTransport {
    /// Returns the matching HTTP scheme for origin-hop protocol metadata.
    #[must_use]
    pub const fn scheme(self) -> crate::HttpScheme {
        match self {
            Self::Http => crate::HttpScheme::Http,
            Self::Https => crate::HttpScheme::Https,
        }
    }

    /// Reports whether full per-request security uses this transport class.
    #[must_use]
    pub const fn matches_security(self, security: &TransportSecurity) -> bool {
        matches!(
            (self, security),
            (Self::Http, TransportSecurity::Cleartext) | (Self::Https, TransportSecurity::Tls(_))
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum DirectDestination {
    Fixed(DirectConnectEndpoint),
    Transport {
        pool_id: TransportPoolId,
        member_id: TransportMemberId,
        endpoint: DirectConnectEndpoint,
    },
}

/// Exact named direct-endpoint forwarding capability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamedDirectConnectEndpoint {
    id: DirectEndpointId,
    destination: DirectDestination,
    transport: DirectEndpointTransport,
    upstream_authority: Option<DirectEndpointUpstreamAuthority>,
}

impl NamedDirectConnectEndpoint {
    /// Creates a fixed capability from checked endpoint facts.
    #[must_use]
    pub const fn new(
        id: DirectEndpointId,
        endpoint: DirectConnectEndpoint,
        transport: DirectEndpointTransport,
        upstream_authority: Option<DirectEndpointUpstreamAuthority>,
    ) -> Self {
        Self {
            id,
            destination: DirectDestination::Fixed(endpoint),
            transport,
            upstream_authority,
        }
    }

    pub(crate) fn for_member(
        id: DirectEndpointId,
        pool_id: TransportPoolId,
        member: &TransportMember,
        transport: DirectEndpointTransport,
        upstream_authority: DirectEndpointUpstreamAuthority,
    ) -> Self {
        Self {
            id,
            destination: DirectDestination::Transport {
                pool_id,
                member_id: member.id().clone(),
                endpoint: member.endpoint().clone(),
            },
            transport,
            upstream_authority: Some(upstream_authority),
        }
    }

    /// Returns the transport pool for a selected path.
    #[must_use]
    pub const fn transport_pool_id(&self) -> Option<&TransportPoolId> {
        match &self.destination {
            DirectDestination::Fixed(_) => None,
            DirectDestination::Transport { pool_id, .. } => Some(pool_id),
        }
    }

    /// Returns the transport member within the selected path's pool.
    #[must_use]
    pub const fn transport_member_id(&self) -> Option<&TransportMemberId> {
        match &self.destination {
            DirectDestination::Fixed(_) => None,
            DirectDestination::Transport { member_id, .. } => Some(member_id),
        }
    }

    /// Returns the stable configured endpoint identity.
    #[must_use]
    pub const fn id(&self) -> &DirectEndpointId {
        &self.id
    }

    /// Returns the exact physical destination.
    #[must_use]
    pub const fn endpoint(&self) -> &DirectConnectEndpoint {
        match &self.destination {
            DirectDestination::Fixed(endpoint) | DirectDestination::Transport { endpoint, .. } => {
                endpoint
            }
        }
    }

    /// Returns the required origin-hop transport class.
    #[must_use]
    pub const fn transport(&self) -> DirectEndpointTransport {
        self.transport
    }

    /// Returns the configured application authority override, when present.
    #[must_use]
    pub const fn upstream_authority(&self) -> Option<&DirectEndpointUpstreamAuthority> {
        self.upstream_authority.as_ref()
    }

    /// Returns the exact host that TLS must authenticate for this route.
    ///
    /// HTTP authority rendering retains the logical origin's complete
    /// authority when no override is configured; callers needing that rendered
    /// form must preserve the logical port as well.
    #[must_use]
    pub fn effective_authority_host<'a>(
        &'a self,
        logical_origin: &'a crate::CanonicalUrl,
    ) -> &'a CanonicalHost {
        self.upstream_authority
            .as_ref()
            .map_or(logical_origin.authority().host(), |value| value.host())
    }
}

/// Physical target selected for a direct route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DirectConnectTarget {
    /// Derive the physical host and port from the logical origin.
    Origin,
    /// Connect to one exact named endpoint with its own origin-hop transport.
    Endpoint(NamedDirectConnectEndpoint),
    /// Connect to the exact endpoint selected from one checked named pool.
    SelectedPoolMember(SelectedDirectEndpoint),
}

impl DirectConnectTarget {
    /// Returns the exact named endpoint for either named direct target shape.
    #[must_use]
    pub const fn named_endpoint(&self) -> Option<&NamedDirectConnectEndpoint> {
        match self {
            Self::Origin => None,
            Self::Endpoint(endpoint) => Some(endpoint),
            Self::SelectedPoolMember(selected) => Some(selected.endpoint()),
        }
    }
}

/// Explicit origin route selection.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum Route {
    /// Use direct-origin HTTP semantics with one exact physical target.
    Direct {
        /// Origin-derived or exact endpoint physical destination.
        target: DirectConnectTarget,
    },
    /// Connect through one generic parent proxy.
    GenericParent {
        /// Canonical parent URL.
        target: crate::CanonicalUrl,
        /// Exact parent transport security.
        security: TransportSecurity,
    },
    /// Connect through one ACL Proxy parent with optional trusted presentation.
    AclProxyParent {
        /// Canonical parent URL.
        target: crate::CanonicalUrl,
        /// Exact parent transport security.
        security: TransportSecurity,
    },
}

impl Route {
    /// Creates the ordinary origin-derived direct route.
    #[must_use]
    pub const fn direct_origin() -> Self {
        Self::Direct {
            target: DirectConnectTarget::Origin,
        }
    }

    /// Creates a direct route to one exact physical endpoint.
    #[must_use]
    pub const fn direct_endpoint(endpoint: NamedDirectConnectEndpoint) -> Self {
        Self::Direct {
            target: DirectConnectTarget::Endpoint(endpoint),
        }
    }

    /// Creates a direct route to one exact selected endpoint-pool member.
    #[must_use]
    pub const fn selected_pool_member(selected: SelectedDirectEndpoint) -> Self {
        Self::Direct {
            target: DirectConnectTarget::SelectedPoolMember(selected),
        }
    }

    /// Returns the direct target, or `None` for a parent route.
    #[must_use]
    pub const fn direct_target(&self) -> Option<&DirectConnectTarget> {
        match self {
            Self::Direct { target } => Some(target),
            Self::GenericParent { .. } | Self::AclProxyParent { .. } => None,
        }
    }
}

/// Bounded snapshot-branded authority for exact forwarding routes.
#[derive(Clone, Debug)]
pub struct AllowedForwardingRoutes {
    snapshot_identity: SnapshotIdentity,
    global_route: Route,
    graph: Arc<ForwardingRouteGraph>,
}

#[derive(Debug)]
struct ForwardingRouteGraph {
    endpoints: BTreeMap<DirectEndpointId, EndpointAccess>,
    endpoint_pools: Box<[EndpointPool]>,
    pool_positions: BTreeMap<EndpointPoolId, usize>,
    path_count: usize,
    has_transport_paths: bool,
}

#[derive(Debug)]
struct EndpointAccess {
    definition: DirectEndpointDefinition,
    direct: bool,
}

/// Complete authored route graph admitted by one standalone generation.
pub struct AllowedForwardingRouteSet {
    direct_endpoints: Vec<DirectEndpointDefinition>,
    endpoint_pools: Vec<EndpointPool>,
}

impl AllowedForwardingRouteSet {
    /// Creates one route graph from standalone endpoints and checked pools.
    #[must_use]
    pub const fn new(
        direct_endpoints: Vec<DirectEndpointDefinition>,
        endpoint_pools: Vec<EndpointPool>,
    ) -> Self {
        Self {
            direct_endpoints,
            endpoint_pools,
        }
    }
}

impl ForwardingRouteGraph {
    fn new(route_set: AllowedForwardingRouteSet) -> Result<Self, ContractError> {
        let AllowedForwardingRouteSet {
            direct_endpoints,
            endpoint_pools,
        } = route_set;
        if direct_endpoints.len() > MAX_DIRECT_CONNECT_ENDPOINTS
            || endpoint_pools.len() > MAX_ENDPOINT_POOLS
            || endpoint_pools
                .iter()
                .map(|pool| pool.members().len())
                .sum::<usize>()
                > MAX_ENDPOINT_POOL_MEMBER_REFERENCES
        {
            return Err(ContractError::InvalidCollection);
        }
        let mut endpoints = BTreeMap::<DirectEndpointId, EndpointAccess>::new();
        let mut path_count = 0_usize;
        let mut transport_pools = BTreeMap::new();
        let mut transport_members = 0_usize;
        let direct = direct_endpoints.iter().map(|endpoint| (endpoint, true));
        let pooled = endpoint_pools
            .iter()
            .flat_map(EndpointPool::members)
            .map(|member| (member.endpoint(), false));
        // Direct uses appear first. Reusing a definition in a pool never
        // upgrades an exclusively pooled endpoint to direct forwarding.
        for (endpoint, direct) in direct.chain(pooled) {
            let access = endpoints.entry(endpoint.id().clone());
            if let std::collections::btree_map::Entry::Occupied(existing) = &access {
                if &existing.get().definition != endpoint {
                    return Err(ContractError::InvalidCollection);
                }
                continue;
            }
            path_count = path_count
                .checked_add(endpoint.paths().len())
                .filter(|count| *count <= MAX_DIRECT_CONNECT_ENDPOINTS)
                .ok_or(ContractError::InvalidCollection)?;
            if let Some(pool) = endpoint.transport_pool() {
                match transport_pools.insert(pool.id(), pool) {
                    Some(previous) if previous != pool => {
                        return Err(ContractError::InvalidCollection);
                    }
                    Some(_) => {}
                    None => {
                        transport_members = transport_members
                            .checked_add(pool.members().len())
                            .filter(|count| *count <= MAX_TRANSPORT_MEMBERS)
                            .ok_or(ContractError::InvalidCollection)?;
                        if transport_pools.len() > MAX_TRANSPORT_POOLS {
                            return Err(ContractError::InvalidCollection);
                        }
                    }
                }
            }
            access.or_insert_with(|| EndpointAccess {
                definition: endpoint.clone(),
                direct,
            });
        }

        let mut pool_positions = BTreeMap::new();
        let mut policies = BTreeMap::new();
        for (index, pool) in endpoint_pools.iter().enumerate() {
            let policy = pool.distribution_policy();
            if pool_positions.insert(pool.id().clone(), index).is_some()
                || policies
                    .insert(policy.id(), policy)
                    .is_some_and(|previous| previous != policy)
                || policies.len() > MAX_ENDPOINT_DISTRIBUTION_POLICIES
            {
                return Err(ContractError::InvalidCollection);
            }
        }
        let has_transport_paths = !transport_pools.is_empty();
        Ok(Self {
            endpoints,
            endpoint_pools: endpoint_pools.into_boxed_slice(),
            pool_positions,
            path_count,
            has_transport_paths,
        })
    }
}

impl AllowedForwardingRoutes {
    /// Activates a global route and indexed endpoint and pool permissions.
    ///
    /// # Errors
    ///
    /// Rejects a named global route, an over-limit graph or conflicting
    /// definitions for the same endpoint, policy or transport pool identity.
    pub fn new(
        snapshot_identity: SnapshotIdentity,
        global_route: Route,
        route_set: AllowedForwardingRouteSet,
    ) -> Result<Self, ContractError> {
        if global_route
            .direct_target()
            .and_then(DirectConnectTarget::named_endpoint)
            .is_some()
        {
            return Err(ContractError::InvalidCollection);
        }
        Ok(Self {
            snapshot_identity,
            global_route,
            graph: Arc::new(ForwardingRouteGraph::new(route_set)?),
        })
    }

    /// Returns the snapshot that owns this authority.
    #[must_use]
    pub const fn snapshot_identity(&self) -> &SnapshotIdentity {
        &self.snapshot_identity
    }

    /// Returns the generation-global exact route.
    #[must_use]
    pub const fn global_route(&self) -> &Route {
        &self.global_route
    }

    /// Returns the exact checked pool graph in authored order.
    #[must_use]
    pub fn endpoint_pools(&self) -> &[EndpointPool] {
        &self.graph.endpoint_pools
    }

    /// Finds one exact checked pool and its embedded distribution-policy facts.
    #[must_use]
    pub fn endpoint_pool(&self, id: &EndpointPoolId) -> Option<&EndpointPool> {
        self.graph
            .pool_positions
            .get(id)
            .map(|&index| &self.graph.endpoint_pools[index])
    }

    /// Returns the number of distinct reachable logical endpoints.
    #[must_use]
    pub fn endpoint_count(&self) -> usize {
        self.graph.endpoints.len()
    }

    /// Counts fixed destinations and physical paths once per logical endpoint.
    #[must_use]
    pub fn path_count(&self) -> usize {
        self.graph.path_count
    }

    /// Reports whether this generation requires transport path admission.
    #[must_use]
    pub fn has_transport_paths(&self) -> bool {
        self.graph.has_transport_paths
    }

    /// Checks the exact destination of a monitor, including pool-only paths.
    /// This check does not grant ordinary direct forwarding authority.
    #[must_use]
    pub fn contains_monitor_path(&self, endpoint: &NamedDirectConnectEndpoint) -> bool {
        self.graph
            .endpoints
            .get(endpoint.id())
            .is_some_and(|access| access.definition.contains(endpoint))
    }

    /// Checks route provenance and the exact concrete path under that logical endpoint.
    #[must_use]
    pub fn contains(&self, route: &Route) -> bool {
        match route.direct_target() {
            Some(DirectConnectTarget::Endpoint(endpoint)) => self
                .graph
                .endpoints
                .get(endpoint.id())
                .is_some_and(|access| access.direct && access.definition.contains(endpoint)),
            Some(DirectConnectTarget::SelectedPoolMember(selected)) => {
                self.endpoint_pool(selected.pool_id()).is_some_and(|pool| {
                    pool.distribution_policy().id() == selected.distribution_policy_id()
                        && pool.contains_endpoint(selected.endpoint().id())
                        && self.contains_monitor_path(selected.endpoint())
                })
            }
            Some(DirectConnectTarget::Origin) | None => route == &self.global_route,
        }
    }
}

/// Positive bounded stage timeouts in milliseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::struct_field_names)]
pub struct StageTimeouts {
    connect_ms: u64,
    response_head_ms: u64,
    body_idle_ms: u64,
    upgrade_idle_ms: u64,
}

impl StageTimeouts {
    /// Creates bounded positive timeouts.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidLimit`] for zero or over-ceiling values.
    pub const fn new(
        connect_ms: u64,
        response_head_ms: u64,
        body_idle_ms: u64,
        upgrade_idle_ms: u64,
    ) -> Result<Self, ContractError> {
        if connect_ms == 0
            || response_head_ms == 0
            || body_idle_ms == 0
            || upgrade_idle_ms == 0
            || connect_ms > MAX_FORWARDING_TIMEOUT_MS
            || response_head_ms > MAX_FORWARDING_TIMEOUT_MS
            || body_idle_ms > MAX_FORWARDING_TIMEOUT_MS
            || upgrade_idle_ms > MAX_FORWARDING_TIMEOUT_MS
        {
            return Err(ContractError::InvalidLimit);
        }
        Ok(Self {
            connect_ms,
            response_head_ms,
            body_idle_ms,
            upgrade_idle_ms,
        })
    }

    /// Returns connect milliseconds.
    #[must_use]
    pub const fn connect_ms(self) -> u64 {
        self.connect_ms
    }

    /// Returns response-head milliseconds.
    #[must_use]
    pub const fn response_head_ms(self) -> u64 {
        self.response_head_ms
    }

    /// Returns body-idle milliseconds.
    #[must_use]
    pub const fn body_idle_ms(self) -> u64 {
        self.body_idle_ms
    }

    /// Returns upgrade-idle milliseconds.
    #[must_use]
    pub const fn upgrade_idle_ms(self) -> u64 {
        self.upgrade_idle_ms
    }
}

/// Checked request or response body limits.
///
/// Wire and decoded bytes are cumulative streaming ceilings up to 64 GiB.
/// Chunk and trailer bytes remain independently capped at 1 GiB because they
/// contribute to simultaneously live allocation projections.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BodyLimits {
    wire_bytes: u64,
    decoded_bytes: u64,
    expansion_numerator: u64,
    expansion_denominator: u64,
    chunk_bytes: u64,
    trailer_count: u64,
    trailer_bytes: u64,
}

impl BodyLimits {
    /// Creates positive bounded body limits.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidLimit`] for zero byte/ratio/chunk
    /// limits, over-ceiling values, or projection overflow.
    pub fn new(
        wire_bytes: u64,
        decoded_bytes: u64,
        expansion_numerator: u64,
        expansion_denominator: u64,
        chunk_bytes: u64,
        trailer_count: u64,
        trailer_bytes: u64,
    ) -> Result<Self, ContractError> {
        if wire_bytes == 0
            || decoded_bytes == 0
            || expansion_numerator == 0
            || expansion_denominator == 0
            || chunk_bytes == 0
            || wire_bytes > MAX_STREAMING_BODY_BYTES
            || decoded_bytes > MAX_STREAMING_BODY_BYTES
            || chunk_bytes > MAX_BODY_CHUNK_BYTES
            || chunk_bytes > wire_bytes.max(decoded_bytes)
            || trailer_bytes > MAX_TRAILER_BYTES
        {
            return Err(ContractError::InvalidLimit);
        }
        let value = Self {
            wire_bytes,
            decoded_bytes,
            expansion_numerator,
            expansion_denominator,
            chunk_bytes,
            trailer_count,
            trailer_bytes,
        };
        ResourceProjection::derive(value, 0)?;
        Ok(value)
    }

    /// Returns the maximum wire/encoded bytes.
    #[must_use]
    pub const fn wire_bytes(self) -> u64 {
        self.wire_bytes
    }

    /// Returns the maximum decoded bytes.
    #[must_use]
    pub const fn decoded_bytes(self) -> u64 {
        self.decoded_bytes
    }

    /// Returns the expansion numerator.
    #[must_use]
    pub const fn expansion_numerator(self) -> u64 {
        self.expansion_numerator
    }

    /// Returns the expansion denominator.
    #[must_use]
    pub const fn expansion_denominator(self) -> u64 {
        self.expansion_denominator
    }

    /// Returns the maximum chunk bytes.
    #[must_use]
    pub const fn chunk_bytes(self) -> u64 {
        self.chunk_bytes
    }

    /// Returns the maximum trailer count.
    #[must_use]
    pub const fn trailer_count(self) -> u64 {
        self.trailer_count
    }

    /// Returns the maximum aggregate trailer bytes.
    #[must_use]
    pub const fn trailer_bytes(self) -> u64 {
        self.trailer_bytes
    }
}

/// Opaque deterministically derived codec resource requirements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::struct_field_names)]
pub struct ResourceProjection {
    codec_state_bytes: u64,
    workspace_bytes: u64,
    lookahead_bytes: u64,
    input_bytes: u64,
    output_bytes: u64,
    staging_bytes: u64,
    simultaneous_peak_bytes: u64,
}

impl ResourceProjection {
    fn derive(limits: BodyLimits, extra_staging: u64) -> Result<Self, ContractError> {
        let codec_state_bytes = 64 * 1024;
        let workspace_bytes = limits.chunk_bytes;
        let lookahead_bytes = limits.wire_bytes.min(32 * 1024);
        let input_bytes = limits.wire_bytes.min(limits.chunk_bytes);
        let output_bytes = limits.decoded_bytes.min(limits.chunk_bytes);
        let trailer_metadata_bytes = limits
            .trailer_count
            .checked_mul(TRAILER_RANGE_METADATA_BYTES)
            .ok_or(ContractError::InvalidLimit)?;
        let staging_bytes = limits
            .trailer_bytes
            .checked_add(trailer_metadata_bytes)
            .and_then(|value| value.checked_add(TRAILER_ALLOCATION_OVERHEAD_BYTES))
            .and_then(|value| value.checked_add(extra_staging))
            .ok_or(ContractError::InvalidLimit)?;
        let simultaneous_peak_bytes = [
            codec_state_bytes,
            workspace_bytes,
            lookahead_bytes,
            input_bytes,
            output_bytes,
            staging_bytes,
        ]
        .into_iter()
        .try_fold(0_u64, u64::checked_add)
        .ok_or(ContractError::InvalidLimit)?;
        Ok(Self {
            codec_state_bytes,
            workspace_bytes,
            lookahead_bytes,
            input_bytes,
            output_bytes,
            staging_bytes,
            simultaneous_peak_bytes,
        })
    }

    fn derive_response(limits: BodyLimits) -> Result<Self, ContractError> {
        let mut projection = Self::derive(limits, 0)?;
        // Response trailers coexist across transport ingestion, neutral conversion,
        // and ordered downstream publication; each phase retains its owned form.
        let downstream_ordered_bytes = projection.staging_bytes;
        projection.staging_bytes = projection
            .staging_bytes
            .checked_add(limits.trailer_bytes)
            .and_then(|value| {
                limits
                    .trailer_count
                    .checked_mul(RESPONSE_TRAILER_OUTPUT_METADATA_BYTES)
                    .and_then(|metadata| value.checked_add(metadata))
            })
            .and_then(|value| value.checked_add(downstream_ordered_bytes))
            .ok_or(ContractError::InvalidLimit)?;
        projection.simultaneous_peak_bytes = [
            projection.codec_state_bytes,
            projection.workspace_bytes,
            projection.lookahead_bytes,
            projection.input_bytes,
            projection.output_bytes,
            projection.staging_bytes,
        ]
        .into_iter()
        .try_fold(0_u64, u64::checked_add)
        .ok_or(ContractError::InvalidLimit)?;
        Ok(projection)
    }

    /// Returns codec-state bytes.
    #[must_use]
    pub const fn codec_state_bytes(self) -> u64 {
        self.codec_state_bytes
    }

    /// Returns workspace bytes.
    #[must_use]
    pub const fn workspace_bytes(self) -> u64 {
        self.workspace_bytes
    }

    /// Returns lookahead bytes.
    #[must_use]
    pub const fn lookahead_bytes(self) -> u64 {
        self.lookahead_bytes
    }

    /// Returns input bytes.
    #[must_use]
    pub const fn input_bytes(self) -> u64 {
        self.input_bytes
    }

    /// Returns output bytes.
    #[must_use]
    pub const fn output_bytes(self) -> u64 {
        self.output_bytes
    }

    /// Returns staging bytes.
    #[must_use]
    pub const fn staging_bytes(self) -> u64 {
        self.staging_bytes
    }

    /// Returns the simultaneous allocation peak.
    #[must_use]
    pub const fn simultaneous_peak_bytes(self) -> u64 {
        self.simultaneous_peak_bytes
    }
}

/// Trailer handling for one body direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrailerPolicy {
    /// Reject any declared or nonempty trailer.
    Deny,
    /// Preserve checked bounded trailers.
    Allow,
}

/// Checked request-body forwarding intent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestBodyPolicy {
    representation: crate::BodyRepresentation,
    limits: BodyLimits,
    trailer_policy: TrailerPolicy,
    projection: ResourceProjection,
}

impl RequestBodyPolicy {
    /// Creates a request-body policy and derives its resource projection.
    ///
    /// Admitted trailers are preserved across canonical-identity
    /// normalization and replacement (the runtime reframes an HTTP/1.1 entity
    /// as chunked and keeps HTTP/2 stream framing), so both representations
    /// accept a trailer-preserving policy.
    ///
    /// # Errors
    ///
    /// Trailer preservation requires positive trailer count and byte limits.
    pub fn new(
        representation: crate::BodyRepresentation,
        limits: BodyLimits,
        trailer_policy: TrailerPolicy,
    ) -> Result<Self, ContractError> {
        if trailer_policy == TrailerPolicy::Allow
            && (limits.trailer_count() == 0 || limits.trailer_bytes() == 0)
        {
            return Err(ContractError::InvalidLimit);
        }
        Ok(Self {
            representation,
            limits,
            trailer_policy,
            projection: ResourceProjection::derive(limits, 0)?,
        })
    }

    /// Returns the body representation.
    #[must_use]
    pub const fn representation(self) -> crate::BodyRepresentation {
        self.representation
    }

    /// Returns checked limits.
    #[must_use]
    pub const fn limits(self) -> BodyLimits {
        self.limits
    }

    /// Returns trailer handling.
    #[must_use]
    pub const fn trailer_policy(self) -> TrailerPolicy {
        self.trailer_policy
    }

    /// Returns the derived projection.
    #[must_use]
    pub const fn projection(self) -> ResourceProjection {
        self.projection
    }

    /// Independently recomputes and verifies the derived projection.
    #[must_use]
    pub fn projection_is_valid(self) -> bool {
        ResourceProjection::derive(self.limits, 0).is_ok_and(|value| value == self.projection)
    }
}

/// Redirect handling for credential-safe responses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RedirectPolicy {
    /// Return redirects to the calling product/provider.
    ReturnToCaller,
}

/// Checked bounded response intent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResponsePolicy {
    limits: BodyLimits,
    idle_ms: u64,
    redirect_policy: RedirectPolicy,
    projection: ResourceProjection,
}

impl ResponsePolicy {
    /// Creates a response policy and derives its projection.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidLimit`] for a zero/over-ceiling idle bound.
    pub fn new(
        limits: BodyLimits,
        idle_ms: u64,
        redirect_policy: RedirectPolicy,
    ) -> Result<Self, ContractError> {
        if idle_ms == 0 || idle_ms > MAX_FORWARDING_TIMEOUT_MS {
            return Err(ContractError::InvalidLimit);
        }
        let policy = Self {
            limits,
            idle_ms,
            redirect_policy,
            projection: ResourceProjection::derive_response(limits)?,
        };
        policy.h2_response_header_list_bytes()?;
        Ok(policy)
    }

    /// Returns body limits.
    #[must_use]
    pub const fn limits(self) -> BodyLimits {
        self.limits
    }

    /// Returns the response idle limit in milliseconds.
    #[must_use]
    pub const fn idle_ms(self) -> u64 {
        self.idle_ms
    }

    /// Returns redirect handling.
    #[must_use]
    pub const fn redirect_policy(self) -> RedirectPolicy {
        self.redirect_policy
    }

    /// Returns the derived projection.
    #[must_use]
    pub const fn projection(self) -> ResourceProjection {
        self.projection
    }

    /// Returns the response-trailer allocation authority passed to transport ingestion.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidLimit`] if the allocation projection overflows.
    pub fn trailer_ingestion_bytes(self) -> Result<u64, ContractError> {
        self.limits
            .trailer_count
            .checked_mul(TRAILER_RANGE_METADATA_BYTES)
            .and_then(|metadata| self.limits.trailer_bytes.checked_add(metadata))
            .and_then(|value| value.checked_add(TRAILER_ALLOCATION_OVERHEAD_BYTES))
            .ok_or(ContractError::InvalidLimit)
    }

    /// Returns the HTTP/2 response header-block authority passed to HPACK ingestion.
    ///
    /// HTTP/2 applies one connection setting to both the initial response head and
    /// trailers. This therefore preserves the fixed ordinary response-head contract
    /// while bounding a trailer block by its RFC field overhead plus authored logical
    /// bytes. Exact trailer count and logical-byte limits remain semantic checks after
    /// decode and before neutral retention.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidLimit`] if the bound overflows HTTP/2's `u32`
    /// setting or its strict decoder boundary.
    pub fn h2_response_header_list_bytes(self) -> Result<u32, ContractError> {
        let ordinary = H2_RESPONSE_HEADER_FIELDS
            .checked_mul(H2_FIELD_OVERHEAD_BYTES)
            .and_then(|metadata| H2_RESPONSE_HEADER_LOGICAL_BYTES.checked_add(metadata))
            .and_then(|value| value.checked_add(H2_STATUS_FIELD_BYTES))
            .ok_or(ContractError::InvalidLimit)?;
        let trailers = self
            .limits
            .trailer_count
            .checked_mul(H2_FIELD_OVERHEAD_BYTES)
            .and_then(|metadata| self.limits.trailer_bytes.checked_add(metadata))
            .ok_or(ContractError::InvalidLimit)?;
        // h2 0.3 retains fields while the calculated list size is strictly less
        // than this setting, so add one to make the authored boundary inclusive.
        u32::try_from(
            ordinary
                .max(trailers)
                .checked_add(1)
                .ok_or(ContractError::InvalidLimit)?,
        )
        .map_err(|_| ContractError::InvalidLimit)
    }

    /// Independently recomputes and verifies the derived projection.
    #[must_use]
    pub fn projection_is_valid(self) -> bool {
        ResourceProjection::derive_response(self.limits).is_ok_and(|value| value == self.projection)
    }
}

/// Snapshot-owned capture intent and bounded resource projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureIntent {
    reference: CaptureRef,
    limits: BodyLimits,
    projection: ResourceProjection,
}

impl CaptureIntent {
    /// Creates capture intent using checked capture limits.
    ///
    /// # Errors
    ///
    /// Returns a sanitized failure when capture would retain more than the
    /// shared retained-body ceiling or when its projection overflows.
    pub fn new(reference: CaptureRef, limits: BodyLimits) -> Result<Self, ContractError> {
        if limits.wire_bytes() > MAX_RETAINED_BODY_BYTES
            || limits.decoded_bytes() > MAX_RETAINED_BODY_BYTES
        {
            return Err(ContractError::InvalidLimit);
        }
        Ok(Self {
            reference,
            limits,
            projection: ResourceProjection::derive(limits, limits.decoded_bytes())?,
        })
    }

    /// Returns the snapshot-owned capture reference.
    #[must_use]
    pub const fn reference(&self) -> &CaptureRef {
        &self.reference
    }

    /// Returns the complete capture projection.
    #[must_use]
    pub const fn projection(&self) -> ResourceProjection {
        self.projection
    }

    /// Independently recomputes and verifies the derived capture projection.
    #[must_use]
    pub fn projection_is_valid(&self) -> bool {
        ResourceProjection::derive(self.limits, self.limits.decoded_bytes())
            .is_ok_and(|value| value == self.projection)
    }
}

/// Explicit upgrade forwarding intent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpgradePolicy {
    /// Deny protocol switching.
    Deny,
    /// Permit a checked WebSocket upgrade.
    WebSocket,
    /// Permit the exact checked opaque protocol.
    Opaque(UpgradeProtocol),
}

/// Read-only shape of a checked late credential mutation.
#[derive(Clone, Eq, PartialEq)]
pub enum CredentialMutationKind {
    /// Replace `Authorization` with a bearer credential.
    Bearer(CredentialRef),
    /// Replace `Authorization` with basic username plus referenced password.
    Basic {
        /// Non-secret literal username.
        username: String,
        /// Opaque password reference.
        password: CredentialRef,
    },
    /// Replace a constrained custom field with referenced material.
    CustomHeader {
        /// Checked non-forbidden destination.
        name: HeaderName,
        /// Opaque credential reference.
        credential: CredentialRef,
    },
}

/// Minimum origin-hop protection required to publish a managed credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialTransportRequirement {
    /// Publish only over a TLS origin hop.
    TlsRequired,
    /// Publish only over TLS with certificate and hostname verification enabled.
    TlsVerified,
    /// Permit publication over either cleartext or TLS origin transport.
    CleartextAllowed,
}

impl CredentialTransportRequirement {
    /// Reports whether the actual origin-hop security satisfies this requirement.
    #[must_use]
    pub const fn allows(self, security: &TransportSecurity) -> bool {
        match self {
            Self::TlsRequired => matches!(security, TransportSecurity::Tls(_)),
            Self::TlsVerified => matches!(
                security,
                TransportSecurity::Tls(intent) if !matches!(intent.trust(), TlsTrust::Insecure)
            ),
            Self::CleartextAllowed => true,
        }
    }
}

/// One checked late credential mutation containing no secret material.
#[derive(Clone, Eq, PartialEq)]
pub struct CredentialMutation {
    kind: CredentialMutationKind,
    transport_requirement: CredentialTransportRequirement,
}

impl CredentialMutation {
    /// Creates a bearer credential mutation.
    #[must_use]
    pub const fn bearer(
        reference: CredentialRef,
        transport_requirement: CredentialTransportRequirement,
    ) -> Self {
        Self {
            kind: CredentialMutationKind::Bearer(reference),
            transport_requirement,
        }
    }

    /// Creates a basic credential mutation.
    ///
    /// # Errors
    ///
    /// Rejects empty, oversized, control-containing, or colon-containing usernames.
    pub fn basic(
        username: impl Into<String>,
        password: CredentialRef,
        transport_requirement: CredentialTransportRequirement,
    ) -> Result<Self, ContractError> {
        let username = username.into();
        if username.is_empty()
            || username.len() > 4 * 1024
            || !username.is_ascii()
            || username
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b':')
        {
            return Err(ContractError::InvalidIdentifier);
        }
        Ok(Self {
            kind: CredentialMutationKind::Basic { username, password },
            transport_requirement,
        })
    }

    /// Creates a constrained custom-header credential mutation.
    ///
    /// # Errors
    ///
    /// Rejects centrally forbidden or credential-reserved destinations.
    pub fn custom_header(
        name: HeaderName,
        credential: CredentialRef,
        transport_requirement: CredentialTransportRequirement,
    ) -> Result<Self, ContractError> {
        if ordinary_forbidden_header(name.as_str()) {
            return Err(ContractError::InvalidContract);
        }
        Ok(Self {
            kind: CredentialMutationKind::CustomHeader { name, credential },
            transport_requirement,
        })
    }

    /// Returns the checked typed mutation shape.
    #[must_use]
    pub const fn kind(&self) -> &CredentialMutationKind {
        &self.kind
    }

    /// Returns the minimum origin transport required for publication.
    #[must_use]
    pub const fn transport_requirement(&self) -> CredentialTransportRequirement {
        self.transport_requirement
    }

    /// Consumes the mutation into its checked typed shape.
    #[must_use]
    pub fn into_kind(self) -> CredentialMutationKind {
        self.kind
    }

    /// Clones the checked mutation with exact retained string capacities.
    #[must_use]
    pub fn compact_clone(&self) -> Self {
        match &self.kind {
            CredentialMutationKind::Bearer(reference) => {
                Self::bearer(reference.compact_clone(), self.transport_requirement)
            }
            CredentialMutationKind::Basic { username, password } => Self {
                kind: CredentialMutationKind::Basic {
                    username: String::from(username.as_str()),
                    password: password.compact_clone(),
                },
                transport_requirement: self.transport_requirement,
            },
            CredentialMutationKind::CustomHeader { name, credential } => Self {
                kind: CredentialMutationKind::CustomHeader {
                    name: name.compact_clone(),
                    credential: credential.compact_clone(),
                },
                transport_requirement: self.transport_requirement,
            },
        }
    }

    /// Returns the opaque credential reference.
    #[must_use]
    pub const fn credential(&self) -> &CredentialRef {
        match &self.kind {
            CredentialMutationKind::Bearer(reference) => reference,
            CredentialMutationKind::Basic { password, .. } => password,
            CredentialMutationKind::CustomHeader { credential, .. } => credential,
        }
    }

    fn destination(&self) -> &str {
        match &self.kind {
            CredentialMutationKind::Bearer(_) | CredentialMutationKind::Basic { .. } => {
                "authorization"
            }
            CredentialMutationKind::CustomHeader { name, .. } => name.as_str(),
        }
    }
}

impl fmt::Debug for CredentialMutation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = formatter.debug_struct("CredentialMutation");
        debug.field("transport_requirement", &self.transport_requirement);
        match &self.kind {
            CredentialMutationKind::Bearer(reference) => {
                debug.field("kind", &"Bearer").field("reference", reference)
            }
            CredentialMutationKind::Basic { username, password } => debug
                .field("kind", &"Basic")
                .field("username_byte_length", &username.len())
                .field("password", password),
            CredentialMutationKind::CustomHeader { name, credential } => debug
                .field("kind", &"CustomHeader")
                .field("name", name)
                .field("credential", credential),
        }
        .finish_non_exhaustive()
    }
}

/// Checked inputs consumed to construct immutable forwarding intent.
pub struct ForwardingPlanInput {
    /// Exact local snapshot identity.
    pub snapshot_identity: SnapshotIdentity,
    /// Exact request binding.
    pub request_binding: RequestBinding,
    /// Canonical origin target.
    pub origin: crate::CanonicalUrl,
    /// Exact selected outbound origin protocol.
    pub origin_protocol: HttpProtocol,
    /// Explicit direct or parent route.
    pub route: Route,
    /// Exact origin transport security.
    pub origin_security: TransportSecurity,
    /// Optional snapshot-bound managed network policy.
    pub managed_network_policy: Option<ManagedNetworkPolicyRef>,
    /// Bounded stage timeouts.
    pub timeouts: StageTimeouts,
    /// Request body policy.
    pub request_body: RequestBodyPolicy,
    /// Response policy.
    pub response: ResponsePolicy,
    /// Ordered request mutation scopes.
    pub request_mutation_batches: Vec<HeaderMutationBatch>,
    /// Ordered response mutation scopes.
    pub response_mutation_batches: Vec<HeaderMutationBatch>,
    /// Optional redaction capability.
    pub redaction: Option<RedactionRef>,
    /// Optional capture intent.
    pub capture: Option<CaptureIntent>,
    /// Explicit upgrade policy.
    pub upgrade: UpgradePolicy,
    /// Decision/audit provenance.
    pub provenance: DecisionProvenance,
    /// Ordered late credential mutations.
    pub credential_mutations: Vec<CredentialMutation>,
}

/// Immutable, non-serializable forwarding intent.
#[derive(Clone)]
pub struct ForwardingPlan {
    snapshot_identity: SnapshotIdentity,
    request_binding: RequestBinding,
    origin: crate::CanonicalUrl,
    origin_protocol: HttpProtocol,
    route: Route,
    origin_security: TransportSecurity,
    managed_network_policy: Option<ManagedNetworkPolicyRef>,
    timeouts: StageTimeouts,
    request_body: RequestBodyPolicy,
    response: ResponsePolicy,
    request_mutation_batches: Vec<HeaderMutationBatch>,
    response_mutation_batches: Vec<HeaderMutationBatch>,
    redaction: Option<RedactionRef>,
    capture: Option<CaptureIntent>,
    upgrade: UpgradePolicy,
    provenance: DecisionProvenance,
    credential_mutations: Vec<CredentialMutation>,
    binding: PlanBinding,
}

impl ForwardingPlan {
    /// Validates complete forwarding intent and computes its binding.
    ///
    /// # Errors
    ///
    /// Rejects foreign references, logical target/TLS mismatch, named endpoint
    /// transport/security mismatch, an unmet credential transport requirement,
    /// unsupported body/upgrade combinations, oversized collections, duplicate
    /// credential references or destinations, and canonical binding overflow.
    pub fn new(input: ForwardingPlanInput) -> Result<Self, ContractError> {
        if input.request_mutation_batches.len() > MAX_HEADER_MUTATION_BATCHES
            || input.response_mutation_batches.len() > MAX_HEADER_MUTATION_BATCHES
            || input.credential_mutations.len() > MAX_CREDENTIAL_MUTATIONS
        {
            return Err(ContractError::InvalidCollection);
        }
        validate_plan_transport_and_references(&input)?;
        let mut credentials = BTreeSet::new();
        let mut destinations = BTreeSet::new();
        for mutation in &input.credential_mutations {
            if !mutation
                .transport_requirement()
                .allows(&input.origin_security)
            {
                return Err(ContractError::InvalidContract);
            }
            validate_ref_identity(
                &input.snapshot_identity,
                Some(mutation.credential().identity()),
            )?;
            if !credentials.insert((
                mutation.credential().id().as_str(),
                mutation.credential().version(),
            )) {
                return Err(ContractError::InvalidContract);
            }
            if !destinations.insert(mutation.destination()) {
                return Err(ContractError::InvalidContract);
            }
        }
        if input
            .request_mutation_batches
            .iter()
            .flat_map(HeaderMutationBatch::mutations)
            .any(|mutation| destinations.contains(mutation.name().as_str()))
        {
            return Err(ContractError::InvalidContract);
        }
        let binding = compute_plan_binding(&input).map_err(|error| match error {
            BindingError::LengthOverflow | BindingError::ResourceLimit => {
                ContractError::InvalidLimit
            }
            BindingError::InvalidInput
            | BindingError::InvalidDigest
            | BindingError::InvalidManagedWire => ContractError::InvalidContract,
        })?;
        Ok(Self {
            snapshot_identity: input.snapshot_identity,
            request_binding: input.request_binding,
            origin: input.origin,
            origin_protocol: input.origin_protocol,
            route: input.route,
            origin_security: input.origin_security,
            managed_network_policy: input.managed_network_policy,
            timeouts: input.timeouts,
            request_body: input.request_body,
            response: input.response,
            request_mutation_batches: input.request_mutation_batches,
            response_mutation_batches: input.response_mutation_batches,
            redaction: input.redaction,
            capture: input.capture,
            upgrade: input.upgrade,
            provenance: input.provenance,
            credential_mutations: input.credential_mutations,
            binding,
        })
    }

    /// Returns the exact snapshot identity.
    #[must_use]
    pub const fn snapshot_identity(&self) -> &SnapshotIdentity {
        &self.snapshot_identity
    }

    /// Returns the exact request binding.
    #[must_use]
    pub const fn request_binding(&self) -> RequestBinding {
        self.request_binding
    }

    /// Returns the complete plan binding.
    #[must_use]
    pub const fn binding(&self) -> PlanBinding {
        self.binding
    }

    /// Returns the complete domain-prefixed version-7 canonical byte string.
    ///
    /// # Errors
    ///
    /// Returns a length error if a platform-created value cannot be represented
    /// by the canonical `u32` length grammar.
    pub fn canonical_binding_bytes(&self) -> Result<Vec<u8>, BindingError> {
        let input = ForwardingPlanInput {
            snapshot_identity: self.snapshot_identity.clone(),
            request_binding: self.request_binding,
            origin: self.origin.clone(),
            origin_protocol: self.origin_protocol,
            route: self.route.clone(),
            origin_security: self.origin_security.clone(),
            managed_network_policy: self.managed_network_policy.clone(),
            timeouts: self.timeouts,
            request_body: self.request_body,
            response: self.response,
            request_mutation_batches: self.request_mutation_batches.clone(),
            response_mutation_batches: self.response_mutation_batches.clone(),
            redaction: self.redaction.clone(),
            capture: self.capture.clone(),
            upgrade: self.upgrade.clone(),
            provenance: self.provenance.clone(),
            credential_mutations: self.credential_mutations.clone(),
        };
        encode_plan_binding(&input)
    }

    /// Returns the canonical origin.
    #[must_use]
    pub const fn origin(&self) -> &crate::CanonicalUrl {
        &self.origin
    }

    /// Returns the exact selected outbound origin protocol.
    #[must_use]
    pub const fn origin_protocol(&self) -> HttpProtocol {
        self.origin_protocol
    }

    /// Returns the explicit route.
    #[must_use]
    pub const fn route(&self) -> &Route {
        &self.route
    }

    /// Returns exact origin transport security.
    #[must_use]
    pub const fn origin_security(&self) -> &TransportSecurity {
        &self.origin_security
    }

    /// Returns the snapshot-bound managed network policy, when present.
    #[must_use]
    pub const fn managed_network_policy(&self) -> Option<&ManagedNetworkPolicyRef> {
        self.managed_network_policy.as_ref()
    }

    /// Returns stage timeouts.
    #[must_use]
    pub const fn timeouts(&self) -> StageTimeouts {
        self.timeouts
    }

    /// Returns request body policy.
    #[must_use]
    pub const fn request_body(&self) -> RequestBodyPolicy {
        self.request_body
    }

    /// Returns response policy.
    #[must_use]
    pub const fn response(&self) -> ResponsePolicy {
        self.response
    }

    /// Returns ordered request mutation scopes.
    #[must_use]
    pub fn request_mutation_batches(&self) -> &[HeaderMutationBatch] {
        &self.request_mutation_batches
    }

    /// Returns ordered response mutation scopes.
    #[must_use]
    pub fn response_mutation_batches(&self) -> &[HeaderMutationBatch] {
        &self.response_mutation_batches
    }

    /// Returns optional redaction intent.
    #[must_use]
    pub const fn redaction(&self) -> Option<&RedactionRef> {
        self.redaction.as_ref()
    }

    /// Returns optional capture intent.
    #[must_use]
    pub const fn capture(&self) -> Option<&CaptureIntent> {
        self.capture.as_ref()
    }

    /// Returns upgrade intent.
    #[must_use]
    pub const fn upgrade(&self) -> &UpgradePolicy {
        &self.upgrade
    }

    /// Returns provenance.
    #[must_use]
    pub const fn provenance(&self) -> &DecisionProvenance {
        &self.provenance
    }

    /// Returns credential mutations in late-application order.
    #[must_use]
    pub fn credential_mutations(&self) -> &[CredentialMutation] {
        &self.credential_mutations
    }
}

impl fmt::Debug for ForwardingPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ForwardingPlan")
            .field("origin", &self.origin)
            .field("route", &self.route)
            .field("timeouts", &self.timeouts)
            .field(
                "request_mutation_batch_count",
                &self.request_mutation_batches.len(),
            )
            .field(
                "response_mutation_batch_count",
                &self.response_mutation_batches.len(),
            )
            .field(
                "credential_mutation_count",
                &self.credential_mutations.len(),
            )
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

/// Terminal standalone decision intent.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum StandaloneDecision {
    /// Deny locally without a forwarding fallback.
    Deny {
        /// Sanitized terminal reason.
        reason: DecisionReason,
        /// Decision provenance.
        provenance: DecisionProvenance,
    },
    /// Locally validated forwarding intent.
    Forward(ForwardingPlan),
}

fn validate_origin_security(
    target: &crate::CanonicalUrl,
    security: &TransportSecurity,
) -> Result<(), ContractError> {
    validate_target_security(target, security)?;
    if let TransportSecurity::Tls(tls) = security
        && tls.authenticated_name() != target.authority().host()
    {
        return Err(ContractError::InvalidContract);
    }
    Ok(())
}

fn validate_plan_transport_and_references(
    input: &ForwardingPlanInput,
) -> Result<(), ContractError> {
    // An upgrade handshake may stream its untouched request body to
    // completion, but cannot normalize it or preserve request trailers.
    if !matches!(&input.upgrade, UpgradePolicy::Deny)
        && (input.request_body.representation() == crate::BodyRepresentation::CanonicalIdentity
            || input.request_body.trailer_policy() == TrailerPolicy::Allow
            || input.origin_protocol != HttpProtocol::Http1)
    {
        return Err(ContractError::InvalidContract);
    }
    match &input.route {
        Route::Direct {
            target:
                target @ (DirectConnectTarget::Endpoint(_) | DirectConnectTarget::SelectedPoolMember(_)),
        } => {
            let endpoint = target
                .named_endpoint()
                .expect("matched direct endpoint target");
            if !endpoint
                .transport()
                .matches_security(&input.origin_security)
            {
                return Err(ContractError::InvalidContract);
            }
            if let TransportSecurity::Tls(tls) = &input.origin_security
                && tls.authenticated_name() != endpoint.effective_authority_host(&input.origin)
            {
                return Err(ContractError::InvalidContract);
            }
        }
        Route::Direct {
            target: DirectConnectTarget::Origin,
        }
        | Route::GenericParent { .. }
        | Route::AclProxyParent { .. } => {
            validate_origin_security(&input.origin, &input.origin_security)?;
        }
    }
    if let Route::GenericParent { target, security } | Route::AclProxyParent { target, security } =
        &input.route
    {
        validate_target_security(target, security)?;
        if target.path() != "/" || target.query().is_some() {
            return Err(ContractError::InvalidContract);
        }
    }
    validate_ref_identity(
        &input.snapshot_identity,
        input.redaction.as_ref().map(RedactionRef::identity),
    )?;
    validate_ref_identity(
        &input.snapshot_identity,
        input
            .capture
            .as_ref()
            .map(|capture| capture.reference().identity()),
    )?;
    if let Some(reference) = tls_roots_ref(&input.origin_security) {
        validate_ref_identity(&input.snapshot_identity, Some(reference.identity()))?;
    }
    if let Route::GenericParent { security, .. } | Route::AclProxyParent { security, .. } =
        &input.route
        && let Some(reference) = tls_roots_ref(security)
    {
        validate_ref_identity(&input.snapshot_identity, Some(reference.identity()))?;
    }
    validate_ref_identity(
        &input.snapshot_identity,
        input
            .managed_network_policy
            .as_ref()
            .map(ManagedNetworkPolicyRef::identity),
    )
}

fn validate_target_security(
    target: &crate::CanonicalUrl,
    security: &TransportSecurity,
) -> Result<(), ContractError> {
    let valid = match target.scheme() {
        crate::HttpScheme::Http => matches!(security, TransportSecurity::Cleartext),
        crate::HttpScheme::Https => matches!(security, TransportSecurity::Tls(_)),
    };
    valid.then_some(()).ok_or(ContractError::InvalidContract)
}

fn tls_roots_ref(security: &TransportSecurity) -> Option<&TlsRootsRef> {
    let TransportSecurity::Tls(tls) = security else {
        return None;
    };
    match tls.trust() {
        TlsTrust::CustomRoots(reference) | TlsTrust::SystemAndCustomRoots(reference) => {
            Some(reference)
        }
        TlsTrust::SystemRoots | TlsTrust::Insecure => None,
    }
}

fn validate_ref_identity(
    expected: &SnapshotIdentity,
    actual: Option<&SnapshotIdentity>,
) -> Result<(), ContractError> {
    if actual.is_some_and(|actual| !expected.same_snapshot(actual)) {
        Err(ContractError::ForeignSnapshot)
    } else {
        Ok(())
    }
}

fn compute_plan_binding(input: &ForwardingPlanInput) -> Result<PlanBinding, BindingError> {
    Ok(PlanBinding::from_bytes(
        sha2::Sha256::digest(encode_plan_binding(input)?).into(),
    ))
}

fn encode_plan_binding(input: &ForwardingPlanInput) -> Result<Vec<u8>, BindingError> {
    encode_plan(input)?.into_bytes()
}

const PLAN_BINDING_DOMAIN: &[u8] = b"access-runtime/plan-binding/v7\0";

fn encode_plan(input: &ForwardingPlanInput) -> Result<CanonicalEncoder, BindingError> {
    let mut encoder = CanonicalEncoder::new(PLAN_BINDING_DOMAIN);
    encoder.u16(BINDING_VERSION);
    encoder.fixed(input.request_binding.as_bytes());
    encoder.url(&input.origin)?;
    encoder.http_protocol(input.origin_protocol);
    encoder.route(&input.route)?;
    encoder.transport_security(&input.origin_security)?;
    if let Some(reference) = &input.managed_network_policy {
        encoder.u8(1);
        encoder.opaque_ref(reference.id(), reference.version())?;
        encoder.fixed(reference.binding().as_bytes());
    } else {
        encoder.u8(0);
    }
    encoder.u64(input.timeouts.connect_ms());
    encoder.u64(input.timeouts.response_head_ms());
    encoder.u64(input.timeouts.body_idle_ms());
    encoder.u64(input.timeouts.upgrade_idle_ms());
    encode_request_body(&mut encoder, input.request_body);
    encode_response(&mut encoder, input.response);
    encode_mutation_batches(&mut encoder, &input.request_mutation_batches)?;
    encode_mutation_batches(&mut encoder, &input.response_mutation_batches)?;
    encode_optional_reference(&mut encoder, input.redaction.as_ref())?;
    if let Some(capture) = &input.capture {
        encoder.u8(1);
        encoder.opaque_ref(capture.reference().id(), capture.reference().version())?;
        encode_projection(&mut encoder, capture.projection());
    } else {
        encoder.u8(0);
    }
    match &input.upgrade {
        UpgradePolicy::Deny => encoder.u8(0),
        UpgradePolicy::WebSocket => encoder.u8(1),
        UpgradePolicy::Opaque(protocol) => {
            encoder.u8(2);
            encoder.upgrade_protocol(protocol)?;
        }
    }
    encode_provenance(&mut encoder, &input.provenance)?;
    encoder.count(input.credential_mutations.len())?;
    for mutation in &input.credential_mutations {
        encoder.u8(match mutation.transport_requirement() {
            CredentialTransportRequirement::TlsRequired => 0,
            CredentialTransportRequirement::CleartextAllowed => 1,
            CredentialTransportRequirement::TlsVerified => 2,
        });
        match mutation.kind() {
            CredentialMutationKind::Bearer(reference) => {
                encoder.u8(0);
                encoder.opaque_ref(reference.id(), reference.version())?;
            }
            CredentialMutationKind::Basic { username, password } => {
                encoder.u8(1);
                encoder.bytes(username.as_bytes())?;
                encoder.opaque_ref(password.id(), password.version())?;
            }
            CredentialMutationKind::CustomHeader { name, credential } => {
                encoder.u8(2);
                encoder.bytes(name.as_str().as_bytes())?;
                encoder.opaque_ref(credential.id(), credential.version())?;
            }
        }
    }
    Ok(encoder)
}

#[cfg(test)]
fn encode_plan_binding_with_reallocations(
    input: &ForwardingPlanInput,
) -> Result<(Vec<u8>, usize), BindingError> {
    encode_plan(input)?.into_bytes_with_reallocations()
}

fn encode_request_body(encoder: &mut CanonicalEncoder, value: RequestBodyPolicy) {
    encoder.u8(body_representation_tag(value.representation()));
    encode_limits(encoder, value.limits());
    encoder.u8(match value.trailer_policy() {
        TrailerPolicy::Deny => 0,
        TrailerPolicy::Allow => 1,
    });
    encode_projection(encoder, value.projection());
}

fn encode_response(encoder: &mut CanonicalEncoder, value: ResponsePolicy) {
    encode_limits(encoder, value.limits());
    encoder.u64(value.idle_ms());
    encoder.u8(match value.redirect_policy() {
        RedirectPolicy::ReturnToCaller => 0,
    });
    encode_projection(encoder, value.projection());
}

fn encode_limits(encoder: &mut CanonicalEncoder, value: BodyLimits) {
    encoder.u64(value.wire_bytes());
    encoder.u64(value.decoded_bytes());
    encoder.u64(value.expansion_numerator());
    encoder.u64(value.expansion_denominator());
    encoder.u64(value.chunk_bytes());
    encoder.u64(value.trailer_count());
    encoder.u64(value.trailer_bytes());
}

fn encode_projection(encoder: &mut CanonicalEncoder, value: ResourceProjection) {
    encoder.u64(value.codec_state_bytes());
    encoder.u64(value.workspace_bytes());
    encoder.u64(value.lookahead_bytes());
    encoder.u64(value.input_bytes());
    encoder.u64(value.output_bytes());
    encoder.u64(value.staging_bytes());
    encoder.u64(value.simultaneous_peak_bytes());
}

fn encode_mutations(
    encoder: &mut CanonicalEncoder,
    values: &[HeaderMutation],
) -> Result<(), BindingError> {
    encoder.count(values.len())?;
    for value in values {
        encoder.u8(match value.operation() {
            crate::HeaderMutationOperation::Set => 0,
            crate::HeaderMutationOperation::Append => 1,
            crate::HeaderMutationOperation::Remove => 2,
            crate::HeaderMutationOperation::Replace => 3,
        });
        encoder.u8(match value.condition() {
            crate::HeaderMutationCondition::Always => 0,
            crate::HeaderMutationCondition::IfPresent => 1,
            crate::HeaderMutationCondition::IfAbsent => 2,
        });
        encoder.bytes(value.name().as_str().as_bytes())?;
        encoder.count(value.values().len())?;
        for literal in value.values() {
            encoder.bytes(literal.as_bytes())?;
        }
        encoder.optional_bytes(value.search())?;
        encoder.optional_bytes(value.replacement())?;
    }
    Ok(())
}

fn encode_mutation_batches(
    encoder: &mut CanonicalEncoder,
    batches: &[HeaderMutationBatch],
) -> Result<(), BindingError> {
    encoder.count(batches.len())?;
    for batch in batches {
        encode_mutations(encoder, batch.mutations())?;
    }
    Ok(())
}

fn encode_optional_reference(
    encoder: &mut CanonicalEncoder,
    value: Option<&RedactionRef>,
) -> Result<(), BindingError> {
    if let Some(value) = value {
        encoder.u8(1);
        encoder.opaque_ref(value.id(), value.version())?;
    } else {
        encoder.u8(0);
    }
    Ok(())
}

fn encode_provenance(
    encoder: &mut CanonicalEncoder,
    value: &DecisionProvenance,
) -> Result<(), BindingError> {
    encoder.u64(value.generation().get());
    match value.effective_policy() {
        crate::EffectivePolicy::Default => encoder.u8(0),
        crate::EffectivePolicy::Rule { id, ordinal } => {
            encoder.u8(1);
            encoder.bytes(id.as_str().as_bytes())?;
            encoder.u32(*ordinal);
        }
    }
    encoder.u8(match value.reason().category() {
        crate::DecisionReasonCategory::Policy => 0,
        crate::DecisionReasonCategory::Provider => 1,
        crate::DecisionReasonCategory::ProviderFailure => 2,
        crate::DecisionReasonCategory::Loop => 3,
        crate::DecisionReasonCategory::InvalidPlan => 4,
        crate::DecisionReasonCategory::Expired => 5,
        crate::DecisionReasonCategory::Audit => 6,
        crate::DecisionReasonCategory::Transport => 7,
    });
    encoder.u16(value.reason().code());
    encoder.optional_bytes(value.trace_id().map(|id| id.as_str().as_bytes()))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::num::NonZeroU16;

    use super::*;
    use crate::{
        BodyFraming, BodyMetadata, BodyObservation, CanonicalAuthority, CanonicalHost,
        DecisionReasonCategory, HeaderField, HeaderValue, HttpMethod, HttpScheme, HttpVersion,
        IngressMode, InterceptedRequestFacts, ManagedNetworkPolicyBinding, PolicyGeneration,
        RequestBindingInput, StableId,
    };

    #[test]
    fn forwarding_timeouts_accept_24_hours_and_reject_larger_values() {
        assert!(
            StageTimeouts::new(
                MAX_FORWARDING_TIMEOUT_MS,
                MAX_FORWARDING_TIMEOUT_MS,
                MAX_FORWARDING_TIMEOUT_MS,
                MAX_FORWARDING_TIMEOUT_MS,
            )
            .is_ok()
        );
        assert_eq!(
            StageTimeouts::new(
                MAX_FORWARDING_TIMEOUT_MS + 1,
                MAX_FORWARDING_TIMEOUT_MS,
                MAX_FORWARDING_TIMEOUT_MS,
                MAX_FORWARDING_TIMEOUT_MS,
            ),
            Err(ContractError::InvalidLimit)
        );

        let limits = BodyLimits::new(1, 1, 1, 1, 1, 0, 0).unwrap();
        assert!(
            ResponsePolicy::new(
                limits,
                MAX_FORWARDING_TIMEOUT_MS,
                RedirectPolicy::ReturnToCaller,
            )
            .is_ok()
        );
        assert_eq!(
            ResponsePolicy::new(
                limits,
                MAX_FORWARDING_TIMEOUT_MS + 1,
                RedirectPolicy::ReturnToCaller,
            ),
            Err(ContractError::InvalidLimit)
        );
    }

    fn example_url() -> crate::CanonicalUrl {
        crate::CanonicalUrl::new(
            HttpScheme::Https,
            CanonicalAuthority::new(
                HttpScheme::Https,
                CanonicalHost::new("example.test").unwrap(),
                443,
            )
            .unwrap(),
            "/",
            None,
        )
        .unwrap()
    }

    fn request_binding() -> RequestBinding {
        let facts = InterceptedRequestFacts::new(
            IngressMode::ExplicitHttp,
            HttpVersion::Http11,
            HttpMethod::new("GET").unwrap(),
            example_url(),
            vec![HeaderField::new(
                HeaderName::new("x-test").unwrap(),
                HeaderValue::new(b"value".to_vec()).unwrap(),
            )],
            BodyMetadata::new(BodyFraming::None),
            None,
        )
        .unwrap();
        let identity_binding =
            access_identity::identity_binding(&access_identity::IdentityContext::Disabled).unwrap();
        RequestBinding::compute(RequestBindingInput {
            facts: &facts,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            sensitive_header_presence: &[],
            revision: 0,
            body_representation: crate::BodyRepresentation::PreservedContentCoded,
            body_observation: BodyObservation::unobserved(),
            identity_binding: &identity_binding,
            execution_context: None,
            asserted_subject: None,
            request_trailers_declared: false,
        })
        .unwrap()
    }

    fn direct_endpoint(host: &str, port: u16) -> DirectConnectEndpoint {
        DirectConnectEndpoint::new(
            CanonicalHost::new(host).unwrap(),
            NonZeroU16::new(port).unwrap(),
        )
        .unwrap()
    }

    fn named_endpoint(
        id: &str,
        host: &str,
        port: u16,
        transport: DirectEndpointTransport,
    ) -> NamedDirectConnectEndpoint {
        NamedDirectConnectEndpoint::new(
            DirectEndpointId::new(id).unwrap(),
            direct_endpoint(host, port),
            transport,
            None,
        )
    }

    fn named_endpoint_with_authority(
        id: &str,
        host: &str,
        port: u16,
        transport: DirectEndpointTransport,
        upstream_authority: &str,
    ) -> NamedDirectConnectEndpoint {
        NamedDirectConnectEndpoint::new(
            DirectEndpointId::new(id).unwrap(),
            direct_endpoint(host, port),
            transport,
            Some(
                DirectEndpointUpstreamAuthority::new(
                    CanonicalHost::new(upstream_authority).unwrap(),
                )
                .unwrap(),
            ),
        )
    }

    fn distribution_policy(
        id: &str,
        unavailable: crate::EndpointDistributionUnavailable,
    ) -> crate::EndpointDistributionPolicy {
        crate::EndpointDistributionPolicy::weighted_rendezvous_v1(
            crate::EndpointDistributionPolicyId::new(id).unwrap(),
            unavailable,
        )
    }

    fn endpoint_pool(
        id: &str,
        policy: crate::EndpointDistributionPolicy,
        endpoints: Vec<NamedDirectConnectEndpoint>,
    ) -> crate::EndpointPool {
        crate::EndpointPool::new(
            crate::EndpointPoolId::new(id).unwrap(),
            policy,
            endpoints
                .into_iter()
                .map(|endpoint| {
                    crate::EndpointPoolMember::new(
                        DirectEndpointDefinition::try_from(endpoint).unwrap(),
                        crate::EndpointMemberWeight::new(1).unwrap(),
                        false,
                    )
                })
                .collect(),
        )
        .unwrap()
    }

    #[test]
    fn direct_endpoint_is_scheme_free_and_renders_ipv6_authority() {
        let endpoint = direct_endpoint("fd00::17", 8443);
        assert_eq!(endpoint.host().as_str(), "fd00::17");
        assert_eq!(endpoint.port().get(), 8443);
        assert_eq!(endpoint.authority(), "[fd00::17]:8443");
        assert!(matches!(
            DirectConnectEndpoint::new(
                CanonicalHost::new("0.0.0.0").unwrap(),
                NonZeroU16::new(80).unwrap()
            ),
            Err(ContractError::InvalidContract)
        ));
    }

    #[test]
    fn upstream_authority_accepts_only_canonical_dns_hosts() {
        let authority =
            DirectEndpointUpstreamAuthority::new(CanonicalHost::new("backend.example").unwrap())
                .unwrap();
        assert_eq!(authority.host().as_str(), "backend.example");
        for literal in ["192.0.2.1", "2001:db8::1", "::1"] {
            assert_eq!(
                DirectEndpointUpstreamAuthority::new(CanonicalHost::new(literal).unwrap()),
                Err(ContractError::InvalidContract)
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn allowed_routes_are_snapshot_branded_bounded_and_exact() {
        let snapshot = SnapshotIdentity::new();
        let first = named_endpoint(
            "service",
            "service.internal",
            8443,
            DirectEndpointTransport::Http,
        );
        let second = named_endpoint(
            "service-ip",
            "10.0.0.17",
            9443,
            DirectEndpointTransport::Http,
        );
        let alias = named_endpoint(
            "service-alias",
            "service.internal",
            8443,
            DirectEndpointTransport::Http,
        );
        let allowed = AllowedForwardingRoutes::new(
            snapshot.clone(),
            Route::direct_origin(),
            AllowedForwardingRouteSet::new(
                [first.clone(), first.clone(), second.clone(), alias.clone()]
                    .map(|e| DirectEndpointDefinition::try_from(e).unwrap())
                    .to_vec(),
                Vec::new(),
            ),
        )
        .unwrap();

        assert!(allowed.snapshot_identity().same_snapshot(&snapshot));
        assert_eq!(allowed.global_route(), &Route::direct_origin());
        assert_eq!(allowed.endpoint_count(), 3);
        assert_eq!(allowed.path_count(), 3);
        assert!(allowed.contains(&Route::direct_endpoint(first.clone())));
        assert!(allowed.contains(&Route::direct_endpoint(second)));
        assert!(allowed.contains(&Route::direct_endpoint(alias)));
        assert!(!allowed.contains(&Route::direct_endpoint(named_endpoint(
            "other",
            "other.internal",
            8443,
            DirectEndpointTransport::Http,
        ))));

        let conflicting_id = named_endpoint(
            "service",
            "other.internal",
            8443,
            DirectEndpointTransport::Http,
        );
        assert_eq!(
            AllowedForwardingRoutes::new(
                SnapshotIdentity::new(),
                Route::direct_origin(),
                AllowedForwardingRouteSet::new(
                    vec![
                        DirectEndpointDefinition::try_from(first.clone()).unwrap(),
                        DirectEndpointDefinition::try_from(conflicting_id).unwrap()
                    ],
                    Vec::new()
                ),
            )
            .unwrap_err(),
            ContractError::InvalidCollection
        );

        let conflicting_authority = named_endpoint_with_authority(
            "service",
            "service.internal",
            8443,
            DirectEndpointTransport::Http,
            "upstream.example",
        );
        assert_eq!(
            AllowedForwardingRoutes::new(
                SnapshotIdentity::new(),
                Route::direct_origin(),
                AllowedForwardingRouteSet::new(
                    vec![
                        DirectEndpointDefinition::try_from(first.clone()).unwrap(),
                        DirectEndpointDefinition::try_from(conflicting_authority).unwrap()
                    ],
                    Vec::new(),
                ),
            )
            .unwrap_err(),
            ContractError::InvalidCollection
        );

        assert!(matches!(
            AllowedForwardingRoutes::new(
                SnapshotIdentity::new(),
                Route::direct_endpoint(named_endpoint(
                    "invalid-global",
                    "invalid-global.internal",
                    8443,
                    DirectEndpointTransport::Http,
                )),
                AllowedForwardingRouteSet::new(Vec::new(), Vec::new())
            ),
            Err(ContractError::InvalidCollection)
        ));
        assert!(matches!(
            AllowedForwardingRoutes::new(
                SnapshotIdentity::new(),
                Route::direct_origin(),
                AllowedForwardingRouteSet::new(
                    vec![
                        DirectEndpointDefinition::try_from(named_endpoint(
                            "bounded",
                            "bounded.internal",
                            8443,
                            DirectEndpointTransport::Http,
                        ))
                        .unwrap();
                        MAX_DIRECT_CONNECT_ENDPOINTS + 1
                    ],
                    Vec::new()
                )
            ),
            Err(ContractError::InvalidCollection)
        ));
    }

    #[test]
    fn allowed_routes_validate_exact_pool_policy_and_endpoint_graph() {
        let endpoint = named_endpoint(
            "backend-a",
            "192.0.2.17",
            8443,
            DirectEndpointTransport::Https,
        );
        let policy = distribution_policy(
            "sticky",
            crate::EndpointDistributionUnavailable::NextEligible,
        );
        let pool = endpoint_pool("llm", policy.clone(), vec![endpoint.clone()]);
        let selected =
            SelectedDirectEndpoint::new(pool.id().clone(), policy.id().clone(), endpoint.clone());
        let allowed = AllowedForwardingRoutes::new(
            SnapshotIdentity::new(),
            Route::direct_origin(),
            AllowedForwardingRouteSet::new(Vec::new(), vec![pool.clone()]),
        )
        .unwrap();
        assert_eq!(allowed.endpoint_pools(), std::slice::from_ref(&pool));
        assert_eq!(
            allowed
                .endpoint_pool(pool.id())
                .unwrap()
                .distribution_policy(),
            &policy
        );
        assert!(allowed.contains(&Route::selected_pool_member(selected)));
        assert!(
            !allowed.contains(&Route::selected_pool_member(SelectedDirectEndpoint::new(
                crate::EndpointPoolId::new("other-pool").unwrap(),
                policy.id().clone(),
                endpoint.clone(),
            )))
        );
        assert!(!allowed.contains(&Route::direct_endpoint(endpoint.clone())));

        let conflicting_endpoint = named_endpoint(
            "backend-a",
            "192.0.2.18",
            8443,
            DirectEndpointTransport::Https,
        );
        assert_eq!(
            AllowedForwardingRoutes::new(
                SnapshotIdentity::new(),
                Route::direct_origin(),
                AllowedForwardingRouteSet::new(
                    vec![DirectEndpointDefinition::try_from(endpoint.clone()).unwrap()],
                    vec![endpoint_pool(
                        "conflict",
                        policy.clone(),
                        vec![conflicting_endpoint],
                    )],
                ),
            )
            .unwrap_err(),
            ContractError::InvalidCollection
        );

        let conflicting_policy =
            distribution_policy("sticky", crate::EndpointDistributionUnavailable::Reject);
        assert_eq!(
            AllowedForwardingRoutes::new(
                SnapshotIdentity::new(),
                Route::direct_origin(),
                AllowedForwardingRouteSet::new(
                    Vec::new(),
                    vec![
                        pool,
                        endpoint_pool("other", conflicting_policy, vec![endpoint]),
                    ],
                ),
            )
            .unwrap_err(),
            ContractError::InvalidCollection
        );
    }

    #[test]
    fn selected_pool_route_binds_pool_policy_and_exact_endpoint() {
        let identity = SnapshotIdentity::new();
        let endpoint = named_endpoint_with_authority(
            "backend-a",
            "192.0.2.17",
            8443,
            DirectEndpointTransport::Https,
            "models.internal.example",
        );
        let selected_plan =
            |pool_id: &str, policy_id: &str, endpoint: NamedDirectConnectEndpoint| {
                let mut input = plan_input(identity.clone(), Vec::new());
                input.origin_security = TransportSecurity::Tls(ClientTlsIntent::new(
                    CanonicalHost::new("models.internal.example").unwrap(),
                    TlsTrust::SystemRoots,
                ));
                input.route = Route::selected_pool_member(SelectedDirectEndpoint::new(
                    crate::EndpointPoolId::new(pool_id).unwrap(),
                    crate::EndpointDistributionPolicyId::new(policy_id).unwrap(),
                    endpoint,
                ));
                ForwardingPlan::new(input).unwrap()
            };
        let base = selected_plan("llm", "sticky", endpoint.clone());
        let other_pool = selected_plan("other", "sticky", endpoint.clone());
        let other_policy = selected_plan("llm", "load-aware", endpoint.clone());
        let other_endpoint = selected_plan(
            "llm",
            "sticky",
            named_endpoint_with_authority(
                "backend-b",
                "192.0.2.18",
                8443,
                DirectEndpointTransport::Https,
                "models.internal.example",
            ),
        );
        assert_ne!(base.binding(), other_pool.binding());
        assert_ne!(base.binding(), other_policy.binding());
        assert_ne!(base.binding(), other_endpoint.binding());
        assert_eq!(base.origin(), other_pool.origin());
        assert_eq!(base.provenance(), other_pool.provenance());
        assert_eq!(
            base.credential_mutations(),
            other_pool.credential_mutations()
        );
    }

    #[test]
    fn plan_binding_separates_transport_paths_from_each_other_and_fixed_routes() {
        let identity = SnapshotIdentity::new();
        let fixed = named_endpoint_with_authority(
            "backend",
            "192.0.2.17",
            443,
            DirectEndpointTransport::Https,
            "example.test",
        );
        let path = |pool: &str, member: &str| {
            let transport = crate::TransportPool::new(
                TransportPoolId::new(pool).unwrap(),
                vec![TransportMember::new(
                    TransportMemberId::new(member).unwrap(),
                    fixed.endpoint().clone(),
                    false,
                )],
            )
            .unwrap();
            DirectEndpointDefinition::pooled(
                fixed.id().clone(),
                transport,
                fixed.transport(),
                fixed.upstream_authority().unwrap().clone(),
            )
            .paths()[0]
                .clone()
        };
        let mut unique = BTreeSet::new();
        // Identical physical facts and ambiguous concatenations still have
        // distinct canonical encodings, both directly and via an outer pool.
        for endpoint in [
            fixed.clone(),
            path("ab", "c"),
            path("a", "bc"),
            path("ab", "d"),
            path("xy", "c"),
        ] {
            for route in [
                Route::direct_endpoint(endpoint.clone()),
                Route::selected_pool_member(SelectedDirectEndpoint::new(
                    EndpointPoolId::new("models").unwrap(),
                    crate::EndpointDistributionPolicyId::new("sticky").unwrap(),
                    endpoint,
                )),
            ] {
                let mut input = plan_input(identity.clone(), Vec::new());
                input.route = route;
                let plan = ForwardingPlan::new(input).unwrap();
                assert!(unique.insert(plan.binding().to_wire()));
            }
        }
        let mut forged_tls = plan_input(identity, Vec::new());
        forged_tls.route = Route::direct_endpoint(path("ab", "c"));
        forged_tls.origin_security = TransportSecurity::Tls(ClientTlsIntent::new(
            CanonicalHost::new("192.0.2.17").unwrap(),
            TlsTrust::SystemRoots,
        ));
        assert_eq!(
            ForwardingPlan::new(forged_tls).unwrap_err(),
            ContractError::InvalidContract
        );
    }

    #[test]
    fn plan_binding_distinguishes_logical_origin_and_physical_endpoint() {
        let identity = SnapshotIdentity::new();
        let origin = ForwardingPlan::new(plan_input(identity.clone(), Vec::new())).unwrap();
        let mut endpoint_input = plan_input(identity.clone(), Vec::new());
        endpoint_input.route = Route::direct_endpoint(named_endpoint(
            "api-backend",
            "10.0.0.17",
            8443,
            DirectEndpointTransport::Https,
        ));
        let endpoint = ForwardingPlan::new(endpoint_input).unwrap();

        assert_ne!(origin.binding(), endpoint.binding());
        assert_ne!(
            origin.canonical_binding_bytes().unwrap(),
            endpoint.canonical_binding_bytes().unwrap()
        );

        let mut alias_input = plan_input(identity.clone(), Vec::new());
        alias_input.route = Route::direct_endpoint(named_endpoint(
            "api-backend-alias",
            "10.0.0.17",
            8443,
            DirectEndpointTransport::Https,
        ));
        let alias = ForwardingPlan::new(alias_input).unwrap();
        assert_ne!(endpoint.binding(), alias.binding());

        let mut authority_input = plan_input(identity.clone(), Vec::new());
        authority_input.origin_security = TransportSecurity::Tls(ClientTlsIntent::new(
            CanonicalHost::new("upstream.example").unwrap(),
            TlsTrust::SystemRoots,
        ));
        authority_input.route = Route::direct_endpoint(named_endpoint_with_authority(
            "api-backend",
            "10.0.0.17",
            8443,
            DirectEndpointTransport::Https,
            "upstream.example",
        ));
        let authority = ForwardingPlan::new(authority_input).unwrap();
        assert_ne!(endpoint.binding(), authority.binding());

        let cleartext_endpoint = named_endpoint(
            "cleartext-binding",
            "10.0.0.18",
            8080,
            DirectEndpointTransport::Http,
        );
        let cleartext_override = named_endpoint_with_authority(
            "cleartext-binding",
            "10.0.0.18",
            8080,
            DirectEndpointTransport::Http,
            "upstream.example",
        );
        let mut without_authority_input = plan_input(identity.clone(), Vec::new());
        without_authority_input.origin_security = TransportSecurity::Cleartext;
        without_authority_input.route = Route::direct_endpoint(cleartext_endpoint.clone());
        let without_authority = ForwardingPlan::new(without_authority_input).unwrap();
        let mut with_authority_input = plan_input(identity.clone(), Vec::new());
        with_authority_input.origin_security = TransportSecurity::Cleartext;
        with_authority_input.route = Route::direct_endpoint(cleartext_override.clone());
        let with_authority = ForwardingPlan::new(with_authority_input).unwrap();
        assert_ne!(without_authority.binding(), with_authority.binding());
        assert_ne!(
            without_authority.canonical_binding_bytes().unwrap(),
            with_authority.canonical_binding_bytes().unwrap()
        );
        let allowed = AllowedForwardingRoutes::new(
            identity.clone(),
            Route::direct_origin(),
            AllowedForwardingRouteSet::new(
                vec![DirectEndpointDefinition::try_from(cleartext_endpoint).unwrap()],
                Vec::new(),
            ),
        )
        .unwrap();
        assert!(!allowed.contains(&Route::direct_endpoint(cleartext_override)));

        let mut cleartext_input = plan_input(identity, Vec::new());
        cleartext_input.origin_security = TransportSecurity::Cleartext;
        cleartext_input.route = Route::direct_endpoint(named_endpoint(
            "api-backend",
            "10.0.0.17",
            8443,
            DirectEndpointTransport::Http,
        ));
        let cleartext = ForwardingPlan::new(cleartext_input).unwrap();
        assert_ne!(endpoint.binding(), cleartext.binding());
    }

    fn plan_input(
        identity: SnapshotIdentity,
        credential_mutations: Vec<CredentialMutation>,
    ) -> ForwardingPlanInput {
        let limits = BodyLimits::new(1024, 2048, 4, 1, 512, 0, 0).unwrap();
        let origin = example_url();
        ForwardingPlanInput {
            snapshot_identity: identity,
            request_binding: request_binding(),
            origin: origin.clone(),
            origin_protocol: HttpProtocol::Http1,
            route: Route::direct_origin(),
            origin_security: TransportSecurity::Tls(ClientTlsIntent::new(
                origin.authority().host().clone(),
                TlsTrust::SystemRoots,
            )),
            managed_network_policy: None,
            timeouts: StageTimeouts::new(1000, 1000, 1000, 1000).unwrap(),
            request_body: RequestBodyPolicy::new(
                crate::BodyRepresentation::PreservedContentCoded,
                limits,
                TrailerPolicy::Deny,
            )
            .unwrap(),
            response: ResponsePolicy::new(limits, 1000, RedirectPolicy::ReturnToCaller).unwrap(),
            request_mutation_batches: Vec::new(),
            response_mutation_batches: Vec::new(),
            redaction: None,
            capture: None,
            upgrade: UpgradePolicy::Deny,
            provenance: DecisionProvenance::new(
                PolicyGeneration::new(1).unwrap(),
                crate::EffectivePolicy::Default,
                DecisionReason::new(DecisionReasonCategory::Policy, 0),
                None,
            ),
            credential_mutations,
        }
    }

    #[test]
    fn credential_transport_requirement_uses_actual_origin_hop_security() {
        let identity = SnapshotIdentity::new();
        let reference =
            CredentialRef::new(identity.clone(), StableId::new("credential").unwrap(), 1).unwrap();

        let cleartext_plan = |requirement| {
            let mut input = plan_input(
                identity.clone(),
                vec![CredentialMutation::bearer(reference.clone(), requirement)],
            );
            input.route = Route::direct_endpoint(named_endpoint(
                "backend",
                "10.0.0.17",
                8080,
                DirectEndpointTransport::Http,
            ));
            input.origin_security = TransportSecurity::Cleartext;
            ForwardingPlan::new(input)
        };

        assert_eq!(
            cleartext_plan(CredentialTransportRequirement::TlsRequired).unwrap_err(),
            ContractError::InvalidContract
        );
        assert_eq!(
            cleartext_plan(CredentialTransportRequirement::TlsVerified).unwrap_err(),
            ContractError::InvalidContract
        );
        assert!(
            cleartext_plan(CredentialTransportRequirement::CleartextAllowed).is_ok(),
            "cleartext-allowed credentials may also be published on a cleartext endpoint"
        );

        let tls = ForwardingPlan::new(plan_input(
            identity,
            vec![CredentialMutation::bearer(
                reference,
                CredentialTransportRequirement::CleartextAllowed,
            )],
        ));
        assert!(tls.is_ok(), "cleartext-allowed does not prohibit TLS");
    }

    #[test]
    fn verified_credential_transport_requires_verified_origin_trust() {
        let identity = SnapshotIdentity::new();
        let credential =
            CredentialRef::new(identity.clone(), StableId::new("credential").unwrap(), 1).unwrap();
        let roots = TlsRootsRef::new(
            identity.clone(),
            StableId::new("origin-roots").unwrap(),
            1,
            crate::TlsRootsBinding::from_bytes([1; 32]),
        )
        .unwrap();
        for trust in [
            TlsTrust::SystemRoots,
            TlsTrust::CustomRoots(roots.clone()),
            TlsTrust::SystemAndCustomRoots(roots),
            TlsTrust::Insecure,
        ] {
            let plan = |requirement| {
                let mut input = plan_input(
                    identity.clone(),
                    vec![CredentialMutation::bearer(credential.clone(), requirement)],
                );
                input.origin_security = TransportSecurity::Tls(ClientTlsIntent::new(
                    input.origin.authority().host().clone(),
                    trust.clone(),
                ));
                ForwardingPlan::new(input)
            };
            let tls_required = plan(CredentialTransportRequirement::TlsRequired).unwrap();
            let verified = plan(CredentialTransportRequirement::TlsVerified);
            if trust == TlsTrust::Insecure {
                assert_eq!(verified.unwrap_err(), ContractError::InvalidContract);
            } else {
                let verified = verified.unwrap();
                assert_ne!(tls_required.binding(), verified.binding());
                assert_ne!(
                    tls_required.canonical_binding_bytes().unwrap(),
                    verified.canonical_binding_bytes().unwrap()
                );
            }
        }
    }

    #[test]
    fn canonical_identity_bodies_may_preserve_trailers() {
        let limits = BodyLimits::new(1024, 2048, 4, 1, 512, 4, 128).unwrap();
        let policy = RequestBodyPolicy::new(
            crate::BodyRepresentation::CanonicalIdentity,
            limits,
            TrailerPolicy::Allow,
        )
        .unwrap();
        assert_eq!(policy.trailer_policy(), TrailerPolicy::Allow);
        assert_eq!(
            policy.representation(),
            crate::BodyRepresentation::CanonicalIdentity
        );
        let no_trailer_room = BodyLimits::new(1024, 2048, 4, 1, 512, 0, 0).unwrap();
        assert_eq!(
            RequestBodyPolicy::new(
                crate::BodyRepresentation::CanonicalIdentity,
                no_trailer_room,
                TrailerPolicy::Allow,
            )
            .unwrap_err(),
            ContractError::InvalidLimit
        );
    }

    #[test]
    fn resource_projection_is_derived_and_complete() {
        let limits = BodyLimits::new(1024, 2048, 4, 1, 512, 4, 128).unwrap();
        let policy = RequestBodyPolicy::new(
            crate::BodyRepresentation::PreservedContentCoded,
            limits,
            TrailerPolicy::Allow,
        )
        .unwrap();
        let projection = policy.projection();
        assert_eq!(
            projection.staging_bytes(),
            128 + 4 * TRAILER_RANGE_METADATA_BYTES + TRAILER_ALLOCATION_OVERHEAD_BYTES
        );
        assert_eq!(
            projection.simultaneous_peak_bytes(),
            projection.codec_state_bytes()
                + projection.workspace_bytes()
                + projection.lookahead_bytes()
                + projection.input_bytes()
                + projection.output_bytes()
                + projection.staging_bytes()
        );
    }

    #[test]
    fn body_limits_separate_cumulative_streams_from_live_allocations() {
        let limits = BodyLimits::new(
            MAX_STREAMING_BODY_BYTES,
            MAX_STREAMING_BODY_BYTES,
            1,
            1,
            MAX_BODY_CHUNK_BYTES,
            0,
            0,
        )
        .unwrap();
        assert_eq!(limits.wire_bytes(), 64 * 1024 * 1024 * 1024);
        assert_eq!(limits.decoded_bytes(), 64 * 1024 * 1024 * 1024);
        assert_eq!(limits.chunk_bytes(), 1024 * 1024 * 1024);

        assert_eq!(
            BodyLimits::new(
                MAX_STREAMING_BODY_BYTES + 1,
                MAX_STREAMING_BODY_BYTES,
                1,
                1,
                1,
                0,
                0,
            ),
            Err(ContractError::InvalidLimit)
        );
        assert_eq!(
            BodyLimits::new(
                MAX_STREAMING_BODY_BYTES,
                MAX_STREAMING_BODY_BYTES + 1,
                1,
                1,
                1,
                0,
                0,
            ),
            Err(ContractError::InvalidLimit)
        );
        assert_eq!(
            BodyLimits::new(
                MAX_STREAMING_BODY_BYTES,
                MAX_STREAMING_BODY_BYTES,
                1,
                1,
                MAX_BODY_CHUNK_BYTES + 1,
                0,
                0,
            ),
            Err(ContractError::InvalidLimit)
        );
        assert_eq!(
            BodyLimits::new(1, 1, 1, 1, 1, 1, MAX_TRAILER_BYTES + 1),
            Err(ContractError::InvalidLimit)
        );
    }

    #[test]
    fn capture_intent_retains_the_one_gib_body_ceiling() {
        let reference = CaptureRef::new(
            SnapshotIdentity::new(),
            StableId::new("capture").unwrap(),
            1,
        )
        .unwrap();
        let retained = BodyLimits::new(
            MAX_RETAINED_BODY_BYTES,
            MAX_RETAINED_BODY_BYTES,
            1,
            1,
            1,
            0,
            0,
        )
        .unwrap();
        assert!(CaptureIntent::new(reference.clone(), retained).is_ok());

        for limits in [
            BodyLimits::new(
                MAX_RETAINED_BODY_BYTES + 1,
                MAX_RETAINED_BODY_BYTES,
                1,
                1,
                1,
                0,
                0,
            )
            .unwrap(),
            BodyLimits::new(
                MAX_RETAINED_BODY_BYTES,
                MAX_RETAINED_BODY_BYTES + 1,
                1,
                1,
                1,
                0,
                0,
            )
            .unwrap(),
        ] {
            assert_eq!(
                CaptureIntent::new(reference.clone(), limits),
                Err(ContractError::InvalidLimit)
            );
        }
    }

    #[test]
    fn response_trailer_projection_separates_ingestion_from_three_phase_peak() {
        let trailer_count = 4;
        let trailer_bytes = 128;
        let limits = BodyLimits::new(1024, 2048, 4, 1, 512, trailer_count, trailer_bytes).unwrap();
        let policy = ResponsePolicy::new(limits, 1000, RedirectPolicy::ReturnToCaller).unwrap();

        assert_eq!(
            policy.trailer_ingestion_bytes().unwrap(),
            trailer_bytes
                + trailer_count * TRAILER_RANGE_METADATA_BYTES
                + TRAILER_ALLOCATION_OVERHEAD_BYTES
        );
        assert_eq!(
            policy.projection().staging_bytes(),
            3 * trailer_bytes
                + trailer_count
                    * (2 * TRAILER_RANGE_METADATA_BYTES + RESPONSE_TRAILER_OUTPUT_METADATA_BYTES)
                + 2 * TRAILER_ALLOCATION_OVERHEAD_BYTES
        );
        assert!(policy.projection_is_valid());
    }

    #[test]
    fn h2_response_header_list_authority_preserves_heads_and_bounds_trailers() {
        let ordinary = H2_RESPONSE_HEADER_LOGICAL_BYTES
            + H2_RESPONSE_HEADER_FIELDS * H2_FIELD_OVERHEAD_BYTES
            + H2_STATUS_FIELD_BYTES;
        let small = ResponsePolicy::new(
            BodyLimits::new(1, 1, 1, 1, 1, 0, 0).unwrap(),
            1,
            RedirectPolicy::ReturnToCaller,
        )
        .unwrap();
        assert_eq!(
            small.h2_response_header_list_bytes().unwrap(),
            u32::try_from(ordinary).unwrap() + 1
        );

        let trailer_count = 4_096;
        let trailer_bytes = 2 * 1024 * 1024;
        let large = ResponsePolicy::new(
            BodyLimits::new(1, 1, 1, 1, 1, trailer_count, trailer_bytes).unwrap(),
            1,
            RedirectPolicy::ReturnToCaller,
        )
        .unwrap();
        assert_eq!(
            large.h2_response_header_list_bytes().unwrap(),
            u32::try_from(trailer_bytes + trailer_count * H2_FIELD_OVERHEAD_BYTES + 1).unwrap()
        );

        let h2_overflow = BodyLimits::new(1, 1, 1, 1, 1, 1 << 27, 1).unwrap();
        assert_eq!(
            ResponsePolicy::new(h2_overflow, 1, RedirectPolicy::ReturnToCaller),
            Err(ContractError::InvalidLimit)
        );
    }

    #[test]
    fn trailer_projection_accounts_for_high_count_metadata_with_minimal_payload() {
        let trailer_count = 1_000_000;
        let limits = BodyLimits::new(1, 1, 1, 1, 1, trailer_count, 1).unwrap();

        assert_eq!(
            RequestBodyPolicy::new(
                crate::BodyRepresentation::PreservedContentCoded,
                limits,
                TrailerPolicy::Allow,
            )
            .unwrap()
            .projection()
            .staging_bytes(),
            1 + trailer_count * TRAILER_RANGE_METADATA_BYTES + TRAILER_ALLOCATION_OVERHEAD_BYTES
        );
    }

    #[test]
    fn body_limits_reject_trailer_metadata_and_overhead_overflow() {
        let fixed_overhead_overflow_count = u64::MAX / TRAILER_RANGE_METADATA_BYTES;
        let range_multiplication_overflow_count = fixed_overhead_overflow_count + 1;

        for trailer_count in [
            fixed_overhead_overflow_count,
            range_multiplication_overflow_count,
        ] {
            assert!(matches!(
                BodyLimits::new(1, 1, 1, 1, 1, trailer_count, 1),
                Err(ContractError::InvalidLimit)
            ));
        }
    }

    #[test]
    fn plan_body_upgrade_coherence_accepts_no_upgrade_and_preserved_handshake_bodies() {
        let limits = BodyLimits::new(1024, 2048, 4, 1, 512, 4, 128).unwrap();

        for request_body in [
            RequestBodyPolicy::new(
                crate::BodyRepresentation::CanonicalIdentity,
                limits,
                TrailerPolicy::Deny,
            )
            .unwrap(),
            RequestBodyPolicy::new(
                crate::BodyRepresentation::PreservedContentCoded,
                limits,
                TrailerPolicy::Allow,
            )
            .unwrap(),
        ] {
            let identity = SnapshotIdentity::new();
            let mut input = plan_input(identity, Vec::new());
            input.request_body = request_body;
            input.upgrade = UpgradePolicy::Deny;
            assert!(ForwardingPlan::new(input).is_ok());
        }

        for upgrade in [
            UpgradePolicy::WebSocket,
            UpgradePolicy::Opaque(UpgradeProtocol::new("test-echo/1").unwrap()),
        ] {
            let identity = SnapshotIdentity::new();
            let mut input = plan_input(identity, Vec::new());
            input.upgrade = upgrade;
            assert!(ForwardingPlan::new(input).is_ok());
        }
    }

    #[test]
    fn plan_body_upgrade_coherence_rejects_unexecutable_upgrade_policies() {
        let limits = BodyLimits::new(1024, 2048, 4, 1, 512, 4, 128).unwrap();
        let unsupported_bodies = [
            RequestBodyPolicy::new(
                crate::BodyRepresentation::CanonicalIdentity,
                limits,
                TrailerPolicy::Deny,
            )
            .unwrap(),
            RequestBodyPolicy::new(
                crate::BodyRepresentation::PreservedContentCoded,
                limits,
                TrailerPolicy::Allow,
            )
            .unwrap(),
        ];

        for request_body in unsupported_bodies {
            for upgrade in [
                UpgradePolicy::WebSocket,
                UpgradePolicy::Opaque(UpgradeProtocol::new("test-echo/1").unwrap()),
            ] {
                let identity = SnapshotIdentity::new();
                let mut input = plan_input(identity, Vec::new());
                input.request_body = request_body;
                input.upgrade = upgrade;
                assert_eq!(
                    ForwardingPlan::new(input).unwrap_err(),
                    ContractError::InvalidContract
                );
            }
        }
    }

    #[test]
    fn standalone_plan_accepts_product_credential_action_ceiling() {
        let build = |count: usize| {
            let identity = SnapshotIdentity::new();
            let mutations = (0..count)
                .map(|index| {
                    let credential = CredentialRef::new(
                        identity.clone(),
                        StableId::new(format!("credential-{index}")).unwrap(),
                        1,
                    )
                    .unwrap();
                    CredentialMutation::custom_header(
                        HeaderName::new(format!("x-credential-{index}")).unwrap(),
                        credential,
                        CredentialTransportRequirement::TlsRequired,
                    )
                    .unwrap()
                })
                .collect();
            ForwardingPlan::new(plan_input(identity, mutations))
        };
        assert!(build(MAX_CREDENTIAL_MUTATIONS).is_ok());
        assert!(matches!(
            build(MAX_CREDENTIAL_MUTATIONS + 1),
            Err(ContractError::InvalidCollection)
        ));
    }

    #[test]
    fn plan_rejects_foreign_credential_refs() {
        let identity = SnapshotIdentity::new();
        let foreign = SnapshotIdentity::new();
        let credential =
            CredentialRef::new(foreign, StableId::new("credential").unwrap(), 1).unwrap();
        let limits = BodyLimits::new(1024, 2048, 4, 1, 512, 0, 0).unwrap();
        let input = ForwardingPlanInput {
            snapshot_identity: identity,
            request_binding: request_binding(),
            origin: example_url(),
            route: Route::direct_origin(),
            origin_protocol: HttpProtocol::Http1,
            origin_security: TransportSecurity::Tls(ClientTlsIntent::new(
                CanonicalHost::new("example.test").unwrap(),
                TlsTrust::SystemRoots,
            )),
            managed_network_policy: None,
            timeouts: StageTimeouts::new(1000, 1000, 1000, 1000).unwrap(),
            request_body: RequestBodyPolicy::new(
                crate::BodyRepresentation::PreservedContentCoded,
                limits,
                TrailerPolicy::Deny,
            )
            .unwrap(),
            response: ResponsePolicy::new(limits, 1000, RedirectPolicy::ReturnToCaller).unwrap(),
            request_mutation_batches: Vec::new(),
            response_mutation_batches: Vec::new(),
            redaction: None,
            capture: None,
            upgrade: UpgradePolicy::Deny,
            provenance: DecisionProvenance::new(
                PolicyGeneration::new(1).unwrap(),
                crate::EffectivePolicy::Default,
                DecisionReason::new(DecisionReasonCategory::Policy, 0),
                None,
            ),
            credential_mutations: vec![CredentialMutation::bearer(
                credential,
                CredentialTransportRequirement::TlsRequired,
            )],
        };
        assert!(matches!(
            ForwardingPlan::new(input),
            Err(ContractError::ForeignSnapshot)
        ));
    }

    #[test]
    fn outbound_protocol_sets_preserve_order_and_select_exactly() {
        assert_eq!(
            HttpProtocolSet::new(Vec::new()).unwrap_err(),
            ContractError::InvalidCollection
        );
        assert_eq!(
            HttpProtocolSet::new(vec![HttpProtocol::Http1, HttpProtocol::Http1]).unwrap_err(),
            ContractError::InvalidCollection
        );
        let protocols =
            HttpProtocolSet::new(vec![HttpProtocol::Http2, HttpProtocol::Http1]).unwrap();
        assert_eq!(
            protocols.protocols(),
            [HttpProtocol::Http2, HttpProtocol::Http1]
        );
        assert_eq!(protocols.select(HttpVersion::Http10), HttpProtocol::Http1);
        assert_eq!(protocols.select(HttpVersion::Http11), HttpProtocol::Http1);
        assert_eq!(protocols.select(HttpVersion::Http2), HttpProtocol::Http2);
        let h2_only = HttpProtocolSet::new(vec![HttpProtocol::Http2]).unwrap();
        assert_eq!(h2_only.select(HttpVersion::Http11), HttpProtocol::Http2);
    }

    #[test]
    fn plan_binds_protocol_security_name_and_root_material() {
        let identity = SnapshotIdentity::new();
        let base = ForwardingPlan::new(plan_input(identity.clone(), Vec::new())).unwrap();

        let mut h2 = plan_input(identity.clone(), Vec::new());
        h2.origin_protocol = HttpProtocol::Http2;
        assert_ne!(base.binding(), ForwardingPlan::new(h2).unwrap().binding());

        let roots = |binding| {
            TlsRootsRef::new(
                identity.clone(),
                StableId::new("origin-roots").unwrap(),
                1,
                crate::TlsRootsBinding::from_bytes([binding; 32]),
            )
            .unwrap()
        };
        let mut custom = plan_input(identity.clone(), Vec::new());
        custom.origin_security = TransportSecurity::Tls(ClientTlsIntent::new(
            CanonicalHost::new("example.test").unwrap(),
            TlsTrust::CustomRoots(roots(1)),
        ));
        let custom = ForwardingPlan::new(custom).unwrap();
        let mut changed = plan_input(identity.clone(), Vec::new());
        changed.origin_security = TransportSecurity::Tls(ClientTlsIntent::new(
            CanonicalHost::new("example.test").unwrap(),
            TlsTrust::CustomRoots(roots(2)),
        ));
        assert_ne!(
            custom.binding(),
            ForwardingPlan::new(changed).unwrap().binding()
        );
    }

    #[test]
    fn plan_rejects_security_name_upgrade_and_parent_endpoint_mismatch() {
        let identity = SnapshotIdentity::new();
        let mut wrong_name = plan_input(identity.clone(), Vec::new());
        wrong_name.origin_security = TransportSecurity::Tls(ClientTlsIntent::new(
            CanonicalHost::new("other.example.test").unwrap(),
            TlsTrust::SystemRoots,
        ));
        assert_eq!(
            ForwardingPlan::new(wrong_name).unwrap_err(),
            ContractError::InvalidContract
        );

        let mut h2_upgrade = plan_input(identity.clone(), Vec::new());
        h2_upgrade.origin_protocol = HttpProtocol::Http2;
        h2_upgrade.upgrade = UpgradePolicy::WebSocket;
        assert_eq!(
            ForwardingPlan::new(h2_upgrade).unwrap_err(),
            ContractError::InvalidContract
        );

        let parent = crate::CanonicalUrl::new(
            crate::HttpScheme::Https,
            example_url().authority().clone(),
            "/proxy",
            None,
        )
        .unwrap();
        let mut parent_path = plan_input(identity.clone(), Vec::new());
        parent_path.route = Route::GenericParent {
            target: parent,
            security: TransportSecurity::Tls(ClientTlsIntent::new(
                CanonicalHost::new("parent.example.test").unwrap(),
                TlsTrust::SystemRoots,
            )),
        };
        assert_eq!(
            ForwardingPlan::new(parent_path).unwrap_err(),
            ContractError::InvalidContract
        );

        let parent_query = crate::CanonicalUrl::new(
            crate::HttpScheme::Https,
            example_url().authority().clone(),
            "/",
            Some("mode=proxy".to_owned()),
        )
        .unwrap();
        let mut parent_query_input = plan_input(identity.clone(), Vec::new());
        parent_query_input.route = Route::GenericParent {
            target: parent_query,
            security: TransportSecurity::Tls(ClientTlsIntent::new(
                CanonicalHost::new("parent.example.test").unwrap(),
                TlsTrust::SystemRoots,
            )),
        };
        assert_eq!(
            ForwardingPlan::new(parent_query_input).unwrap_err(),
            ContractError::InvalidContract
        );

        let parent_override = crate::CanonicalUrl::new(
            crate::HttpScheme::Https,
            example_url().authority().clone(),
            "/",
            None,
        )
        .unwrap();
        let mut parent_override_input = plan_input(identity, Vec::new());
        parent_override_input.route = Route::GenericParent {
            target: parent_override,
            security: TransportSecurity::Tls(ClientTlsIntent::new(
                CanonicalHost::new("parent.example.test").unwrap(),
                TlsTrust::SystemRoots,
            )),
        };
        assert!(ForwardingPlan::new(parent_override_input).is_ok());
    }

    #[test]
    fn plan_rejects_transport_scheme_cross_product_and_foreign_combined_roots() {
        let identity = SnapshotIdentity::new();
        let mut https_cleartext = plan_input(identity.clone(), Vec::new());
        https_cleartext.origin_security = TransportSecurity::Cleartext;
        assert_eq!(
            ForwardingPlan::new(https_cleartext).unwrap_err(),
            ContractError::InvalidContract
        );

        let http_authority = CanonicalAuthority::new(
            HttpScheme::Http,
            CanonicalHost::new("example.test").unwrap(),
            80,
        )
        .unwrap();
        let http_origin =
            crate::CanonicalUrl::new(HttpScheme::Http, http_authority.clone(), "/", None).unwrap();
        let mut http_tls = plan_input(identity.clone(), Vec::new());
        http_tls.origin = http_origin;
        assert_eq!(
            ForwardingPlan::new(http_tls).unwrap_err(),
            ContractError::InvalidContract
        );

        let http_parent =
            crate::CanonicalUrl::new(HttpScheme::Http, http_authority, "/", None).unwrap();
        let mut http_parent_tls = plan_input(identity.clone(), Vec::new());
        http_parent_tls.route = Route::GenericParent {
            target: http_parent,
            security: TransportSecurity::Tls(ClientTlsIntent::new(
                CanonicalHost::new("parent.example.test").unwrap(),
                TlsTrust::SystemRoots,
            )),
        };
        assert_eq!(
            ForwardingPlan::new(http_parent_tls).unwrap_err(),
            ContractError::InvalidContract
        );

        let mut https_parent_cleartext = plan_input(identity.clone(), Vec::new());
        https_parent_cleartext.route = Route::GenericParent {
            target: crate::CanonicalUrl::new(
                HttpScheme::Https,
                example_url().authority().clone(),
                "/",
                None,
            )
            .unwrap(),
            security: TransportSecurity::Cleartext,
        };
        assert_eq!(
            ForwardingPlan::new(https_parent_cleartext).unwrap_err(),
            ContractError::InvalidContract
        );

        let foreign = SnapshotIdentity::new();
        let foreign_roots = TlsRootsRef::new(
            foreign,
            StableId::new("origin-roots").unwrap(),
            1,
            crate::TlsRootsBinding::from_bytes([7; 32]),
        )
        .unwrap();
        let mut foreign_combined = plan_input(identity, Vec::new());
        foreign_combined.origin_security = TransportSecurity::Tls(ClientTlsIntent::new(
            CanonicalHost::new("example.test").unwrap(),
            TlsTrust::SystemAndCustomRoots(foreign_roots),
        ));
        assert_eq!(
            ForwardingPlan::new(foreign_combined).unwrap_err(),
            ContractError::ForeignSnapshot
        );
    }

    #[test]
    fn named_endpoint_transport_is_independent_of_logical_scheme_and_exact() {
        let identity = SnapshotIdentity::new();
        let mut https_over_cleartext = plan_input(identity.clone(), Vec::new());
        https_over_cleartext.origin_security = TransportSecurity::Cleartext;
        https_over_cleartext.route = Route::direct_endpoint(named_endpoint(
            "cleartext-backend",
            "10.0.0.17",
            8080,
            DirectEndpointTransport::Http,
        ));
        assert!(ForwardingPlan::new(https_over_cleartext).is_ok());

        let http_authority = CanonicalAuthority::new(
            HttpScheme::Http,
            CanonicalHost::new("example.test").unwrap(),
            80,
        )
        .unwrap();
        let mut http_over_tls = plan_input(identity.clone(), Vec::new());
        http_over_tls.origin =
            crate::CanonicalUrl::new(HttpScheme::Http, http_authority, "/", None).unwrap();
        let tls = TransportSecurity::Tls(ClientTlsIntent::new(
            CanonicalHost::new("example.test").unwrap(),
            TlsTrust::SystemRoots,
        ));
        http_over_tls.origin_security = tls.clone();
        http_over_tls.route = Route::direct_endpoint(named_endpoint(
            "tls-backend",
            "10.0.0.18",
            8443,
            DirectEndpointTransport::Https,
        ));
        assert!(ForwardingPlan::new(http_over_tls).is_ok());

        let mut mismatched = plan_input(identity, Vec::new());
        mismatched.route = Route::direct_endpoint(named_endpoint(
            "mismatched-backend",
            "10.0.0.19",
            8443,
            DirectEndpointTransport::Http,
        ));
        assert_eq!(
            ForwardingPlan::new(mismatched).unwrap_err(),
            ContractError::InvalidContract
        );
    }

    #[test]
    fn named_https_endpoint_uses_each_logical_hosts_exact_tls_intent() {
        let identity = SnapshotIdentity::new();
        let mut https_transport_cleartext = plan_input(identity.clone(), Vec::new());
        https_transport_cleartext.origin_security = TransportSecurity::Cleartext;
        https_transport_cleartext.route = Route::direct_endpoint(named_endpoint(
            "https-mismatch",
            "10.0.0.20",
            8443,
            DirectEndpointTransport::Https,
        ));
        assert_eq!(
            ForwardingPlan::new(https_transport_cleartext).unwrap_err(),
            ContractError::InvalidContract
        );

        let mut wrong_tls_name = plan_input(identity.clone(), Vec::new());
        wrong_tls_name.origin_security = TransportSecurity::Tls(ClientTlsIntent::new(
            CanonicalHost::new("other.example.test").unwrap(),
            TlsTrust::SystemRoots,
        ));
        wrong_tls_name.route = Route::direct_endpoint(named_endpoint(
            "https-wrong-name",
            "10.0.0.21",
            8443,
            DirectEndpointTransport::Https,
        ));
        assert_eq!(
            ForwardingPlan::new(wrong_tls_name).unwrap_err(),
            ContractError::InvalidContract
        );

        let override_endpoint = named_endpoint_with_authority(
            "https-override",
            "10.0.0.21",
            8443,
            DirectEndpointTransport::Https,
            "upstream.example.test",
        );
        let mut override_plan = plan_input(identity.clone(), Vec::new());
        override_plan.route = Route::direct_endpoint(override_endpoint.clone());
        assert_eq!(
            ForwardingPlan::new(override_plan).unwrap_err(),
            ContractError::InvalidContract
        );
        let mut override_plan = plan_input(identity.clone(), Vec::new());
        override_plan.origin_security = TransportSecurity::Tls(ClientTlsIntent::new(
            CanonicalHost::new("upstream.example.test").unwrap(),
            TlsTrust::SystemRoots,
        ));
        override_plan.route = Route::direct_endpoint(override_endpoint);
        assert!(ForwardingPlan::new(override_plan).is_ok());

        let endpoint = named_endpoint(
            "shared-https-backend",
            "10.0.0.22",
            8443,
            DirectEndpointTransport::Https,
        );
        let mut first_host = plan_input(identity.clone(), Vec::new());
        first_host.route = Route::direct_endpoint(endpoint.clone());
        let first_host = ForwardingPlan::new(first_host).unwrap();

        let second_authority = CanonicalAuthority::new(
            HttpScheme::Https,
            CanonicalHost::new("second.example.test").unwrap(),
            443,
        )
        .unwrap();
        let mut second_host = plan_input(identity, Vec::new());
        second_host.origin =
            crate::CanonicalUrl::new(HttpScheme::Https, second_authority, "/", None).unwrap();
        second_host.origin_security = TransportSecurity::Tls(ClientTlsIntent::new(
            CanonicalHost::new("second.example.test").unwrap(),
            TlsTrust::SystemRoots,
        ));
        second_host.route = Route::direct_endpoint(endpoint);
        let second_host = ForwardingPlan::new(second_host).unwrap();

        assert_ne!(first_host.origin(), second_host.origin());
        assert_ne!(first_host.origin_security(), second_host.origin_security());
        assert_ne!(first_host.binding(), second_host.binding());
    }

    #[test]
    fn managed_network_policy_is_snapshot_bound_and_changes_plan_binding() {
        let identity = SnapshotIdentity::new();
        let without_policy = ForwardingPlan::new(plan_input(identity.clone(), Vec::new())).unwrap();
        let mut with_policy_input = plan_input(identity.clone(), Vec::new());
        with_policy_input.managed_network_policy = Some(
            ManagedNetworkPolicyRef::new(
                identity.clone(),
                StableId::new("managed-network").unwrap(),
                1,
                ManagedNetworkPolicyBinding::from_bytes([1; 32]),
            )
            .unwrap(),
        );
        let with_policy = ForwardingPlan::new(with_policy_input).unwrap();
        assert_ne!(without_policy.binding(), with_policy.binding());
        let mut changed_material_input = plan_input(identity.clone(), Vec::new());
        changed_material_input.managed_network_policy = Some(
            ManagedNetworkPolicyRef::new(
                identity.clone(),
                StableId::new("managed-network").unwrap(),
                1,
                ManagedNetworkPolicyBinding::from_bytes([2; 32]),
            )
            .unwrap(),
        );
        let changed_material = ForwardingPlan::new(changed_material_input).unwrap();
        assert_ne!(with_policy.binding(), changed_material.binding());
        assert!(
            with_policy
                .canonical_binding_bytes()
                .unwrap()
                .starts_with(b"access-runtime/plan-binding/v7\0")
        );

        let foreign = SnapshotIdentity::new();
        let mut foreign_input = plan_input(identity, Vec::new());
        foreign_input.managed_network_policy = Some(
            ManagedNetworkPolicyRef::new(
                foreign,
                StableId::new("managed-network").unwrap(),
                1,
                ManagedNetworkPolicyBinding::from_bytes([1; 32]),
            )
            .unwrap(),
        );
        assert!(matches!(
            ForwardingPlan::new(foreign_input),
            Err(ContractError::ForeignSnapshot)
        ));
    }

    #[test]
    fn plan_rejects_duplicate_credential_refs_at_distinct_destinations() {
        let identity = SnapshotIdentity::new();
        let credential =
            CredentialRef::new(identity.clone(), StableId::new("credential").unwrap(), 1).unwrap();
        let mutations = vec![
            CredentialMutation::custom_header(
                HeaderName::new("x-first-credential").unwrap(),
                credential.clone(),
                CredentialTransportRequirement::TlsRequired,
            )
            .unwrap(),
            CredentialMutation::custom_header(
                HeaderName::new("x-second-credential").unwrap(),
                credential,
                CredentialTransportRequirement::TlsRequired,
            )
            .unwrap(),
        ];

        assert!(matches!(
            ForwardingPlan::new(plan_input(identity, mutations)),
            Err(ContractError::InvalidContract)
        ));
    }

    #[test]
    fn plan_rejects_duplicate_credential_destinations() {
        let duplicate_authorization = {
            let identity = SnapshotIdentity::new();
            let bearer = CredentialRef::new(
                identity.clone(),
                StableId::new("bearer-credential").unwrap(),
                1,
            )
            .unwrap();
            let password = CredentialRef::new(
                identity.clone(),
                StableId::new("basic-password").unwrap(),
                1,
            )
            .unwrap();
            ForwardingPlan::new(plan_input(
                identity,
                vec![
                    CredentialMutation::bearer(bearer, CredentialTransportRequirement::TlsRequired),
                    CredentialMutation::basic(
                        "user",
                        password,
                        CredentialTransportRequirement::TlsRequired,
                    )
                    .unwrap(),
                ],
            ))
        };
        assert!(matches!(
            duplicate_authorization,
            Err(ContractError::InvalidContract)
        ));

        let duplicate_custom_header = {
            let identity = SnapshotIdentity::new();
            let first = CredentialRef::new(
                identity.clone(),
                StableId::new("first-credential").unwrap(),
                1,
            )
            .unwrap();
            let second = CredentialRef::new(
                identity.clone(),
                StableId::new("second-credential").unwrap(),
                1,
            )
            .unwrap();
            let destination = HeaderName::new("x-shared-credential").unwrap();
            ForwardingPlan::new(plan_input(
                identity,
                vec![
                    CredentialMutation::custom_header(
                        destination.clone(),
                        first,
                        CredentialTransportRequirement::TlsRequired,
                    )
                    .unwrap(),
                    CredentialMutation::custom_header(
                        destination,
                        second,
                        CredentialTransportRequirement::TlsRequired,
                    )
                    .unwrap(),
                ],
            ))
        };
        assert!(matches!(
            duplicate_custom_header,
            Err(ContractError::InvalidContract)
        ));
    }

    #[test]
    fn plan_rejects_ordinary_mutation_at_custom_credential_destination() {
        let identity = SnapshotIdentity::new();
        let credential =
            CredentialRef::new(identity.clone(), StableId::new("credential").unwrap(), 1).unwrap();
        assert!(matches!(
            CredentialMutation::custom_header(
                HeaderName::new("proxy-authenticate").unwrap(),
                credential.clone(),
                CredentialTransportRequirement::TlsRequired,
            ),
            Err(ContractError::InvalidContract)
        ));
        let destination = HeaderName::new("x-identity-token").unwrap();
        let limits = BodyLimits::new(1024, 2048, 4, 1, 512, 0, 0).unwrap();
        let input = ForwardingPlanInput {
            snapshot_identity: identity,
            request_binding: request_binding(),
            origin: example_url(),
            route: Route::direct_origin(),
            origin_protocol: HttpProtocol::Http1,
            origin_security: TransportSecurity::Tls(ClientTlsIntent::new(
                CanonicalHost::new("example.test").unwrap(),
                TlsTrust::SystemRoots,
            )),
            managed_network_policy: None,
            timeouts: StageTimeouts::new(1000, 1000, 1000, 1000).unwrap(),
            request_body: RequestBodyPolicy::new(
                crate::BodyRepresentation::PreservedContentCoded,
                limits,
                TrailerPolicy::Deny,
            )
            .unwrap(),
            response: ResponsePolicy::new(limits, 1000, RedirectPolicy::ReturnToCaller).unwrap(),
            request_mutation_batches: vec![
                HeaderMutationBatch::new(vec![
                    HeaderMutation::set(
                        crate::HeaderMutationCondition::Always,
                        destination.clone(),
                        vec![HeaderValue::new(b"literal".to_vec()).unwrap()],
                    )
                    .unwrap(),
                ])
                .unwrap(),
            ],
            response_mutation_batches: Vec::new(),
            redaction: None,
            capture: None,
            upgrade: UpgradePolicy::Deny,
            provenance: DecisionProvenance::new(
                PolicyGeneration::new(1).unwrap(),
                crate::EffectivePolicy::Default,
                DecisionReason::new(DecisionReasonCategory::Policy, 0),
                None,
            ),
            credential_mutations: vec![
                CredentialMutation::custom_header(
                    destination,
                    credential,
                    CredentialTransportRequirement::TlsRequired,
                )
                .unwrap(),
            ],
        };
        assert!(matches!(
            ForwardingPlan::new(input),
            Err(ContractError::InvalidContract)
        ));
    }

    #[test]
    fn plan_rejects_aggregate_mutation_encoding_above_envelope_bound() {
        let identity = SnapshotIdentity::new();
        let mut input = plan_input(identity, Vec::new());
        input.request_mutation_batches = vec![
            HeaderMutationBatch::new(
                (0..17)
                    .map(|index| {
                        HeaderMutation::set(
                            crate::HeaderMutationCondition::Always,
                            HeaderName::new(format!("x-large-{index}")).unwrap(),
                            vec![HeaderValue::new(vec![b'a'; 64 * 1024]).unwrap()],
                        )
                        .unwrap()
                    })
                    .collect(),
            )
            .unwrap(),
        ];

        assert!(matches!(
            ForwardingPlan::new(input),
            Err(ContractError::InvalidLimit)
        ));
    }

    #[test]
    fn maximum_mutation_count_uses_amortized_canonical_growth() {
        let identity = SnapshotIdentity::new();
        let mut input = plan_input(identity, Vec::new());
        input.request_mutation_batches = vec![
            HeaderMutationBatch::new(
                (0..1_024)
                    .map(|_| {
                        HeaderMutation::set(
                            crate::HeaderMutationCondition::Always,
                            HeaderName::new("x-minimal").unwrap(),
                            vec![HeaderValue::new(Vec::new()).unwrap()],
                        )
                        .unwrap()
                    })
                    .collect(),
            )
            .unwrap(),
        ];

        let (bytes, reallocations) = encode_plan_binding_with_reallocations(&input).unwrap();
        assert!(bytes.len() < MAX_CANONICAL_BINDING_BYTES);
        assert!(
            reallocations <= 20,
            "observed {reallocations} reallocations"
        );
        assert!(ForwardingPlan::new(input).is_ok());
    }

    #[test]
    fn mutation_batch_boundaries_change_canonical_bytes_and_binding() {
        let identity = SnapshotIdentity::new();
        let first = HeaderMutation::remove(
            crate::HeaderMutationCondition::Always,
            HeaderName::new("x-first").unwrap(),
        )
        .unwrap();
        let second = HeaderMutation::remove(
            crate::HeaderMutationCondition::Always,
            HeaderName::new("x-second").unwrap(),
        )
        .unwrap();

        let mut grouped = plan_input(identity.clone(), Vec::new());
        grouped.request_mutation_batches =
            vec![HeaderMutationBatch::new(vec![first.clone(), second.clone()]).unwrap()];
        let grouped_bytes = encode_plan_binding(&grouped).unwrap();
        let grouped_binding = ForwardingPlan::new(grouped).unwrap().binding();

        let mut separated = plan_input(identity, Vec::new());
        separated.request_mutation_batches = vec![
            HeaderMutationBatch::new(vec![first]).unwrap(),
            HeaderMutationBatch::new(vec![second]).unwrap(),
        ];
        let separated_bytes = encode_plan_binding(&separated).unwrap();
        let separated_binding = ForwardingPlan::new(separated).unwrap().binding();

        assert_ne!(grouped_bytes, separated_bytes);
        assert_ne!(grouped_binding, separated_binding);
    }

    #[test]
    fn forwarding_plan_batch_section_bounds_are_exact() {
        let batch = HeaderMutationBatch::new(vec![
            HeaderMutation::remove(
                crate::HeaderMutationCondition::Always,
                HeaderName::new("x-test").unwrap(),
            )
            .unwrap(),
        ])
        .unwrap();

        let mut accepted = plan_input(SnapshotIdentity::new(), Vec::new());
        accepted.request_mutation_batches = vec![batch.clone(); 16];
        assert!(ForwardingPlan::new(accepted).is_ok());

        let mut rejected = plan_input(SnapshotIdentity::new(), Vec::new());
        rejected.request_mutation_batches = vec![batch; 17];
        assert!(matches!(
            ForwardingPlan::new(rejected),
            Err(ContractError::InvalidCollection)
        ));
    }
}
