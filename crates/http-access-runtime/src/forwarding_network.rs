use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

#[cfg(feature = "dev-harness")]
use http_access_types::DirectConnectEndpoint;
use http_access_types::{
    CanonicalAuthority, CanonicalUrl, DirectConnectTarget, HttpProtocol, HttpVersion,
    NamedDirectConnectEndpoint, Route,
};

use crate::{
    Clock, ForwardingCancellation, RuntimeError, RuntimeRequest, StandaloneExchange,
    managed_network::{ManagedEndpoint, ManagedNetworkPolicy},
};

const MAX_RESOLVED_ADDRESSES: usize = 256;
const CONTROL_CALLBACK_SUFFIX: &str = "/external-auth-callback";

/// Maximum number of protected listener binds accepted as static network facts.
///
/// This bounds storage and overlap checks independently of the product's
/// supported listener modes, including named origins and Access Flow listeners.
pub const MAX_FORWARDING_LISTENER_BINDS: usize = 512;
/// Maximum number of live interface addresses accepted in one checked snapshot.
pub const MAX_FORWARDING_LOCAL_ADDRESSES: usize = 4_096;
/// Maximum canonical byte length of the reserved control base path.
pub const MAX_FORWARDING_RESERVED_BASE_PATH_BYTES: usize =
    8 * 1_024 - CONTROL_CALLBACK_SUFFIX.len();

/// Maximum canonical endpoint mappings in one sealed development harness.
#[cfg(feature = "dev-harness")]
pub const MAX_FORWARDING_DEV_HARNESS_MAPPINGS: usize = 16;

type ResolveFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, ResolveError>> + Send + 'a>>;
type ConnectFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

trait DestinationResolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16, max_addresses: usize) -> ResolveFuture<'_>;
}

#[derive(Clone, Copy, Debug, Default)]
struct SystemDestinationResolver;

impl DestinationResolver for SystemDestinationResolver {
    fn resolve(&self, host: &str, port: u16, max_addresses: usize) -> ResolveFuture<'_> {
        let host = host.to_owned();
        Box::pin(async move {
            if max_addresses == 0 || max_addresses > MAX_RESOLVED_ADDRESSES {
                return Err(ResolveError::InvalidLimit);
            }
            let resolved = tokio::net::lookup_host((host, port))
                .await
                .map_err(|_| ResolveError::Lookup)?;
            let mut answers = Vec::new();
            answers
                .try_reserve_exact(max_addresses + 1)
                .map_err(|_| ResolveError::Allocation)?;
            for answer in resolved {
                let answer = normalize_endpoint(answer);
                if answers.contains(&answer) {
                    continue;
                }
                answers.push(answer);
                if answers.len() > max_addresses {
                    break;
                }
            }
            Ok(answers)
        })
    }
}

trait DestinationConnector: Send + Sync {
    type Stream: Send;

    fn connect(&self, endpoint: SocketAddr) -> ConnectFuture<'_, Self::Stream>;
    fn peer_addr(&self, stream: &Self::Stream) -> io::Result<SocketAddr>;
}

#[derive(Clone, Copy, Debug, Default)]
struct TcpDestinationConnector;

impl DestinationConnector for TcpDestinationConnector {
    type Stream = tokio::net::TcpStream;

    fn connect(&self, endpoint: SocketAddr) -> ConnectFuture<'_, Self::Stream> {
        Box::pin(tokio::net::TcpStream::connect(endpoint))
    }

    fn peer_addr(&self, stream: &Self::Stream) -> io::Result<SocketAddr> {
        stream.peer_addr()
    }
}

trait LocalAddressSource: Send + Sync {
    fn snapshot(&self) -> io::Result<LocalAddressSnapshot>;
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct LocalAddress {
    ip: IpAddr,
    scope_id: u32,
}

impl LocalAddress {
    fn new(ip: IpAddr, scope_id: u32) -> Self {
        let ip = canonical_ip(ip);
        let scope_id = match ip {
            IpAddr::V6(ip) if ip.is_unicast_link_local() => scope_id,
            _ => 0,
        };
        Self { ip, scope_id }
    }

    fn matches(self, endpoint: SocketAddr) -> bool {
        let endpoint = canonical_socket_addr(endpoint);
        if self.ip != endpoint.ip() {
            return false;
        }
        match endpoint {
            SocketAddr::V6(endpoint) if endpoint.ip().is_unicast_link_local() => {
                endpoint.scope_id() == 0 || endpoint.scope_id() == self.scope_id
            }
            _ => true,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct LocalAddressSnapshot {
    addresses: Vec<LocalAddress>,
}

impl LocalAddressSnapshot {
    fn checked(addresses: Vec<LocalAddress>) -> io::Result<Self> {
        if addresses.len() > MAX_FORWARDING_LOCAL_ADDRESSES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "live local address snapshot exceeds its checked limit",
            ));
        }
        Ok(Self { addresses })
    }

    fn contains(&self, endpoint: SocketAddr) -> bool {
        self.addresses
            .iter()
            .any(|address| address.matches(endpoint))
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct SystemLocalAddressSource;

impl LocalAddressSource for SystemLocalAddressSource {
    fn snapshot(&self) -> io::Result<LocalAddressSnapshot> {
        let interfaces = if_addrs::get_if_addrs()?;
        if interfaces.len() > MAX_FORWARDING_LOCAL_ADDRESSES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "live local address snapshot exceeds its checked limit",
            ));
        }
        let mut addresses = Vec::new();
        addresses
            .try_reserve_exact(interfaces.len())
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    format!("cannot reserve local address snapshot: {error}"),
                )
            })?;
        for interface in interfaces {
            let scope_id = match interface.ip() {
                IpAddr::V6(ip) if ip.is_unicast_link_local() => {
                    interface.index.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "link-local IPv6 interface has no interface index",
                        )
                    })?
                }
                _ => 0,
            };
            addresses.push(LocalAddress::new(interface.ip(), scope_id));
        }
        LocalAddressSnapshot::checked(addresses)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DestinationRoute {
    Direct,
    Parent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DestinationTarget {
    route: DestinationRoute,
    resolution_host: String,
    resolution_port: u16,
    semantic_authority: String,
    semantic_path: String,
    literal_origin: Option<SocketAddr>,
}

impl DestinationTarget {
    fn direct(target: &DirectConnectTarget, origin: &CanonicalUrl) -> Self {
        match target {
            DirectConnectTarget::Origin => Self::from_url(DestinationRoute::Direct, origin),
            DirectConnectTarget::Endpoint(endpoint) => Self {
                route: DestinationRoute::Direct,
                resolution_host: endpoint.endpoint().host().as_str().to_owned(),
                resolution_port: endpoint.endpoint().port().get(),
                semantic_authority: origin.authority().as_str().to_owned(),
                semantic_path: origin.path().to_owned(),
                literal_origin: literal_endpoint(origin),
            },
            DirectConnectTarget::SelectedPoolMember(selected) => Self {
                route: DestinationRoute::Direct,
                resolution_host: selected.endpoint().endpoint().host().as_str().to_owned(),
                resolution_port: selected.endpoint().endpoint().port().get(),
                semantic_authority: origin.authority().as_str().to_owned(),
                semantic_path: origin.path().to_owned(),
                literal_origin: literal_endpoint(origin),
            },
        }
    }

    fn parent(parent_hop: &CanonicalAuthority, origin: &CanonicalUrl) -> Self {
        Self {
            route: DestinationRoute::Parent,
            resolution_host: parent_hop.host().as_str().to_owned(),
            resolution_port: parent_hop.effective_port(),
            semantic_authority: origin.authority().as_str().to_owned(),
            semantic_path: origin.path().to_owned(),
            literal_origin: literal_endpoint(origin),
        }
    }

    fn endpoint_probe(endpoint: &NamedDirectConnectEndpoint, path: &str) -> Self {
        let authority = endpoint
            .upstream_authority()
            .expect("checked endpoint probe inputs always carry upstream authority")
            .host()
            .as_str()
            .to_owned();
        let literal_origin =
            endpoint.endpoint().host().as_str().parse().ok().map(|ip| {
                normalize_endpoint(SocketAddr::new(ip, endpoint.endpoint().port().get()))
            });
        Self {
            route: DestinationRoute::Direct,
            resolution_host: endpoint.endpoint().host().as_str().to_owned(),
            resolution_port: endpoint.endpoint().port().get(),
            semantic_authority: authority,
            semantic_path: path.to_owned(),
            literal_origin,
        }
    }

    fn from_url(route: DestinationRoute, url: &CanonicalUrl) -> Self {
        Self {
            route,
            resolution_host: url.authority().host().as_str().to_owned(),
            resolution_port: url.authority().effective_port(),
            semantic_authority: url.authority().as_str().to_owned(),
            semantic_path: url.path().to_owned(),
            literal_origin: literal_endpoint(url),
        }
    }
}

fn literal_endpoint(url: &CanonicalUrl) -> Option<SocketAddr> {
    url.authority()
        .host()
        .as_str()
        .parse()
        .ok()
        .map(|ip| normalize_endpoint(SocketAddr::new(ip, url.authority().effective_port())))
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ReservedControlSubtree {
    canonical_authority: String,
    canonical_base_path: String,
}

impl ReservedControlSubtree {
    fn contains(&self, target: &DestinationTarget) -> bool {
        if self.canonical_authority != target.semantic_authority {
            return false;
        }
        let base = self.canonical_base_path.as_str();
        target.semantic_path == base
            || base == "/"
            || target
                .semantic_path
                .strip_prefix(base)
                .is_some_and(|suffix| suffix.starts_with('/'))
    }
}

/// Immutable checked process-wide facts that protect listener and control destinations.
pub struct ForwardingNetworkFacts {
    listener_binds: Box<[SocketAddr]>,
    control_bind: Option<SocketAddr>,
    reserved_control: Option<ReservedControlSubtree>,
}

impl fmt::Debug for ForwardingNetworkFacts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ForwardingNetworkFacts")
            .field("listener_count", &self.listener_binds.len())
            .field("control_present", &self.control_bind.is_some())
            .field("reserved_control_present", &self.reserved_control.is_some())
            .finish()
    }
}

impl ForwardingNetworkFacts {
    /// Checks canonical static forwarding protections.
    ///
    /// `reserved_control_url` and `reserved_control_base_path` must either both
    /// be absent or identify the exact `<base>/external-auth-callback` route.
    /// The reserved route may share a listener or have its own control bind.
    ///
    /// # Errors
    ///
    /// Rejects zero-port, excess, or overlapping listener binds, an invalid
    /// control bind, or inconsistent reserved-control inputs.
    pub fn new(
        listener_binds: Vec<SocketAddr>,
        control_bind: Option<SocketAddr>,
        reserved_control_url: Option<CanonicalUrl>,
        reserved_control_base_path: Option<String>,
    ) -> Result<Self, ForwardingNetworkError> {
        if listener_binds.len() > MAX_FORWARDING_LISTENER_BINDS {
            return Err(ForwardingNetworkError::LimitExceeded);
        }
        let mut normalized = Vec::new();
        normalized
            .try_reserve_exact(listener_binds.len())
            .map_err(|_| ForwardingNetworkError::LimitExceeded)?;
        normalized.extend(listener_binds.into_iter().map(normalize_endpoint));
        if normalized.iter().any(|bind| bind.port() == 0)
            || normalized.iter().enumerate().any(|(index, bind)| {
                normalized[index + 1..]
                    .iter()
                    .any(|other| socket_binds_overlap(*bind, *other))
            })
        {
            return Err(ForwardingNetworkError::InvalidFacts);
        }
        let control_bind = control_bind.map(normalize_endpoint);
        if control_bind.is_some_and(|control| {
            control.port() == 0
                || control.ip().is_unspecified()
                || normalized
                    .iter()
                    .any(|listener| socket_binds_overlap(control, *listener))
        }) {
            return Err(ForwardingNetworkError::InvalidFacts);
        }
        let reserved_control = match (reserved_control_url, reserved_control_base_path) {
            (None, None) => None,
            (Some(url), Some(base)) => {
                let base = normalize_base_path(base)?;
                let expected = if base == "/" {
                    CONTROL_CALLBACK_SUFFIX.to_owned()
                } else {
                    format!("{base}{CONTROL_CALLBACK_SUFFIX}")
                };
                if url.path() != expected
                    || url.query().is_some()
                    || (control_bind.is_none() && normalized.is_empty())
                {
                    return Err(ForwardingNetworkError::InvalidFacts);
                }
                Some(ReservedControlSubtree {
                    canonical_authority: url.authority().as_str().to_owned(),
                    canonical_base_path: base,
                })
            }
            _ => return Err(ForwardingNetworkError::InvalidFacts),
        };
        Ok(Self {
            listener_binds: normalized.into_boxed_slice(),
            control_bind,
            reserved_control,
        })
    }
}

fn normalize_base_path(mut base: String) -> Result<String, ForwardingNetworkError> {
    if base.len() > MAX_FORWARDING_RESERVED_BASE_PATH_BYTES {
        return Err(ForwardingNetworkError::LimitExceeded);
    }
    if !base.starts_with('/') || base.contains('?') || base.contains('#') {
        return Err(ForwardingNetworkError::InvalidFacts);
    }
    while base.len() > 1 && base.ends_with('/') {
        base.pop();
    }
    Ok(base)
}

/// Sanitized forwarding-network failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ForwardingNetworkError {
    /// Resolution was cancelled by the exact request owner.
    #[error("forwarding target resolution was cancelled")]
    Cancelled,
    /// The exact request deadline elapsed during resolution.
    #[error("forwarding target resolution deadline elapsed")]
    DeadlineExceeded,
    /// Static listener, control, or reserved-route facts are inconsistent.
    #[error("forwarding network facts are invalid")]
    InvalidFacts,
    /// The target or route shape is invalid.
    #[error("forwarding target is invalid")]
    InvalidTarget,
    /// The target identifies a reserved control route.
    #[error("forwarding target is reserved")]
    ReservedControl,
    /// The target resolves to a protected endpoint.
    #[error("forwarding target is protected")]
    ProtectedDestination,
    /// An opaque target token belongs to another guard or request route.
    #[error("forwarding target binding does not match")]
    BindingMismatch,
    /// DNS or live local-address inspection failed.
    #[error("forwarding target resolution failed")]
    ResolutionFailed,
    /// A checked collection or allocation limit was exceeded.
    #[error("forwarding network limit exceeded")]
    LimitExceeded,
    /// Dialing or peer inspection failed.
    #[error("forwarding connection failed")]
    ConnectionFailed,
}

/// Process-wide forwarding network owner with private resolver and live-address sources.
pub struct ForwardingNetworkGuard {
    brand: Arc<()>,
    facts: ForwardingNetworkFacts,
    resolver: Arc<dyn DestinationResolver>,
    local_addresses: Arc<dyn LocalAddressSource>,
    local_parent_grant: Option<LocalParentGrant>,
}

struct LocalParentGrant {
    host: String,
    port: u16,
    endpoint: SocketAddr,
}

impl fmt::Debug for ForwardingNetworkGuard {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ForwardingNetworkGuard")
            .field("facts", &self.facts)
            .finish_non_exhaustive()
    }
}

impl ForwardingNetworkGuard {
    /// Creates the production guard backed by system DNS and live interface enumeration.
    #[must_use]
    pub fn system(facts: ForwardingNetworkFacts) -> Self {
        Self {
            brand: Arc::new(()),
            facts,
            resolver: Arc::new(SystemDestinationResolver),
            local_addresses: Arc::new(SystemLocalAddressSource),
            local_parent_grant: None,
        }
    }

    #[cfg(test)]
    fn with_sources(
        facts: ForwardingNetworkFacts,
        resolver: Arc<dyn DestinationResolver>,
        local_addresses: Arc<dyn LocalAddressSource>,
    ) -> Self {
        Self {
            brand: Arc::new(()),
            facts,
            resolver,
            local_addresses,
            local_parent_grant: None,
        }
    }

    /// Performs synchronous checks of the logical origin without resolving or
    /// selecting an egress route.
    ///
    /// This protects reserved control subtrees and literal listener/control
    /// destinations before an external policy provider can observe the
    /// request. Physical route and endpoint checks remain in [`Self::preflight`]
    /// after the terminal allow decision selects the exact route.
    ///
    /// # Errors
    ///
    /// Rejects reserved control targets, protected literal logical origins, or
    /// unavailable live interface facts.
    pub fn preflight_semantic_origin(
        &self,
        canonical: &CanonicalUrl,
    ) -> Result<(), ForwardingNetworkError> {
        self.preflight_destination(&DestinationTarget::from_url(
            DestinationRoute::Direct,
            canonical,
        ))
    }

    /// Performs synchronous checks of the selected physical route and endpoint.
    ///
    /// # Errors
    ///
    /// Rejects malformed parent routes, reserved control targets, protected
    /// literal endpoints, or unavailable live interface facts.
    pub fn preflight(
        &self,
        canonical: &CanonicalUrl,
        ingress_protocol: HttpProtocol,
        origin_protocol: HttpProtocol,
        route: &Route,
    ) -> Result<ForwardingTargetPreflight, ForwardingNetworkError> {
        let destination = match route {
            Route::Direct { target } => DestinationTarget::direct(target, canonical),
            Route::GenericParent { target, .. } | Route::AclProxyParent { target, .. } => {
                if target.path() != "/" || target.query().is_some() {
                    return Err(ForwardingNetworkError::InvalidTarget);
                }
                DestinationTarget::parent(target.authority(), canonical)
            }
        };
        self.preflight_destination(&destination)?;
        Ok(ForwardingTargetPreflight {
            canonical_url: canonical.as_str().to_owned(),
            ingress_protocol,
            origin_protocol,
            route: route.clone(),
            brand: Arc::clone(&self.brand),
            destination,
        })
    }

    fn preflight_destination(
        &self,
        target: &DestinationTarget,
    ) -> Result<(), ForwardingNetworkError> {
        if self
            .facts
            .reserved_control
            .as_ref()
            .is_some_and(|reserved| reserved.contains(target))
        {
            return Err(ForwardingNetworkError::ReservedControl);
        }
        if target.route == DestinationRoute::Parent {
            if self
                .facts
                .control_bind
                .is_some_and(|control| target.literal_origin == Some(control))
            {
                return Err(ForwardingNetworkError::ProtectedDestination);
            }
            if let Some(origin) = target.literal_origin {
                let snapshot = self.local_snapshot()?;
                self.validate(DestinationRoute::Direct, origin, &snapshot, None)?;
            }
        }
        if let Ok(ip) = target.resolution_host.parse() {
            let endpoint = normalize_endpoint(SocketAddr::new(ip, target.resolution_port));
            let snapshot = self.local_snapshot()?;
            self.validate(target.route, endpoint, &snapshot, Some(target))?;
        }
        Ok(())
    }

    /// Completes exactly one bounded resolution for a request-bound target.
    ///
    /// # Errors
    ///
    /// Rejects foreign tokens, cancellation, deadline expiry, failed or empty
    /// resolution, excess or mixed protected answers, and unavailable live
    /// interface facts. Transport paths require generation-bound resolution
    /// through [`crate::ForwardingExecutor::resolve_with_health_permit`].
    pub async fn resolve(
        &self,
        prepared: PreparedForwardingTarget,
        cancellation: &ForwardingCancellation,
    ) -> Result<ResolvedForwardingTarget, ForwardingNetworkError> {
        self.resolve_checked(prepared, cancellation, &mut None, None)
            .await
    }

    pub(crate) async fn resolve_checked(
        &self,
        prepared: PreparedForwardingTarget,
        cancellation: &ForwardingCancellation,
        health_permit: &mut Option<crate::endpoint_health::RequestHealthPermit>,
        executor: Option<&crate::ForwardingExecutor>,
    ) -> Result<ResolvedForwardingTarget, ForwardingNetworkError> {
        if !Arc::ptr_eq(&prepared.brand, &self.brand) {
            return Err(ForwardingNetworkError::BindingMismatch);
        }
        let requires_admission = prepared
            .route
            .direct_target()
            .and_then(DirectConnectTarget::named_endpoint)
            .is_some_and(|endpoint| endpoint.transport_pool_id().is_some());
        let admission = if let Some(executor) = executor {
            if !executor.allows_resolution(
                &prepared.route,
                prepared.origin_protocol,
                health_permit.as_ref(),
            ) {
                return Err(ForwardingNetworkError::BindingMismatch);
            }
            health_permit
                .as_ref()
                .map(|permit| (Arc::clone(&executor.identity), permit.request_identity()))
        } else if requires_admission || health_permit.is_some() {
            return Err(ForwardingNetworkError::BindingMismatch);
        } else {
            None
        };
        let addresses = self
            .resolve_destination(
                &prepared.destination,
                cancellation,
                prepared.clock.as_ref(),
                prepared.absolute_deadline_millis,
            )
            .await;
        let addresses = match addresses {
            Ok(addresses) => addresses,
            Err(error) => {
                if let Some(permit) = health_permit.take() {
                    let _ = permit.complete(classify_endpoint_resolution_error(error));
                }
                return Err(error);
            }
        };
        Ok(ResolvedForwardingTarget {
            admission,
            canonical_url: prepared.canonical_url,
            ingress_protocol: prepared.ingress_protocol,
            origin_protocol: prepared.origin_protocol,
            route: prepared.route,
            brand: prepared.brand,
            request_brand: prepared.request_brand,
            destination: prepared.destination,
            addresses,
            cancellation: cancellation.clone(),
        })
    }

    pub(crate) async fn resolve_endpoint_probe(
        &self,
        input: &crate::EndpointProbeInput,
        cancellation: &ForwardingCancellation,
        clock: &dyn Clock,
        absolute_deadline_millis: u64,
    ) -> Result<ResolvedEndpointProbeTarget, ForwardingNetworkError> {
        let destination = DestinationTarget::endpoint_probe(input.endpoint(), input.path());
        self.preflight_destination(&destination)?;
        let addresses = self
            .resolve_destination(&destination, cancellation, clock, absolute_deadline_millis)
            .await?;
        Ok(ResolvedEndpointProbeTarget {
            brand: Arc::clone(&self.brand),
            destination,
            addresses,
        })
    }

    async fn resolve_destination(
        &self,
        destination: &DestinationTarget,
        cancellation: &ForwardingCancellation,
        clock: &dyn Clock,
        absolute_deadline_millis: u64,
    ) -> Result<Vec<SocketAddr>, ForwardingNetworkError> {
        if cancellation.is_cancelled() {
            return Err(ForwardingNetworkError::Cancelled);
        }
        if clock.monotonic_millis() >= absolute_deadline_millis {
            return Err(ForwardingNetworkError::DeadlineExceeded);
        }
        let answers = if let Ok(ip) = destination.resolution_host.parse() {
            vec![normalize_endpoint(SocketAddr::new(
                ip,
                destination.resolution_port,
            ))]
        } else {
            let resolution = self.resolver.resolve(
                &destination.resolution_host,
                destination.resolution_port,
                MAX_RESOLVED_ADDRESSES,
            );
            let cancelled = cancellation.cancelled();
            let deadline = clock.sleep_until(absolute_deadline_millis);
            tokio::pin!(resolution);
            tokio::pin!(cancelled);
            tokio::pin!(deadline);
            tokio::select! {
                biased;
                () = &mut cancelled => return Err(ForwardingNetworkError::Cancelled),
                () = &mut deadline => return Err(ForwardingNetworkError::DeadlineExceeded),
                result = &mut resolution => result,
            }
            .map_err(|_| ForwardingNetworkError::ResolutionFailed)?
        };
        if cancellation.is_cancelled() {
            return Err(ForwardingNetworkError::Cancelled);
        }
        if clock.monotonic_millis() >= absolute_deadline_millis {
            return Err(ForwardingNetworkError::DeadlineExceeded);
        }
        let mut addresses = Vec::new();
        addresses
            .try_reserve_exact(MAX_RESOLVED_ADDRESSES + 1)
            .map_err(|_| ForwardingNetworkError::LimitExceeded)?;
        for answer in answers {
            let answer = normalize_endpoint(answer);
            if !addresses.contains(&answer) {
                if addresses.len() == MAX_RESOLVED_ADDRESSES {
                    return Err(ForwardingNetworkError::LimitExceeded);
                }
                addresses.push(answer);
            }
        }
        if addresses.is_empty() {
            return Err(ForwardingNetworkError::ResolutionFailed);
        }
        let snapshot = self.local_snapshot()?;
        for &address in &addresses {
            self.validate(destination.route, address, &snapshot, Some(destination))?;
        }
        Ok(addresses)
    }

    fn local_snapshot(&self) -> Result<LocalAddressSnapshot, ForwardingNetworkError> {
        self.local_addresses
            .snapshot()
            .map_err(|_| ForwardingNetworkError::ResolutionFailed)
    }

    fn validate(
        &self,
        route: DestinationRoute,
        endpoint: SocketAddr,
        local: &LocalAddressSnapshot,
        target: Option<&DestinationTarget>,
    ) -> Result<(), ForwardingNetworkError> {
        let endpoint = normalize_endpoint(endpoint);
        if matches!(
            endpoint,
            SocketAddr::V6(address)
                if address.ip().is_unicast_link_local() && address.scope_id() == 0
        ) || endpoint.ip().is_unspecified()
        {
            return Err(ForwardingNetworkError::ProtectedDestination);
        }
        if self.facts.control_bind.is_some_and(|bind| endpoint == bind) {
            return Err(ForwardingNetworkError::ProtectedDestination);
        }
        for &bind in &self.facts.listener_binds {
            let protected = if bind.ip().is_unspecified() {
                bind.port() == endpoint.port()
                    && (endpoint.ip().is_loopback() || local.contains(endpoint))
            } else {
                bind == endpoint
            };
            if protected {
                return Err(ForwardingNetworkError::ProtectedDestination);
            }
        }
        let local_parent_granted = self.local_parent_grant.as_ref().is_some_and(|grant| {
            target.is_some_and(|target| {
                target.route == DestinationRoute::Parent
                    && target.resolution_host == grant.host
                    && target.resolution_port == grant.port
                    && endpoint == grant.endpoint
            })
        });
        if route == DestinationRoute::Parent
            && !local_parent_granted
            && (endpoint.ip().is_loopback() || local.contains(endpoint))
        {
            return Err(ForwardingNetworkError::ProtectedDestination);
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub(crate) async fn connect(
        &self,
        resolved: ResolvedForwardingTarget,
    ) -> Result<ConnectedForwardingTarget<tokio::net::TcpStream>, ForwardingNetworkError> {
        self.connect_with(resolved, &TcpDestinationConnector).await
    }

    pub(crate) async fn connect_endpoint_probe(
        &self,
        resolved: ResolvedEndpointProbeTarget,
    ) -> Result<tokio::net::TcpStream, ForwardingNetworkError> {
        if !Arc::ptr_eq(&resolved.brand, &self.brand) {
            return Err(ForwardingNetworkError::BindingMismatch);
        }
        let mut attempted = false;
        for candidate in resolved.addresses {
            let before = self.local_snapshot()?;
            self.validate(
                resolved.destination.route,
                candidate,
                &before,
                Some(&resolved.destination),
            )?;
            attempted = true;
            let Ok(stream) = TcpDestinationConnector.connect(candidate).await else {
                continue;
            };
            let peer = TcpDestinationConnector
                .peer_addr(&stream)
                .map(normalize_endpoint)
                .map_err(|_| ForwardingNetworkError::ConnectionFailed)?;
            let after = self.local_snapshot()?;
            self.validate(
                resolved.destination.route,
                peer,
                &after,
                Some(&resolved.destination),
            )?;
            if peer != candidate {
                return Err(ForwardingNetworkError::ConnectionFailed);
            }
            return Ok(stream);
        }
        debug_assert!(attempted, "resolved targets always contain an address");
        Err(ForwardingNetworkError::ConnectionFailed)
    }

    async fn connect_with<C: DestinationConnector>(
        &self,
        resolved: ResolvedForwardingTarget,
        connector: &C,
    ) -> Result<ConnectedForwardingTarget<C::Stream>, ForwardingNetworkError> {
        if !Arc::ptr_eq(&resolved.brand, &self.brand) {
            return Err(ForwardingNetworkError::BindingMismatch);
        }
        let mut attempted = false;
        for candidate in resolved.addresses {
            let before = self.local_snapshot()?;
            self.validate(
                resolved.destination.route,
                candidate,
                &before,
                Some(&resolved.destination),
            )?;
            attempted = true;
            let Ok(stream) = connector.connect(candidate).await else {
                continue;
            };
            let peer = connector
                .peer_addr(&stream)
                .map(normalize_endpoint)
                .map_err(|_| ForwardingNetworkError::ConnectionFailed)?;
            let after = self.local_snapshot()?;
            self.validate(
                resolved.destination.route,
                peer,
                &after,
                Some(&resolved.destination),
            )?;
            if peer != candidate {
                return Err(ForwardingNetworkError::ConnectionFailed);
            }
            return Ok(ConnectedForwardingTarget {
                canonical_url: resolved.canonical_url,
                ingress_protocol: resolved.ingress_protocol,
                origin_protocol: resolved.origin_protocol,
                route: resolved.route,
                brand: resolved.brand,
                stream,
            });
        }
        debug_assert!(attempted, "resolved targets always contain an address");
        Err(ForwardingNetworkError::ConnectionFailed)
    }
}

/// Classifies a terminal pre-execution network result without inferring from
/// the sanitized client response.
#[must_use]
pub const fn classify_endpoint_resolution_error(
    error: ForwardingNetworkError,
) -> crate::endpoint_health::PassiveAttemptOutcome {
    use crate::endpoint_health::{
        PassiveAttemptOutcome, PassiveEndpointFailure, PassiveIgnoredOutcome,
    };
    match error {
        ForwardingNetworkError::ResolutionFailed | ForwardingNetworkError::DeadlineExceeded => {
            PassiveAttemptOutcome::EndpointFailure(PassiveEndpointFailure::Resolution)
        }
        ForwardingNetworkError::ProtectedDestination | ForwardingNetworkError::ReservedControl => {
            PassiveAttemptOutcome::EndpointFailure(PassiveEndpointFailure::DestinationValidation)
        }
        ForwardingNetworkError::Cancelled => {
            PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::Client)
        }
        ForwardingNetworkError::LimitExceeded => {
            PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::Capacity)
        }
        ForwardingNetworkError::ConnectionFailed => {
            PassiveAttemptOutcome::EndpointFailure(PassiveEndpointFailure::Connect)
        }
        ForwardingNetworkError::InvalidFacts
        | ForwardingNetworkError::InvalidTarget
        | ForwardingNetworkError::BindingMismatch => {
            PassiveAttemptOutcome::Ignored(PassiveIgnoredOutcome::LocalAdmission)
        }
    }
}

#[allow(dead_code)]
pub(crate) struct ManagedNetworkConnector {
    brand: Arc<()>,
    policy: Arc<ManagedNetworkPolicy>,
    resolver: Arc<dyn DestinationResolver>,
    local_addresses: Arc<dyn LocalAddressSource>,
}

#[allow(dead_code)]
impl ManagedNetworkConnector {
    pub(crate) fn system(policy: Arc<ManagedNetworkPolicy>) -> Self {
        Self {
            brand: Arc::new(()),
            policy,
            resolver: Arc::new(SystemDestinationResolver),
            local_addresses: Arc::new(SystemLocalAddressSource),
        }
    }

    #[cfg(test)]
    fn with_sources(
        policy: Arc<ManagedNetworkPolicy>,
        resolver: Arc<dyn DestinationResolver>,
        local_addresses: Arc<dyn LocalAddressSource>,
    ) -> Self {
        Self {
            brand: Arc::new(()),
            policy,
            resolver,
            local_addresses,
        }
    }

    pub(crate) async fn resolve_and_pin(
        &self,
        origin: &CanonicalUrl,
        clock: Arc<dyn Clock>,
        absolute_deadline_millis: u64,
        cancellation: &ForwardingCancellation,
    ) -> Result<PinnedManagedTarget, ForwardingNetworkError> {
        check_managed_live(clock.as_ref(), absolute_deadline_millis, cancellation)?;
        let port = origin.authority().effective_port();
        let answers = if let Some(literal) = literal_endpoint(origin) {
            vec![literal]
        } else {
            let resolution = self.resolver.resolve(
                origin.authority().host().as_str(),
                port,
                MAX_RESOLVED_ADDRESSES,
            );
            let cancelled = cancellation.cancelled();
            let deadline = clock.sleep_until(absolute_deadline_millis);
            tokio::pin!(resolution);
            tokio::pin!(cancelled);
            tokio::pin!(deadline);
            tokio::select! {
                biased;
                () = &mut cancelled => return Err(ForwardingNetworkError::Cancelled),
                () = &mut deadline => return Err(ForwardingNetworkError::DeadlineExceeded),
                result = &mut resolution => result,
            }
            .map_err(|_| ForwardingNetworkError::ResolutionFailed)?
        };
        check_managed_live(clock.as_ref(), absolute_deadline_millis, cancellation)?;
        let answers = bounded_unique_answers(answers, port)?;
        let local = self.local_snapshot()?;
        let validated = self
            .policy
            .validate_answer_set(&answers, |endpoint| local.contains(endpoint))
            .map_err(map_managed_policy_error)?;
        check_managed_live(clock.as_ref(), absolute_deadline_millis, cancellation)?;
        let Some(selected) = validated.first().map(|endpoint| endpoint.socket_addr()) else {
            return Err(ForwardingNetworkError::ResolutionFailed);
        };
        Ok(PinnedManagedTarget {
            brand: Arc::clone(&self.brand),
            policy: Arc::clone(&self.policy),
            canonical_url: origin.as_str().to_owned(),
            selected,
            clock,
            absolute_deadline_millis,
            cancellation: cancellation.clone(),
        })
    }

    pub(crate) async fn connect(
        &self,
        pinned: PinnedManagedTarget,
    ) -> Result<ConnectedManagedTarget<tokio::net::TcpStream>, ForwardingNetworkError> {
        self.connect_with(pinned, &TcpDestinationConnector).await
    }

    async fn connect_with<C: DestinationConnector>(
        &self,
        pinned: PinnedManagedTarget,
        connector: &C,
    ) -> Result<ConnectedManagedTarget<C::Stream>, ForwardingNetworkError> {
        if !Arc::ptr_eq(&pinned.brand, &self.brand) || !Arc::ptr_eq(&pinned.policy, &self.policy) {
            return Err(ForwardingNetworkError::BindingMismatch);
        }
        check_managed_live(
            pinned.clock.as_ref(),
            pinned.absolute_deadline_millis,
            &pinned.cancellation,
        )?;
        let before = self.local_snapshot()?;
        self.policy
            .validate_endpoint(pinned.selected, before.contains(pinned.selected))
            .map_err(map_managed_policy_error)?;
        check_managed_live(
            pinned.clock.as_ref(),
            pinned.absolute_deadline_millis,
            &pinned.cancellation,
        )?;

        let connecting = connector.connect(pinned.selected);
        let cancelled = pinned.cancellation.cancelled();
        let deadline = pinned.clock.sleep_until(pinned.absolute_deadline_millis);
        tokio::pin!(connecting);
        tokio::pin!(cancelled);
        tokio::pin!(deadline);
        let stream = tokio::select! {
            biased;
            () = &mut cancelled => return Err(ForwardingNetworkError::Cancelled),
            () = &mut deadline => return Err(ForwardingNetworkError::DeadlineExceeded),
            result = &mut connecting => result,
        }
        .map_err(|_| ForwardingNetworkError::ConnectionFailed)?;
        check_managed_live(
            pinned.clock.as_ref(),
            pinned.absolute_deadline_millis,
            &pinned.cancellation,
        )?;
        let peer = connector
            .peer_addr(&stream)
            .map(normalize_endpoint)
            .map_err(|_| ForwardingNetworkError::ConnectionFailed)?;
        let after = self.local_snapshot()?;
        self.policy
            .validate_endpoint(peer, after.contains(peer))
            .map_err(map_managed_policy_error)?;
        check_managed_live(
            pinned.clock.as_ref(),
            pinned.absolute_deadline_millis,
            &pinned.cancellation,
        )?;
        if peer != pinned.selected {
            return Err(ForwardingNetworkError::ConnectionFailed);
        }
        Ok(ConnectedManagedTarget {
            policy: pinned.policy,
            canonical_url: pinned.canonical_url,
            selected_peer: peer,
            stream,
        })
    }

    fn local_snapshot(&self) -> Result<LocalAddressSnapshot, ForwardingNetworkError> {
        self.local_addresses
            .snapshot()
            .map_err(|_| ForwardingNetworkError::ResolutionFailed)
    }
}

fn check_managed_live(
    clock: &dyn Clock,
    absolute_deadline_millis: u64,
    cancellation: &ForwardingCancellation,
) -> Result<(), ForwardingNetworkError> {
    if cancellation.is_cancelled() {
        Err(ForwardingNetworkError::Cancelled)
    } else if clock.monotonic_millis() >= absolute_deadline_millis {
        Err(ForwardingNetworkError::DeadlineExceeded)
    } else {
        Ok(())
    }
}

fn map_managed_policy_error(error: RuntimeError) -> ForwardingNetworkError {
    match error {
        RuntimeError::LimitExceeded => ForwardingNetworkError::LimitExceeded,
        _ => ForwardingNetworkError::ProtectedDestination,
    }
}

fn bounded_unique_answers(
    answers: Vec<SocketAddr>,
    expected_port: u16,
) -> Result<Vec<SocketAddr>, ForwardingNetworkError> {
    let mut normalized = Vec::new();
    normalized
        .try_reserve_exact(MAX_RESOLVED_ADDRESSES)
        .map_err(|_| ForwardingNetworkError::LimitExceeded)?;
    for answer in answers {
        if answer.port() != expected_port {
            return Err(ForwardingNetworkError::InvalidTarget);
        }
        let answer = ManagedEndpoint::new(answer)
            .map_err(|_| ForwardingNetworkError::ProtectedDestination)?
            .socket_addr();
        if !normalized.contains(&answer) {
            if normalized.len() == MAX_RESOLVED_ADDRESSES {
                return Err(ForwardingNetworkError::LimitExceeded);
            }
            normalized.push(answer);
        }
    }
    if normalized.is_empty() {
        return Err(ForwardingNetworkError::ResolutionFailed);
    }
    Ok(normalized)
}

#[allow(dead_code)]
pub(crate) struct PinnedManagedTarget {
    brand: Arc<()>,
    policy: Arc<ManagedNetworkPolicy>,
    canonical_url: String,
    selected: SocketAddr,
    clock: Arc<dyn Clock>,
    absolute_deadline_millis: u64,
    cancellation: ForwardingCancellation,
}

#[allow(dead_code)]
pub(crate) struct ConnectedManagedTarget<S> {
    policy: Arc<ManagedNetworkPolicy>,
    canonical_url: String,
    selected_peer: SocketAddr,
    stream: S,
}

#[allow(dead_code)]
impl<S> ConnectedManagedTarget<S> {
    pub(crate) const fn selected_peer(&self) -> SocketAddr {
        self.selected_peer
    }

    pub(crate) fn into_parts(self) -> (S, SocketAddr, String, Arc<ManagedNetworkPolicy>) {
        (
            self.stream,
            self.selected_peer,
            self.canonical_url,
            self.policy,
        )
    }
}

#[cfg(feature = "dev-harness")]
struct DevHarnessMapping {
    host: String,
    port: u16,
    endpoint: SocketAddr,
}

#[cfg(feature = "dev-harness")]
struct DevHarnessResolver {
    mappings: Box<[DevHarnessMapping]>,
}

#[cfg(feature = "dev-harness")]
impl DestinationResolver for DevHarnessResolver {
    fn resolve(&self, host: &str, port: u16, max_addresses: usize) -> ResolveFuture<'_> {
        let endpoint = self
            .mappings
            .iter()
            .find(|mapping| mapping.host == host && mapping.port == port)
            .map(|mapping| mapping.endpoint);
        Box::pin(async move {
            if max_addresses == 0 || max_addresses > MAX_RESOLVED_ADDRESSES {
                return Err(ResolveError::InvalidLimit);
            }
            endpoint.map_or_else(|| Err(ResolveError::Lookup), |endpoint| Ok(vec![endpoint]))
        })
    }
}

/// Sealed development-only network builder for portable forwarding tests.
///
/// The harness has no system-DNS fallback and exposes neither its resolver nor
/// connected streams. Each canonical authority maps to one caller-prebound
/// endpoint, and at most one exact endpoint may receive the standalone parent
/// loopback exception. It constructs only a standalone guard and has no API
/// that can construct or enter managed execution.
#[cfg(feature = "dev-harness")]
pub struct ForwardingDevHarness {
    facts: ForwardingNetworkFacts,
    mappings: Vec<DevHarnessMapping>,
    local_parent_grant: Option<LocalParentGrant>,
}

#[cfg(feature = "dev-harness")]
impl fmt::Debug for ForwardingDevHarness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ForwardingDevHarness")
            .field("mapping_count", &self.mappings.len())
            .field(
                "local_parent_grant_present",
                &self.local_parent_grant.is_some(),
            )
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "dev-harness")]
impl ForwardingDevHarness {
    /// Creates an ordinary checked response head for finite-response acceptance fixtures.
    ///
    /// # Errors
    /// Rejects informational statuses, invalid fields, and hop-by-hop headers
    /// using the same validation as an upstream ordinary response.
    pub fn response_head(
        version: http_access_types::HttpVersion,
        status: u16,
        headers: Vec<http_access_types::HeaderField>,
    ) -> Result<crate::ForwardingResponseHead, crate::RuntimeError> {
        crate::ForwardingResponseHead::ordinary(version, status, headers)
    }

    /// Starts one empty bounded harness from checked production-shaped facts.
    #[must_use]
    pub fn new(facts: ForwardingNetworkFacts) -> Self {
        Self {
            facts,
            mappings: Vec::new(),
            local_parent_grant: None,
        }
    }

    /// Adds one exact canonical-authority to prebound-endpoint mapping.
    ///
    /// # Errors
    ///
    /// Rejects an invalid endpoint, a duplicate authority, or an excess mapping.
    pub fn map_prebound(
        mut self,
        canonical: &CanonicalUrl,
        endpoint: SocketAddr,
    ) -> Result<Self, ForwardingNetworkError> {
        self.insert_mapping(canonical, endpoint)?;
        Ok(self)
    }

    /// Adds one exact direct-connect endpoint to prebound-endpoint mapping.
    ///
    /// # Errors
    ///
    /// Rejects an invalid endpoint, a duplicate physical authority, or an
    /// excess mapping. Literal-IP direct endpoints are dialed without resolver
    /// indirection and therefore cannot be remapped by this harness.
    pub fn map_direct_endpoint(
        mut self,
        direct: &DirectConnectEndpoint,
        endpoint: SocketAddr,
    ) -> Result<Self, ForwardingNetworkError> {
        if direct.host().as_str().parse::<IpAddr>().is_ok() {
            return Err(ForwardingNetworkError::InvalidTarget);
        }
        self.insert_host_port(direct.host().as_str(), direct.port().get(), endpoint)?;
        Ok(self)
    }

    /// Adds and grants one exact standalone local-parent mapping.
    ///
    /// # Errors
    ///
    /// Rejects a non-root parent URL, an invalid or duplicate mapping, a second
    /// parent grant, or an excess mapping.
    pub fn map_local_parent(
        mut self,
        canonical_parent: &CanonicalUrl,
        endpoint: SocketAddr,
    ) -> Result<Self, ForwardingNetworkError> {
        if canonical_parent.path() != "/"
            || canonical_parent.query().is_some()
            || self.local_parent_grant.is_some()
        {
            return Err(ForwardingNetworkError::InvalidTarget);
        }
        let endpoint = normalize_endpoint(endpoint);
        self.insert_mapping(canonical_parent, endpoint)?;
        self.local_parent_grant = Some(LocalParentGrant {
            host: canonical_parent.authority().host().as_str().to_owned(),
            port: canonical_parent.authority().effective_port(),
            endpoint,
        });
        Ok(self)
    }

    /// Consumes the sealed mappings into a standalone-only forwarding guard.
    ///
    /// This guard cannot construct or enter managed execution.
    #[must_use]
    pub fn into_standalone_guard(self) -> ForwardingNetworkGuard {
        ForwardingNetworkGuard {
            brand: Arc::new(()),
            facts: self.facts,
            resolver: Arc::new(DevHarnessResolver {
                mappings: self.mappings.into_boxed_slice(),
            }),
            local_addresses: Arc::new(SystemLocalAddressSource),
            local_parent_grant: self.local_parent_grant,
        }
    }

    fn insert_mapping(
        &mut self,
        canonical: &CanonicalUrl,
        endpoint: SocketAddr,
    ) -> Result<(), ForwardingNetworkError> {
        self.insert_host_port(
            canonical.authority().host().as_str(),
            canonical.authority().effective_port(),
            endpoint,
        )
    }

    fn insert_host_port(
        &mut self,
        host: &str,
        port: u16,
        endpoint: SocketAddr,
    ) -> Result<(), ForwardingNetworkError> {
        if self.mappings.len() == MAX_FORWARDING_DEV_HARNESS_MAPPINGS {
            return Err(ForwardingNetworkError::LimitExceeded);
        }
        let endpoint = normalize_endpoint(endpoint);
        if endpoint.port() == 0 || endpoint.ip().is_unspecified() {
            return Err(ForwardingNetworkError::InvalidTarget);
        }
        if self
            .mappings
            .iter()
            .any(|mapping| mapping.host == host && mapping.port == port)
        {
            return Err(ForwardingNetworkError::InvalidTarget);
        }
        self.mappings.push(DevHarnessMapping {
            host: host.to_owned(),
            port,
            endpoint,
        });
        Ok(())
    }
}

impl ResolvedForwardingTarget {
    pub(crate) fn validate_for(
        &self,
        guard: &ForwardingNetworkGuard,
        exchange: &StandaloneExchange,
        cancellation: &ForwardingCancellation,
    ) -> Result<(), ForwardingNetworkError> {
        let plan = exchange.plan();
        if !Arc::ptr_eq(&self.brand, &guard.brand)
            || !Arc::ptr_eq(&self.request_brand, &exchange.request.brand)
            || self.canonical_url != exchange.facts().url().as_str()
            || self.ingress_protocol != protocol_for_version(exchange.facts().version())
            || self.origin_protocol != plan.origin_protocol()
            || &self.route != plan.route()
            || !self.cancellation.same_capability(cancellation)
        {
            return Err(ForwardingNetworkError::BindingMismatch);
        }
        Ok(())
    }
}

/// Synchronously checked target evidence awaiting exact request/route binding.
pub struct ForwardingTargetPreflight {
    canonical_url: String,
    ingress_protocol: HttpProtocol,
    origin_protocol: HttpProtocol,
    route: Route,
    brand: Arc<()>,
    destination: DestinationTarget,
}

impl ForwardingTargetPreflight {
    /// Binds preflight to the invariant target evidence of one admitted request.
    ///
    /// This binds the exact request brand, clock, and absolute deadline while
    /// deliberately excluding mutable revision and body-observation state,
    /// which may advance after resolution during provider execution.
    ///
    /// # Errors
    ///
    /// Rejects target, protocol, route, or guard substitution.
    pub fn bind_for_request(
        self,
        request: &RuntimeRequest,
        origin_protocol: HttpProtocol,
        route: &Route,
        guard: &ForwardingNetworkGuard,
    ) -> Result<PreparedForwardingTarget, ForwardingNetworkError> {
        if self.canonical_url != request.facts().url().as_str()
            || self.ingress_protocol != protocol_for_version(request.facts().version())
            || self.origin_protocol != origin_protocol
            || &self.route != route
            || !Arc::ptr_eq(&self.brand, &guard.brand)
        {
            return Err(ForwardingNetworkError::BindingMismatch);
        }
        Ok(PreparedForwardingTarget {
            canonical_url: self.canonical_url,
            ingress_protocol: self.ingress_protocol,
            origin_protocol: self.origin_protocol,
            route: self.route,
            brand: self.brand,
            request_brand: Arc::clone(&request.brand),
            clock: Arc::clone(&request.body.clock),
            absolute_deadline_millis: request.absolute_deadline_millis(),
            destination: self.destination,
        })
    }
}

/// Request-bound target authorized for exactly one DNS resolution.
pub struct PreparedForwardingTarget {
    canonical_url: String,
    ingress_protocol: HttpProtocol,
    origin_protocol: HttpProtocol,
    route: Route,
    brand: Arc<()>,
    request_brand: Arc<()>,
    clock: Arc<dyn Clock>,
    absolute_deadline_millis: u64,
    destination: DestinationTarget,
}

/// Pinned one-resolution target consumable by the private forwarding transport.
pub struct ResolvedForwardingTarget {
    // A resolved reservation is bound to the one executor and admission
    // that authorized DNS, even across two simultaneous calls to the same node.
    admission: Option<(Arc<()>, u64)>,
    canonical_url: String,
    ingress_protocol: HttpProtocol,
    origin_protocol: HttpProtocol,
    route: Route,
    brand: Arc<()>,
    request_brand: Arc<()>,
    destination: DestinationTarget,
    addresses: Vec<SocketAddr>,
    cancellation: ForwardingCancellation,
}

impl ResolvedForwardingTarget {
    pub(crate) fn matches_admission(
        &self,
        executor: &Arc<()>,
        permit: Option<&crate::endpoint_health::RequestHealthPermit>,
    ) -> bool {
        match &self.admission {
            Some((owner, reservation)) => {
                Arc::ptr_eq(owner, executor)
                    && permit.is_some_and(|permit| permit.request_identity() == *reservation)
            }
            None => self
                .route
                .direct_target()
                .and_then(DirectConnectTarget::named_endpoint)
                .is_none_or(|endpoint| endpoint.transport_pool_id().is_none()),
        }
    }

    // Preserve the exact pinned parent and request binding for the executor's
    // single authentication retry. This capability is never exposed publicly.
    pub(crate) fn parent_authentication_retry(&self) -> Result<Self, ForwardingNetworkError> {
        if !matches!(
            self.route,
            Route::AclProxyParent { .. } | Route::GenericParent { .. }
        ) {
            return Err(ForwardingNetworkError::BindingMismatch);
        }
        Ok(Self {
            admission: None,
            canonical_url: self.canonical_url.clone(),
            ingress_protocol: self.ingress_protocol,
            origin_protocol: self.origin_protocol,
            route: self.route.clone(),
            brand: Arc::clone(&self.brand),
            request_brand: Arc::clone(&self.request_brand),
            destination: self.destination.clone(),
            addresses: self.addresses.clone(),
            cancellation: self.cancellation.clone(),
        })
    }
}

pub(crate) struct ResolvedEndpointProbeTarget {
    brand: Arc<()>,
    destination: DestinationTarget,
    addresses: Vec<SocketAddr>,
}

fn protocol_for_version(version: HttpVersion) -> HttpProtocol {
    match version {
        HttpVersion::Http10 | HttpVersion::Http11 => HttpProtocol::Http1,
        HttpVersion::Http2 => HttpProtocol::Http2,
    }
}

#[allow(dead_code)]
pub(crate) struct ConnectedForwardingTarget<S> {
    pub(crate) canonical_url: String,
    pub(crate) ingress_protocol: HttpProtocol,
    pub(crate) origin_protocol: HttpProtocol,
    pub(crate) route: Route,
    pub(crate) brand: Arc<()>,
    pub(crate) stream: S,
}

#[derive(Debug)]
enum ResolveError {
    InvalidLimit,
    Lookup,
    Allocation,
}

fn canonical_ip(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(address), IpAddr::V4),
        address @ IpAddr::V4(_) => address,
    }
}

fn canonical_socket_addr(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(address) => address
            .ip()
            .to_ipv4_mapped()
            .map_or(SocketAddr::V6(address), |mapped| {
                SocketAddr::new(IpAddr::V4(mapped), address.port())
            }),
        address @ SocketAddr::V4(_) => address,
    }
}

fn normalize_endpoint(endpoint: SocketAddr) -> SocketAddr {
    match canonical_socket_addr(endpoint) {
        SocketAddr::V6(endpoint) => SocketAddr::V6(std::net::SocketAddrV6::new(
            *endpoint.ip(),
            endpoint.port(),
            0,
            endpoint.scope_id(),
        )),
        endpoint @ SocketAddr::V4(_) => endpoint,
    }
}

fn socket_binds_overlap(left: SocketAddr, right: SocketAddr) -> bool {
    let left = canonical_socket_addr(left);
    let right = canonical_socket_addr(right);
    left.port() == right.port()
        && (left.ip() == right.ip() || left.ip().is_unspecified() || right.ip().is_unspecified())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use http_access_types::{
        BodyFraming, BodyMetadata, BodyRepresentation, DirectConnectEndpoint, DirectEndpointId,
        DirectEndpointTransport, EndpointDistributionPolicyId, EndpointPoolId, HttpMethod,
        HttpScheme, HttpVersion, IngressMode, NamedDirectConnectEndpoint, PolicyGeneration,
        PolicyHeaderFacts, SelectedDirectEndpoint, TlsTrust, TransportSecurity,
    };
    use http_access_url::canonicalize_http_url;

    use super::*;
    use crate::{
        AddressGrant, BodyBounds, BoxFuture, InterceptedRequestFacts, IpFamily,
        NetworkAddressClass, RuntimeBody, WildcardListenerPort,
    };

    struct TestClock;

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

    #[derive(Debug)]
    struct FixedResolver {
        answers: Vec<SocketAddr>,
        calls: AtomicUsize,
        queries: Mutex<Vec<(String, u16)>>,
    }

    impl FixedResolver {
        fn new(answers: impl IntoIterator<Item = SocketAddr>) -> Self {
            Self {
                answers: answers.into_iter().collect(),
                calls: AtomicUsize::new(0),
                queries: Mutex::new(Vec::new()),
            }
        }
    }

    impl DestinationResolver for FixedResolver {
        fn resolve(&self, host: &str, port: u16, _max_addresses: usize) -> ResolveFuture<'_> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.queries
                .lock()
                .expect("resolver query lock")
                .push((host.to_owned(), port));
            let answers = self.answers.clone();
            Box::pin(async move { Ok(answers) })
        }
    }

    #[derive(Debug, Default)]
    struct StalledResolver {
        calls: AtomicUsize,
    }

    impl DestinationResolver for StalledResolver {
        fn resolve(&self, _host: &str, _port: u16, _max_addresses: usize) -> ResolveFuture<'_> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending())
        }
    }

    struct ImmediateDeadlineClock;

    impl Clock for ImmediateDeadlineClock {
        fn monotonic_millis(&self) -> u64 {
            1
        }

        fn unix_millis(&self) -> u64 {
            1
        }

        fn sleep_until(&self, _deadline_millis: u64) -> BoxFuture<'static, ()> {
            Box::pin(std::future::ready(()))
        }
    }

    #[derive(Clone, Debug)]
    enum LocalStep {
        Addresses(Vec<LocalAddress>),
        Failure,
    }

    #[derive(Debug)]
    struct SequenceLocalAddresses {
        steps: Mutex<VecDeque<LocalStep>>,
    }

    impl SequenceLocalAddresses {
        fn new(steps: impl IntoIterator<Item = LocalStep>) -> Self {
            Self {
                steps: Mutex::new(steps.into_iter().collect()),
            }
        }
    }

    impl LocalAddressSource for SequenceLocalAddresses {
        fn snapshot(&self) -> io::Result<LocalAddressSnapshot> {
            let mut steps = self.steps.lock().expect("local sequence lock");
            let step = if steps.len() > 1 {
                steps.pop_front().expect("nonempty local sequence")
            } else {
                steps.front().expect("local sequence exhausted").clone()
            };
            match step {
                LocalStep::Addresses(addresses) => Ok(LocalAddressSnapshot { addresses }),
                LocalStep::Failure => Err(io::Error::other("injected enumeration failure")),
            }
        }
    }

    enum ConnectAction {
        Success(SocketAddr),
        Failure,
    }

    struct FakeStream {
        peer: SocketAddr,
        dropped: Arc<AtomicBool>,
    }

    impl Drop for FakeStream {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    struct FakeConnector {
        actions: Mutex<VecDeque<ConnectAction>>,
        attempts: Mutex<Vec<SocketAddr>>,
        dropped: Arc<AtomicBool>,
    }

    impl FakeConnector {
        fn new(actions: impl IntoIterator<Item = ConnectAction>) -> Self {
            Self {
                actions: Mutex::new(actions.into_iter().collect()),
                attempts: Mutex::new(Vec::new()),
                dropped: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    impl DestinationConnector for FakeConnector {
        type Stream = FakeStream;

        fn connect(&self, endpoint: SocketAddr) -> ConnectFuture<'_, Self::Stream> {
            self.attempts.lock().expect("attempt lock").push(endpoint);
            let action = self
                .actions
                .lock()
                .expect("action lock")
                .pop_front()
                .expect("connect action");
            let dropped = Arc::clone(&self.dropped);
            Box::pin(async move {
                match action {
                    ConnectAction::Success(peer) => Ok(FakeStream { peer, dropped }),
                    ConnectAction::Failure => Err(io::Error::other("injected connect failure")),
                }
            })
        }

        fn peer_addr(&self, stream: &Self::Stream) -> io::Result<SocketAddr> {
            Ok(stream.peer)
        }
    }

    fn endpoint(value: &str) -> SocketAddr {
        value.parse().expect("test endpoint")
    }

    fn local(value: &str) -> LocalAddress {
        LocalAddress::new(value.parse().expect("test local IP"), 0)
    }

    fn facts(
        listener_binds: impl IntoIterator<Item = SocketAddr>,
        control_bind: Option<SocketAddr>,
    ) -> ForwardingNetworkFacts {
        ForwardingNetworkFacts::new(
            listener_binds.into_iter().collect(),
            control_bind,
            None,
            None,
        )
        .expect("network facts")
    }

    fn direct_route() -> Route {
        Route::direct_origin()
    }

    fn endpoint_route(host: &str, port: u16) -> Route {
        Route::direct_endpoint(http_access_types::NamedDirectConnectEndpoint::new(
            http_access_types::DirectEndpointId::new(format!("{host}-{port}")).unwrap(),
            http_access_types::DirectConnectEndpoint::new(
                http_access_types::CanonicalHost::new(host).unwrap(),
                std::num::NonZeroU16::new(port).unwrap(),
            )
            .unwrap(),
            http_access_types::DirectEndpointTransport::Http,
            None,
        ))
    }

    fn selected_pool_route(endpoint_id: &str, host: &str, port: u16) -> Route {
        Route::selected_pool_member(SelectedDirectEndpoint::new(
            EndpointPoolId::new("models").unwrap(),
            EndpointDistributionPolicyId::new("models-policy").unwrap(),
            NamedDirectConnectEndpoint::new(
                DirectEndpointId::new(endpoint_id).unwrap(),
                DirectConnectEndpoint::new(
                    http_access_types::CanonicalHost::new(host).unwrap(),
                    std::num::NonZeroU16::new(port).unwrap(),
                )
                .unwrap(),
                DirectEndpointTransport::Http,
                None,
            ),
        ))
    }

    fn parent_route(url: &str) -> Route {
        let target = canonicalize_http_url(url).expect("canonical parent URL");
        let security = match target.scheme() {
            HttpScheme::Http => TransportSecurity::Cleartext,
            HttpScheme::Https => TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
                target.authority().host().clone(),
                TlsTrust::SystemRoots,
            )),
        };
        Route::GenericParent { target, security }
    }

    fn test_guard<R>(
        facts: ForwardingNetworkFacts,
        resolver: Arc<R>,
        locals: impl IntoIterator<Item = LocalStep>,
    ) -> ForwardingNetworkGuard
    where
        R: DestinationResolver + 'static,
    {
        ForwardingNetworkGuard::with_sources(
            facts,
            resolver,
            Arc::new(SequenceLocalAddresses::new(locals)),
        )
    }

    fn managed_policy(
        grants: Vec<AddressGrant>,
        protected: Vec<ManagedEndpoint>,
        wildcard: Vec<WildcardListenerPort>,
    ) -> Arc<ManagedNetworkPolicy> {
        Arc::new(
            ManagedNetworkPolicy::new(
                PolicyGeneration::new(1).unwrap(),
                grants,
                protected,
                wildcard,
            )
            .unwrap(),
        )
    }

    fn managed_connector<R>(
        policy: Arc<ManagedNetworkPolicy>,
        resolver: Arc<R>,
        locals: impl IntoIterator<Item = LocalStep>,
    ) -> ManagedNetworkConnector
    where
        R: DestinationResolver + 'static,
    {
        ManagedNetworkConnector::with_sources(
            policy,
            resolver,
            Arc::new(SequenceLocalAddresses::new(locals)),
        )
    }

    async fn managed_pin(
        connector: &ManagedNetworkConnector,
        origin: &CanonicalUrl,
    ) -> Result<PinnedManagedTarget, ForwardingNetworkError> {
        connector
            .resolve_and_pin(
                origin,
                Arc::new(TestClock),
                10,
                &ForwardingCancellation::new(),
            )
            .await
    }

    fn preflight(
        guard: &ForwardingNetworkGuard,
        canonical: &CanonicalUrl,
        route: &Route,
    ) -> Result<PreparedForwardingTarget, ForwardingNetworkError> {
        let request = runtime_request(canonical, HttpProtocol::Http1, Arc::new(TestClock), 10_000);
        guard
            .preflight(canonical, HttpProtocol::Http1, HttpProtocol::Http1, route)?
            .bind_for_request(&request, HttpProtocol::Http1, route, guard)
    }

    async fn resolve(
        guard: &ForwardingNetworkGuard,
        canonical: &CanonicalUrl,
        route: &Route,
    ) -> Result<ResolvedForwardingTarget, ForwardingNetworkError> {
        guard
            .resolve(
                preflight(guard, canonical, route)?,
                &ForwardingCancellation::new(),
            )
            .await
    }

    fn runtime_request(
        canonical: &CanonicalUrl,
        protocol: HttpProtocol,
        clock: Arc<dyn Clock>,
        absolute_deadline_millis: u64,
    ) -> RuntimeRequest {
        let version = match protocol {
            HttpProtocol::Http1 => HttpVersion::Http11,
            HttpProtocol::Http2 => HttpVersion::Http2,
        };
        let framing = match protocol {
            HttpProtocol::Http1 => BodyFraming::None,
            HttpProtocol::Http2 => BodyFraming::Http2Stream,
        };
        let facts = InterceptedRequestFacts::new(
            IngressMode::ExplicitHttp,
            version,
            HttpMethod::new("GET").unwrap(),
            canonical.clone(),
            Vec::new(),
            BodyMetadata::new(framing),
            None,
        )
        .unwrap();
        let body = RuntimeBody::from_chunks(
            Vec::new(),
            BodyBounds::new(1, 1, 1, 0, 0, 1_000).unwrap(),
            clock,
            crate::test_body_budget(1).unwrap(),
            absolute_deadline_millis,
        )
        .unwrap();
        RuntimeRequest::new(
            facts.clone(),
            "127.0.0.1".parse().unwrap(),
            PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
            BodyRepresentation::PreservedContentCoded,
            body,
            absolute_deadline_millis,
            Arc::new(access_identity::IdentityContext::Disabled),
            None,
            crate::HttpIdentityProvenance::default(),
        )
        .unwrap()
    }

    #[test]
    fn static_facts_reject_zero_overlap_and_inconsistent_control_inputs() {
        assert_eq!(
            ForwardingNetworkFacts::new(vec![endpoint("127.0.0.1:0")], None, None, None)
                .unwrap_err(),
            ForwardingNetworkError::InvalidFacts
        );
        assert_eq!(
            ForwardingNetworkFacts::new(
                vec![endpoint("0.0.0.0:8080"), endpoint("192.0.2.1:8080")],
                None,
                None,
                None,
            )
            .unwrap_err(),
            ForwardingNetworkError::InvalidFacts
        );
        assert_eq!(
            ForwardingNetworkFacts::new(
                vec![endpoint("127.0.0.1:8080")],
                Some(endpoint("0.0.0.0:9090")),
                None,
                None,
            )
            .unwrap_err(),
            ForwardingNetworkError::InvalidFacts
        );
        assert_eq!(
            ForwardingNetworkFacts::new(
                Vec::new(),
                Some(endpoint("127.0.0.1:9090")),
                Some(canonicalize_http_url("http://control.example/internal/callback").unwrap()),
                None,
            )
            .unwrap_err(),
            ForwardingNetworkError::InvalidFacts
        );
    }

    #[test]
    fn static_and_live_network_fact_limits_fail_closed() {
        let listeners = (0..MAX_FORWARDING_LISTENER_BINDS)
            .map(|index| {
                let port = 8_000_u16
                    .checked_add(u16::try_from(index).unwrap())
                    .unwrap();
                SocketAddr::new("127.0.0.1".parse().unwrap(), port)
            })
            .collect::<Vec<_>>();
        ForwardingNetworkFacts::new(listeners.clone(), None, None, None).unwrap();
        let mut excess_listeners = listeners;
        excess_listeners.push(endpoint("127.0.0.1:9000"));
        assert_eq!(
            ForwardingNetworkFacts::new(excess_listeners, None, None, None).unwrap_err(),
            ForwardingNetworkError::LimitExceeded
        );

        let oversized_base = format!("/{}", "a".repeat(MAX_FORWARDING_RESERVED_BASE_PATH_BYTES));
        assert_eq!(
            ForwardingNetworkFacts::new(
                Vec::new(),
                Some(endpoint("127.0.0.1:9090")),
                Some(
                    canonicalize_http_url("https://control.example/external-auth-callback")
                        .unwrap()
                ),
                Some(oversized_base),
            )
            .unwrap_err(),
            ForwardingNetworkError::LimitExceeded
        );

        let addresses = vec![
            LocalAddress::new("192.0.2.1".parse().unwrap(), 0);
            MAX_FORWARDING_LOCAL_ADDRESSES
        ];
        LocalAddressSnapshot::checked(addresses).unwrap();
        let addresses = vec![
            LocalAddress::new("192.0.2.1".parse().unwrap(), 0);
            MAX_FORWARDING_LOCAL_ADDRESSES + 1
        ];
        assert!(LocalAddressSnapshot::checked(addresses).is_err());
    }

    #[test]
    fn maximum_reserved_base_path_is_accepted() {
        let base = format!(
            "/{}",
            "a".repeat(MAX_FORWARDING_RESERVED_BASE_PATH_BYTES - 1)
        );
        let callback = canonicalize_http_url(&format!(
            "https://control.example{base}{CONTROL_CALLBACK_SUFFIX}"
        ))
        .unwrap();
        ForwardingNetworkFacts::new(
            Vec::new(),
            Some(endpoint("127.0.0.1:9090")),
            Some(callback),
            Some(base),
        )
        .unwrap();
    }

    #[test]
    fn reserved_route_can_share_a_listener_without_a_separate_bind() {
        let url =
            canonicalize_http_url("https://public.example/control/external-auth-callback").unwrap();
        let facts = ForwardingNetworkFacts::new(
            vec![endpoint("127.0.0.1:9090")],
            None,
            Some(url.clone()),
            Some("/control".to_owned()),
        )
        .unwrap();
        let guard = test_guard(
            facts,
            Arc::new(FixedResolver::new([endpoint("192.0.2.10:443")])),
            [LocalStep::Addresses(Vec::new())],
        );
        assert_eq!(
            guard
                .preflight(
                    &url,
                    HttpProtocol::Http1,
                    HttpProtocol::Http1,
                    &direct_route()
                )
                .err(),
            Some(ForwardingNetworkError::ReservedControl)
        );
    }

    #[test]
    fn reserved_control_route_protects_the_exact_canonical_subtree() {
        let facts = ForwardingNetworkFacts::new(
            Vec::new(),
            Some(endpoint("127.0.0.1:9090")),
            Some(
                canonicalize_http_url("https://public.example/control/external-auth-callback")
                    .unwrap(),
            ),
            Some("/control/".to_owned()),
        )
        .unwrap();
        let guard = test_guard(
            facts,
            Arc::new(FixedResolver::new([endpoint("192.0.2.10:443")])),
            [LocalStep::Addresses(Vec::new())],
        );
        let denied = canonicalize_http_url("https://public.example/control/child").unwrap();
        assert_eq!(
            guard
                .preflight(
                    &denied,
                    HttpProtocol::Http1,
                    HttpProtocol::Http1,
                    &direct_route(),
                )
                .err(),
            Some(ForwardingNetworkError::ReservedControl)
        );
        let allowed = canonicalize_http_url("https://public.example/controller").unwrap();
        assert!(
            guard
                .preflight(
                    &allowed,
                    HttpProtocol::Http1,
                    HttpProtocol::Http1,
                    &direct_route(),
                )
                .is_ok()
        );
    }

    #[tokio::test]
    async fn resolution_is_exactly_once_deduplicated_and_pinned() {
        let candidate = endpoint("192.0.2.10:8443");
        let resolver = Arc::new(FixedResolver::new([candidate, candidate]));
        let guard = test_guard(
            facts(Vec::new(), None),
            Arc::clone(&resolver),
            [LocalStep::Addresses(Vec::new())],
        );
        let canonical = canonicalize_http_url("https://origin.example:8443/resource").unwrap();
        let target = resolve(&guard, &canonical, &direct_route()).await.unwrap();
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
        assert_eq!(target.addresses, [candidate]);
        assert_eq!(
            resolver.queries.lock().unwrap().as_slice(),
            [("origin.example".to_owned(), 8443)]
        );
    }

    #[tokio::test]
    async fn mixed_protected_answer_set_fails_closed() {
        let resolver = Arc::new(FixedResolver::new([
            endpoint("192.0.2.10:8443"),
            endpoint("127.0.0.1:8443"),
        ]));
        let guard = test_guard(
            facts([endpoint("127.0.0.1:8443")], None),
            resolver,
            [LocalStep::Addresses(vec![local("127.0.0.1")])],
        );
        let canonical = canonicalize_http_url("https://origin.example:8443/").unwrap();
        assert_eq!(
            resolve(&guard, &canonical, &direct_route()).await.err(),
            Some(ForwardingNetworkError::ProtectedDestination)
        );
    }

    #[test]
    fn literal_targets_are_rejected_synchronously_without_dns() {
        let resolver = Arc::new(FixedResolver::new(Vec::new()));
        let guard = test_guard(
            facts([endpoint("127.0.0.1:8443")], None),
            Arc::clone(&resolver),
            [LocalStep::Addresses(vec![local("127.0.0.1")])],
        );
        let listener = canonicalize_http_url("https://127.0.0.1:8443/").unwrap();
        assert_eq!(
            guard
                .preflight(
                    &listener,
                    HttpProtocol::Http1,
                    HttpProtocol::Http1,
                    &direct_route(),
                )
                .err(),
            Some(ForwardingNetworkError::ProtectedDestination)
        );
        let unspecified = canonicalize_http_url("https://0.0.0.0:8443/").unwrap();
        assert_eq!(
            guard
                .preflight(
                    &unspecified,
                    HttpProtocol::Http1,
                    HttpProtocol::Http1,
                    &direct_route(),
                )
                .err(),
            Some(ForwardingNetworkError::ProtectedDestination)
        );
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn fifth_listener_is_accepted_and_every_listener_remains_protected() {
        let ports = [8893, 8894, 8895, 9443, 8896];
        let resolver = Arc::new(FixedResolver::new(Vec::new()));
        let guard = test_guard(
            facts(
                ports.map(|port| SocketAddr::from(([127, 0, 0, 1], port))),
                None,
            ),
            Arc::clone(&resolver),
            [LocalStep::Addresses(vec![local("127.0.0.1")])],
        );
        for port in ports {
            let target = canonicalize_http_url(&format!("http://127.0.0.1:{port}/")).unwrap();
            assert_eq!(
                guard
                    .preflight(
                        &target,
                        HttpProtocol::Http1,
                        HttpProtocol::Http1,
                        &direct_route(),
                    )
                    .err(),
                Some(ForwardingNetworkError::ProtectedDestination),
                "listener on port {port} must remain protected"
            );
        }
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn semantic_preflight_rejects_reserved_and_literal_loops_without_dns() {
        let resolver = Arc::new(FixedResolver::new(Vec::new()));
        let facts = ForwardingNetworkFacts::new(
            vec![endpoint("127.0.0.1:8443")],
            Some(endpoint("127.0.0.1:9090")),
            Some(
                canonicalize_http_url("http://127.0.0.1:9090/control/external-auth-callback")
                    .unwrap(),
            ),
            Some("/control/".to_owned()),
        )
        .unwrap();
        let guard = test_guard(
            facts,
            Arc::clone(&resolver),
            vec![
                LocalStep::Addresses(vec![local("127.0.0.1")]),
                LocalStep::Addresses(vec![local("127.0.0.1")]),
            ],
        );

        let reserved = canonicalize_http_url("http://127.0.0.1:9090/control/child").unwrap();
        assert_eq!(
            guard.preflight_semantic_origin(&reserved),
            Err(ForwardingNetworkError::ReservedControl)
        );
        let listener = canonicalize_http_url("https://127.0.0.1:8443/").unwrap();
        assert_eq!(
            guard.preflight_semantic_origin(&listener),
            Err(ForwardingNetworkError::ProtectedDestination)
        );
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn wildcard_listener_rejects_unenumerated_loopback_literal() {
        let resolver = Arc::new(FixedResolver::new(Vec::new()));
        let guard = test_guard(
            facts([endpoint("0.0.0.0:8443")], None),
            Arc::clone(&resolver),
            [LocalStep::Addresses(vec![local("127.0.0.1")])],
        );
        let alias = canonicalize_http_url("https://127.0.0.2:8443/").unwrap();
        assert_eq!(
            guard
                .preflight(
                    &alias,
                    HttpProtocol::Http1,
                    HttpProtocol::Http1,
                    &direct_route(),
                )
                .err()
                .unwrap(),
            ForwardingNetworkError::ProtectedDestination
        );
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn wildcard_listener_rejects_unenumerated_loopback_dns_answer() {
        let guard = test_guard(
            facts([endpoint("0.0.0.0:8443")], None),
            Arc::new(FixedResolver::new([endpoint("127.0.0.2:8443")])),
            [LocalStep::Addresses(vec![local("127.0.0.1")])],
        );
        let canonical = canonicalize_http_url("https://origin.example:8443/").unwrap();
        assert_eq!(
            resolve(&guard, &canonical, &direct_route())
                .await
                .err()
                .unwrap(),
            ForwardingNetworkError::ProtectedDestination
        );
    }

    #[tokio::test]
    async fn stalled_resolution_is_cancelled_by_the_exact_request_capability() {
        let resolver = Arc::new(StalledResolver::default());
        let guard = test_guard(
            facts(Vec::new(), None),
            Arc::clone(&resolver),
            [LocalStep::Addresses(Vec::new())],
        );
        let canonical = canonicalize_http_url("https://origin.example/").unwrap();
        let prepared = preflight(&guard, &canonical, &direct_route()).unwrap();
        let cancellation = ForwardingCancellation::new();
        let trigger = cancellation.clone();
        let task = tokio::spawn(async move {
            tokio::task::yield_now().await;
            trigger.cancel();
        });
        assert_eq!(
            guard.resolve(prepared, &cancellation).await.err().unwrap(),
            ForwardingNetworkError::Cancelled
        );
        task.await.unwrap();
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn stalled_resolution_is_bounded_by_the_exact_request_deadline() {
        let resolver = Arc::new(StalledResolver::default());
        let guard = test_guard(
            facts(Vec::new(), None),
            Arc::clone(&resolver),
            [LocalStep::Addresses(Vec::new())],
        );
        let canonical = canonicalize_http_url("https://origin.example/").unwrap();
        let request = runtime_request(
            &canonical,
            HttpProtocol::Http1,
            Arc::new(ImmediateDeadlineClock),
            10,
        );
        let prepared = guard
            .preflight(
                &canonical,
                HttpProtocol::Http1,
                HttpProtocol::Http1,
                &direct_route(),
            )
            .unwrap()
            .bind_for_request(&request, HttpProtocol::Http1, &direct_route(), &guard)
            .unwrap();
        assert_eq!(
            guard
                .resolve(prepared, &ForwardingCancellation::new())
                .await
                .err()
                .unwrap(),
            ForwardingNetworkError::DeadlineExceeded
        );
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn preflight_binding_rejects_target_protocol_route_and_guard_substitution() {
        let resolver = Arc::new(FixedResolver::new([endpoint("192.0.2.10:443")]));
        let guard = test_guard(
            facts(Vec::new(), None),
            Arc::clone(&resolver),
            [LocalStep::Addresses(Vec::new())],
        );
        let foreign = test_guard(
            facts(Vec::new(), None),
            resolver,
            [LocalStep::Addresses(Vec::new())],
        );
        let canonical = canonicalize_http_url("https://origin.example/").unwrap();
        let changed = canonicalize_http_url("https://other.example/").unwrap();
        let direct = direct_route();
        let canonical_request =
            runtime_request(&canonical, HttpProtocol::Http1, Arc::new(TestClock), 10_000);
        let changed_request =
            runtime_request(&changed, HttpProtocol::Http1, Arc::new(TestClock), 10_000);
        let http2_request =
            runtime_request(&canonical, HttpProtocol::Http2, Arc::new(TestClock), 10_000);
        let make = || {
            guard
                .preflight(
                    &canonical,
                    HttpProtocol::Http1,
                    HttpProtocol::Http1,
                    &direct,
                )
                .unwrap()
        };
        assert_eq!(
            make()
                .bind_for_request(&changed_request, HttpProtocol::Http1, &direct, &guard,)
                .err(),
            Some(ForwardingNetworkError::BindingMismatch)
        );
        assert_eq!(
            make()
                .bind_for_request(&http2_request, HttpProtocol::Http1, &direct, &guard,)
                .err(),
            Some(ForwardingNetworkError::BindingMismatch)
        );
        assert_eq!(
            make()
                .bind_for_request(
                    &canonical_request,
                    HttpProtocol::Http1,
                    &parent_route("http://parent.example/"),
                    &guard,
                )
                .err(),
            Some(ForwardingNetworkError::BindingMismatch)
        );
        let endpoint = endpoint_route("physical-one.example", 8443);
        assert_eq!(
            guard
                .preflight(
                    &canonical,
                    HttpProtocol::Http1,
                    HttpProtocol::Http1,
                    &endpoint,
                )
                .unwrap()
                .bind_for_request(
                    &canonical_request,
                    HttpProtocol::Http1,
                    &endpoint_route("physical-two.example", 8443),
                    &guard,
                )
                .err(),
            Some(ForwardingNetworkError::BindingMismatch)
        );
        assert_eq!(
            make()
                .bind_for_request(&canonical_request, HttpProtocol::Http1, &direct, &foreign,)
                .err(),
            Some(ForwardingNetworkError::BindingMismatch)
        );
    }

    #[tokio::test]
    async fn prepared_and_resolved_tokens_reject_a_foreign_guard() {
        let candidate = endpoint("192.0.2.10:443");
        let resolver = Arc::new(FixedResolver::new([candidate]));
        let first = test_guard(
            facts(Vec::new(), None),
            Arc::clone(&resolver),
            [LocalStep::Addresses(Vec::new())],
        );
        let second = test_guard(
            facts(Vec::new(), None),
            resolver,
            [LocalStep::Addresses(Vec::new())],
        );
        let canonical = canonicalize_http_url("https://origin.example/").unwrap();
        let prepared = preflight(&first, &canonical, &direct_route()).unwrap();
        assert_eq!(
            second
                .resolve(prepared, &ForwardingCancellation::new())
                .await
                .err(),
            Some(ForwardingNetworkError::BindingMismatch)
        );
        let target = resolve(&first, &canonical, &direct_route()).await.unwrap();
        let connector = FakeConnector::new([ConnectAction::Success(candidate)]);
        assert_eq!(
            second.connect_with(target, &connector).await.err(),
            Some(ForwardingNetworkError::BindingMismatch)
        );
        assert!(connector.attempts.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn live_address_changes_are_checked_before_and_after_dial() {
        let candidate = endpoint("192.0.2.10:8443");
        let canonical = canonicalize_http_url("https://origin.example:8443/").unwrap();
        let before_guard = test_guard(
            facts([endpoint("0.0.0.0:8443")], None),
            Arc::new(FixedResolver::new([candidate])),
            [
                LocalStep::Addresses(Vec::new()),
                LocalStep::Addresses(vec![local("192.0.2.10")]),
            ],
        );
        let resolved = resolve(&before_guard, &canonical, &direct_route())
            .await
            .unwrap();
        let connector = FakeConnector::new([ConnectAction::Success(candidate)]);
        assert_eq!(
            before_guard.connect_with(resolved, &connector).await.err(),
            Some(ForwardingNetworkError::ProtectedDestination)
        );
        assert!(connector.attempts.lock().unwrap().is_empty());

        let after_guard = test_guard(
            facts([endpoint("0.0.0.0:8443")], None),
            Arc::new(FixedResolver::new([candidate])),
            [
                LocalStep::Addresses(Vec::new()),
                LocalStep::Addresses(Vec::new()),
                LocalStep::Addresses(vec![local("192.0.2.10")]),
            ],
        );
        let resolved = resolve(&after_guard, &canonical, &direct_route())
            .await
            .unwrap();
        let connector = FakeConnector::new([ConnectAction::Success(candidate)]);
        assert_eq!(
            after_guard.connect_with(resolved, &connector).await.err(),
            Some(ForwardingNetworkError::ProtectedDestination)
        );
        assert!(connector.dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn actual_peer_must_equal_the_pinned_candidate() {
        let candidate = endpoint("192.0.2.10:443");
        let guard = test_guard(
            facts(Vec::new(), None),
            Arc::new(FixedResolver::new([candidate])),
            [LocalStep::Addresses(Vec::new())],
        );
        let canonical = canonicalize_http_url("https://origin.example/").unwrap();
        let resolved = resolve(&guard, &canonical, &direct_route()).await.unwrap();
        let connector = FakeConnector::new([ConnectAction::Success(endpoint("192.0.2.11:443"))]);
        assert_eq!(
            guard.connect_with(resolved, &connector).await.err(),
            Some(ForwardingNetworkError::ConnectionFailed)
        );
        assert!(connector.dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn failed_candidates_are_exhausted_in_pinned_order() {
        let first = endpoint("192.0.2.10:443");
        let second = endpoint("192.0.2.11:443");
        let guard = test_guard(
            facts(Vec::new(), None),
            Arc::new(FixedResolver::new([first, second])),
            [LocalStep::Addresses(Vec::new())],
        );
        let canonical = canonicalize_http_url("https://origin.example/").unwrap();
        let resolved = resolve(&guard, &canonical, &direct_route()).await.unwrap();
        let connector =
            FakeConnector::new([ConnectAction::Failure, ConnectAction::Success(second)]);
        let connected = guard.connect_with(resolved, &connector).await.unwrap();
        assert_eq!(
            connector.attempts.lock().unwrap().as_slice(),
            [first, second]
        );
        assert_eq!(connected.stream.peer, second);
    }

    #[tokio::test]
    async fn selected_pool_attempt_never_resolves_or_connects_a_sibling_member() {
        let chosen_socket = endpoint("192.0.2.10:8443");
        let dns = Arc::new(FixedResolver::new([chosen_socket]));
        let guard = test_guard(
            facts(Vec::new(), None),
            Arc::clone(&dns),
            [LocalStep::Addresses(Vec::new())],
        );
        let canonical = canonicalize_http_url("https://logical.example/resource").unwrap();
        let exact_route = selected_pool_route("model-a", "model-a.internal", 8443);
        let _configured_sibling = selected_pool_route("model-b", "model-b.internal", 8443);
        let pinned_attempt = resolve(&guard, &canonical, &exact_route).await.unwrap();
        let connector = FakeConnector::new([ConnectAction::Failure]);

        assert_eq!(
            guard.connect_with(pinned_attempt, &connector).await.err(),
            Some(ForwardingNetworkError::ConnectionFailed)
        );
        assert_eq!(
            dns.queries.lock().unwrap().as_slice(),
            [("model-a.internal".to_owned(), 8443)]
        );
        assert_eq!(
            connector.attempts.lock().unwrap().as_slice(),
            [chosen_socket]
        );
    }

    #[tokio::test]
    async fn parent_resolves_only_parent_hop_and_rejects_local_parent() {
        let parent = endpoint("198.51.100.20:8080");
        let resolver = Arc::new(FixedResolver::new([parent]));
        let guard = test_guard(
            facts(Vec::new(), None),
            Arc::clone(&resolver),
            [LocalStep::Addresses(Vec::new())],
        );
        let origin = canonicalize_http_url("https://192.0.2.44/resource").unwrap();
        let route = parent_route("http://parent.example:8080/");
        let target = resolve(&guard, &origin, &route).await.unwrap();
        assert_eq!(target.addresses, [parent]);
        assert_eq!(
            resolver.queries.lock().unwrap().as_slice(),
            [("parent.example".to_owned(), 8080)]
        );

        let loopback = endpoint("127.0.0.1:8080");
        let denied = test_guard(
            facts(Vec::new(), None),
            Arc::new(FixedResolver::new([loopback])),
            [LocalStep::Addresses(vec![local("127.0.0.1")])],
        );
        assert_eq!(
            resolve(&denied, &origin, &route).await.err(),
            Some(ForwardingNetworkError::ProtectedDestination)
        );
    }

    #[tokio::test]
    async fn parent_literal_control_origin_denies_before_parent_dns() {
        let control = endpoint("127.0.0.1:9090");
        let resolver = Arc::new(FixedResolver::new([endpoint("198.51.100.20:8080")]));
        let guard = test_guard(
            facts(Vec::new(), Some(control)),
            Arc::clone(&resolver),
            [LocalStep::Addresses(vec![local("127.0.0.1")])],
        );
        let origin = canonicalize_http_url("http://127.0.0.1:9090/callback").unwrap();
        assert_eq!(
            guard
                .preflight(
                    &origin,
                    HttpProtocol::Http1,
                    HttpProtocol::Http1,
                    &parent_route("http://parent.example:8080/"),
                )
                .err(),
            Some(ForwardingNetworkError::ProtectedDestination)
        );
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn mapped_ipv6_and_scoped_link_local_identity_are_canonical() {
        let mapped = endpoint("[::ffff:192.0.2.10]:8443");
        let guard = test_guard(
            facts([endpoint("192.0.2.10:8443")], None),
            Arc::new(FixedResolver::new([mapped])),
            [LocalStep::Addresses(Vec::new())],
        );
        let canonical = canonicalize_http_url("https://origin.example:8443/").unwrap();
        assert_eq!(
            resolve(&guard, &canonical, &direct_route()).await.err(),
            Some(ForwardingNetworkError::ProtectedDestination)
        );

        let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            8443,
            0,
            7,
        ));
        let guard = test_guard(
            facts(Vec::new(), None),
            Arc::new(FixedResolver::new([scoped])),
            [LocalStep::Addresses(Vec::new())],
        );
        let resolved = resolve(&guard, &canonical, &direct_route()).await.unwrap();
        assert_eq!(resolved.addresses, [scoped]);

        let unscoped = endpoint("[fe80::1]:8443");
        let guard = test_guard(
            facts(Vec::new(), None),
            Arc::new(FixedResolver::new([unscoped])),
            [LocalStep::Addresses(Vec::new())],
        );
        assert_eq!(
            resolve(&guard, &canonical, &direct_route()).await.err(),
            Some(ForwardingNetworkError::ProtectedDestination)
        );
    }

    #[tokio::test]
    async fn unscoped_link_local_peer_closes_before_bytes() {
        let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::2".parse().unwrap(),
            8443,
            0,
            7,
        ));
        let unscoped = endpoint("[fe80::2]:8443");
        let guard = test_guard(
            facts(Vec::new(), None),
            Arc::new(FixedResolver::new([scoped])),
            [LocalStep::Addresses(Vec::new())],
        );
        let canonical = canonicalize_http_url("https://origin.example:8443/").unwrap();
        let resolved = resolve(&guard, &canonical, &direct_route()).await.unwrap();
        let connector = FakeConnector::new([ConnectAction::Success(unscoped)]);

        assert_eq!(
            guard.connect_with(resolved, &connector).await.err(),
            Some(ForwardingNetworkError::ProtectedDestination)
        );
        assert_eq!(connector.attempts.lock().unwrap().as_slice(), [scoped]);
        assert!(connector.dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn connected_target_retains_exact_resolution_and_semantic_identity() {
        let candidate = endpoint("192.0.2.80:443");
        let direct_resolver = Arc::new(FixedResolver::new([candidate]));
        let direct_guard = test_guard(
            facts(Vec::new(), None),
            Arc::clone(&direct_resolver),
            [LocalStep::Addresses(Vec::new())],
        );
        let direct =
            canonicalize_http_url("https://direct.example:8443/direct/path?mode=one").unwrap();
        let connected = direct_guard
            .connect_with(
                resolve(&direct_guard, &direct, &direct_route())
                    .await
                    .unwrap(),
                &FakeConnector::new([ConnectAction::Success(candidate)]),
            )
            .await
            .unwrap();
        assert_eq!(connected.canonical_url, direct.as_str());
        assert_eq!(connected.ingress_protocol, HttpProtocol::Http1);
        assert_eq!(connected.origin_protocol, HttpProtocol::Http1);
        assert_eq!(connected.route, Route::direct_origin());
        assert!(Arc::ptr_eq(&connected.brand, &direct_guard.brand));
        assert_eq!(connected.stream.peer, candidate);
        assert_eq!(
            direct_resolver.queries.lock().unwrap().as_slice(),
            [("direct.example".to_owned(), 8443)]
        );

        let parent_resolver = Arc::new(FixedResolver::new([candidate]));
        let parent_guard = test_guard(
            facts(Vec::new(), None),
            Arc::clone(&parent_resolver),
            [LocalStep::Addresses(Vec::new())],
        );
        let origin =
            canonicalize_http_url("https://origin.example:10443/parent/origin?mode=two").unwrap();
        let route = parent_route("https://parent.example:3128/");
        let connected = parent_guard
            .connect_with(
                resolve(&parent_guard, &origin, &route).await.unwrap(),
                &FakeConnector::new([ConnectAction::Success(candidate)]),
            )
            .await
            .unwrap();
        assert_eq!(connected.canonical_url, origin.as_str());
        assert_eq!(connected.ingress_protocol, HttpProtocol::Http1);
        assert_eq!(connected.origin_protocol, HttpProtocol::Http1);
        assert_eq!(connected.route, route);
        assert!(Arc::ptr_eq(&connected.brand, &parent_guard.brand));
        assert_eq!(connected.stream.peer, candidate);
        assert_eq!(
            parent_resolver.queries.lock().unwrap().as_slice(),
            [("parent.example".to_owned(), 3128)]
        );
    }

    #[tokio::test]
    async fn endpoint_route_resolves_physical_target_and_retains_logical_identity() {
        let candidate = endpoint("192.0.2.81:8443");
        let resolver = Arc::new(FixedResolver::new([candidate]));
        let guard = test_guard(
            facts(Vec::new(), None),
            Arc::clone(&resolver),
            [LocalStep::Addresses(Vec::new())],
        );
        let logical =
            canonicalize_http_url("https://logical.example:9443/v1/items?limit=10").unwrap();
        let route = endpoint_route("physical.example", 8443);
        let target = resolve(&guard, &logical, &route).await.unwrap();

        assert_eq!(target.canonical_url, logical.as_str());
        assert_eq!(target.route, route);
        assert_eq!(target.destination.resolution_host, "physical.example");
        assert_eq!(target.destination.resolution_port, 8443);
        assert_eq!(
            target.destination.semantic_authority,
            "logical.example:9443"
        );
        assert_eq!(target.destination.semantic_path, "/v1/items");
        assert_eq!(target.addresses, [candidate]);
        assert_eq!(
            resolver.queries.lock().unwrap().as_slice(),
            [("physical.example".to_owned(), 8443)]
        );
    }

    #[tokio::test]
    async fn literal_endpoint_route_performs_no_resolver_call() {
        let resolver = Arc::new(FixedResolver::new(Vec::new()));
        let guard = test_guard(
            facts(Vec::new(), None),
            Arc::clone(&resolver),
            [LocalStep::Addresses(Vec::new())],
        );
        let logical = canonicalize_http_url("https://logical.example/service").unwrap();
        let route = endpoint_route("192.0.2.82", 8443);
        let target = resolve(&guard, &logical, &route).await.unwrap();

        assert_eq!(target.addresses, [endpoint("192.0.2.82:8443")]);
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
        assert!(resolver.queries.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn enumeration_failure_denies_resolution_and_both_dial_boundaries() {
        let candidate = endpoint("192.0.2.10:443");
        let canonical = canonicalize_http_url("https://origin.example/").unwrap();
        let resolution_guard = test_guard(
            facts(Vec::new(), None),
            Arc::new(FixedResolver::new([candidate])),
            [LocalStep::Failure],
        );
        assert_eq!(
            resolve(&resolution_guard, &canonical, &direct_route())
                .await
                .err(),
            Some(ForwardingNetworkError::ResolutionFailed)
        );

        let pre_dial_guard = test_guard(
            facts(Vec::new(), None),
            Arc::new(FixedResolver::new([candidate])),
            [LocalStep::Addresses(Vec::new()), LocalStep::Failure],
        );
        let resolved = resolve(&pre_dial_guard, &canonical, &direct_route())
            .await
            .unwrap();
        let connector = FakeConnector::new([ConnectAction::Success(candidate)]);
        assert_eq!(
            pre_dial_guard
                .connect_with(resolved, &connector)
                .await
                .err(),
            Some(ForwardingNetworkError::ResolutionFailed)
        );
        assert!(connector.attempts.lock().unwrap().is_empty());

        let post_guard = test_guard(
            facts(Vec::new(), None),
            Arc::new(FixedResolver::new([candidate])),
            [
                LocalStep::Addresses(Vec::new()),
                LocalStep::Addresses(Vec::new()),
                LocalStep::Failure,
            ],
        );
        let resolved = resolve(&post_guard, &canonical, &direct_route())
            .await
            .unwrap();
        let connector = FakeConnector::new([ConnectAction::Success(candidate)]);
        assert_eq!(
            post_guard.connect_with(resolved, &connector).await.err(),
            Some(ForwardingNetworkError::ResolutionFailed)
        );
        assert!(connector.dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn empty_and_oversized_resolution_fail_closed() {
        let canonical = canonicalize_http_url("https://origin.example/").unwrap();
        let empty = test_guard(
            facts(Vec::new(), None),
            Arc::new(FixedResolver::new(Vec::new())),
            [LocalStep::Addresses(Vec::new())],
        );
        assert_eq!(
            resolve(&empty, &canonical, &direct_route()).await.err(),
            Some(ForwardingNetworkError::ResolutionFailed)
        );

        let answers = (1_u16..=257)
            .map(|suffix| {
                SocketAddr::V6(std::net::SocketAddrV6::new(
                    format!("2001:db8::{suffix:x}").parse().unwrap(),
                    443,
                    0,
                    0,
                ))
            })
            .collect::<Vec<_>>();
        let oversized = test_guard(
            facts(Vec::new(), None),
            Arc::new(FixedResolver::new(answers)),
            [LocalStep::Addresses(Vec::new())],
        );
        assert_eq!(
            resolve(&oversized, &canonical, &direct_route()).await.err(),
            Some(ForwardingNetworkError::LimitExceeded)
        );
    }

    #[tokio::test]
    async fn managed_mixed_answer_set_fails_before_pinning() {
        let resolver = Arc::new(FixedResolver::new([
            endpoint("8.8.8.8:443"),
            endpoint("10.0.0.1:443"),
        ]));
        let connector = managed_connector(
            managed_policy(Vec::new(), Vec::new(), Vec::new()),
            Arc::clone(&resolver),
            [LocalStep::Addresses(Vec::new())],
        );
        let origin = canonicalize_http_url("https://origin.example/").unwrap();
        assert_eq!(
            managed_pin(&connector, &origin).await.err(),
            Some(ForwardingNetworkError::ProtectedDestination)
        );
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn managed_resolution_deduplicates_once_and_has_no_dial_fallback() {
        let resolver = Arc::new(FixedResolver::new([
            endpoint("8.8.8.8:443"),
            endpoint("8.8.8.8:443"),
            endpoint("1.1.1.1:443"),
        ]));
        let managed = managed_connector(
            managed_policy(Vec::new(), Vec::new(), Vec::new()),
            Arc::clone(&resolver),
            [
                LocalStep::Addresses(Vec::new()),
                LocalStep::Addresses(Vec::new()),
            ],
        );
        let origin = canonicalize_http_url("https://origin.example/").unwrap();
        let pinned = managed_pin(&managed, &origin).await.unwrap();
        assert_eq!(pinned.selected, endpoint("8.8.8.8:443"));
        let connector = FakeConnector::new([
            ConnectAction::Failure,
            ConnectAction::Success(endpoint("1.1.1.1:443")),
        ]);
        assert_eq!(
            managed.connect_with(pinned, &connector).await.err(),
            Some(ForwardingNetworkError::ConnectionFailed)
        );
        assert_eq!(
            connector.attempts.lock().unwrap().as_slice(),
            &[endpoint("8.8.8.8:443")]
        );
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn managed_literal_uses_identical_policy_without_dns() {
        let resolver = Arc::new(FixedResolver::new(Vec::new()));
        let managed = managed_connector(
            managed_policy(
                vec![AddressGrant::Class(NetworkAddressClass::Documentation)],
                Vec::new(),
                Vec::new(),
            ),
            Arc::clone(&resolver),
            [LocalStep::Addresses(Vec::new())],
        );
        let origin = canonicalize_http_url("https://192.0.2.10/").unwrap();
        let pinned = managed_pin(&managed, &origin).await.unwrap();
        assert_eq!(pinned.selected, endpoint("192.0.2.10:443"));
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn managed_live_policy_changes_deny_before_and_after_dial() {
        let selected = endpoint("10.0.0.8:443");
        let policy = managed_policy(
            vec![AddressGrant::Class(NetworkAddressClass::Private)],
            Vec::new(),
            vec![WildcardListenerPort::new(IpFamily::V4, 443).unwrap()],
        );
        let before = managed_connector(
            Arc::clone(&policy),
            Arc::new(FixedResolver::new([selected])),
            [
                LocalStep::Addresses(Vec::new()),
                LocalStep::Addresses(vec![local("10.0.0.8")]),
            ],
        );
        let origin = canonicalize_http_url("https://origin.example/").unwrap();
        let pinned = managed_pin(&before, &origin).await.unwrap();
        let before_connector = FakeConnector::new([ConnectAction::Success(selected)]);
        assert_eq!(
            before.connect_with(pinned, &before_connector).await.err(),
            Some(ForwardingNetworkError::ProtectedDestination)
        );
        assert!(before_connector.attempts.lock().unwrap().is_empty());

        let after = managed_connector(
            policy,
            Arc::new(FixedResolver::new([selected])),
            [
                LocalStep::Addresses(Vec::new()),
                LocalStep::Addresses(Vec::new()),
                LocalStep::Addresses(vec![local("10.0.0.8")]),
            ],
        );
        let pinned = managed_pin(&after, &origin).await.unwrap();
        let after_connector = FakeConnector::new([ConnectAction::Success(selected)]);
        assert_eq!(
            after.connect_with(pinned, &after_connector).await.err(),
            Some(ForwardingNetworkError::ProtectedDestination)
        );
        assert!(after_connector.dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn managed_peer_mismatch_closes_the_single_connected_stream() {
        let selected = endpoint("8.8.8.8:443");
        let actual = endpoint("1.1.1.1:443");
        let managed = managed_connector(
            managed_policy(Vec::new(), Vec::new(), Vec::new()),
            Arc::new(FixedResolver::new([selected])),
            [LocalStep::Addresses(Vec::new())],
        );
        let origin = canonicalize_http_url("https://origin.example/").unwrap();
        let pinned = managed_pin(&managed, &origin).await.unwrap();
        let connector = FakeConnector::new([ConnectAction::Success(actual)]);
        assert_eq!(
            managed.connect_with(pinned, &connector).await.err(),
            Some(ForwardingNetworkError::ConnectionFailed)
        );
        assert!(connector.dropped.load(Ordering::SeqCst));
        assert_eq!(connector.attempts.lock().unwrap().as_slice(), &[selected]);
    }

    #[tokio::test]
    async fn managed_success_returns_the_actual_selected_peer() {
        let selected = endpoint("8.8.8.8:443");
        let managed = managed_connector(
            managed_policy(Vec::new(), Vec::new(), Vec::new()),
            Arc::new(FixedResolver::new([selected])),
            [LocalStep::Addresses(Vec::new())],
        );
        let origin = canonicalize_http_url("https://origin.example/").unwrap();
        let pinned = managed_pin(&managed, &origin).await.unwrap();
        let connector = FakeConnector::new([ConnectAction::Success(selected)]);
        let connected = managed.connect_with(pinned, &connector).await.unwrap();
        assert_eq!(connected.selected_peer(), selected);
        assert_eq!(connector.attempts.lock().unwrap().as_slice(), &[selected]);
        assert!(!connector.dropped.load(Ordering::SeqCst));
        drop(connected);
        assert!(connector.dropped.load(Ordering::SeqCst));
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn sealed_dev_harness_grants_only_the_exact_mapped_local_parent() {
        let granted_parent = canonicalize_http_url("http://parent-one.example:8080/").unwrap();
        let denied_parent = canonicalize_http_url("http://parent-two.example:8080/").unwrap();
        let guard = ForwardingDevHarness::new(facts(Vec::new(), None))
            .map_local_parent(&granted_parent, endpoint("127.0.0.1:18080"))
            .unwrap()
            .map_prebound(&denied_parent, endpoint("127.0.0.1:18080"))
            .unwrap()
            .into_standalone_guard();
        let origin = canonicalize_http_url("https://origin.example/resource").unwrap();

        resolve(
            &guard,
            &origin,
            &Route::GenericParent {
                target: granted_parent,
                security: TransportSecurity::Cleartext,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            resolve(
                &guard,
                &origin,
                &Route::GenericParent {
                    target: denied_parent,
                    security: TransportSecurity::Cleartext,
                }
            )
            .await
            .err()
            .unwrap(),
            ForwardingNetworkError::ProtectedDestination
        );
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn sealed_dev_harness_has_no_system_dns_fallback() {
        let guard = ForwardingDevHarness::new(facts(Vec::new(), None)).into_standalone_guard();
        let origin = canonicalize_http_url("https://localhost:8443/").unwrap();
        assert_eq!(
            resolve(&guard, &origin, &direct_route())
                .await
                .err()
                .unwrap(),
            ForwardingNetworkError::ResolutionFailed
        );
    }

    #[cfg(feature = "dev-harness")]
    #[tokio::test]
    async fn sealed_dev_harness_maps_exact_direct_endpoint_authority() {
        let direct = http_access_types::DirectConnectEndpoint::new(
            http_access_types::CanonicalHost::new("physical.example").unwrap(),
            std::num::NonZeroU16::new(8443).unwrap(),
        )
        .unwrap();
        let selected = endpoint("192.0.2.90:18443");
        let guard = ForwardingDevHarness::new(facts(Vec::new(), None))
            .map_direct_endpoint(&direct, selected)
            .unwrap()
            .into_standalone_guard();
        let logical = canonicalize_http_url("https://logical.example/resource").unwrap();
        let route = Route::direct_endpoint(http_access_types::NamedDirectConnectEndpoint::new(
            http_access_types::DirectEndpointId::new("dev-harness-endpoint").unwrap(),
            direct,
            http_access_types::DirectEndpointTransport::Http,
            None,
        ));

        let resolved = resolve(&guard, &logical, &route).await.unwrap();
        assert_eq!(resolved.addresses, [selected]);
        assert_eq!(resolved.route, route);
        assert_eq!(resolved.canonical_url, logical.as_str());
    }

    #[cfg(feature = "dev-harness")]
    #[test]
    fn sealed_dev_harness_mapping_count_is_bounded() {
        let mut harness = ForwardingDevHarness::new(facts(Vec::new(), None));
        for index in 0..MAX_FORWARDING_DEV_HARNESS_MAPPINGS {
            let canonical =
                canonicalize_http_url(&format!("https://origin-{index}.example/")).unwrap();
            harness = harness
                .map_prebound(&canonical, endpoint("127.0.0.1:8443"))
                .unwrap();
        }
        let excess = canonicalize_http_url("https://excess.example/").unwrap();
        assert_eq!(
            harness
                .map_prebound(&excess, endpoint("127.0.0.1:8443"))
                .unwrap_err(),
            ForwardingNetworkError::LimitExceeded
        );
    }
}
