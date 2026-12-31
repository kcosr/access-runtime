use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(test)]
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use crate::connection_transport::BoxedConnectionIo;
use crate::http_serving::{BoundIdentity, SharedConnectionHandler};
use crate::{
    HttpIdentityAdmission, ListenerIdentityCarrier, ListenerIdentityContract, ListenerIdentityMode,
    RuntimeError, StandaloneIngressProjection, StandaloneRequestFactory, UpgradeRuntime,
};
use access_async_contracts::AccessCancellation;
use access_execution_context::ExecutionContext;
use access_flow::AcceptedAccessFlow;
use access_identity::{AdmittedIdentity, IdentityAttribution, IdentityContext};
use http_access_mitm::{MitmTlsAcceptor, StaticTlsAcceptor};
#[cfg(test)]
use http_access_mitm::{MitmTlsSession, MitmTransport};
use http_access_types::{CanonicalHost, HttpProtocol, HttpProtocolSet};
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(test)]
use tokio::io::{AsyncReadExt, ReadBuf};
use tokio::runtime::Handle;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, watch};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};

const MAX_LISTENER_CONNECTIONS: usize = 1_048_576;
const MAX_LISTENER_CONCURRENT_STREAMS: u32 = 65_535;
const MAX_LISTENER_DURATION: Duration = Duration::from_hours(24);
const ACCEPT_RETRY_INITIAL_BACKOFF: Duration = Duration::from_millis(25);
const ACCEPT_RETRY_MAX_BACKOFF: Duration = Duration::from_secs(1);
#[cfg(not(test))]
const LISTENER_GRACEFUL_DRAIN: Duration = Duration::from_secs(5);
#[cfg(test)]
const LISTENER_GRACEFUL_DRAIN: Duration = Duration::from_millis(100);

/// The externally distinct ingress modes owned by the shared runtime.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ListenerMode {
    /// Plaintext traffic addressed explicitly to the proxy.
    ExplicitHttp,
    /// Plaintext traffic redirected transparently to the proxy.
    TransparentHttp,
    /// TLS traffic addressed explicitly to the proxy.
    ExplicitHttps,
    /// TLS traffic redirected transparently to the proxy.
    TransparentHttps,
    /// Plaintext traffic addressed to an HTTP origin gateway.
    OriginHttp,
    /// TLS traffic addressed to an HTTPS origin gateway.
    OriginHttps,
}

/// The transport that delivered a connection to an ingress mode.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ListenerTransport {
    /// A kernel TCP listener.
    Tcp,
    /// An already admitted AW Access Flow connection.
    AccessFlow,
}

/// Policy for an HTTP/1 CONNECT request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Http1ConnectPolicy {
    /// Reject the CONNECT request.
    Deny,
    /// Terminate and inspect the CONNECT tunnel.
    Mitm,
}

/// Checked per-listener resource limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListenerLimits {
    max_connections: usize,
    max_concurrent_streams: u32,
    request_header_timeout: Duration,
}

impl ListenerLimits {
    /// Builds nonzero listener limits.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidInput`] when any limit is zero, a count
    /// exceeds its runtime hard ceiling, or the timeout exceeds 24 hours.
    pub fn new(
        max_connections: usize,
        max_concurrent_streams: u32,
        request_header_timeout: Duration,
    ) -> Result<Self, RuntimeError> {
        if max_connections == 0
            || max_connections > MAX_LISTENER_CONNECTIONS
            || max_concurrent_streams == 0
            || max_concurrent_streams > MAX_LISTENER_CONCURRENT_STREAMS
            || request_header_timeout.is_zero()
            || request_header_timeout > MAX_LISTENER_DURATION
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            max_connections,
            max_concurrent_streams,
            request_header_timeout,
        })
    }

    /// Maximum concurrently owned connections for this listener.
    #[must_use]
    pub fn max_connections(self) -> usize {
        self.max_connections
    }

    /// Maximum concurrent HTTP/2 streams served by one connection.
    #[must_use]
    pub fn max_concurrent_streams(self) -> u32 {
        self.max_concurrent_streams
    }

    /// Complete request-head timeout with its exact configured precision.
    #[must_use]
    pub fn request_header_timeout(self) -> Duration {
        self.request_header_timeout
    }
}

#[derive(Clone, Debug)]
struct IngressBindings(Arc<dyn crate::HttpIngressBindingLookup>);

impl PartialEq for IngressBindings {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for IngressBindings {}

/// One checked listener configuration.
///
/// Asserted-subject identity requires per-request Authorization bearer evidence
/// and is accepted only by a TCP [`ListenerMode::OriginHttps`] listener.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenerConfig {
    mode: ListenerMode,
    transport: ListenerTransport,
    protocols: HttpProtocolSet,
    http1_connect: Http1ConnectPolicy,
    identity: ListenerIdentityContract,
    execution_context: Option<ExecutionContext>,
    ingress_bindings: Option<IngressBindings>,
    handshake_timeout: Option<Duration>,
    limits: ListenerLimits,
}

impl ListenerConfig {
    /// Builds an explicit plaintext listener configuration.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidInput`] if MITM is selected without
    /// HTTP/1 support or if `identity` uses the Authorization-bearer carrier,
    /// which is valid only for [`Self::origin_https`].
    pub fn explicit_http(
        protocols: HttpProtocolSet,
        http1_connect: Http1ConnectPolicy,
        identity: ListenerIdentityContract,
        limits: ListenerLimits,
    ) -> Result<Self, RuntimeError> {
        Self::new(
            ListenerMode::ExplicitHttp,
            protocols,
            http1_connect,
            identity,
            None,
            None,
            limits,
        )
    }

    /// Sets an optional trusted static context on an explicit TCP listener.
    /// The context is retained across CONNECT and every decrypted inner request.
    ///
    /// # Errors
    /// Returns [`RuntimeError::InvalidInput`] for non-explicit listeners or
    /// non-TCP transports. Context is never taken from HTTP headers.
    pub fn with_explicit_execution_context(
        mut self,
        execution_context: Option<ExecutionContext>,
    ) -> Result<Self, RuntimeError> {
        if !matches!(
            self.mode,
            ListenerMode::ExplicitHttp | ListenerMode::ExplicitHttps
        ) || self.transport != ListenerTransport::Tcp
        {
            return Err(RuntimeError::InvalidInput);
        }
        self.execution_context = execution_context;
        Ok(self)
    }

    /// Builds a transparent plaintext listener configuration.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidInput`] if `identity` uses the
    /// Authorization-bearer or proxy-Basic carrier, which are reserved for
    /// origin HTTPS or explicit listeners respectively. This mode always denies CONNECT.
    pub fn transparent_http(
        protocols: HttpProtocolSet,
        identity: ListenerIdentityContract,
        limits: ListenerLimits,
    ) -> Result<Self, RuntimeError> {
        Self::new(
            ListenerMode::TransparentHttp,
            protocols,
            Http1ConnectPolicy::Deny,
            identity,
            None,
            None,
            limits,
        )
    }

    /// Builds an explicit TLS listener configuration.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidInput`] if the handshake timeout is zero
    /// or exceeds 24 hours, MITM is selected without HTTP/1 support, or
    /// `identity` uses the Authorization-bearer carrier, which is valid only
    /// for [`Self::origin_https`].
    pub fn explicit_https(
        protocols: HttpProtocolSet,
        http1_connect: Http1ConnectPolicy,
        identity: ListenerIdentityContract,
        handshake_timeout: Duration,
        limits: ListenerLimits,
    ) -> Result<Self, RuntimeError> {
        Self::new(
            ListenerMode::ExplicitHttps,
            protocols,
            http1_connect,
            identity,
            None,
            Some(handshake_timeout),
            limits,
        )
    }

    /// Builds a transparent TLS listener configuration.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidInput`] if the handshake timeout is zero
    /// or exceeds 24 hours, or if `identity` uses the Authorization-bearer
    /// carrier, or the proxy-Basic carrier. Those carriers are reserved for
    /// origin HTTPS or explicit listeners respectively. This mode always denies CONNECT.
    pub fn transparent_https(
        protocols: HttpProtocolSet,
        identity: ListenerIdentityContract,
        handshake_timeout: Duration,
        limits: ListenerLimits,
    ) -> Result<Self, RuntimeError> {
        Self::new(
            ListenerMode::TransparentHttps,
            protocols,
            Http1ConnectPolicy::Deny,
            identity,
            None,
            Some(handshake_timeout),
            limits,
        )
    }

    /// Builds a cleartext HTTP origin listener.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidInput`] when identity uses reusable credentials.
    pub fn origin_http(
        protocols: HttpProtocolSet,
        identity: ListenerIdentityContract,
        execution_context: Option<ExecutionContext>,
        limits: ListenerLimits,
    ) -> Result<Self, RuntimeError> {
        if identity.carrier().is_some() {
            return Err(RuntimeError::InvalidInput);
        }
        Self::new(
            ListenerMode::OriginHttp,
            protocols,
            Http1ConnectPolicy::Deny,
            identity,
            execution_context,
            None,
            limits,
        )
    }

    /// Builds a TLS-protected HTTPS origin listener.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidInput`] for proxy-Basic identity,
    /// an invalid handshake timeout, or invalid listener limits.
    pub fn origin_https(
        protocols: HttpProtocolSet,
        identity: ListenerIdentityContract,
        execution_context: Option<ExecutionContext>,
        handshake_timeout: Duration,
        limits: ListenerLimits,
    ) -> Result<Self, RuntimeError> {
        Self::new(
            ListenerMode::OriginHttps,
            protocols,
            Http1ConnectPolicy::Deny,
            identity,
            execution_context,
            Some(handshake_timeout),
            limits,
        )
    }

    fn new(
        mode: ListenerMode,
        protocols: HttpProtocolSet,
        http1_connect: Http1ConnectPolicy,
        identity: ListenerIdentityContract,
        execution_context: Option<ExecutionContext>,
        handshake_timeout: Option<Duration>,
        limits: ListenerLimits,
    ) -> Result<Self, RuntimeError> {
        if limits.max_connections() == 0
            || limits.max_concurrent_streams() == 0
            || limits.request_header_timeout().is_zero()
            || limits.request_header_timeout() > MAX_LISTENER_DURATION
            || handshake_timeout
                .is_some_and(|timeout| timeout.is_zero() || timeout > MAX_LISTENER_DURATION)
            || (http1_connect == Http1ConnectPolicy::Mitm
                && !protocols.protocols().contains(&HttpProtocol::Http1))
            || (identity.carrier() == Some(ListenerIdentityCarrier::ProxyAuthorizationBasic)
                && !matches!(
                    mode,
                    ListenerMode::ExplicitHttp | ListenerMode::ExplicitHttps
                ))
            || (identity.carrier() == Some(ListenerIdentityCarrier::AuthorizationBearer)
                && mode != ListenerMode::OriginHttps)
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            mode,
            transport: ListenerTransport::Tcp,
            ingress_bindings: None,
            protocols,
            http1_connect,
            identity,
            execution_context,
            handshake_timeout,
            limits,
        })
    }

    /// Attaches immutable source bindings to a direct explicit or origin listener.
    ///
    /// # Errors
    /// Returns invalid input for transports without trusted direct TCP peer evidence.
    pub fn with_ingress_bindings(
        mut self,
        bindings: Arc<dyn crate::HttpIngressBindingLookup>,
    ) -> Result<Self, RuntimeError> {
        if self.transport != ListenerTransport::Tcp
            || !matches!(
                self.mode,
                ListenerMode::ExplicitHttp
                    | ListenerMode::ExplicitHttps
                    | ListenerMode::OriginHttp
                    | ListenerMode::OriginHttps
            )
        {
            return Err(RuntimeError::InvalidInput);
        }
        self.ingress_bindings = Some(IngressBindings(bindings));
        Ok(self)
    }

    pub(crate) fn ingress_binding(
        &self,
        peer: std::net::IpAddr,
    ) -> Option<crate::HttpIngressBinding> {
        self.ingress_bindings
            .as_ref()
            .map(|bindings| bindings.0.lookup(peer))
    }

    /// Returns the distinct ingress mode.
    #[must_use]
    pub fn mode(&self) -> ListenerMode {
        self.mode
    }

    pub(crate) fn transport(&self) -> ListenerTransport {
        self.transport
    }

    /// Returns the ordered nonempty set of enabled HTTP protocols.
    #[must_use]
    pub fn protocols(&self) -> &HttpProtocolSet {
        &self.protocols
    }

    /// Returns the HTTP/1 CONNECT policy.
    #[must_use]
    pub fn http1_connect_policy(&self) -> Http1ConnectPolicy {
        self.http1_connect
    }

    /// Returns the closed identity presentation mode for this listener.
    #[must_use]
    pub const fn identity(&self) -> ListenerIdentityContract {
        self.identity
    }

    /// Returns the optional checked listener execution context.
    #[must_use]
    pub const fn execution_context(&self) -> Option<&ExecutionContext> {
        self.execution_context.as_ref()
    }

    /// Returns the exact HTTPS handshake timeout, if this is a TLS listener.
    #[must_use]
    pub fn handshake_timeout(&self) -> Option<Duration> {
        self.handshake_timeout
    }

    /// Returns this listener's checked resource limits.
    #[must_use]
    pub fn limits(&self) -> ListenerLimits {
        self.limits
    }
}

/// One prebound transport endpoint transferred into the shared runtime.
pub enum PreboundListenerEndpoint {
    /// A kernel TCP listener.
    Tcp(TcpListener),
}

/// One prepared listener transferred into the shared runtime.
pub struct PreboundListener {
    config: ListenerConfig,
    endpoint: PreboundListenerEndpoint,
}

impl PreboundListener {
    /// Consumes a configured standard-library endpoint after validating its state.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidInput`] if the endpoint is incompatible
    /// with the ingress mode, has no valid local address, carries a pending
    /// socket error, or cannot enter nonblocking mode.
    pub fn new(
        mut config: ListenerConfig,
        endpoint: PreboundListenerEndpoint,
    ) -> Result<Self, RuntimeError> {
        match &endpoint {
            PreboundListenerEndpoint::Tcp(socket) => {
                config.transport = ListenerTransport::Tcp;
                let local_address = socket
                    .local_addr()
                    .map_err(|_| RuntimeError::InvalidInput)?;
                if (config.mode() == ListenerMode::ExplicitHttp
                    && config.identity().carrier().is_some()
                    && !local_address.ip().is_loopback())
                    || (matches!(
                        config.mode(),
                        ListenerMode::TransparentHttp | ListenerMode::TransparentHttps
                    ) && config.identity().mode() != ListenerIdentityMode::Disabled)
                {
                    return Err(RuntimeError::InvalidInput);
                }
                socket
                    .take_error()
                    .map_err(|_| RuntimeError::InvalidInput)?
                    .map_or(Ok(()), |_| Err(RuntimeError::InvalidInput))?;
                socket
                    .set_nonblocking(true)
                    .map_err(|_| RuntimeError::InvalidInput)?;
            }
        }
        Ok(Self { config, endpoint })
    }

    /// Returns the checked listener configuration without exposing the socket.
    #[must_use]
    pub fn config(&self) -> &ListenerConfig {
        &self.config
    }
}

/// A consuming set of prebound listeners.
///
/// The bundle deliberately has no `Clone` implementation or socket extraction.
pub struct PreboundListenerBundle {
    listeners: Vec<PreboundListener>,
}

impl PreboundListenerBundle {
    /// Consumes a complete set containing at most one listener per ingress mode.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidInput`] if the set is empty, contains
    /// more than four listeners, or repeats an ingress mode.
    pub fn new(listeners: Vec<PreboundListener>) -> Result<Self, RuntimeError> {
        validate_listeners(&listeners)?;
        Ok(Self { listeners })
    }

    /// Returns the number of listeners owned by the bundle.
    #[must_use]
    pub fn len(&self) -> usize {
        self.listeners.len()
    }

    /// Reports whether this bundle owns no listeners.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.listeners.is_empty()
    }
}

fn validate_listeners(listeners: &[PreboundListener]) -> Result<(), RuntimeError> {
    if listeners.is_empty() || listeners.len() > 4 {
        return Err(RuntimeError::InvalidInput);
    }
    let mut modes = BTreeSet::new();
    for listener in listeners {
        if !modes.insert(listener.config.mode()) {
            return Err(RuntimeError::InvalidInput);
        }
    }
    Ok(())
}

/// Resolves the kernel-owned destination of one transparent connection.
pub trait OriginalDestinationProvider: Send + Sync {
    /// Resolves the destination exactly once from the accepted standard socket.
    ///
    /// # Errors
    ///
    /// Returns a sanitized failure if the operating system cannot resolve it.
    fn original_destination(&self, stream: &TcpStream) -> Result<SocketAddr, RuntimeError>;
}

/// Classifies validated local and peer addresses without receiving the socket.
pub trait LocalAddressProvider: Send + Sync {
    /// Reports whether an address belongs to this local process host.
    ///
    /// # Errors
    ///
    /// Returns a sanitized failure if the local-address snapshot is unavailable.
    fn is_local_address(&self, address: IpAddr) -> Result<bool, RuntimeError>;
}

/// Receives sanitized terminal listener failures.
pub trait ListenerFailureObserver: Send + Sync {
    /// Reports a terminal failure for one ingress mode.
    fn listener_failed(&self, mode: ListenerMode, error: RuntimeError);

    /// Reports one sanitized connection-local rejection without terminating
    /// its listener. Graceful runtime shutdown is not a rejection.
    fn connection_rejected(
        &self,
        mode: ListenerMode,
        transport: ListenerTransport,
        error: RuntimeError,
    );
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ConnectionHandlerError {
    Rejected(ConnectionRejection),
    Internal(RuntimeError),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ConnectionRejection {
    pub(crate) runtime: RuntimeError,
    pub(crate) access_flow: Option<UnstampedAccessFlowConnectionRejection>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct UnstampedAccessFlowConnectionRejection {
    pub(crate) phase: HttpAccessConnectionRejectionPhase,
    pub(crate) reason: HttpAccessConnectionRejectionReason,
    pub(crate) server_name: Option<CanonicalHost>,
}

impl ConnectionRejection {
    pub(crate) const fn runtime(runtime: RuntimeError) -> Self {
        Self {
            runtime,
            access_flow: None,
        }
    }

    pub(crate) const fn access_flow(
        runtime: RuntimeError,
        phase: HttpAccessConnectionRejectionPhase,
        reason: HttpAccessConnectionRejectionReason,
        server_name: Option<CanonicalHost>,
    ) -> Self {
        Self {
            runtime,
            access_flow: Some(UnstampedAccessFlowConnectionRejection {
                phase,
                reason,
                server_name,
            }),
        }
    }
}

pub(crate) type ConnectionFuture =
    Pin<Box<dyn Future<Output = Result<(), ConnectionHandlerError>> + Send + 'static>>;

pub(crate) trait ListenerConnectionHandler: Send + Sync {
    fn serve(
        &self,
        config: ListenerConfig,
        socket: AcceptedSocket,
        shutdown: ConnectionShutdown,
    ) -> ConnectionFuture;
}

#[derive(Clone)]
pub(crate) struct ConnectionShutdown(watch::Receiver<bool>);

impl ConnectionShutdown {
    pub(crate) async fn requested(&mut self) {
        while !*self.0.borrow_and_update() && self.0.changed().await.is_ok() {}
    }

    #[cfg(test)]
    pub(crate) fn test(receiver: watch::Receiver<bool>) -> Self {
        Self(receiver)
    }
}

impl AccessCancellation for ConnectionShutdown {
    fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    fn cancelled(&self) -> access_async_contracts::BoxAccessFuture<'_, ()> {
        let mut shutdown = self.clone();
        Box::pin(async move { shutdown.requested().await })
    }
}

#[cfg(test)]
struct UnavailableConnectionHandler;

#[cfg(test)]
impl ListenerConnectionHandler for UnavailableConnectionHandler {
    fn serve(
        &self,
        _config: ListenerConfig,
        _socket: AcceptedSocket,
        _shutdown: ConnectionShutdown,
    ) -> ConnectionFuture {
        Box::pin(async {
            Err(ConnectionHandlerError::Internal(
                RuntimeError::ServiceFailure,
            ))
        })
    }
}

#[cfg(feature = "dev-harness")]
struct PanicNextConnectionHandler {
    inner: Arc<dyn ListenerConnectionHandler>,
    panic_next: AtomicBool,
}

#[cfg(feature = "dev-harness")]
impl ListenerConnectionHandler for PanicNextConnectionHandler {
    fn serve(
        &self,
        config: ListenerConfig,
        socket: AcceptedSocket,
        shutdown: ConnectionShutdown,
    ) -> ConnectionFuture {
        if self.panic_next.swap(false, Ordering::AcqRel) {
            return Box::pin(async { panic!("injected listener connection panic") });
        }
        self.inner.serve(config, socket, shutdown)
    }
}

/// Exact TLS assets assigned to their distinct listener roles.
pub struct ListenerTlsAcceptors {
    static_https: Option<Arc<StaticTlsAcceptor>>,
    plaintext_connect: Option<Arc<MitmTlsAcceptor>>,
    tls_connect: Option<Arc<MitmTlsAcceptor>>,
    transparent_https: Option<Arc<MitmTlsAcceptor>>,
}

impl ListenerTlsAcceptors {
    /// Assigns each optional acceptor to one exact listener role.
    #[must_use]
    pub fn new(
        static_acceptor: Option<Arc<StaticTlsAcceptor>>,
        plaintext_connect: Option<Arc<MitmTlsAcceptor>>,
        tls_connect: Option<Arc<MitmTlsAcceptor>>,
        transparent_ingress: Option<Arc<MitmTlsAcceptor>>,
    ) -> Self {
        Self {
            static_https: static_acceptor,
            plaintext_connect,
            tls_connect,
            transparent_https: transparent_ingress,
        }
    }
}

/// Product-owned services retained by the listener runtime.
pub struct ListenerServices {
    original_destination: Arc<dyn OriginalDestinationProvider>,
    local_address: Arc<dyn LocalAddressProvider>,
    failure_observer: Arc<dyn ListenerFailureObserver>,
    static_tls: Option<Arc<StaticTlsAcceptor>>,
    explicit_http_mitm_tls: Option<Arc<MitmTlsAcceptor>>,
    explicit_https_mitm_tls: Option<Arc<MitmTlsAcceptor>>,
    transparent_https_mitm_tls: Option<Arc<MitmTlsAcceptor>>,
    connection_handler: Arc<dyn ListenerConnectionHandler>,
    #[cfg(test)]
    fail_before_registration: Option<ListenerMode>,
}

impl ListenerServices {
    /// Builds the required listener service set with role-specific TLS assets.
    #[must_use]
    pub fn new(
        original_destination: Arc<dyn OriginalDestinationProvider>,
        local_address: Arc<dyn LocalAddressProvider>,
        failure_observer: Arc<dyn ListenerFailureObserver>,
        tls: ListenerTlsAcceptors,
        http_bearer_admission: Arc<dyn HttpIdentityAdmission>,
        request_factory: Arc<dyn StandaloneRequestFactory>,
        upgrade_runtime: Arc<UpgradeRuntime>,
    ) -> Self {
        let ListenerTlsAcceptors {
            static_https,
            plaintext_connect,
            tls_connect,
            transparent_https,
        } = tls;
        let connection_handler = Arc::new(SharedConnectionHandler::new(
            http_bearer_admission,
            request_factory,
            upgrade_runtime,
            static_https.clone(),
            plaintext_connect.clone(),
            tls_connect.clone(),
            transparent_https.clone(),
        ));
        Self {
            original_destination,
            local_address,
            failure_observer,
            static_tls: static_https,
            explicit_http_mitm_tls: plaintext_connect,
            explicit_https_mitm_tls: tls_connect,
            transparent_https_mitm_tls: transparent_https,
            connection_handler,
            #[cfg(test)]
            fail_before_registration: None,
        }
    }

    /// Injects one connection-task panic for an embedding smoke harness.
    ///
    /// This hook is available only with `dev-harness` and does not alter the
    /// default production service path.
    #[cfg(feature = "dev-harness")]
    #[must_use]
    pub fn with_next_connection_panic(mut self) -> Self {
        self.connection_handler = Arc::new(PanicNextConnectionHandler {
            inner: self.connection_handler,
            panic_next: AtomicBool::new(true),
        });
        self
    }

    #[cfg(test)]
    fn supervisor_test(
        original_destination: Arc<dyn OriginalDestinationProvider>,
        local_address: Arc<dyn LocalAddressProvider>,
        failure_observer: Arc<dyn ListenerFailureObserver>,
        tls: ListenerTlsAcceptors,
    ) -> Self {
        let ListenerTlsAcceptors {
            static_https,
            plaintext_connect,
            tls_connect,
            transparent_https,
        } = tls;
        Self {
            original_destination,
            local_address,
            failure_observer,
            static_tls: static_https,
            explicit_http_mitm_tls: plaintext_connect,
            explicit_https_mitm_tls: tls_connect,
            transparent_https_mitm_tls: transparent_https,
            connection_handler: Arc::new(UnavailableConnectionHandler),
            fail_before_registration: None,
        }
    }

    #[cfg(test)]
    fn with_connection_handler(mut self, handler: Arc<dyn ListenerConnectionHandler>) -> Self {
        self.connection_handler = handler;
        self
    }

    #[cfg(test)]
    fn with_registration_failure(mut self, mode: ListenerMode) -> Self {
        self.fail_before_registration = Some(mode);
        self
    }
}

/// Cloneable transport-neutral service for one admitted AW Access Flow.
///
/// Listener binding, publication, capacity, admission, and task ownership
/// remain with the embedding application. This service consumes only a flow
/// that has already passed the mandatory shared admission boundary.
#[derive(Clone)]
pub struct HttpAccessFlowService {
    connection_handler: Arc<dyn ListenerConnectionHandler>,
    transparent_https_mitm_tls: Option<Arc<MitmTlsAcceptor>>,
}

impl HttpAccessFlowService {
    /// Builds an Access Flow service from the same HTTP/TLS components used by
    /// the TCP listener runtime.
    #[must_use]
    pub fn new(
        tls: ListenerTlsAcceptors,
        http_bearer_admission: Arc<dyn HttpIdentityAdmission>,
        request_factory: Arc<dyn StandaloneRequestFactory>,
        upgrade_runtime: Arc<UpgradeRuntime>,
    ) -> Self {
        let ListenerTlsAcceptors {
            static_https,
            plaintext_connect,
            tls_connect,
            transparent_https,
        } = tls;
        let connection_handler = Arc::new(SharedConnectionHandler::new(
            http_bearer_admission,
            request_factory,
            upgrade_runtime,
            static_https,
            plaintext_connect,
            tls_connect,
            transparent_https.clone(),
        ));
        Self {
            connection_handler,
            transparent_https_mitm_tls: transparent_https,
        }
    }

    /// Serves one already admitted transparent HTTP or HTTPS Access Flow.
    ///
    /// Local-workstation ingress retains its fixed loopback/local projection.
    /// Remote ingress requires the exact canonical channel peer for internal
    /// quota accounting and projects the fixed non-source client sentinel with
    /// no policy peer IP. Neither path derives policy peer evidence from
    /// channel metadata.
    ///
    /// # Errors
    ///
    /// Returns a fixed category for an incompatible listener configuration,
    /// a connection-local rejection, or an internal service failure.
    #[allow(clippy::too_many_lines)]
    pub async fn serve_access_flow<S, C>(
        &self,
        accepted: AcceptedAccessFlow<S, AdmittedIdentity, C>,
        remote_peer_ip: Option<IpAddr>,
        mut listener: ListenerConfig,
        cancellation: &dyn AccessCancellation,
    ) -> Result<HttpAccessConnectionOutcome, HttpAccessConnectionError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let started = Instant::now();
        if !matches!(
            listener.mode(),
            ListenerMode::TransparentHttp | ListenerMode::TransparentHttps
        ) {
            return Err(HttpAccessConnectionError::InvalidListener);
        }
        if listener.mode() == ListenerMode::TransparentHttps {
            validate_mitm_protocols(
                self.transparent_https_mitm_tls.as_deref(),
                listener.protocols(),
            )
            .map_err(|_| HttpAccessConnectionError::InvalidListener)?;
        }
        listener.transport = ListenerTransport::AccessFlow;

        let parts = accepted.into_parts();
        if !identity_context_allowed(listener.identity().mode(), parts.admission.context()) {
            return Err(HttpAccessConnectionError::InvalidListener);
        }
        let identity_attribution = IdentityAttribution::from(parts.admission.context());
        let execution_context = parts.execution_context.clone();
        let projection = StandaloneIngressProjection::from_access_flow(
            parts.ingress_origin,
            remote_peer_ip,
            parts.admission.context(),
        )
        .map_err(|_| HttpAccessConnectionError::InvalidListener)?;
        let Some(identity) = BoundIdentity::from_admitted(parts.admission) else {
            return Err(access_flow_rejected(
                started,
                HttpAccessConnectionRejectionPhase::IngressIdentity,
                HttpAccessConnectionRejectionReason::InvalidIdentityLifetime,
                identity_attribution.clone(),
                execution_context.clone(),
            ));
        };
        let identity_lifetime = identity.lifetime();
        if identity_lifetime.is_cancelled() {
            return Err(access_flow_rejected(
                started,
                HttpAccessConnectionRejectionPhase::IngressIdentity,
                HttpAccessConnectionRejectionReason::IdentityExpired,
                identity_attribution.clone(),
                execution_context.clone(),
            ));
        }
        let destination =
            SocketAddr::from((parts.destination.address(), parts.destination.port().get()));
        let socket = AcceptedSocket {
            stream: Box::new(parts.io),
            facts: ConnectionFacts {
                projection,
                original_destination: Some(destination),
                identity,
                execution_context: parts.execution_context,
            },
        };
        drop(parts.channel_peer);

        let (shutdown, shutdown_observer) = watch::channel(false);
        let mut served =
            self.connection_handler
                .serve(listener, socket, ConnectionShutdown(shutdown_observer));
        if cancellation.is_cancelled() {
            if identity_lifetime.is_cancelled() {
                drop(served);
                return Ok(HttpAccessConnectionOutcome::Cancelled);
            }
            shutdown.send_replace(true);
            return map_access_flow_connection_result(
                served.await,
                HttpAccessConnectionOutcome::Cancelled,
                started,
                &identity_attribution,
                execution_context.as_ref(),
            );
        }

        tokio::select! {
            biased;
            () = identity_lifetime.cancelled() => {
                drop(served);
                Ok(HttpAccessConnectionOutcome::Cancelled)
            }
            () = cancellation.cancelled() => {
                if identity_lifetime.is_cancelled() {
                    drop(served);
                    return Ok(HttpAccessConnectionOutcome::Cancelled);
                }
                shutdown.send_replace(true);
                map_access_flow_connection_result(
                    served.await,
                    HttpAccessConnectionOutcome::Cancelled,
                    started,
                    &identity_attribution,
                    execution_context.as_ref(),
                )
            }
            result = &mut served => {
                map_access_flow_connection_result(
                    result,
                    HttpAccessConnectionOutcome::Complete,
                    started,
                    &identity_attribution,
                    execution_context.as_ref(),
                )
            }
        }
    }

    #[cfg(test)]
    fn with_test_handler(handler: Arc<dyn ListenerConnectionHandler>) -> Self {
        Self {
            connection_handler: handler,
            transparent_https_mitm_tls: None,
        }
    }
}

fn access_flow_rejected(
    started: Instant,
    phase: HttpAccessConnectionRejectionPhase,
    reason: HttpAccessConnectionRejectionReason,
    identity_attribution: IdentityAttribution,
    execution_context: Option<ExecutionContext>,
) -> HttpAccessConnectionError {
    HttpAccessConnectionError::ConnectionRejected(HttpAccessConnectionRejection::new(
        phase,
        reason,
        identity_attribution,
        execution_context,
        None,
        started.elapsed(),
    ))
}

fn identity_context_allowed(mode: ListenerIdentityMode, identity: &IdentityContext) -> bool {
    matches!(
        (mode, identity),
        (ListenerIdentityMode::Disabled, IdentityContext::Disabled)
            | (
                ListenerIdentityMode::Optional,
                IdentityContext::Anonymous | IdentityContext::Authenticated(_)
            )
            | (
                ListenerIdentityMode::Required,
                IdentityContext::Authenticated(_)
            )
    )
}

/// Successful terminal state of one Access Flow HTTP connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpAccessConnectionOutcome {
    /// The connection completed before its serving lifetime ended.
    Complete,
    /// A serving or admitted-identity lifetime ended the connection.
    Cancelled,
}

/// Stable phase at which an admitted Access Flow connection was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HttpAccessConnectionRejectionPhase {
    /// Projecting and binding the already-admitted Access Flow identity.
    IngressIdentity,
    /// Selecting HTTP/1 or HTTP/2 from the application stream.
    ProtocolSelection,
    /// Reading and validating the inner TLS `ClientHello`.
    TlsClientHello,
    /// Acquiring and activating the inner TLS server identity.
    TlsIdentity,
    /// Completing the inner TLS handshake.
    TlsHandshake,
}

impl HttpAccessConnectionRejectionPhase {
    /// Returns the stable snake-case diagnostic token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IngressIdentity => "ingress_identity",
            Self::ProtocolSelection => "protocol_selection",
            Self::TlsClientHello => "tls_client_hello",
            Self::TlsIdentity => "tls_identity",
            Self::TlsHandshake => "tls_handshake",
        }
    }
}

impl fmt::Display for HttpAccessConnectionRejectionPhase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Stable reason an admitted Access Flow connection was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HttpAccessConnectionRejectionReason {
    /// Remote ingress did not carry an authenticated identity.
    IdentityRequired,
    /// Identity context and retirement state were internally inconsistent.
    InvalidIdentityLifetime,
    /// The admitted identity was already expired or retired.
    IdentityExpired,
    /// The activation deadline elapsed.
    DeadlineExceeded,
    /// The admitted application stream failed or ended during activation.
    Transport,
    /// The presented TLS server name was not canonical.
    InvalidServerName,
    /// Transparent HTTPS did not present a required TLS server name.
    MissingServerName,
    /// No enabled HTTP application protocol could be negotiated.
    ApplicationProtocol,
    /// Inner TLS identity generation or activation failed.
    TlsIdentityUnavailable,
    /// Bounded inner TLS identity capacity was exhausted.
    CapacityExceeded,
    /// The peer or TLS engine rejected the inner handshake.
    Handshake,
}

impl HttpAccessConnectionRejectionReason {
    /// Returns the stable snake-case diagnostic token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IdentityRequired => "identity_required",
            Self::InvalidIdentityLifetime => "invalid_identity_lifetime",
            Self::IdentityExpired => "identity_expired",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::Transport => "transport",
            Self::InvalidServerName => "invalid_server_name",
            Self::MissingServerName => "missing_server_name",
            Self::ApplicationProtocol => "application_protocol",
            Self::TlsIdentityUnavailable => "tls_identity_unavailable",
            Self::CapacityExceeded => "capacity_exceeded",
            Self::Handshake => "handshake",
        }
    }
}

impl fmt::Display for HttpAccessConnectionRejectionReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Sanitized diagnostic for one rejected admitted Access Flow connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpAccessConnectionRejection {
    phase: HttpAccessConnectionRejectionPhase,
    reason: HttpAccessConnectionRejectionReason,
    identity_attribution: IdentityAttribution,
    execution_context: Option<ExecutionContext>,
    server_name: Option<CanonicalHost>,
    elapsed: Duration,
}

impl HttpAccessConnectionRejection {
    /// Builds a diagnostic from stable checked semantic fields.
    #[must_use]
    pub const fn new(
        phase: HttpAccessConnectionRejectionPhase,
        reason: HttpAccessConnectionRejectionReason,
        identity_attribution: IdentityAttribution,
        execution_context: Option<ExecutionContext>,
        server_name: Option<CanonicalHost>,
        elapsed: Duration,
    ) -> Self {
        Self {
            phase,
            reason,
            identity_attribution,
            execution_context,
            server_name,
            elapsed,
        }
    }

    /// Returns the stable activation phase.
    #[must_use]
    pub const fn phase(&self) -> HttpAccessConnectionRejectionPhase {
        self.phase
    }

    /// Returns the stable rejection reason.
    #[must_use]
    pub const fn reason(&self) -> HttpAccessConnectionRejectionReason {
        self.reason
    }

    /// Returns the sanitized checked identity attached to the admitted flow.
    #[must_use]
    pub const fn identity_attribution(&self) -> &IdentityAttribution {
        &self.identity_attribution
    }

    /// Returns the optional checked execution context attached to the admitted flow.
    #[must_use]
    pub const fn execution_context(&self) -> Option<&ExecutionContext> {
        self.execution_context.as_ref()
    }

    /// Returns canonical validated SNI when it was available before rejection.
    #[must_use]
    pub const fn server_name(&self) -> Option<&CanonicalHost> {
        self.server_name.as_ref()
    }

    /// Returns monotonic elapsed serving time before rejection.
    #[must_use]
    pub const fn elapsed(&self) -> Duration {
        self.elapsed
    }
}

/// Sanitized failure serving one admitted Access Flow.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HttpAccessConnectionError {
    /// The listener is not a compatible transparent HTTP/HTTPS configuration.
    InvalidListener,
    /// Connection protocol or TLS activation rejected the peer.
    ConnectionRejected(HttpAccessConnectionRejection),
    /// An internal service invariant or task failed.
    ServiceFailure,
}

impl fmt::Display for HttpAccessConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidListener => "invalid Access Flow HTTP listener",
            Self::ConnectionRejected(_) => "Access Flow HTTP connection rejected",
            Self::ServiceFailure => "Access Flow HTTP service failed",
        })
    }
}

impl std::error::Error for HttpAccessConnectionError {}

fn map_access_flow_connection_result(
    result: Result<(), ConnectionHandlerError>,
    outcome: HttpAccessConnectionOutcome,
    started: Instant,
    identity_attribution: &IdentityAttribution,
    execution_context: Option<&ExecutionContext>,
) -> Result<HttpAccessConnectionOutcome, HttpAccessConnectionError> {
    match result {
        Ok(()) => Ok(outcome),
        Err(ConnectionHandlerError::Rejected(rejection)) => rejection.access_flow.map_or(
            Err(HttpAccessConnectionError::ServiceFailure),
            |diagnostic| {
                Err(HttpAccessConnectionError::ConnectionRejected(
                    HttpAccessConnectionRejection::new(
                        diagnostic.phase,
                        diagnostic.reason,
                        identity_attribution.clone(),
                        execution_context.cloned(),
                        diagnostic.server_name,
                        started.elapsed(),
                    ),
                ))
            },
        ),
        Err(ConnectionHandlerError::Internal(_)) => Err(HttpAccessConnectionError::ServiceFailure),
    }
}

fn validate_listener_assets(
    listeners: &[PreboundListener],
    services: &ListenerServices,
) -> Result<(), RuntimeError> {
    for listener in listeners {
        let config = listener.config();
        match config.mode() {
            ListenerMode::ExplicitHttp
                if config.http1_connect_policy() == Http1ConnectPolicy::Mitm =>
            {
                validate_mitm_protocols(
                    services.explicit_http_mitm_tls.as_deref(),
                    config.protocols(),
                )?;
            }
            ListenerMode::ExplicitHttps => {
                let Some(static_tls) = services.static_tls.as_deref() else {
                    return Err(RuntimeError::InvalidInput);
                };
                if static_tls.protocols() != config.protocols() {
                    return Err(RuntimeError::InvalidInput);
                }
                if config.http1_connect_policy() == Http1ConnectPolicy::Mitm {
                    validate_mitm_protocols(
                        services.explicit_https_mitm_tls.as_deref(),
                        config.protocols(),
                    )?;
                }
            }
            ListenerMode::TransparentHttps => validate_mitm_protocols(
                services.transparent_https_mitm_tls.as_deref(),
                config.protocols(),
            )?,
            ListenerMode::OriginHttps => {
                let Some(static_tls) = services.static_tls.as_deref() else {
                    return Err(RuntimeError::InvalidInput);
                };
                if static_tls.protocols() != config.protocols() {
                    return Err(RuntimeError::InvalidInput);
                }
            }
            ListenerMode::ExplicitHttp
            | ListenerMode::TransparentHttp
            | ListenerMode::OriginHttp => {}
        }
    }
    Ok(())
}

fn validate_mitm_protocols(
    acceptor: Option<&MitmTlsAcceptor>,
    protocols: &HttpProtocolSet,
) -> Result<(), RuntimeError> {
    let Some(acceptor) = acceptor else {
        return Err(RuntimeError::InvalidInput);
    };
    if acceptor.protocols() != protocols {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(())
}

#[cfg(test)]
struct TokioMitmTransport(tokio::net::TcpStream);

#[cfg(test)]
impl MitmTransport for TokioMitmTransport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut read = ReadBuf::new(buffer);
        match Pin::new(&mut self.0).poll_read(context, &mut read) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(read.filled().len())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(context)
    }
}

#[cfg(test)]
struct TokioMitmTlsSession {
    session: Pin<Box<MitmTlsSession>>,
}

#[cfg(test)]
impl TokioMitmTlsSession {
    fn new(session: MitmTlsSession) -> Self {
        Self {
            session: Box::pin(session),
        }
    }
}

#[cfg(test)]
impl AsyncRead for TokioMitmTlsSession {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let unfilled = buffer.initialize_unfilled();
        match self.session.as_mut().poll_read(context, unfilled) {
            Poll::Ready(Ok(count)) if count <= unfilled.len() => {
                buffer.advance(count);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MITM session returned an invalid read length",
            ))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
impl AsyncWrite for TokioMitmTlsSession {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.session.as_mut().poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.session.as_mut().poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.session.as_mut().poll_shutdown(context)
    }
}

#[derive(Clone)]
#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
pub(crate) struct ConnectionFacts {
    pub(crate) projection: StandaloneIngressProjection,
    pub(crate) original_destination: Option<SocketAddr>,
    pub(crate) identity: BoundIdentity,
    pub(crate) execution_context: Option<ExecutionContext>,
}

pub(crate) struct AcceptedSocket {
    pub(crate) stream: BoxedConnectionIo,
    pub(crate) facts: ConnectionFacts,
}

fn adopt_accepted_socket(
    mode: ListenerMode,
    stream: TcpStream,
    original_destination: &dyn OriginalDestinationProvider,
    local_addresses: &dyn LocalAddressProvider,
) -> Result<AcceptedSocket, RuntimeError> {
    let (stream, peer, peer_is_local, original_destination) = adopt_accepted_socket_with(
        mode,
        stream,
        original_destination,
        local_addresses,
        |stream| tokio::net::TcpStream::from_std(stream).map_err(|_| RuntimeError::ServiceFailure),
    )?;
    Ok(AcceptedSocket {
        stream: Box::new(stream),
        facts: ConnectionFacts {
            projection: StandaloneIngressProjection::from_tcp(peer, peer_is_local),
            original_destination,
            identity: BoundIdentity::disabled(),
            execution_context: None,
        },
    })
}

fn adopt_accepted_socket_with<T>(
    mode: ListenerMode,
    stream: TcpStream,
    original_destination: &dyn OriginalDestinationProvider,
    local_addresses: &dyn LocalAddressProvider,
    convert: impl FnOnce(TcpStream) -> Result<T, RuntimeError>,
) -> Result<(T, SocketAddr, bool, Option<SocketAddr>), RuntimeError> {
    let peer = stream
        .peer_addr()
        .map_err(|_| RuntimeError::ServiceFailure)?;
    let local = stream
        .local_addr()
        .map_err(|_| RuntimeError::ServiceFailure)?;
    validate_accepted_address(peer)?;
    validate_accepted_address(local)?;
    let local_is_known = local_addresses.is_local_address(local.ip())?;
    if !local.ip().is_loopback() && !local_is_known {
        return Err(RuntimeError::BindingMismatch);
    }
    let peer_is_known = local_addresses.is_local_address(peer.ip())?;
    let peer_is_local = peer.ip().is_loopback() || peer_is_known;

    let original_destination = if matches!(
        mode,
        ListenerMode::TransparentHttp | ListenerMode::TransparentHttps
    ) {
        let destination = original_destination.original_destination(&stream)?;
        validate_accepted_address(destination)?;
        Some(destination)
    } else {
        None
    };

    stream
        .set_nonblocking(true)
        .map_err(|_| RuntimeError::ServiceFailure)?;
    let stream = convert(stream)?;
    Ok((stream, peer, peer_is_local, original_destination))
}

fn validate_accepted_address(address: SocketAddr) -> Result<(), RuntimeError> {
    if address.port() == 0 || address.ip().is_unspecified() || address.ip().is_multicast() {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum SupervisorCommand {
    StopAdmission,
    Drain,
    Abort,
}

struct ListenerSupervisor {
    commands: mpsc::UnboundedSender<SupervisorCommand>,
    admission_closed: watch::Receiver<bool>,
    task: AsyncMutex<Option<JoinHandle<()>>>,
    abort: AbortHandle,
}

struct AbortTaskOnDrop(tokio::task::AbortHandle);

impl Drop for AbortTaskOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl ListenerSupervisor {
    fn begin_stop(&self) {
        let _ = self.commands.send(SupervisorCommand::StopAdmission);
    }

    fn begin_drain(&self) {
        let _ = self.commands.send(SupervisorCommand::Drain);
    }

    async fn wait_for_admission_closed(&self) {
        let mut closed = self.admission_closed.clone();
        while !*closed.borrow_and_update() {
            if closed.changed().await.is_err() {
                break;
            }
        }
    }

    async fn join(&self) {
        let mut task = self.task.lock().await;
        if let Some(task) = task.as_mut() {
            let _ = task.await;
        }
        *task = None;
    }

    fn force_abort(&self) {
        let _ = self.commands.send(SupervisorCommand::Abort);
    }

    fn abort_task(&self) {
        self.abort.abort();
    }
}

/// The sole owner of an activated listener set and its private supervisors.
#[must_use = "the listener runtime must be retained and joined during shutdown"]
pub struct ListenerRuntime {
    supervisors: Vec<Arc<ListenerSupervisor>>,
    ready: Arc<AtomicBool>,
    _services: Arc<ListenerServices>,
}

impl ListenerRuntime {
    /// Consumes and activates a fully checked prebound listener bundle.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::InvalidInput`] outside a current Tokio runtime or
    /// if bundle invariants do not hold, or [`RuntimeError::ServiceFailure`] if
    /// socket adoption fails. Every fallible operation completes before any
    /// supervisor is spawned, so activation has no post-adoption cancellation
    /// point.
    pub fn start(
        bundle: PreboundListenerBundle,
        services: ListenerServices,
    ) -> Result<Self, RuntimeError> {
        let handle = Handle::try_current().map_err(|_| RuntimeError::InvalidInput)?;
        validate_listeners(&bundle.listeners)?;
        validate_listener_assets(&bundle.listeners, &services)?;
        #[cfg(test)]
        if services.fail_before_registration.is_some_and(|mode| {
            bundle
                .listeners
                .iter()
                .any(|listener| listener.config.mode() == mode)
        }) {
            return Err(RuntimeError::ServiceFailure);
        }
        let services = Arc::new(services);
        let ready = Arc::new(AtomicBool::new(false));
        let (publish, publication) = watch::channel(false);
        let mut prepared = Vec::with_capacity(bundle.listeners.len());
        for listener in bundle.listeners {
            let endpoint = match listener.endpoint {
                PreboundListenerEndpoint::Tcp(socket) => RuntimeListener::Tcp(
                    tokio::net::TcpListener::from_std(socket)
                        .map_err(|_| RuntimeError::ServiceFailure)?,
                ),
            };
            prepared.push((listener.config, endpoint));
        }

        let mut supervisors = Vec::with_capacity(prepared.len());
        for (config, socket) in prepared {
            let mode = config.mode();
            let (command_send, command_receive) = mpsc::unbounded_channel();
            let (admission_closed_send, admission_closed) = watch::channel(false);
            let inner_services = Arc::clone(&services);
            let inner_ready = Arc::clone(&ready);
            let supervisor_ready = Arc::clone(&ready);
            let supervisor_publication = publication.clone();
            let observer = Arc::clone(&services.failure_observer);
            let inner = handle.spawn(run_listener_supervisor(
                config,
                socket,
                command_receive,
                admission_closed_send,
                supervisor_publication,
                inner_services,
                supervisor_ready,
            ));
            let abort_inner = AbortTaskOnDrop(inner.abort_handle());
            let task = handle.spawn(async move {
                let _abort_inner = abort_inner;
                let result = inner.await;
                inner_ready.store(false, Ordering::Release);
                match result {
                    Ok(Some(error)) => observer.listener_failed(mode, error),
                    Err(_) => observer.listener_failed(mode, RuntimeError::ServiceFailure),
                    Ok(None) => {}
                }
            });
            let abort = task.abort_handle();
            supervisors.push(Arc::new(ListenerSupervisor {
                commands: command_send,
                admission_closed,
                task: AsyncMutex::new(Some(task)),
                abort,
            }));
        }
        ready.store(true, Ordering::Release);
        publish.send_replace(true);

        Ok(Self {
            supervisors,
            ready,
            _services: services,
        })
    }

    /// Reports whether the entire listener set has registered and published.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Stops new connection admission without releasing listener ownership.
    ///
    /// This operation is idempotent. Call [`Self::shutdown_and_wait`] later to
    /// join all listener and connection tasks.
    pub fn begin_shutdown(&self) {
        self.ready.store(false, Ordering::Release);
        for supervisor in &self.supervisors {
            supervisor.begin_stop();
        }
    }

    /// Stops new connection admission and waits until every listening socket is closed.
    ///
    /// Existing connection tasks remain owned and are not joined by this method.
    /// Calling it repeatedly or concurrently is safe.
    pub async fn stop_admission_and_wait_closed(&self) {
        self.begin_shutdown();
        for supervisor in &self.supervisors {
            supervisor.wait_for_admission_closed().await;
        }
    }

    /// Stops admission and joins every listener and connection task.
    ///
    /// When `deadline` is present, graceful draining is allowed only until that
    /// absolute monotonic deadline. At the deadline all remaining supervisors and
    /// their connection tasks are aborted and joined before this method returns.
    /// `None` permits the runtime's normal bounded connection drain to finish.
    pub async fn shutdown_and_wait(&self, deadline: Option<Instant>) {
        self.stop_admission_and_wait_closed().await;
        for supervisor in &self.supervisors {
            supervisor.begin_drain();
        }
        let drained = if let Some(deadline) = deadline {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => false,
                () = join_supervisors(&self.supervisors) => true,
            }
        } else {
            join_supervisors(&self.supervisors).await;
            true
        };
        if !drained {
            for supervisor in &self.supervisors {
                supervisor.force_abort();
            }
            join_supervisors(&self.supervisors).await;
        }
    }
}

impl Drop for ListenerRuntime {
    fn drop(&mut self) {
        self.ready.store(false, Ordering::Release);
        for supervisor in &self.supervisors {
            supervisor.begin_stop();
            supervisor.abort_task();
        }
    }
}

enum RuntimeListener {
    Tcp(tokio::net::TcpListener),
}

enum AcceptedTransport {
    Tcp(tokio::net::TcpStream),
}

impl RuntimeListener {
    async fn accept(&self) -> io::Result<AcceptedTransport> {
        match self {
            Self::Tcp(listener) => listener
                .accept()
                .await
                .map(|(stream, _)| AcceptedTransport::Tcp(stream)),
        }
    }
}

async fn join_supervisors(supervisors: &[Arc<ListenerSupervisor>]) {
    for supervisor in supervisors {
        supervisor.join().await;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AcceptErrorDisposition {
    Retry,
    Backoff,
    Terminal,
}

fn classify_accept_error(error: &io::Error) -> AcceptErrorDisposition {
    match error.kind() {
        io::ErrorKind::Interrupted
        | io::ErrorKind::WouldBlock
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset => AcceptErrorDisposition::Retry,
        _ if matches!(
            error.raw_os_error(),
            Some(12 | 23 | 24 | 55 | 105 | 10_024 | 10_055)
        ) =>
        {
            AcceptErrorDisposition::Backoff
        }
        _ => AcceptErrorDisposition::Terminal,
    }
}

async fn run_listener_supervisor(
    config: ListenerConfig,
    listener: RuntimeListener,
    mut commands: mpsc::UnboundedReceiver<SupervisorCommand>,
    admission_closed: watch::Sender<bool>,
    mut publication: watch::Receiver<bool>,
    services: Arc<ListenerServices>,
    ready: Arc<AtomicBool>,
) -> Option<RuntimeError> {
    if !wait_for_publication(&mut publication, &mut commands).await {
        return None;
    }

    let permits = Arc::new(Semaphore::new(config.limits().max_connections()));
    let mut connections = JoinSet::new();
    let (shutdown_connections, _) = watch::channel(false);
    let mut retry_backoff = ACCEPT_RETRY_INITIAL_BACKOFF;

    let failure = 'accepting: loop {
        let permit = tokio::select! {
            biased;
            _ = commands.recv() => break 'accepting None,
            joined = connections.join_next(), if !connections.is_empty() => {
                if let Some(error) = connection_failure(joined.as_ref()) {
                    break 'accepting Some(error);
                }
                continue;
            }
            permit = Arc::clone(&permits).acquire_owned() => {
                match permit {
                    Ok(permit) => permit,
                    Err(_) => break 'accepting Some(RuntimeError::ServiceFailure),
                }
            }
        };

        let accepted = tokio::select! {
            biased;
            _ = commands.recv() => {
                drop(permit);
                break 'accepting None;
            }
            joined = connections.join_next(), if !connections.is_empty() => {
                drop(permit);
                if let Some(error) = connection_failure(joined.as_ref()) {
                    break 'accepting Some(error);
                }
                continue;
            }
            accepted = listener.accept() => accepted,
        };

        let transport = match accepted {
            Ok(accepted) => {
                retry_backoff = ACCEPT_RETRY_INITIAL_BACKOFF;
                accepted
            }
            Err(error) => {
                drop(permit);
                match classify_accept_error(&error) {
                    AcceptErrorDisposition::Retry => continue,
                    AcceptErrorDisposition::Backoff => {
                        if retry_delay_or_stop(&mut commands, retry_backoff).await {
                            break 'accepting None;
                        }
                        retry_backoff = retry_backoff
                            .saturating_mul(2)
                            .min(ACCEPT_RETRY_MAX_BACKOFF);
                        continue;
                    }
                    AcceptErrorDisposition::Terminal => {
                        break 'accepting Some(RuntimeError::ServiceFailure);
                    }
                }
            }
        };

        dispatch_accepted_connection(
            &config,
            &services,
            transport,
            permit,
            shutdown_connections.subscribe(),
            &mut connections,
        );
    };

    drop(listener);
    admission_closed.send_replace(true);
    let failure = finish_listener_connections(
        failure,
        &mut connections,
        &mut commands,
        &shutdown_connections,
    )
    .await;
    if failure.is_some() {
        ready.store(false, Ordering::Release);
    }
    failure
}

async fn finish_listener_connections(
    failure: Option<RuntimeError>,
    connections: &mut JoinSet<Result<(), RuntimeError>>,
    commands: &mut mpsc::UnboundedReceiver<SupervisorCommand>,
    shutdown_connections: &watch::Sender<bool>,
) -> Option<RuntimeError> {
    let (post_admission_failure, force_abort) = if failure.is_none() {
        wait_for_drain_command(connections, commands).await
    } else {
        (None, false)
    };
    shutdown_connections.send_replace(true);
    let drain_failure = if force_abort {
        abort_connections(connections).await
    } else {
        drain_connections(connections, commands).await
    };
    failure.or(post_admission_failure).or(drain_failure)
}

async fn wait_for_publication(
    publication: &mut watch::Receiver<bool>,
    commands: &mut mpsc::UnboundedReceiver<SupervisorCommand>,
) -> bool {
    loop {
        if *publication.borrow_and_update() {
            return true;
        }
        tokio::select! {
            biased;
            command = commands.recv() => match command {
                Some(
                    SupervisorCommand::StopAdmission
                    | SupervisorCommand::Drain
                    | SupervisorCommand::Abort,
                )
                | None => return false,
            },
            changed = publication.changed() => {
                if changed.is_err() && !*publication.borrow() {
                    return false;
                }
            }
        }
    }
}

async fn retry_delay_or_stop(
    commands: &mut mpsc::UnboundedReceiver<SupervisorCommand>,
    duration: Duration,
) -> bool {
    let delay = sleep(duration);
    tokio::pin!(delay);
    tokio::select! {
        biased;
        command = commands.recv() => match command {
            Some(
                SupervisorCommand::StopAdmission
                | SupervisorCommand::Drain
                | SupervisorCommand::Abort,
            )
            | None => true,
        },
        () = &mut delay => false,
    }
}

async fn wait_for_drain_command(
    connections: &mut JoinSet<Result<(), RuntimeError>>,
    commands: &mut mpsc::UnboundedReceiver<SupervisorCommand>,
) -> (Option<RuntimeError>, bool) {
    loop {
        tokio::select! {
            biased;
            command = commands.recv() => match command {
                Some(SupervisorCommand::StopAdmission) => {}
                Some(SupervisorCommand::Drain) => return (None, false),
                Some(SupervisorCommand::Abort) | None => return (None, true),
            },
            joined = connections.join_next(), if !connections.is_empty() => {
                if let Some(error) = connection_failure(joined.as_ref()) {
                    return (Some(error), false);
                }
            }
        }
    }
}

async fn abort_connections(
    connections: &mut JoinSet<Result<(), RuntimeError>>,
) -> Option<RuntimeError> {
    connections.abort_all();
    let mut failure = None;
    while let Some(joined) = connections.join_next().await {
        if !matches!(&joined, Err(error) if error.is_cancelled()) {
            failure = failure.or_else(|| connection_failure(Some(&joined)));
        }
    }
    failure
}

fn dispatch_accepted_connection(
    config: &ListenerConfig,
    services: &Arc<ListenerServices>,
    transport: AcceptedTransport,
    permit: tokio::sync::OwnedSemaphorePermit,
    shutdown: watch::Receiver<bool>,
    connections: &mut JoinSet<Result<(), RuntimeError>>,
) {
    let config = config.clone();
    let services = Arc::clone(services);
    connections.spawn(async move {
        let _permit = permit;
        let connection_shutdown = ConnectionShutdown(shutdown);
        let socket = match transport {
            AcceptedTransport::Tcp(stream) => {
                let Ok(stream) = stream.into_std() else {
                    services.failure_observer.connection_rejected(
                        config.mode(),
                        ListenerTransport::Tcp,
                        RuntimeError::ServiceFailure,
                    );
                    return Ok(());
                };
                match adopt_accepted_socket(
                    config.mode(),
                    stream,
                    services.original_destination.as_ref(),
                    services.local_address.as_ref(),
                ) {
                    Ok(socket) => socket,
                    Err(error) => {
                        services.failure_observer.connection_rejected(
                            config.mode(),
                            ListenerTransport::Tcp,
                            error,
                        );
                        return Ok(());
                    }
                }
            }
        };
        let mode = config.mode();
        let transport = config.transport();
        match services
            .connection_handler
            .serve(config, socket, connection_shutdown)
            .await
        {
            Ok(()) => Ok(()),
            Err(ConnectionHandlerError::Rejected(error)) => {
                services
                    .failure_observer
                    .connection_rejected(mode, transport, error.runtime);
                Ok(())
            }
            Err(ConnectionHandlerError::Internal(error)) => Err(error),
        }
    });
}

fn connection_failure(
    joined: Option<&Result<Result<(), RuntimeError>, tokio::task::JoinError>>,
) -> Option<RuntimeError> {
    match joined {
        Some(Ok(Ok(()))) | None => None,
        Some(Ok(Err(error))) => Some(*error),
        Some(Err(_)) => Some(RuntimeError::ServiceFailure),
    }
}

async fn drain_connections(
    connections: &mut JoinSet<Result<(), RuntimeError>>,
    commands: &mut mpsc::UnboundedReceiver<SupervisorCommand>,
) -> Option<RuntimeError> {
    let mut failure = None;
    let drained = timeout(LISTENER_GRACEFUL_DRAIN, async {
        loop {
            tokio::select! {
                biased;
                command = commands.recv() => match command {
                    Some(SupervisorCommand::Abort) | None => return false,
                    Some(SupervisorCommand::StopAdmission | SupervisorCommand::Drain) => {}
                },
                joined = connections.join_next() => match joined {
                    Some(joined) => {
                        failure = failure.or_else(|| connection_failure(Some(&joined)));
                    }
                    None => return true,
                }
            }
        }
    })
    .await
    .unwrap_or(false);
    if !drained {
        connections.abort_all();
        while let Some(joined) = connections.join_next().await {
            if !matches!(&joined, Err(error) if error.is_cancelled()) {
                failure = failure.or_else(|| connection_failure(Some(&joined)));
            }
        }
    }
    failure
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::fs;
    use std::net::{Ipv4Addr, SocketAddrV4};
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;
    #[cfg(unix)]
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    #[cfg(unix)]
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::ForwardingCancellation;
    use access_async_contracts::BoxAccessFuture;
    use access_flow::{
        AccessFlowAcceptor, AccessFlowAdmission, AccessFlowAdmissionInput,
        AccessFlowAdmissionOutcome, AccessFlowAllowedPresentations, AccessFlowDestination,
        AccessFlowPreface, EstablishedAccessFlowChannel, PrefixedIo,
    };
    use access_identity::IdentityPresentation;
    #[cfg(unix)]
    use http_access_mitm::{GeneratedCertificateAuthority, MitmLimits, PrivateStorageRoot};
    #[cfg(unix)]
    use rustls::pki_types::{CertificateDer, ServerName};
    #[cfg(unix)]
    use rustls::{ClientConfig, RootCertStore};
    use std::convert::Infallible;
    use std::num::NonZeroU16;
    use tokio::io::AsyncWriteExt as _;

    #[cfg(unix)]
    static NEXT_TLS_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

    #[cfg(unix)]
    struct TlsTestDirectory(PathBuf);

    #[cfg(unix)]
    impl TlsTestDirectory {
        fn new() -> Self {
            let sequence = NEXT_TLS_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .canonicalize()
                .expect("canonical test temp directory")
                .join(format!(
                    "http-access-runtime-listener-tls-{}-{sequence}",
                    std::process::id()
                ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }

        fn root(&self) -> PrivateStorageRoot {
            PrivateStorageRoot::open_or_create(&self.0).unwrap()
        }
    }

    #[cfg(unix)]
    impl Drop for TlsTestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct TestProvider;

    struct UnreachableRequestFactory;

    struct DisabledAdmission;

    struct AuthenticatedAdmission {
        identity: access_identity::AuthenticatedIdentity,
        retirement: ForwardingCancellation,
    }

    struct PendingLocalFactory {
        pending: Option<Arc<tokio::sync::Notify>>,
    }
    struct PendingPreparationFactory {
        entered: Arc<tokio::sync::Notify>,
    }
    struct PendingLocalContext {
        pending: Option<Arc<tokio::sync::Notify>>,
    }
    struct PendingClock;
    struct PrefixThenPendingBody {
        phase: u8,
        pending: Option<Arc<tokio::sync::Notify>>,
    }

    impl crate::Clock for PendingClock {
        fn monotonic_millis(&self) -> u64 {
            1
        }

        fn unix_millis(&self) -> u64 {
            1
        }

        fn sleep_until(&self, _deadline_millis: u64) -> crate::BoxFuture<'static, ()> {
            Box::pin(std::future::pending())
        }
    }

    impl crate::BodySource for PrefixThenPendingBody {
        fn poll_next(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            budget: &crate::BodyBudget,
        ) -> Poll<Result<crate::BodySourceEvent, RuntimeError>> {
            match self.phase {
                0 => {
                    self.phase = 1;
                    Poll::Ready(Ok(crate::BodySourceEvent::Progress))
                }
                1 => {
                    self.phase = 2;
                    Poll::Ready(
                        budget
                            .copy_chunk(b"body-prefix")
                            .map(crate::BodySourceEvent::Chunk),
                    )
                }
                _ => {
                    if let Some(pending) = self.pending.take() {
                        pending.notify_one();
                    }
                    Poll::Pending
                }
            }
        }

        fn poll_trailers(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &crate::BodyBudget,
        ) -> Poll<Result<Option<crate::RuntimeTrailers>, RuntimeError>> {
            Poll::Pending
        }
    }

    impl StandaloneRequestFactory for PendingLocalFactory {
        fn prepare(
            &self,
            ingress: crate::StandaloneIngress,
        ) -> crate::BoxFuture<'_, Result<crate::PreparedStandaloneRequest, RuntimeError>> {
            Box::pin(async move {
                let (
                    facts,
                    projection,
                    _,
                    identity,
                    identity_provenance,
                    execution_context,
                    body,
                    _,
                ) = ingress.into_parts();
                let peer = projection.client();
                let bounds = crate::BodyBounds::new(1_024, 1_024, 512, 0, 0, 10_000).unwrap();
                let body = body.into_runtime_body(
                    bounds,
                    Arc::new(PendingClock),
                    crate::test_body_budget(4_096).unwrap(),
                    10_000,
                )?;
                let request = crate::RuntimeRequest::new(
                    facts.clone(),
                    peer.ip(),
                    http_access_types::PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new())
                        .unwrap(),
                    http_access_types::BodyRepresentation::PreservedContentCoded,
                    body,
                    10_000,
                    identity,
                    execution_context,
                    identity_provenance,
                )?;
                Ok(crate::PreparedStandaloneRequest::new(
                    request,
                    PendingLocalContext {
                        pending: self.pending.clone(),
                    },
                ))
            })
        }
    }

    impl StandaloneRequestFactory for PendingPreparationFactory {
        fn prepare(
            &self,
            _ingress: crate::StandaloneIngress,
        ) -> crate::BoxFuture<'_, Result<crate::PreparedStandaloneRequest, RuntimeError>> {
            Box::pin(async move {
                self.entered.notify_one();
                std::future::pending().await
            })
        }
    }

    struct ProjectionCaptureFactory {
        captured: mpsc::UnboundedSender<(
            StandaloneIngressProjection,
            Option<access_execution_context::ExecutionContext>,
        )>,
    }

    impl StandaloneRequestFactory for ProjectionCaptureFactory {
        fn prepare(
            &self,
            ingress: crate::StandaloneIngress,
        ) -> crate::BoxFuture<'_, Result<crate::PreparedStandaloneRequest, RuntimeError>> {
            let (_, projection, _, _, _, execution_context, _, _) = ingress.into_parts();
            self.captured.send((projection, execution_context)).unwrap();
            Box::pin(std::future::ready(Err(RuntimeError::RequestRejected)))
        }
    }

    impl crate::DecisionProvider for PendingLocalContext {
        fn decide<'a>(
            &'a self,
            _facts: &'a http_access_types::InterceptedRequestFacts,
            request: crate::RuntimeRequest,
        ) -> crate::BoxFuture<'a, crate::ProviderOutcome> {
            let bounds = crate::BodyBounds::new(1_024, 1_024, 512, 0, 0, 10_000).unwrap();
            let policy = request.local_response_policy(bounds, 8, 1_024).unwrap();
            let body = crate::RuntimeBody::new(
                Box::pin(PrefixThenPendingBody {
                    phase: 0,
                    pending: self.pending.clone(),
                }),
                bounds,
                Arc::new(PendingClock),
                crate::test_body_budget(4_096).unwrap(),
                10_000,
            )
            .unwrap();
            Box::pin(std::future::ready(crate::ProviderOutcome::Respond(
                crate::RuntimeResponse::new(200, Vec::new(), body, policy).unwrap(),
            )))
        }
    }

    impl crate::StandaloneDispatch for PendingLocalContext {
        type Output = crate::StandaloneTerminal;

        fn fail_closed(
            &self,
            _error: crate::RequestPipelineError,
        ) -> crate::BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("pending local response failed closed") })
        }

        fn respond(&self, response: crate::RuntimeResponse) -> crate::BoxFuture<'_, Self::Output> {
            Box::pin(std::future::ready(crate::StandaloneTerminal::Local {
                response: Box::new(response),
                close_connection: false,
            }))
        }

        fn synthesize(
            &self,
            response: crate::HttpUnitSyntheticResponse,
        ) -> crate::BoxFuture<'_, Self::Output> {
            let (response, connection) = response.into_parts();
            Box::pin(std::future::ready(crate::StandaloneTerminal::Local {
                response: Box::new(response),
                close_connection: matches!(connection, crate::HttpUnitConnectionDisposition::Close),
            }))
        }

        fn forward(
            &self,
            _exchange: crate::StandaloneExchange,
        ) -> crate::BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("pending local response forwarded") })
        }
    }

    impl AccessFlowAdmission<()> for DisabledAdmission {
        type Facts = AdmittedIdentity;
        type Error = Infallible;

        fn admit<'a>(
            &'a self,
            input: AccessFlowAdmissionInput<'a, ()>,
        ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>>
        {
            Box::pin(std::future::ready(Ok(AccessFlowAdmissionOutcome::new(
                AdmittedIdentity::disabled(),
                input.execution_context.cloned(),
            ))))
        }
    }

    struct AnonymousAdmission;

    impl AccessFlowAdmission<()> for AnonymousAdmission {
        type Facts = AdmittedIdentity;
        type Error = Infallible;

        fn admit<'a>(
            &'a self,
            input: AccessFlowAdmissionInput<'a, ()>,
        ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>>
        {
            Box::pin(std::future::ready(Ok(AccessFlowAdmissionOutcome::new(
                AdmittedIdentity::anonymous(),
                input.execution_context.cloned(),
            ))))
        }
    }

    impl AccessFlowAdmission<()> for AuthenticatedAdmission {
        type Facts = AdmittedIdentity;
        type Error = Infallible;

        fn admit<'a>(
            &'a self,
            input: AccessFlowAdmissionInput<'a, ()>,
        ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>>
        {
            Box::pin(std::future::ready(Ok(AccessFlowAdmissionOutcome::new(
                AdmittedIdentity::authenticated(
                    self.identity.clone(),
                    Arc::new(self.retirement.clone()),
                ),
                input.execution_context.cloned(),
            ))))
        }
    }

    impl HttpIdentityAdmission for AuthenticatedAdmission {
        fn connection_authentication_capacity(
            &self,
        ) -> crate::HttpConnectionAuthenticationCapacity {
            crate::HttpConnectionAuthenticationCapacity::new(1).unwrap()
        }

        fn admit<'a>(
            &'a self,
            _input: crate::HttpIdentityAdmissionInput<'a>,
        ) -> crate::BoxFuture<
            'a,
            Result<crate::HttpIdentityAdmissionResult, crate::HttpIdentityAdmissionError>,
        > {
            let admission: crate::BoxFuture<
                'a,
                Result<access_identity::AdmittedIdentity, crate::HttpIdentityAdmissionError>,
            > = {
                Box::pin(std::future::ready(Ok(AdmittedIdentity::authenticated(
                    self.identity.clone(),
                    Arc::new(self.retirement.clone()),
                ))))
            };
            Box::pin(async move { admission.await.map(Into::into) })
        }
    }

    impl HttpIdentityAdmission for DisabledAdmission {
        fn connection_authentication_capacity(
            &self,
        ) -> crate::HttpConnectionAuthenticationCapacity {
            crate::HttpConnectionAuthenticationCapacity::new(1).unwrap()
        }

        fn admit<'a>(
            &'a self,
            _input: crate::HttpIdentityAdmissionInput<'a>,
        ) -> crate::BoxFuture<
            'a,
            Result<crate::HttpIdentityAdmissionResult, crate::HttpIdentityAdmissionError>,
        > {
            let admission: crate::BoxFuture<
                'a,
                Result<access_identity::AdmittedIdentity, crate::HttpIdentityAdmissionError>,
            > = {
                Box::pin(std::future::ready(Err(
                    crate::HttpIdentityAdmissionError::Unavailable,
                )))
            };
            Box::pin(async move { admission.await.map(Into::into) })
        }
    }

    async fn accepted_flow(
        destination_port: u16,
    ) -> (
        tokio::io::DuplexStream,
        AcceptedAccessFlow<PrefixedIo<tokio::io::DuplexStream>, AdmittedIdentity, ()>,
    ) {
        accepted_flow_with_context_and_origin(
            destination_port,
            None,
            access_flow::AccessFlowIngressOrigin::LocalWorkstation,
        )
        .await
    }

    async fn accepted_flow_with_context(
        destination_port: u16,
        execution_context: Option<access_execution_context::ExecutionContext>,
    ) -> (
        tokio::io::DuplexStream,
        AcceptedAccessFlow<PrefixedIo<tokio::io::DuplexStream>, AdmittedIdentity, ()>,
    ) {
        accepted_flow_with_context_and_origin(
            destination_port,
            execution_context,
            access_flow::AccessFlowIngressOrigin::LocalWorkstation,
        )
        .await
    }

    async fn accepted_flow_with_context_and_origin(
        destination_port: u16,
        execution_context: Option<access_execution_context::ExecutionContext>,
        origin: access_flow::AccessFlowIngressOrigin,
    ) -> (
        tokio::io::DuplexStream,
        AcceptedAccessFlow<PrefixedIo<tokio::io::DuplexStream>, AdmittedIdentity, ()>,
    ) {
        let (mut client, server) = tokio::io::duplex(8_192);
        let destination =
            AccessFlowDestination::new(Ipv4Addr::new(198, 51, 100, 8), destination_port).unwrap();
        AccessFlowPreface::new(
            destination,
            IdentityPresentation::Disabled,
            execution_context,
        )
        .write_to(&mut client)
        .await
        .unwrap();
        let cancellation = ForwardingCancellation::new();
        let accepted = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
            access_flow::AccessFlowPortPolicy::only([NonZeroU16::new(destination_port).unwrap()])
                .unwrap(),
        )
        .accept(
            EstablishedAccessFlowChannel::new(server, (), origin),
            Instant::now() + Duration::from_secs(1),
            &cancellation,
            &DisabledAdmission,
        )
        .await
        .unwrap();
        (client, accepted)
    }

    async fn accepted_anonymous_remote_flow(
        destination_port: u16,
    ) -> (
        tokio::io::DuplexStream,
        AcceptedAccessFlow<PrefixedIo<tokio::io::DuplexStream>, AdmittedIdentity, ()>,
    ) {
        let (mut client, server) = tokio::io::duplex(8_192);
        let destination =
            AccessFlowDestination::new(Ipv4Addr::new(198, 51, 100, 8), destination_port).unwrap();
        AccessFlowPreface::new(destination, IdentityPresentation::Anonymous, None)
            .write_to(&mut client)
            .await
            .unwrap();
        let accepted = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(false, true, false).unwrap(),
            access_flow::AccessFlowPortPolicy::only([NonZeroU16::new(destination_port).unwrap()])
                .unwrap(),
        )
        .accept(
            EstablishedAccessFlowChannel::new(
                server,
                (),
                access_flow::AccessFlowIngressOrigin::RemoteAccessFlow,
            ),
            Instant::now() + Duration::from_secs(1),
            &ForwardingCancellation::new(),
            &AnonymousAdmission,
        )
        .await
        .unwrap();
        (client, accepted)
    }

    async fn authenticated_identity() -> access_identity::AuthenticatedIdentity {
        use access_identity::IdentityResolver as _;

        let fingerprint_key = access_identity::IdentityFingerprintKey::generate().unwrap();
        let authority = access_identity::AuthorityId::new("aw").unwrap();
        let audience = access_identity::IdentityAudience::new("runtime-test").unwrap();
        let principal = access_identity::PrincipalId::new("workload").unwrap();
        let resolver = access_identity::StaticResolverBuilder::new(
            authority,
            audience.clone(),
            &fingerprint_key,
        )
        .principals(vec![access_identity::StaticPrincipal {
            id: principal.clone(),
            kind: access_identity::PrincipalKind::ServiceAccount,
        }])
        .tokens(vec![access_identity::StaticToken {
            id: access_identity::TokenId::new("token").unwrap(),
            principal,
            bearer: access_identity::SensitiveBearer::new(b"abcdefghijklmnopqrstuvwxyzABCDEF")
                .unwrap(),
        }])
        .build()
        .unwrap();
        resolver
            .resolve(
                access_identity::SensitiveBearer::new(b"abcdefghijklmnopqrstuvwxyzABCDEF").unwrap(),
                &audience,
                Instant::now() + Duration::from_secs(1),
                &ForwardingCancellation::new(),
            )
            .await
            .unwrap()
    }

    async fn expiring_authenticated_identity(
        remaining: Duration,
    ) -> access_identity::AuthenticatedIdentity {
        let identity = authenticated_identity().await;
        let wall_now = std::time::SystemTime::now();
        let monotonic_now = Instant::now();
        let expiry = access_identity::IdentityExpiry::checked_from_wall(
            wall_now + remaining,
            wall_now,
            monotonic_now,
        )
        .unwrap();
        access_identity::AuthenticatedIdentity::new(
            identity.principal().clone(),
            identity.groups().to_vec(),
            Some(expiry),
            identity
                .resolver_generation()
                .expect("static resolver identity has a generation")
                .clone(),
        )
        .unwrap()
    }

    /// Product-owned facts that only the admitting product understands.
    struct ProductFacts(&'static str);

    const FIRST_DYNAMIC_BEARER: &[u8] = b"dynamic-identity-aaaaaaaaaaaaaaaa";
    const SECOND_DYNAMIC_BEARER: &[u8] = b"dynamic-identity-bbbbbbbbbbbbbbbb";

    fn attachment_marker(identity: &IdentityContext) -> Option<&'static str> {
        identity
            .authenticated()?
            .attachment()?
            .downcast_ref::<ProductFacts>()
            .map(|facts| facts.0)
    }

    fn dynamic_identity(
        principal: &str,
        stamp: u8,
        marker: &'static str,
    ) -> access_identity::AuthenticatedIdentity {
        let authority = access_identity::AuthorityId::new("aw").unwrap();
        let limits =
            access_identity::DynamicIdentityLimits::new(authority.clone(), 64, 4, 32).unwrap();
        access_identity::AuthenticatedIdentity::dynamic(
            access_identity::PrincipalRef::new(
                authority.clone(),
                access_identity::PrincipalId::new(principal).unwrap(),
                access_identity::PrincipalKind::User,
            ),
            vec![access_identity::GroupRef::new(
                authority,
                access_identity::GroupId::new("engineering").unwrap(),
            )],
            None,
            access_identity::IdentityStamp::new([stamp; 32]),
            Some(access_identity::IdentityAttachment::new(Arc::new(
                ProductFacts(marker),
            ))),
            &limits,
        )
        .unwrap()
    }

    /// One dynamic admission source that retires each identity independently.
    struct DynamicAdmission {
        entries: Vec<(
            &'static [u8],
            access_identity::AuthenticatedIdentity,
            ForwardingCancellation,
        )>,
    }

    impl DynamicAdmission {
        fn two_identities() -> Self {
            Self {
                entries: vec![
                    (
                        FIRST_DYNAMIC_BEARER,
                        dynamic_identity("first", 1, "first-facts"),
                        ForwardingCancellation::new(),
                    ),
                    (
                        SECOND_DYNAMIC_BEARER,
                        dynamic_identity("second", 2, "second-facts"),
                        ForwardingCancellation::new(),
                    ),
                ],
            }
        }

        fn retirement(&self, bearer: &[u8]) -> &ForwardingCancellation {
            &self
                .entries
                .iter()
                .find(|(candidate, _, _)| *candidate == bearer)
                .expect("test bearer is registered")
                .2
        }
    }

    impl AccessFlowAdmission<()> for DynamicAdmission {
        type Facts = AdmittedIdentity;
        type Error = Infallible;

        fn admit<'a>(
            &'a self,
            input: AccessFlowAdmissionInput<'a, ()>,
        ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>>
        {
            let IdentityPresentation::Bearer(bearer) = input.presentation else {
                panic!("dynamic test admission expects a bearer");
            };
            let (_, identity, retirement) = self
                .entries
                .iter()
                .find(|(candidate, _, _)| bearer.expose(|bytes| bytes == *candidate))
                .expect("test bearer is registered");
            Box::pin(std::future::ready(Ok(AccessFlowAdmissionOutcome::new(
                AdmittedIdentity::authenticated(identity.clone(), Arc::new(retirement.clone())),
                input.execution_context.cloned(),
            ))))
        }
    }

    async fn accepted_dynamic_flow(
        admission: &DynamicAdmission,
        bearer: &[u8],
        destination: AccessFlowDestination,
    ) -> (
        tokio::io::DuplexStream,
        AcceptedAccessFlow<PrefixedIo<tokio::io::DuplexStream>, AdmittedIdentity, ()>,
    ) {
        let (mut client, server) = tokio::io::duplex(8_192);
        AccessFlowPreface::new(
            destination,
            IdentityPresentation::Bearer(access_identity::SensitiveBearer::new(bearer).unwrap()),
            None,
        )
        .write_to(&mut client)
        .await
        .unwrap();
        let accepted = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(false, false, true).unwrap(),
            access_flow::AccessFlowPortPolicy::only([destination.port()]).unwrap(),
        )
        .accept(
            EstablishedAccessFlowChannel::new(
                server,
                (),
                access_flow::AccessFlowIngressOrigin::LocalWorkstation,
            ),
            Instant::now() + Duration::from_secs(1),
            &ForwardingCancellation::new(),
            admission,
        )
        .await
        .unwrap();
        (client, accepted)
    }

    /// Records the product attachment at preparation and at rule evaluation.
    struct AttachmentProbeFactory {
        observed: mpsc::UnboundedSender<(&'static str, Option<&'static str>)>,
    }

    struct AttachmentProbeContext {
        observed: mpsc::UnboundedSender<(&'static str, Option<&'static str>)>,
    }

    impl StandaloneRequestFactory for AttachmentProbeFactory {
        fn prepare(
            &self,
            ingress: crate::StandaloneIngress,
        ) -> crate::BoxFuture<'_, Result<crate::PreparedStandaloneRequest, RuntimeError>> {
            Box::pin(async move {
                self.observed
                    .send(("prepare", attachment_marker(ingress.identity())))
                    .unwrap();
                let (
                    facts,
                    projection,
                    _,
                    identity,
                    identity_provenance,
                    execution_context,
                    body,
                    _,
                ) = ingress.into_parts();
                let bounds = crate::BodyBounds::new(1_024, 1_024, 512, 0, 0, 10_000).unwrap();
                let body = body.into_runtime_body(
                    bounds,
                    Arc::new(PendingClock),
                    crate::test_body_budget(4_096).unwrap(),
                    10_000,
                )?;
                let request = crate::RuntimeRequest::new(
                    facts.clone(),
                    projection.client().ip(),
                    http_access_types::PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new())
                        .unwrap(),
                    http_access_types::BodyRepresentation::PreservedContentCoded,
                    body,
                    10_000,
                    identity,
                    execution_context,
                    identity_provenance,
                )?;
                Ok(crate::PreparedStandaloneRequest::new(
                    request,
                    AttachmentProbeContext {
                        observed: self.observed.clone(),
                    },
                ))
            })
        }
    }

    impl crate::DecisionProvider for AttachmentProbeContext {
        fn decide<'a>(
            &'a self,
            _facts: &'a http_access_types::InterceptedRequestFacts,
            request: crate::RuntimeRequest,
        ) -> crate::BoxFuture<'a, crate::ProviderOutcome> {
            self.observed
                .send(("decide", attachment_marker(request.identity())))
                .unwrap();
            let bounds = crate::BodyBounds::new(1_024, 1_024, 512, 0, 0, 10_000).unwrap();
            let policy = request.local_response_policy(bounds, 8, 1_024).unwrap();
            let body = crate::RuntimeBody::from_chunks(
                vec![b"denied".to_vec()],
                bounds,
                Arc::new(PendingClock),
                crate::test_body_budget(4_096).unwrap(),
                10_000,
            )
            .unwrap();
            Box::pin(std::future::ready(crate::ProviderOutcome::Respond(
                crate::RuntimeResponse::new(403, Vec::new(), body, policy).unwrap(),
            )))
        }
    }

    impl crate::StandaloneDispatch for AttachmentProbeContext {
        type Output = crate::StandaloneTerminal;

        fn fail_closed(
            &self,
            _error: crate::RequestPipelineError,
        ) -> crate::BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("attachment probe response failed closed") })
        }

        fn respond(&self, response: crate::RuntimeResponse) -> crate::BoxFuture<'_, Self::Output> {
            Box::pin(std::future::ready(crate::StandaloneTerminal::Local {
                response: Box::new(response),
                close_connection: true,
            }))
        }

        fn synthesize(
            &self,
            response: crate::HttpUnitSyntheticResponse,
        ) -> crate::BoxFuture<'_, Self::Output> {
            let (response, _) = response.into_parts();
            Box::pin(std::future::ready(crate::StandaloneTerminal::Local {
                response: Box::new(response),
                close_connection: true,
            }))
        }

        fn forward(
            &self,
            _exchange: crate::StandaloneExchange,
        ) -> crate::BoxFuture<'_, Self::Output> {
            Box::pin(async { panic!("attachment probe response forwarded") })
        }
    }

    async fn accepted_authenticated_flow(
        destination_port: u16,
        retirement: ForwardingCancellation,
    ) -> (
        tokio::io::DuplexStream,
        AcceptedAccessFlow<PrefixedIo<tokio::io::DuplexStream>, AdmittedIdentity, ()>,
    ) {
        accepted_authenticated_flow_with_identity(
            destination_port,
            authenticated_identity().await,
            retirement,
        )
        .await
    }

    async fn accepted_authenticated_flow_with_identity(
        destination_port: u16,
        identity: access_identity::AuthenticatedIdentity,
        retirement: ForwardingCancellation,
    ) -> (
        tokio::io::DuplexStream,
        AcceptedAccessFlow<PrefixedIo<tokio::io::DuplexStream>, AdmittedIdentity, ()>,
    ) {
        accepted_authenticated_flow_with_identity_and_origin(
            destination_port,
            identity,
            retirement,
            access_flow::AccessFlowIngressOrigin::LocalWorkstation,
        )
        .await
    }

    async fn accepted_authenticated_flow_with_identity_and_origin(
        destination_port: u16,
        identity: access_identity::AuthenticatedIdentity,
        retirement: ForwardingCancellation,
        origin: access_flow::AccessFlowIngressOrigin,
    ) -> (
        tokio::io::DuplexStream,
        AcceptedAccessFlow<PrefixedIo<tokio::io::DuplexStream>, AdmittedIdentity, ()>,
    ) {
        accepted_authenticated_flow_with_identity_origin_and_context(
            destination_port,
            identity,
            retirement,
            origin,
            None,
        )
        .await
    }

    async fn accepted_authenticated_flow_with_identity_origin_and_context(
        destination_port: u16,
        identity: access_identity::AuthenticatedIdentity,
        retirement: ForwardingCancellation,
        origin: access_flow::AccessFlowIngressOrigin,
        execution_context: Option<access_execution_context::ExecutionContext>,
    ) -> (
        tokio::io::DuplexStream,
        AcceptedAccessFlow<PrefixedIo<tokio::io::DuplexStream>, AdmittedIdentity, ()>,
    ) {
        let (mut client, server) = tokio::io::duplex(8_192);
        let destination =
            AccessFlowDestination::new(Ipv4Addr::new(198, 51, 100, 8), destination_port).unwrap();
        AccessFlowPreface::new(
            destination,
            IdentityPresentation::Bearer(
                access_identity::SensitiveBearer::new(b"abcdefghijklmnopqrstuvwxyzABCDEF").unwrap(),
            ),
            execution_context,
        )
        .write_to(&mut client)
        .await
        .unwrap();
        let accepted = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(false, false, true).unwrap(),
            access_flow::AccessFlowPortPolicy::only([NonZeroU16::new(destination_port).unwrap()])
                .unwrap(),
        )
        .accept(
            EstablishedAccessFlowChannel::new(server, (), origin),
            Instant::now() + Duration::from_secs(1),
            &ForwardingCancellation::new(),
            &AuthenticatedAdmission {
                identity,
                retirement,
            },
        )
        .await
        .unwrap();
        (client, accepted)
    }

    impl StandaloneRequestFactory for UnreachableRequestFactory {
        fn prepare(
            &self,
            _ingress: crate::StandaloneIngress,
        ) -> crate::BoxFuture<'_, Result<crate::PreparedStandaloneRequest, RuntimeError>> {
            panic!("early connection failure reached the request factory")
        }
    }

    impl OriginalDestinationProvider for TestProvider {
        fn original_destination(&self, stream: &TcpStream) -> Result<SocketAddr, RuntimeError> {
            stream
                .local_addr()
                .map_err(|_| RuntimeError::ServiceFailure)
        }
    }

    impl LocalAddressProvider for TestProvider {
        fn is_local_address(&self, address: IpAddr) -> Result<bool, RuntimeError> {
            Ok(address.is_loopback())
        }
    }

    impl ListenerFailureObserver for TestProvider {
        fn listener_failed(&self, _mode: ListenerMode, _error: RuntimeError) {}

        fn connection_rejected(
            &self,
            _mode: ListenerMode,
            _transport: ListenerTransport,
            _error: RuntimeError,
        ) {
        }
    }

    #[derive(Clone, Copy)]
    enum TestHandlerOutcome {
        Complete,
        Reject(RuntimeError),
        Fail,
        Panic,
    }

    type AcceptedFacts = (
        ListenerMode,
        SocketAddr,
        bool,
        Option<SocketAddr>,
        ListenerTransport,
        IdentityContext,
        Option<IpAddr>,
        crate::WireBodyQuotaSubject,
        Option<access_execution_context::ExecutionContext>,
    );

    struct TestConnectionHandler {
        started: mpsc::UnboundedSender<AcceptedFacts>,
        release: Option<Arc<tokio::sync::Notify>>,
        dropped: Arc<AtomicUsize>,
        outcome: TestHandlerOutcome,
    }

    struct HandlerDrop(Arc<AtomicUsize>);

    impl Drop for HandlerDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl ListenerConnectionHandler for TestConnectionHandler {
        fn serve(
            &self,
            config: ListenerConfig,
            socket: AcceptedSocket,
            _shutdown: ConnectionShutdown,
        ) -> ConnectionFuture {
            let started = self.started.clone();
            let release = self.release.clone();
            let dropped = Arc::clone(&self.dropped);
            let outcome = self.outcome;
            Box::pin(async move {
                let _drop = HandlerDrop(dropped);
                let AcceptedSocket {
                    stream,
                    facts:
                        ConnectionFacts {
                            projection,
                            original_destination,
                            identity,
                            execution_context,
                        },
                } = socket;
                let _stream = stream;
                let _ = started.send((
                    config.mode(),
                    projection.client(),
                    projection.peer_is_local(),
                    original_destination,
                    config.transport(),
                    identity.context().clone(),
                    projection.policy_peer_ip(),
                    projection.wire_body_quota_subject().clone(),
                    execution_context,
                ));
                if let Some(release) = release {
                    release.notified().await;
                }
                match outcome {
                    TestHandlerOutcome::Complete => Ok(()),
                    TestHandlerOutcome::Reject(error) => Err(ConnectionHandlerError::Rejected(
                        ConnectionRejection::runtime(error),
                    )),
                    TestHandlerOutcome::Fail => Err(ConnectionHandlerError::Internal(
                        RuntimeError::ServiceFailure,
                    )),
                    TestHandlerOutcome::Panic => panic!("injected listener handler panic"),
                }
            })
        }
    }

    struct ShutdownAwareHandler {
        started: mpsc::UnboundedSender<()>,
        observed: mpsc::UnboundedSender<()>,
    }

    impl ListenerConnectionHandler for ShutdownAwareHandler {
        fn serve(
            &self,
            _config: ListenerConfig,
            _socket: AcceptedSocket,
            mut shutdown: ConnectionShutdown,
        ) -> ConnectionFuture {
            let started = self.started.clone();
            let observed = self.observed.clone();
            Box::pin(async move {
                let _ = started.send(());
                shutdown.requested().await;
                let _ = observed.send(());
                Ok(())
            })
        }
    }

    struct AccessFlowCancellationHandler;

    impl ListenerConnectionHandler for AccessFlowCancellationHandler {
        fn serve(
            &self,
            _config: ListenerConfig,
            _socket: AcceptedSocket,
            mut shutdown: ConnectionShutdown,
        ) -> ConnectionFuture {
            Box::pin(async move {
                shutdown.requested().await;
                Ok(())
            })
        }
    }

    struct RecordingFailureObserver {
        failures: mpsc::UnboundedSender<(ListenerMode, RuntimeError)>,
    }

    struct RecordingRejectionObserver {
        rejections: mpsc::UnboundedSender<(ListenerMode, ListenerTransport, RuntimeError)>,
    }

    impl ListenerFailureObserver for RecordingRejectionObserver {
        fn listener_failed(&self, _mode: ListenerMode, _error: RuntimeError) {}

        fn connection_rejected(
            &self,
            mode: ListenerMode,
            transport: ListenerTransport,
            error: RuntimeError,
        ) {
            let _ = self.rejections.send((mode, transport, error));
        }
    }

    impl ListenerFailureObserver for RecordingFailureObserver {
        fn listener_failed(&self, mode: ListenerMode, error: RuntimeError) {
            let _ = self.failures.send((mode, error));
        }

        fn connection_rejected(
            &self,
            _mode: ListenerMode,
            _transport: ListenerTransport,
            _error: RuntimeError,
        ) {
        }
    }

    struct PanickingFailureObserver;

    impl ListenerFailureObserver for PanickingFailureObserver {
        fn listener_failed(&self, _mode: ListenerMode, _error: RuntimeError) {
            panic!("injected listener failure observer panic");
        }

        fn connection_rejected(
            &self,
            _mode: ListenerMode,
            _transport: ListenerTransport,
            _error: RuntimeError,
        ) {
            panic!("injected connection rejection observer panic");
        }
    }

    struct RecordingSocketProviders {
        events: Arc<Mutex<Vec<&'static str>>>,
        original_calls: AtomicUsize,
        local_result: Result<bool, RuntimeError>,
        original_failure: bool,
    }

    impl RecordingSocketProviders {
        fn new(local_result: Result<bool, RuntimeError>) -> Self {
            Self {
                events: Arc::new(Mutex::new(Vec::new())),
                original_calls: AtomicUsize::new(0),
                local_result,
                original_failure: false,
            }
        }

        fn fail_original_destination(mut self) -> Self {
            self.original_failure = true;
            self
        }
    }

    impl OriginalDestinationProvider for RecordingSocketProviders {
        fn original_destination(&self, stream: &TcpStream) -> Result<SocketAddr, RuntimeError> {
            self.events.lock().unwrap().push("original");
            self.original_calls.fetch_add(1, Ordering::Relaxed);
            if self.original_failure {
                return Err(RuntimeError::ServiceFailure);
            }
            stream
                .local_addr()
                .map_err(|_| RuntimeError::ServiceFailure)
        }
    }

    impl LocalAddressProvider for RecordingSocketProviders {
        fn is_local_address(&self, _address: IpAddr) -> Result<bool, RuntimeError> {
            self.events.lock().unwrap().push("local");
            self.local_result
        }
    }

    fn services() -> ListenerServices {
        let provider = Arc::new(TestProvider);
        ListenerServices::supervisor_test(
            provider.clone(),
            provider.clone(),
            provider,
            ListenerTlsAcceptors::new(None, None, None, None),
        )
    }

    fn services_with_tls(
        static_tls: Option<Arc<StaticTlsAcceptor>>,
        connect_mitm_over_http: Option<Arc<MitmTlsAcceptor>>,
        connect_mitm_over_https: Option<Arc<MitmTlsAcceptor>>,
        transparent_https_mitm_tls: Option<Arc<MitmTlsAcceptor>>,
    ) -> ListenerServices {
        let provider = Arc::new(TestProvider);
        ListenerServices::supervisor_test(
            provider.clone(),
            provider.clone(),
            provider,
            ListenerTlsAcceptors::new(
                static_tls,
                connect_mitm_over_http,
                connect_mitm_over_https,
                transparent_https_mitm_tls,
            ),
        )
    }

    fn services_with_handler(
        handler: Arc<dyn ListenerConnectionHandler>,
        failure_observer: Arc<dyn ListenerFailureObserver>,
    ) -> ListenerServices {
        let provider = Arc::new(TestProvider);
        ListenerServices::supervisor_test(
            provider.clone(),
            provider,
            failure_observer,
            ListenerTlsAcceptors::new(None, None, None, None),
        )
        .with_connection_handler(handler)
    }

    fn limits() -> ListenerLimits {
        ListenerLimits::new(4, 8, Duration::from_secs(1)).unwrap()
    }

    fn protocols() -> HttpProtocolSet {
        HttpProtocolSet::new(vec![HttpProtocol::Http1, HttpProtocol::Http2]).unwrap()
    }

    fn prebound(mode: ListenerMode) -> (PreboundListener, SocketAddr) {
        let socket = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = socket.local_addr().unwrap();
        let config = match mode {
            ListenerMode::ExplicitHttp => ListenerConfig::explicit_http(
                protocols(),
                Http1ConnectPolicy::Deny,
                ListenerIdentityContract::disabled(),
                limits(),
            ),
            ListenerMode::TransparentHttp => ListenerConfig::transparent_http(
                protocols(),
                ListenerIdentityContract::disabled(),
                limits(),
            ),
            ListenerMode::ExplicitHttps => ListenerConfig::explicit_https(
                protocols(),
                Http1ConnectPolicy::Deny,
                ListenerIdentityContract::disabled(),
                Duration::from_secs(1),
                limits(),
            ),
            ListenerMode::TransparentHttps => ListenerConfig::transparent_https(
                protocols(),
                ListenerIdentityContract::disabled(),
                Duration::from_secs(1),
                limits(),
            ),
            ListenerMode::OriginHttp => ListenerConfig::origin_http(
                protocols(),
                ListenerIdentityContract::disabled(),
                None,
                limits(),
            ),
            ListenerMode::OriginHttps => ListenerConfig::origin_https(
                protocols(),
                ListenerIdentityContract::disabled(),
                None,
                Duration::from_secs(1),
                limits(),
            ),
        }
        .unwrap();
        (
            PreboundListener::new(config, PreboundListenerEndpoint::Tcp(socket)).unwrap(),
            address,
        )
    }

    fn prebound_config(config: ListenerConfig) -> (PreboundListener, SocketAddr) {
        let socket = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = socket.local_addr().unwrap();
        (
            PreboundListener::new(config, PreboundListenerEndpoint::Tcp(socket)).unwrap(),
            address,
        )
    }

    fn accepted_stream() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (server, client)
    }

    fn assert_listener_closed(address: SocketAddr) {
        let rebound = TcpListener::bind(address).expect("listener socket remained open");
        drop(rebound);
    }

    #[test]
    fn static_execution_context_is_explicit_tcp_only() {
        let context = ExecutionContext::new("external").unwrap();
        let explicit = ListenerConfig::explicit_http(
            protocols(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::disabled(),
            limits(),
        )
        .unwrap();
        assert_eq!(
            explicit
                .with_explicit_execution_context(Some(context.clone()))
                .unwrap()
                .execution_context(),
            Some(&context)
        );
        let transparent = ListenerConfig::transparent_http(
            protocols(),
            ListenerIdentityContract::disabled(),
            limits(),
        )
        .unwrap();
        assert!(
            transparent
                .with_explicit_execution_context(Some(context))
                .is_err()
        );
    }

    #[tokio::test]
    async fn access_flow_service_projects_checked_destination_identity_and_local_peer() {
        let (started_send, mut started_receive) = mpsc::unbounded_channel();
        let handler = Arc::new(TestConnectionHandler {
            started: started_send,
            release: None,
            dropped: Arc::new(AtomicUsize::new(0)),
            outcome: TestHandlerOutcome::Complete,
        });
        let service = HttpAccessFlowService::with_test_handler(handler);
        let (_client, accepted) = accepted_flow_with_context(
            8_080,
            Some(access_execution_context::ExecutionContext::new("internal").unwrap()),
        )
        .await;
        let cancellation = ForwardingCancellation::new();
        let outcome = service
            .serve_access_flow(
                accepted,
                None,
                ListenerConfig::transparent_http(
                    protocols(),
                    ListenerIdentityContract::disabled(),
                    limits(),
                )
                .unwrap(),
                &cancellation,
            )
            .await
            .unwrap();
        assert_eq!(outcome, HttpAccessConnectionOutcome::Complete);
        let facts = started_receive.recv().await.unwrap();
        assert_eq!(facts.0, ListenerMode::TransparentHttp);
        assert_eq!(facts.1, SocketAddr::from(([127, 0, 0, 1], 0)));
        assert!(facts.2);
        assert_eq!(facts.3, Some(SocketAddr::from(([198, 51, 100, 8], 8_080))));
        assert_eq!(facts.4, ListenerTransport::AccessFlow);
        assert_eq!(facts.5, IdentityContext::Disabled);
        assert_eq!(facts.6, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(facts.7.kind(), crate::WireBodyQuotaSubjectKind::LocalHost);
        assert_eq!(
            facts
                .8
                .as_ref()
                .map(access_execution_context::ExecutionContext::as_str),
            Some("internal")
        );
    }

    #[tokio::test]
    async fn remote_disabled_access_flow_uses_exact_peer_quota_without_policy_peer() {
        let (started_send, mut started_receive) = mpsc::unbounded_channel();
        let handler = Arc::new(TestConnectionHandler {
            started: started_send,
            release: None,
            dropped: Arc::new(AtomicUsize::new(0)),
            outcome: TestHandlerOutcome::Complete,
        });
        let service = HttpAccessFlowService::with_test_handler(handler);
        let (_client, accepted) = accepted_flow_with_context_and_origin(
            8_080,
            Some(access_execution_context::ExecutionContext::new("internal").unwrap()),
            access_flow::AccessFlowIngressOrigin::RemoteAccessFlow,
        )
        .await;
        let cancellation = ForwardingCancellation::new();
        let peer_ip = IpAddr::V6("2001:db8::41".parse().unwrap());
        let outcome = service
            .serve_access_flow(
                accepted,
                Some(peer_ip),
                ListenerConfig::transparent_http(
                    protocols(),
                    ListenerIdentityContract::disabled(),
                    limits(),
                )
                .unwrap(),
                &cancellation,
            )
            .await
            .unwrap();
        assert_eq!(outcome, HttpAccessConnectionOutcome::Complete);
        let facts = started_receive.recv().await.unwrap();
        assert_eq!(facts.1, SocketAddr::from(([0, 0, 0, 0], 0)));
        assert!(!facts.2);
        assert_eq!(facts.5, IdentityContext::Disabled);
        assert_eq!(facts.6, None);
        assert_eq!(facts.7.kind(), crate::WireBodyQuotaSubjectKind::PeerIp);
        assert_eq!(facts.7.as_peer_ip(), Some(peer_ip));
        assert_eq!(
            facts
                .8
                .as_ref()
                .map(access_execution_context::ExecutionContext::as_str),
            Some("internal")
        );
    }

    #[tokio::test]
    async fn remote_anonymous_access_flow_uses_canonical_exact_peer_quota() {
        let (started_send, mut started_receive) = mpsc::unbounded_channel();
        let service = HttpAccessFlowService::with_test_handler(Arc::new(TestConnectionHandler {
            started: started_send,
            release: None,
            dropped: Arc::new(AtomicUsize::new(0)),
            outcome: TestHandlerOutcome::Complete,
        }));
        let (_client, accepted) = accepted_anonymous_remote_flow(8_080).await;
        let outcome = service
            .serve_access_flow(
                accepted,
                Some("::ffff:192.0.2.41".parse().unwrap()),
                ListenerConfig::transparent_http(
                    protocols(),
                    ListenerIdentityContract::optional_x_aw_identity_token(),
                    limits(),
                )
                .unwrap(),
                &ForwardingCancellation::new(),
            )
            .await
            .unwrap();
        assert_eq!(outcome, HttpAccessConnectionOutcome::Complete);
        let facts = started_receive.recv().await.unwrap();
        assert_eq!(facts.5, IdentityContext::Anonymous);
        assert_eq!(facts.6, None);
        assert_eq!(facts.7.kind(), crate::WireBodyQuotaSubjectKind::PeerIp);
        assert_eq!(facts.7.as_peer_ip(), Some("192.0.2.41".parse().unwrap()));
    }

    #[tokio::test]
    async fn access_flow_service_rejects_origin_peer_ownership_mismatch() {
        let (started_send, mut started_receive) = mpsc::unbounded_channel();
        let service = HttpAccessFlowService::with_test_handler(Arc::new(TestConnectionHandler {
            started: started_send,
            release: None,
            dropped: Arc::new(AtomicUsize::new(0)),
            outcome: TestHandlerOutcome::Complete,
        }));
        let (_client, local) = accepted_flow(8_080).await;
        assert_eq!(
            service
                .serve_access_flow(
                    local,
                    Some("192.0.2.41".parse().unwrap()),
                    ListenerConfig::transparent_http(
                        protocols(),
                        ListenerIdentityContract::disabled(),
                        limits(),
                    )
                    .unwrap(),
                    &ForwardingCancellation::new(),
                )
                .await,
            Err(HttpAccessConnectionError::InvalidListener)
        );

        let (_client, remote) = accepted_flow_with_context_and_origin(
            8_080,
            None,
            access_flow::AccessFlowIngressOrigin::RemoteAccessFlow,
        )
        .await;
        assert_eq!(
            service
                .serve_access_flow(
                    remote,
                    None,
                    ListenerConfig::transparent_http(
                        protocols(),
                        ListenerIdentityContract::disabled(),
                        limits(),
                    )
                    .unwrap(),
                    &ForwardingCancellation::new(),
                )
                .await,
            Err(HttpAccessConnectionError::InvalidListener)
        );
        assert!(matches!(
            started_receive.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn remote_access_flow_projects_non_source_sentinel_and_principal_quota_subject() {
        let (started_send, mut started_receive) = mpsc::unbounded_channel();
        let handler = Arc::new(TestConnectionHandler {
            started: started_send,
            release: None,
            dropped: Arc::new(AtomicUsize::new(0)),
            outcome: TestHandlerOutcome::Complete,
        });
        let service = HttpAccessFlowService::with_test_handler(handler);
        let identity = authenticated_identity().await;
        let principal = identity.principal().clone();
        let (_client, accepted) = accepted_authenticated_flow_with_identity_and_origin(
            8_080,
            identity,
            ForwardingCancellation::new(),
            access_flow::AccessFlowIngressOrigin::RemoteAccessFlow,
        )
        .await;
        let cancellation = ForwardingCancellation::new();
        let outcome = service
            .serve_access_flow(
                accepted,
                Some("192.0.2.41".parse().unwrap()),
                ListenerConfig::transparent_http(
                    protocols(),
                    ListenerIdentityContract::required_x_aw_identity_token(),
                    limits(),
                )
                .unwrap(),
                &cancellation,
            )
            .await
            .unwrap();
        assert_eq!(outcome, HttpAccessConnectionOutcome::Complete);
        let facts = started_receive.recv().await.unwrap();
        assert_eq!(facts.0, ListenerMode::TransparentHttp);
        assert_eq!(facts.1, SocketAddr::from(([0, 0, 0, 0], 0)));
        assert!(!facts.2);
        assert_eq!(facts.3, Some(SocketAddr::from(([198, 51, 100, 8], 8_080))));
        assert_eq!(facts.4, ListenerTransport::AccessFlow);
        assert!(matches!(facts.5, IdentityContext::Authenticated(_)));
        assert_eq!(facts.6, None);
        assert_eq!(facts.7.kind(), crate::WireBodyQuotaSubjectKind::Principal);
        assert_eq!(facts.7.as_principal(), Some(&principal));
    }

    #[tokio::test]
    async fn remote_projection_reaches_the_standalone_request_factory_unchanged() {
        let (captured_send, mut captured_receive) = mpsc::unbounded_channel();
        let upgrade_runtime = Arc::new(
            UpgradeRuntime::activate(crate::UpgradeRuntimeLimits::new(
                1,
                64,
                8,
                Duration::from_secs(1),
            ))
            .unwrap(),
        );
        let service = HttpAccessFlowService::new(
            ListenerTlsAcceptors::new(None, None, None, None),
            Arc::new(DisabledAdmission),
            Arc::new(ProjectionCaptureFactory {
                captured: captured_send,
            }),
            Arc::clone(&upgrade_runtime),
        );
        let identity = authenticated_identity().await;
        let principal = identity.principal().clone();
        let (mut client, accepted) = accepted_authenticated_flow_with_identity_origin_and_context(
            8_080,
            identity,
            ForwardingCancellation::new(),
            access_flow::AccessFlowIngressOrigin::RemoteAccessFlow,
            Some(access_execution_context::ExecutionContext::new("external").unwrap()),
        )
        .await;
        let served = tokio::spawn(async move {
            service
                .serve_access_flow(
                    accepted,
                    Some("192.0.2.41".parse().unwrap()),
                    ListenerConfig::transparent_http(
                        HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                        ListenerIdentityContract::required_x_aw_identity_token(),
                        limits(),
                    )
                    .unwrap(),
                    &ForwardingCancellation::new(),
                )
                .await
        });
        client
            .write_all(b"GET /resource HTTP/1.1\r\nHost: 198.51.100.8:8080\r\n\r\n")
            .await
            .unwrap();
        let (projection, execution_context) =
            tokio::time::timeout(Duration::from_secs(2), captured_receive.recv())
                .await
                .expect("request factory did not receive remote projection")
                .expect("projection capture channel closed");
        assert_eq!(projection.client(), SocketAddr::from(([0, 0, 0, 0], 0)));
        assert!(!projection.peer_is_local());
        assert_eq!(projection.policy_peer_ip(), None);
        assert_eq!(
            projection.wire_body_quota_subject().as_principal(),
            Some(&principal)
        );
        assert_eq!(
            execution_context
                .as_ref()
                .map(access_execution_context::ExecutionContext::as_str),
            Some("external")
        );
        client.shutdown().await.unwrap();
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), served)
            .await
            .expect("remote request service did not finish")
            .unwrap()
            .unwrap();
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn access_flow_service_rejects_explicit_listener_before_connection_work() {
        let (started_send, mut started_receive) = mpsc::unbounded_channel();
        let handler = Arc::new(TestConnectionHandler {
            started: started_send,
            release: None,
            dropped: Arc::new(AtomicUsize::new(0)),
            outcome: TestHandlerOutcome::Complete,
        });
        let service = HttpAccessFlowService::with_test_handler(handler);
        let (_client, accepted) = accepted_flow(80).await;
        let cancellation = ForwardingCancellation::new();
        assert_eq!(
            service
                .serve_access_flow(
                    accepted,
                    None,
                    ListenerConfig::explicit_http(
                        protocols(),
                        Http1ConnectPolicy::Deny,
                        ListenerIdentityContract::disabled(),
                        limits(),
                    )
                    .unwrap(),
                    &cancellation,
                )
                .await,
            Err(HttpAccessConnectionError::InvalidListener)
        );
        assert!(matches!(
            started_receive.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        let (started_send, _started_receive) = mpsc::unbounded_channel();
        let rejected = HttpAccessFlowService::with_test_handler(Arc::new(TestConnectionHandler {
            started: started_send,
            release: None,
            dropped: Arc::new(AtomicUsize::new(0)),
            outcome: TestHandlerOutcome::Reject(RuntimeError::RequestRejected),
        }));
        let (_client, accepted) = accepted_flow(80).await;
        assert_eq!(
            rejected
                .serve_access_flow(
                    accepted,
                    None,
                    ListenerConfig::transparent_http(
                        protocols(),
                        ListenerIdentityContract::disabled(),
                        limits(),
                    )
                    .unwrap(),
                    &cancellation,
                )
                .await,
            Err(HttpAccessConnectionError::ServiceFailure)
        );
    }

    #[tokio::test]
    async fn access_flow_service_cancellation_uses_connection_shutdown_path() {
        let service =
            HttpAccessFlowService::with_test_handler(Arc::new(AccessFlowCancellationHandler));
        let (_client, accepted) = accepted_flow(443).await;
        let cancellation = ForwardingCancellation::new();
        let trigger = cancellation.clone();
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            trigger.cancel();
        });
        assert_eq!(
            service
                .serve_access_flow(
                    accepted,
                    None,
                    ListenerConfig::transparent_http(
                        protocols(),
                        ListenerIdentityContract::disabled(),
                        limits(),
                    )
                    .unwrap(),
                    &cancellation,
                )
                .await,
            Ok(HttpAccessConnectionOutcome::Cancelled)
        );
    }

    #[tokio::test]
    async fn access_flow_authenticated_retirement_hard_drops_the_connection() {
        let service =
            HttpAccessFlowService::with_test_handler(Arc::new(AccessFlowCancellationHandler));
        let retirement = ForwardingCancellation::new();
        let (_client, accepted) = accepted_authenticated_flow(443, retirement.clone()).await;
        let caller_cancellation = ForwardingCancellation::new();
        let trigger = retirement.clone();
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            trigger.cancel();
        });
        assert_eq!(
            service
                .serve_access_flow(
                    accepted,
                    None,
                    ListenerConfig::transparent_http(
                        protocols(),
                        ListenerIdentityContract::required_x_aw_identity_token(),
                        limits(),
                    )
                    .unwrap(),
                    &caller_cancellation,
                )
                .await,
            Ok(HttpAccessConnectionOutcome::Cancelled)
        );
        assert!(!caller_cancellation.is_cancelled());
    }

    #[tokio::test]
    async fn access_flow_simultaneous_cancellation_during_preparation_hard_drops_without_response()
    {
        let entered = Arc::new(tokio::sync::Notify::new());
        let upgrade_runtime = Arc::new(
            UpgradeRuntime::activate(crate::UpgradeRuntimeLimits::new(
                1,
                64,
                8,
                Duration::from_secs(30),
            ))
            .unwrap(),
        );
        let service = HttpAccessFlowService::new(
            ListenerTlsAcceptors::new(None, None, None, None),
            Arc::new(DisabledAdmission),
            Arc::new(PendingPreparationFactory {
                entered: Arc::clone(&entered),
            }),
            Arc::clone(&upgrade_runtime),
        );
        let retirement = ForwardingCancellation::new();
        let caller_cancellation = retirement.clone();
        let (mut client, accepted) = accepted_authenticated_flow(8_080, retirement.clone()).await;
        let served = tokio::spawn(async move {
            service
                .serve_access_flow(
                    accepted,
                    None,
                    ListenerConfig::transparent_http(
                        HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                        ListenerIdentityContract::required_x_aw_identity_token(),
                        limits(),
                    )
                    .unwrap(),
                    &caller_cancellation,
                )
                .await
        });
        client
            .write_all(b"GET /resource HTTP/1.1\r\nHost: 198.51.100.8:8080\r\n\r\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .expect("Access Flow request did not reach product preparation");
        let mut wire = Vec::new();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), client.read_to_end(&mut wire))
                .await
                .is_err(),
            "pending preparation completed before retirement"
        );
        retirement.cancel();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut wire))
            .await
            .expect("retired Access Flow preparation remained connected")
            .unwrap();
        assert!(
            wire.is_empty(),
            "retired Access Flow preparation published bytes: {}",
            String::from_utf8_lossy(&wire)
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), served)
                .await
                .expect("retired Access Flow service remained active")
                .unwrap()
                .unwrap(),
            HttpAccessConnectionOutcome::Cancelled
        );
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn access_flow_h1_streaming_response_is_hard_aborted_on_identity_retirement() {
        let upgrade_runtime = Arc::new(
            UpgradeRuntime::activate(crate::UpgradeRuntimeLimits::new(
                1,
                64,
                8,
                Duration::from_secs(1),
            ))
            .unwrap(),
        );
        let service = HttpAccessFlowService::new(
            ListenerTlsAcceptors::new(None, None, None, None),
            Arc::new(DisabledAdmission),
            Arc::new(PendingLocalFactory { pending: None }),
            Arc::clone(&upgrade_runtime),
        );
        let retirement = ForwardingCancellation::new();
        let (mut client, accepted) = accepted_authenticated_flow(8_080, retirement.clone()).await;
        let caller_cancellation = ForwardingCancellation::new();
        let served = tokio::spawn(async move {
            service
                .serve_access_flow(
                    accepted,
                    None,
                    ListenerConfig::transparent_http(
                        HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                        ListenerIdentityContract::required_x_aw_identity_token(),
                        limits(),
                    )
                    .unwrap(),
                    &caller_cancellation,
                )
                .await
        });
        client
            .write_all(b"GET /resource HTTP/1.1\r\nHost: 198.51.100.8:8080\r\n\r\n")
            .await
            .unwrap();
        let mut wire = Vec::new();
        let mut chunk = [0_u8; 256];
        while !wire
            .windows(b"\r\nbody-prefix\r\n".len())
            .any(|value| value == b"\r\nbody-prefix\r\n")
        {
            let count = tokio::time::timeout(Duration::from_secs(2), client.read(&mut chunk))
                .await
                .expect("pending H1 response did not publish")
                .unwrap();
            assert_ne!(count, 0, "pending H1 response closed before its prefix");
            wire.extend_from_slice(&chunk[..count]);
        }

        let published = wire.len();
        retirement.cancel();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut wire))
            .await
            .expect("retired H1 response did not terminate")
            .unwrap();
        assert_eq!(wire.len(), published, "retired H1 response appended bytes");
        assert!(
            !wire.ends_with(b"0\r\n\r\n"),
            "retired chunked response serialized a clean terminator"
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), served)
                .await
                .expect("Access Flow service did not observe identity retirement")
                .unwrap()
                .unwrap(),
            HttpAccessConnectionOutcome::Cancelled
        );
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn access_flow_h1_streaming_response_is_hard_aborted_on_identity_expiry() {
        let upgrade_runtime = Arc::new(
            UpgradeRuntime::activate(crate::UpgradeRuntimeLimits::new(
                1,
                64,
                8,
                Duration::from_secs(1),
            ))
            .unwrap(),
        );
        let service = HttpAccessFlowService::new(
            ListenerTlsAcceptors::new(None, None, None, None),
            Arc::new(DisabledAdmission),
            Arc::new(PendingLocalFactory { pending: None }),
            Arc::clone(&upgrade_runtime),
        );
        let (mut client, accepted) = accepted_authenticated_flow_with_identity(
            8_080,
            expiring_authenticated_identity(Duration::from_secs(2)).await,
            ForwardingCancellation::new(),
        )
        .await;
        let served = tokio::spawn(async move {
            service
                .serve_access_flow(
                    accepted,
                    None,
                    ListenerConfig::transparent_http(
                        HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                        ListenerIdentityContract::required_x_aw_identity_token(),
                        limits(),
                    )
                    .unwrap(),
                    &ForwardingCancellation::new(),
                )
                .await
        });
        client
            .write_all(b"GET /resource HTTP/1.1\r\nHost: 198.51.100.8:8080\r\n\r\n")
            .await
            .unwrap();
        let mut wire = Vec::new();
        let mut chunk = [0_u8; 256];
        while !wire
            .windows(b"\r\nbody-prefix\r\n".len())
            .any(|value| value == b"\r\nbody-prefix\r\n")
        {
            let count = tokio::time::timeout(Duration::from_secs(2), client.read(&mut chunk))
                .await
                .expect("pending H1 response did not publish before expiry")
                .unwrap();
            assert_ne!(count, 0, "identity expired before H1 response prefix");
            wire.extend_from_slice(&chunk[..count]);
        }
        let published = wire.len();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut wire))
            .await
            .expect("expired H1 response did not terminate")
            .unwrap();
        assert_eq!(wire.len(), published, "expired H1 response appended bytes");
        assert!(!wire.ends_with(b"0\r\n\r\n"));
        assert_eq!(
            served.await.unwrap().unwrap(),
            HttpAccessConnectionOutcome::Cancelled
        );
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn access_flow_dynamic_attachment_reaches_preparation_and_rule_evaluation() {
        let (observed_send, mut observed_receive) = mpsc::unbounded_channel();
        let upgrade_runtime = Arc::new(
            UpgradeRuntime::activate(crate::UpgradeRuntimeLimits::new(
                1,
                64,
                8,
                Duration::from_secs(1),
            ))
            .unwrap(),
        );
        let service = HttpAccessFlowService::new(
            ListenerTlsAcceptors::new(None, None, None, None),
            Arc::new(DisabledAdmission),
            Arc::new(AttachmentProbeFactory {
                observed: observed_send,
            }),
            Arc::clone(&upgrade_runtime),
        );
        let admission = DynamicAdmission::two_identities();
        let destination =
            AccessFlowDestination::new(Ipv4Addr::new(198, 51, 100, 8), 8_080).unwrap();
        let (mut client, accepted) =
            accepted_dynamic_flow(&admission, SECOND_DYNAMIC_BEARER, destination).await;
        let served = tokio::spawn(async move {
            service
                .serve_access_flow(
                    accepted,
                    None,
                    ListenerConfig::transparent_http(
                        HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                        ListenerIdentityContract::required_x_aw_identity_token(),
                        limits(),
                    )
                    .unwrap(),
                    &ForwardingCancellation::new(),
                )
                .await
        });
        client
            .write_all(b"GET /resource HTTP/1.1\r\nHost: 198.51.100.8:8080\r\n\r\n")
            .await
            .unwrap();
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut wire))
            .await
            .expect("probe response did not finish")
            .unwrap();
        assert!(wire.starts_with(b"HTTP/1.1 403 "));
        assert_eq!(
            observed_receive.try_recv().unwrap(),
            ("prepare", Some("second-facts"))
        );
        assert_eq!(
            observed_receive.try_recv().unwrap(),
            ("decide", Some("second-facts"))
        );
        assert!(observed_receive.try_recv().is_err());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), served)
                .await
                .expect("Access Flow service did not finish")
                .unwrap()
                .unwrap(),
            HttpAccessConnectionOutcome::Complete
        );
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn retiring_one_dynamic_identity_aborts_its_access_flow_and_leaves_a_sibling_live() {
        async fn read_prefix(client: &mut tokio::io::DuplexStream) -> Vec<u8> {
            let mut wire = Vec::new();
            let mut chunk = [0_u8; 256];
            while !wire
                .windows(b"\r\nbody-prefix\r\n".len())
                .any(|value| value == b"\r\nbody-prefix\r\n")
            {
                let count = tokio::time::timeout(Duration::from_secs(2), client.read(&mut chunk))
                    .await
                    .expect("pending H1 response did not publish")
                    .unwrap();
                assert_ne!(count, 0, "pending H1 response closed before its prefix");
                wire.extend_from_slice(&chunk[..count]);
            }
            wire
        }

        let upgrade_runtime = Arc::new(
            UpgradeRuntime::activate(crate::UpgradeRuntimeLimits::new(
                1,
                64,
                8,
                Duration::from_secs(1),
            ))
            .unwrap(),
        );
        let service = Arc::new(HttpAccessFlowService::new(
            ListenerTlsAcceptors::new(None, None, None, None),
            Arc::new(DisabledAdmission),
            Arc::new(PendingLocalFactory { pending: None }),
            Arc::clone(&upgrade_runtime),
        ));
        let admission = DynamicAdmission::two_identities();
        let destination =
            AccessFlowDestination::new(Ipv4Addr::new(198, 51, 100, 8), 8_080).unwrap();
        let mut clients = Vec::new();
        let mut served = Vec::new();
        for bearer in [FIRST_DYNAMIC_BEARER, SECOND_DYNAMIC_BEARER] {
            let (mut client, accepted) =
                accepted_dynamic_flow(&admission, bearer, destination).await;
            let service = Arc::clone(&service);
            served.push(tokio::spawn(async move {
                service
                    .serve_access_flow(
                        accepted,
                        None,
                        ListenerConfig::transparent_http(
                            HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                            ListenerIdentityContract::required_x_aw_identity_token(),
                            limits(),
                        )
                        .unwrap(),
                        &ForwardingCancellation::new(),
                    )
                    .await
            }));
            client
                .write_all(b"GET /resource HTTP/1.1\r\nHost: 198.51.100.8:8080\r\n\r\n")
                .await
                .unwrap();
            read_prefix(&mut client).await;
            clients.push(client);
        }
        let mut second_client = clients.pop().unwrap();
        let mut first_client = clients.pop().unwrap();
        let second_served = served.pop().unwrap();
        let first_served = served.pop().unwrap();

        admission.retirement(FIRST_DYNAMIC_BEARER).cancel();
        let mut first_tail = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(3),
            first_client.read_to_end(&mut first_tail),
        )
        .await
        .expect("retired identity's response did not terminate")
        .unwrap();
        assert!(first_tail.is_empty(), "retired response appended bytes");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), first_served)
                .await
                .expect("Access Flow service did not observe identity retirement")
                .unwrap()
                .unwrap(),
            HttpAccessConnectionOutcome::Cancelled
        );

        // The sibling identity from the same admission source keeps its live
        // exchange: nothing is published, closed, or completed for it.
        assert!(!admission.retirement(SECOND_DYNAMIC_BEARER).is_cancelled());
        let mut probe = [0_u8; 1];
        assert!(
            tokio::time::timeout(Duration::from_millis(200), second_client.read(&mut probe))
                .await
                .is_err(),
            "sibling identity's exchange was disturbed"
        );
        assert!(!second_served.is_finished());

        admission.retirement(SECOND_DYNAMIC_BEARER).cancel();
        let mut second_tail = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(3),
            second_client.read_to_end(&mut second_tail),
        )
        .await
        .expect("sibling identity's response did not terminate after its own retirement")
        .unwrap();
        assert!(second_tail.is_empty(), "retired response appended bytes");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), second_served)
                .await
                .expect("Access Flow service did not observe the sibling's retirement")
                .unwrap()
                .unwrap(),
            HttpAccessConnectionOutcome::Cancelled
        );
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn opaque_flows_keep_dynamic_attachments_and_retire_per_identity() {
        use tokio::io::AsyncReadExt as _;

        // One loopback destination echoes every opaque flow.
        let destination_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let destination = AccessFlowDestination::new(
            Ipv4Addr::LOCALHOST,
            destination_listener.local_addr().unwrap().port(),
        )
        .unwrap();
        let echo = tokio::spawn(async move {
            loop {
                let (mut socket, _) = destination_listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut reader, mut writer) = socket.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });

        let admission = DynamicAdmission::two_identities();
        let limits = access_flow::AccessFlowTcpLimits::new(
            Duration::from_secs(2),
            Duration::from_secs(30),
            Duration::from_secs(30),
            1_024,
        )
        .unwrap();
        let mut clients = Vec::new();
        let mut forwards = Vec::new();
        for (bearer, marker) in [
            (FIRST_DYNAMIC_BEARER, "first-facts"),
            (SECOND_DYNAMIC_BEARER, "second-facts"),
        ] {
            let (client, accepted) = accepted_dynamic_flow(&admission, bearer, destination).await;
            // The product consumes the admission before authorizing the flow:
            // its facts keep the attachment and its capability retires only
            // this identity.
            let parts = accepted.into_parts();
            assert_eq!(attachment_marker(parts.admission.context()), Some(marker));
            let (identity, retirement) = parts.admission.into_parts();
            assert_eq!(attachment_marker(&identity), Some(marker));
            let retirement = retirement.expect("authenticated admission retains its retirement");
            let (io, destination) = (parts.io, parts.destination);
            forwards.push(tokio::spawn(async move {
                access_flow::forward_tcp_stream(io, destination, &limits, retirement.as_ref()).await
            }));
            clients.push(client);
        }
        for client in &mut clients {
            client.write_all(b"ping").await.unwrap();
            let mut echoed = [0_u8; 4];
            tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut echoed))
                .await
                .expect("opaque flow did not relay")
                .unwrap();
            assert_eq!(&echoed, b"ping");
        }
        let mut second_client = clients.pop().unwrap();
        let first_client = clients.pop().unwrap();
        let second_forward = forwards.pop().unwrap();
        let first_forward = forwards.pop().unwrap();

        admission.retirement(FIRST_DYNAMIC_BEARER).cancel();
        let first_outcome = tokio::time::timeout(Duration::from_secs(2), first_forward)
            .await
            .expect("retired identity's opaque flow did not stop")
            .unwrap();
        assert_eq!(
            first_outcome.reason,
            access_flow::AccessFlowTcpCloseReason::Cancelled
        );
        drop(first_client);

        // The sibling identity's flow still relays in both directions.
        assert!(!second_forward.is_finished());
        second_client.write_all(b"pong").await.unwrap();
        let mut echoed = [0_u8; 4];
        tokio::time::timeout(
            Duration::from_secs(2),
            second_client.read_exact(&mut echoed),
        )
        .await
        .expect("sibling identity's opaque flow stopped relaying")
        .unwrap();
        assert_eq!(&echoed, b"pong");

        admission.retirement(SECOND_DYNAMIC_BEARER).cancel();
        let second_outcome = tokio::time::timeout(Duration::from_secs(2), second_forward)
            .await
            .expect("sibling identity's opaque flow did not stop after its own retirement")
            .unwrap();
        assert_eq!(
            second_outcome.reason,
            access_flow::AccessFlowTcpCloseReason::Cancelled
        );
        echo.abort();
    }

    #[tokio::test]
    async fn access_flow_h2_identity_retirement_cancels_all_active_streams() {
        use http_body_util::BodyExt as _;

        let upgrade_runtime = Arc::new(
            UpgradeRuntime::activate(crate::UpgradeRuntimeLimits::new(
                1,
                64,
                8,
                Duration::from_secs(1),
            ))
            .unwrap(),
        );
        let service = HttpAccessFlowService::new(
            ListenerTlsAcceptors::new(None, None, None, None),
            Arc::new(DisabledAdmission),
            Arc::new(PendingLocalFactory { pending: None }),
            Arc::clone(&upgrade_runtime),
        );
        let retirement = ForwardingCancellation::new();
        let (client, accepted) = accepted_authenticated_flow(8_080, retirement.clone()).await;
        let served = tokio::spawn(async move {
            service
                .serve_access_flow(
                    accepted,
                    None,
                    ListenerConfig::transparent_http(
                        HttpProtocolSet::new(vec![HttpProtocol::Http2]).unwrap(),
                        ListenerIdentityContract::required_x_aw_identity_token(),
                        limits(),
                    )
                    .unwrap(),
                    &ForwardingCancellation::new(),
                )
                .await
        });
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .handshake(hyper_util::rt::TokioIo::new(client))
                .await
                .unwrap();
        let connection = tokio::spawn(connection);
        let first = sender
            .send_request(
                http::Request::builder()
                    .uri("http://198.51.100.8:8080/first")
                    .body(http_body_util::Empty::<bytes::Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        let second = sender
            .send_request(
                http::Request::builder()
                    .uri("http://198.51.100.8:8080/second")
                    .body(http_body_util::Empty::<bytes::Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        let mut first = first.into_body();
        let mut second = second.into_body();
        assert_eq!(
            first.frame().await.unwrap().unwrap().into_data().unwrap(),
            "body-prefix"
        );
        assert_eq!(
            second.frame().await.unwrap().unwrap().into_data().unwrap(),
            "body-prefix"
        );

        retirement.cancel();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), first.collect())
                .await
                .expect("first H2 stream did not terminate")
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(2), second.collect())
                .await
                .expect("second H2 stream did not terminate")
                .is_err()
        );
        assert_eq!(
            served.await.unwrap().unwrap(),
            HttpAccessConnectionOutcome::Cancelled
        );
        drop(sender);
        let _ = tokio::time::timeout(Duration::from_secs(2), connection).await;
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn access_flow_h1_retirement_interrupts_pending_suppressed_response_conversion() {
        let pending = Arc::new(tokio::sync::Notify::new());
        let upgrade_runtime = Arc::new(
            UpgradeRuntime::activate(crate::UpgradeRuntimeLimits::new(
                1,
                64,
                8,
                Duration::from_secs(1),
            ))
            .unwrap(),
        );
        let service = HttpAccessFlowService::new(
            ListenerTlsAcceptors::new(None, None, None, None),
            Arc::new(DisabledAdmission),
            Arc::new(PendingLocalFactory {
                pending: Some(Arc::clone(&pending)),
            }),
            Arc::clone(&upgrade_runtime),
        );
        let retirement = ForwardingCancellation::new();
        let (mut client, accepted) = accepted_authenticated_flow(8_080, retirement.clone()).await;
        let served = tokio::spawn(async move {
            service
                .serve_access_flow(
                    accepted,
                    None,
                    ListenerConfig::transparent_http(
                        HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                        ListenerIdentityContract::required_x_aw_identity_token(),
                        limits(),
                    )
                    .unwrap(),
                    &ForwardingCancellation::new(),
                )
                .await
        });
        client
            .write_all(b"HEAD /resource HTTP/1.1\r\nHost: 198.51.100.8:8080\r\n\r\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), pending.notified())
            .await
            .expect("suppressed H1 conversion did not reach its pending body");
        let mut wire = Vec::new();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), client.read_to_end(&mut wire))
                .await
                .is_err(),
            "suppressed H1 response completed before retirement"
        );
        retirement.cancel();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut wire))
            .await
            .expect("suppressed H1 response did not abort")
            .unwrap();
        assert!(
            wire.is_empty(),
            "retired Access Flow serialized a response: {}",
            String::from_utf8_lossy(&wire)
        );
        assert_eq!(
            served.await.unwrap().unwrap(),
            HttpAccessConnectionOutcome::Cancelled
        );
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn access_flow_h2_retirement_interrupts_pending_suppressed_response_conversion() {
        let pending = Arc::new(tokio::sync::Notify::new());
        let upgrade_runtime = Arc::new(
            UpgradeRuntime::activate(crate::UpgradeRuntimeLimits::new(
                1,
                64,
                8,
                Duration::from_secs(1),
            ))
            .unwrap(),
        );
        let service = HttpAccessFlowService::new(
            ListenerTlsAcceptors::new(None, None, None, None),
            Arc::new(DisabledAdmission),
            Arc::new(PendingLocalFactory {
                pending: Some(Arc::clone(&pending)),
            }),
            Arc::clone(&upgrade_runtime),
        );
        let retirement = ForwardingCancellation::new();
        let (client, accepted) = accepted_authenticated_flow(8_080, retirement.clone()).await;
        let served = tokio::spawn(async move {
            service
                .serve_access_flow(
                    accepted,
                    None,
                    ListenerConfig::transparent_http(
                        HttpProtocolSet::new(vec![HttpProtocol::Http2]).unwrap(),
                        ListenerIdentityContract::required_x_aw_identity_token(),
                        limits(),
                    )
                    .unwrap(),
                    &ForwardingCancellation::new(),
                )
                .await
        });
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .handshake(hyper_util::rt::TokioIo::new(client))
                .await
                .unwrap();
        let connection = tokio::spawn(connection);
        let response = sender.send_request(
            http::Request::builder()
                .method(http::Method::HEAD)
                .uri("http://198.51.100.8:8080/resource")
                .body(http_body_util::Empty::<bytes::Bytes>::new())
                .unwrap(),
        );
        tokio::pin!(response);
        tokio::time::timeout(Duration::from_secs(2), pending.notified())
            .await
            .expect("suppressed H2 conversion did not reach its pending body");
        retirement.cancel();
        let response = tokio::time::timeout(Duration::from_secs(2), &mut response)
            .await
            .expect("suppressed H2 response did not terminate");
        assert!(
            response.is_err(),
            "retired Access Flow published an H2 response head"
        );
        assert_eq!(
            served.await.unwrap().unwrap(),
            HttpAccessConnectionOutcome::Cancelled
        );
        drop(sender);
        let _ = tokio::time::timeout(Duration::from_secs(2), connection).await;
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn explicit_bearer_retirement_during_suppressed_conversion_returns_sanitized_503() {
        let pending = Arc::new(tokio::sync::Notify::new());
        let retirement = ForwardingCancellation::new();
        let upgrade_runtime = Arc::new(
            UpgradeRuntime::activate(crate::UpgradeRuntimeLimits::new(
                1,
                64,
                8,
                Duration::from_secs(30),
            ))
            .unwrap(),
        );
        let handler = SharedConnectionHandler::new(
            Arc::new(AuthenticatedAdmission {
                identity: authenticated_identity().await,
                retirement: retirement.clone(),
            }),
            Arc::new(PendingLocalFactory {
                pending: Some(Arc::clone(&pending)),
            }),
            Arc::clone(&upgrade_runtime),
            None,
            None,
            None,
            None,
        );
        let (mut client, server) = tokio::io::duplex(8_192);
        let (_shutdown, shutdown_observer) = watch::channel(false);
        let handler_task = tokio::spawn(
            handler.serve(
                ListenerConfig::explicit_http(
                    HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                    Http1ConnectPolicy::Deny,
                    ListenerIdentityContract::required_x_aw_identity_token(),
                    limits(),
                )
                .unwrap(),
                AcceptedSocket {
                    stream: Box::new(server),
                    facts: ConnectionFacts {
                        projection: StandaloneIngressProjection::from_tcp(
                            SocketAddr::from(([127, 0, 0, 1], 41_000)),
                            true,
                        ),
                        original_destination: None,
                        identity: BoundIdentity::disabled(),
                        execution_context: None,
                    },
                },
                ConnectionShutdown(shutdown_observer),
            ),
        );
        client
            .write_all(
                format!(
                    "HEAD http://example.test/resource HTTP/1.1\r\nHost: example.test\r\n{}: abcdefghijklmnopqrstuvwxyzABCDEF\r\n\r\n",
                    crate::HTTP_IDENTITY_TOKEN_HEADER
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), pending.notified())
            .await
            .expect("explicit bearer response did not reach pending conversion");
        retirement.cancel();
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut wire))
            .await
            .expect("retired explicit bearer request remained connected")
            .unwrap();
        assert!(
            wire.starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"),
            "explicit bearer retirement lost its sanitized status: {}",
            String::from_utf8_lossy(&wire)
        );
        assert!(
            !wire
                .windows(b"body-prefix".len())
                .any(|value| value == b"body-prefix"),
            "explicit bearer retirement leaked the original response body"
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(2), handler_task)
                .await
                .expect("explicit bearer handler remained active")
                .unwrap()
                .is_ok()
        );
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn tcp_adoption_rejections_are_observed_and_nonterminal() {
        let (listener, address) = prebound(ListenerMode::ExplicitHttp);
        let providers = Arc::new(RecordingSocketProviders::new(Err(
            RuntimeError::ServiceFailure,
        )));
        let (rejection_send, mut rejection_receive) = mpsc::unbounded_channel();
        let services = ListenerServices::supervisor_test(
            providers.clone(),
            providers,
            Arc::new(RecordingRejectionObserver {
                rejections: rejection_send,
            }),
            ListenerTlsAcceptors::new(None, None, None, None),
        );
        let runtime = ListenerRuntime::start(
            PreboundListenerBundle::new(vec![listener]).unwrap(),
            services,
        )
        .unwrap();

        let _client = tokio::net::TcpStream::connect(address).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(1), rejection_receive.recv())
                .await
                .unwrap()
                .unwrap(),
            (
                ListenerMode::ExplicitHttp,
                ListenerTransport::Tcp,
                RuntimeError::ServiceFailure,
            )
        );
        assert!(runtime.is_ready());
        runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn tcp_protocol_detection_eof_is_observed_and_listener_remains_ready() {
        let (listener, address) = prebound(ListenerMode::ExplicitHttp);
        let provider = Arc::new(TestProvider);
        let (rejection_send, mut rejection_receive) = mpsc::unbounded_channel();
        let upgrade_runtime = UpgradeRuntime::activate(crate::UpgradeRuntimeLimits::new(
            1,
            64,
            8,
            Duration::from_secs(1),
        ))
        .unwrap();
        let services = ListenerServices::new(
            provider.clone(),
            provider,
            Arc::new(RecordingRejectionObserver {
                rejections: rejection_send,
            }),
            ListenerTlsAcceptors::new(None, None, None, None),
            Arc::new(DisabledAdmission),
            Arc::new(UnreachableRequestFactory),
            Arc::clone(&upgrade_runtime),
        );
        let runtime = ListenerRuntime::start(
            PreboundListenerBundle::new(vec![listener]).unwrap(),
            services,
        )
        .unwrap();

        for _ in 0..2 {
            let client = tokio::net::TcpStream::connect(address).await.unwrap();
            drop(client);
            assert_eq!(
                timeout(Duration::from_secs(1), rejection_receive.recv())
                    .await
                    .unwrap()
                    .unwrap(),
                (
                    ListenerMode::ExplicitHttp,
                    ListenerTransport::Tcp,
                    RuntimeError::ServiceFailure,
                )
            );
            assert!(runtime.is_ready());
        }

        runtime.shutdown_and_wait(None).await;
        upgrade_runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn listener_bundle_validation_failure_closes_every_socket_without_publication() {
        let (first, first_address) = prebound(ListenerMode::ExplicitHttp);
        let (duplicate, duplicate_address) = prebound(ListenerMode::ExplicitHttp);
        let invalid_bundle = PreboundListenerBundle {
            listeners: vec![first, duplicate],
        };

        assert!(matches!(
            ListenerRuntime::start(invalid_bundle, services()),
            Err(RuntimeError::InvalidInput)
        ));
        assert_listener_closed(first_address);
        assert_listener_closed(duplicate_address);
    }

    #[tokio::test]
    async fn listener_start_preflight_failure_closes_every_socket_before_adoption() {
        let (first, first_address) = prebound(ListenerMode::ExplicitHttp);
        let (second, second_address) = prebound(ListenerMode::TransparentHttp);
        let bundle = PreboundListenerBundle::new(vec![first, second]).unwrap();

        assert!(matches!(
            ListenerRuntime::start(
                bundle,
                services().with_registration_failure(ListenerMode::TransparentHttp),
            ),
            Err(RuntimeError::ServiceFailure)
        ));
        assert_listener_closed(first_address);
        assert_listener_closed(second_address);
    }

    #[tokio::test]
    async fn last_preflight_failure_never_publishes_an_earlier_listener() {
        let (first, first_address) = prebound(ListenerMode::ExplicitHttp);
        let (second, second_address) = prebound(ListenerMode::TransparentHttp);
        let bundle = PreboundListenerBundle::new(vec![first, second]).unwrap();
        let _first_client = tokio::net::TcpStream::connect(first_address).await.unwrap();
        let _second_client = tokio::net::TcpStream::connect(second_address)
            .await
            .unwrap();
        let (started_send, mut started_receive) = mpsc::unbounded_channel();
        let handler = Arc::new(TestConnectionHandler {
            started: started_send,
            release: None,
            dropped: Arc::new(AtomicUsize::new(0)),
            outcome: TestHandlerOutcome::Complete,
        });
        let services = services_with_handler(handler, Arc::new(TestProvider))
            .with_registration_failure(ListenerMode::TransparentHttp);

        assert!(matches!(
            ListenerRuntime::start(bundle, services),
            Err(RuntimeError::ServiceFailure)
        ));
        assert!(matches!(
            started_receive.try_recv(),
            Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected)
        ));
        assert_listener_closed(first_address);
        assert_listener_closed(second_address);
    }

    #[tokio::test]
    async fn listener_bundle_readiness_publishes_after_all_supervisors_register() {
        let (first, _) = prebound(ListenerMode::ExplicitHttp);
        let (second, _) = prebound(ListenerMode::TransparentHttp);
        let bundle = PreboundListenerBundle::new(vec![first, second]).unwrap();

        let runtime = ListenerRuntime::start(bundle, services()).unwrap();
        assert!(runtime.is_ready());
        assert_eq!(runtime.supervisors.len(), 2);
        runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn listener_bundle_missing_tls_assets_closes_socket_without_publication() {
        let cases = [
            ListenerConfig::explicit_https(
                protocols(),
                Http1ConnectPolicy::Deny,
                ListenerIdentityContract::disabled(),
                Duration::from_secs(1),
                limits(),
            )
            .unwrap(),
            ListenerConfig::transparent_https(
                protocols(),
                ListenerIdentityContract::disabled(),
                Duration::from_secs(1),
                limits(),
            )
            .unwrap(),
            ListenerConfig::explicit_http(
                protocols(),
                Http1ConnectPolicy::Mitm,
                ListenerIdentityContract::disabled(),
                limits(),
            )
            .unwrap(),
        ];

        for config in cases {
            let (listener, address) = prebound_config(config);
            let bundle = PreboundListenerBundle::new(vec![listener]).unwrap();

            assert!(matches!(
                ListenerRuntime::start(bundle, services_with_tls(None, None, None, None),),
                Err(RuntimeError::InvalidInput)
            ));
            assert_listener_closed(address);
        }
    }

    #[test]
    fn listener_start_requires_a_current_tokio_runtime() {
        let (listener, address) = prebound(ListenerMode::ExplicitHttp);
        let bundle = PreboundListenerBundle::new(vec![listener]).unwrap();

        assert!(matches!(
            ListenerRuntime::start(bundle, services()),
            Err(RuntimeError::InvalidInput)
        ));
        assert_listener_closed(address);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn listener_bundle_rejects_mode_specific_tls_protocol_mismatch() {
        let directory = TlsTestDirectory::new();
        let now = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
        let authority = GeneratedCertificateAuthority::open_or_generate(directory.root(), now)
            .expect("generate listener protocol test CA");
        let manager = Arc::new(
            authority
                .into_identity_manager(MitmLimits::new(4).unwrap())
                .expect("activate listener protocol test identity manager"),
        );
        let acceptor = Arc::new(MitmTlsAcceptor::new(
            Arc::clone(&manager),
            HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
        ));
        let config = ListenerConfig::explicit_http(
            protocols(),
            Http1ConnectPolicy::Mitm,
            ListenerIdentityContract::disabled(),
            limits(),
        )
        .unwrap();
        let (listener, address) = prebound_config(config);
        let bundle = PreboundListenerBundle::new(vec![listener]).unwrap();

        assert!(matches!(
            ListenerRuntime::start(bundle, services_with_tls(None, Some(acceptor), None, None),),
            Err(RuntimeError::InvalidInput)
        ));
        assert_listener_closed(address);
        manager.shutdown_and_join().await;
    }

    #[test]
    fn accept_failures_have_exact_retry_backoff_and_terminal_classes() {
        assert_eq!(
            classify_accept_error(&io::Error::from(io::ErrorKind::Interrupted)),
            AcceptErrorDisposition::Retry
        );
        assert_eq!(
            classify_accept_error(&io::Error::from_raw_os_error(24)),
            AcceptErrorDisposition::Backoff
        );
        assert_eq!(
            classify_accept_error(&io::Error::from(io::ErrorKind::PermissionDenied)),
            AcceptErrorDisposition::Terminal
        );
    }

    #[tokio::test]
    async fn permit_precedes_accept_and_adopted_facts_precede_dispatch() {
        let config = ListenerConfig::explicit_http(
            protocols(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::disabled(),
            ListenerLimits::new(1, 8, Duration::from_secs(1)).unwrap(),
        )
        .unwrap();
        let (listener, address) = prebound_config(config);
        let bundle = PreboundListenerBundle::new(vec![listener]).unwrap();
        let (started_send, mut started_receive) = mpsc::unbounded_channel();
        let release = Arc::new(tokio::sync::Notify::new());
        let dropped = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(TestConnectionHandler {
            started: started_send,
            release: Some(Arc::clone(&release)),
            dropped: Arc::clone(&dropped),
            outcome: TestHandlerOutcome::Complete,
        });
        let runtime = Arc::new(
            ListenerRuntime::start(
                bundle,
                services_with_handler(handler, Arc::new(TestProvider)),
            )
            .unwrap(),
        );

        let first = tokio::net::TcpStream::connect(address).await.unwrap();
        let second = tokio::net::TcpStream::connect(address).await.unwrap();
        let first_facts = timeout(Duration::from_secs(1), started_receive.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first_facts.0, ListenerMode::ExplicitHttp);
        assert_eq!(first_facts.1, first.local_addr().unwrap());
        assert!(first_facts.2);
        assert_eq!(first_facts.3, None);
        tokio::task::yield_now().await;
        assert!(matches!(
            started_receive.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        release.notify_one();
        let second_facts = timeout(Duration::from_secs(1), started_receive.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(second_facts.1, second.local_addr().unwrap());
        release.notify_one();
        runtime.shutdown_and_wait(None).await;
        assert_eq!(dropped.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn shutdown_closes_admission_then_joins_graceful_connections() {
        let (listener, address) = prebound(ListenerMode::ExplicitHttp);
        let bundle = PreboundListenerBundle::new(vec![listener]).unwrap();
        let (started_send, mut started_receive) = mpsc::unbounded_channel();
        let release = Arc::new(tokio::sync::Notify::new());
        let dropped = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(TestConnectionHandler {
            started: started_send,
            release: Some(Arc::clone(&release)),
            dropped: Arc::clone(&dropped),
            outcome: TestHandlerOutcome::Complete,
        });
        let runtime = Arc::new(
            ListenerRuntime::start(
                bundle,
                services_with_handler(handler, Arc::new(TestProvider)),
            )
            .unwrap(),
        );
        let _client = tokio::net::TcpStream::connect(address).await.unwrap();
        timeout(Duration::from_secs(1), started_receive.recv())
            .await
            .unwrap()
            .unwrap();

        runtime.begin_shutdown();
        runtime.begin_shutdown();
        assert!(!runtime.is_ready());
        runtime.stop_admission_and_wait_closed().await;
        assert!(tokio::net::TcpStream::connect(address).await.is_err());
        let shutdown_runtime = Arc::clone(&runtime);
        let shutdown = tokio::spawn(async move {
            shutdown_runtime.shutdown_and_wait(None).await;
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!shutdown.is_finished());
        release.notify_one();
        timeout(Duration::from_secs(1), shutdown)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn shutdown_is_signalled_before_connection_drain() {
        let (listener, address) = prebound(ListenerMode::ExplicitHttp);
        let bundle = PreboundListenerBundle::new(vec![listener]).unwrap();
        let (started_send, mut started_receive) = mpsc::unbounded_channel();
        let (observed_send, mut observed_receive) = mpsc::unbounded_channel();
        let handler = Arc::new(ShutdownAwareHandler {
            started: started_send,
            observed: observed_send,
        });
        let runtime = Arc::new(
            ListenerRuntime::start(
                bundle,
                services_with_handler(handler, Arc::new(TestProvider)),
            )
            .unwrap(),
        );
        let _client = tokio::net::TcpStream::connect(address).await.unwrap();
        timeout(Duration::from_secs(1), started_receive.recv())
            .await
            .unwrap()
            .unwrap();

        runtime.stop_admission_and_wait_closed().await;
        assert!(tokio::net::TcpStream::connect(address).await.is_err());
        assert!(observed_receive.try_recv().is_err());
        let shutdown_runtime = Arc::clone(&runtime);
        let shutdown = tokio::spawn(async move {
            shutdown_runtime.shutdown_and_wait(None).await;
        });
        timeout(Duration::from_secs(1), observed_receive.recv())
            .await
            .expect("connection did not observe shutdown before drain")
            .expect("shutdown observer remains live");
        shutdown.await.unwrap();
    }

    #[tokio::test]
    async fn caller_deadline_aborts_and_joins_every_connection_task() {
        let (listener, address) = prebound(ListenerMode::ExplicitHttp);
        let bundle = PreboundListenerBundle::new(vec![listener]).unwrap();
        let (started_send, mut started_receive) = mpsc::unbounded_channel();
        let dropped = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(TestConnectionHandler {
            started: started_send,
            release: Some(Arc::new(tokio::sync::Notify::new())),
            dropped: Arc::clone(&dropped),
            outcome: TestHandlerOutcome::Complete,
        });
        let runtime = Arc::new(
            ListenerRuntime::start(
                bundle,
                services_with_handler(handler, Arc::new(TestProvider)),
            )
            .unwrap(),
        );
        let _client = tokio::net::TcpStream::connect(address).await.unwrap();
        timeout(Duration::from_secs(1), started_receive.recv())
            .await
            .unwrap()
            .unwrap();

        let deadline = Instant::now() + Duration::from_millis(40);
        let shutdown_runtime = Arc::clone(&runtime);
        let shutdown = tokio::spawn(async move {
            shutdown_runtime.shutdown_and_wait(Some(deadline)).await;
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!shutdown.is_finished());
        timeout(Duration::from_millis(100), shutdown)
            .await
            .expect("caller deadline did not bound listener drain")
            .expect("listener shutdown coordinator did not join");
        assert!(Instant::now() >= deadline);
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn cancelled_listener_shutdown_retains_join_owner_until_retry() {
        let (listener, address) = prebound(ListenerMode::ExplicitHttp);
        let bundle = PreboundListenerBundle::new(vec![listener]).unwrap();
        let (started_send, mut started_receive) = mpsc::unbounded_channel();
        let dropped = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(TestConnectionHandler {
            started: started_send,
            release: Some(Arc::new(tokio::sync::Notify::new())),
            dropped: Arc::clone(&dropped),
            outcome: TestHandlerOutcome::Complete,
        });
        let runtime = Arc::new(
            ListenerRuntime::start(
                bundle,
                services_with_handler(handler, Arc::new(TestProvider)),
            )
            .unwrap(),
        );
        let _client = tokio::net::TcpStream::connect(address).await.unwrap();
        timeout(Duration::from_secs(1), started_receive.recv())
            .await
            .unwrap()
            .unwrap();

        let first_runtime = Arc::clone(&runtime);
        let first = tokio::spawn(async move {
            first_runtime.shutdown_and_wait(None).await;
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());

        runtime
            .shutdown_and_wait(Some(Instant::now() + Duration::from_secs(1)))
            .await;
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        assert!(
            runtime
                .supervisors
                .iter()
                .all(|supervisor| supervisor.task.try_lock().is_ok_and(|task| task.is_none()))
        );
    }

    #[tokio::test]
    async fn terminal_handler_failure_and_panic_are_observed() {
        for outcome in [TestHandlerOutcome::Fail, TestHandlerOutcome::Panic] {
            let (listener, address) = prebound(ListenerMode::ExplicitHttp);
            let bundle = PreboundListenerBundle::new(vec![listener]).unwrap();
            let (started_send, mut started_receive) = mpsc::unbounded_channel();
            let dropped = Arc::new(AtomicUsize::new(0));
            let handler = Arc::new(TestConnectionHandler {
                started: started_send,
                release: None,
                dropped: Arc::clone(&dropped),
                outcome,
            });
            let (failure_send, mut failure_receive) = mpsc::unbounded_channel();
            let observer = Arc::new(RecordingFailureObserver {
                failures: failure_send,
            });
            let runtime =
                ListenerRuntime::start(bundle, services_with_handler(handler, observer)).unwrap();
            let _client = tokio::net::TcpStream::connect(address).await.unwrap();
            timeout(Duration::from_secs(1), started_receive.recv())
                .await
                .unwrap()
                .unwrap();

            let failure = timeout(Duration::from_secs(1), failure_receive.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                failure,
                (ListenerMode::ExplicitHttp, RuntimeError::ServiceFailure)
            );
            assert!(!runtime.is_ready());
            runtime.shutdown_and_wait(None).await;
            assert_eq!(dropped.load(Ordering::Relaxed), 1);
        }
    }

    #[tokio::test]
    async fn observer_panic_cannot_leave_failed_listener_ready() {
        let (listener, address) = prebound(ListenerMode::ExplicitHttp);
        let bundle = PreboundListenerBundle::new(vec![listener]).unwrap();
        let (started_send, mut started_receive) = mpsc::unbounded_channel();
        let handler = Arc::new(TestConnectionHandler {
            started: started_send,
            release: None,
            dropped: Arc::new(AtomicUsize::new(0)),
            outcome: TestHandlerOutcome::Fail,
        });
        let runtime = ListenerRuntime::start(
            bundle,
            services_with_handler(handler, Arc::new(PanickingFailureObserver)),
        )
        .unwrap();
        let _client = tokio::net::TcpStream::connect(address).await.unwrap();
        timeout(Duration::from_secs(1), started_receive.recv())
            .await
            .unwrap()
            .unwrap();

        timeout(Duration::from_secs(1), async {
            while runtime.is_ready() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("observer panic left failed listener ready");
        runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn original_destination_is_resolved_once_before_tokio_conversion() {
        let (stream, client) = accepted_stream();
        let providers = RecordingSocketProviders::new(Ok(true));

        let accepted = adopt_accepted_socket(
            ListenerMode::TransparentHttps,
            stream,
            &providers,
            &providers,
        )
        .unwrap();

        assert_eq!(
            *providers.events.lock().unwrap(),
            vec!["local", "local", "original"]
        );
        assert_eq!(providers.original_calls.load(Ordering::Relaxed), 1);
        let local = client.peer_addr().unwrap();
        assert_eq!(
            accepted.facts.projection.client(),
            client.local_addr().unwrap()
        );
        assert!(accepted.facts.projection.peer_is_local());
        assert_eq!(accepted.facts.original_destination, Some(local));
    }

    #[tokio::test]
    async fn loopback_peer_is_local_without_snapshot_membership() {
        assert!(Ipv4Addr::new(127, 0, 0, 2).is_loopback());
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let providers = RecordingSocketProviders::new(Ok(false));

        let accepted =
            adopt_accepted_socket(ListenerMode::ExplicitHttp, server, &providers, &providers)
                .unwrap();

        assert!(client.peer_addr().unwrap().ip().is_loopback());
        assert!(accepted.facts.projection.peer_is_local());
        assert_eq!(providers.original_calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn explicit_accept_never_resolves_original_destination() {
        let (stream, _client) = accepted_stream();
        let providers = RecordingSocketProviders::new(Ok(true));

        let accepted =
            adopt_accepted_socket(ListenerMode::ExplicitHttp, stream, &providers, &providers)
                .unwrap();

        assert_eq!(*providers.events.lock().unwrap(), vec!["local", "local"]);
        assert_eq!(providers.original_calls.load(Ordering::Relaxed), 0);
        assert_eq!(accepted.facts.original_destination, None);
    }

    #[test]
    fn local_fact_failure_precedes_original_destination_and_conversion() {
        let (stream, _client) = accepted_stream();
        let providers = RecordingSocketProviders::new(Err(RuntimeError::ServiceFailure));
        let converted = AtomicBool::new(false);

        let result = adopt_accepted_socket_with(
            ListenerMode::TransparentHttp,
            stream,
            &providers,
            &providers,
            |stream| {
                converted.store(true, Ordering::Relaxed);
                Ok(stream)
            },
        );

        assert!(matches!(result, Err(RuntimeError::ServiceFailure)));
        assert_eq!(*providers.events.lock().unwrap(), vec!["local"]);
        assert_eq!(providers.original_calls.load(Ordering::Relaxed), 0);
        assert!(!converted.load(Ordering::Relaxed));
    }

    #[test]
    fn original_destination_failure_prevents_tokio_conversion() {
        let (stream, _client) = accepted_stream();
        let providers = RecordingSocketProviders::new(Ok(true)).fail_original_destination();
        let converted = AtomicBool::new(false);

        let result = adopt_accepted_socket_with(
            ListenerMode::TransparentHttps,
            stream,
            &providers,
            &providers,
            |stream| {
                converted.store(true, Ordering::Relaxed);
                Ok(stream)
            },
        );

        assert!(matches!(result, Err(RuntimeError::ServiceFailure)));
        assert_eq!(
            *providers.events.lock().unwrap(),
            vec!["local", "local", "original"]
        );
        assert_eq!(providers.original_calls.load(Ordering::Relaxed), 1);
        assert!(!converted.load(Ordering::Relaxed));
    }

    #[test]
    fn listener_config_preserves_protocol_timeout_and_connect_contracts() {
        let one_nanosecond = Duration::from_nanos(1);
        let exact_maximum = Duration::from_hours(24);
        assert!(ListenerLimits::new(1, 1, one_nanosecond).is_ok());
        assert!(ListenerLimits::new(1, 1, exact_maximum).is_ok());
        assert!(ListenerLimits::new(1, 1, exact_maximum + Duration::from_nanos(1)).is_err());

        let h2_only = HttpProtocolSet::new(vec![HttpProtocol::Http2]).unwrap();
        assert!(
            ListenerConfig::explicit_http(
                h2_only,
                Http1ConnectPolicy::Mitm,
                ListenerIdentityContract::disabled(),
                ListenerLimits::new(1, 1, Duration::from_secs(1)).unwrap(),
            )
            .is_err()
        );

        let transparent = ListenerConfig::transparent_https(
            protocols(),
            ListenerIdentityContract::disabled(),
            one_nanosecond,
            ListenerLimits::new(1, 1, one_nanosecond).unwrap(),
        )
        .unwrap();
        assert_eq!(transparent.http1_connect_policy(), Http1ConnectPolicy::Deny);
        assert_eq!(transparent.handshake_timeout(), Some(one_nanosecond));
        assert_eq!(
            transparent.protocols().protocols(),
            [HttpProtocol::Http1, HttpProtocol::Http2]
        );
        assert!(
            ListenerConfig::transparent_https(
                protocols(),
                ListenerIdentityContract::disabled(),
                exact_maximum + Duration::from_nanos(1),
                ListenerLimits::new(1, 1, Duration::from_secs(1)).unwrap(),
            )
            .is_err()
        );
    }

    #[test]
    fn access_flow_rejection_diagnostic_has_stable_sanitized_vocabulary() {
        let phases = [
            (
                HttpAccessConnectionRejectionPhase::IngressIdentity,
                "ingress_identity",
            ),
            (
                HttpAccessConnectionRejectionPhase::ProtocolSelection,
                "protocol_selection",
            ),
            (
                HttpAccessConnectionRejectionPhase::TlsClientHello,
                "tls_client_hello",
            ),
            (
                HttpAccessConnectionRejectionPhase::TlsIdentity,
                "tls_identity",
            ),
            (
                HttpAccessConnectionRejectionPhase::TlsHandshake,
                "tls_handshake",
            ),
        ];
        for (phase, expected) in phases {
            assert_eq!(phase.as_str(), expected);
            assert_eq!(phase.to_string(), expected);
        }

        let reasons = [
            (
                HttpAccessConnectionRejectionReason::IdentityRequired,
                "identity_required",
            ),
            (
                HttpAccessConnectionRejectionReason::InvalidIdentityLifetime,
                "invalid_identity_lifetime",
            ),
            (
                HttpAccessConnectionRejectionReason::IdentityExpired,
                "identity_expired",
            ),
            (
                HttpAccessConnectionRejectionReason::DeadlineExceeded,
                "deadline_exceeded",
            ),
            (HttpAccessConnectionRejectionReason::Transport, "transport"),
            (
                HttpAccessConnectionRejectionReason::InvalidServerName,
                "invalid_server_name",
            ),
            (
                HttpAccessConnectionRejectionReason::MissingServerName,
                "missing_server_name",
            ),
            (
                HttpAccessConnectionRejectionReason::ApplicationProtocol,
                "application_protocol",
            ),
            (
                HttpAccessConnectionRejectionReason::TlsIdentityUnavailable,
                "tls_identity_unavailable",
            ),
            (
                HttpAccessConnectionRejectionReason::CapacityExceeded,
                "capacity_exceeded",
            ),
            (HttpAccessConnectionRejectionReason::Handshake, "handshake"),
        ];
        for (reason, expected) in reasons {
            assert_eq!(reason.as_str(), expected);
            assert_eq!(reason.to_string(), expected);
        }

        let diagnostic = HttpAccessConnectionRejection::new(
            HttpAccessConnectionRejectionPhase::TlsHandshake,
            HttpAccessConnectionRejectionReason::Handshake,
            IdentityAttribution::from(&IdentityContext::Anonymous),
            None,
            Some(CanonicalHost::new("example.test").unwrap()),
            Duration::from_millis(17),
        );
        assert_eq!(
            diagnostic.server_name().map(CanonicalHost::as_str),
            Some("example.test")
        );
        assert_eq!(diagnostic.elapsed(), Duration::from_millis(17));
        assert_eq!(diagnostic.execution_context(), None);
        assert_eq!(
            diagnostic.identity_attribution().state(),
            access_identity::IdentityState::Anonymous
        );
        assert_eq!(
            HttpAccessConnectionError::ConnectionRejected(diagnostic).to_string(),
            "Access Flow HTTP connection rejected"
        );
    }

    #[tokio::test]
    async fn access_flow_rejection_mapping_preserves_authenticated_attribution() {
        let identity = authenticated_identity().await;
        let principal = identity.principal().clone();
        let attribution = IdentityAttribution::from(&IdentityContext::Authenticated(identity));
        let execution_context = ExecutionContext::new("internal").unwrap();
        let result = map_access_flow_connection_result(
            Err(ConnectionHandlerError::Rejected(
                ConnectionRejection::access_flow(
                    RuntimeError::RequestRejected,
                    HttpAccessConnectionRejectionPhase::TlsHandshake,
                    HttpAccessConnectionRejectionReason::Handshake,
                    Some(CanonicalHost::new("example.test").unwrap()),
                ),
            )),
            HttpAccessConnectionOutcome::Complete,
            Instant::now(),
            &attribution,
            Some(&execution_context),
        );
        let Err(HttpAccessConnectionError::ConnectionRejected(rejection)) = result else {
            panic!("unexpected mapped result: {result:?}");
        };
        assert_eq!(
            rejection.identity_attribution().principal(),
            Some(&principal)
        );
        assert_eq!(
            rejection.identity_attribution().state(),
            access_identity::IdentityState::Authenticated
        );
        assert_eq!(
            rejection.identity_attribution().principal().unwrap().kind(),
            access_identity::PrincipalKind::ServiceAccount
        );
        assert_eq!(rejection.execution_context(), Some(&execution_context));
    }

    #[test]
    fn identity_aware_tcp_listener_transport_requirements_are_fail_closed() {
        let non_loopback = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let explicit_http = ListenerConfig::explicit_http(
            protocols(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::optional_x_aw_identity_token(),
            limits(),
        )
        .unwrap();
        assert!(matches!(
            PreboundListener::new(explicit_http, PreboundListenerEndpoint::Tcp(non_loopback)),
            Err(RuntimeError::InvalidInput)
        ));

        let non_loopback = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let explicit_https = ListenerConfig::explicit_https(
            protocols(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::required_x_aw_identity_token(),
            Duration::from_secs(1),
            limits(),
        )
        .unwrap();
        assert!(
            PreboundListener::new(explicit_https, PreboundListenerEndpoint::Tcp(non_loopback))
                .is_ok()
        );

        let loopback = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let transparent = ListenerConfig::transparent_http(
            protocols(),
            ListenerIdentityContract::optional_x_aw_identity_token(),
            limits(),
        )
        .unwrap();
        assert!(matches!(
            PreboundListener::new(transparent, PreboundListenerEndpoint::Tcp(loopback)),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[test]
    fn non_loopback_cleartext_accepts_peer_identity_without_reusable_credentials() {
        let peer = ListenerIdentityContract::new(
            ListenerIdentityMode::Required,
            Some(crate::ListenerIdentitySource::PeerIp),
            None,
        )
        .unwrap();
        for config in [
            ListenerConfig::explicit_http(protocols(), Http1ConnectPolicy::Deny, peer, limits())
                .unwrap(),
            ListenerConfig::origin_http(protocols(), peer, None, limits()).unwrap(),
        ] {
            let socket = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).unwrap();
            assert!(PreboundListener::new(config, PreboundListenerEndpoint::Tcp(socket)).is_ok());
        }
    }

    #[test]
    fn origin_listener_identity_and_context_contract_is_closed() {
        let context = access_execution_context::ExecutionContext::new("internal").unwrap();
        let authorization = ListenerIdentityContract::required_authorization_bearer();
        assert!(
            ListenerConfig::explicit_http(
                protocols(),
                Http1ConnectPolicy::Deny,
                authorization,
                limits(),
            )
            .is_err()
        );
        assert!(ListenerConfig::transparent_http(protocols(), authorization, limits()).is_err());
        assert!(
            ListenerConfig::explicit_https(
                protocols(),
                Http1ConnectPolicy::Deny,
                authorization,
                Duration::from_secs(1),
                limits(),
            )
            .is_err()
        );
        assert!(
            ListenerConfig::transparent_https(
                protocols(),
                authorization,
                Duration::from_secs(1),
                limits(),
            )
            .is_err()
        );
        let http = ListenerConfig::origin_http(
            protocols(),
            ListenerIdentityContract::disabled(),
            Some(context.clone()),
            limits(),
        )
        .unwrap();
        assert_eq!(http.mode(), ListenerMode::OriginHttp);
        assert_eq!(http.identity(), ListenerIdentityContract::disabled());
        assert_eq!(http.execution_context(), Some(&context));
        assert!(
            ListenerConfig::origin_http(
                protocols(),
                ListenerIdentityContract::required_x_aw_identity_token(),
                None,
                limits(),
            )
            .is_err()
        );
        assert!(ListenerConfig::origin_http(protocols(), authorization, None, limits(),).is_err());

        for identity in [
            ListenerIdentityContract::disabled(),
            ListenerIdentityContract::required_x_aw_identity_token(),
            ListenerIdentityContract::required_authorization_bearer(),
        ] {
            let https = ListenerConfig::origin_https(
                protocols(),
                identity,
                Some(context.clone()),
                Duration::from_secs(1),
                limits(),
            )
            .unwrap();
            assert_eq!(https.mode(), ListenerMode::OriginHttps);
            assert_eq!(https.identity(), identity);
            assert_eq!(https.execution_context(), Some(&context));
        }
        assert!(
            ListenerConfig::origin_https(
                protocols(),
                ListenerIdentityContract::optional_x_aw_identity_token(),
                None,
                Duration::from_secs(1),
                limits(),
            )
            .is_ok()
        );
    }

    #[test]
    fn subject_listener_contract_requires_origin_https() {
        let identity = ListenerIdentityContract::required_authorization_bearer()
            .with_subject_header("x-private-subject")
            .unwrap();
        let timeout = Duration::from_secs(1);
        for config in [
            ListenerConfig::explicit_http(
                protocols(),
                Http1ConnectPolicy::Deny,
                identity,
                limits(),
            ),
            ListenerConfig::transparent_http(protocols(), identity, limits()),
            ListenerConfig::explicit_https(
                protocols(),
                Http1ConnectPolicy::Deny,
                identity,
                timeout,
                limits(),
            ),
            ListenerConfig::transparent_https(protocols(), identity, timeout, limits()),
            ListenerConfig::origin_http(protocols(), identity, None, limits()),
        ] {
            assert_eq!(config, Err(RuntimeError::InvalidInput));
        }
        let config =
            ListenerConfig::origin_https(protocols(), identity, None, timeout, limits()).unwrap();
        assert_eq!(config.mode(), ListenerMode::OriginHttps);
        assert_eq!(config.transport(), ListenerTransport::Tcp);
        assert_eq!(config.identity(), identity);
    }

    #[tokio::test]
    async fn subject_listener_contract_rejects_access_flow_before_connection_work() {
        let (started_send, mut started_receive) = mpsc::unbounded_channel();
        let service = HttpAccessFlowService::with_test_handler(Arc::new(TestConnectionHandler {
            started: started_send,
            release: None,
            dropped: Arc::new(AtomicUsize::new(0)),
            outcome: TestHandlerOutcome::Complete,
        }));
        let identity = ListenerIdentityContract::required_authorization_bearer()
            .with_subject_header("x-private-subject")
            .unwrap();
        let listener = ListenerConfig::origin_https(
            protocols(),
            identity,
            None,
            Duration::from_secs(1),
            limits(),
        )
        .unwrap();
        let (_client, accepted) = accepted_flow(443).await;
        assert_eq!(
            service
                .serve_access_flow(accepted, None, listener, &ForwardingCancellation::new(),)
                .await,
            Err(HttpAccessConnectionError::InvalidListener),
        );
        assert!(matches!(
            started_receive.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn access_flow_identity_mode_matrix_rejects_ambiguous_states() {
        assert!(identity_context_allowed(
            ListenerIdentityMode::Disabled,
            &IdentityContext::Disabled
        ));
        assert!(identity_context_allowed(
            ListenerIdentityMode::Optional,
            &IdentityContext::Anonymous
        ));
        assert!(!identity_context_allowed(
            ListenerIdentityMode::Disabled,
            &IdentityContext::Anonymous
        ));
        assert!(!identity_context_allowed(
            ListenerIdentityMode::Optional,
            &IdentityContext::Disabled
        ));
        assert!(!identity_context_allowed(
            ListenerIdentityMode::Required,
            &IdentityContext::Anonymous
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mitm_transport_session_round_trip_has_no_raw_extraction() {
        let directory = TlsTestDirectory::new();
        let now = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
        let authority = GeneratedCertificateAuthority::open_or_generate(directory.root(), now)
            .expect("generate listener test CA");
        let ca_chain = authority.public_ca_chain_der();
        let manager = Arc::new(
            authority
                .into_identity_manager(MitmLimits::new(4).unwrap())
                .expect("activate listener test identity manager"),
        );
        let acceptor = MitmTlsAcceptor::new(
            Arc::clone(&manager),
            HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
        );

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_chain[0].clone()))
            .unwrap();
        let mut client_config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));

        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        client.set_nonblocking(true).unwrap();
        let server = tokio::net::TcpStream::from_std(server).unwrap();
        let client = tokio::net::TcpStream::from_std(client).unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let server = acceptor.accept_sni(Box::new(TokioMitmTransport(server)), deadline);
        let client = connector.connect(ServerName::try_from("example.test").unwrap(), client);
        let (server, client) = tokio::join!(server, client);
        let mut server = TokioMitmTlsSession::new(server.expect("server TLS handshake"));
        let mut client = client.expect("client TLS handshake");

        client.write_all(b"request").await.unwrap();
        let mut request = [0_u8; 7];
        server.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"request");

        server.write_all(b"response").await.unwrap();
        server.flush().await.unwrap();
        let mut response = [0_u8; 8];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"response");

        server.shutdown().await.unwrap();
        client.shutdown().await.unwrap();
        drop(acceptor);
        manager.shutdown_and_join().await;
    }
}
