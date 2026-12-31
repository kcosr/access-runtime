//! Validated relay model, connector contract, resources, and observations.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::net::SocketAddrV4;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use access_execution_context::ExecutionContext;
use access_flow::{AccessFlowDestination, AccessFlowPortPolicy};
use access_identity::IdentityPresentation;
use tokio::io::{AsyncRead, AsyncWrite};

/// Maximum configured source routes.
pub const MAX_ROUTES: usize = 16;
/// Maximum globally admitted relay flows.
pub const MAX_CONNECTIONS: usize = 65_536;
/// Maximum copy buffer bytes in each direction.
pub const MAX_COPY_BUFFER_BYTES_PER_DIRECTION: usize = 1024 * 1024;
/// Maximum connector-and-preface setup interval.
pub const MAX_SETUP_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum destination ports in one route allowlist.
pub const MAX_DESTINATION_PORTS_PER_ROUTE: usize = 256;

/// A checked route identifier safe for typed observations.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AccessFlowRouteName(Box<str>);

impl AccessFlowRouteName {
    /// Checks and owns a route name.
    ///
    /// # Errors
    ///
    /// Rejects values outside 1-64 ASCII letters, digits, `_`, or `-`.
    pub fn new(value: impl Into<String>) -> Result<Self, AccessFlowRelayPlanError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(AccessFlowRelayPlanError::InvalidRouteName);
        }
        Ok(Self(value.into_boxed_str()))
    }

    /// Returns the exact validated route name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One connector-instantiated transparent source route.
pub struct AccessFlowRoute<E> {
    name: AccessFlowRouteName,
    listen: SocketAddrV4,
    allowed_destination_ports: AccessFlowPortPolicy,
    endpoint: E,
}

impl<E> AccessFlowRoute<E> {
    /// Checks and constructs one route.
    ///
    /// Source listeners must be nonzero IPv4 loopback addresses. Destination
    /// ports are either all nonzero ports or a checked set of at most 256 entries.
    ///
    /// # Errors
    ///
    /// Returns a typed semantic validation failure.
    pub fn new(
        name: AccessFlowRouteName,
        listen: SocketAddrV4,
        allowed_destination_ports: AccessFlowPortPolicy,
        endpoint: E,
    ) -> Result<Self, AccessFlowRelayPlanError> {
        if !listen.ip().is_loopback() || listen.port() == 0 {
            return Err(AccessFlowRelayPlanError::InvalidSourceListener);
        }
        if allowed_destination_ports
            .ports()
            .is_some_and(|ports| ports.len() > MAX_DESTINATION_PORTS_PER_ROUTE)
        {
            return Err(AccessFlowRelayPlanError::InvalidDestinationPorts);
        }
        Ok(Self {
            name,
            listen,
            allowed_destination_ports,
            endpoint,
        })
    }

    /// Returns the route name.
    #[must_use]
    pub const fn name(&self) -> &AccessFlowRouteName {
        &self.name
    }

    /// Returns the source listener address.
    #[must_use]
    pub const fn listen(&self) -> SocketAddrV4 {
        self.listen
    }

    /// Returns sorted allowed original-destination ports.
    #[must_use]
    pub const fn allowed_destination_ports(&self) -> &AccessFlowPortPolicy {
        &self.allowed_destination_ports
    }

    /// Returns the connector-specific endpoint.
    #[must_use]
    pub const fn endpoint(&self) -> &E {
        &self.endpoint
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn into_parts(self) -> (AccessFlowRouteName, SocketAddrV4, AccessFlowPortPolicy, E) {
        (
            self.name,
            self.listen,
            self.allowed_destination_ports,
            self.endpoint,
        )
    }
}

/// A validated relay plan.
pub struct AccessFlowRelayPlan<E> {
    routes: Box<[AccessFlowRoute<E>]>,
    presentation: IdentityPresentation,
    execution_context: Option<ExecutionContext>,
    setup_timeout: Duration,
    max_connections: NonZeroUsize,
    copy_buffer_bytes_per_direction: NonZeroUsize,
}

type AccessFlowRelayPlanParts<E> = (
    Box<[AccessFlowRoute<E>]>,
    IdentityPresentation,
    Option<ExecutionContext>,
    Duration,
    NonZeroUsize,
    NonZeroUsize,
);

impl<E> AccessFlowRelayPlan<E> {
    /// Validates and constructs one relay plan.
    ///
    /// Route names and source listener addresses must be unique. Connector
    /// endpoints and destination-port sets deliberately need not be unique.
    ///
    /// # Errors
    ///
    /// Returns a typed semantic validation failure.
    pub fn new(
        routes: Vec<AccessFlowRoute<E>>,
        presentation: IdentityPresentation,
        execution_context: Option<ExecutionContext>,
        setup_timeout: Duration,
        max_connections: NonZeroUsize,
        copy_buffer_bytes_per_direction: NonZeroUsize,
    ) -> Result<Self, AccessFlowRelayPlanError> {
        if routes.is_empty() || routes.len() > MAX_ROUTES {
            return Err(AccessFlowRelayPlanError::InvalidRouteCount);
        }
        if setup_timeout.is_zero() || setup_timeout > MAX_SETUP_TIMEOUT {
            return Err(AccessFlowRelayPlanError::InvalidSetupTimeout);
        }
        if max_connections.get() > MAX_CONNECTIONS {
            return Err(AccessFlowRelayPlanError::InvalidConnectionLimit);
        }
        if copy_buffer_bytes_per_direction.get() > MAX_COPY_BUFFER_BYTES_PER_DIRECTION {
            return Err(AccessFlowRelayPlanError::InvalidCopyBuffer);
        }
        let mut names = BTreeSet::new();
        let mut listeners = BTreeSet::new();
        for route in &routes {
            if !names.insert(route.name.clone()) {
                return Err(AccessFlowRelayPlanError::DuplicateRouteName);
            }
            if !listeners.insert(route.listen) {
                return Err(AccessFlowRelayPlanError::DuplicateSourceListener);
            }
        }
        Ok(Self {
            routes: routes.into_boxed_slice(),
            presentation,
            execution_context,
            setup_timeout,
            max_connections,
            copy_buffer_bytes_per_direction,
        })
    }

    /// Returns configured routes.
    #[must_use]
    pub const fn routes(&self) -> &[AccessFlowRoute<E>] {
        &self.routes
    }

    /// Returns the retained move-only presentation.
    #[must_use]
    pub const fn presentation(&self) -> &IdentityPresentation {
        &self.presentation
    }

    /// Borrows the optional execution context shared by every relayed flow.
    #[must_use]
    pub const fn execution_context(&self) -> Option<&ExecutionContext> {
        self.execution_context.as_ref()
    }

    /// Returns the client-side absolute-deadline interval.
    #[must_use]
    pub const fn setup_timeout(&self) -> Duration {
        self.setup_timeout
    }

    /// Returns the global admitted-flow ceiling.
    #[must_use]
    pub const fn max_connections(&self) -> NonZeroUsize {
        self.max_connections
    }

    /// Returns the lazy copy buffer size for each direction.
    #[must_use]
    pub const fn copy_buffer_bytes_per_direction(&self) -> NonZeroUsize {
        self.copy_buffer_bytes_per_direction
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn into_parts(self) -> AccessFlowRelayPlanParts<E> {
        (
            self.routes,
            self.presentation,
            self.execution_context,
            self.setup_timeout,
            self.max_connections,
            self.copy_buffer_bytes_per_direction,
        )
    }
}

/// Invalid relay-plan or checked-resource input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AccessFlowRelayPlanError {
    /// A route name failed its exact grammar.
    InvalidRouteName,
    /// The plan had no routes or exceeded the route ceiling.
    InvalidRouteCount,
    /// A source listener was not nonzero IPv4 loopback.
    InvalidSourceListener,
    /// Route names were not unique.
    DuplicateRouteName,
    /// Source listener addresses were not unique.
    DuplicateSourceListener,
    /// A destination-port set was empty, oversized, or duplicated.
    InvalidDestinationPorts,
    /// Setup timeout was zero or over the ceiling.
    InvalidSetupTimeout,
    /// Global flow capacity exceeded the ceiling.
    InvalidConnectionLimit,
    /// A directional copy buffer exceeded the ceiling.
    InvalidCopyBuffer,
    /// Connector resource projection failed.
    ConnectorProjection,
    /// Checked resource arithmetic overflowed.
    ResourceOverflow,
    /// Caller descriptor or memory budget was insufficient.
    ResourceBudgetExceeded,
}

impl fmt::Display for AccessFlowRelayPlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidRouteName => "invalid access flow route name",
            Self::InvalidRouteCount => "invalid access flow route count",
            Self::InvalidSourceListener => "invalid access flow source listener",
            Self::DuplicateRouteName => "duplicate access flow route name",
            Self::DuplicateSourceListener => "duplicate access flow source listener",
            Self::InvalidDestinationPorts => "invalid access flow destination-port set",
            Self::InvalidSetupTimeout => "invalid access flow setup timeout",
            Self::InvalidConnectionLimit => "invalid access flow connection limit",
            Self::InvalidCopyBuffer => "invalid access flow copy buffer",
            Self::ConnectorProjection => "access flow connector projection failed",
            Self::ResourceOverflow => "access flow resource projection overflow",
            Self::ResourceBudgetExceeded => "access flow resource budget exceeded",
        })
    }
}

impl Error for AccessFlowRelayPlanError {}

/// Absolute client setup context supplied to a connector.
#[derive(Clone, Copy)]
pub struct AccessFlowConnectContext<'a> {
    deadline: Instant,
    cancellation: &'a dyn AccessCancellation,
}

impl<'a> AccessFlowConnectContext<'a> {
    /// Creates the exact context for one connector attempt.
    #[must_use]
    pub const fn new(deadline: Instant, cancellation: &'a dyn AccessCancellation) -> Self {
        Self {
            deadline,
            cancellation,
        }
    }

    /// Returns the client-side absolute setup deadline.
    #[must_use]
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Returns the caller-owned cancellation observation.
    #[must_use]
    pub const fn cancellation(&self) -> &'a dyn AccessCancellation {
        self.cancellation
    }
}

/// A fixed, secret-free connector failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AccessFlowChannelFailure {
    /// The endpoint or channel was unavailable.
    Unavailable,
    /// DNS resolution failed or produced no admissible address.
    DnsUnavailable,
    /// No admissible resolved address accepted a TCP connection.
    TcpUnavailable,
    /// The outer TLS handshake failed before server authentication completed.
    TlsHandshake,
    /// The outer TLS peer failed certificate, trust, name, time, or usage checks.
    TlsAuthentication,
    /// The peer did not negotiate the exact Access Flow ALPN.
    AlpnMismatch,
    /// This execution target does not implement the connector.
    UnsupportedPlatform,
    /// A bounded descriptor, memory, or task resource was unavailable.
    ResourceExhausted,
    /// The absolute setup deadline elapsed.
    DeadlineExceeded,
    /// Caller-owned cancellation became observable.
    Cancelled,
    /// The already-typed endpoint failed execution-target checks.
    InvalidEndpoint,
}

impl fmt::Display for AccessFlowChannelFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unavailable => "access flow channel unavailable",
            Self::DnsUnavailable => "access flow channel DNS unavailable",
            Self::TcpUnavailable => "access flow channel TCP unavailable",
            Self::TlsHandshake => "access flow channel TLS handshake failed",
            Self::TlsAuthentication => "access flow channel TLS authentication failed",
            Self::AlpnMismatch => "access flow channel ALPN mismatch",
            Self::UnsupportedPlatform => "access flow channel unsupported on this platform",
            Self::ResourceExhausted => "access flow channel resource exhausted",
            Self::DeadlineExceeded => "access flow channel setup deadline exceeded",
            Self::Cancelled => "access flow channel setup cancelled",
            Self::InvalidEndpoint => "invalid access flow channel endpoint",
        })
    }
}

impl Error for AccessFlowChannelFailure {}

/// A fixed stream-I/O failure marker shared by channel adapters and the relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AccessFlowStreamFailure {
    /// An authenticated channel ended without its required transport close.
    Truncation,
}

impl fmt::Display for AccessFlowStreamFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Truncation => "access flow channel truncated",
        })
    }
}

impl Error for AccessFlowStreamFailure {}

/// Checked connector-owned per-flow resource costs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessFlowChannelResourceCost {
    /// Connector endpoint bytes retained once per configured route.
    pub retained_endpoint_bytes: u64,
    /// Descriptors retained while connecting.
    pub connecting_descriptors: u64,
    /// Descriptors retained while active.
    pub active_descriptors: u64,
    /// Bounded setup-phase memory increment above active state.
    ///
    /// This is the setup-phase increment above `active_bytes`. When
    /// [`AccessFlowConnector::connect`] resolves, all connector memory retained
    /// by the returned stream must fit within `active_bytes`.
    pub connecting_bytes: u64,
    /// Connector-owned memory retained while active.
    pub active_bytes: u64,
}

impl AccessFlowChannelResourceCost {
    /// Creates one checked connector cost.
    ///
    /// # Errors
    ///
    /// Rejects endpoint retention plus setup-phase connecting and active memory
    /// when that complete per-flow composition overflows.
    pub const fn new(
        retained_endpoint_bytes: u64,
        connecting_descriptors: u64,
        active_descriptors: u64,
        connecting_bytes: u64,
        active_bytes: u64,
    ) -> Result<Self, AccessFlowChannelFailure> {
        let Some(retained_and_connecting) = retained_endpoint_bytes.checked_add(connecting_bytes)
        else {
            return Err(AccessFlowChannelFailure::ResourceExhausted);
        };
        if retained_and_connecting.checked_add(active_bytes).is_none() {
            return Err(AccessFlowChannelFailure::ResourceExhausted);
        }
        Ok(Self {
            retained_endpoint_bytes,
            connecting_descriptors,
            active_descriptors,
            connecting_bytes,
            active_bytes,
        })
    }
}

/// Narrow adapter-supplied outbound Access Flow channel.
pub trait AccessFlowConnector: Send + Sync + 'static {
    /// Validated connector-specific endpoint.
    type Endpoint: Send + Sync + 'static;
    /// Established asynchronous channel.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Establishes one channel without retry, discovery, or fallback.
    fn connect<'a>(
        &'a self,
        endpoint: &'a Self::Endpoint,
        context: AccessFlowConnectContext<'a>,
    ) -> BoxAccessFuture<'a, Result<Self::Stream, AccessFlowChannelFailure>>;

    /// Returns connector costs for one endpoint.
    ///
    /// `connecting_bytes` is a setup-phase increment above `active_bytes`.
    /// When [`Self::connect`] resolves, all connector memory retained by the
    /// returned stream must fit within `active_bytes`; a retained setup
    /// allocation cannot remain charged only to `connecting_bytes`.
    ///
    /// # Errors
    ///
    /// Returns a typed endpoint-validation or checked-resource failure.
    fn resource_projection(
        &self,
        endpoint: &Self::Endpoint,
    ) -> Result<AccessFlowChannelResourceCost, AccessFlowChannelFailure>;
}

/// Caller-assigned incremental relay resource budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessFlowRelayResourceBudget {
    /// Available descriptors after application reserves.
    pub descriptors: u64,
    /// Available deterministic relay memory bytes.
    pub memory_bytes: u64,
}

/// Complete checked incremental relay projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessFlowRelayResourceProjection {
    /// Prepared source listener descriptors.
    pub listener_descriptors: u64,
    /// Accepted-source transient descriptors, one per accept loop.
    pub accept_transient_descriptors: u64,
    /// Admitted source-stream descriptors.
    pub source_stream_descriptors: u64,
    /// Worst connector descriptors across connecting and active phases.
    pub connector_descriptors: u64,
    /// Total incremental descriptor ceiling.
    pub total_descriptors: u64,
    /// One Tokio task/session per admitted flow.
    pub flow_tasks: u64,
    /// Fixed control reserve plus source-derived relay control-state bytes.
    pub engine_state_bytes: u64,
    /// Tokio route-task allocation reserves.
    pub route_task_bytes: u64,
    /// Retained validated plan, route, port-set, and connector endpoint bytes.
    pub retained_plan_bytes: u64,
    /// Retained sensitive presentation bytes.
    pub presentation_bytes: u64,
    /// Tokio task plus explicitly owned session reserve for admitted flows.
    pub flow_task_session_bytes: u64,
    /// Maximum concurrent AWAF preface and connector setup-phase increment.
    ///
    /// Once a flow enters copying, all connector retention is covered by
    /// [`Self::connector_active_bytes`], so this increment is not additive with
    /// [`Self::copy_buffer_bytes`] for that flow. A mixed population is bounded
    /// by the larger homogeneous full-population projection.
    pub setup_bytes: u64,
    /// Post-connect lazy bidirectional copy-buffer bytes.
    ///
    /// These bytes are allocated after the setup-phase increment ends for that
    /// admitted flow. A mixed population is bounded by the larger homogeneous
    /// full-population projection.
    pub copy_buffer_bytes: u64,
    /// Connector-owned active bytes present during setup and post-connect I/O.
    pub connector_active_bytes: u64,
    /// Total deterministic incremental memory ceiling.
    ///
    /// Common static and flow task/session terms are summed with connector
    /// active bytes and the larger of the setup-phase increment or post-connect
    /// copy-buffer bytes.
    pub total_memory_bytes: u64,
}

/// Fixed connection close category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionCloseCategory {
    /// Both stream directions completed.
    Complete,
    /// Global capacity rejected the accepted socket.
    Saturated,
    /// Original destination was unavailable, invalid, or a relay source endpoint.
    OriginalDestination,
    /// The route did not allow the original destination port.
    DestinationPort,
    /// Outbound channel setup failed.
    Channel,
    /// Remote endpoint DNS resolution failed.
    Dns,
    /// Remote endpoint TCP connection failed.
    TcpConnect,
    /// The outer TLS handshake failed before authentication completed.
    TlsHandshake,
    /// The outer TLS peer failed certificate authentication.
    Authentication,
    /// The exact Access Flow ALPN was not selected.
    Alpn,
    /// AWAF publication failed.
    Preface,
    /// A bounded relay-owned allocation could not be reserved.
    ResourceExhausted,
    /// The setup deadline elapsed.
    SetupDeadline,
    /// Application or forced shutdown cancelled the flow.
    Cancelled,
    /// Bidirectional stream copy failed.
    Copy,
    /// TLS transport ended without an authenticated close notification.
    Truncation,
}

/// Fixed relay observation kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessFlowRelayEventKind {
    /// Every source listener was bound.
    Prepared,
    /// Accept loops became active.
    Ready,
    /// One accepted connection acquired the shared active-flow permit.
    ConnectionOpened,
    /// One accepted connection was rejected before it became an active flow.
    ConnectionRejected,
    /// Source admission was closed.
    AdmissionClosed,
    /// One admitted connection closed after a matching `ConnectionOpened`.
    ConnectionClosed,
    /// All admitted flows drained.
    Drained,
    /// Remaining flows were force-cancelled.
    Forced,
    /// A listener or engine invariant failed.
    Failed,
}

/// One fixed typed observation without bearer or application bytes.
#[derive(Clone, Debug)]
pub struct AccessFlowRelayEvent {
    /// Event category.
    pub kind: AccessFlowRelayEventKind,
    /// Validated route when the event concerns one route.
    pub route: Option<AccessFlowRouteName>,
    /// Structurally validated destination when known.
    pub destination: Option<AccessFlowDestination>,
    /// Connection close category when applicable.
    pub close_category: Option<ConnectionCloseCategory>,
    /// Bounded operation duration.
    pub duration: Option<Duration>,
    /// Bytes copied from source to channel.
    pub bytes_to_channel: u64,
    /// Bytes copied from channel to source.
    pub bytes_to_source: u64,
    /// Active-flow count or forced-flow count at the event.
    pub active_flows: usize,
}

/// Adapter-neutral observation sink.
pub trait AccessFlowRelayObserver: Send + Sync + 'static {
    /// Receives one already-sanitized typed event.
    fn observe(&self, event: AccessFlowRelayEvent);
}

/// Observation sink that discards events.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopAccessFlowRelayObserver;

impl AccessFlowRelayObserver for NoopAccessFlowRelayObserver {
    fn observe(&self, _event: AccessFlowRelayEvent) {}
}

/// Fatal relay failure kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessFlowRelayFailureKind {
    /// Transparent execution is unsupported on this platform.
    UnsupportedPlatform,
    /// Caller cancellation prevented or ended activation.
    ActivationCancelled,
    /// Relay-owned preparation state could not be allocated.
    PreparationResourceExhausted,
    /// One source listener could not be bound.
    ListenerBind,
    /// A listener accept operation failed.
    ListenerAccept,
    /// Listener descriptor resources remained exhausted after bounded retry.
    ListenerResourceExhausted,
    /// A listener task exited before admission closed.
    ListenerExited,
    /// A relay task panicked or was cancelled unexpectedly.
    TaskFailed,
}

/// Typed fatal relay failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccessFlowRelayFailure {
    /// Fixed failure kind.
    pub kind: AccessFlowRelayFailureKind,
    /// Validated route when known.
    pub route: Option<AccessFlowRouteName>,
}

impl fmt::Display for AccessFlowRelayFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.kind {
            AccessFlowRelayFailureKind::UnsupportedPlatform => {
                "transparent access flow relay unsupported on this platform"
            }
            AccessFlowRelayFailureKind::ActivationCancelled => {
                "access flow relay activation cancelled"
            }
            AccessFlowRelayFailureKind::PreparationResourceExhausted => {
                "access flow relay preparation resources exhausted"
            }
            AccessFlowRelayFailureKind::ListenerBind => "access flow source listener bind failed",
            AccessFlowRelayFailureKind::ListenerAccept => {
                "access flow source listener accept failed"
            }
            AccessFlowRelayFailureKind::ListenerResourceExhausted => {
                "access flow source listener resources exhausted"
            }
            AccessFlowRelayFailureKind::ListenerExited => {
                "access flow source listener exited unexpectedly"
            }
            AccessFlowRelayFailureKind::TaskFailed => "access flow relay task failed",
        })
    }
}

impl Error for AccessFlowRelayFailure {}

/// Result of caller-bounded relay shutdown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessFlowRelayShutdown {
    /// Whether every flow drained before forced cancellation.
    pub drained: bool,
    /// Number of flows still active when force cancellation occurred.
    pub forced_flows: usize,
}
