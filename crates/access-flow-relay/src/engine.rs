//! Relay preparation, activation, flow execution, and shutdown.

use std::collections::TryReserveError;
use std::future::{Future, pending, poll_fn};
use std::io;
use std::mem::size_of;
use std::net::SocketAddrV4;
use std::num::NonZeroU16;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use access_execution_context::ExecutionContext;
use access_flow::{
    AccessFlowDestination, AccessFlowPortPolicy, MAX_ACCESS_FLOW_PREFACE_LEN,
    write_access_flow_preface,
};
use access_identity::IdentityPresentation;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::{JoinError, JoinSet};
use tokio::time::Instant as TokioInstant;

use crate::model::{
    AccessFlowChannelFailure, AccessFlowChannelResourceCost, AccessFlowConnectContext,
    AccessFlowConnector, AccessFlowRelayEvent, AccessFlowRelayEventKind, AccessFlowRelayFailure,
    AccessFlowRelayFailureKind, AccessFlowRelayObserver, AccessFlowRelayPlan,
    AccessFlowRelayPlanError, AccessFlowRelayResourceBudget, AccessFlowRelayResourceProjection,
    AccessFlowRelayShutdown, AccessFlowRoute, AccessFlowRouteName, AccessFlowStreamFailure,
    ConnectionCloseCategory, MAX_ROUTES,
};
use crate::original_destination::{OriginalDestinationFailure, original_destination_address};

// Tokio does not expose an allocator-size contract. These deliberately
// conservative reserves are part of the relay's deterministic preflight model.
const ENGINE_CONTROL_ALLOCATION_RESERVE_BYTES: u64 = 64 * 1024;
const ROUTE_TASK_ALLOCATION_RESERVE_BYTES: u64 = 16 * 1024;
const FLOW_TASK_ALLOCATION_RESERVE_BYTES: u64 = 16 * 1024;
pub(crate) const MAX_COPY_WRITES_PER_POLL: usize = 16;
#[cfg(target_os = "linux")]
const ACCEPT_RESOURCE_RETRY_LIMIT: u8 = 5;
#[cfg(target_os = "linux")]
const ACCEPT_RESOURCE_INITIAL_BACKOFF: Duration = Duration::from_millis(10);
#[cfg(target_os = "linux")]
const ACCEPT_RESOURCE_MAX_BACKOFF: Duration = Duration::from_millis(160);

pub(crate) trait RelayListener: Send + Sync {
    fn accept(&self) -> BoxAccessFuture<'_, io::Result<TcpStream>>;
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct TcpRelayListener(TcpListener);

impl RelayListener for TcpRelayListener {
    fn accept(&self) -> BoxAccessFuture<'_, io::Result<TcpStream>> {
        Box::pin(async move { self.0.accept().await.map(|(source, _peer_address)| source) })
    }
}

pub(crate) trait RelayOriginalDestination: Send + Sync {
    fn acquire(&self, source: &TcpStream) -> Result<SocketAddrV4, OriginalDestinationFailure>;
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct KernelOriginalDestination;

impl RelayOriginalDestination for KernelOriginalDestination {
    fn acquire(&self, source: &TcpStream) -> Result<SocketAddrV4, OriginalDestinationFailure> {
        original_destination_address(source)
    }
}

#[cfg(feature = "test-support")]
struct FixtureOriginalDestination(std::net::Ipv4Addr);

#[cfg(feature = "test-support")]
impl RelayOriginalDestination for FixtureOriginalDestination {
    fn acquire(&self, source: &TcpStream) -> Result<SocketAddrV4, OriginalDestinationFailure> {
        let local = source
            .local_addr()
            .map_err(|_| OriginalDestinationFailure::Unavailable)?;
        Ok(SocketAddrV4::new(self.0, local.port()))
    }
}

pub(crate) trait RelayCopyBufferAllocator: Send + Sync {
    fn allocate(&self, bytes_per_direction: usize) -> Result<CopyBuffers, TryReserveError>;
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct FallibleCopyBufferAllocator;

impl RelayCopyBufferAllocator for FallibleCopyBufferAllocator {
    fn allocate(&self, bytes_per_direction: usize) -> Result<CopyBuffers, TryReserveError> {
        CopyBuffers::allocate(bytes_per_direction)
    }
}

/// A validated connector-instantiated relay awaiting source-listener preparation.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct AccessFlowRelay<C>
where
    C: AccessFlowConnector,
{
    plan: AccessFlowRelayPlan<C::Endpoint>,
    connector: Arc<C>,
    observer: Arc<dyn AccessFlowRelayObserver>,
    projection: AccessFlowRelayResourceProjection,
}

impl<C> AccessFlowRelay<C>
where
    C: AccessFlowConnector,
{
    /// Validates connector costs and the caller's incremental resource budget.
    ///
    /// # Errors
    ///
    /// Returns a checked plan, connector-projection, arithmetic, or budget
    /// failure before any listener is bound.
    pub fn new(
        plan: AccessFlowRelayPlan<C::Endpoint>,
        connector: C,
        observer: Arc<dyn AccessFlowRelayObserver>,
        budget: AccessFlowRelayResourceBudget,
    ) -> Result<Self, AccessFlowRelayPlanError> {
        let connector = Arc::new(connector);
        let projection = project_resources(&plan, connector.as_ref())?;
        if projection.total_descriptors > budget.descriptors
            || projection.total_memory_bytes > budget.memory_bytes
        {
            return Err(AccessFlowRelayPlanError::ResourceBudgetExceeded);
        }
        Ok(Self {
            plan,
            connector,
            observer,
            projection,
        })
    }

    /// Returns the complete checked incremental relay projection.
    #[must_use]
    pub const fn resource_projection(&self) -> AccessFlowRelayResourceProjection {
        self.projection
    }

    /// Binds every source route without accepting traffic.
    ///
    /// Earlier listeners are dropped if any later bind fails, so no partially
    /// prepared relay can be activated.
    ///
    /// # Errors
    ///
    /// Returns deterministic unsupported-platform, cancellation, or fixed
    /// listener-bind failure.
    #[cfg_attr(not(target_os = "linux"), allow(clippy::unused_async))]
    pub async fn prepare(
        self,
        cancellation: Arc<dyn AccessCancellation>,
    ) -> Result<PreparedAccessFlowRelay<C>, AccessFlowRelayFailure> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cancellation;
            Err(failure(
                AccessFlowRelayFailureKind::UnsupportedPlatform,
                None,
            ))
        }

        #[cfg(target_os = "linux")]
        {
            let (
                routes,
                presentation,
                execution_context,
                setup_timeout,
                max_connections,
                copy_buffer_bytes,
            ) = self.plan.into_parts();
            let mut prepared = Vec::new();
            prepared
                .try_reserve_exact(routes.len())
                .map_err(|_| preparation_allocation_failure())?;
            for route in routes {
                let (name, listen, allowed_destination_ports, endpoint) = route.into_parts();
                if cancellation.is_cancelled() {
                    return Err(failure(
                        AccessFlowRelayFailureKind::ActivationCancelled,
                        Some(name),
                    ));
                }
                let bind = TcpListener::bind(listen);
                let listener = tokio::select! {
                    biased;
                    () = cancellation.cancelled() => {
                        return Err(failure(
                            AccessFlowRelayFailureKind::ActivationCancelled,
                            Some(name),
                        ));
                    }
                    result = bind => result.map_err(|_| {
                        failure(
                            AccessFlowRelayFailureKind::ListenerBind,
                            Some(name.clone()),
                        )
                    })?,
                };
                prepared.push(PreparedRoute {
                    name,
                    listen,
                    allowed_destination_ports: Arc::new(allowed_destination_ports),
                    endpoint: Arc::new(endpoint),
                    listener: Box::new(TcpRelayListener(listener)),
                });
            }
            if cancellation.is_cancelled() {
                return Err(failure(
                    AccessFlowRelayFailureKind::ActivationCancelled,
                    None,
                ));
            }
            self.observer.observe(event(
                AccessFlowRelayEventKind::Prepared,
                None,
                None,
                None,
                0,
                0,
                0,
            ));
            Ok(PreparedAccessFlowRelay {
                routes: prepared.into_boxed_slice(),
                presentation: Arc::new(presentation),
                execution_context,
                setup_timeout,
                max_connections: max_connections.get(),
                copy_buffer_bytes: copy_buffer_bytes.get(),
                connector: self.connector,
                observer: self.observer,
                projection: self.projection,
                cancellation,
                original_destination: Arc::new(KernelOriginalDestination),
                copy_buffer_allocator: Arc::new(FallibleCopyBufferAllocator),
            })
        }
    }
}

/// An atomically prepared relay whose listeners have not begun admission.
pub struct PreparedAccessFlowRelay<C>
where
    C: AccessFlowConnector,
{
    routes: Box<[PreparedRoute<C::Endpoint>]>,
    presentation: Arc<IdentityPresentation>,
    execution_context: Option<ExecutionContext>,
    setup_timeout: Duration,
    max_connections: usize,
    copy_buffer_bytes: usize,
    connector: Arc<C>,
    observer: Arc<dyn AccessFlowRelayObserver>,
    projection: AccessFlowRelayResourceProjection,
    cancellation: Arc<dyn AccessCancellation>,
    original_destination: Arc<dyn RelayOriginalDestination>,
    copy_buffer_allocator: Arc<dyn RelayCopyBufferAllocator>,
}

impl<C> PreparedAccessFlowRelay<C>
where
    C: AccessFlowConnector,
{
    /// Returns the complete checked incremental relay projection.
    #[must_use]
    pub const fn resource_projection(&self) -> AccessFlowRelayResourceProjection {
        self.projection
    }

    /// Supplies a synthetic original IP, retaining the accepted local port.
    ///
    /// Available only through the nondefault `test-support` feature. This is a
    /// synthetic kernel-observation fixture, never a product routing setting.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn with_original_destination_address_for_test(
        mut self,
        address: std::net::Ipv4Addr,
    ) -> Self {
        self.original_destination = Arc::new(FixtureOriginalDestination(address));
        self
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn replace_listener_for_test(
        &mut self,
        route_index: usize,
        listener: Box<dyn RelayListener>,
    ) {
        self.routes[route_index].listener = listener;
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn replace_original_destination_for_test(
        &mut self,
        provider: Arc<dyn RelayOriginalDestination>,
    ) {
        self.original_destination = provider;
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn replace_copy_buffer_allocator_for_test(
        &mut self,
        allocator: Arc<dyn RelayCopyBufferAllocator>,
    ) {
        self.copy_buffer_allocator = allocator;
    }

    /// Installs every accept loop behind a start barrier, publishes readiness,
    /// and then releases admission.
    ///
    /// # Errors
    ///
    /// Returns cancellation without publishing readiness or accepting traffic.
    pub async fn activate(self) -> Result<RunningAccessFlowRelay, AccessFlowRelayFailure> {
        if self.cancellation.is_cancelled() {
            return Err(failure(
                AccessFlowRelayFailureKind::ActivationCancelled,
                None,
            ));
        }
        let signals = Arc::new(RelaySignals::new(self.cancellation));
        let permits = Arc::new(Semaphore::new(self.max_connections));
        let route_count = self.routes.len();
        let armed_routes = Arc::new(CountLatch::new(route_count));
        let listeners = Arc::new(CountLatch::new(route_count));
        let (failure_tx, failure_rx) = mpsc::channel(MAX_ROUTES);
        let mut source_endpoints = [None; MAX_ROUTES];
        for (index, route) in self.routes.iter().enumerate() {
            source_endpoints[index] = Some(route.listen);
        }
        let runtime = Arc::new(RouteRuntime {
            source_endpoints,
            connector: self.connector,
            presentation: self.presentation,
            execution_context: self.execution_context,
            setup_timeout: self.setup_timeout,
            copy_buffer_bytes: self.copy_buffer_bytes,
            max_connections: self.max_connections,
            permits: Arc::clone(&permits),
            signals: Arc::clone(&signals),
            observer: Arc::clone(&self.observer),
            failure_tx,
            armed_routes: Arc::clone(&armed_routes),
            listeners: Arc::clone(&listeners),
            original_destination: self.original_destination,
            copy_buffer_allocator: self.copy_buffer_allocator,
        });
        let mut route_tasks = JoinSet::new();
        for route in self.routes {
            route_tasks.spawn(run_route(route, Arc::clone(&runtime)));
        }
        tokio::select! {
            biased;
            () = signals.external.cancelled() => {
                signals.activation.cancel();
            }
            () = armed_routes.completed() => {}
        }
        if signals.external.is_cancelled() {
            signals.activation.cancel();
        }
        if !signals.activation.mark_ready() {
            request_admission_close(&signals);
            listeners.completed().await;
            signals.force.cancel();
            while route_tasks.join_next().await.is_some() {}
            return Err(failure(
                AccessFlowRelayFailureKind::ActivationCancelled,
                None,
            ));
        }
        self.observer.observe(event(
            AccessFlowRelayEventKind::Ready,
            None,
            None,
            None,
            0,
            0,
            0,
        ));
        signals.start.cancel();
        Ok(RunningAccessFlowRelay {
            route_tasks,
            failure_rx,
            signals,
            listeners,
            permits,
            max_connections: self.max_connections,
            observer: self.observer,
            projection: self.projection,
        })
    }
}

/// An activated relay with explicit failure monitoring and shutdown.
pub struct RunningAccessFlowRelay {
    route_tasks: JoinSet<Result<AccessFlowRouteName, AccessFlowRelayFailure>>,
    failure_rx: mpsc::Receiver<AccessFlowRelayFailure>,
    signals: Arc<RelaySignals>,
    listeners: Arc<CountLatch>,
    permits: Arc<Semaphore>,
    max_connections: usize,
    observer: Arc<dyn AccessFlowRelayObserver>,
    projection: AccessFlowRelayResourceProjection,
}

impl RunningAccessFlowRelay {
    /// Returns the complete checked incremental relay projection.
    #[must_use]
    pub const fn resource_projection(&self) -> AccessFlowRelayResourceProjection {
        self.projection
    }

    /// Returns the current number of globally admitted flows.
    #[must_use]
    pub fn active_flows(&self) -> usize {
        active_count(self.max_connections, &self.permits)
    }

    /// Closes source admission idempotently while active flows continue.
    pub async fn close_admission(&self) {
        request_admission_close(&self.signals);
        self.listeners.completed().await;
        self.publish_admission_closed();
    }

    /// Waits for one unexpected listener/task termination.
    ///
    /// Expected application cancellation closes admission and is deliberately
    /// not converted into a fatal result. A supervisor should select this
    /// future against its own cancellation signal.
    pub async fn wait_for_failure(&mut self) -> AccessFlowRelayFailure {
        let mut failure_channel_open = true;
        loop {
            tokio::select! {
                biased;
                received = self.failure_rx.recv(), if failure_channel_open => {
                    match received {
                        Some(failure) => return self.publish_failure(failure).await,
                        None => failure_channel_open = false,
                    }
                }
                result = self.route_tasks.join_next() => {
                    match result {
                        Some(Ok(Err(failure))) => return self.publish_failure(failure).await,
                        Some(Err(_)) => {
                            return self.publish_failure(failure(
                                AccessFlowRelayFailureKind::TaskFailed,
                                None,
                            )).await;
                        }
                        Some(Ok(Ok(route))) => {
                            if !self.signals.admission.is_cancelled()
                                && !self.signals.external.is_cancelled()
                            {
                                return self.publish_failure(failure(
                                    AccessFlowRelayFailureKind::ListenerExited,
                                    Some(route),
                                )).await;
                            }
                        }
                        None => pending::<()>().await,
                    }
                }
            }
        }
    }

    /// Closes admission, drains until the caller's absolute deadline, then
    /// force-cancels any remaining flows and joins every route task.
    ///
    /// # Errors
    ///
    /// Returns the first listener/task failure observed during shutdown.
    pub async fn shutdown(
        mut self,
        drain_deadline: Instant,
    ) -> Result<AccessFlowRelayShutdown, AccessFlowRelayFailure> {
        self.close_admission().await;
        let mut first_failure = None;
        let failure_already_published = self.signals.failure_published.load(Ordering::Acquire);

        while !self.route_tasks.is_empty() && Instant::now() < drain_deadline {
            let next = self.route_tasks.join_next();
            match tokio::time::timeout_at(TokioInstant::from_std(drain_deadline), next).await {
                Ok(Some(result)) => {
                    if !failure_already_published {
                        record_task_result(result, &mut first_failure);
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }

        let forced_flows = self.active_flows();
        if forced_flows != 0 {
            self.signals.force.cancel();
            self.observer.observe(event(
                AccessFlowRelayEventKind::Forced,
                None,
                None,
                None,
                0,
                0,
                forced_flows,
            ));
        }
        while let Some(result) = self.route_tasks.join_next().await {
            if !failure_already_published {
                record_task_result(result, &mut first_failure);
            }
        }

        let drained = forced_flows == 0;
        if drained {
            self.observer.observe(event(
                AccessFlowRelayEventKind::Drained,
                None,
                None,
                None,
                0,
                0,
                0,
            ));
        }
        if let Some(failure) = first_failure {
            Err(self.publish_failure(failure).await)
        } else {
            Ok(AccessFlowRelayShutdown {
                drained,
                forced_flows,
            })
        }
    }

    async fn publish_failure(&self, failure: AccessFlowRelayFailure) -> AccessFlowRelayFailure {
        self.close_admission().await;
        if !self.signals.failure_published.swap(true, Ordering::AcqRel) {
            self.observer.observe(event(
                AccessFlowRelayEventKind::Failed,
                failure.route.clone(),
                None,
                None,
                0,
                0,
                self.active_flows(),
            ));
        }
        failure
    }

    fn publish_admission_closed(&self) {
        if !self
            .signals
            .admission_event_published
            .swap(true, Ordering::AcqRel)
        {
            self.observer.observe(event(
                AccessFlowRelayEventKind::AdmissionClosed,
                None,
                None,
                None,
                0,
                0,
                self.active_flows(),
            ));
        }
    }
}

struct PreparedRoute<E> {
    listen: SocketAddrV4,
    name: AccessFlowRouteName,
    allowed_destination_ports: Arc<AccessFlowPortPolicy>,
    endpoint: Arc<E>,
    listener: Box<dyn RelayListener>,
}

struct RouteRuntime<C>
where
    C: AccessFlowConnector,
{
    source_endpoints: [Option<SocketAddrV4>; MAX_ROUTES],
    connector: Arc<C>,
    presentation: Arc<IdentityPresentation>,
    execution_context: Option<ExecutionContext>,
    setup_timeout: Duration,
    copy_buffer_bytes: usize,
    max_connections: usize,
    permits: Arc<Semaphore>,
    signals: Arc<RelaySignals>,
    observer: Arc<dyn AccessFlowRelayObserver>,
    failure_tx: mpsc::Sender<AccessFlowRelayFailure>,
    armed_routes: Arc<CountLatch>,
    listeners: Arc<CountLatch>,
    original_destination: Arc<dyn RelayOriginalDestination>,
    copy_buffer_allocator: Arc<dyn RelayCopyBufferAllocator>,
}

#[allow(clippy::too_many_lines)]
async fn run_route<C>(
    route: PreparedRoute<C::Endpoint>,
    runtime: Arc<RouteRuntime<C>>,
) -> Result<AccessFlowRouteName, AccessFlowRelayFailure>
where
    C: AccessFlowConnector,
{
    let PreparedRoute {
        name,
        listen: _,
        allowed_destination_ports,
        endpoint,
        listener,
    } = route;
    let mut listener = TrackedListener::new(listener, Arc::clone(&runtime.listeners));
    runtime.armed_routes.arrive();
    tokio::select! {
        biased;
        () = runtime.signals.admission.cancelled() => {
            listener.close();
            return Ok(name);
        }
        () = runtime.signals.external.cancelled() => {
            runtime.signals.activation.cancel();
            request_admission_close(&runtime.signals);
            listener.close();
            return Ok(name);
        }
        () = runtime.signals.start.cancelled() => {}
    }

    let mut flows = JoinSet::new();
    let mut route_failure = None;
    let mut accept_resource_backoff = AcceptResourceBackoff::new();
    loop {
        tokio::select! {
            biased;
            () = runtime.signals.admission.cancelled() => break,
            () = runtime.signals.external.cancelled() => {
                request_admission_close(&runtime.signals);
                break;
            }
            completed = flows.join_next(), if !flows.is_empty() => {
                if completed.is_some_and(|result| result.is_err()) {
                    let failure = failure(
                        AccessFlowRelayFailureKind::TaskFailed,
                        Some(name.clone()),
                    );
                    report_failure(&runtime, failure.clone());
                    route_failure = Some(failure);
                    break;
                }
            }
            accepted = listener.listener().accept() => {
                let source = match accepted {
                    Ok(source) => {
                        accept_resource_backoff.reset();
                        source
                    }
                    Err(error) => match accept_error_disposition(
                        &error,
                        &mut accept_resource_backoff,
                    ) {
                        AcceptErrorDisposition::Retry => {
                            tokio::task::yield_now().await;
                            continue;
                        }
                        AcceptErrorDisposition::RetryAfter(delay) => {
                            if !wait_for_accept_retry(delay, &runtime.signals).await {
                                break;
                            }
                            continue;
                        }
                        AcceptErrorDisposition::Fatal(kind) => {
                            let failure = failure(kind, Some(name.clone()));
                            report_failure(&runtime, failure.clone());
                            route_failure = Some(failure);
                            break;
                        }
                    },
                };
                let accepted_at = Instant::now();
                if runtime.signals.admission.is_cancelled()
                    || runtime.signals.external.is_cancelled()
                {
                    if runtime.signals.external.is_cancelled() {
                        request_admission_close(&runtime.signals);
                    }
                    drop(source);
                    let mut observation = event(
                        AccessFlowRelayEventKind::ConnectionRejected,
                        Some(name.clone()),
                        None,
                        Some(ConnectionCloseCategory::Cancelled),
                        0,
                        0,
                        active_count(runtime.max_connections, &runtime.permits),
                    );
                    observation.duration = Some(accepted_at.elapsed());
                    runtime.observer.observe(observation);
                    break;
                }
                let Ok(permit) = Arc::clone(&runtime.permits).try_acquire_owned() else {
                    drop(source);
                    runtime.observer.observe(event(
                        AccessFlowRelayEventKind::ConnectionRejected,
                        Some(name.clone()),
                        None,
                        Some(ConnectionCloseCategory::Saturated),
                        0,
                        0,
                        active_count(runtime.max_connections, &runtime.permits),
                    ));
                    continue;
                };
                runtime.observer.observe(event(
                    AccessFlowRelayEventKind::ConnectionOpened,
                    Some(name.clone()),
                    None,
                    None,
                    0,
                    0,
                    active_count(runtime.max_connections, &runtime.permits),
                ));
                let session = Box::new(FlowSession {
                    source,
                    accepted_at,
                    route: name.clone(),
                    allowed_destination_ports: Arc::clone(&allowed_destination_ports),
                    endpoint: Arc::clone(&endpoint),
                    runtime: Arc::clone(&runtime),
                    permit,
                });
                flows.spawn(session.run());
            }
        }
    }

    // The listener is closed before any flow drain begins.
    listener.close();
    while let Some(result) = flows.join_next().await {
        if result.is_err() && route_failure.is_none() {
            let failure = failure(AccessFlowRelayFailureKind::TaskFailed, Some(name.clone()));
            report_failure(&runtime, failure.clone());
            route_failure = Some(failure);
        }
    }
    route_failure.map_or_else(|| Ok(name), Err)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) enum AcceptErrorDisposition {
    Retry,
    RetryAfter(Duration),
    Fatal(AccessFlowRelayFailureKind),
}

pub(crate) struct AcceptResourceBackoff {
    failures: u8,
}

impl AcceptResourceBackoff {
    pub(crate) const fn new() -> Self {
        Self { failures: 0 }
    }

    fn reset(&mut self) {
        self.failures = 0;
    }

    #[cfg(target_os = "linux")]
    fn next_delay(&mut self) -> Option<Duration> {
        if self.failures >= ACCEPT_RESOURCE_RETRY_LIMIT {
            return None;
        }
        let multiplier = 1_u32 << self.failures;
        self.failures += 1;
        Some(
            ACCEPT_RESOURCE_INITIAL_BACKOFF
                .saturating_mul(multiplier)
                .min(ACCEPT_RESOURCE_MAX_BACKOFF),
        )
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn accept_error_disposition(
    error: &io::Error,
    resource_backoff: &mut AcceptResourceBackoff,
) -> AcceptErrorDisposition {
    let Some(raw_os_error) = error.raw_os_error() else {
        return AcceptErrorDisposition::Fatal(AccessFlowRelayFailureKind::ListenerAccept);
    };
    if [
        rustix::io::Errno::INTR.raw_os_error(),
        rustix::io::Errno::CONNABORTED.raw_os_error(),
        rustix::io::Errno::PROTO.raw_os_error(),
        rustix::io::Errno::NETDOWN.raw_os_error(),
        rustix::io::Errno::NOPROTOOPT.raw_os_error(),
        rustix::io::Errno::HOSTDOWN.raw_os_error(),
        rustix::io::Errno::NONET.raw_os_error(),
        rustix::io::Errno::HOSTUNREACH.raw_os_error(),
        rustix::io::Errno::OPNOTSUPP.raw_os_error(),
        rustix::io::Errno::NETUNREACH.raw_os_error(),
    ]
    .contains(&raw_os_error)
    {
        return AcceptErrorDisposition::Retry;
    }
    if [
        rustix::io::Errno::MFILE.raw_os_error(),
        rustix::io::Errno::NFILE.raw_os_error(),
    ]
    .contains(&raw_os_error)
    {
        return resource_backoff.next_delay().map_or(
            AcceptErrorDisposition::Fatal(AccessFlowRelayFailureKind::ListenerResourceExhausted),
            AcceptErrorDisposition::RetryAfter,
        );
    }
    AcceptErrorDisposition::Fatal(AccessFlowRelayFailureKind::ListenerAccept)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn accept_error_disposition(
    _error: &io::Error,
    _resource_backoff: &mut AcceptResourceBackoff,
) -> AcceptErrorDisposition {
    AcceptErrorDisposition::Fatal(AccessFlowRelayFailureKind::UnsupportedPlatform)
}

async fn wait_for_accept_retry(delay: Duration, signals: &RelaySignals) -> bool {
    tokio::select! {
        biased;
        () = signals.admission.cancelled() => false,
        () = signals.external.cancelled() => {
            request_admission_close(signals);
            false
        }
        () = tokio::time::sleep(delay) => true,
    }
}

fn report_failure<C>(runtime: &RouteRuntime<C>, failure: AccessFlowRelayFailure)
where
    C: AccessFlowConnector,
{
    request_admission_close(&runtime.signals);
    let _ = runtime.failure_tx.try_send(failure);
}

struct FlowSession<C>
where
    C: AccessFlowConnector,
{
    source: TcpStream,
    accepted_at: Instant,
    route: AccessFlowRouteName,
    allowed_destination_ports: Arc<AccessFlowPortPolicy>,
    endpoint: Arc<C::Endpoint>,
    runtime: Arc<RouteRuntime<C>>,
    permit: OwnedSemaphorePermit,
}

impl<C> FlowSession<C>
where
    C: AccessFlowConnector,
{
    async fn run(self: Box<Self>) {
        let Self {
            source,
            accepted_at,
            route,
            allowed_destination_ports,
            endpoint,
            runtime,
            permit,
        } = *self;
        let cancellation = CombinedCancellation {
            external: Arc::clone(&runtime.signals.external),
            force: Arc::clone(&runtime.signals.force),
        };
        let outcome = relay_flow(
            source,
            accepted_at,
            &allowed_destination_ports,
            endpoint.as_ref(),
            runtime.as_ref(),
            &cancellation,
        )
        .await;
        drop(permit);
        let active = active_count(runtime.max_connections, &runtime.permits);
        let (destination, category, to_channel, to_source) = match outcome {
            Ok((destination, to_channel, to_source)) => (
                Some(destination),
                ConnectionCloseCategory::Complete,
                to_channel,
                to_source,
            ),
            Err(failure) => (
                failure.destination,
                failure.category,
                failure.bytes_to_channel,
                failure.bytes_to_source,
            ),
        };
        let mut observation = event(
            AccessFlowRelayEventKind::ConnectionClosed,
            Some(route),
            destination,
            Some(category),
            to_channel,
            to_source,
            active,
        );
        observation.duration = Some(accepted_at.elapsed());
        runtime.observer.observe(observation);
    }
}

async fn relay_flow<C>(
    source: TcpStream,
    accepted_at: Instant,
    allowed_destination_ports: &AccessFlowPortPolicy,
    endpoint: &C::Endpoint,
    runtime: &RouteRuntime<C>,
    cancellation: &dyn AccessCancellation,
) -> Result<(AccessFlowDestination, u64, u64), FlowFailure>
where
    C: AccessFlowConnector,
{
    let raw_destination = runtime
        .original_destination
        .acquire(&source)
        .map_err(|_| FlowFailure::new(None, ConnectionCloseCategory::OriginalDestination))?;
    let destination = AccessFlowDestination::new(*raw_destination.ip(), raw_destination.port())
        .map_err(|_| FlowFailure::new(None, ConnectionCloseCategory::OriginalDestination))?;
    let accepted_endpoint = source.local_addr().map_err(|_| {
        FlowFailure::new(
            Some(destination),
            ConnectionCloseCategory::OriginalDestination,
        )
    })?;
    if accepted_endpoint == std::net::SocketAddr::V4(raw_destination)
        || runtime.source_endpoints.contains(&Some(raw_destination))
    {
        return Err(FlowFailure::new(
            Some(destination),
            ConnectionCloseCategory::OriginalDestination,
        ));
    }
    if !allowed_destination_ports.allows(destination.port()) {
        return Err(FlowFailure::new(
            Some(destination),
            ConnectionCloseCategory::DestinationPort,
        ));
    }
    let deadline = accepted_at
        .checked_add(runtime.setup_timeout)
        .ok_or_else(|| {
            FlowFailure::new(Some(destination), ConnectionCloseCategory::SetupDeadline)
        })?;
    let connect = runtime.connector.connect(
        endpoint,
        AccessFlowConnectContext::new(deadline, cancellation),
    );
    let channel = race_setup(connect, deadline, cancellation)
        .await
        .map_err(|failure| FlowFailure::new(Some(destination), setup_close_category(failure)))?
        .map_err(|failure| FlowFailure::new(Some(destination), channel_close_category(failure)))?;
    let mut channel = CountingIo::new(channel);
    publish_preface(
        &mut channel,
        destination,
        runtime.presentation.as_ref(),
        runtime.execution_context.as_ref(),
        deadline,
        cancellation,
    )
    .await
    .map_err(|category| FlowFailure::new(Some(destination), category))?;

    // Preface bytes are protocol setup, not application bytes.
    channel.reset_written();
    let mut source = CountingIo::new(source);
    let buffers = runtime
        .copy_buffer_allocator
        .allocate(runtime.copy_buffer_bytes)
        .map_err(|_| {
            FlowFailure::new(
                Some(destination),
                ConnectionCloseCategory::ResourceExhausted,
            )
        })?;
    let copy_result = {
        let copy = copy_bidirectional_bounded(&mut source, &mut channel, buffers);
        tokio::pin!(copy);
        tokio::select! {
            biased;
            () = cancellation.cancelled() => Err(ConnectionCloseCategory::Cancelled),
            result = &mut copy => result
                .map(|_| ())
                .map_err(|error| copy_close_category(&error)),
        }
    };
    let bytes_to_channel = channel.written();
    let bytes_to_source = source.written();
    match copy_result {
        Ok(()) => Ok((destination, bytes_to_channel, bytes_to_source)),
        Err(category) => Err(FlowFailure {
            destination: Some(destination),
            category,
            bytes_to_channel,
            bytes_to_source,
        }),
    }
}

async fn publish_preface<W>(
    channel: &mut W,
    destination: AccessFlowDestination,
    presentation: &IdentityPresentation,
    execution_context: Option<&ExecutionContext>,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<(), ConnectionCloseCategory>
where
    W: AsyncWrite + Unpin + Send,
{
    race_setup(
        write_access_flow_preface(channel, destination, presentation, execution_context),
        deadline,
        cancellation,
    )
    .await
    .map_err(setup_close_category)?
    .map_err(|_| ConnectionCloseCategory::Preface)?;
    race_setup(channel.flush(), deadline, cancellation)
        .await
        .map_err(setup_close_category)?
        .map_err(|_| ConnectionCloseCategory::Preface)
}

const fn setup_close_category(failure: SetupFailure) -> ConnectionCloseCategory {
    match failure {
        SetupFailure::Deadline => ConnectionCloseCategory::SetupDeadline,
        SetupFailure::Cancelled => ConnectionCloseCategory::Cancelled,
    }
}

pub(crate) const fn channel_close_category(
    failure: AccessFlowChannelFailure,
) -> ConnectionCloseCategory {
    match failure {
        AccessFlowChannelFailure::DnsUnavailable => ConnectionCloseCategory::Dns,
        AccessFlowChannelFailure::TcpUnavailable => ConnectionCloseCategory::TcpConnect,
        AccessFlowChannelFailure::TlsHandshake => ConnectionCloseCategory::TlsHandshake,
        AccessFlowChannelFailure::TlsAuthentication => ConnectionCloseCategory::Authentication,
        AccessFlowChannelFailure::AlpnMismatch => ConnectionCloseCategory::Alpn,
        AccessFlowChannelFailure::DeadlineExceeded => ConnectionCloseCategory::SetupDeadline,
        AccessFlowChannelFailure::Cancelled => ConnectionCloseCategory::Cancelled,
        AccessFlowChannelFailure::Unavailable
        | AccessFlowChannelFailure::UnsupportedPlatform
        | AccessFlowChannelFailure::ResourceExhausted
        | AccessFlowChannelFailure::InvalidEndpoint => ConnectionCloseCategory::Channel,
    }
}

pub(crate) fn copy_close_category(error: &io::Error) -> ConnectionCloseCategory {
    if error
        .get_ref()
        .and_then(|source| source.downcast_ref::<AccessFlowStreamFailure>())
        == Some(&AccessFlowStreamFailure::Truncation)
    {
        ConnectionCloseCategory::Truncation
    } else {
        ConnectionCloseCategory::Copy
    }
}

pub(crate) struct CopyBuffers {
    source_to_channel: BoundedCopyBuffer,
    channel_to_source: BoundedCopyBuffer,
}

impl CopyBuffers {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn allocate(bytes_per_direction: usize) -> Result<Self, TryReserveError> {
        Ok(Self {
            source_to_channel: BoundedCopyBuffer::allocate(bytes_per_direction)?,
            channel_to_source: BoundedCopyBuffer::allocate(bytes_per_direction)?,
        })
    }
}

struct BoundedCopyBuffer {
    bytes: Vec<u8>,
    position: usize,
    filled: usize,
    read_done: bool,
    needs_flush: bool,
    copied: u64,
}

impl BoundedCopyBuffer {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn allocate(bytes: usize) -> Result<Self, TryReserveError> {
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(bytes)?;
        buffer.resize(bytes, 0);
        Ok(Self {
            bytes: buffer,
            position: 0,
            filled: 0,
            read_done: false,
            needs_flush: false,
            copied: 0,
        })
    }

    fn poll_copy<R, W>(
        &mut self,
        context: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
    ) -> Poll<io::Result<u64>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
    {
        if self.position == self.filled && !self.read_done {
            self.position = 0;
            self.filled = 0;
            let mut read_buffer = ReadBuf::new(&mut self.bytes);
            match reader.as_mut().poll_read(context, &mut read_buffer) {
                Poll::Ready(Ok(())) => {
                    self.filled = read_buffer.filled().len();
                    self.read_done = self.filled == 0;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {
                    if self.needs_flush {
                        match writer.as_mut().poll_flush(context) {
                            Poll::Ready(result) => result?,
                            Poll::Pending => return Poll::Pending,
                        }
                        self.needs_flush = false;
                    }
                    return Poll::Pending;
                }
            }
        }

        let mut write_operations = 0;
        while self.position < self.filled {
            let written = match writer
                .as_mut()
                .poll_write(context, &self.bytes[self.position..self.filled])
            {
                Poll::Ready(result) => result?,
                Poll::Pending => return Poll::Pending,
            };
            if written == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "relay stream write returned zero",
                )));
            }
            self.position += written;
            self.copied = self.copied.saturating_add(written as u64);
            self.needs_flush = true;
            write_operations += 1;
            if write_operations == MAX_COPY_WRITES_PER_POLL && self.position < self.filled {
                context.waker().wake_by_ref();
                return Poll::Pending;
            }
        }

        if self.read_done {
            match writer.as_mut().poll_flush(context) {
                Poll::Ready(result) => result?,
                Poll::Pending => return Poll::Pending,
            }
            self.needs_flush = false;
            return Poll::Ready(Ok(self.copied));
        }

        // Bound work per poll even when both endpoints remain immediately
        // ready. The paired direction is polled before this wake is observed
        // by the executor.
        context.waker().wake_by_ref();
        Poll::Pending
    }
}

enum DirectionalTransfer {
    Copying(BoundedCopyBuffer),
    ShuttingDown(u64),
    Done(u64),
}

impl DirectionalTransfer {
    fn poll<R, W>(
        &mut self,
        context: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
    ) -> Poll<io::Result<u64>>
    where
        R: AsyncRead + Unpin + ?Sized,
        W: AsyncWrite + Unpin + ?Sized,
    {
        loop {
            match self {
                Self::Copying(buffer) => {
                    let copied = match buffer.poll_copy(
                        context,
                        Pin::new(&mut *reader),
                        Pin::new(&mut *writer),
                    ) {
                        Poll::Ready(result) => result?,
                        Poll::Pending => return Poll::Pending,
                    };
                    *self = Self::ShuttingDown(copied);
                }
                Self::ShuttingDown(copied) => {
                    match Pin::new(&mut *writer).poll_shutdown(context) {
                        Poll::Ready(result) => result?,
                        Poll::Pending => return Poll::Pending,
                    }
                    *self = Self::Done(*copied);
                }
                Self::Done(copied) => return Poll::Ready(Ok(*copied)),
            }
        }
    }
}

pub(crate) async fn copy_bidirectional_bounded<A, B>(
    source: &mut A,
    channel: &mut B,
    buffers: CopyBuffers,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut source_to_channel = DirectionalTransfer::Copying(buffers.source_to_channel);
    let mut channel_to_source = DirectionalTransfer::Copying(buffers.channel_to_source);
    poll_fn(|context| {
        let to_channel = source_to_channel.poll(context, source, channel)?;
        let to_source = channel_to_source.poll(context, channel, source)?;
        match (to_channel, to_source) {
            (Poll::Ready(to_channel), Poll::Ready(to_source)) => {
                Poll::Ready(Ok((to_channel, to_source)))
            }
            _ => Poll::Pending,
        }
    })
    .await
}

struct CountingIo<T> {
    inner: T,
    written: u64,
}

impl<T> CountingIo<T> {
    const fn new(inner: T) -> Self {
        Self { inner, written: 0 }
    }

    const fn written(&self) -> u64 {
        self.written
    }

    fn reset_written(&mut self) {
        self.written = 0;
    }
}

impl<T> AsyncRead for CountingIo<T>
where
    T: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<T> AsyncWrite for CountingIo<T>
where
    T: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(context, buffer) {
            Poll::Ready(Ok(written)) => {
                self.written = self.written.saturating_add(written as u64);
                Poll::Ready(Ok(written))
            }
            result => result,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

struct FlowFailure {
    destination: Option<AccessFlowDestination>,
    category: ConnectionCloseCategory,
    bytes_to_channel: u64,
    bytes_to_source: u64,
}

impl FlowFailure {
    const fn new(
        destination: Option<AccessFlowDestination>,
        category: ConnectionCloseCategory,
    ) -> Self {
        Self {
            destination,
            category,
            bytes_to_channel: 0,
            bytes_to_source: 0,
        }
    }
}

#[derive(Clone, Copy)]
enum SetupFailure {
    Deadline,
    Cancelled,
}

async fn race_setup<T, E>(
    operation: impl Future<Output = Result<T, E>>,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<Result<T, E>, SetupFailure> {
    if cancellation.is_cancelled() {
        return Err(SetupFailure::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(SetupFailure::Deadline);
    }
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(SetupFailure::Cancelled),
        () = tokio::time::sleep_until(TokioInstant::from_std(deadline)) => {
            Err(SetupFailure::Deadline)
        }
        result = operation => Ok(result),
    }
}

struct RelaySignals {
    activation: ActivationGate,
    start: StickyCancellation,
    admission: StickyCancellation,
    force: Arc<StickyCancellation>,
    external: Arc<dyn AccessCancellation>,
    admission_event_published: AtomicBool,
    failure_published: AtomicBool,
}

impl RelaySignals {
    fn new(external: Arc<dyn AccessCancellation>) -> Self {
        Self {
            activation: ActivationGate::new(),
            start: StickyCancellation::default(),
            admission: StickyCancellation::default(),
            force: Arc::new(StickyCancellation::default()),
            external,
            admission_event_published: AtomicBool::new(false),
            failure_published: AtomicBool::new(false),
        }
    }
}

struct ActivationGate(AtomicU8);

impl ActivationGate {
    const PREPARING: u8 = 0;
    const READY: u8 = 1;
    const CANCELLED: u8 = 2;

    const fn new() -> Self {
        Self(AtomicU8::new(Self::PREPARING))
    }

    fn cancel(&self) -> bool {
        self.0
            .compare_exchange(
                Self::PREPARING,
                Self::CANCELLED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    fn mark_ready(&self) -> bool {
        self.0
            .compare_exchange(
                Self::PREPARING,
                Self::READY,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
}

struct CountLatch {
    remaining: AtomicUsize,
    notify: Notify,
}

impl CountLatch {
    const fn new(count: usize) -> Self {
        Self {
            remaining: AtomicUsize::new(count),
            notify: Notify::const_new(),
        }
    }

    fn arrive(&self) {
        let previous = self.remaining.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous != 0);
        if previous == 1 {
            self.notify.notify_waiters();
        }
    }

    async fn completed(&self) {
        loop {
            let notified = self.notify.notified();
            if self.remaining.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

struct TrackedListener {
    listener: Option<Box<dyn RelayListener>>,
    listeners: Arc<CountLatch>,
}

impl TrackedListener {
    fn new(listener: Box<dyn RelayListener>, listeners: Arc<CountLatch>) -> Self {
        Self {
            listener: Some(listener),
            listeners,
        }
    }

    fn listener(&self) -> &dyn RelayListener {
        self.listener
            .as_ref()
            .expect("tracked listener is present until close")
            .as_ref()
    }

    fn close(&mut self) {
        if let Some(listener) = self.listener.take() {
            drop(listener);
            self.listeners.arrive();
        }
    }
}

impl Drop for TrackedListener {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Default)]
struct StickyCancellation {
    cancelled: AtomicBool,
    notify: Notify,
}

impl StickyCancellation {
    fn cancel(&self) -> bool {
        if self.cancelled.swap(true, Ordering::AcqRel) {
            false
        } else {
            self.notify.notify_waiters();
            true
        }
    }
}

impl AccessCancellation for StickyCancellation {
    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
        Box::pin(async move {
            loop {
                let notified = self.notify.notified();
                if self.is_cancelled() {
                    return;
                }
                notified.await;
            }
        })
    }
}

struct CombinedCancellation {
    external: Arc<dyn AccessCancellation>,
    force: Arc<StickyCancellation>,
}

impl AccessCancellation for CombinedCancellation {
    fn is_cancelled(&self) -> bool {
        self.external.is_cancelled() || self.force.is_cancelled()
    }

    fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
        Box::pin(async move {
            tokio::select! {
                biased;
                () = self.external.cancelled() => {}
                () = self.force.cancelled() => {}
            }
        })
    }
}

fn request_admission_close(signals: &RelaySignals) {
    signals.admission.cancel();
}

#[allow(clippy::too_many_lines)]
fn project_resources<C>(
    plan: &AccessFlowRelayPlan<C::Endpoint>,
    connector: &C,
) -> Result<AccessFlowRelayResourceProjection, AccessFlowRelayPlanError>
where
    C: AccessFlowConnector,
{
    let routes = u64::try_from(plan.routes().len())
        .map_err(|_| AccessFlowRelayPlanError::ResourceOverflow)?;
    let connections = u64::try_from(plan.max_connections().get())
        .map_err(|_| AccessFlowRelayPlanError::ResourceOverflow)?;
    let buffer_bytes = u64::try_from(plan.copy_buffer_bytes_per_direction().get())
        .map_err(|_| AccessFlowRelayPlanError::ResourceOverflow)?;
    let mut connector_max = AccessFlowChannelResourceCost::new(0, 0, 0, 0, 0)
        .map_err(|_| AccessFlowRelayPlanError::ConnectorProjection)?;
    let mut retained_plan_bytes = routes
        .checked_mul(
            u64::try_from(size_of::<AccessFlowRoute<C::Endpoint>>())
                .map_err(|_| AccessFlowRelayPlanError::ResourceOverflow)?,
        )
        .ok_or(AccessFlowRelayPlanError::ResourceOverflow)?;
    retained_plan_bytes = retained_plan_bytes
        .checked_add(
            u64::try_from(
                plan.execution_context()
                    .map_or(0, |context| context.as_str().len()),
            )
            .map_err(|_| AccessFlowRelayPlanError::ResourceOverflow)?,
        )
        .ok_or(AccessFlowRelayPlanError::ResourceOverflow)?;
    for route in plan.routes() {
        let cost = connector
            .resource_projection(route.endpoint())
            .map_err(|_| AccessFlowRelayPlanError::ConnectorProjection)?;
        retained_plan_bytes = retained_plan_bytes
            .checked_add(
                u64::try_from(route.name().as_str().len())
                    .map_err(|_| AccessFlowRelayPlanError::ResourceOverflow)?,
            )
            .and_then(|value| {
                value.checked_add(
                    u64::try_from(
                        route
                            .allowed_destination_ports()
                            .ports()
                            .map_or(0, <[_]>::len),
                    )
                    .ok()?
                    .checked_mul(u64::try_from(size_of::<NonZeroU16>()).ok()?)?,
                )
            })
            .and_then(|value| value.checked_add(cost.retained_endpoint_bytes))
            .ok_or(AccessFlowRelayPlanError::ResourceOverflow)?;
        connector_max.connecting_descriptors = connector_max
            .connecting_descriptors
            .max(cost.connecting_descriptors);
        connector_max.active_descriptors = connector_max
            .active_descriptors
            .max(cost.active_descriptors);
        connector_max.connecting_bytes = connector_max.connecting_bytes.max(cost.connecting_bytes);
        connector_max.active_bytes = connector_max.active_bytes.max(cost.active_bytes);
    }
    let listener_descriptors = routes;
    let accept_transient_descriptors = routes;
    let source_stream_descriptors = connections;
    let connector_descriptors = connections
        .checked_mul(
            connector_max
                .connecting_descriptors
                .max(connector_max.active_descriptors),
        )
        .ok_or(AccessFlowRelayPlanError::ResourceOverflow)?;
    let total_descriptors = listener_descriptors
        .checked_add(accept_transient_descriptors)
        .and_then(|value| value.checked_add(source_stream_descriptors))
        .and_then(|value| value.checked_add(connector_descriptors))
        .ok_or(AccessFlowRelayPlanError::ResourceOverflow)?;
    let setup_bytes = connections
        .checked_mul(
            u64::try_from(MAX_ACCESS_FLOW_PREFACE_LEN)
                .map_err(|_| AccessFlowRelayPlanError::ResourceOverflow)?
                .checked_add(connector_max.connecting_bytes)
                .ok_or(AccessFlowRelayPlanError::ResourceOverflow)?,
        )
        .ok_or(AccessFlowRelayPlanError::ResourceOverflow)?;
    let copy_buffer_bytes = connections
        .checked_mul(2)
        .and_then(|value| value.checked_mul(buffer_bytes))
        .ok_or(AccessFlowRelayPlanError::ResourceOverflow)?;
    let connector_active_bytes = connections
        .checked_mul(connector_max.active_bytes)
        .ok_or(AccessFlowRelayPlanError::ResourceOverflow)?;
    let route_task_bytes = routes
        .checked_mul(ROUTE_TASK_ALLOCATION_RESERVE_BYTES)
        .ok_or(AccessFlowRelayPlanError::ResourceOverflow)?;
    let engine_state_bytes = ENGINE_CONTROL_ALLOCATION_RESERVE_BYTES
        .checked_add(
            u64::try_from(size_of::<AccessFlowRelay<C>>())
                .map_err(|_| AccessFlowRelayPlanError::ResourceOverflow)?,
        )
        .and_then(|value| {
            value.checked_add(u64::try_from(size_of::<PreparedAccessFlowRelay<C>>()).ok()?)
        })
        .and_then(|value| {
            value.checked_add(u64::try_from(size_of::<RunningAccessFlowRelay>()).ok()?)
        })
        .and_then(|value| value.checked_add(u64::try_from(size_of::<RelaySignals>()).ok()?))
        .and_then(|value| value.checked_add(u64::try_from(size_of::<Semaphore>()).ok()?))
        .and_then(|value| value.checked_add(u64::try_from(size_of::<RouteRuntime<C>>()).ok()?))
        .and_then(|value| {
            value.checked_add(
                u64::try_from(size_of::<AccessFlowRelayFailure>())
                    .ok()?
                    .checked_mul(u64::try_from(MAX_ROUTES).ok()?)?,
            )
        })
        .ok_or(AccessFlowRelayPlanError::ResourceOverflow)?;
    let presentation_bytes = u64::try_from(plan.presentation().retained_secret_bytes())
        .map_err(|_| AccessFlowRelayPlanError::ResourceOverflow)?;
    let flow_session_size = u64::try_from(size_of::<FlowSession<C>>())
        .map_err(|_| AccessFlowRelayPlanError::ResourceOverflow)?;
    let flow_task_session_bytes = connections
        .checked_mul(
            flow_session_size
                .checked_add(FLOW_TASK_ALLOCATION_RESERVE_BYTES)
                .ok_or(AccessFlowRelayPlanError::ResourceOverflow)?,
        )
        .ok_or(AccessFlowRelayPlanError::ResourceOverflow)?;
    let dynamic_connection_peak = setup_bytes
        .max(copy_buffer_bytes)
        .checked_add(connector_active_bytes)
        .ok_or(AccessFlowRelayPlanError::ResourceOverflow)?;
    let total_memory_bytes = dynamic_connection_peak
        .checked_add(engine_state_bytes)
        .and_then(|value| value.checked_add(route_task_bytes))
        .and_then(|value| value.checked_add(retained_plan_bytes))
        .and_then(|value| value.checked_add(presentation_bytes))
        .and_then(|value| value.checked_add(flow_task_session_bytes))
        .ok_or(AccessFlowRelayPlanError::ResourceOverflow)?;
    Ok(AccessFlowRelayResourceProjection {
        listener_descriptors,
        accept_transient_descriptors,
        source_stream_descriptors,
        connector_descriptors,
        total_descriptors,
        flow_tasks: connections,
        engine_state_bytes,
        route_task_bytes,
        retained_plan_bytes,
        presentation_bytes,
        flow_task_session_bytes,
        setup_bytes,
        copy_buffer_bytes,
        connector_active_bytes,
        total_memory_bytes,
    })
}

fn record_task_result(
    result: Result<Result<AccessFlowRouteName, AccessFlowRelayFailure>, JoinError>,
    first_failure: &mut Option<AccessFlowRelayFailure>,
) {
    let failure = match result {
        Ok(Ok(_)) => None,
        Ok(Err(failure)) => Some(failure),
        Err(_) => Some(failure(AccessFlowRelayFailureKind::TaskFailed, None)),
    };
    if first_failure.is_none() {
        *first_failure = failure;
    }
}

fn active_count(max_connections: usize, permits: &Semaphore) -> usize {
    max_connections.saturating_sub(permits.available_permits())
}

fn failure(
    kind: AccessFlowRelayFailureKind,
    route: Option<AccessFlowRouteName>,
) -> AccessFlowRelayFailure {
    AccessFlowRelayFailure { kind, route }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const fn preparation_allocation_failure() -> AccessFlowRelayFailure {
    AccessFlowRelayFailure {
        kind: AccessFlowRelayFailureKind::PreparationResourceExhausted,
        route: None,
    }
}

fn event(
    kind: AccessFlowRelayEventKind,
    route: Option<AccessFlowRouteName>,
    destination: Option<AccessFlowDestination>,
    close_category: Option<ConnectionCloseCategory>,
    bytes_to_channel: u64,
    bytes_to_source: u64,
    active_flows: usize,
) -> AccessFlowRelayEvent {
    AccessFlowRelayEvent {
        kind,
        route,
        destination,
        close_category,
        duration: None,
        bytes_to_channel,
        bytes_to_source,
        active_flows,
    }
}
