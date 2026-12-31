#[cfg(target_os = "linux")]
use std::collections::{TryReserveError, VecDeque};
use std::future::pending;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::num::{NonZeroU16, NonZeroUsize};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::time::Instant;

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
#[cfg(target_os = "linux")]
use access_execution_context::ExecutionContext;
use access_flow::{
    ACCESS_FLOW_BASE_HEADER_LEN, ACCESS_FLOW_V2_HEADER_LEN, MAX_ACCESS_FLOW_PREFACE_LEN,
};
use access_identity::IdentityPresentation;
#[cfg(target_os = "linux")]
use access_identity::SensitiveBearer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
#[cfg(target_os = "linux")]
use tokio::net::TcpStream;
use tokio::sync::Notify;

#[cfg(target_os = "linux")]
use crate::engine::RelayListener;
use crate::engine::{
    AcceptErrorDisposition, AcceptResourceBackoff, CopyBuffers, MAX_COPY_WRITES_PER_POLL,
    accept_error_disposition, channel_close_category, copy_bidirectional_bounded,
    copy_close_category, preparation_allocation_failure,
};
#[cfg(target_os = "linux")]
use crate::engine::{RelayCopyBufferAllocator, RelayOriginalDestination};
use crate::model::{
    MAX_CONNECTIONS, MAX_COPY_BUFFER_BYTES_PER_DIRECTION, MAX_DESTINATION_PORTS_PER_ROUTE,
    MAX_ROUTES, MAX_SETUP_TIMEOUT,
};
#[cfg(target_os = "linux")]
use crate::original_destination::OriginalDestinationFailure;
use crate::{
    AccessFlowChannelFailure, AccessFlowChannelResourceCost, AccessFlowConnectContext,
    AccessFlowConnector, AccessFlowRelay, AccessFlowRelayEvent, AccessFlowRelayFailureKind,
    AccessFlowRelayObserver, AccessFlowRelayPlan, AccessFlowRelayPlanError,
    AccessFlowRelayResourceBudget, AccessFlowRoute, AccessFlowRouteName, AccessFlowStreamFailure,
    ConnectionCloseCategory,
};
#[cfg(target_os = "linux")]
use crate::{AccessFlowRelayEventKind, original_destination};

#[cfg(target_os = "linux")]
const TEST_BEARER: &[u8] = b"relay-secret-abcdefghijklmnopqrstuvwxyz";

#[derive(Clone, Copy)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum ConnectorBehavior {
    Echo,
    Hold,
    Pending,
    BlockPreface,
    BlockPrefaceFlush,
    ControlledThenBlockPrefaceFlush,
    ChannelHalfClose,
    Panic,
}

#[derive(Clone)]
struct MemoryEndpoint {
    behavior: ConnectorBehavior,
    state: Arc<EndpointState>,
    cost: AccessFlowChannelResourceCost,
}

#[derive(Default)]
struct EndpointState {
    calls: AtomicUsize,
    connect_release: Notify,
    preface: Mutex<Vec<u8>>,
    preface_ready: Notify,
    flush_attempts: AtomicUsize,
    successful_flushes: AtomicUsize,
    application: Mutex<Vec<u8>>,
    application_ready: Notify,
}

impl MemoryEndpoint {
    fn new(behavior: ConnectorBehavior) -> Self {
        Self {
            behavior,
            state: Arc::new(EndpointState::default()),
            cost: AccessFlowChannelResourceCost::new(0, 1, 1, 0, 0).unwrap(),
        }
    }

    fn with_cost(cost: AccessFlowChannelResourceCost) -> Self {
        Self {
            behavior: ConnectorBehavior::Echo,
            state: Arc::new(EndpointState::default()),
            cost,
        }
    }

    #[cfg(target_os = "linux")]
    fn calls(&self) -> usize {
        self.state.calls.load(Ordering::Acquire)
    }

    #[cfg(target_os = "linux")]
    async fn wait_for_preface(&self) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let notified = self.state.preface_ready.notified();
                let preface = self.state.preface.lock().unwrap().clone();
                if !preface.is_empty() {
                    return preface;
                }
                notified.await;
            }
        })
        .await
        .expect("relay did not publish a preface")
    }

    #[cfg(target_os = "linux")]
    fn release_connect(&self) {
        self.state.connect_release.notify_one();
    }

    #[cfg(target_os = "linux")]
    async fn wait_for_application(&self) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let notified = self.state.application_ready.notified();
                let application = self.state.application.lock().unwrap().clone();
                if !application.is_empty() {
                    return application;
                }
                notified.await;
            }
        })
        .await
        .expect("channel did not receive application bytes")
    }
}

struct MemoryStream {
    inner: DuplexStream,
    state: Arc<EndpointState>,
    behavior: ConnectorBehavior,
}

impl AsyncRead for MemoryStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl AsyncWrite for MemoryStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.state.flush_attempts.fetch_add(1, Ordering::AcqRel);
        if matches!(
            self.behavior,
            ConnectorBehavior::BlockPrefaceFlush
                | ConnectorBehavior::ControlledThenBlockPrefaceFlush
        ) {
            return Poll::Pending;
        }
        let result = Pin::new(&mut self.inner).poll_flush(context);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.state.successful_flushes.fetch_add(1, Ordering::AcqRel);
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[derive(Clone, Copy)]
struct MemoryConnector;

async fn read_memory_preface(server: &mut tokio::io::DuplexStream) -> Option<Vec<u8>> {
    let mut header = [0_u8; ACCESS_FLOW_V2_HEADER_LEN];
    server
        .read_exact(&mut header[..ACCESS_FLOW_BASE_HEADER_LEN])
        .await
        .ok()?;
    let header_len = if header[4] == 2 {
        server
            .read_exact(&mut header[ACCESS_FLOW_BASE_HEADER_LEN..])
            .await
            .ok()?;
        ACCESS_FLOW_V2_HEADER_LEN
    } else {
        ACCESS_FLOW_BASE_HEADER_LEN
    };
    let payload_len = usize::from(u16::from_be_bytes([header[14], header[15]]));
    let context_len = if header_len == ACCESS_FLOW_V2_HEADER_LEN {
        usize::from(header[16])
    } else {
        0
    };
    let mut preface = header[..header_len].to_vec();
    if payload_len + context_len != 0 {
        let start = preface.len();
        preface.resize(start + payload_len + context_len, 0);
        server.read_exact(&mut preface[start..]).await.ok()?;
    }
    Some(preface)
}

impl AccessFlowConnector for MemoryConnector {
    type Endpoint = MemoryEndpoint;
    type Stream = MemoryStream;

    fn connect<'a>(
        &'a self,
        endpoint: &'a Self::Endpoint,
        _context: AccessFlowConnectContext<'a>,
    ) -> BoxAccessFuture<'a, Result<Self::Stream, AccessFlowChannelFailure>> {
        Box::pin(async move {
            endpoint.state.calls.fetch_add(1, Ordering::AcqRel);
            match endpoint.behavior {
                ConnectorBehavior::Pending => pending().await,
                ConnectorBehavior::Panic => panic!("intentional connector panic"),
                ConnectorBehavior::Echo
                | ConnectorBehavior::Hold
                | ConnectorBehavior::BlockPreface
                | ConnectorBehavior::BlockPrefaceFlush
                | ConnectorBehavior::ControlledThenBlockPrefaceFlush
                | ConnectorBehavior::ChannelHalfClose => {
                    if matches!(
                        endpoint.behavior,
                        ConnectorBehavior::ControlledThenBlockPrefaceFlush
                    ) {
                        endpoint.state.connect_release.notified().await;
                    }
                    let capacity = if matches!(endpoint.behavior, ConnectorBehavior::BlockPreface) {
                        1
                    } else {
                        64
                    };
                    let (client, mut server) = tokio::io::duplex(capacity);
                    let state = Arc::clone(&endpoint.state);
                    let behavior = endpoint.behavior;
                    tokio::spawn(async move {
                        if matches!(behavior, ConnectorBehavior::BlockPreface) {
                            pending::<()>().await;
                        }

                        let Some(preface) = read_memory_preface(&mut server).await else {
                            return;
                        };
                        *state.preface.lock().unwrap() = preface;
                        state.preface_ready.notify_waiters();

                        match behavior {
                            ConnectorBehavior::Echo => {
                                let mut buffer = [0_u8; 23];
                                loop {
                                    match server.read(&mut buffer).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(count) => {
                                            if server.write_all(&buffer[..count]).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                                let _ = server.shutdown().await;
                            }
                            ConnectorBehavior::Hold => {
                                let mut byte = [0_u8; 1];
                                let _ = server.read(&mut byte).await;
                            }
                            ConnectorBehavior::ChannelHalfClose => {
                                if server.write_all(b"from-channel").await.is_ok()
                                    && server.shutdown().await.is_ok()
                                {
                                    let mut application = Vec::new();
                                    if server.read_to_end(&mut application).await.is_ok() {
                                        *state.application.lock().unwrap() = application;
                                        state.application_ready.notify_waiters();
                                    }
                                }
                            }
                            ConnectorBehavior::Pending
                            | ConnectorBehavior::BlockPreface
                            | ConnectorBehavior::BlockPrefaceFlush
                            | ConnectorBehavior::ControlledThenBlockPrefaceFlush
                            | ConnectorBehavior::Panic => {}
                        }
                    });
                    Ok(MemoryStream {
                        inner: client,
                        state: Arc::clone(&endpoint.state),
                        behavior: endpoint.behavior,
                    })
                }
            }
        })
    }

    fn resource_projection(
        &self,
        endpoint: &Self::Endpoint,
    ) -> Result<AccessFlowChannelResourceCost, AccessFlowChannelFailure> {
        Ok(endpoint.cost)
    }
}

#[derive(Default)]
struct TestObserver {
    events: Mutex<Vec<AccessFlowRelayEvent>>,
    changed: Notify,
}

impl TestObserver {
    fn snapshot(&self) -> Vec<AccessFlowRelayEvent> {
        self.events.lock().unwrap().clone()
    }

    #[cfg(target_os = "linux")]
    async fn wait_for(
        &self,
        predicate: impl Fn(&AccessFlowRelayEvent) -> bool,
    ) -> AccessFlowRelayEvent {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let notified = self.changed.notified();
                if let Some(event) = self
                    .events
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|event| predicate(event))
                    .cloned()
                {
                    return event;
                }
                notified.await;
            }
        })
        .await
        .expect("expected relay observation was not emitted")
    }
}

impl AccessFlowRelayObserver for TestObserver {
    fn observe(&self, event: AccessFlowRelayEvent) {
        self.events.lock().unwrap().push(event);
        self.changed.notify_waiters();
    }
}

#[derive(Default)]
struct TestCancellation {
    cancelled: AtomicBool,
    changed: Notify,
}

impl TestCancellation {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.changed.notify_waiters();
    }
}

impl AccessCancellation for TestCancellation {
    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
        Box::pin(async move {
            loop {
                let notified = self.changed.notified();
                if self.is_cancelled() {
                    return;
                }
                notified.await;
            }
        })
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct ScriptedErrorListener {
    state: Arc<ScriptedErrorListenerState>,
}

#[cfg(target_os = "linux")]
struct ScriptedErrorListenerState {
    errors: Mutex<VecDeque<i32>>,
    calls: AtomicUsize,
}

#[cfg(target_os = "linux")]
impl ScriptedErrorListener {
    fn new(errors: impl IntoIterator<Item = i32>) -> Self {
        Self {
            state: Arc::new(ScriptedErrorListenerState {
                errors: Mutex::new(errors.into_iter().collect()),
                calls: AtomicUsize::new(0),
            }),
        }
    }

    fn calls(&self) -> usize {
        self.state.calls.load(Ordering::Acquire)
    }
}

#[cfg(target_os = "linux")]
impl RelayListener for ScriptedErrorListener {
    fn accept(&self) -> BoxAccessFuture<'_, io::Result<TcpStream>> {
        Box::pin(async move {
            self.state.calls.fetch_add(1, Ordering::AcqRel);
            let error = self.state.errors.lock().unwrap().pop_front();
            match error {
                Some(raw_os_error) => Err(io::Error::from_raw_os_error(raw_os_error)),
                None => pending().await,
            }
        })
    }
}

#[cfg(target_os = "linux")]
struct CancelOnAcceptListener {
    source: Mutex<Option<TcpStream>>,
    cancellation: Arc<TestCancellation>,
}

#[cfg(target_os = "linux")]
impl RelayListener for CancelOnAcceptListener {
    fn accept(&self) -> BoxAccessFuture<'_, io::Result<TcpStream>> {
        Box::pin(async move {
            let source = self
                .source
                .lock()
                .unwrap()
                .take()
                .expect("scripted accepted source is available");
            self.cancellation.cancel();
            Ok(source)
        })
    }
}

/// Test-only NAT observation: preserve destination port but use an external IP.
#[cfg(target_os = "linux")]
struct RedirectedOriginalDestination;

#[cfg(target_os = "linux")]
impl RelayOriginalDestination for RedirectedOriginalDestination {
    fn acquire(&self, source: &TcpStream) -> Result<SocketAddrV4, OriginalDestinationFailure> {
        let port = source.local_addr().unwrap().port();
        Ok(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), port))
    }
}

#[cfg(target_os = "linux")]
trait RedirectedFixture {
    fn redirected(self) -> Self;
}

#[cfg(target_os = "linux")]
impl<C: AccessFlowConnector> RedirectedFixture for crate::PreparedAccessFlowRelay<C> {
    fn redirected(mut self) -> Self {
        self.replace_original_destination_for_test(Arc::new(RedirectedOriginalDestination));
        self
    }
}

#[cfg(target_os = "linux")]
struct FixedOriginalDestination(SocketAddrV4);

#[cfg(target_os = "linux")]
impl RelayOriginalDestination for FixedOriginalDestination {
    fn acquire(&self, _source: &TcpStream) -> Result<SocketAddrV4, OriginalDestinationFailure> {
        Ok(self.0)
    }
}

#[cfg(target_os = "linux")]
struct RecordingCopyBufferAllocator {
    state: Arc<EndpointState>,
    calls: AtomicUsize,
    fail: bool,
}

struct InstrumentedIo {
    read_data: Box<[u8]>,
    read_position: Arc<AtomicUsize>,
    written: Arc<Mutex<Vec<u8>>>,
    writes_blocked: Arc<AtomicBool>,
    write_waker: Arc<Mutex<Option<Waker>>>,
    max_write_size: usize,
    write_calls: Arc<AtomicUsize>,
    cancel_on_first_write: Option<Arc<TestCancellation>>,
}

impl InstrumentedIo {
    fn new(read_data: &[u8], writes_blocked: bool) -> Self {
        Self {
            read_data: read_data.into(),
            read_position: Arc::new(AtomicUsize::new(0)),
            written: Arc::new(Mutex::new(Vec::new())),
            writes_blocked: Arc::new(AtomicBool::new(writes_blocked)),
            write_waker: Arc::new(Mutex::new(None)),
            max_write_size: usize::MAX,
            write_calls: Arc::new(AtomicUsize::new(0)),
            cancel_on_first_write: None,
        }
    }

    fn with_short_writes(
        mut self,
        max_write_size: usize,
        cancellation: Arc<TestCancellation>,
    ) -> Self {
        self.max_write_size = max_write_size;
        self.cancel_on_first_write = Some(cancellation);
        self
    }
}

impl AsyncRead for InstrumentedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = self.read_position.load(Ordering::Acquire);
        let count = buffer
            .remaining()
            .min(self.read_data.len().saturating_sub(start));
        buffer.put_slice(&self.read_data[start..start + count]);
        self.read_position.store(start + count, Ordering::Release);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for InstrumentedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.writes_blocked.load(Ordering::Acquire) {
            *self.write_waker.lock().unwrap() = Some(context.waker().clone());
            return Poll::Pending;
        }
        let written = buffer.len().min(self.max_write_size);
        self.written
            .lock()
            .unwrap()
            .extend_from_slice(&buffer[..written]);
        let call = self.write_calls.fetch_add(1, Ordering::AcqRel);
        if call == 0
            && let Some(cancellation) = &self.cancel_on_first_write
        {
            cancellation.cancel();
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(target_os = "linux")]
impl RelayCopyBufferAllocator for RecordingCopyBufferAllocator {
    fn allocate(&self, bytes_per_direction: usize) -> Result<CopyBuffers, TryReserveError> {
        assert_ne!(
            self.state.successful_flushes.load(Ordering::Acquire),
            0,
            "copy buffers allocated before the preface was flushed"
        );
        self.calls.fetch_add(1, Ordering::AcqRel);
        if self.fail {
            let mut allocation = Vec::<u8>::new();
            return Err(allocation.try_reserve(usize::MAX).unwrap_err());
        }
        CopyBuffers::allocate(bytes_per_direction)
    }
}

fn unused_loopback_address() -> SocketAddrV4 {
    static NEXT_TEST_PORT: AtomicU16 = AtomicU16::new(20_000);
    loop {
        let port = NEXT_TEST_PORT.fetch_add(1, Ordering::Relaxed);
        assert!(
            (20_000..32_000).contains(&port),
            "test listener port range exhausted"
        );
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        if std::net::TcpListener::bind(address).is_ok() {
            return address;
        }
    }
}

fn route(
    name: &str,
    listen: SocketAddrV4,
    endpoint: MemoryEndpoint,
) -> AccessFlowRoute<MemoryEndpoint> {
    AccessFlowRoute::new(
        AccessFlowRouteName::new(name).unwrap(),
        listen,
        access_flow::AccessFlowPortPolicy::only(vec![NonZeroU16::new(listen.port()).unwrap()])
            .unwrap(),
        endpoint,
    )
    .unwrap()
}

fn plan(
    routes: Vec<AccessFlowRoute<MemoryEndpoint>>,
    presentation: IdentityPresentation,
    setup_timeout: Duration,
    max_connections: usize,
    copy_buffer_bytes: usize,
) -> AccessFlowRelayPlan<MemoryEndpoint> {
    AccessFlowRelayPlan::new(
        routes,
        presentation,
        None,
        setup_timeout,
        NonZeroUsize::new(max_connections).unwrap(),
        NonZeroUsize::new(copy_buffer_bytes).unwrap(),
    )
    .unwrap()
}

fn unlimited_budget() -> AccessFlowRelayResourceBudget {
    AccessFlowRelayResourceBudget {
        descriptors: u64::MAX,
        memory_bytes: u64::MAX,
    }
}

fn observer_arc(observer: &Arc<TestObserver>) -> Arc<dyn AccessFlowRelayObserver> {
    Arc::clone(observer) as Arc<dyn AccessFlowRelayObserver>
}

fn cancellation_arc(cancellation: &Arc<TestCancellation>) -> Arc<dyn AccessCancellation> {
    Arc::clone(cancellation) as Arc<dyn AccessCancellation>
}

#[test]
#[allow(clippy::too_many_lines)]
fn model_enforces_names_routes_listeners_ports_and_hard_ceilings() {
    for invalid in ["", "with.dot", "with space", "é", &"a".repeat(65)] {
        assert_eq!(
            AccessFlowRouteName::new(invalid).err(),
            Some(AccessFlowRelayPlanError::InvalidRouteName)
        );
    }

    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let listen = unused_loopback_address();
    assert_eq!(
        AccessFlowRoute::new(
            AccessFlowRouteName::new("bad-listen").unwrap(),
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, listen.port()),
            access_flow::AccessFlowPortPolicy::only(vec![NonZeroU16::new(80).unwrap()]).unwrap(),
            endpoint.clone(),
        )
        .err(),
        Some(AccessFlowRelayPlanError::InvalidSourceListener)
    );
    assert!(access_flow::AccessFlowPortPolicy::only([]).is_err());
    let normalized = access_flow::AccessFlowPortPolicy::only([
        NonZeroU16::new(80).unwrap(),
        NonZeroU16::new(80).unwrap(),
    ])
    .unwrap();
    assert_eq!(normalized.ports().unwrap().len(), 1);
    assert_eq!(
        AccessFlowRoute::new(
            AccessFlowRouteName::new("too-many-ports").unwrap(),
            listen,
            access_flow::AccessFlowPortPolicy::only(
                (1..=MAX_DESTINATION_PORTS_PER_ROUTE + 1)
                    .map(|port| NonZeroU16::new(u16::try_from(port).unwrap()).unwrap())
                    .collect::<Vec<_>>()
            )
            .unwrap(),
            endpoint.clone(),
        )
        .err(),
        Some(AccessFlowRelayPlanError::InvalidDestinationPorts)
    );

    assert_eq!(
        AccessFlowRelayPlan::new(
            Vec::<AccessFlowRoute<MemoryEndpoint>>::new(),
            IdentityPresentation::Disabled,
            None,
            Duration::from_secs(1),
            NonZeroUsize::new(1).unwrap(),
            NonZeroUsize::new(1).unwrap(),
        )
        .err(),
        Some(AccessFlowRelayPlanError::InvalidRouteCount)
    );
    let too_many_routes = (0..=MAX_ROUTES)
        .map(|index| {
            route(
                &format!("route-{index}"),
                unused_loopback_address(),
                endpoint.clone(),
            )
        })
        .collect();
    assert_eq!(
        AccessFlowRelayPlan::new(
            too_many_routes,
            IdentityPresentation::Disabled,
            None,
            Duration::from_secs(1),
            NonZeroUsize::new(1).unwrap(),
            NonZeroUsize::new(1).unwrap(),
        )
        .err(),
        Some(AccessFlowRelayPlanError::InvalidRouteCount)
    );

    for timeout in [Duration::ZERO, MAX_SETUP_TIMEOUT + Duration::from_nanos(1)] {
        assert_eq!(
            AccessFlowRelayPlan::new(
                vec![route("timeout", listen, endpoint.clone())],
                IdentityPresentation::Disabled,
                None,
                timeout,
                NonZeroUsize::new(1).unwrap(),
                NonZeroUsize::new(1).unwrap(),
            )
            .err(),
            Some(AccessFlowRelayPlanError::InvalidSetupTimeout)
        );
    }
    assert_eq!(
        AccessFlowRelayPlan::new(
            vec![route("connections", listen, endpoint.clone())],
            IdentityPresentation::Disabled,
            None,
            Duration::from_secs(1),
            NonZeroUsize::new(MAX_CONNECTIONS + 1).unwrap(),
            NonZeroUsize::new(1).unwrap(),
        )
        .err(),
        Some(AccessFlowRelayPlanError::InvalidConnectionLimit)
    );
    assert_eq!(
        AccessFlowRelayPlan::new(
            vec![route("buffer", listen, endpoint)],
            IdentityPresentation::Disabled,
            None,
            Duration::from_secs(1),
            NonZeroUsize::new(1).unwrap(),
            NonZeroUsize::new(MAX_COPY_BUFFER_BYTES_PER_DIRECTION + 1).unwrap(),
        )
        .err(),
        Some(AccessFlowRelayPlanError::InvalidCopyBuffer)
    );
}

#[test]
fn model_rejects_duplicate_route_names_and_source_listeners() {
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let first = unused_loopback_address();
    let second = unused_loopback_address();
    let duplicate_name = AccessFlowRelayPlan::new(
        vec![
            route("same", first, endpoint.clone()),
            route("same", second, endpoint.clone()),
        ],
        IdentityPresentation::Disabled,
        None,
        Duration::from_secs(1),
        NonZeroUsize::new(1).unwrap(),
        NonZeroUsize::new(1).unwrap(),
    );
    assert_eq!(
        duplicate_name.err(),
        Some(AccessFlowRelayPlanError::DuplicateRouteName)
    );

    let duplicate_listener = AccessFlowRelayPlan::new(
        vec![
            route("first", first, endpoint.clone()),
            route("second", first, endpoint),
        ],
        IdentityPresentation::Disabled,
        None,
        Duration::from_secs(1),
        NonZeroUsize::new(1).unwrap(),
        NonZeroUsize::new(1).unwrap(),
    );
    assert_eq!(
        duplicate_listener.err(),
        Some(AccessFlowRelayPlanError::DuplicateSourceListener)
    );
}

#[test]
fn resource_projection_matches_frozen_formula_and_budget() {
    let cost = AccessFlowChannelResourceCost::new(13, 1, 1, 7, 11).unwrap();
    let first = MemoryEndpoint::with_cost(cost);
    let second = MemoryEndpoint::with_cost(cost);
    let plan = plan(
        vec![
            route("first", unused_loopback_address(), first),
            route("second", unused_loopback_address(), second),
        ],
        IdentityPresentation::Disabled,
        Duration::from_secs(1),
        3,
        100,
    );
    let observer: Arc<dyn AccessFlowRelayObserver> = Arc::new(TestObserver::default());
    let relay = AccessFlowRelay::new(plan, MemoryConnector, observer, unlimited_budget()).unwrap();
    let projection = relay.resource_projection();

    assert_eq!(projection.listener_descriptors, 2);
    assert_eq!(projection.accept_transient_descriptors, 2);
    assert_eq!(projection.source_stream_descriptors, 3);
    assert_eq!(projection.connector_descriptors, 3);
    assert_eq!(projection.total_descriptors, 10);
    assert_eq!(projection.flow_tasks, 3);
    assert_eq!(
        projection.setup_bytes,
        3 * (MAX_ACCESS_FLOW_PREFACE_LEN as u64 + 7)
    );
    assert_eq!(projection.copy_buffer_bytes, 3 * 2 * 100);
    assert_eq!(projection.connector_active_bytes, 3 * 11);
    assert_eq!(
        projection.total_memory_bytes,
        projection.engine_state_bytes
            + projection.route_task_bytes
            + projection.retained_plan_bytes
            + projection.presentation_bytes
            + projection.flow_task_session_bytes
            + projection.setup_bytes.max(projection.copy_buffer_bytes)
            + projection.connector_active_bytes
    );
}

#[test]
fn resource_projection_uses_the_larger_exclusive_connection_phase() {
    for (connecting_bytes, copy_buffer_bytes, setup_dominates) in [
        (64 * 1024, 1, true),
        (0, MAX_COPY_BUFFER_BYTES_PER_DIRECTION, false),
        (512 * 1024, MAX_COPY_BUFFER_BYTES_PER_DIRECTION, false),
    ] {
        let endpoint = MemoryEndpoint::with_cost(
            AccessFlowChannelResourceCost::new(0, 1, 1, connecting_bytes, 17).unwrap(),
        );
        let relay = AccessFlowRelay::new(
            plan(
                vec![route("phase", unused_loopback_address(), endpoint)],
                IdentityPresentation::Disabled,
                Duration::from_secs(1),
                3,
                copy_buffer_bytes,
            ),
            MemoryConnector,
            Arc::new(TestObserver::default()),
            unlimited_budget(),
        )
        .unwrap();
        let projection = relay.resource_projection();
        assert_eq!(
            projection.setup_bytes > projection.copy_buffer_bytes,
            setup_dominates
        );
        let common = projection.engine_state_bytes
            + projection.route_task_bytes
            + projection.retained_plan_bytes
            + projection.presentation_bytes
            + projection.flow_task_session_bytes;
        assert_eq!(
            projection.total_memory_bytes,
            common
                + projection.connector_active_bytes
                + projection.setup_bytes.max(projection.copy_buffer_bytes)
        );
        let flows = 3_u64;
        let setup_per_flow = u64::try_from(MAX_ACCESS_FLOW_PREFACE_LEN).unwrap() + connecting_bytes;
        let copy_per_flow = 2 * u64::try_from(copy_buffer_bytes).unwrap();
        assert_eq!(projection.setup_bytes, flows * setup_per_flow);
        assert_eq!(projection.copy_buffer_bytes, flows * copy_per_flow);
        for connecting_flows in 0..=flows {
            let mixed_phase_bytes =
                connecting_flows * setup_per_flow + (flows - connecting_flows) * copy_per_flow;
            assert!(mixed_phase_bytes <= projection.setup_bytes.max(projection.copy_buffer_bytes));
        }
    }
}

#[test]
fn resource_budget_uses_phase_peak_and_rejects_true_excess() {
    let listen = unused_loopback_address();
    let ordinary = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let make_plan = || {
        plan(
            vec![route("budget", listen, ordinary.clone())],
            IdentityPresentation::Disabled,
            Duration::from_secs(1),
            1,
            1,
        )
    };
    let observer: Arc<dyn AccessFlowRelayObserver> = Arc::new(TestObserver::default());
    let projection = AccessFlowRelay::new(
        make_plan(),
        MemoryConnector,
        Arc::clone(&observer),
        unlimited_budget(),
    )
    .unwrap()
    .resource_projection();
    assert_eq!(
        AccessFlowRelay::new(
            make_plan(),
            MemoryConnector,
            Arc::clone(&observer),
            AccessFlowRelayResourceBudget {
                descriptors: projection.total_descriptors - 1,
                memory_bytes: projection.total_memory_bytes,
            },
        )
        .err(),
        Some(AccessFlowRelayPlanError::ResourceBudgetExceeded)
    );
    let old_sum_projection = projection
        .total_memory_bytes
        .checked_add(projection.setup_bytes.min(projection.copy_buffer_bytes))
        .unwrap();
    assert!(old_sum_projection > projection.total_memory_bytes);
    assert!(
        AccessFlowRelay::new(
            make_plan(),
            MemoryConnector,
            Arc::clone(&observer),
            AccessFlowRelayResourceBudget {
                descriptors: projection.total_descriptors,
                memory_bytes: projection.total_memory_bytes,
            },
        )
        .is_ok(),
        "the phase-aware peak must fit where the obsolete phase sum did not"
    );
    assert_eq!(
        AccessFlowRelay::new(
            make_plan(),
            MemoryConnector,
            Arc::clone(&observer),
            AccessFlowRelayResourceBudget {
                descriptors: projection.total_descriptors,
                memory_bytes: projection.total_memory_bytes - 1,
            },
        )
        .err(),
        Some(AccessFlowRelayPlanError::ResourceBudgetExceeded),
        "a budget below the phase-aware peak must still fail"
    );
}

#[test]
fn resource_projection_overflow_fails_before_prepare() {
    assert_eq!(
        AccessFlowChannelResourceCost::new(u64::MAX, 0, 0, 1, 0),
        Err(AccessFlowChannelFailure::ResourceExhausted)
    );
    assert_eq!(
        AccessFlowChannelResourceCost::new(0, 0, 0, u64::MAX, 1),
        Err(AccessFlowChannelFailure::ResourceExhausted)
    );
    assert_eq!(
        AccessFlowChannelResourceCost::new(0, 0, 0, u64::MAX - 1, 1),
        Ok(AccessFlowChannelResourceCost {
            retained_endpoint_bytes: 0,
            connecting_descriptors: 0,
            active_descriptors: 0,
            connecting_bytes: u64::MAX - 1,
            active_bytes: 1,
        })
    );
    let overflow = MemoryEndpoint::with_cost(
        AccessFlowChannelResourceCost::new(u64::MAX, 0, 0, 0, 0).unwrap(),
    );
    let overflow_plan = plan(
        vec![route("overflow", unused_loopback_address(), overflow)],
        IdentityPresentation::Disabled,
        Duration::from_secs(1),
        2,
        1,
    );
    let observer: Arc<dyn AccessFlowRelayObserver> = Arc::new(TestObserver::default());
    assert_eq!(
        AccessFlowRelay::new(
            overflow_plan,
            MemoryConnector,
            Arc::clone(&observer),
            unlimited_budget(),
        )
        .err(),
        Some(AccessFlowRelayPlanError::ResourceOverflow)
    );
    let dynamic_overflow = MemoryEndpoint::with_cost(
        AccessFlowChannelResourceCost::new(0, 0, 0, 0, u64::MAX / 2).unwrap(),
    );
    let dynamic_overflow_plan = plan(
        vec![route(
            "dynamic-overflow",
            unused_loopback_address(),
            dynamic_overflow,
        )],
        IdentityPresentation::Disabled,
        Duration::from_secs(1),
        2,
        1,
    );
    assert_eq!(
        AccessFlowRelay::new(
            dynamic_overflow_plan,
            MemoryConnector,
            observer,
            unlimited_budget(),
        )
        .err(),
        Some(AccessFlowRelayPlanError::ResourceOverflow)
    );
}

#[test]
fn connector_and_copy_failures_map_to_fixed_observation_categories() {
    for (failure, expected) in [
        (
            AccessFlowChannelFailure::Unavailable,
            ConnectionCloseCategory::Channel,
        ),
        (
            AccessFlowChannelFailure::DnsUnavailable,
            ConnectionCloseCategory::Dns,
        ),
        (
            AccessFlowChannelFailure::TcpUnavailable,
            ConnectionCloseCategory::TcpConnect,
        ),
        (
            AccessFlowChannelFailure::TlsHandshake,
            ConnectionCloseCategory::TlsHandshake,
        ),
        (
            AccessFlowChannelFailure::TlsAuthentication,
            ConnectionCloseCategory::Authentication,
        ),
        (
            AccessFlowChannelFailure::AlpnMismatch,
            ConnectionCloseCategory::Alpn,
        ),
        (
            AccessFlowChannelFailure::DeadlineExceeded,
            ConnectionCloseCategory::SetupDeadline,
        ),
        (
            AccessFlowChannelFailure::Cancelled,
            ConnectionCloseCategory::Cancelled,
        ),
    ] {
        assert_eq!(channel_close_category(failure), expected);
    }
    assert_eq!(
        copy_close_category(&io::Error::from(io::ErrorKind::UnexpectedEof)),
        ConnectionCloseCategory::Copy
    );
    assert_eq!(
        copy_close_category(&io::Error::new(
            io::ErrorKind::UnexpectedEof,
            AccessFlowStreamFailure::Truncation,
        )),
        ConnectionCloseCategory::Truncation
    );
    assert_eq!(
        copy_close_category(&io::Error::from(io::ErrorKind::ConnectionReset)),
        ConnectionCloseCategory::Copy
    );
}

#[test]
fn preparation_allocation_failure_is_not_misclassified_as_listener_bind() {
    assert_eq!(
        preparation_allocation_failure().kind,
        AccessFlowRelayFailureKind::PreparationResourceExhausted
    );
}

#[test]
#[cfg(not(target_os = "linux"))]
fn accept_errors_are_deterministically_unsupported_away_from_linux() {
    assert_eq!(
        accept_error_disposition(
            &io::Error::other("portable test"),
            &mut AcceptResourceBackoff::new(),
        ),
        AcceptErrorDisposition::Fatal(AccessFlowRelayFailureKind::UnsupportedPlatform)
    );
}

#[tokio::test]
#[cfg(not(target_os = "linux"))]
async fn prepare_is_deterministically_unsupported_away_from_linux() {
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18080);
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let relay = AccessFlowRelay::new(
        plan(
            vec![route(
                "unsupported",
                address,
                MemoryEndpoint::new(ConnectorBehavior::Echo),
            )],
            IdentityPresentation::Disabled,
            Duration::from_secs(1),
            1,
            1024,
        ),
        MemoryConnector,
        observer_arc(&observer),
        unlimited_budget(),
    )
    .unwrap();

    let failure = relay
        .prepare(cancellation_arc(&cancellation))
        .await
        .err()
        .expect("non-Linux prepare must fail");
    assert_eq!(
        failure.kind,
        AccessFlowRelayFailureKind::UnsupportedPlatform
    );
    assert!(failure.route.is_none());
    assert!(observer.snapshot().is_empty());
}

#[test]
#[cfg(target_os = "linux")]
fn accept_errors_retry_expected_transients_and_bound_resource_exhaustion() {
    for errno in [
        rustix::io::Errno::INTR,
        rustix::io::Errno::CONNABORTED,
        rustix::io::Errno::PROTO,
        rustix::io::Errno::NETDOWN,
        rustix::io::Errno::NOPROTOOPT,
        rustix::io::Errno::HOSTDOWN,
        rustix::io::Errno::NONET,
        rustix::io::Errno::HOSTUNREACH,
        rustix::io::Errno::OPNOTSUPP,
        rustix::io::Errno::NETUNREACH,
    ] {
        assert_eq!(
            accept_error_disposition(
                &io::Error::from_raw_os_error(errno.raw_os_error()),
                &mut AcceptResourceBackoff::new(),
            ),
            AcceptErrorDisposition::Retry
        );
    }

    let mut resource_backoff = AcceptResourceBackoff::new();
    for expected in [10, 20, 40, 80, 160] {
        assert_eq!(
            accept_error_disposition(
                &io::Error::from_raw_os_error(rustix::io::Errno::MFILE.raw_os_error()),
                &mut resource_backoff,
            ),
            AcceptErrorDisposition::RetryAfter(Duration::from_millis(expected))
        );
    }
    assert_eq!(
        accept_error_disposition(
            &io::Error::from_raw_os_error(rustix::io::Errno::NFILE.raw_os_error()),
            &mut resource_backoff,
        ),
        AcceptErrorDisposition::Fatal(AccessFlowRelayFailureKind::ListenerResourceExhausted)
    );
    assert_eq!(
        accept_error_disposition(
            &io::Error::from_raw_os_error(rustix::io::Errno::INVAL.raw_os_error()),
            &mut AcceptResourceBackoff::new(),
        ),
        AcceptErrorDisposition::Fatal(AccessFlowRelayFailureKind::ListenerAccept)
    );
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn linux_original_destination_reports_the_accepted_ipv4_destination() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = match listener.local_addr().unwrap() {
        std::net::SocketAddr::V4(address) => address,
        std::net::SocketAddr::V6(_) => unreachable!("bound IPv4 listener"),
    };
    let connect = TcpStream::connect(address);
    let accept = listener.accept();
    let (client, accepted) = tokio::join!(connect, accept);
    let _client = client.unwrap();
    let (accepted, _) = accepted.unwrap();

    assert_eq!(
        original_destination(&accepted).unwrap(),
        access_flow::AccessFlowDestination::new(*address.ip(), address.port()).unwrap()
    );
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn prepare_is_atomic_across_multiple_listeners() {
    let first = unused_loopback_address();
    let (_occupied, occupied_address) = loop {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = match listener.local_addr().unwrap() {
            std::net::SocketAddr::V4(address) => address,
            std::net::SocketAddr::V6(_) => unreachable!("bound IPv4 listener"),
        };
        if address != first {
            break (listener, address);
        }
    };
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let relay = AccessFlowRelay::new(
        plan(
            vec![
                route("first", first, endpoint.clone()),
                route("occupied", occupied_address, endpoint),
            ],
            IdentityPresentation::Disabled,
            Duration::from_secs(1),
            1,
            1024,
        ),
        MemoryConnector,
        Arc::new(TestObserver::default()),
        unlimited_budget(),
    )
    .unwrap();
    let cancellation: Arc<dyn AccessCancellation> = Arc::new(TestCancellation::default());

    let failure = relay.prepare(cancellation).await.err().unwrap();
    assert_eq!(failure.kind, AccessFlowRelayFailureKind::ListenerBind);
    assert_eq!(failure.route.unwrap().as_str(), "occupied");
    std::net::TcpListener::bind(first).expect("earlier prepared listener was not rolled back");
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn prepared_listener_does_not_accept_until_ready_activation_barrier() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Hold);
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let prepared = AccessFlowRelay::new(
        plan(
            vec![route("barrier", address, endpoint.clone())],
            IdentityPresentation::Disabled,
            Duration::from_secs(1),
            1,
            1024,
        ),
        MemoryConnector,
        observer_arc(&observer),
        unlimited_budget(),
    )
    .unwrap()
    .prepare(cancellation_arc(&cancellation))
    .await
    .unwrap()
    .redirected();

    let _queued_source = TcpStream::connect(address).await.unwrap();
    tokio::task::yield_now().await;
    assert_eq!(endpoint.calls(), 0);
    assert_eq!(
        observer
            .snapshot()
            .iter()
            .map(|event| event.kind)
            .collect::<Vec<_>>(),
        [AccessFlowRelayEventKind::Prepared]
    );

    let running = prepared.activate().await.unwrap();
    endpoint.wait_for_preface().await;
    let events = observer.snapshot();
    let ready_index = events
        .iter()
        .position(|event| event.kind == AccessFlowRelayEventKind::Ready)
        .unwrap();
    let opened = events
        .iter()
        .find(|event| event.kind == AccessFlowRelayEventKind::ConnectionOpened)
        .unwrap();
    assert_eq!(opened.active_flows, 1);
    assert!(opened.destination.is_none());
    assert!(opened.close_category.is_none());
    assert_eq!(opened.bytes_to_channel, 0);
    assert_eq!(opened.bytes_to_source, 0);
    let opened_index = events
        .iter()
        .position(|event| event.kind == AccessFlowRelayEventKind::ConnectionOpened)
        .unwrap();
    assert!(ready_index < opened_index);
    let first_connection_index = events
        .iter()
        .position(|event| event.kind == AccessFlowRelayEventKind::ConnectionClosed);
    assert!(first_connection_index.is_none_or(|index| opened_index < index));
    running.shutdown(Instant::now()).await.unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn accepted_socket_closed_during_admission_shutdown_emits_connection_rejected() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let mut prepared = AccessFlowRelay::new(
        plan(
            vec![route("admission-close", address, endpoint.clone())],
            IdentityPresentation::Disabled,
            Duration::from_secs(1),
            1,
            1024,
        ),
        MemoryConnector,
        observer_arc(&observer),
        unlimited_budget(),
    )
    .unwrap()
    .prepare(cancellation_arc(&cancellation))
    .await
    .unwrap()
    .redirected();

    let pair_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let pair_address = pair_listener.local_addr().unwrap();
    let connect = TcpStream::connect(pair_address);
    let accept = pair_listener.accept();
    let (client, accepted) = tokio::join!(connect, accept);
    let mut client = client.unwrap();
    let (accepted, _) = accepted.unwrap();
    prepared.replace_listener_for_test(
        0,
        Box::new(CancelOnAcceptListener {
            source: Mutex::new(Some(accepted)),
            cancellation: Arc::clone(&cancellation),
        }),
    );

    let running = prepared.activate().await.unwrap();
    let closed = observer
        .wait_for(|event| event.kind == AccessFlowRelayEventKind::ConnectionRejected)
        .await;
    assert_eq!(closed.route.unwrap().as_str(), "admission-close");
    assert_eq!(
        closed.close_category,
        Some(ConnectionCloseCategory::Cancelled)
    );
    assert!(closed.destination.is_none());
    assert_eq!(closed.bytes_to_channel, 0);
    assert_eq!(closed.bytes_to_source, 0);
    assert_eq!(closed.active_flows, 0);
    assert!(closed.duration.is_some());
    assert_eq!(endpoint.calls(), 0);
    assert!(
        observer
            .snapshot()
            .iter()
            .all(|event| event.kind != AccessFlowRelayEventKind::ConnectionOpened)
    );
    let mut byte = [0_u8; 1];
    assert_eq!(client.read(&mut byte).await.unwrap(), 0);
    running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn post_activation_listener_transients_retry_before_structural_failure_is_fatal() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let mut prepared = AccessFlowRelay::new(
        plan(
            vec![route("listener-errors", address, endpoint)],
            IdentityPresentation::Disabled,
            Duration::from_secs(1),
            1,
            1024,
        ),
        MemoryConnector,
        observer_arc(&observer),
        unlimited_budget(),
    )
    .unwrap()
    .prepare(cancellation_arc(&cancellation))
    .await
    .unwrap()
    .redirected();
    let listener = ScriptedErrorListener::new([
        rustix::io::Errno::INTR.raw_os_error(),
        rustix::io::Errno::CONNABORTED.raw_os_error(),
        rustix::io::Errno::PROTO.raw_os_error(),
        rustix::io::Errno::INVAL.raw_os_error(),
    ]);
    prepared.replace_listener_for_test(0, Box::new(listener.clone()));
    let mut running = prepared.activate().await.unwrap();

    let failure = tokio::time::timeout(Duration::from_secs(1), running.wait_for_failure())
        .await
        .unwrap();
    assert_eq!(failure.kind, AccessFlowRelayFailureKind::ListenerAccept);
    assert_eq!(failure.route.unwrap().as_str(), "listener-errors");
    assert_eq!(listener.calls(), 4);
    running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn persistent_listener_descriptor_exhaustion_backs_off_then_fails_typed() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let mut prepared = AccessFlowRelay::new(
        plan(
            vec![route("listener-resources", address, endpoint)],
            IdentityPresentation::Disabled,
            Duration::from_secs(1),
            1,
            1024,
        ),
        MemoryConnector,
        observer_arc(&observer),
        unlimited_budget(),
    )
    .unwrap()
    .prepare(cancellation_arc(&cancellation))
    .await
    .unwrap()
    .redirected();
    let listener = ScriptedErrorListener::new(std::iter::repeat_n(
        rustix::io::Errno::MFILE.raw_os_error(),
        6,
    ));
    prepared.replace_listener_for_test(0, Box::new(listener.clone()));
    let mut running = prepared.activate().await.unwrap();
    let started = Instant::now();

    let failure = tokio::time::timeout(Duration::from_secs(1), running.wait_for_failure())
        .await
        .unwrap();
    assert_eq!(
        failure.kind,
        AccessFlowRelayFailureKind::ListenerResourceExhausted
    );
    assert_eq!(listener.calls(), 6);
    assert!(started.elapsed() >= Duration::from_millis(300));
    running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[cfg(target_os = "linux")]
async fn running_relay(
    address: SocketAddrV4,
    endpoint: MemoryEndpoint,
    presentation: IdentityPresentation,
    setup_timeout: Duration,
    max_connections: usize,
    observer: &Arc<TestObserver>,
    cancellation: &Arc<TestCancellation>,
) -> crate::RunningAccessFlowRelay {
    running_relay_with_context(
        address,
        endpoint,
        presentation,
        None,
        setup_timeout,
        max_connections,
        observer,
        cancellation,
    )
    .await
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn running_relay_with_context(
    address: SocketAddrV4,
    endpoint: MemoryEndpoint,
    presentation: IdentityPresentation,
    execution_context: Option<ExecutionContext>,
    setup_timeout: Duration,
    max_connections: usize,
    observer: &Arc<TestObserver>,
    cancellation: &Arc<TestCancellation>,
) -> crate::RunningAccessFlowRelay {
    let relay_plan = AccessFlowRelayPlan::new(
        vec![route("test", address, endpoint)],
        presentation,
        execution_context,
        setup_timeout,
        NonZeroUsize::new(max_connections).unwrap(),
        NonZeroUsize::new(1024).unwrap(),
    )
    .unwrap();
    AccessFlowRelay::new(
        relay_plan,
        MemoryConnector,
        observer_arc(observer),
        unlimited_budget(),
    )
    .unwrap()
    .prepare(cancellation_arc(cancellation))
    .await
    .unwrap()
    .redirected()
    .activate()
    .await
    .unwrap()
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn relay_publishes_the_plan_execution_context() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let context = ExecutionContext::new("external").unwrap();
    let running = running_relay_with_context(
        address,
        endpoint.clone(),
        IdentityPresentation::Disabled,
        Some(context),
        Duration::from_secs(1),
        2,
        &observer,
        &cancellation,
    )
    .await;
    let mut source = TcpStream::connect(address).await.unwrap();
    source.shutdown().await.unwrap();

    let preface = endpoint.wait_for_preface().await;
    assert_eq!(preface[4], 2);
    assert_eq!(preface[16], 8);
    assert_eq!(&preface[ACCESS_FLOW_V2_HEADER_LEN..], b"external");

    running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn relay_publishes_awaf_before_application_bytes_and_half_closes_echo() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let running = running_relay(
        address,
        endpoint.clone(),
        IdentityPresentation::Bearer(SensitiveBearer::new(TEST_BEARER).unwrap()),
        Duration::from_secs(1),
        2,
        &observer,
        &cancellation,
    )
    .await;
    let mut source = TcpStream::connect(address).await.unwrap();
    let payload = vec![0x5a; 256 * 1024];
    source.write_all(&payload).await.unwrap();
    source.shutdown().await.unwrap();

    let mut echoed = Vec::new();
    source.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);

    let preface = endpoint.wait_for_preface().await;
    assert_eq!(&preface[..4], b"AWAF");
    assert_eq!(preface[4], 0x02);
    assert_eq!(preface[7], 0x02);
    assert_eq!(preface[16], 0);
    assert_eq!(
        usize::from(u16::from_be_bytes([preface[14], preface[15]])),
        TEST_BEARER.len()
    );
    assert_eq!(&preface[ACCESS_FLOW_V2_HEADER_LEN..], TEST_BEARER);
    assert_ne!(endpoint.state.successful_flushes.load(Ordering::Acquire), 0);

    let complete = observer
        .wait_for(|event| {
            event.kind == AccessFlowRelayEventKind::ConnectionClosed
                && event.close_category == Some(ConnectionCloseCategory::Complete)
        })
        .await;
    assert_eq!(complete.bytes_to_channel, payload.len() as u64);
    assert_eq!(complete.bytes_to_source, payload.len() as u64);
    assert_eq!(complete.destination.unwrap().port().get(), address.port());
    let shutdown = running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    assert!(shutdown.drained);
    assert_eq!(shutdown.forced_flows, 0);
}

#[tokio::test]
async fn bounded_copy_backpressure_stops_at_one_buffer_and_resumes_losslessly() {
    let payload = b"three-fixed-buffers";
    let mut source = InstrumentedIo::new(payload, false);
    let source_read_position = Arc::clone(&source.read_position);
    let mut channel = InstrumentedIo::new(&[], true);
    let channel_written = Arc::clone(&channel.written);
    let channel_writes_blocked = Arc::clone(&channel.writes_blocked);
    let channel_write_waker = Arc::clone(&channel.write_waker);
    let buffers = CopyBuffers::allocate(4).unwrap();
    let copy = tokio::spawn(async move {
        copy_bidirectional_bounded(&mut source, &mut channel, buffers).await
    });

    tokio::time::timeout(Duration::from_secs(1), async {
        while source_read_position.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(source_read_position.load(Ordering::Acquire), 4);
    assert!(channel_written.lock().unwrap().is_empty());

    channel_writes_blocked.store(false, Ordering::Release);
    channel_write_waker.lock().unwrap().take().unwrap().wake();
    assert_eq!(copy.await.unwrap().unwrap(), (payload.len() as u64, 0));
    assert_eq!(&*channel_written.lock().unwrap(), payload);
}

#[tokio::test]
async fn short_writes_yield_to_cancellation_after_bounded_work() {
    let payload = vec![0x5a; 1024 * 1024];
    let mut source = InstrumentedIo::new(&payload, false);
    let cancellation = Arc::new(TestCancellation::default());
    let mut channel =
        InstrumentedIo::new(&[], false).with_short_writes(1, Arc::clone(&cancellation));
    let channel_written = Arc::clone(&channel.written);
    let channel_write_calls = Arc::clone(&channel.write_calls);
    let buffers = CopyBuffers::allocate(payload.len()).unwrap();

    let completed = tokio::select! {
        biased;
        () = cancellation.cancelled() => false,
        result = copy_bidirectional_bounded(&mut source, &mut channel, buffers) => {
            result.unwrap();
            true
        }
    };

    assert!(!completed);
    assert_eq!(
        channel_write_calls.load(Ordering::Acquire),
        MAX_COPY_WRITES_PER_POLL
    );
    assert_eq!(
        channel_written.lock().unwrap().len(),
        MAX_COPY_WRITES_PER_POLL
    );
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn channel_initiated_half_close_preserves_the_source_to_channel_direction() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::ChannelHalfClose);
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let running = running_relay(
        address,
        endpoint.clone(),
        IdentityPresentation::Disabled,
        Duration::from_secs(1),
        1,
        &observer,
        &cancellation,
    )
    .await;
    let mut source = TcpStream::connect(address).await.unwrap();

    let mut from_channel = [0_u8; 12];
    source.read_exact(&mut from_channel).await.unwrap();
    assert_eq!(&from_channel, b"from-channel");
    let mut eof = [0_u8; 1];
    assert_eq!(source.read(&mut eof).await.unwrap(), 0);

    source.write_all(b"after-channel-eof").await.unwrap();
    source.shutdown().await.unwrap();
    assert_eq!(endpoint.wait_for_application().await, b"after-channel-eof");
    observer
        .wait_for(|event| {
            event.kind == AccessFlowRelayEventKind::ConnectionClosed
                && event.close_category == Some(ConnectionCloseCategory::Complete)
        })
        .await;
    running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn global_saturation_closes_immediately_without_second_connector_call() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Hold);
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let running = running_relay(
        address,
        endpoint.clone(),
        IdentityPresentation::Disabled,
        Duration::from_secs(1),
        1,
        &observer,
        &cancellation,
    )
    .await;
    let _first = TcpStream::connect(address).await.unwrap();
    endpoint.wait_for_preface().await;
    assert_eq!(endpoint.calls(), 1);

    let mut second = TcpStream::connect(address).await.unwrap();
    let mut byte = [0_u8; 1];
    assert_eq!(second.read(&mut byte).await.unwrap(), 0);
    let rejected = observer
        .wait_for(|event| event.close_category == Some(ConnectionCloseCategory::Saturated))
        .await;
    assert_eq!(rejected.kind, AccessFlowRelayEventKind::ConnectionRejected);
    assert_eq!(endpoint.calls(), 1);

    let shutdown = running.shutdown(Instant::now()).await.unwrap();
    assert!(!shutdown.drained);
    assert_eq!(shutdown.forced_flows, 1);
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn connector_and_preface_share_setup_deadline_and_external_cancellation() {
    let deadline_address = unused_loopback_address();
    let pending_endpoint = MemoryEndpoint::new(ConnectorBehavior::Pending);
    let deadline_observer = Arc::new(TestObserver::default());
    let deadline_cancellation = Arc::new(TestCancellation::default());
    let deadline_running = running_relay(
        deadline_address,
        pending_endpoint.clone(),
        IdentityPresentation::Disabled,
        Duration::from_millis(20),
        1,
        &deadline_observer,
        &deadline_cancellation,
    )
    .await;
    let _source = TcpStream::connect(deadline_address).await.unwrap();
    deadline_observer
        .wait_for(|event| event.close_category == Some(ConnectionCloseCategory::SetupDeadline))
        .await;
    assert_eq!(pending_endpoint.calls(), 1);
    deadline_running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();

    let preface_address = unused_loopback_address();
    let blocked_endpoint = MemoryEndpoint::new(ConnectorBehavior::BlockPreface);
    let preface_observer = Arc::new(TestObserver::default());
    let preface_cancellation = Arc::new(TestCancellation::default());
    let preface_running = running_relay(
        preface_address,
        blocked_endpoint.clone(),
        IdentityPresentation::Disabled,
        Duration::from_millis(20),
        1,
        &preface_observer,
        &preface_cancellation,
    )
    .await;
    let _source = TcpStream::connect(preface_address).await.unwrap();
    preface_observer
        .wait_for(|event| event.close_category == Some(ConnectionCloseCategory::SetupDeadline))
        .await;
    assert_eq!(blocked_endpoint.calls(), 1);
    preface_running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();

    let cancel_address = unused_loopback_address();
    let cancel_endpoint = MemoryEndpoint::new(ConnectorBehavior::Pending);
    let cancel_observer = Arc::new(TestObserver::default());
    let cancel_source = Arc::new(TestCancellation::default());
    let cancel_running = running_relay(
        cancel_address,
        cancel_endpoint,
        IdentityPresentation::Disabled,
        Duration::from_secs(1),
        1,
        &cancel_observer,
        &cancel_source,
    )
    .await;
    let _source = TcpStream::connect(cancel_address).await.unwrap();
    while cancel_running.active_flows() == 0 {
        tokio::task::yield_now().await;
    }
    cancel_source.cancel();
    cancel_observer
        .wait_for(|event| event.close_category == Some(ConnectionCloseCategory::Cancelled))
        .await;
    cancel_running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn pending_preface_flush_deadline_prevents_copy_allocation() {
    let deadline_address = unused_loopback_address();
    let deadline_endpoint = MemoryEndpoint::new(ConnectorBehavior::BlockPrefaceFlush);
    let deadline_observer = Arc::new(TestObserver::default());
    let deadline_cancellation = Arc::new(TestCancellation::default());
    let mut deadline_prepared = AccessFlowRelay::new(
        plan(
            vec![route(
                "flush-deadline",
                deadline_address,
                deadline_endpoint.clone(),
            )],
            IdentityPresentation::Disabled,
            Duration::from_millis(20),
            1,
            1024,
        ),
        MemoryConnector,
        observer_arc(&deadline_observer),
        unlimited_budget(),
    )
    .unwrap()
    .prepare(cancellation_arc(&deadline_cancellation))
    .await
    .unwrap()
    .redirected();
    let deadline_allocator = Arc::new(RecordingCopyBufferAllocator {
        state: Arc::clone(&deadline_endpoint.state),
        calls: AtomicUsize::new(0),
        fail: false,
    });
    deadline_prepared.replace_copy_buffer_allocator_for_test(
        Arc::clone(&deadline_allocator) as Arc<dyn RelayCopyBufferAllocator>
    );
    let deadline_running = deadline_prepared.activate().await.unwrap();
    let _deadline_source = TcpStream::connect(deadline_address).await.unwrap();
    deadline_endpoint.wait_for_preface().await;
    deadline_observer
        .wait_for(|event| event.close_category == Some(ConnectionCloseCategory::SetupDeadline))
        .await;
    assert_ne!(
        deadline_endpoint
            .state
            .flush_attempts
            .load(Ordering::Acquire),
        0
    );
    assert_eq!(
        deadline_endpoint
            .state
            .successful_flushes
            .load(Ordering::Acquire),
        0
    );
    assert_eq!(deadline_allocator.calls.load(Ordering::Acquire), 0);
    deadline_running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn connector_delay_and_preface_flush_share_one_absolute_setup_deadline() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::ControlledThenBlockPrefaceFlush);
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let mut prepared = AccessFlowRelay::new(
        plan(
            vec![route("cumulative-deadline", address, endpoint.clone())],
            IdentityPresentation::Disabled,
            Duration::from_millis(200),
            1,
            1024,
        ),
        MemoryConnector,
        observer_arc(&observer),
        unlimited_budget(),
    )
    .unwrap()
    .prepare(cancellation_arc(&cancellation))
    .await
    .unwrap()
    .redirected();
    let allocator = Arc::new(RecordingCopyBufferAllocator {
        state: Arc::clone(&endpoint.state),
        calls: AtomicUsize::new(0),
        fail: false,
    });
    prepared.replace_copy_buffer_allocator_for_test(
        Arc::clone(&allocator) as Arc<dyn RelayCopyBufferAllocator>
    );
    let running = prepared.activate().await.unwrap();
    let _source = TcpStream::connect(address).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while endpoint.calls() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("connector was not polled");

    tokio::time::sleep(Duration::from_millis(150)).await;
    endpoint.release_connect();
    endpoint.wait_for_preface().await;
    tokio::time::timeout(
        Duration::from_millis(120),
        observer
            .wait_for(|event| event.close_category == Some(ConnectionCloseCategory::SetupDeadline)),
    )
    .await
    .expect("preface flush received a fresh setup deadline");
    assert_ne!(
        endpoint.state.flush_attempts.load(Ordering::Acquire),
        0,
        "the cumulative deadline must reach the flush stage"
    );
    assert_eq!(
        allocator.calls.load(Ordering::Acquire),
        0,
        "copy buffers allocated before the cumulative setup deadline"
    );
    running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn pending_preface_flush_cancellation_prevents_copy_allocation() {
    let cancel_address = unused_loopback_address();
    let cancel_endpoint = MemoryEndpoint::new(ConnectorBehavior::BlockPrefaceFlush);
    let cancel_observer = Arc::new(TestObserver::default());
    let cancel_cancellation = Arc::new(TestCancellation::default());
    let mut cancel_prepared = AccessFlowRelay::new(
        plan(
            vec![route(
                "flush-cancel",
                cancel_address,
                cancel_endpoint.clone(),
            )],
            IdentityPresentation::Disabled,
            Duration::from_secs(1),
            1,
            1024,
        ),
        MemoryConnector,
        observer_arc(&cancel_observer),
        unlimited_budget(),
    )
    .unwrap()
    .prepare(cancellation_arc(&cancel_cancellation))
    .await
    .unwrap()
    .redirected();
    let cancel_allocator = Arc::new(RecordingCopyBufferAllocator {
        state: Arc::clone(&cancel_endpoint.state),
        calls: AtomicUsize::new(0),
        fail: false,
    });
    cancel_prepared.replace_copy_buffer_allocator_for_test(
        Arc::clone(&cancel_allocator) as Arc<dyn RelayCopyBufferAllocator>
    );
    let cancel_running = cancel_prepared.activate().await.unwrap();
    let _cancel_source = TcpStream::connect(cancel_address).await.unwrap();
    cancel_endpoint.wait_for_preface().await;
    tokio::time::timeout(Duration::from_secs(1), async {
        while cancel_endpoint.state.flush_attempts.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    cancel_cancellation.cancel();
    cancel_observer
        .wait_for(|event| event.close_category == Some(ConnectionCloseCategory::Cancelled))
        .await;
    assert_eq!(
        cancel_endpoint
            .state
            .successful_flushes
            .load(Ordering::Acquire),
        0
    );
    assert_eq!(cancel_allocator.calls.load(Ordering::Acquire), 0);
    cancel_running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn direct_any_port_listener_connection_is_rejected_before_channel_open() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let route = AccessFlowRoute::new(
        AccessFlowRouteName::new("direct-denied").unwrap(),
        address,
        access_flow::AccessFlowPortPolicy::any(),
        endpoint.clone(),
    )
    .unwrap();
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let running = AccessFlowRelay::new(
        plan(
            vec![route],
            IdentityPresentation::Disabled,
            Duration::from_secs(1),
            1,
            1024,
        ),
        MemoryConnector,
        observer_arc(&observer),
        unlimited_budget(),
    )
    .unwrap()
    .prepare(cancellation_arc(&cancellation))
    .await
    .unwrap()
    .activate()
    .await
    .unwrap();
    let mut source = TcpStream::connect(address).await.unwrap();
    let rejected = observer
        .wait_for(|event| {
            event.close_category == Some(ConnectionCloseCategory::OriginalDestination)
        })
        .await;
    assert_eq!(rejected.destination.unwrap().port().get(), address.port());
    assert_eq!(endpoint.calls(), 0);
    assert!(endpoint.state.preface.lock().unwrap().is_empty());
    assert_eq!(source.read(&mut [0_u8; 1]).await.unwrap(), 0);
    running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn original_destination_cannot_target_another_configured_relay_listener() {
    let first = unused_loopback_address();
    let second = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let routes = [("first", first), ("second", second)]
        .into_iter()
        .map(|(name, listen)| {
            AccessFlowRoute::new(
                AccessFlowRouteName::new(name).unwrap(),
                listen,
                access_flow::AccessFlowPortPolicy::any(),
                endpoint.clone(),
            )
            .unwrap()
        })
        .collect();
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let mut prepared = AccessFlowRelay::new(
        plan(
            routes,
            IdentityPresentation::Disabled,
            Duration::from_secs(1),
            1,
            1024,
        ),
        MemoryConnector,
        observer_arc(&observer),
        unlimited_budget(),
    )
    .unwrap()
    .prepare(cancellation_arc(&cancellation))
    .await
    .unwrap();
    prepared.replace_original_destination_for_test(Arc::new(FixedOriginalDestination(second)));
    let running = prepared.activate().await.unwrap();
    let _source = TcpStream::connect(first).await.unwrap();
    let rejected = observer
        .wait_for(|event| {
            event.close_category == Some(ConnectionCloseCategory::OriginalDestination)
        })
        .await;
    assert_eq!(rejected.destination.unwrap().port().get(), second.port());
    assert_eq!(endpoint.calls(), 0);
    running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn any_port_route_relays_opaque_bytes_without_enumerating_ports() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let route = AccessFlowRoute::new(
        AccessFlowRouteName::new("any-tcp").unwrap(),
        address,
        access_flow::AccessFlowPortPolicy::any(),
        endpoint.clone(),
    )
    .unwrap();
    assert!(route.allowed_destination_ports().ports().is_none());
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let running = AccessFlowRelay::new(
        plan(
            vec![route],
            IdentityPresentation::Disabled,
            Duration::from_secs(1),
            1,
            1024,
        ),
        MemoryConnector,
        observer_arc(&observer),
        unlimited_budget(),
    )
    .unwrap()
    .prepare(cancellation_arc(&cancellation))
    .await
    .unwrap()
    .redirected()
    .activate()
    .await
    .unwrap();
    let mut source = TcpStream::connect(address).await.unwrap();
    let payload = b"\0SSH-2.0-opaque\xff";
    source.write_all(payload).await.unwrap();
    source.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), source.read_to_end(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);
    assert_eq!(endpoint.calls(), 1);
    running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn destination_allowlist_rejects_before_connector_invocation() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let disallowed = if address.port() == 1 {
        NonZeroU16::new(2).unwrap()
    } else {
        NonZeroU16::new(1).unwrap()
    };
    let route = AccessFlowRoute::new(
        AccessFlowRouteName::new("denied").unwrap(),
        address,
        access_flow::AccessFlowPortPolicy::only(vec![disallowed]).unwrap(),
        endpoint.clone(),
    )
    .unwrap();
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let running = AccessFlowRelay::new(
        plan(
            vec![route],
            IdentityPresentation::Disabled,
            Duration::from_secs(1),
            1,
            1024,
        ),
        MemoryConnector,
        observer_arc(&observer),
        unlimited_budget(),
    )
    .unwrap()
    .prepare(cancellation_arc(&cancellation))
    .await
    .unwrap()
    .redirected()
    .activate()
    .await
    .unwrap();
    let _source = TcpStream::connect(address).await.unwrap();

    let rejected = observer
        .wait_for(|event| event.close_category == Some(ConnectionCloseCategory::DestinationPort))
        .await;
    assert_eq!(rejected.destination.unwrap().port().get(), address.port());
    assert_eq!(endpoint.calls(), 0);
    running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn relay_rejects_structurally_invalid_kernel_destination_before_connecting() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let mut prepared = AccessFlowRelay::new(
        plan(
            vec![route("invalid-destination", address, endpoint.clone())],
            IdentityPresentation::Disabled,
            Duration::from_secs(1),
            1,
            1024,
        ),
        MemoryConnector,
        observer_arc(&observer),
        unlimited_budget(),
    )
    .unwrap()
    .prepare(cancellation_arc(&cancellation))
    .await
    .unwrap()
    .redirected();
    prepared.replace_original_destination_for_test(Arc::new(FixedOriginalDestination(
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, address.port()),
    )));
    let running = prepared.activate().await.unwrap();
    let _source = TcpStream::connect(address).await.unwrap();

    observer
        .wait_for(|event| {
            event.close_category == Some(ConnectionCloseCategory::OriginalDestination)
        })
        .await;
    assert_eq!(endpoint.calls(), 0);
    running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn copy_buffers_allocate_after_preface_flush_and_fail_as_resource_exhaustion() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let mut prepared = AccessFlowRelay::new(
        plan(
            vec![route("allocation", address, endpoint.clone())],
            IdentityPresentation::Disabled,
            Duration::from_secs(1),
            1,
            1024,
        ),
        MemoryConnector,
        observer_arc(&observer),
        unlimited_budget(),
    )
    .unwrap()
    .prepare(cancellation_arc(&cancellation))
    .await
    .unwrap()
    .redirected();
    let allocator = Arc::new(RecordingCopyBufferAllocator {
        state: Arc::clone(&endpoint.state),
        calls: AtomicUsize::new(0),
        fail: true,
    });
    prepared.replace_copy_buffer_allocator_for_test(
        Arc::clone(&allocator) as Arc<dyn RelayCopyBufferAllocator>
    );
    let running = prepared.activate().await.unwrap();
    let _source = TcpStream::connect(address).await.unwrap();

    observer
        .wait_for(|event| event.close_category == Some(ConnectionCloseCategory::ResourceExhausted))
        .await;
    assert_eq!(allocator.calls.load(Ordering::Acquire), 1);
    assert_ne!(endpoint.state.successful_flushes.load(Ordering::Acquire), 0);
    running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn close_admission_is_idempotent_and_graceful_or_forced_shutdown_is_exact() {
    let graceful_address = unused_loopback_address();
    let graceful_endpoint = MemoryEndpoint::new(ConnectorBehavior::Echo);
    let graceful_observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let graceful = running_relay(
        graceful_address,
        graceful_endpoint,
        IdentityPresentation::Disabled,
        Duration::from_secs(1),
        1,
        &graceful_observer,
        &cancellation,
    )
    .await;
    let mut source = TcpStream::connect(graceful_address).await.unwrap();
    source.write_all(b"done").await.unwrap();
    source.shutdown().await.unwrap();
    let mut echo = Vec::new();
    source.read_to_end(&mut echo).await.unwrap();
    graceful_observer
        .wait_for(|event| event.close_category == Some(ConnectionCloseCategory::Complete))
        .await;
    graceful.close_admission().await;
    graceful.close_admission().await;
    let shutdown = graceful
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    assert!(shutdown.drained);
    assert_eq!(
        graceful_observer
            .snapshot()
            .iter()
            .filter(|event| event.kind == AccessFlowRelayEventKind::AdmissionClosed)
            .count(),
        1
    );
    assert_eq!(
        graceful_observer
            .snapshot()
            .iter()
            .filter(|event| event.kind == AccessFlowRelayEventKind::Drained)
            .count(),
        1
    );

    let forced_address = unused_loopback_address();
    let forced_endpoint = MemoryEndpoint::new(ConnectorBehavior::Hold);
    let forced_observer = Arc::new(TestObserver::default());
    let forced = running_relay(
        forced_address,
        forced_endpoint.clone(),
        IdentityPresentation::Disabled,
        Duration::from_secs(1),
        1,
        &forced_observer,
        &cancellation,
    )
    .await;
    let _source = TcpStream::connect(forced_address).await.unwrap();
    forced_endpoint.wait_for_preface().await;
    let shutdown = forced.shutdown(Instant::now()).await.unwrap();
    assert!(!shutdown.drained);
    assert_eq!(shutdown.forced_flows, 1);
    forced_observer
        .wait_for(|event| event.kind == AccessFlowRelayEventKind::Forced)
        .await;
    assert!(
        forced_observer
            .snapshot()
            .iter()
            .all(|event| event.kind != AccessFlowRelayEventKind::Drained)
    );
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn shutdown_closes_listener_before_waiting_for_active_flow_drain() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Hold);
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let running = running_relay(
        address,
        endpoint.clone(),
        IdentityPresentation::Disabled,
        Duration::from_secs(1),
        1,
        &observer,
        &cancellation,
    )
    .await;
    let _active_source = TcpStream::connect(address).await.unwrap();
    endpoint.wait_for_preface().await;

    let shutdown = tokio::spawn(async move {
        running
            .shutdown(Instant::now() + Duration::from_millis(100))
            .await
    });
    observer
        .wait_for(|event| event.kind == AccessFlowRelayEventKind::AdmissionClosed)
        .await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(
        TcpStream::connect(address).await.is_err(),
        "source listener remained reachable during drain"
    );
    assert!(
        !shutdown.is_finished(),
        "shutdown did not preserve the active-flow drain interval"
    );
    let outcome = shutdown.await.unwrap().unwrap();
    assert!(!outcome.drained);
    assert_eq!(outcome.forced_flows, 1);
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn panicked_flow_is_fatal_and_events_remain_typed_and_secret_free() {
    let address = unused_loopback_address();
    let endpoint = MemoryEndpoint::new(ConnectorBehavior::Panic);
    let observer = Arc::new(TestObserver::default());
    let cancellation = Arc::new(TestCancellation::default());
    let mut running = running_relay(
        address,
        endpoint,
        IdentityPresentation::Bearer(SensitiveBearer::new(TEST_BEARER).unwrap()),
        Duration::from_secs(1),
        1,
        &observer,
        &cancellation,
    )
    .await;
    let _source = TcpStream::connect(address).await.unwrap();

    let failure = tokio::time::timeout(Duration::from_secs(1), running.wait_for_failure())
        .await
        .unwrap();
    assert_eq!(failure.kind, AccessFlowRelayFailureKind::TaskFailed);
    let failed = observer
        .wait_for(|event| event.kind == AccessFlowRelayEventKind::Failed)
        .await;
    assert_eq!(failed.route.unwrap().as_str(), "test");

    for event in observer.snapshot() {
        let rendered = format!("{event:?}");
        assert!(!rendered.contains(std::str::from_utf8(TEST_BEARER).unwrap()));
        assert!(!rendered.contains("intentional connector panic"));
    }
    running
        .shutdown(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
}
