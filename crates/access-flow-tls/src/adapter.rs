//! Private Rustls/Tokio-Rustls implementation behind neutral public contracts.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::{self, Debug, Display, Formatter};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use access_flow::{AccessFlowIngressOrigin, AccessFlowWireVersion, EstablishedAccessFlowChannel};
use access_flow_relay::{
    AccessFlowChannelFailure, AccessFlowChannelResourceCost, AccessFlowConnectContext,
    AccessFlowConnector, AccessFlowStreamFailure,
};
use access_tls_trust::{EFFECTIVE_PLAN_CONTROL_BYTES, PreparedTlsClientTrust, TlsTrustGeneration};
use rustls::client::Resumption;
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::NoServerSessionStorage;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    CipherSuite, HandshakeKind, NoKeyLog, ProtocolVersion, ServerConfig as PrivateServerPolicy,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant as TokioInstant;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_cert::certificate::{CertificateInner, Profile};
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage};
use x509_cert::time::Time;

use crate::{
    ACCESS_FLOW_TLS_ALPN_V1, ACCESS_FLOW_TLS_ALPN_V2, ACTIVE_CHANNEL_BYTES,
    CLIENT_DNS_ADDRESS_BYTES, CLIENT_PEER_CHAIN_BYTES, HANDSHAKE_BYTES, TlsAccessFlowAddress,
    TlsAccessFlowChannelFacts, TlsAccessFlowCipherSuite, TlsAccessFlowClientEndpoint,
    TlsAccessFlowClientLimits, TlsAccessFlowContractError, TlsAccessFlowGeneration,
    TlsAccessFlowHandshakeTimeout, TlsAccessFlowHost, TlsAccessFlowPerSourceLimits,
    TlsAccessFlowPrivateKey, TlsAccessFlowServerIdentity, TlsAccessFlowServerLimits,
    TlsAccessFlowServerName, TlsAccessFlowStream,
};

const TOKEN_UNIT: u128 = 1_000_000_000;
const MAX_RESOLVER_RECORDS_INSPECTED: usize = 64;
const MAX_INACTIVE_EVENTS_PER_ACQUIRE: usize = 64;
const ACCEPT_RESOURCE_RETRY_LIMIT: u8 = 5;
const ACCEPT_RESOURCE_INITIAL_BACKOFF: Duration = Duration::from_millis(10);
const ACCEPT_RESOURCE_MAX_BACKOFF: Duration = Duration::from_millis(160);
const SERVER_AUTH_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
const INACTIVE_EVENT_IDLE: u8 = 0;
const INACTIVE_EVENT_QUEUED: u8 = 1;
const INACTIVE_EVENT_EVICTING: u8 = 2;

/// The fixed stage at which a TLS/TCP adapter operation failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TlsAccessFlowAdapterStage {
    /// Endpoint or security-material activation.
    Configuration,
    /// Bounded DNS resolution.
    Dns,
    /// Sequential TCP connection setup.
    TcpConnect,
    /// Server listener acceptance and bounded retry.
    TcpAccept,
    /// TLS 1.3 handshake and server authentication.
    TlsHandshake,
    /// Exact ALPN validation after the handshake.
    Alpn,
    /// No-wait pre-application admission control.
    Capacity,
    /// Authenticated application-stream I/O.
    Stream,
}

/// A fixed adapter failure category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TlsAccessFlowAdapterFailureKind {
    /// A dependency was unavailable without exposing its underlying error.
    Unavailable,
    /// Input material was invalid or internally inconsistent.
    InvalidMaterial,
    /// A resolved destination was unsafe or the answer exceeded its bound.
    InvalidResolution,
    /// A bounded no-wait resource was unavailable.
    ResourceExhausted,
    /// One physical source exceeded its configured handshake rate.
    RateLimited,
    /// The operation's absolute deadline elapsed.
    DeadlineExceeded,
    /// Caller-owned cancellation became observable.
    Cancelled,
    /// Standard `WebPKI` authentication rejected the server.
    Authentication,
    /// The TLS peer did not complete the required TLS 1.3 protocol.
    Protocol,
    /// The peer did not negotiate the exact Access Flow ALPN.
    AlpnMismatch,
    /// The authenticated transport ended without TLS `close_notify`.
    Truncation,
}

/// One fixed, sanitized TLS/TCP adapter failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsAccessFlowAdapterError {
    stage: TlsAccessFlowAdapterStage,
    kind: TlsAccessFlowAdapterFailureKind,
}

impl TlsAccessFlowAdapterError {
    const fn new(stage: TlsAccessFlowAdapterStage, kind: TlsAccessFlowAdapterFailureKind) -> Self {
        Self { stage, kind }
    }

    /// Constructs the only error a resolver may return for an unavailable DNS
    /// dependency.
    #[must_use]
    pub const fn dns_unavailable() -> Self {
        Self::new(
            TlsAccessFlowAdapterStage::Dns,
            TlsAccessFlowAdapterFailureKind::Unavailable,
        )
    }

    /// Returns the fixed failure stage.
    #[must_use]
    pub const fn stage(self) -> TlsAccessFlowAdapterStage {
        self.stage
    }

    /// Returns the fixed failure category.
    #[must_use]
    pub const fn kind(self) -> TlsAccessFlowAdapterFailureKind {
        self.kind
    }

    /// Classifies a stream error produced by [`TlsAccessFlowStream`].
    ///
    /// Adapter streams install this error as the `std::io::Error` source while
    /// suppressing concrete TLS and socket error text.
    #[must_use]
    pub fn from_stream_error(error: &io::Error) -> Option<Self> {
        if let Some(error) = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<Self>())
            .copied()
        {
            return Some(error);
        }
        (error
            .get_ref()
            .and_then(|source| source.downcast_ref::<AccessFlowStreamFailure>())
            == Some(&AccessFlowStreamFailure::Truncation))
        .then_some(Self::new(
            TlsAccessFlowAdapterStage::Stream,
            TlsAccessFlowAdapterFailureKind::Truncation,
        ))
    }
}

impl Display for TlsAccessFlowAdapterError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match (self.stage, self.kind) {
            (_, TlsAccessFlowAdapterFailureKind::DeadlineExceeded) => {
                "TLS access flow operation deadline exceeded"
            }
            (_, TlsAccessFlowAdapterFailureKind::Cancelled) => {
                "TLS access flow operation cancelled"
            }
            (TlsAccessFlowAdapterStage::Dns, _) => "TLS access flow DNS failed",
            (TlsAccessFlowAdapterStage::TcpConnect, _) => "TLS access flow TCP connection failed",
            (TlsAccessFlowAdapterStage::TcpAccept, _) => "TLS access flow TCP listener failed",
            (TlsAccessFlowAdapterStage::TlsHandshake, _) => "TLS access flow handshake failed",
            (TlsAccessFlowAdapterStage::Alpn, _) => "TLS access flow ALPN failed",
            (TlsAccessFlowAdapterStage::Capacity, _) => {
                "TLS access flow admission capacity unavailable"
            }
            (TlsAccessFlowAdapterStage::Stream, TlsAccessFlowAdapterFailureKind::Truncation) => {
                "TLS access flow stream truncated"
            }
            (TlsAccessFlowAdapterStage::Stream, _) => "TLS access flow stream failed",
            (TlsAccessFlowAdapterStage::Configuration, _) => {
                "TLS access flow configuration invalid"
            }
        })
    }
}

impl std::error::Error for TlsAccessFlowAdapterError {}

/// A duplicate-free, resolver-order DNS answer within the fixed eight-address
/// protocol bound.
pub struct TlsAccessFlowResolution {
    addresses: Box<[IpAddr]>,
}

impl TlsAccessFlowResolution {
    /// Checks one nonempty answer, skipping duplicates and retaining the first
    /// configured maximum unique addresses in resolver order. Inspection is
    /// capped independently so a faulty resolver cannot supply unbounded work.
    ///
    /// # Errors
    ///
    /// Returns a fixed DNS-stage failure for an empty or unsafe answer.
    pub fn new(
        addresses: impl IntoIterator<Item = IpAddr>,
        limits: TlsAccessFlowClientLimits,
    ) -> Result<Self, TlsAccessFlowAdapterError> {
        let maximum = usize::from(limits.max_dns_addresses());
        let mut unique = HashSet::with_capacity(maximum);
        let mut checked = Vec::with_capacity(maximum);
        for address in addresses.into_iter().take(MAX_RESOLVER_RECORDS_INSPECTED) {
            if invalid_resolved_address(address) {
                return Err(invalid_resolution());
            }
            if !unique.insert(address) {
                continue;
            }
            checked.push(address);
            if checked.len() == maximum {
                break;
            }
        }
        if checked.is_empty() {
            return Err(TlsAccessFlowAdapterError::dns_unavailable());
        }
        Ok(Self {
            addresses: checked.into_boxed_slice(),
        })
    }

    fn as_slice(&self) -> &[IpAddr] {
        &self.addresses
    }

    /// Returns the bounded answer count without exposing DNS answers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.addresses.len()
    }

    /// Returns whether the answer is empty.
    ///
    /// A successfully constructed answer is never empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.addresses.is_empty()
    }
}

impl Debug for TlsAccessFlowResolution {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsAccessFlowResolution")
            .field("address_count", &self.addresses.len())
            .finish_non_exhaustive()
    }
}

/// Product-neutral bounded DNS resolver used by the client connector.
pub trait TlsAccessFlowResolver: Send + Sync + 'static {
    /// Resolves one already-canonical DNS name into a checked ordered answer.
    fn resolve<'a>(
        &'a self,
        dns_name: &'a str,
        limits: TlsAccessFlowClientLimits,
    ) -> BoxAccessFuture<'a, Result<TlsAccessFlowResolution, TlsAccessFlowAdapterError>>;
}

/// Tokio system-resolver adapter with checked answer normalization.
#[derive(Clone, Copy, Debug, Default)]
pub struct TokioTlsAccessFlowResolver;

impl TlsAccessFlowResolver for TokioTlsAccessFlowResolver {
    fn resolve<'a>(
        &'a self,
        dns_name: &'a str,
        limits: TlsAccessFlowClientLimits,
    ) -> BoxAccessFuture<'a, Result<TlsAccessFlowResolution, TlsAccessFlowAdapterError>> {
        Box::pin(async move {
            let resolved = tokio::net::lookup_host((dns_name, 1))
                .await
                .map_err(|_| TlsAccessFlowAdapterError::dns_unavailable())?;
            TlsAccessFlowResolution::new(resolved.map(|address| address.ip()), limits)
        })
    }
}

/// Sanitized logical counters for one client connector or server adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsAccessFlowAdapterSnapshot {
    connecting_channels: u64,
    active_channels: u64,
    configured_global_permits: u64,
    configured_handshake_permits: u64,
    configured_preface_permits: u64,
    configured_source_permits: u64,
    held_global_permits: u64,
    held_handshake_permits: u64,
    held_preface_permits: u64,
    held_source_permits: u64,
    owned_tasks: u64,
    known_buffer_bytes: u64,
}

impl TlsAccessFlowAdapterSnapshot {
    /// Returns channels in DNS, TCP, or TLS setup.
    #[must_use]
    pub const fn connecting_channels(self) -> u64 {
        self.connecting_channels
    }

    /// Returns authenticated channels whose stream remains alive.
    #[must_use]
    pub const fn active_channels(self) -> u64 {
        self.active_channels
    }

    /// Returns configured global-pending permit slots.
    #[must_use]
    pub const fn configured_global_permits(self) -> u64 {
        self.configured_global_permits
    }

    /// Returns configured handshake permit slots.
    #[must_use]
    pub const fn configured_handshake_permits(self) -> u64 {
        self.configured_handshake_permits
    }

    /// Returns configured preface permit slots.
    #[must_use]
    pub const fn configured_preface_permits(self) -> u64 {
        self.configured_preface_permits
    }

    /// Returns configured physical-source connection permit slots.
    #[must_use]
    pub const fn configured_source_permits(self) -> u64 {
        self.configured_source_permits
    }

    /// Returns currently held global-pending permits.
    #[must_use]
    pub const fn held_global_permits(self) -> u64 {
        self.held_global_permits
    }

    /// Returns currently held handshake permits.
    #[must_use]
    pub const fn held_handshake_permits(self) -> u64 {
        self.held_handshake_permits
    }

    /// Returns currently held preface permits.
    #[must_use]
    pub const fn held_preface_permits(self) -> u64 {
        self.held_preface_permits
    }

    /// Returns currently held physical-source permits.
    #[must_use]
    pub const fn held_source_permits(self) -> u64 {
        self.held_source_permits
    }

    /// Returns adapter-spawned task ownership.
    ///
    /// The current adapter spawns no tasks and therefore reports zero.
    #[must_use]
    pub const fn owned_tasks(self) -> u64 {
        self.owned_tasks
    }

    /// Returns bytes in explicit adapter-owned application buffers.
    ///
    /// Rustls-private allocation is covered by the analytic projection; the
    /// adapter allocates no additional application copy buffer.
    #[must_use]
    pub const fn known_buffer_bytes(self) -> u64 {
        self.known_buffer_bytes
    }
}

#[derive(Clone, Copy, Default)]
struct ConfiguredPermits {
    global: u64,
    handshake: u64,
    preface: u64,
    source: u64,
}

impl ConfiguredPermits {
    fn server(limits: TlsAccessFlowServerLimits) -> Self {
        let connecting = u64::from(limits.max_handshakes());
        Self {
            global: connecting,
            handshake: connecting,
            preface: connecting,
            source: limits.per_source().map_or(0, |per_source| {
                u64::from(per_source.source_table_capacity())
                    * u64::from(per_source.max_connections_per_source())
            }),
        }
    }
}

#[derive(Default)]
struct AdapterCounters {
    connecting: Arc<AtomicU64>,
    active: Arc<AtomicU64>,
    held_global: Arc<AtomicU64>,
    held_handshake: Arc<AtomicU64>,
    held_preface: Arc<AtomicU64>,
    held_source: Arc<AtomicU64>,
}

impl AdapterCounters {
    fn snapshot(&self, configured: ConfiguredPermits) -> TlsAccessFlowAdapterSnapshot {
        TlsAccessFlowAdapterSnapshot {
            connecting_channels: self.connecting.load(Ordering::Acquire),
            active_channels: self.active.load(Ordering::Acquire),
            configured_global_permits: configured.global,
            configured_handshake_permits: configured.handshake,
            configured_preface_permits: configured.preface,
            configured_source_permits: configured.source,
            held_global_permits: self.held_global.load(Ordering::Acquire),
            held_handshake_permits: self.held_handshake.load(Ordering::Acquire),
            held_preface_permits: self.held_preface.load(Ordering::Acquire),
            held_source_permits: self.held_source.load(Ordering::Acquire),
            owned_tasks: 0,
            known_buffer_bytes: 0,
        }
    }
}

struct ConnectingCounterLease {
    counters: Arc<AdapterCounters>,
    armed: bool,
}

impl ConnectingCounterLease {
    fn new(counters: Arc<AdapterCounters>) -> Self {
        counters.connecting.fetch_add(1, Ordering::Relaxed);
        Self {
            counters,
            armed: true,
        }
    }

    fn into_active(mut self) -> ActiveCounterLease {
        self.counters.connecting.fetch_sub(1, Ordering::Relaxed);
        self.counters.active.fetch_add(1, Ordering::Relaxed);
        self.armed = false;
        ActiveCounterLease {
            counters: Arc::clone(&self.counters),
        }
    }
}

impl Drop for ConnectingCounterLease {
    fn drop(&mut self) {
        if self.armed {
            self.counters.connecting.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

struct ActiveCounterLease {
    counters: Arc<AdapterCounters>,
}

impl Drop for ActiveCounterLease {
    fn drop(&mut self) {
        self.counters.active.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
type ClientTcpStreamSetup =
    dyn Fn(SocketAddr, &TcpStream) -> io::Result<()> + Send + Sync + 'static;

/// Product-neutral client connector for one independent TLS/TCP Access Flow
/// channel per relay flow.
#[derive(Clone)]
pub struct TlsAccessFlowConnector {
    resolver: Arc<dyn TlsAccessFlowResolver>,
    limits: TlsAccessFlowClientLimits,
    counters: Arc<AdapterCounters>,
    #[cfg(test)]
    tcp_stream_setup: Option<Arc<ClientTcpStreamSetup>>,
}

impl TlsAccessFlowConnector {
    /// Creates a connector using an application-supplied bounded resolver.
    #[must_use]
    pub fn new(
        resolver: Arc<dyn TlsAccessFlowResolver>,
        limits: TlsAccessFlowClientLimits,
    ) -> Self {
        Self {
            resolver,
            limits,
            counters: Arc::new(AdapterCounters::default()),
            #[cfg(test)]
            tcp_stream_setup: None,
        }
    }

    /// Creates a connector using Tokio's system resolver.
    #[must_use]
    pub fn with_system_resolver(limits: TlsAccessFlowClientLimits) -> Self {
        Self::new(Arc::new(TokioTlsAccessFlowResolver), limits)
    }

    /// Returns a sanitized point-in-time operational snapshot.
    #[must_use]
    pub fn snapshot(&self) -> TlsAccessFlowAdapterSnapshot {
        self.counters.snapshot(ConfiguredPermits::default())
    }

    #[cfg(test)]
    fn with_tcp_stream_setup(
        mut self,
        setup: impl Fn(SocketAddr, &TcpStream) -> io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.tcp_stream_setup = Some(Arc::new(setup));
        self
    }

    #[cfg(test)]
    fn setup_tcp_stream(&self, address: SocketAddr, stream: &TcpStream) -> io::Result<()> {
        if let Some(setup) = &self.tcp_stream_setup {
            return setup(address, stream);
        }
        stream.set_nodelay(true)
    }
}

impl Debug for TlsAccessFlowConnector {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("TlsAccessFlowConnector")
    }
}

impl AccessFlowConnector for TlsAccessFlowConnector {
    type Endpoint = TlsAccessFlowPreparedClientEndpoint;
    type Stream = TlsAccessFlowStream;

    fn connect<'a>(
        &'a self,
        endpoint: &'a Self::Endpoint,
        context: AccessFlowConnectContext<'a>,
    ) -> BoxAccessFuture<'a, Result<Self::Stream, AccessFlowChannelFailure>> {
        Box::pin(async move {
            self.connect_channel(endpoint, context)
                .await
                .map_err(map_relay_failure)
        })
    }

    fn resource_projection(
        &self,
        endpoint: &Self::Endpoint,
    ) -> Result<AccessFlowChannelResourceCost, AccessFlowChannelFailure> {
        AccessFlowChannelResourceCost::new(
            endpoint.retained_bytes,
            1,
            1,
            HANDSHAKE_BYTES + CLIENT_DNS_ADDRESS_BYTES,
            ACTIVE_CHANNEL_BYTES + CLIENT_PEER_CHAIN_BYTES,
        )
    }
}

impl TlsAccessFlowConnector {
    async fn connect_channel(
        &self,
        endpoint: &TlsAccessFlowPreparedClientEndpoint,
        context: AccessFlowConnectContext<'_>,
    ) -> Result<TlsAccessFlowStream, TlsAccessFlowAdapterError> {
        let connecting = ConnectingCounterLease::new(Arc::clone(&self.counters));
        let addresses = self.resolve(endpoint, context).await?;
        let mut last_tcp_failure = None;
        for address in addresses.as_slice() {
            let socket_address = SocketAddr::new(*address, endpoint.address.port().get());
            let stream = match run_client_until(
                context,
                TlsAccessFlowAdapterStage::TcpConnect,
                TcpStream::connect(socket_address),
                |_| tcp_unavailable(),
            )
            .await
            {
                Ok(stream) => stream,
                Err(error)
                    if error.stage == TlsAccessFlowAdapterStage::TcpConnect
                        && error.kind == TlsAccessFlowAdapterFailureKind::Unavailable =>
                {
                    last_tcp_failure = Some(error);
                    continue;
                }
                Err(error) => return Err(error),
            };
            #[cfg(test)]
            let setup = self.setup_tcp_stream(socket_address, &stream);
            #[cfg(not(test))]
            let setup = stream.set_nodelay(true);
            if setup.is_err() {
                last_tcp_failure = Some(tcp_unavailable());
                continue;
            }
            let server_name = private_server_name(&endpoint.server_name)?;
            let connector = TlsConnector::from(Arc::clone(&endpoint.policy));
            let tls_stream = run_client_until(
                context,
                TlsAccessFlowAdapterStage::TlsHandshake,
                connector.connect(server_name, stream),
                classify_tls_handshake_io,
            )
            .await?;
            let facts = negotiated_facts(tls_stream.get_ref().1)?;
            let active = connecting.into_active();
            return Ok(TlsAccessFlowStream::new(
                SanitizedTlsIo::new(tls_stream, StreamLease::client(active)),
                facts,
            ));
        }
        Err(last_tcp_failure.unwrap_or_else(tcp_unavailable))
    }

    async fn resolve(
        &self,
        endpoint: &TlsAccessFlowPreparedClientEndpoint,
        context: AccessFlowConnectContext<'_>,
    ) -> Result<TlsAccessFlowResolution, TlsAccessFlowAdapterError> {
        if let Some(address) = endpoint.address.host().ip_address() {
            return TlsAccessFlowResolution::new([address], self.limits);
        }
        let dns_name = endpoint
            .address
            .host()
            .dns_name()
            .ok_or_else(invalid_resolution)?;
        run_client_until(
            context,
            TlsAccessFlowAdapterStage::Dns,
            self.resolver.resolve(dns_name, self.limits),
            |error| error,
        )
        .await
    }
}

/// One activated client endpoint with a privately shared immutable TLS policy.
///
/// Activation parses trust exactly once. Every flow shares the resulting
/// generation and performs a full, non-resumed handshake.
pub struct TlsAccessFlowPreparedClientEndpoint {
    address: TlsAccessFlowAddress,
    server_name: TlsAccessFlowServerName,
    trust_generation: TlsTrustGeneration,
    retained_bytes: u64,
    policy: Arc<rustls::ClientConfig>,
}

impl TlsAccessFlowClientEndpoint {
    /// Activates bounded trust into one immutable privately shared client
    /// policy.
    ///
    /// # Errors
    ///
    /// Returns a fixed configuration failure if any trust anchor cannot be
    /// parsed or checked resource accounting overflows.
    pub fn activate(
        self,
    ) -> Result<TlsAccessFlowPreparedClientEndpoint, TlsAccessFlowAdapterError> {
        let policy = build_client_policy(&self.trust)?;
        let retained_bytes = self
            .retained_bytes()
            .and_then(|endpoint| {
                endpoint
                    .checked_add(EFFECTIVE_PLAN_CONTROL_BYTES)
                    .ok_or(TlsAccessFlowContractError::ResourceOverflow)
            })
            .map_err(TlsAccessFlowAdapterError::from)?;
        Ok(TlsAccessFlowPreparedClientEndpoint {
            address: self.address,
            server_name: self.server_name,
            trust_generation: self.trust.generation(),
            retained_bytes,
            policy,
        })
    }
}

impl TlsAccessFlowPreparedClientEndpoint {
    /// Returns the checked connection address.
    #[must_use]
    pub const fn address(&self) -> &TlsAccessFlowAddress {
        &self.address
    }

    /// Returns the independently configured verification name.
    #[must_use]
    pub const fn server_name(&self) -> &TlsAccessFlowServerName {
        &self.server_name
    }

    /// Returns the immutable trust generation.
    #[must_use]
    pub const fn trust_generation(&self) -> TlsTrustGeneration {
        self.trust_generation
    }
}

impl Debug for TlsAccessFlowPreparedClientEndpoint {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsAccessFlowPreparedClientEndpoint")
            .field("trust_generation", &self.trust_generation)
            .finish_non_exhaustive()
    }
}

/// Sanitized negotiated facts plus capacity leases for one server-side remote
/// channel.
///
/// Global pending and preface permits remain held until
/// [`Self::mark_admitted`]. The physical-source permit is owned separately by
/// the stream and remains held through final stream drop.
pub struct TlsAccessFlowServerChannel {
    facts: TlsAccessFlowChannelFacts,
    peer_ip: IpAddr,
    admission: PreAdmissionLease,
}

impl TlsAccessFlowServerChannel {
    /// Returns sanitized non-identity TLS facts.
    #[must_use]
    pub const fn channel_facts(&self) -> TlsAccessFlowChannelFacts {
        self.facts
    }

    /// Returns the canonical exact kernel TCP peer IP retained for product
    /// admission.
    ///
    /// This physical address is deliberately separate from
    /// [`TlsAccessFlowChannelFacts`], is not workload identity by itself, and
    /// never includes the source port.
    #[must_use]
    pub const fn peer_ip(&self) -> IpAddr {
        self.peer_ip
    }

    /// Releases global-pending and preface capacity after required bearer and
    /// admitted-flow acquisition. This transition is idempotent.
    pub fn mark_admitted(&self) -> bool {
        self.admission.release()
    }
}

impl Debug for TlsAccessFlowServerChannel {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("TlsAccessFlowServerChannel")
    }
}

/// An established authenticated remote TLS channel awaiting AWAF admission.
pub type EstablishedTlsAccessFlowChannel =
    EstablishedAccessFlowChannel<TlsAccessFlowStream, TlsAccessFlowServerChannel>;

/// An opaque application-bound TCP listener adopted by the TLS adapter.
///
/// Adoption preserves product ownership of address selection and socket
/// binding while keeping the concrete asynchronous network type private.
pub struct TlsAccessFlowTcpListener {
    inner: TcpListener,
}

trait TcpAcceptOperation {
    type Output;

    fn accept(&mut self) -> impl Future<Output = io::Result<Self::Output>> + Send;
}

impl TcpAcceptOperation for TcpListener {
    type Output = (TcpStream, SocketAddr);

    async fn accept(&mut self) -> io::Result<Self::Output> {
        TcpListener::accept(self).await
    }
}

enum TcpAcceptErrorDisposition {
    Retry,
    RetryAfter(Duration),
    ResourceExhausted,
    Fatal,
}

struct TcpAcceptResourceBackoff {
    failures: u8,
}

impl TcpAcceptResourceBackoff {
    const fn new() -> Self {
        Self { failures: 0 }
    }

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

struct AcceptedTlsAccessFlowTcp {
    stream: TcpStream,
    source: SocketAddr,
    accepted_at: Instant,
}

impl TlsAccessFlowTcpListener {
    /// Adopts an already-bound TCP listener.
    ///
    /// # Errors
    ///
    /// Returns a fixed TCP-accept-unavailable category if nonblocking mode or
    /// runtime adoption fails.
    pub fn from_std(listener: std::net::TcpListener) -> Result<Self, TlsAccessFlowAdapterError> {
        tokio::runtime::Handle::try_current().map_err(|_| tcp_accept_unavailable())?;
        listener
            .set_nonblocking(true)
            .map_err(|_| tcp_accept_unavailable())?;
        let inner = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            TcpListener::from_std(listener)
        }))
        .map_err(|_| tcp_accept_unavailable())?
        .map_err(|_| tcp_accept_unavailable())?;
        Ok(Self { inner })
    }

    async fn accept(
        &mut self,
        cancellation: &dyn AccessCancellation,
    ) -> Result<AcceptedTlsAccessFlowTcp, TlsAccessFlowAdapterError> {
        let (stream, source) = run_tcp_accept(&mut self.inner, cancellation).await?;
        Ok(AcceptedTlsAccessFlowTcp {
            stream,
            source,
            accepted_at: Instant::now(),
        })
    }
}

async fn run_tcp_accept<O>(
    operation: &mut O,
    cancellation: &dyn AccessCancellation,
) -> Result<O::Output, TlsAccessFlowAdapterError>
where
    O: TcpAcceptOperation,
{
    let mut resource_backoff = TcpAcceptResourceBackoff::new();
    loop {
        if cancellation.is_cancelled() {
            return Err(tcp_accept_cancelled());
        }
        let accepted = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(tcp_accept_cancelled()),
            result = operation.accept() => result,
        };
        match accepted {
            Ok(accepted) => return Ok(accepted),
            Err(error) => match tcp_accept_error_disposition(&error, &mut resource_backoff) {
                TcpAcceptErrorDisposition::Retry => {
                    if !wait_for_tcp_accept_retry(None, cancellation).await {
                        return Err(tcp_accept_cancelled());
                    }
                }
                TcpAcceptErrorDisposition::RetryAfter(delay) => {
                    if !wait_for_tcp_accept_retry(Some(delay), cancellation).await {
                        return Err(tcp_accept_cancelled());
                    }
                }
                TcpAcceptErrorDisposition::ResourceExhausted => {
                    return Err(tcp_accept_resource_exhausted());
                }
                TcpAcceptErrorDisposition::Fatal => return Err(tcp_accept_unavailable()),
            },
        }
    }
}

async fn wait_for_tcp_accept_retry(
    delay: Option<Duration>,
    cancellation: &dyn AccessCancellation,
) -> bool {
    if cancellation.is_cancelled() {
        return false;
    }
    match delay {
        Some(delay) => {
            tokio::select! {
                biased;
                () = cancellation.cancelled() => false,
                () = tokio::time::sleep(delay) => true,
            }
        }
        None => {
            tokio::select! {
                biased;
                () = cancellation.cancelled() => false,
                () = tokio::task::yield_now() => true,
            }
        }
    }
}

fn tcp_accept_error_disposition(
    error: &io::Error,
    resource_backoff: &mut TcpAcceptResourceBackoff,
) -> TcpAcceptErrorDisposition {
    if matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    ) || is_platform_transient_accept_error(error)
    {
        return TcpAcceptErrorDisposition::Retry;
    }
    if error.kind() == io::ErrorKind::OutOfMemory || is_platform_resource_accept_error(error) {
        return resource_backoff.next_delay().map_or(
            TcpAcceptErrorDisposition::ResourceExhausted,
            TcpAcceptErrorDisposition::RetryAfter,
        );
    }
    TcpAcceptErrorDisposition::Fatal
}

#[cfg(target_os = "linux")]
fn is_platform_transient_accept_error(error: &io::Error) -> bool {
    let Some(raw) = error.raw_os_error() else {
        return false;
    };
    [
        rustix::io::Errno::PROTO.raw_os_error(),
        rustix::io::Errno::NETDOWN.raw_os_error(),
        rustix::io::Errno::NOPROTOOPT.raw_os_error(),
        rustix::io::Errno::HOSTDOWN.raw_os_error(),
        rustix::io::Errno::NONET.raw_os_error(),
        rustix::io::Errno::HOSTUNREACH.raw_os_error(),
        rustix::io::Errno::OPNOTSUPP.raw_os_error(),
        rustix::io::Errno::NETUNREACH.raw_os_error(),
    ]
    .contains(&raw)
}

#[cfg(not(target_os = "linux"))]
const fn is_platform_transient_accept_error(_error: &io::Error) -> bool {
    false
}

#[cfg(unix)]
fn is_platform_resource_accept_error(error: &io::Error) -> bool {
    let Some(raw) = error.raw_os_error() else {
        return false;
    };
    [
        rustix::io::Errno::MFILE.raw_os_error(),
        rustix::io::Errno::NFILE.raw_os_error(),
        rustix::io::Errno::NOBUFS.raw_os_error(),
        rustix::io::Errno::NOMEM.raw_os_error(),
    ]
    .contains(&raw)
}

#[cfg(windows)]
fn is_platform_resource_accept_error(error: &io::Error) -> bool {
    const WSAEMFILE: i32 = 10_024;
    const WSAENOBUFS: i32 = 10_055;
    matches!(error.raw_os_error(), Some(WSAEMFILE | WSAENOBUFS))
}

#[cfg(not(any(unix, windows)))]
const fn is_platform_resource_accept_error(_error: &io::Error) -> bool {
    false
}

impl Debug for TlsAccessFlowTcpListener {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("TlsAccessFlowTcpListener")
    }
}

/// Reusable server adapter for application-owned prebound TCP listeners.
#[derive(Clone)]
pub struct TlsAccessFlowServerAdapter {
    acceptor: TlsAcceptor,
    generation: TlsAccessFlowGeneration,
    handshake_timeout: TlsAccessFlowHandshakeTimeout,
    capacity: Arc<ServerCapacity>,
    counters: Arc<AdapterCounters>,
    configured_permits: ConfiguredPermits,
}

/// A capacity-admitted server handshake.
///
/// Construction is synchronous and no-wait. The value owns every bounded
/// pre-handshake lease, so spawning one task per value cannot exceed the
/// adapter's declared connecting-resource projection.
pub struct TlsAccessFlowServerHandshake {
    acceptor: TlsAcceptor,
    generation: TlsAccessFlowGeneration,
    accepted: AcceptedTlsAccessFlowTcp,
    deadline: Instant,
    global: CountedPermit,
    source: Option<SourceLease>,
    handshake: CountedPermit,
    capacity: Arc<ServerCapacity>,
    connecting: ConnectingCounterLease,
}

impl TlsAccessFlowServerAdapter {
    /// Builds a TLS 1.3-only, no-client-authentication server policy and its
    /// no-wait pre-admission controls.
    ///
    /// # Errors
    ///
    /// Rejects malformed or non-current certificates, invalid server usage,
    /// internally inconsistent presented chains, invalid private keys,
    /// mismatched leaf/key material, or another concrete-policy construction
    /// failure using only fixed categories.
    ///
    /// Construction checks only the presented server material. Configured
    /// trust-path and subject-name authentication remain client-owned.
    pub fn new(
        identity: TlsAccessFlowServerIdentity,
        handshake_timeout: TlsAccessFlowHandshakeTimeout,
        limits: TlsAccessFlowServerLimits,
    ) -> Result<Self, TlsAccessFlowAdapterError> {
        let generation = identity.generation();
        let policy = build_server_policy(identity)?;
        let counters = Arc::new(AdapterCounters::default());
        let configured_permits = ConfiguredPermits::server(limits);
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(policy)),
            generation,
            handshake_timeout,
            capacity: Arc::new(ServerCapacity::new(limits, &counters)),
            counters,
            configured_permits,
        })
    }

    /// Returns the immutable server-identity generation.
    #[must_use]
    pub const fn generation(&self) -> TlsAccessFlowGeneration {
        self.generation
    }

    /// Returns a sanitized point-in-time operational snapshot.
    #[must_use]
    pub fn snapshot(&self) -> TlsAccessFlowAdapterSnapshot {
        self.counters.snapshot(self.configured_permits)
    }

    /// Accepts one socket and applies no-wait pre-handshake admission.
    ///
    /// The returned value owns all resources needed to spawn exactly one
    /// bounded handshake task. Keeping TCP acceptance and synchronous capacity
    /// acquisition in one Runtime operation prevents products from retaining
    /// unaccounted accepted descriptors. Exclusive listener access statically
    /// permits only one pending accept candidate for each adopted listener.
    ///
    /// ```compile_fail
    /// use access_async_contracts::AccessCancellation;
    /// use access_flow_tls::{TlsAccessFlowServerAdapter, TlsAccessFlowTcpListener};
    ///
    /// async fn concurrent_accepts(
    ///     adapter: &TlsAccessFlowServerAdapter,
    ///     listener: &mut TlsAccessFlowTcpListener,
    ///     cancellation: &dyn AccessCancellation,
    /// ) {
    ///     let first = adapter.accept(listener, cancellation);
    ///     let second = adapter.accept(listener, cancellation);
    ///     let _ = tokio::join!(first, second);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Expected transient accept failures retry without spinning. Persistent
    /// descriptor exhaustion uses bounded cancellation-aware backoff before a
    /// fixed resource failure. Structural listener loss, cancellation,
    /// capacity, rate, and deadline failures expose only fixed categories and
    /// never the physical source.
    pub async fn accept(
        &self,
        listener: &mut TlsAccessFlowTcpListener,
        cancellation: &dyn AccessCancellation,
    ) -> Result<TlsAccessFlowServerHandshake, TlsAccessFlowAdapterError> {
        let accepted = listener.accept(cancellation).await?;
        let connecting = ConnectingCounterLease::new(Arc::clone(&self.counters));
        let deadline = accepted
            .accepted_at
            .checked_add(self.handshake_timeout.get())
            .ok_or_else(handshake_deadline)?;
        let global = self.capacity.acquire_global()?;
        let source = self
            .capacity
            .acquire_source(accepted.source.ip(), accepted.accepted_at)?;
        let handshake = self.capacity.acquire_handshake()?;
        Ok(TlsAccessFlowServerHandshake {
            acceptor: self.acceptor.clone(),
            generation: self.generation,
            accepted,
            deadline,
            global,
            source,
            handshake,
            capacity: Arc::clone(&self.capacity),
            connecting,
        })
    }
}

impl TlsAccessFlowServerHandshake {
    /// Returns the immutable server-identity generation selected before the
    /// handshake task was spawned.
    #[must_use]
    pub const fn generation(&self) -> TlsAccessFlowGeneration {
        self.generation
    }

    /// Completes TLS 1.3 and exact-ALPN authentication under the acceptance-time
    /// deadline.
    ///
    /// # Errors
    ///
    /// Returns fixed deadline, cancellation, handshake, ALPN, or capacity
    /// categories without exposing peer or protocol details.
    pub async fn establish(
        self,
        cancellation: &dyn AccessCancellation,
    ) -> Result<EstablishedTlsAccessFlowChannel, TlsAccessFlowAdapterError> {
        let tls_stream = run_server_until(
            self.deadline,
            cancellation,
            self.acceptor.accept(self.accepted.stream),
            classify_tls_handshake_io,
        )
        .await?;
        let facts = negotiated_facts(tls_stream.get_ref().1)?;
        let peer_ip = canonical_peer_ip(self.accepted.source.ip());
        drop(self.handshake);
        let preface = self.capacity.acquire_preface()?;
        let channel = TlsAccessFlowServerChannel {
            facts,
            peer_ip,
            admission: PreAdmissionLease {
                global: self.global,
                preface,
                released: AtomicBool::new(false),
            },
        };
        let active = self.connecting.into_active();
        Ok(EstablishedAccessFlowChannel::new_wire_bound(
            TlsAccessFlowStream::new(
                SanitizedTlsIo::new(tls_stream, StreamLease::server(self.source, active)),
                facts,
            ),
            channel,
            AccessFlowIngressOrigin::RemoteAccessFlow,
            facts.wire_version(),
        ))
    }
}

fn canonical_peer_ip(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(address), IpAddr::V4),
        address @ IpAddr::V4(_) => address,
    }
}

impl Debug for TlsAccessFlowServerHandshake {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("TlsAccessFlowServerHandshake")
    }
}

impl Debug for TlsAccessFlowServerAdapter {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsAccessFlowServerAdapter")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

struct PreAdmissionLease {
    global: CountedPermit,
    preface: CountedPermit,
    released: AtomicBool,
}

impl PreAdmissionLease {
    fn release(&self) -> bool {
        if self
            .released
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        let global = self.global.release();
        let preface = self.preface.release();
        debug_assert!(global && preface, "pre-admission permit state diverged");
        true
    }
}

struct ServerCapacity {
    global: Arc<PermitPool>,
    handshake: Arc<PermitPool>,
    preface: Arc<PermitPool>,
    sources: Option<Arc<SourceTable>>,
}

impl ServerCapacity {
    fn new(limits: TlsAccessFlowServerLimits, counters: &Arc<AdapterCounters>) -> Self {
        let connecting = u64::from(limits.max_handshakes());
        Self {
            global: Arc::new(PermitPool::new(
                connecting,
                Arc::clone(&counters.held_global),
            )),
            handshake: Arc::new(PermitPool::new(
                connecting,
                Arc::clone(&counters.held_handshake),
            )),
            preface: Arc::new(PermitPool::new(
                connecting,
                Arc::clone(&counters.held_preface),
            )),
            sources: limits
                .per_source()
                .map(|per_source| Arc::new(SourceTable::new(per_source, counters))),
        }
    }

    fn acquire_global(&self) -> Result<CountedPermit, TlsAccessFlowAdapterError> {
        self.global.acquire()
    }

    fn acquire_handshake(&self) -> Result<CountedPermit, TlsAccessFlowAdapterError> {
        self.handshake.acquire()
    }

    fn acquire_preface(&self) -> Result<CountedPermit, TlsAccessFlowAdapterError> {
        self.preface.acquire()
    }

    fn acquire_source(
        &self,
        source: IpAddr,
        now: Instant,
    ) -> Result<Option<SourceLease>, TlsAccessFlowAdapterError> {
        self.sources
            .as_ref()
            .map(|sources| sources.acquire(source, now))
            .transpose()
    }
}

struct PermitPool {
    limit: u64,
    held: Arc<AtomicU64>,
}

impl PermitPool {
    const fn new(limit: u64, held: Arc<AtomicU64>) -> Self {
        Self { limit, held }
    }

    fn acquire(self: &Arc<Self>) -> Result<CountedPermit, TlsAccessFlowAdapterError> {
        self.held
            .try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                (held < self.limit).then_some(held + 1)
            })
            .map_err(|_| capacity_exhausted())?;
        Ok(CountedPermit {
            pool: Arc::clone(self),
            released: AtomicBool::new(false),
        })
    }
}

struct CountedPermit {
    pool: Arc<PermitPool>,
    released: AtomicBool,
}

impl CountedPermit {
    fn release(&self) -> bool {
        if self
            .released
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.pool.held.fetch_sub(1, Ordering::AcqRel);
            true
        } else {
            false
        }
    }
}

impl Drop for CountedPermit {
    fn drop(&mut self) {
        self.release();
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum SourceKey {
    V4(u32),
    V6(u64),
}

impl From<IpAddr> for SourceKey {
    fn from(source: IpAddr) -> Self {
        match source {
            IpAddr::V4(address) => Self::V4(u32::from(address)),
            IpAddr::V6(address) => address.to_ipv4_mapped().map_or_else(
                || Self::V6(ipv6_prefix(address)),
                |mapped| Self::V4(u32::from(mapped)),
            ),
        }
    }
}

fn ipv6_prefix(address: Ipv6Addr) -> u64 {
    let octets = address.octets();
    u64::from_be_bytes([
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6], octets[7],
    ])
}

struct SourceEntry {
    activity: Arc<SourceActivity>,
    token_units: u128,
    last_refill: Instant,
}

struct SourceActivity {
    active: AtomicU16,
    inactive_order: AtomicU64,
    inactive_event_state: AtomicU8,
}

struct SourceTableState {
    entries: BTreeMap<SourceKey, SourceEntry>,
    inactive: BTreeSet<(u64, SourceKey)>,
    inactive_events: Receiver<SourceKey>,
}

struct SourceTable {
    state: Mutex<SourceTableState>,
    inactive_events: SyncSender<SourceKey>,
    next_inactive_order: Arc<AtomicU64>,
    limits: TlsAccessFlowPerSourceLimits,
    held_source: Arc<AtomicU64>,
}

impl SourceTable {
    fn new(limits: TlsAccessFlowPerSourceLimits, counters: &Arc<AdapterCounters>) -> Self {
        let event_capacity = usize::try_from(limits.source_table_capacity())
            .expect("checked source table capacity fits usize");
        let (inactive_events, receiver) = sync_channel(event_capacity);
        Self {
            state: Mutex::new(SourceTableState {
                entries: BTreeMap::new(),
                inactive: BTreeSet::new(),
                inactive_events: receiver,
            }),
            inactive_events,
            next_inactive_order: Arc::new(AtomicU64::new(1)),
            limits,
            held_source: Arc::clone(&counters.held_source),
        }
    }

    fn acquire(
        self: &Arc<Self>,
        source: IpAddr,
        now: Instant,
    ) -> Result<SourceLease, TlsAccessFlowAdapterError> {
        let key = SourceKey::from(source);
        // Global no-wait capacity bounds concurrent entrants before this short,
        // synchronous critical section. Mutex contention is internal
        // serialization, not evidence that a configured source limit is full.
        let mut state = self.state.lock().map_err(|_| source_state_unavailable())?;
        drain_inactive_events(&mut state);
        if !state.entries.contains_key(&key) {
            if state.entries.len()
                == usize::try_from(self.limits.source_table_capacity())
                    .map_err(|_| capacity_exhausted())?
            {
                let eviction = find_eviction(&mut state).ok_or_else(capacity_exhausted)?;
                state.entries.remove(&eviction);
            }
            state.entries.insert(
                key,
                SourceEntry {
                    activity: Arc::new(SourceActivity {
                        active: AtomicU16::new(0),
                        inactive_order: AtomicU64::new(0),
                        inactive_event_state: AtomicU8::new(INACTIVE_EVENT_IDLE),
                    }),
                    token_units: u128::from(self.limits.handshake_burst()) * TOKEN_UNIT,
                    last_refill: now,
                },
            );
        }

        let inactive_order = {
            let entry = state.entries.get_mut(&key).ok_or_else(capacity_exhausted)?;
            if entry.activity.active.load(Ordering::Acquire)
                >= self.limits.max_connections_per_source()
            {
                return Err(capacity_exhausted());
            }
            refill_tokens(entry, now, self.limits);
            if entry.token_units < TOKEN_UNIT {
                return Err(TlsAccessFlowAdapterError::new(
                    TlsAccessFlowAdapterStage::Capacity,
                    TlsAccessFlowAdapterFailureKind::RateLimited,
                ));
            }
            entry.token_units -= TOKEN_UNIT;
            entry.activity.inactive_order.load(Ordering::Acquire)
        };
        state.inactive.remove(&(inactive_order, key));
        let entry = state.entries.get_mut(&key).ok_or_else(capacity_exhausted)?;
        entry.activity.active.fetch_add(1, Ordering::AcqRel);
        let activity = Arc::clone(&entry.activity);
        self.held_source.fetch_add(1, Ordering::Relaxed);
        Ok(SourceLease {
            activity,
            inactive_events: self.inactive_events.clone(),
            next_inactive_order: Arc::clone(&self.next_inactive_order),
            held_source: Arc::clone(&self.held_source),
            key,
            released: false,
        })
    }
}

fn drain_inactive_events(state: &mut SourceTableState) -> usize {
    drain_inactive_events_with(state, |_| {})
}

fn drain_inactive_events_with(
    state: &mut SourceTableState,
    mut after_receive: impl FnMut(SourceKey),
) -> usize {
    let mut drained = 0;
    while drained < MAX_INACTIVE_EVENTS_PER_ACQUIRE {
        let Ok(key) = state.inactive_events.try_recv() else {
            break;
        };
        drained += 1;
        let Some(entry) = state.entries.get(&key) else {
            continue;
        };
        if entry
            .activity
            .inactive_event_state
            .compare_exchange(
                INACTIVE_EVENT_QUEUED,
                INACTIVE_EVENT_IDLE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            continue;
        }
        after_receive(key);
        let active = entry.activity.active.load(Ordering::Acquire);
        let order = entry.activity.inactive_order.load(Ordering::Acquire);
        if active == 0 {
            state.inactive.insert((order, key));
        }
    }
    drained
}

fn find_eviction(state: &mut SourceTableState) -> Option<SourceKey> {
    loop {
        let (order, key) = state.inactive.pop_first()?;
        let Some(entry) = state.entries.get(&key) else {
            continue;
        };
        if entry.activity.active.load(Ordering::Acquire) == 0
            && entry.activity.inactive_order.load(Ordering::Acquire) == order
            && entry
                .activity
                .inactive_event_state
                .compare_exchange(
                    INACTIVE_EVENT_IDLE,
                    INACTIVE_EVENT_EVICTING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        {
            return Some(key);
        }
    }
}

fn refill_tokens(entry: &mut SourceEntry, now: Instant, limits: TlsAccessFlowPerSourceLimits) {
    let elapsed = now.saturating_duration_since(entry.last_refill).as_nanos();
    let refill = elapsed.saturating_mul(u128::from(limits.handshakes_per_second()));
    let maximum = u128::from(limits.handshake_burst()) * TOKEN_UNIT;
    entry.token_units = entry.token_units.saturating_add(refill).min(maximum);
    entry.last_refill = now;
}

struct SourceLease {
    activity: Arc<SourceActivity>,
    inactive_events: SyncSender<SourceKey>,
    next_inactive_order: Arc<AtomicU64>,
    held_source: Arc<AtomicU64>,
    key: SourceKey,
    released: bool,
}

impl SourceLease {
    fn release_with(&mut self, before_publish: impl FnOnce()) {
        if self.released {
            return;
        }
        self.released = true;
        self.held_source.fetch_sub(1, Ordering::Relaxed);
        let previous = self.activity.active.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0, "source lease active count underflow");
        if previous == 1 {
            let inactive_order = self.next_inactive_order.fetch_add(1, Ordering::AcqRel);
            self.activity
                .inactive_order
                .store(inactive_order, Ordering::Release);
            if self
                .activity
                .inactive_event_state
                .compare_exchange(
                    INACTIVE_EVENT_IDLE,
                    INACTIVE_EVENT_QUEUED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                before_publish();
                match self.inactive_events.try_send(self.key) {
                    Ok(()) | Err(TrySendError::Disconnected(_)) => {}
                    Err(TrySendError::Full(_)) => {
                        self.activity
                            .inactive_event_state
                            .store(INACTIVE_EVENT_IDLE, Ordering::Release);
                        debug_assert!(false, "bounded source inactive journal overflowed");
                    }
                }
            }
        }
    }
}

impl Drop for SourceLease {
    fn drop(&mut self) {
        self.release_with(|| {});
    }
}

struct StreamLease {
    _source: Option<SourceLease>,
    _active: ActiveCounterLease,
}

impl StreamLease {
    const fn client(active: ActiveCounterLease) -> Self {
        Self {
            _source: None,
            _active: active,
        }
    }

    const fn server(source: Option<SourceLease>, active: ActiveCounterLease) -> Self {
        Self {
            _source: source,
            _active: active,
        }
    }
}

struct SanitizedTlsIo<S> {
    inner: S,
    _lease: StreamLease,
}

impl<S> SanitizedTlsIo<S> {
    const fn new(inner: S, lease: StreamLease) -> Self {
        Self {
            inner,
            _lease: lease,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SanitizedTlsIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_read(context, buffer)
            .map_err(sanitize_stream_error)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SanitizedTlsIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner)
            .poll_write(context, buffer)
            .map_err(sanitize_stream_error)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_flush(context)
            .map_err(sanitize_stream_error)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner)
            .poll_shutdown(context)
            .map_err(sanitize_stream_error)
    }
}

fn sanitize_stream_error(error: io::Error) -> io::Error {
    let truncated = error.kind() == io::ErrorKind::UnexpectedEof;
    drop(error);
    if truncated {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            AccessFlowStreamFailure::Truncation,
        )
    } else {
        io::Error::other(TlsAccessFlowAdapterError::new(
            TlsAccessFlowAdapterStage::Stream,
            TlsAccessFlowAdapterFailureKind::Unavailable,
        ))
    }
}

fn build_client_policy(
    trust: &PreparedTlsClientTrust,
) -> Result<Arc<rustls::ClientConfig>, TlsAccessFlowAdapterError> {
    let provider = Arc::new(ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| configuration_invalid())?;
    let mut policy = trust
        .install_into_rustls_builder(builder)
        .map_err(|_| configuration_invalid())?
        .with_no_client_auth();
    policy.alpn_protocols = vec![ACCESS_FLOW_TLS_ALPN_V2.to_vec()];
    policy.resumption = Resumption::disabled();
    policy.enable_early_data = false;
    policy.enable_secret_extraction = false;
    policy.key_log = Arc::new(NoKeyLog);
    policy.cert_compressors.clear();
    policy.cert_decompressors.clear();
    Ok(Arc::new(policy))
}

fn build_server_policy(
    identity: TlsAccessFlowServerIdentity,
) -> Result<PrivateServerPolicy, TlsAccessFlowAdapterError> {
    build_server_policy_at(identity, UnixTime::now())
}

fn build_server_policy_at(
    identity: TlsAccessFlowServerIdentity,
    now: UnixTime,
) -> Result<PrivateServerPolicy, TlsAccessFlowAdapterError> {
    let provider = Arc::new(ring::default_provider());
    let key = private_key(&identity.private_key)?;
    let signing_key = ring::sign::any_supported_type(&key).map_err(|_| configuration_invalid())?;
    let certificates = identity
        .chain
        .certificates
        .iter()
        .map(|certificate| CertificateDer::from(certificate.to_vec()))
        .collect::<Vec<_>>();
    validate_server_identity(&certificates, now)?;
    let certified_key = CertifiedKey::new(certificates, signing_key);
    certified_key
        .keys_match()
        .map_err(|_| configuration_invalid())?;
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| configuration_invalid())?;
    let mut policy = builder
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified_key)));
    policy.alpn_protocols = vec![
        ACCESS_FLOW_TLS_ALPN_V2.to_vec(),
        ACCESS_FLOW_TLS_ALPN_V1.to_vec(),
    ];
    policy.session_storage = Arc::new(NoServerSessionStorage {});
    policy.send_tls13_tickets = 0;
    policy.max_tls13_tickets = 0;
    policy.max_early_data_size = 0;
    policy.send_half_rtt_data = false;
    policy.enable_secret_extraction = false;
    policy.key_log = Arc::new(NoKeyLog);
    policy.cert_compressors.clear();
    policy.cert_decompressors.clear();
    drop(identity);
    Ok(policy)
}

fn validate_server_identity(
    certificates: &[CertificateDer<'static>],
    now: UnixTime,
) -> Result<(), TlsAccessFlowAdapterError> {
    let parsed = certificates
        .iter()
        .map(|certificate| {
            webpki::EndEntityCert::try_from(certificate).map_err(|_| configuration_invalid())?;
            parse_certificate(certificate.as_ref())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let leaf = parsed.first().ok_or_else(configuration_invalid)?;

    for certificate in &parsed {
        validate_certificate_time(certificate, now)?;
    }
    validate_leaf_usage(leaf)?;
    for (index, issuer) in parsed.iter().enumerate().skip(1) {
        let constraints = validate_ca_usage(issuer)?;
        let subordinate_ca_count = parsed[1..index]
            .iter()
            .filter(|certificate| {
                certificate.tbs_certificate().subject() != certificate.tbs_certificate().issuer()
            })
            .count();
        if constraints
            .path_len_constraint
            .is_some_and(|path_len| usize::from(path_len) < subordinate_ca_count)
        {
            return Err(configuration_invalid());
        }
    }
    for pair in parsed.windows(2) {
        if pair[0].tbs_certificate().issuer() != pair[1].tbs_certificate().subject() {
            return Err(configuration_invalid());
        }
    }

    let leaf_der = certificates.first().ok_or_else(configuration_invalid)?;
    let leaf = webpki::EndEntityCert::try_from(leaf_der).map_err(|_| configuration_invalid())?;
    if certificates.len() > 1 {
        let anchor_der = certificates.last().ok_or_else(configuration_invalid)?;
        let anchor =
            webpki::anchor_from_trusted_cert(anchor_der).map_err(|_| configuration_invalid())?;
        let intermediates = &certificates[1..certificates.len() - 1];
        leaf.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            std::slice::from_ref(&anchor),
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|_| configuration_invalid())?;
    }
    Ok(())
}

/// RFC 5280 certificate decoding that re-encodes validity times exactly as
/// received.
///
/// The default `Rfc5280` profile rewrites pre-2050 `GeneralizedTime` as
/// `UTCTime` when encoding, which would make the exact-DER round trip reject
/// such certificates.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
struct ExactTimeEncoding;

impl Profile for ExactTimeEncoding {
    fn time_encoding(time: Time) -> x509_cert::der::Result<Time> {
        Ok(time)
    }
}

/// A certificate decoded with [`ExactTimeEncoding`].
type Certificate = CertificateInner<ExactTimeEncoding>;

fn parse_certificate(der: &[u8]) -> Result<Certificate, TlsAccessFlowAdapterError> {
    let certificate = Certificate::from_der(der).map_err(|_| configuration_invalid())?;
    if certificate.signature_algorithm() != certificate.tbs_certificate().signature()
        || certificate.to_der().map_err(|_| configuration_invalid())? != der
    {
        return Err(configuration_invalid());
    }
    if let Some(extensions) = certificate.tbs_certificate().extensions() {
        let mut unique = HashSet::with_capacity(extensions.len());
        if extensions
            .iter()
            .any(|extension| !unique.insert(extension.extn_id))
        {
            return Err(configuration_invalid());
        }
    }
    Ok(certificate)
}

fn validate_certificate_time(
    certificate: &Certificate,
    now: UnixTime,
) -> Result<(), TlsAccessFlowAdapterError> {
    let not_before = certificate
        .tbs_certificate()
        .validity()
        .not_before
        .to_unix_duration()
        .as_secs();
    let not_after = certificate
        .tbs_certificate()
        .validity()
        .not_after
        .to_unix_duration()
        .as_secs();
    let now = now.as_secs();
    if not_before > not_after || now < not_before || now > not_after {
        return Err(configuration_invalid());
    }
    Ok(())
}

fn validate_leaf_usage(certificate: &Certificate) -> Result<(), TlsAccessFlowAdapterError> {
    let constraints = certificate
        .tbs_certificate()
        .get_extension::<BasicConstraints>()
        .map_err(|_| configuration_invalid())?;
    if constraints
        .as_ref()
        .is_some_and(|(_, constraints)| constraints.ca || constraints.path_len_constraint.is_some())
    {
        return Err(configuration_invalid());
    }
    let usage = certificate
        .tbs_certificate()
        .get_extension::<KeyUsage>()
        .map_err(|_| configuration_invalid())?;
    if usage
        .as_ref()
        .is_some_and(|(_, usage)| !usage.digital_signature())
    {
        return Err(configuration_invalid());
    }
    let extended_usage = certificate
        .tbs_certificate()
        .get_extension::<ExtendedKeyUsage>()
        .map_err(|_| configuration_invalid())?;
    if extended_usage
        .as_ref()
        .is_some_and(|(_, usage)| !usage.0.contains(&SERVER_AUTH_OID))
    {
        return Err(configuration_invalid());
    }
    Ok(())
}

fn validate_ca_usage(
    certificate: &Certificate,
) -> Result<BasicConstraints, TlsAccessFlowAdapterError> {
    let constraints = certificate
        .tbs_certificate()
        .get_extension::<BasicConstraints>()
        .map_err(|_| configuration_invalid())?
        .ok_or_else(configuration_invalid)?;
    if !constraints.1.ca {
        return Err(configuration_invalid());
    }
    let usage = certificate
        .tbs_certificate()
        .get_extension::<KeyUsage>()
        .map_err(|_| configuration_invalid())?;
    if usage
        .as_ref()
        .is_some_and(|(_, usage)| !usage.key_cert_sign())
    {
        return Err(configuration_invalid());
    }
    let extended_usage = certificate
        .tbs_certificate()
        .get_extension::<ExtendedKeyUsage>()
        .map_err(|_| configuration_invalid())?;
    if extended_usage
        .as_ref()
        .is_some_and(|(_, usage)| !usage.0.contains(&SERVER_AUTH_OID))
    {
        return Err(configuration_invalid());
    }
    Ok(constraints.1)
}

fn private_key(
    private_key: &TlsAccessFlowPrivateKey,
) -> Result<PrivateKeyDer<'_>, TlsAccessFlowAdapterError> {
    PrivateKeyDer::try_from(private_key.0.as_slice()).map_err(|_| configuration_invalid())
}

fn private_server_name(
    server_name: &crate::TlsAccessFlowServerName,
) -> Result<ServerName<'static>, TlsAccessFlowAdapterError> {
    match server_name.host() {
        TlsAccessFlowHost(crate::TlsAccessFlowHostValue::Dns(name)) => {
            ServerName::try_from(name.to_string()).map_err(|_| configuration_invalid())
        }
        TlsAccessFlowHost(crate::TlsAccessFlowHostValue::Ip(address)) => Ok((*address).into()),
    }
}

fn negotiated_facts(
    connection: &rustls::CommonState,
) -> Result<TlsAccessFlowChannelFacts, TlsAccessFlowAdapterError> {
    let wire_version = match connection.alpn_protocol() {
        Some(ACCESS_FLOW_TLS_ALPN_V1) => AccessFlowWireVersion::One,
        Some(ACCESS_FLOW_TLS_ALPN_V2) => AccessFlowWireVersion::Two,
        _ => return Err(alpn_mismatch()),
    };
    if connection.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || !matches!(
            connection.handshake_kind(),
            Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
        )
    {
        return Err(handshake_protocol());
    }
    let suite = connection
        .negotiated_cipher_suite()
        .ok_or_else(handshake_protocol)?
        .suite();
    let suite = match suite {
        CipherSuite::TLS13_AES_256_GCM_SHA384 => TlsAccessFlowCipherSuite::Aes256GcmSha384,
        CipherSuite::TLS13_AES_128_GCM_SHA256 => TlsAccessFlowCipherSuite::Aes128GcmSha256,
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => {
            TlsAccessFlowCipherSuite::Chacha20Poly1305Sha256
        }
        _ => return Err(handshake_protocol()),
    };
    Ok(TlsAccessFlowChannelFacts::new(suite, wire_version))
}

async fn run_client_until<T, E>(
    context: AccessFlowConnectContext<'_>,
    stage: TlsAccessFlowAdapterStage,
    operation: impl std::future::Future<Output = Result<T, E>>,
    map_error: impl FnOnce(E) -> TlsAccessFlowAdapterError,
) -> Result<T, TlsAccessFlowAdapterError> {
    run_until(
        context.deadline(),
        context.cancellation(),
        operation,
        stage,
        map_error,
    )
    .await
}

async fn run_server_until<T, E>(
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
    operation: impl std::future::Future<Output = Result<T, E>>,
    map_error: impl FnOnce(E) -> TlsAccessFlowAdapterError,
) -> Result<T, TlsAccessFlowAdapterError> {
    run_until(
        deadline,
        cancellation,
        operation,
        TlsAccessFlowAdapterStage::TlsHandshake,
        map_error,
    )
    .await
}

async fn run_until<T, E>(
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
    operation: impl std::future::Future<Output = Result<T, E>>,
    stage: TlsAccessFlowAdapterStage,
    map_error: impl FnOnce(E) -> TlsAccessFlowAdapterError,
) -> Result<T, TlsAccessFlowAdapterError> {
    if cancellation.is_cancelled() {
        return Err(TlsAccessFlowAdapterError::new(
            stage,
            TlsAccessFlowAdapterFailureKind::Cancelled,
        ));
    }
    if Instant::now() >= deadline {
        return Err(TlsAccessFlowAdapterError::new(
            stage,
            TlsAccessFlowAdapterFailureKind::DeadlineExceeded,
        ));
    }
    let cancelled = cancellation.cancelled();
    let elapsed = tokio::time::sleep_until(TokioInstant::from_std(deadline));
    tokio::pin!(cancelled);
    tokio::pin!(elapsed);
    tokio::pin!(operation);
    tokio::select! {
        biased;
        () = &mut cancelled => Err(TlsAccessFlowAdapterError::new(
            stage,
            TlsAccessFlowAdapterFailureKind::Cancelled,
        )),
        () = &mut elapsed => Err(TlsAccessFlowAdapterError::new(
            stage,
            TlsAccessFlowAdapterFailureKind::DeadlineExceeded,
        )),
        result = &mut operation => result.map_err(map_error),
    }
}

fn classify_tls_handshake_io(error: io::Error) -> TlsAccessFlowAdapterError {
    let classified = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<rustls::Error>())
        .map_or_else(handshake_protocol, |tls_error| match tls_error {
            rustls::Error::InvalidCertificate(_) | rustls::Error::InvalidCertRevocationList(_) => {
                TlsAccessFlowAdapterError::new(
                    TlsAccessFlowAdapterStage::TlsHandshake,
                    TlsAccessFlowAdapterFailureKind::Authentication,
                )
            }
            rustls::Error::NoApplicationProtocol
            | rustls::Error::AlertReceived(rustls::AlertDescription::NoApplicationProtocol) => {
                alpn_mismatch()
            }
            _ => handshake_protocol(),
        });
    drop(error);
    classified
}

fn map_relay_failure(error: TlsAccessFlowAdapterError) -> AccessFlowChannelFailure {
    match (error.stage, error.kind) {
        (_, TlsAccessFlowAdapterFailureKind::DeadlineExceeded) => {
            AccessFlowChannelFailure::DeadlineExceeded
        }
        (_, TlsAccessFlowAdapterFailureKind::Cancelled) => AccessFlowChannelFailure::Cancelled,
        (TlsAccessFlowAdapterStage::Dns, _) => AccessFlowChannelFailure::DnsUnavailable,
        (TlsAccessFlowAdapterStage::TcpConnect | TlsAccessFlowAdapterStage::TcpAccept, _) => {
            AccessFlowChannelFailure::TcpUnavailable
        }
        (TlsAccessFlowAdapterStage::Alpn, _) => AccessFlowChannelFailure::AlpnMismatch,
        (
            TlsAccessFlowAdapterStage::TlsHandshake,
            TlsAccessFlowAdapterFailureKind::Authentication,
        ) => AccessFlowChannelFailure::TlsAuthentication,
        (TlsAccessFlowAdapterStage::TlsHandshake, _) => AccessFlowChannelFailure::TlsHandshake,
        (_, TlsAccessFlowAdapterFailureKind::ResourceExhausted) => {
            AccessFlowChannelFailure::ResourceExhausted
        }
        (TlsAccessFlowAdapterStage::Configuration, _) => AccessFlowChannelFailure::InvalidEndpoint,
        _ => AccessFlowChannelFailure::Unavailable,
    }
}

fn invalid_resolved_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_unspecified()
                || address.is_multicast()
                || address.is_broadcast()
                || address.is_link_local()
        }
        IpAddr::V6(address) => {
            address.is_unspecified()
                || address.is_multicast()
                || address.is_unicast_link_local()
                || address.to_ipv4_mapped().is_some()
        }
    }
}

const fn configuration_invalid() -> TlsAccessFlowAdapterError {
    TlsAccessFlowAdapterError::new(
        TlsAccessFlowAdapterStage::Configuration,
        TlsAccessFlowAdapterFailureKind::InvalidMaterial,
    )
}

const fn invalid_resolution() -> TlsAccessFlowAdapterError {
    TlsAccessFlowAdapterError::new(
        TlsAccessFlowAdapterStage::Dns,
        TlsAccessFlowAdapterFailureKind::InvalidResolution,
    )
}

const fn tcp_unavailable() -> TlsAccessFlowAdapterError {
    TlsAccessFlowAdapterError::new(
        TlsAccessFlowAdapterStage::TcpConnect,
        TlsAccessFlowAdapterFailureKind::Unavailable,
    )
}

const fn tcp_accept_unavailable() -> TlsAccessFlowAdapterError {
    TlsAccessFlowAdapterError::new(
        TlsAccessFlowAdapterStage::TcpAccept,
        TlsAccessFlowAdapterFailureKind::Unavailable,
    )
}

const fn tcp_accept_resource_exhausted() -> TlsAccessFlowAdapterError {
    TlsAccessFlowAdapterError::new(
        TlsAccessFlowAdapterStage::TcpAccept,
        TlsAccessFlowAdapterFailureKind::ResourceExhausted,
    )
}

const fn tcp_accept_cancelled() -> TlsAccessFlowAdapterError {
    TlsAccessFlowAdapterError::new(
        TlsAccessFlowAdapterStage::TcpAccept,
        TlsAccessFlowAdapterFailureKind::Cancelled,
    )
}

const fn capacity_exhausted() -> TlsAccessFlowAdapterError {
    TlsAccessFlowAdapterError::new(
        TlsAccessFlowAdapterStage::Capacity,
        TlsAccessFlowAdapterFailureKind::ResourceExhausted,
    )
}

const fn source_state_unavailable() -> TlsAccessFlowAdapterError {
    TlsAccessFlowAdapterError::new(
        TlsAccessFlowAdapterStage::Capacity,
        TlsAccessFlowAdapterFailureKind::Unavailable,
    )
}

const fn handshake_deadline() -> TlsAccessFlowAdapterError {
    TlsAccessFlowAdapterError::new(
        TlsAccessFlowAdapterStage::TlsHandshake,
        TlsAccessFlowAdapterFailureKind::DeadlineExceeded,
    )
}

const fn handshake_protocol() -> TlsAccessFlowAdapterError {
    TlsAccessFlowAdapterError::new(
        TlsAccessFlowAdapterStage::TlsHandshake,
        TlsAccessFlowAdapterFailureKind::Protocol,
    )
}

const fn alpn_mismatch() -> TlsAccessFlowAdapterError {
    TlsAccessFlowAdapterError::new(
        TlsAccessFlowAdapterStage::Alpn,
        TlsAccessFlowAdapterFailureKind::AlpnMismatch,
    )
}

impl From<TlsAccessFlowContractError> for TlsAccessFlowAdapterError {
    fn from(error: TlsAccessFlowContractError) -> Self {
        match error {
            TlsAccessFlowContractError::ResourceOverflow => Self::new(
                TlsAccessFlowAdapterStage::Configuration,
                TlsAccessFlowAdapterFailureKind::ResourceExhausted,
            ),
            _ => configuration_invalid(),
        }
    }
}

#[cfg(test)]
mod tests;
