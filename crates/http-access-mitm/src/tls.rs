//! Private inbound TLS termination behind a transport-neutral boundary.

mod identity;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http_access_types::{CanonicalHost, ContractError, HttpProtocol, HttpProtocolSet, StableId};
use http_access_url::{
    CanonicalConnectTarget, canonicalize_tls_server_name, reconcile_connect_sni,
};
use rustls::server::Acceptor as RustlsAcceptor;
use rustls_pki_types::UnixTime;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::LazyConfigAcceptor;

use crate::{
    MitmAdmissionDenial, MitmError, MitmIdentityManager, MitmWallClock, SystemMitmWallClock,
    TrustedIdentityFiles,
};
use identity::{IdentityError, TlsIdentity};

/// Maximum number of static identities retained by one TLS acceptor.
pub const MAX_STATIC_TLS_IDENTITIES: usize = 64;
/// Maximum number of exact DNS SNI mappings retained by one TLS acceptor.
pub const MAX_STATIC_TLS_SERVER_NAMES: usize = 256;

/// A consuming, transport-neutral byte stream accepted for MITM TLS.
///
/// Implementations transfer sole stream ownership to an accept operation. The
/// shared TLS boundary exposes no operation that can recover the raw stream.
pub trait MitmTransport: Send + 'static {
    /// Attempts to read bytes into the bounded caller-provided buffer.
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<usize>>;

    /// Attempts to write bytes from the bounded caller-provided buffer.
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>>;

    /// Attempts to flush all buffered output.
    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Attempts to shut down the write side of the transport.
    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>>;
}

/// A sanitized inbound TLS activation or handshake failure.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum MitmTlsError {
    /// Static or generated certificate/key material is invalid.
    #[error("TLS identity is invalid")]
    InvalidIdentity,
    /// A presented TLS server name cannot be canonicalized.
    #[error("TLS server name is invalid")]
    InvalidServerName,
    /// The ingress mode requires a TLS server name but none was presented.
    #[error("TLS server name is required")]
    MissingServerName,
    /// A presented TLS server name disagrees with the authoritative target.
    #[error("TLS server name does not match the authoritative target")]
    ServerNameMismatch,
    /// The negotiated application protocol is not enabled.
    #[error("TLS application protocol is not enabled")]
    ApplicationProtocol,
    /// The absolute handshake deadline elapsed.
    #[error("TLS handshake deadline elapsed")]
    DeadlineExceeded,
    /// The identity manager is shutting down.
    #[error("TLS identity manager is shutting down")]
    ShuttingDown,
    /// Bounded identity activation capacity was exhausted.
    #[error("TLS identity activation capacity is exhausted")]
    CapacityExceeded(MitmAdmissionDenial),
    /// The owned transport failed.
    #[error("TLS transport failed")]
    Transport,
    /// The peer or private TLS engine rejected the handshake.
    #[error("TLS handshake failed")]
    Handshake,
}

/// Stable phase of a transparent-SNI TLS activation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MitmTlsSniFailurePhase {
    /// Reading or validating the peer's TLS `ClientHello`.
    ClientHello,
    /// Acquiring and activating the generated server identity.
    Identity,
    /// Completing the TLS handshake after identity selection.
    Handshake,
}

/// Sanitized transparent-SNI TLS activation failure with validated context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MitmTlsSniFailure {
    phase: MitmTlsSniFailurePhase,
    error: MitmTlsError,
    server_name: Option<CanonicalHost>,
}

impl MitmTlsSniFailure {
    const fn new(
        phase: MitmTlsSniFailurePhase,
        error: MitmTlsError,
        server_name: Option<CanonicalHost>,
    ) -> Self {
        Self {
            phase,
            error,
            server_name,
        }
    }

    /// Returns the stable activation phase.
    #[must_use]
    pub const fn phase(&self) -> MitmTlsSniFailurePhase {
        self.phase
    }

    /// Returns the sanitized failure category.
    #[must_use]
    pub const fn error(&self) -> MitmTlsError {
        self.error
    }

    /// Returns the canonical validated SNI when validation completed.
    #[must_use]
    pub const fn server_name(&self) -> Option<&CanonicalHost> {
        self.server_name.as_ref()
    }
}

impl fmt::Display for MitmTlsSniFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("transparent TLS activation failed")
    }
}

impl std::error::Error for MitmTlsSniFailure {}

/// A checked stable identifier for one static TLS identity.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StaticTlsIdentityId(StableId);

impl StaticTlsIdentityId {
    /// Checks and owns a stable identity identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidIdentifier`] for an invalid identifier.
    pub fn new(value: impl Into<String>) -> Result<Self, ContractError> {
        StableId::new(value).map(Self)
    }

    /// Returns the checked identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for StaticTlsIdentityId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StaticTlsIdentityId")
            .field("id", &self.0)
            .finish()
    }
}

/// A validated, named static data-plane TLS identity.
///
/// Construction consumes hardened opened file handles and retains neither
/// authored paths nor an exportable private key.
pub struct StaticTlsIdentity {
    id: StaticTlsIdentityId,
    identity: TlsIdentity,
}

impl StaticTlsIdentity {
    /// Reads, parses, and cryptographically matches an opened identity pair.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when bounded material is unreadable,
    /// malformed, unsupported, duplicated, or mismatched.
    pub fn from_files(
        id: StaticTlsIdentityId,
        files: TrustedIdentityFiles,
    ) -> Result<Self, MitmTlsError> {
        TlsIdentity::from_files(files)
            .map(|identity| Self { id, identity })
            .map_err(map_identity_error)
    }

    /// Returns the stable identity identifier.
    #[must_use]
    pub const fn id(&self) -> &StaticTlsIdentityId {
        &self.id
    }

    /// Validates this identity at trusted wall time and activates it for reuse.
    ///
    /// The returned opaque handle may be cloned into multiple immutable
    /// listener selectors without reopening the authored identity files.
    /// Reopening changed files or revalidating certificate time windows
    /// requires activating a newly loaded identity; cloning a retained handle
    /// does neither.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when trusted wall time is unavailable or a
    /// certificate is not currently valid.
    pub fn activate(self) -> Result<ActivatedStaticTlsIdentity, MitmTlsError> {
        let unix_seconds = SystemMitmWallClock
            .unix_seconds()
            .map_err(|_| MitmTlsError::InvalidIdentity)?;
        let unix_seconds =
            u64::try_from(unix_seconds).map_err(|_| MitmTlsError::InvalidIdentity)?;
        self.activate_at(UnixTime::since_unix_epoch(Duration::from_secs(
            unix_seconds,
        )))
    }

    fn activate_at(self, now: UnixTime) -> Result<ActivatedStaticTlsIdentity, MitmTlsError> {
        self.identity.validate_at(now).map_err(map_identity_error)?;
        Ok(ActivatedStaticTlsIdentity {
            id: self.id,
            identity: Arc::new(self.identity),
        })
    }
}

impl fmt::Debug for StaticTlsIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("StaticTlsIdentity([REDACTED])")
    }
}

/// An opaque activated static TLS identity that is safe to reuse across
/// immutable listener selectors.
#[derive(Clone)]
pub struct ActivatedStaticTlsIdentity {
    id: StaticTlsIdentityId,
    identity: Arc<TlsIdentity>,
}

impl ActivatedStaticTlsIdentity {
    /// Returns the stable identity identifier.
    #[must_use]
    pub const fn id(&self) -> &StaticTlsIdentityId {
        &self.id
    }
}

impl fmt::Debug for ActivatedStaticTlsIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ActivatedStaticTlsIdentity([REDACTED])")
    }
}

#[derive(Clone)]
struct SelectedStaticTlsIdentity {
    id: StaticTlsIdentityId,
    config: Arc<rustls::ServerConfig>,
}

/// An immutable static inbound TLS identity registry and SNI selector.
pub struct StaticTlsAcceptor {
    default: SelectedStaticTlsIdentity,
    by_server_name: HashMap<CanonicalHost, SelectedStaticTlsIdentity>,
    protocols: HttpProtocolSet,
}

impl StaticTlsAcceptor {
    /// Builds a bounded immutable listener selector from activated identities.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when an identity or mapping limit is exceeded;
    /// identity IDs or SNI names are duplicated; a mapping references a missing
    /// identity; an additional identity is unreferenced; an SNI key is not a
    /// canonical DNS name; a mapped leaf certificate does not cover its exact
    /// SNI; or private TLS configuration rejects an identity.
    pub fn new(
        default_identity: ActivatedStaticTlsIdentity,
        additional_identities: Vec<ActivatedStaticTlsIdentity>,
        server_names: Vec<(CanonicalHost, StaticTlsIdentityId)>,
        protocols: HttpProtocolSet,
    ) -> Result<Self, MitmTlsError> {
        let identity_count = additional_identities
            .len()
            .checked_add(1)
            .ok_or(MitmTlsError::InvalidIdentity)?;
        if identity_count > MAX_STATIC_TLS_IDENTITIES
            || server_names.len() > MAX_STATIC_TLS_SERVER_NAMES
        {
            return Err(MitmTlsError::InvalidIdentity);
        }

        let default_id = default_identity.id.clone();
        let mut identities = HashMap::with_capacity(identity_count);
        identities.insert(default_id.clone(), default_identity.identity);
        for identity in additional_identities {
            if identities.insert(identity.id, identity.identity).is_some() {
                return Err(MitmTlsError::InvalidIdentity);
            }
        }

        let mut mappings = HashMap::with_capacity(server_names.len());
        let mut referenced = HashSet::with_capacity(identity_count);
        referenced.insert(default_id.clone());
        for (server_name, identity_id) in server_names {
            if server_name.as_str().parse::<IpAddr>().is_ok()
                || mappings
                    .insert(server_name.clone(), identity_id.clone())
                    .is_some()
                || !identities.contains_key(&identity_id)
            {
                return Err(MitmTlsError::InvalidIdentity);
            }
            referenced.insert(identity_id);
        }
        if referenced.len() != identities.len() {
            return Err(MitmTlsError::InvalidIdentity);
        }

        for (server_name, identity_id) in &mappings {
            identities
                .get(identity_id)
                .ok_or(MitmTlsError::InvalidIdentity)?
                .covers_dns_name(server_name.as_str())
                .map_err(map_identity_error)?;
        }

        let mut active = HashMap::with_capacity(identity_count);
        for (identity_id, identity) in identities {
            let config = identity
                .server_config(&protocols)
                .map_err(map_identity_error)?;
            active.insert(
                identity_id.clone(),
                SelectedStaticTlsIdentity {
                    id: identity_id,
                    config: Arc::new(config),
                },
            );
        }
        let default = active
            .get(&default_id)
            .cloned()
            .ok_or(MitmTlsError::InvalidIdentity)?;
        let by_server_name = mappings
            .into_iter()
            .map(|(server_name, identity_id)| {
                active
                    .get(&identity_id)
                    .cloned()
                    .map(|identity| (server_name, identity))
                    .ok_or(MitmTlsError::InvalidIdentity)
            })
            .collect::<Result<HashMap<_, _>, _>>()?;
        Ok(Self {
            default,
            by_server_name,
            protocols,
        })
    }

    /// Returns the exact ordered HTTP protocol set advertised by this acceptor.
    #[must_use]
    pub const fn protocols(&self) -> &HttpProtocolSet {
        &self.protocols
    }

    /// Consumes one transport and completes a static TLS handshake before the
    /// absolute deadline.
    ///
    /// # Errors
    ///
    /// Returns a sanitized transport, server-name, protocol, deadline, or
    /// handshake error. Dropping this future drops the solely owned transport.
    pub async fn accept(
        &self,
        transport: Box<dyn MitmTransport>,
        deadline: Instant,
    ) -> Result<MitmTlsSession, MitmTlsError> {
        accept_before(deadline, async {
            let start = read_client_hello(transport).await?;
            let sni = canonical_sni(&start, false)?;
            let selected = sni
                .as_ref()
                .and_then(|server_name| self.by_server_name.get(server_name))
                .unwrap_or(&self.default);
            finish_handshake(
                start,
                Arc::clone(&selected.config),
                &self.protocols,
                sni,
                Some(selected.id.clone()),
            )
            .await
        })
        .await
    }
}

impl fmt::Debug for StaticTlsAcceptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StaticTlsAcceptor")
            .field("protocols", &self.protocols)
            .field("server_name_count", &self.by_server_name.len())
            .field("identities", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// A dynamic MITM TLS acceptor backed by one bounded identity manager.
pub struct MitmTlsAcceptor {
    manager: Arc<MitmIdentityManager>,
    protocols: HttpProtocolSet,
}

/// A single-use CONNECT TLS acceptor prepared before tunnel publication.
///
/// Identity acquisition and TLS configuration are complete at construction.
/// The stored absolute deadline covers both preparation and the later
/// `ClientHello`/final-handshake work, so publishing the outer CONNECT response
/// cannot move identity failure past the response boundary or reset the
/// handshake budget.
pub struct PreparedConnectTlsAcceptor {
    target: CanonicalConnectTarget,
    config: Arc<rustls::ServerConfig>,
    protocols: HttpProtocolSet,
    deadline: Instant,
}

impl MitmTlsAcceptor {
    /// Binds a dynamic identity manager to an exact ordered protocol set.
    #[must_use]
    pub const fn new(manager: Arc<MitmIdentityManager>, protocols: HttpProtocolSet) -> Self {
        Self { manager, protocols }
    }

    /// Returns the exact ordered HTTP protocol set advertised by this acceptor.
    #[must_use]
    pub const fn protocols(&self) -> &HttpProtocolSet {
        &self.protocols
    }

    /// Prepares one CONNECT target before the successful outer response is
    /// published.
    ///
    /// # Errors
    ///
    /// Returns a sanitized identity, deadline, shutdown, or capacity error.
    /// The returned single-use acceptor retains the same absolute deadline for
    /// its later `ClientHello` and final handshake.
    pub async fn prepare_connect(
        &self,
        target: &CanonicalConnectTarget,
        deadline: Instant,
    ) -> Result<PreparedConnectTlsAcceptor, MitmTlsError> {
        if deadline <= Instant::now() {
            return Err(MitmTlsError::DeadlineExceeded);
        }
        let identity = self
            .manager
            .identity_for_host(target.authority().host().clone(), deadline)
            .await
            .map_err(|error| map_manager_error(&error))?;
        let config = TlsIdentity::from_managed(&identity)
            .and_then(|identity| identity.server_config(&self.protocols))
            .map_err(map_identity_error)?;
        if deadline <= Instant::now() {
            return Err(MitmTlsError::DeadlineExceeded);
        }
        Ok(PreparedConnectTlsAcceptor {
            target: target.clone(),
            config: Arc::new(config),
            protocols: self.protocols.clone(),
            deadline,
        })
    }

    /// Consumes a transparent TLS transport and issues for its required SNI.
    ///
    /// # Errors
    ///
    /// Returns a sanitized transport, server-name, identity, protocol,
    /// deadline, shutdown, capacity, or handshake error.
    pub async fn accept_sni(
        &self,
        transport: Box<dyn MitmTransport>,
        deadline: Instant,
    ) -> Result<MitmTlsSession, MitmTlsSniFailure> {
        let start = run_sni_phase(
            deadline,
            MitmTlsSniFailurePhase::ClientHello,
            None,
            read_client_hello(transport),
        )
        .await?;
        let sni = canonical_sni(&start, true).map_err(|error| {
            MitmTlsSniFailure::new(MitmTlsSniFailurePhase::ClientHello, error, None)
        })?;
        let host = sni.clone().ok_or_else(|| {
            MitmTlsSniFailure::new(
                MitmTlsSniFailurePhase::ClientHello,
                MitmTlsError::MissingServerName,
                None,
            )
        })?;
        validate_client_hello_protocol(&start, &self.protocols).map_err(|error| {
            MitmTlsSniFailure::new(
                MitmTlsSniFailurePhase::ClientHello,
                error,
                Some(host.clone()),
            )
        })?;
        let identity = self
            .manager
            .identity_for_host(host.clone(), deadline)
            .await
            .map_err(|error| {
                MitmTlsSniFailure::new(
                    MitmTlsSniFailurePhase::Identity,
                    map_manager_error(&error),
                    Some(host.clone()),
                )
            })?;
        let config = TlsIdentity::from_managed(&identity)
            .and_then(|identity| identity.server_config(&self.protocols))
            .map_err(|error| {
                MitmTlsSniFailure::new(
                    MitmTlsSniFailurePhase::Identity,
                    map_identity_error(error),
                    Some(host.clone()),
                )
            })?;
        run_sni_phase(
            deadline,
            MitmTlsSniFailurePhase::Handshake,
            Some(host),
            finish_handshake(start, Arc::new(config), &self.protocols, sni, None),
        )
        .await
    }
}

impl PreparedConnectTlsAcceptor {
    /// Consumes the prepared acceptor and CONNECT transport to complete the
    /// handshake under the preparation deadline.
    ///
    /// # Errors
    ///
    /// Returns a sanitized transport, server-name, mismatch, protocol,
    /// deadline, or handshake error. Identity acquisition cannot occur here.
    pub async fn accept(
        self,
        transport: Box<dyn MitmTransport>,
    ) -> Result<MitmTlsSession, MitmTlsError> {
        accept_before(self.deadline, async {
            let start = read_client_hello(transport).await?;
            let sni = canonical_sni(&start, false)?;
            reconcile_connect_sni(&self.target, sni.as_ref())
                .map_err(|_| MitmTlsError::ServerNameMismatch)?;
            validate_client_hello_protocol(&start, &self.protocols)?;
            finish_handshake(start, self.config, &self.protocols, sni, None).await
        })
        .await
    }
}

impl fmt::Debug for MitmTlsAcceptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MitmTlsAcceptor")
            .field("manager", &"MitmIdentityManager(..)")
            .field("protocols", &self.protocols)
            .finish()
    }
}

impl fmt::Debug for PreparedConnectTlsAcceptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedConnectTlsAcceptor")
            .field("target", &"[REDACTED]")
            .field("protocols", &self.protocols)
            .field("deadline", &self.deadline)
            .field("config", &"[REDACTED]")
            .finish()
    }
}

/// An opaque accepted TLS session with checked neutral protocol facts.
pub struct MitmTlsSession {
    stream: Pin<Box<tokio_rustls::server::TlsStream<TransportIo>>>,
    protocol: HttpProtocol,
    sni: Option<CanonicalHost>,
    static_identity_id: Option<StaticTlsIdentityId>,
}

impl MitmTlsSession {
    /// Returns the selected HTTP application protocol.
    #[must_use]
    pub const fn protocol(&self) -> HttpProtocol {
        self.protocol
    }

    /// Returns the canonical presented SNI, when the client supplied one.
    #[must_use]
    pub const fn sni(&self) -> Option<&CanonicalHost> {
        self.sni.as_ref()
    }

    /// Returns the selected static identity, or `None` for dynamic MITM TLS.
    #[must_use]
    pub const fn static_identity_id(&self) -> Option<&StaticTlsIdentityId> {
        self.static_identity_id.as_ref()
    }

    /// Attempts to read plaintext into the bounded caller-provided buffer.
    pub fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut read_buffer = ReadBuf::new(buffer);
        match self.stream.as_mut().poll_read(context, &mut read_buffer) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buffer.filled().len())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Attempts to write plaintext from the bounded caller-provided buffer.
    pub fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.stream.as_mut().poll_write(context, buffer)
    }

    /// Attempts to flush all buffered TLS output.
    pub fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.as_mut().poll_flush(context)
    }

    /// Attempts to send close-notify and shut down the owned transport.
    pub fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.stream.as_mut().poll_shutdown(context)
    }
}

impl fmt::Debug for MitmTlsSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MitmTlsSession")
            .field("protocol", &self.protocol)
            .field("sni", &self.sni)
            .field("static_identity_id", &self.static_identity_id)
            .field("stream", &"[OPAQUE]")
            .finish()
    }
}

struct TransportIo {
    inner: Pin<Box<dyn MitmTransport>>,
}

#[derive(Debug)]
struct TransportIoError(io::Error);

impl fmt::Display for TransportIoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("owned transport I/O failed")
    }
}

impl std::error::Error for TransportIoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl TransportIo {
    fn new(transport: Box<dyn MitmTransport>) -> Self {
        Self {
            inner: Box::into_pin(transport),
        }
    }
}

impl AsyncRead for TransportIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let destination = buffer.initialize_unfilled();
        if destination.is_empty() {
            return Poll::Ready(Ok(()));
        }
        match self.inner.as_mut().poll_read(context, destination) {
            Poll::Ready(Ok(read)) if read <= destination.len() => {
                buffer.advance(read);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Err(tag_transport_error(io::Error::new(
                io::ErrorKind::InvalidData,
                "transport returned an invalid read length",
            )))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(tag_transport_error(error))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for TransportIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.inner.as_mut().poll_write(context, buffer) {
            Poll::Ready(Ok(0)) if !buffer.is_empty() => Poll::Ready(Err(tag_transport_error(
                io::Error::new(io::ErrorKind::WriteZero, "transport made no write progress"),
            ))),
            Poll::Ready(Ok(written)) if written <= buffer.len() => Poll::Ready(Ok(written)),
            Poll::Ready(Ok(_)) => Poll::Ready(Err(tag_transport_error(io::Error::new(
                io::ErrorKind::InvalidData,
                "transport returned an invalid write length",
            )))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(tag_transport_error(error))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut().poll_flush(context) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(tag_transport_error(error))),
            result => result,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut().poll_shutdown(context) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(tag_transport_error(error))),
            result => result,
        }
    }
}

fn tag_transport_error(error: io::Error) -> io::Error {
    let kind = error.kind();
    io::Error::new(kind, TransportIoError(error))
}

async fn read_client_hello(
    transport: Box<dyn MitmTransport>,
) -> Result<tokio_rustls::StartHandshake<TransportIo>, MitmTlsError> {
    LazyConfigAcceptor::new(RustlsAcceptor::default(), TransportIo::new(transport))
        .await
        .map_err(|error| map_io_error(&error))
}

fn canonical_sni(
    start: &tokio_rustls::StartHandshake<TransportIo>,
    required: bool,
) -> Result<Option<CanonicalHost>, MitmTlsError> {
    let client_hello = start.client_hello();
    let raw = client_hello.server_name();
    match raw {
        Some(raw) => canonicalize_tls_server_name(raw)
            .map(Some)
            .map_err(|_| MitmTlsError::InvalidServerName),
        None if required => Err(MitmTlsError::MissingServerName),
        None => Ok(None),
    }
}

fn validate_client_hello_protocol(
    start: &tokio_rustls::StartHandshake<TransportIo>,
    configured: &HttpProtocolSet,
) -> Result<(), MitmTlsError> {
    let enabled = configured.protocols();
    let client_hello = start.client_hello();
    match client_hello.alpn() {
        Some(mut offered) => {
            if offered.any(|protocol| {
                (protocol == b"h2" && enabled.contains(&HttpProtocol::Http2))
                    || (protocol == b"http/1.1" && enabled.contains(&HttpProtocol::Http1))
            }) {
                Ok(())
            } else {
                Err(MitmTlsError::ApplicationProtocol)
            }
        }
        None if enabled.contains(&HttpProtocol::Http1) => Ok(()),
        None => Err(MitmTlsError::ApplicationProtocol),
    }
}

async fn finish_handshake(
    start: tokio_rustls::StartHandshake<TransportIo>,
    config: Arc<rustls::ServerConfig>,
    protocols: &HttpProtocolSet,
    sni: Option<CanonicalHost>,
    static_identity_id: Option<StaticTlsIdentityId>,
) -> Result<MitmTlsSession, MitmTlsError> {
    let stream = start
        .into_stream(config)
        .await
        .map_err(|error| map_io_error(&error))?;
    let protocol = select_protocol(stream.get_ref().1.alpn_protocol(), protocols)?;
    Ok(MitmTlsSession {
        stream: Box::pin(stream),
        protocol,
        sni,
        static_identity_id,
    })
}

async fn accept_before<F>(deadline: Instant, operation: F) -> Result<MitmTlsSession, MitmTlsError>
where
    F: Future<Output = Result<MitmTlsSession, MitmTlsError>>,
{
    if deadline <= Instant::now() {
        return Err(MitmTlsError::DeadlineExceeded);
    }
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), operation)
        .await
        .map_err(|_| MitmTlsError::DeadlineExceeded)?
}

async fn run_sni_phase<T, F>(
    deadline: Instant,
    phase: MitmTlsSniFailurePhase,
    server_name: Option<CanonicalHost>,
    operation: F,
) -> Result<T, MitmTlsSniFailure>
where
    F: Future<Output = Result<T, MitmTlsError>>,
{
    if deadline <= Instant::now() {
        return Err(MitmTlsSniFailure::new(
            phase,
            MitmTlsError::DeadlineExceeded,
            server_name,
        ));
    }
    match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), operation).await {
        Ok(result) => result.map_err(|error| MitmTlsSniFailure::new(phase, error, server_name)),
        Err(_) => Err(MitmTlsSniFailure::new(
            phase,
            MitmTlsError::DeadlineExceeded,
            server_name,
        )),
    }
}

fn select_protocol(
    negotiated: Option<&[u8]>,
    configured: &HttpProtocolSet,
) -> Result<HttpProtocol, MitmTlsError> {
    let enabled = configured.protocols();
    match negotiated {
        Some(b"h2") if enabled.contains(&HttpProtocol::Http2) => Ok(HttpProtocol::Http2),
        Some(b"http/1.1") | None if enabled.contains(&HttpProtocol::Http1) => {
            Ok(HttpProtocol::Http1)
        }
        _ => Err(MitmTlsError::ApplicationProtocol),
    }
}

fn map_identity_error(_: IdentityError) -> MitmTlsError {
    MitmTlsError::InvalidIdentity
}

fn map_manager_error(error: &MitmError) -> MitmTlsError {
    match error {
        MitmError::Timeout => MitmTlsError::DeadlineExceeded,
        MitmError::ShuttingDown => MitmTlsError::ShuttingDown,
        MitmError::CapacityExceeded(denial) => MitmTlsError::CapacityExceeded(*denial),
        _ => MitmTlsError::InvalidIdentity,
    }
}

fn map_io_error(error: &io::Error) -> MitmTlsError {
    if error
        .get_ref()
        .and_then(|source| source.downcast_ref::<TransportIoError>())
        .is_some()
    {
        MitmTlsError::Transport
    } else {
        MitmTlsError::Handshake
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::fs::{self, OpenOptions};
    #[cfg(unix)]
    use std::io::Write as _;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[cfg(unix)]
    use base64::Engine as _;
    #[cfg(unix)]
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use http_access_types::HttpVersion;
    use http_access_url::{
        ConnectTargetEvidence, RequestMethod, RequestTargetEvidence, reconcile_connect_target,
    };
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
    };
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::{AsyncWriteExt as _, DuplexStream};
    use tokio::sync::{Notify, Semaphore};
    use zeroize::Zeroizing;

    use super::*;
    use crate::contracts::{
        CaSigner, CaSignerFuture, CaSignerHandle, IssuedLeafCertificate, LeafSigningRequest,
    };
    use crate::manager::MitmLimits;
    use crate::standalone::{StandaloneCaSigner, generate_ca};
    use crate::test_certificates::{TestCertificateAuthority, TestLeafKey, TestLeafProfile};

    #[cfg(unix)]
    static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

    struct TestTransport {
        stream: DuplexStream,
        drops: Arc<AtomicUsize>,
    }

    struct SniMutatingTransport(DuplexStream);

    #[derive(Clone, Copy)]
    enum FailingOperation {
        Read,
        Write,
        Flush,
        ZeroWrite,
        InvalidReadLength,
        InvalidWriteLength,
    }

    struct FailingTransport(FailingOperation);

    impl MitmTransport for FailingTransport {
        fn poll_read(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            buffer: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            match self.0 {
                FailingOperation::Read => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "test read failure",
                ))),
                FailingOperation::InvalidReadLength => {
                    Poll::Ready(Ok(buffer.len().saturating_add(1)))
                }
                _ => Poll::Pending,
            }
        }

        fn poll_write(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.0 {
                FailingOperation::Write => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "test write failure",
                ))),
                FailingOperation::ZeroWrite => Poll::Ready(Ok(0)),
                FailingOperation::InvalidWriteLength => {
                    Poll::Ready(Ok(buffer.len().saturating_add(1)))
                }
                _ => Poll::Pending,
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            if matches!(self.0, FailingOperation::Flush) {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "test flush failure",
                )))
            } else {
                Poll::Pending
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Drop for TestTransport {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::AcqRel);
        }
    }

    impl MitmTransport for TestTransport {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let mut read = ReadBuf::new(buffer);
            match Pin::new(&mut self.stream).poll_read(context, &mut read) {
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
            Pin::new(&mut self.stream).poll_write(context, buffer)
        }

        fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_flush(context)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_shutdown(context)
        }
    }

    impl MitmTransport for SniMutatingTransport {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let mut read = ReadBuf::new(buffer);
            match Pin::new(&mut self.0).poll_read(context, &mut read) {
                Poll::Ready(Ok(())) => {
                    let filled = read.filled_mut();
                    if let Some(offset) = filled
                        .windows(b"valid.example.test".len())
                        .position(|window| window == b"valid.example.test")
                    {
                        filled[offset..offset + b"valid.example.test".len()]
                            .copy_from_slice(b"valid_example.test");
                    }
                    Poll::Ready(Ok(filled.len()))
                }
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

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(context)
        }
    }

    fn transport_pair() -> (Box<dyn MitmTransport>, DuplexStream, Arc<AtomicUsize>) {
        let (server, client) = tokio::io::duplex(128 * 1024);
        let drops = Arc::new(AtomicUsize::new(0));
        (
            Box::new(TestTransport {
                stream: server,
                drops: Arc::clone(&drops),
            }),
            client,
            drops,
        )
    }

    async fn tagged_transport_failure(operation: FailingOperation) -> io::Error {
        let mut transport = TransportIo::new(Box::new(FailingTransport(operation)));
        match operation {
            FailingOperation::Read | FailingOperation::InvalidReadLength => {
                let mut bytes = [0_u8; 8];
                let mut buffer = ReadBuf::new(&mut bytes);
                std::future::poll_fn(|context| {
                    Pin::new(&mut transport).poll_read(context, &mut buffer)
                })
                .await
                .expect_err("test transport read must fail")
            }
            FailingOperation::Write
            | FailingOperation::ZeroWrite
            | FailingOperation::InvalidWriteLength => std::future::poll_fn(|context| {
                Pin::new(&mut transport).poll_write(context, b"test")
            })
            .await
            .expect_err("test transport write must fail"),
            FailingOperation::Flush => {
                std::future::poll_fn(|context| Pin::new(&mut transport).poll_flush(context))
                    .await
                    .expect_err("test transport flush must fail")
            }
        }
    }

    struct TestAuthority {
        manager: Arc<MitmIdentityManager>,
        ca_certificate_der: Vec<u8>,
    }

    fn test_authority() -> TestAuthority {
        let generated = generate_ca(unix_now()).expect("generate test CA");
        let signer = Arc::new(
            StandaloneCaSigner::from_der(
                generated.certificate_chain_der.clone(),
                &generated.private_key_pkcs8_der,
            )
            .expect("construct test CA signer"),
        );
        let ca_certificate_der = generated.certificate_chain_der[0].clone();
        let manager = MitmIdentityManager::new_managed(
            signer.ca_identity().clone(),
            signer.handle(),
            MitmLimits::new(16).expect("valid test cache size"),
        );
        TestAuthority {
            manager: Arc::new(manager),
            ca_certificate_der,
        }
    }

    fn unix_now() -> i64 {
        i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("test wall time after epoch")
                .as_secs(),
        )
        .expect("test wall time fits i64")
    }

    fn protocols(protocols: Vec<HttpProtocol>) -> HttpProtocolSet {
        HttpProtocolSet::new(protocols).expect("valid test protocol set")
    }

    fn deadline() -> Instant {
        Instant::now()
            .checked_add(Duration::from_secs(5))
            .expect("test deadline")
    }

    fn client_config(
        ca_certificate_der: &[u8],
        versions: &[&'static rustls::SupportedProtocolVersion],
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_certificate_der.to_vec()))
            .expect("add test CA root");
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(versions)
                .expect("supported client protocol versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = alpn_protocols;
        Arc::new(config)
    }

    const STATIC_TEST_NOW: u64 = 1_800_000_000;

    fn static_test_identity(
        id: &str,
        dns_names: &[&str],
        not_before: i64,
        not_after: i64,
    ) -> (StaticTlsIdentity, Vec<u8>) {
        let authority = TestCertificateAuthority::root(
            &format!("{id} root"),
            i64::try_from(STATIC_TEST_NOW).unwrap() - 315_360_000,
            i64::try_from(STATIC_TEST_NOW).unwrap() + 315_360_000,
        );
        let key = TestLeafKey::generate();
        let leaf =
            authority.sign_leaf_der_for_dns_names(key.spki_der(), dns_names, not_before, not_after);
        let root = authority.certificate_der().to_vec();
        let identity = TlsIdentity::from_der(
            vec![leaf, root.clone()],
            Zeroizing::new(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                key.pkcs8_der().to_vec(),
            ))),
        )
        .expect("construct static test identity");
        (
            StaticTlsIdentity {
                id: StaticTlsIdentityId::new(id).unwrap(),
                identity,
            },
            root,
        )
    }

    fn static_test_identity_from_material(
        id: &str,
        leaf: &[u8],
        root: &[u8],
        private_key_pkcs8: &[u8],
    ) -> StaticTlsIdentity {
        let identity = TlsIdentity::from_der(
            vec![leaf.to_vec(), root.to_vec()],
            Zeroizing::new(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                private_key_pkcs8.to_vec(),
            ))),
        )
        .expect("construct repeated static test identity");
        StaticTlsIdentity {
            id: StaticTlsIdentityId::new(id).unwrap(),
            identity,
        }
    }

    fn static_acceptor_at(
        default_identity: StaticTlsIdentity,
        additional_identities: Vec<StaticTlsIdentity>,
        server_names: Vec<(CanonicalHost, StaticTlsIdentityId)>,
        protocols: HttpProtocolSet,
        now: UnixTime,
    ) -> Result<StaticTlsAcceptor, MitmTlsError> {
        let default_identity = default_identity.activate_at(now)?;
        let additional_identities = additional_identities
            .into_iter()
            .map(|identity| identity.activate_at(now))
            .collect::<Result<Vec<_>, _>>()?;
        StaticTlsAcceptor::new(
            default_identity,
            additional_identities,
            server_names,
            protocols,
        )
    }

    fn static_ip_test_identity(id: &str, host: &str) -> (StaticTlsIdentity, Vec<u8>) {
        let now = i64::try_from(STATIC_TEST_NOW).unwrap();
        let authority = TestCertificateAuthority::root(
            &format!("{id} root"),
            now - 315_360_000,
            now + 315_360_000,
        );
        let key = TestLeafKey::generate();
        let host = CanonicalHost::new(host).unwrap();
        let leaf = authority.sign_leaf_der(
            key.spki_der(),
            &host,
            now - 315_360_000,
            now + 315_360_000,
            TestLeafProfile::Server,
        );
        let root = authority.certificate_der().to_vec();
        let identity = TlsIdentity::from_der(
            vec![leaf, root.clone()],
            Zeroizing::new(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                key.pkcs8_der().to_vec(),
            ))),
        )
        .expect("construct static IP test identity");
        (
            StaticTlsIdentity {
                id: StaticTlsIdentityId::new(id).unwrap(),
                identity,
            },
            root,
        )
    }

    async fn static_handshake(
        acceptor: &StaticTlsAcceptor,
        ca_certificate_der: &[u8],
        server_name: ServerName<'static>,
        versions: &[&'static rustls::SupportedProtocolVersion],
        client_alpn: Vec<Vec<u8>>,
    ) -> Result<MitmTlsSession, MitmTlsError> {
        let (transport, client, _) = transport_pair();
        let connector = tokio_rustls::TlsConnector::from(client_config(
            ca_certificate_der,
            versions,
            client_alpn,
        ));
        let server = acceptor.accept(transport, deadline());
        let client = connector.connect(server_name, client);
        let (server_result, _client_result) = tokio::join!(server, client);
        server_result
    }

    async fn sni_handshake(
        acceptor: &MitmTlsAcceptor,
        ca_certificate_der: &[u8],
        server_name: ServerName<'static>,
        versions: &[&'static rustls::SupportedProtocolVersion],
        client_alpn: Vec<Vec<u8>>,
    ) -> Result<MitmTlsSession, MitmTlsError> {
        sni_handshake_diagnostic(
            acceptor,
            ca_certificate_der,
            server_name,
            versions,
            client_alpn,
        )
        .await
        .map_err(|failure| failure.error())
    }

    async fn sni_handshake_diagnostic(
        acceptor: &MitmTlsAcceptor,
        ca_certificate_der: &[u8],
        server_name: ServerName<'static>,
        versions: &[&'static rustls::SupportedProtocolVersion],
        client_alpn: Vec<Vec<u8>>,
    ) -> Result<MitmTlsSession, MitmTlsSniFailure> {
        let (transport, client, _) = transport_pair();
        let connector = tokio_rustls::TlsConnector::from(client_config(
            ca_certificate_der,
            versions,
            client_alpn,
        ));
        let server = acceptor.accept_sni(transport, deadline());
        let client = connector.connect(server_name, client);
        let (server_result, _client_result) = tokio::join!(server, client);
        server_result
    }

    async fn connect_handshake(
        acceptor: &MitmTlsAcceptor,
        ca_certificate_der: &[u8],
        target: &CanonicalConnectTarget,
        server_name: ServerName<'static>,
    ) -> Result<MitmTlsSession, MitmTlsError> {
        let prepared = acceptor.prepare_connect(target, deadline()).await?;
        let (transport, client, _) = transport_pair();
        let connector = tokio_rustls::TlsConnector::from(client_config(
            ca_certificate_der,
            &[&rustls::version::TLS13, &rustls::version::TLS12],
            vec![b"http/1.1".to_vec()],
        ));
        let server = prepared.accept(transport);
        let client = connector.connect(server_name, client);
        let (server_result, _client_result) = tokio::join!(server, client);
        server_result
    }

    fn connect_target(authority: &str) -> CanonicalConnectTarget {
        reconcile_connect_target(ConnectTargetEvidence {
            version: HttpVersion::Http11,
            method: RequestMethod::Connect,
            target: RequestTargetEvidence::Http1Authority { authority },
            hosts: &[authority],
        })
        .expect("canonical CONNECT target")
    }

    struct ActiveCall<'a>(&'a AtomicUsize);

    impl Drop for ActiveCall<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    struct ControlledSigner {
        inner: CaSignerHandle,
        calls: AtomicUsize,
        active: AtomicUsize,
        started: Notify,
        gate: Mutex<Option<Arc<Semaphore>>>,
    }

    impl ControlledSigner {
        fn block(&self) -> Arc<Semaphore> {
            let gate = Arc::new(Semaphore::new(0));
            *self.gate.lock().expect("test signer gate lock") = Some(Arc::clone(&gate));
            gate
        }

        fn unblock(&self, gate: &Semaphore) {
            *self.gate.lock().expect("test signer gate lock") = None;
            gate.add_permits(1);
        }
    }

    impl CaSigner for ControlledSigner {
        fn sign(&self, request: LeafSigningRequest) -> CaSignerFuture<'_> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::AcqRel);
                self.active.fetch_add(1, Ordering::AcqRel);
                let _active = ActiveCall(&self.active);
                self.started.notify_one();
                let gate = self.gate.lock().expect("test signer gate lock").clone();
                if let Some(gate) = gate {
                    gate.acquire()
                        .await
                        .map_err(|_| MitmError::SignerFailed)?
                        .forget();
                }
                self.inner.sign(request).await
            })
        }
    }

    fn controlled_authority() -> (TestAuthority, Arc<ControlledSigner>) {
        let generated = generate_ca(unix_now()).expect("generate controlled CA");
        let inner = Arc::new(
            StandaloneCaSigner::from_der(
                generated.certificate_chain_der.clone(),
                &generated.private_key_pkcs8_der,
            )
            .expect("construct controlled signer"),
        );
        let ca_identity = inner.ca_identity().clone();
        let signer = Arc::new(ControlledSigner {
            inner: inner.handle(),
            calls: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            started: Notify::new(),
            gate: Mutex::new(None),
        });
        let manager = MitmIdentityManager::new_managed(
            ca_identity,
            CaSignerHandle::new(signer.clone()),
            MitmLimits::new(16).expect("valid controlled cache size"),
        );
        (
            TestAuthority {
                manager: Arc::new(manager),
                ca_certificate_der: generated.certificate_chain_der[0].clone(),
            },
            signer,
        )
    }

    async fn static_acceptor_for_raw_rejection() -> StaticTlsAcceptor {
        let authority = test_authority();
        let identity = authority
            .manager
            .identity_for_host(
                CanonicalHost::new("raw-version.example.test").expect("canonical raw host"),
                deadline(),
            )
            .await
            .expect("issue static test identity");
        let identity =
            TlsIdentity::from_managed(&identity).expect("construct static test identity");
        let identity = StaticTlsIdentity {
            id: StaticTlsIdentityId::new("raw-version").unwrap(),
            identity,
        }
        .activate()
        .expect("activate static test identity");
        StaticTlsAcceptor::new(
            identity,
            Vec::new(),
            Vec::new(),
            protocols(vec![HttpProtocol::Http1]),
        )
        .expect("construct static test acceptor")
    }

    fn pre_tls12_client_hello(minor_version: u8) -> Vec<u8> {
        let mut hello = vec![
            0x16,
            0x03,
            minor_version,
            0x00,
            0x2d,
            0x01,
            0x00,
            0x00,
            0x29,
            0x03,
            minor_version,
        ];
        hello.extend_from_slice(&[0_u8; 32]);
        hello.extend_from_slice(&[0x00, 0x00, 0x02, 0x00, 0x2f, 0x01, 0x00]);
        hello
    }

    #[tokio::test]
    async fn static_registry_selects_exact_and_shared_identities_with_protocol_evidence() {
        let now = i64::try_from(STATIC_TEST_NOW).unwrap();
        let (default, default_root) = static_test_identity(
            "default",
            &[
                "default.example.test",
                "shared-a.example.test",
                "shared-b.example.test",
            ],
            now - 315_360_000,
            now + 315_360_000,
        );
        let (service_b, service_b_root) = static_test_identity(
            "service-b",
            &["service-b.example.test"],
            now - 315_360_000,
            now + 315_360_000,
        );
        let acceptor = static_acceptor_at(
            default,
            vec![service_b],
            vec![
                (
                    CanonicalHost::new("shared-a.example.test").unwrap(),
                    StaticTlsIdentityId::new("default").unwrap(),
                ),
                (
                    CanonicalHost::new("shared-b.example.test").unwrap(),
                    StaticTlsIdentityId::new("default").unwrap(),
                ),
                (
                    CanonicalHost::new("service-b.example.test").unwrap(),
                    StaticTlsIdentityId::new("service-b").unwrap(),
                ),
            ],
            protocols(vec![HttpProtocol::Http2, HttpProtocol::Http1]),
            UnixTime::since_unix_epoch(Duration::from_secs(STATIC_TEST_NOW)),
        )
        .unwrap();

        for (name, root, expected_id, version, alpn, expected_protocol) in [
            (
                "shared-a.example.test",
                default_root.as_slice(),
                "default",
                &rustls::version::TLS12,
                vec![b"http/1.1".to_vec()],
                HttpProtocol::Http1,
            ),
            (
                "shared-b.example.test",
                default_root.as_slice(),
                "default",
                &rustls::version::TLS13,
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                HttpProtocol::Http2,
            ),
            (
                "service-b.example.test",
                service_b_root.as_slice(),
                "service-b",
                &rustls::version::TLS13,
                vec![b"http/1.1".to_vec()],
                HttpProtocol::Http1,
            ),
        ] {
            let session = static_handshake(
                &acceptor,
                root,
                ServerName::try_from(name.to_owned()).unwrap(),
                &[version],
                alpn,
            )
            .await
            .unwrap();
            assert_eq!(session.protocol(), expected_protocol);
            assert_eq!(session.sni().unwrap().as_str(), name);
            assert_eq!(session.static_identity_id().unwrap().as_str(), expected_id);
        }
    }

    #[tokio::test]
    async fn static_registry_uses_default_for_unknown_and_absent_sni() {
        let now = i64::try_from(STATIC_TEST_NOW).unwrap();
        let (default, default_root) = static_test_identity(
            "fallback",
            &["*.fallback.test"],
            now - 315_360_000,
            now + 315_360_000,
        );
        let acceptor = static_acceptor_at(
            default,
            Vec::new(),
            Vec::new(),
            protocols(vec![HttpProtocol::Http1]),
            UnixTime::since_unix_epoch(Duration::from_secs(STATIC_TEST_NOW)),
        )
        .unwrap();
        let unknown = static_handshake(
            &acceptor,
            &default_root,
            ServerName::try_from("unknown.fallback.test").unwrap(),
            &[&rustls::version::TLS13],
            vec![b"http/1.1".to_vec()],
        )
        .await
        .unwrap();
        assert_eq!(unknown.sni().unwrap().as_str(), "unknown.fallback.test");
        assert_eq!(unknown.static_identity_id().unwrap().as_str(), "fallback");

        let (default, default_root) = static_ip_test_identity("no-sni", "192.0.2.20");
        let acceptor = static_acceptor_at(
            default,
            Vec::new(),
            Vec::new(),
            protocols(vec![HttpProtocol::Http1]),
            UnixTime::since_unix_epoch(Duration::from_secs(STATIC_TEST_NOW)),
        )
        .unwrap();
        let no_sni = static_handshake(
            &acceptor,
            &default_root,
            ServerName::IpAddress("192.0.2.20".parse::<std::net::IpAddr>().unwrap().into()),
            &[&rustls::version::TLS13],
            vec![b"http/1.1".to_vec()],
        )
        .await
        .unwrap();
        assert!(no_sni.sni().is_none());
        assert_eq!(no_sni.static_identity_id().unwrap().as_str(), "no-sni");
    }

    #[tokio::test]
    async fn static_registry_rejects_malformed_sni_instead_of_using_default() {
        let now = i64::try_from(STATIC_TEST_NOW).unwrap();
        let (default, default_root) = static_test_identity(
            "default",
            &["*.example.test"],
            now - 315_360_000,
            now + 315_360_000,
        );
        let acceptor = static_acceptor_at(
            default,
            Vec::new(),
            Vec::new(),
            protocols(vec![HttpProtocol::Http1]),
            UnixTime::since_unix_epoch(Duration::from_secs(STATIC_TEST_NOW)),
        )
        .unwrap();
        let (server_io, client_io) = tokio::io::duplex(128 * 1024);
        let connector = tokio_rustls::TlsConnector::from(client_config(
            &default_root,
            &[&rustls::version::TLS13],
            vec![b"http/1.1".to_vec()],
        ));
        let server = acceptor.accept(Box::new(SniMutatingTransport(server_io)), deadline());
        let client = connector.connect(
            ServerName::try_from("valid.example.test").unwrap(),
            client_io,
        );
        let (server_result, _client_result) = tokio::join!(server, client);
        assert!(matches!(
            server_result,
            Err(MitmTlsError::InvalidServerName | MitmTlsError::Handshake)
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn static_registry_is_immutable_after_identity_path_replacement() {
        let now = i64::try_from(STATIC_TEST_NOW).unwrap();
        let authority =
            TestCertificateAuthority::root("immutable root", now - 315_360_000, now + 315_360_000);
        let key = TestLeafKey::generate();
        let host = CanonicalHost::new("immutable.example.test").unwrap();
        let leaf = authority.sign_leaf_der(
            key.spki_der(),
            &host,
            now - 315_360_000,
            now + 315_360_000,
            TestLeafProfile::Server,
        );
        let mut certificate_pem = pem("CERTIFICATE", &leaf);
        certificate_pem.extend_from_slice(&pem("CERTIFICATE", authority.certificate_der()));
        let key_pem = pem("PRIVATE KEY", key.pkcs8_der());
        let directory = TestDirectory::new();
        let certificate_path = directory.write("identity.pem", &certificate_pem, 0o644);
        let key_path = directory.write("identity.key", &key_pem, 0o600);
        let files = TrustedIdentityFiles::open(&certificate_path, &key_path).unwrap();
        let identity =
            StaticTlsIdentity::from_files(StaticTlsIdentityId::new("immutable").unwrap(), files)
                .unwrap()
                .activate_at(UnixTime::since_unix_epoch(Duration::from_secs(
                    STATIC_TEST_NOW,
                )))
                .unwrap();

        let replacement_certificate = directory.write("replacement.pem", b"replaced", 0o644);
        let replacement_key = directory.write("replacement.key", b"replaced", 0o600);
        fs::rename(replacement_certificate, certificate_path).unwrap();
        fs::rename(replacement_key, key_path).unwrap();

        let h1_acceptor = StaticTlsAcceptor::new(
            identity.clone(),
            Vec::new(),
            Vec::new(),
            protocols(vec![HttpProtocol::Http1]),
        )
        .unwrap();
        let h2_acceptor = StaticTlsAcceptor::new(
            identity,
            Vec::new(),
            Vec::new(),
            protocols(vec![HttpProtocol::Http2]),
        )
        .unwrap();
        let h1_session = static_handshake(
            &h1_acceptor,
            authority.certificate_der(),
            ServerName::try_from("immutable.example.test").unwrap(),
            &[&rustls::version::TLS13],
            vec![b"http/1.1".to_vec()],
        )
        .await
        .unwrap();
        assert_eq!(
            h1_session.static_identity_id().unwrap().as_str(),
            "immutable"
        );
        assert_eq!(h1_session.protocol(), HttpProtocol::Http1);

        let h2_session = static_handshake(
            &h2_acceptor,
            authority.certificate_der(),
            ServerName::try_from("immutable.example.test").unwrap(),
            &[&rustls::version::TLS13],
            vec![b"h2".to_vec()],
        )
        .await
        .unwrap();
        assert_eq!(
            h2_session.static_identity_id().unwrap().as_str(),
            "immutable"
        );
        assert_eq!(h2_session.protocol(), HttpProtocol::Http2);
    }

    #[test]
    fn static_registry_rejects_invalid_graph_coverage_and_validity() {
        let now = i64::try_from(STATIC_TEST_NOW).unwrap();
        let at = UnixTime::since_unix_epoch(Duration::from_secs(STATIC_TEST_NOW));
        let protocols = || protocols(vec![HttpProtocol::Http1]);

        let (default, _) =
            static_test_identity("default", &["*.example.test"], now - 3_600, now + 3_600);
        assert_eq!(
            static_acceptor_at(
                default,
                Vec::new(),
                vec![(
                    CanonicalHost::new("covered.example.test").unwrap(),
                    StaticTlsIdentityId::new("default").unwrap(),
                )],
                protocols(),
                at,
            )
            .err(),
            None
        );

        for (not_before, not_after) in [(now - 7_200, now - 3_600), (now + 3_600, now + 7_200)] {
            let (identity, _) = static_test_identity(
                "invalid-time",
                &["time.example.test"],
                not_before,
                not_after,
            );
            assert_eq!(
                static_acceptor_at(identity, Vec::new(), Vec::new(), protocols(), at).err(),
                Some(MitmTlsError::InvalidIdentity)
            );
        }

        let (default, _) = static_test_identity(
            "default",
            &["default.example.test"],
            now - 3_600,
            now + 3_600,
        );
        assert_eq!(
            static_acceptor_at(
                default,
                Vec::new(),
                vec![(
                    CanonicalHost::new("uncovered.example.test").unwrap(),
                    StaticTlsIdentityId::new("default").unwrap(),
                )],
                protocols(),
                at,
            )
            .err(),
            Some(MitmTlsError::InvalidIdentity)
        );

        let (default, _) = static_test_identity(
            "default",
            &["default.example.test"],
            now - 3_600,
            now + 3_600,
        );
        let (unused, _) =
            static_test_identity("unused", &["unused.example.test"], now - 3_600, now + 3_600);
        assert_eq!(
            static_acceptor_at(default, vec![unused], Vec::new(), protocols(), at).err(),
            Some(MitmTlsError::InvalidIdentity)
        );
    }

    #[test]
    fn static_registry_rejects_duplicates_missing_refs_ip_keys_and_limits() {
        let now = i64::try_from(STATIC_TEST_NOW).unwrap();
        let at = UnixTime::since_unix_epoch(Duration::from_secs(STATIC_TEST_NOW));
        let protocols = || protocols(vec![HttpProtocol::Http1]);
        let identity =
            |id: &str| static_test_identity(id, &["*.example.test"], now - 3_600, now + 3_600).0;

        assert_eq!(
            static_acceptor_at(
                identity("duplicate"),
                vec![identity("duplicate")],
                Vec::new(),
                protocols(),
                at,
            )
            .err(),
            Some(MitmTlsError::InvalidIdentity)
        );
        assert_eq!(
            static_acceptor_at(
                identity("default"),
                Vec::new(),
                vec![
                    (
                        CanonicalHost::new("duplicate.example.test").unwrap(),
                        StaticTlsIdentityId::new("default").unwrap(),
                    ),
                    (
                        CanonicalHost::new("duplicate.example.test").unwrap(),
                        StaticTlsIdentityId::new("default").unwrap(),
                    ),
                ],
                protocols(),
                at,
            )
            .err(),
            Some(MitmTlsError::InvalidIdentity)
        );
        assert_eq!(
            static_acceptor_at(
                identity("default"),
                Vec::new(),
                vec![(
                    CanonicalHost::new("missing.example.test").unwrap(),
                    StaticTlsIdentityId::new("missing").unwrap(),
                )],
                protocols(),
                at,
            )
            .err(),
            Some(MitmTlsError::InvalidIdentity)
        );
        assert_eq!(
            static_acceptor_at(
                identity("default"),
                Vec::new(),
                vec![(
                    CanonicalHost::new("192.0.2.10").unwrap(),
                    StaticTlsIdentityId::new("default").unwrap(),
                )],
                protocols(),
                at,
            )
            .err(),
            Some(MitmTlsError::InvalidIdentity)
        );
        assert!(CanonicalHost::new("*.example.test").is_err());

        let mappings = (0..=MAX_STATIC_TLS_SERVER_NAMES)
            .map(|index| {
                (
                    CanonicalHost::new(format!("name-{index}.example.test")).unwrap(),
                    StaticTlsIdentityId::new("default").unwrap(),
                )
            })
            .collect();
        assert_eq!(
            static_acceptor_at(identity("default"), Vec::new(), mappings, protocols(), at,).err(),
            Some(MitmTlsError::InvalidIdentity)
        );

        let additional = (0..MAX_STATIC_TLS_IDENTITIES)
            .map(|index| identity(&format!("identity-{index}")))
            .collect();
        assert_eq!(
            static_acceptor_at(identity("default"), additional, Vec::new(), protocols(), at,).err(),
            Some(MitmTlsError::InvalidIdentity)
        );
    }

    #[test]
    fn static_registry_accepts_exact_identity_and_mapping_limits() {
        let now = i64::try_from(STATIC_TEST_NOW).unwrap();
        let at = UnixTime::since_unix_epoch(Duration::from_secs(STATIC_TEST_NOW));
        let protocols = || protocols(vec![HttpProtocol::Http1]);
        let authority =
            TestCertificateAuthority::root("limit root", now - 315_360_000, now + 315_360_000);
        let key = TestLeafKey::generate();
        let leaf = authority.sign_leaf_der_for_dns_names(
            key.spki_der(),
            &["*.limit.example.test"],
            now - 3_600,
            now + 3_600,
        );
        let root = authority.certificate_der();
        let make_identity =
            |id: &str| static_test_identity_from_material(id, &leaf, root, key.pkcs8_der());

        let mappings = (0..MAX_STATIC_TLS_SERVER_NAMES)
            .map(|index| {
                (
                    CanonicalHost::new(format!("name-{index}.limit.example.test")).unwrap(),
                    StaticTlsIdentityId::new("mapping-default").unwrap(),
                )
            })
            .collect();
        assert!(
            static_acceptor_at(
                make_identity("mapping-default"),
                Vec::new(),
                mappings,
                protocols(),
                at,
            )
            .is_ok()
        );

        let additional = (1..MAX_STATIC_TLS_IDENTITIES)
            .map(|index| make_identity(&format!("identity-{index}")))
            .collect();
        let mappings = (1..MAX_STATIC_TLS_IDENTITIES)
            .map(|index| {
                (
                    CanonicalHost::new(format!("identity-{index}.limit.example.test")).unwrap(),
                    StaticTlsIdentityId::new(format!("identity-{index}")).unwrap(),
                )
            })
            .collect();
        assert!(
            static_acceptor_at(
                make_identity("identity-0"),
                additional,
                mappings,
                protocols(),
                at,
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn mitm_transport_is_consuming_and_has_no_raw_extraction() {
        fn assert_object_safe(_: Box<dyn MitmTransport>) {}

        let authority = test_authority();
        let acceptor =
            MitmTlsAcceptor::new(authority.manager, protocols(vec![HttpProtocol::Http1]));
        let (transport, _client, drops) = transport_pair();
        assert_object_safe(transport);
        assert_eq!(drops.load(Ordering::Acquire), 1);

        let (transport, _client, moved_drops) = transport_pair();
        assert!(matches!(
            acceptor.accept_sni(transport, Instant::now()).await,
            Err(failure)
                if failure.phase() == MitmTlsSniFailurePhase::ClientHello
                    && failure.error() == MitmTlsError::DeadlineExceeded
                    && failure.server_name().is_none()
        ));
        assert_eq!(moved_drops.load(Ordering::Acquire), 1);

        assert!(matches!(
            acceptor
                .accept_sni(
                    Box::new(FailingTransport(FailingOperation::Read)),
                    deadline(),
                )
                .await,
            Err(failure)
                if failure.phase() == MitmTlsSniFailurePhase::ClientHello
                    && failure.error() == MitmTlsError::Transport
                    && failure.server_name().is_none()
        ));

        let source = include_str!("tls.rs");
        let public_session = source
            .split("impl MitmTlsSession {")
            .nth(1)
            .and_then(|source| source.split("impl fmt::Debug for MitmTlsSession").next())
            .expect("locate opaque session implementation");
        for forbidden in ["into_inner", "raw_transport", "get_ref(", "get_mut("] {
            assert!(!public_session.contains(forbidden));
        }

        for operation in [
            FailingOperation::Read,
            FailingOperation::Write,
            FailingOperation::Flush,
            FailingOperation::ZeroWrite,
            FailingOperation::InvalidReadLength,
            FailingOperation::InvalidWriteLength,
        ] {
            let error = tagged_transport_failure(operation).await;
            assert_eq!(map_io_error(&error), MitmTlsError::Transport);
        }
    }

    #[tokio::test]
    async fn tls_versions_accept_12_and_13_and_reject_older() {
        let authority = test_authority();
        let acceptor = MitmTlsAcceptor::new(
            Arc::clone(&authority.manager),
            protocols(vec![HttpProtocol::Http1]),
        );
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let session = sni_handshake(
                &acceptor,
                &authority.ca_certificate_der,
                ServerName::try_from("versions.example.test").expect("valid DNS name"),
                &[version],
                vec![b"http/1.1".to_vec()],
            )
            .await
            .expect("supported TLS version handshake");
            assert_eq!(session.protocol(), HttpProtocol::Http1);
            assert!(session.static_identity_id().is_none());
        }

        let static_acceptor = static_acceptor_for_raw_rejection().await;
        for minor_version in [1, 2] {
            let (transport, mut client, _) = transport_pair();
            let server = static_acceptor.accept(transport, deadline());
            let client = async move {
                client
                    .write_all(&pre_tls12_client_hello(minor_version))
                    .await
                    .expect("write raw pre-TLS-1.2 ClientHello");
                client.shutdown().await.expect("close raw TLS client");
            };
            let (rejected, ()) = tokio::join!(server, client);
            assert!(matches!(rejected, Err(MitmTlsError::Handshake)));
        }
    }

    #[tokio::test]
    async fn alpn_exact_h1_h2_dual_no_alpn_and_unknown() {
        let h1 = protocols(vec![HttpProtocol::Http1]);
        let h2 = protocols(vec![HttpProtocol::Http2]);
        let dual = protocols(vec![HttpProtocol::Http2, HttpProtocol::Http1]);
        assert_eq!(select_protocol(None, &h1), Ok(HttpProtocol::Http1));
        assert_eq!(select_protocol(Some(b"h2"), &dual), Ok(HttpProtocol::Http2));
        assert_eq!(
            select_protocol(Some(b"http/1.1"), &dual),
            Ok(HttpProtocol::Http1)
        );
        assert_eq!(
            select_protocol(None, &h2),
            Err(MitmTlsError::ApplicationProtocol)
        );
        assert_eq!(
            select_protocol(Some(b"unknown/1"), &dual),
            Err(MitmTlsError::ApplicationProtocol)
        );

        let authority = test_authority();
        let h1_acceptor = MitmTlsAcceptor::new(Arc::clone(&authority.manager), h1);
        let no_alpn = sni_handshake(
            &h1_acceptor,
            &authority.ca_certificate_der,
            ServerName::try_from("alpn.example.test").expect("valid DNS name"),
            &[&rustls::version::TLS13],
            Vec::new(),
        )
        .await
        .expect("H1 permits absent ALPN");
        assert_eq!(no_alpn.protocol(), HttpProtocol::Http1);

        let dual_acceptor = MitmTlsAcceptor::new(Arc::clone(&authority.manager), dual);
        let selected_h2 = sni_handshake(
            &dual_acceptor,
            &authority.ca_certificate_der,
            ServerName::try_from("alpn.example.test").expect("valid DNS name"),
            &[&rustls::version::TLS13],
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        )
        .await
        .expect("dual ALPN handshake");
        assert_eq!(selected_h2.protocol(), HttpProtocol::Http2);

        let h2_acceptor = MitmTlsAcceptor::new(authority.manager, h2);
        assert!(matches!(
            sni_handshake(
                &h2_acceptor,
                &authority.ca_certificate_der,
                ServerName::try_from("alpn.example.test").expect("valid DNS name"),
                &[&rustls::version::TLS13],
                Vec::new(),
            )
            .await,
            Err(MitmTlsError::ApplicationProtocol)
        ));
        assert!(matches!(
            sni_handshake(
                &h2_acceptor,
                &authority.ca_certificate_der,
                ServerName::try_from("alpn.example.test").expect("valid DNS name"),
                &[&rustls::version::TLS13],
                vec![b"unknown/1".to_vec()],
            )
            .await,
            Err(MitmTlsError::ApplicationProtocol)
        ));

        let (authority, signer) = controlled_authority();
        let h2_acceptor = MitmTlsAcceptor::new(
            Arc::clone(&authority.manager),
            protocols(vec![HttpProtocol::Http2]),
        );
        for (server_name, client_alpn) in [
            ("fresh-no-alpn.example.test", Vec::new()),
            (
                "fresh-unknown-alpn.example.test",
                vec![b"unknown/1".to_vec()],
            ),
        ] {
            assert!(matches!(
                sni_handshake(
                    &h2_acceptor,
                    &authority.ca_certificate_der,
                    ServerName::try_from(server_name).expect("valid fresh ALPN host"),
                    &[&rustls::version::TLS13],
                    client_alpn,
                )
                .await,
                Err(MitmTlsError::ApplicationProtocol)
            ));
        }
        assert_eq!(signer.calls.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn transparent_sni_failures_preserve_phase_and_validated_name() {
        let authority = test_authority();
        let h2_acceptor = MitmTlsAcceptor::new(
            Arc::clone(&authority.manager),
            protocols(vec![HttpProtocol::Http2]),
        );
        let client_hello = sni_handshake_diagnostic(
            &h2_acceptor,
            &authority.ca_certificate_der,
            ServerName::try_from("phase.example.test").expect("valid phase host"),
            &[&rustls::version::TLS13],
            Vec::new(),
        )
        .await
        .expect_err("missing H2 ALPN must fail in ClientHello validation");
        assert_eq!(client_hello.phase(), MitmTlsSniFailurePhase::ClientHello);
        assert_eq!(client_hello.error(), MitmTlsError::ApplicationProtocol);
        assert_eq!(
            client_hello.server_name().map(CanonicalHost::as_str),
            Some("phase.example.test")
        );

        let untrusted = test_authority();
        let h1_acceptor =
            MitmTlsAcceptor::new(authority.manager, protocols(vec![HttpProtocol::Http1]));
        let handshake = sni_handshake_diagnostic(
            &h1_acceptor,
            &untrusted.ca_certificate_der,
            ServerName::try_from("handshake.example.test").expect("valid handshake host"),
            &[&rustls::version::TLS13],
            vec![b"http/1.1".to_vec()],
        )
        .await
        .expect_err("untrusted generated certificate must fail the handshake");
        assert_eq!(handshake.phase(), MitmTlsSniFailurePhase::Handshake);
        assert_eq!(handshake.error(), MitmTlsError::Handshake);
        assert_eq!(
            handshake.server_name().map(CanonicalHost::as_str),
            Some("handshake.example.test")
        );
    }

    #[tokio::test]
    async fn canonical_sni_dns_ip_and_mismatch_matrix() {
        assert_eq!(
            canonicalize_tls_server_name("BÜCHER.Example")
                .expect("canonicalize IDNA DNS")
                .as_str(),
            "xn--bcher-kva.example"
        );
        assert_eq!(
            canonicalize_tls_server_name("192.0.2.9")
                .expect("canonicalize IPv4")
                .as_str(),
            "192.0.2.9"
        );
        assert_eq!(
            canonicalize_tls_server_name("2001:0db8::9")
                .expect("canonicalize IPv6")
                .as_str(),
            "2001:db8::9"
        );
        for invalid in ["", " host.example", "[2001:db8::1]", "host.example:443"] {
            assert!(canonicalize_tls_server_name(invalid).is_err());
        }

        let dns_target = connect_target("expected.example.test:443");
        let expected =
            canonicalize_tls_server_name("EXPECTED.EXAMPLE.TEST").expect("canonical expected SNI");
        let other =
            canonicalize_tls_server_name("other.example.test").expect("canonical mismatched SNI");
        assert_eq!(reconcile_connect_sni(&dns_target, None), Ok(()));
        assert_eq!(reconcile_connect_sni(&dns_target, Some(&expected)), Ok(()));
        assert!(reconcile_connect_sni(&dns_target, Some(&other)).is_err());

        let ip_target = connect_target("192.0.2.9:443");
        let ip = canonicalize_tls_server_name("192.0.2.9").expect("canonical IP SNI");
        assert_eq!(reconcile_connect_sni(&ip_target, None), Ok(()));
        assert_eq!(reconcile_connect_sni(&ip_target, Some(&ip)), Ok(()));

        let authority = test_authority();
        let acceptor = MitmTlsAcceptor::new(
            Arc::clone(&authority.manager),
            protocols(vec![HttpProtocol::Http1]),
        );
        let ip_session = connect_handshake(
            &acceptor,
            &authority.ca_certificate_der,
            &ip_target,
            ServerName::IpAddress(
                "192.0.2.9"
                    .parse::<std::net::IpAddr>()
                    .expect("test IP")
                    .into(),
            ),
        )
        .await
        .expect("CONNECT IP handshake without SNI");
        assert_eq!(ip_session.sni(), None);

        assert!(matches!(
            connect_handshake(
                &acceptor,
                &authority.ca_certificate_der,
                &dns_target,
                ServerName::try_from("other.example.test").expect("valid other DNS name"),
            )
            .await,
            Err(MitmTlsError::ServerNameMismatch)
        ));
    }

    #[tokio::test]
    async fn connect_identity_is_prepared_before_transport_and_retains_deadline() {
        let (authority, signer) = controlled_authority();
        let acceptor = MitmTlsAcceptor::new(
            Arc::clone(&authority.manager),
            protocols(vec![HttpProtocol::Http1]),
        );
        let target = connect_target("prepared.example.test:443");
        let absolute_deadline = deadline();

        let prepared = acceptor
            .prepare_connect(&target, absolute_deadline)
            .await
            .expect("prepare CONNECT identity before response publication");

        assert_eq!(signer.calls.load(Ordering::Acquire), 1);
        assert_eq!(prepared.target, target);
        assert_eq!(prepared.deadline, absolute_deadline);
    }

    #[tokio::test]
    async fn tls_handshake_timeout_cancellation_and_shutdown_join() {
        let (authority, signer) = controlled_authority();
        let acceptor = MitmTlsAcceptor::new(
            Arc::clone(&authority.manager),
            protocols(vec![HttpProtocol::Http1]),
        );
        let (transport, _client, drops) = transport_pair();
        assert!(matches!(
            acceptor
                .accept_sni(
                    transport,
                    Instant::now()
                        .checked_add(Duration::from_millis(20))
                        .expect("short deadline"),
                )
                .await,
            Err(failure)
                if failure.phase() == MitmTlsSniFailurePhase::ClientHello
                    && failure.error() == MitmTlsError::DeadlineExceeded
                    && failure.server_name().is_none()
        ));
        assert_eq!(drops.load(Ordering::Acquire), 1);

        let gate = signer.block();
        let started = signer.started.notified();
        let (transport, client, _) = transport_pair();
        let connector = tokio_rustls::TlsConnector::from(client_config(
            &authority.ca_certificate_der,
            &[&rustls::version::TLS13],
            vec![b"http/1.1".to_vec()],
        ));
        let server_acceptor = acceptor;
        let server =
            tokio::spawn(async move { server_acceptor.accept_sni(transport, deadline()).await });
        let client = tokio::spawn(async move {
            connector
                .connect(
                    ServerName::try_from("cancel.example.test").expect("valid DNS name"),
                    client,
                )
                .await
        });
        started.await;
        server.abort();
        assert!(
            server
                .await
                .expect_err("accept task cancelled")
                .is_cancelled()
        );
        client.abort();
        let _ = client.await;

        authority.manager.shutdown_and_join().await;
        assert_eq!(signer.active.load(Ordering::Acquire), 0);
        assert!(matches!(
            authority
                .manager
                .identity_for_host(
                    CanonicalHost::new("late.example.test").expect("canonical late host"),
                    deadline()
                )
                .await,
            Err(MitmError::ShuttingDown)
        ));
        signer.unblock(&gate);
    }

    #[tokio::test]
    async fn static_and_dynamic_identity_reject_mismatched_key() {
        #[cfg(unix)]
        {
            let directory = TestDirectory::new();
            let first = generate_ca(unix_now()).expect("generate first static identity");
            let second = generate_ca(unix_now()).expect("generate second static identity");
            let certificate = pem("CERTIFICATE", &first.certificate_chain_der[0]);
            let private_key = pem("PRIVATE KEY", &second.private_key_pkcs8_der);
            let certificate_path = directory.write("certificate.pem", &certificate, 0o644);
            let private_key_path = directory.write("private-key.pem", &private_key, 0o600);
            let files = TrustedIdentityFiles::open(&certificate_path, &private_key_path)
                .expect("open hardened mismatched files");
            assert_eq!(
                StaticTlsIdentity::from_files(
                    StaticTlsIdentityId::new("mismatched").unwrap(),
                    files,
                )
                .err(),
                Some(MitmTlsError::InvalidIdentity)
            );

            let mut duplicate_key = pem("PRIVATE KEY", &first.private_key_pkcs8_der);
            duplicate_key.extend_from_slice(&duplicate_key.clone());
            let duplicate_path = directory.write("duplicate-key.pem", &duplicate_key, 0o600);
            let files = TrustedIdentityFiles::open(&certificate_path, &duplicate_path)
                .expect("open duplicate-key files");
            assert_eq!(
                StaticTlsIdentity::from_files(
                    StaticTlsIdentityId::new("duplicate-key").unwrap(),
                    files,
                )
                .err(),
                Some(MitmTlsError::InvalidIdentity)
            );
        }

        let now = unix_now();
        let authority =
            TestCertificateAuthority::root("mismatched dynamic CA", now - 3_600, now + 86_400);
        let ca_certificate_der = authority.certificate_der().to_vec();
        let ca_identity = authority.identity().clone();
        let signer = Arc::new(MismatchedSigner { authority });
        let manager = Arc::new(MitmIdentityManager::new_managed(
            ca_identity,
            CaSignerHandle::new(signer),
            MitmLimits::new(4).expect("valid mismatch cache size"),
        ));
        let acceptor = MitmTlsAcceptor::new(manager, protocols(vec![HttpProtocol::Http1]));
        assert!(matches!(
            sni_handshake(
                &acceptor,
                &ca_certificate_der,
                ServerName::try_from("mismatch.example.test").expect("valid mismatch host"),
                &[&rustls::version::TLS13],
                vec![b"http/1.1".to_vec()],
            )
            .await,
            Err(MitmTlsError::InvalidIdentity)
        ));
        assert!(matches!(
            acceptor
                .prepare_connect(
                    &connect_target("connect-mismatch.example.test:443"),
                    deadline(),
                )
                .await,
            Err(MitmTlsError::InvalidIdentity)
        ));
    }

    #[tokio::test]
    async fn strict_mitm_preserves_single_and_dual_protocol_alpn_sets() {
        let authority = test_authority();
        let host = CanonicalHost::new("protocols.example.test").expect("canonical protocol host");
        let first = authority
            .manager
            .identity_for_host(host.clone(), deadline())
            .await
            .expect("activate initial identity");

        let single = MitmTlsAcceptor::new(
            Arc::clone(&authority.manager),
            protocols(vec![HttpProtocol::Http1]),
        );
        assert_eq!(
            sni_handshake(
                &single,
                &authority.ca_certificate_der,
                ServerName::try_from(host.as_str().to_owned()).expect("valid protocol host"),
                &[&rustls::version::TLS13],
                vec![b"http/1.1".to_vec()],
            )
            .await
            .expect("single-protocol handshake")
            .protocol(),
            HttpProtocol::Http1
        );

        let dual = MitmTlsAcceptor::new(
            Arc::clone(&authority.manager),
            protocols(vec![HttpProtocol::Http2, HttpProtocol::Http1]),
        );
        assert_eq!(
            sni_handshake(
                &dual,
                &authority.ca_certificate_der,
                ServerName::try_from(host.as_str().to_owned()).expect("valid protocol host"),
                &[&rustls::version::TLS13],
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            )
            .await
            .expect("dual-protocol handshake")
            .protocol(),
            HttpProtocol::Http2
        );

        let second = authority
            .manager
            .identity_for_host(host, deadline())
            .await
            .expect("reuse identity across protocol sets");
        assert!(Arc::ptr_eq(&first, &second));
    }

    #[tokio::test]
    async fn strict_mitm_async_activation_reuses_exact_cache_entry() {
        let (authority, signer) = controlled_authority();
        let acceptor = MitmTlsAcceptor::new(
            Arc::clone(&authority.manager),
            protocols(vec![HttpProtocol::Http2, HttpProtocol::Http1]),
        );
        for server_name in ["CACHE.EXAMPLE.TEST", "cache.example.test"] {
            let session = sni_handshake(
                &acceptor,
                &authority.ca_certificate_der,
                ServerName::try_from(server_name.to_owned()).expect("valid cache DNS name"),
                &[&rustls::version::TLS13],
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            )
            .await
            .expect("cache activation handshake");
            assert_eq!(
                session.sni().expect("cache handshake SNI").as_str(),
                "cache.example.test"
            );
        }
        assert_eq!(signer.calls.load(Ordering::Acquire), 1);

        let host = CanonicalHost::new("cache.example.test").expect("canonical cache host");
        let first = authority
            .manager
            .identity_for_host(host.clone(), deadline())
            .await
            .expect("first cached identity");
        let second = authority
            .manager
            .identity_for_host(host, deadline())
            .await
            .expect("second cached identity");
        assert!(Arc::ptr_eq(&first, &second));
    }

    #[tokio::test]
    async fn strict_mitm_activation_wait_is_cancellation_safe() {
        let (authority, signer) = controlled_authority();
        let gate = signer.block();
        let acceptor = MitmTlsAcceptor::new(
            Arc::clone(&authority.manager),
            protocols(vec![HttpProtocol::Http1]),
        );
        let started = signer.started.notified();
        let (transport, client, _) = transport_pair();
        let connector = tokio_rustls::TlsConnector::from(client_config(
            &authority.ca_certificate_der,
            &[&rustls::version::TLS13],
            vec![b"http/1.1".to_vec()],
        ));
        let cancelled_acceptor = acceptor;
        let cancelled =
            tokio::spawn(async move { cancelled_acceptor.accept_sni(transport, deadline()).await });
        let client = tokio::spawn(async move {
            connector
                .connect(
                    ServerName::try_from("cancelled.example.test").expect("valid cancelled host"),
                    client,
                )
                .await
        });
        started.await;
        cancelled.abort();
        assert!(
            cancelled
                .await
                .expect_err("cancel activation")
                .is_cancelled()
        );
        client.abort();
        let _ = client.await;
        signer.unblock(&gate);

        while signer.active.load(Ordering::Acquire) != 0 {
            tokio::task::yield_now().await;
        }
        let calls_after_abandon = signer.calls.load(Ordering::Acquire);
        let identity = authority
            .manager
            .identity_for_host(
                CanonicalHost::new("cancelled.example.test").expect("canonical cancelled host"),
                deadline(),
            )
            .await
            .expect("retry abandoned activation");
        assert_eq!(identity.host().as_str(), "cancelled.example.test");
        assert_eq!(
            signer.calls.load(Ordering::Acquire),
            calls_after_abandon + 1,
            "abandoned activation must not publish its late result"
        );
    }

    #[tokio::test]
    async fn post_spawn_cancellation_remains_joined_by_manager_shutdown() {
        let (authority, signer) = controlled_authority();
        let _gate = signer.block();
        let started = signer.started.notified();
        let manager = Arc::clone(&authority.manager);
        let activation = tokio::spawn(async move {
            manager
                .identity_for_host(
                    CanonicalHost::new("joined.example.test").expect("canonical joined host"),
                    deadline(),
                )
                .await
        });
        started.await;
        activation.abort();
        assert!(
            activation
                .await
                .expect_err("cancel activation caller")
                .is_cancelled()
        );

        authority.manager.shutdown_and_join().await;
        assert_eq!(signer.active.load(Ordering::Acquire), 0);
        assert_eq!(signer.calls.load(Ordering::Acquire), 1);
        assert!(matches!(
            authority
                .manager
                .identity_for_host(
                    CanonicalHost::new("later.example.test").expect("canonical later host"),
                    deadline(),
                )
                .await,
            Err(MitmError::ShuttingDown)
        ));
    }

    struct MismatchedSigner {
        authority: TestCertificateAuthority,
    }

    impl CaSigner for MismatchedSigner {
        fn sign(&self, request: LeafSigningRequest) -> CaSignerFuture<'_> {
            Box::pin(async move {
                let wrong_key = TestLeafKey::generate();
                let leaf = self.authority.sign_leaf_der(
                    wrong_key.spki_der(),
                    request.canonical_host(),
                    request.not_before_unix_seconds(),
                    request.not_after_unix_seconds(),
                    TestLeafProfile::Server,
                );
                IssuedLeafCertificate::new(
                    self.authority.identity().id(),
                    leaf,
                    self.authority.certificate_chain_der().to_vec(),
                    *request.request_binding(),
                )
            })
        }
    }

    #[cfg(unix)]
    struct TestDirectory {
        path: std::path::PathBuf,
    }

    #[cfg(unix)]
    impl TestDirectory {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt as _;

            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .canonicalize()
                .expect("canonical test temp directory")
                .join(format!(
                    "http-access-mitm-tls-test-{}-{sequence}",
                    std::process::id()
                ));
            fs::create_dir(&path).expect("create TLS test directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("set TLS test directory mode");
            Self { path }
        }

        fn write(&self, name: &str, contents: &[u8], mode: u32) -> std::path::PathBuf {
            use std::os::unix::fs::OpenOptionsExt as _;

            let path = self.path.join(name);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&path)
                .expect("create TLS test material");
            file.write_all(contents).expect("write TLS test material");
            path
        }
    }

    #[cfg(unix)]
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[cfg(unix)]
    fn pem(label: &str, der: &[u8]) -> Vec<u8> {
        let encoded = BASE64_STANDARD.encode(der);
        format!("-----BEGIN {label}-----\n{encoded}\n-----END {label}-----\n").into_bytes()
    }
}
