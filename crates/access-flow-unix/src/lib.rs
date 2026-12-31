//! Unix channel adapter for AW Access Flow.
//!
//! This crate owns lexical Unix endpoint validation, Unix connection setup,
//! prebound listener acceptance, physical peer facts, and connector resource
//! costs. It does not bind or publish listener paths, inspect deployment
//! permissions, resolve workload identity, parse product configuration, retry
//! connections, or own readiness and process lifecycle.

#[cfg(unix)]
use access_async_contracts::AccessCancellation;
use access_async_contracts::BoxAccessFuture;
#[cfg(unix)]
use access_flow::AccessFlowIngressOrigin;
use access_flow::EstablishedAccessFlowChannel;
use access_flow_relay::{
    AccessFlowChannelFailure, AccessFlowChannelResourceCost, AccessFlowConnectContext,
    AccessFlowConnector,
};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
#[cfg(unix)]
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
#[cfg(unix)]
use std::time::Duration;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
#[cfg(unix)]
use tokio::time::Instant as TokioInstant;

#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

/// Maximum target-neutral configured Unix path length in UTF-8 bytes.
pub const MAX_NORMALIZED_UNIX_SOCKET_PATH_BYTES: usize = 4096;

/// Linux pathname capacity excluding the terminating NUL.
pub const LINUX_UNIX_SOCKET_PATH_BYTES: usize = 107;

/// Conservative pathname capacity for supported non-Linux Unix ABIs,
/// excluding the terminating NUL.
pub const CONSERVATIVE_UNIX_SOCKET_PATH_BYTES: usize = 103;

#[cfg(any(target_os = "linux", target_os = "android"))]
const CURRENT_UNIX_SOCKET_PATH_BYTES: Option<usize> = Some(LINUX_UNIX_SOCKET_PATH_BYTES);

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
const CURRENT_UNIX_SOCKET_PATH_BYTES: Option<usize> = Some(CONSERVATIVE_UNIX_SOCKET_PATH_BYTES);

#[cfg(not(unix))]
const CURRENT_UNIX_SOCKET_PATH_BYTES: Option<usize> = None;

#[cfg(unix)]
const ACCEPT_RESOURCE_RETRY_LIMIT: u8 = 5;
#[cfg(unix)]
const ACCEPT_RESOURCE_INITIAL_BACKOFF: Duration = Duration::from_millis(10);
#[cfg(unix)]
const ACCEPT_RESOURCE_MAX_BACKOFF: Duration = Duration::from_millis(160);

/// Conservatively projected transient connector setup state.
pub const UNIX_CONNECT_SETUP_BYTES: u64 = 4096;

/// A target-neutral, lexically normalized Unix socket pathname.
///
/// Validation uses Unix `/` separators on every compilation host. It does not
/// inspect the live filesystem or apply the compiling host's `sockaddr_un`
/// capacity.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct NormalizedUnixSocketPath(Box<str>);

impl NormalizedUnixSocketPath {
    /// Validates and retains one configured UTF-8 Unix pathname.
    ///
    /// # Errors
    ///
    /// Rejects a non-absolute or root path, NUL, empty, `.` or `..`
    /// components, a trailing separator, or more than 4096 UTF-8 bytes.
    pub fn new(path: &str) -> Result<Self, UnixSocketPathError> {
        if path.as_bytes().contains(&0) {
            return Err(UnixSocketPathError::ContainsNul);
        }
        if path.len() > MAX_NORMALIZED_UNIX_SOCKET_PATH_BYTES {
            return Err(UnixSocketPathError::TooLong);
        }
        if !path.starts_with('/') {
            return Err(UnixSocketPathError::NotAbsolute);
        }
        if path == "/" {
            return Err(UnixSocketPathError::Root);
        }
        if path.ends_with('/') {
            return Err(UnixSocketPathError::TrailingSeparator);
        }

        for component in path[1..].split('/') {
            match component {
                "" => return Err(UnixSocketPathError::EmptyComponent),
                "." => return Err(UnixSocketPathError::CurrentDirectoryComponent),
                ".." => return Err(UnixSocketPathError::ParentDirectoryComponent),
                _ => {}
            }
        }

        Ok(Self(path.into()))
    }

    /// Returns the normalized Unix pathname.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns its UTF-8 byte length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether the path is empty.
    ///
    /// A valid normalized path is never empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Fixed, path-free lexical validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnixSocketPathError {
    /// The pathname is not Unix-absolute.
    NotAbsolute,
    /// The root directory is not a socket leaf.
    Root,
    /// The pathname contains a NUL.
    ContainsNul,
    /// The pathname ends in `/`.
    TrailingSeparator,
    /// The pathname contains an empty component.
    EmptyComponent,
    /// The pathname contains `.`.
    CurrentDirectoryComponent,
    /// The pathname contains `..`.
    ParentDirectoryComponent,
    /// The target-neutral configured-path ceiling was exceeded.
    TooLong,
}

impl Display for UnixSocketPathError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotAbsolute => "Unix socket path is not absolute",
            Self::Root => "Unix socket path is the root directory",
            Self::ContainsNul => "Unix socket path contains a NUL",
            Self::TrailingSeparator => "Unix socket path has a trailing separator",
            Self::EmptyComponent => "Unix socket path has an empty component",
            Self::CurrentDirectoryComponent => "Unix socket path has a current-directory component",
            Self::ParentDirectoryComponent => "Unix socket path has a parent-directory component",
            Self::TooLong => "Unix socket path exceeds its configured limit",
        })
    }
}

impl Error for UnixSocketPathError {}

/// A strict four-digit octal Unix socket permission mode.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct UnixSocketMode(u16);

impl UnixSocketMode {
    /// Parses exactly four octal digits beginning with `0`.
    ///
    /// # Errors
    ///
    /// Rejects every other spelling rather than normalizing it.
    pub fn parse(value: &str) -> Result<Self, UnixSocketModeError> {
        if value.len() != 4
            || !value.starts_with('0')
            || !value.bytes().all(|byte| matches!(byte, b'0'..=b'7'))
        {
            return Err(UnixSocketModeError);
        }
        let mode = u16::from_str_radix(value, 8).map_err(|_| UnixSocketModeError)?;
        Ok(Self(mode))
    }

    /// Returns the permission bits as an integer.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Invalid strict Unix socket mode spelling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnixSocketModeError;

impl Display for UnixSocketModeError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("Unix socket mode must be four octal digits beginning with zero")
    }
}

impl Error for UnixSocketModeError {}

/// Declared execution ABI for pathname-capacity validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnixExecutionTarget {
    /// Validate for Linux even when configuration is generated elsewhere.
    Linux,
    /// Validate for the current compilation target.
    Current,
}

/// Whether Unix Access Flow activation is available on the current platform.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnixAccessFlowCapability {
    /// Unix streams can be activated.
    Supported,
    /// This target has no Unix stream activation.
    Unsupported,
}

/// Reports the current platform's Unix stream capability.
#[must_use]
#[cfg(unix)]
pub const fn unix_access_flow_capability() -> UnixAccessFlowCapability {
    UnixAccessFlowCapability::Supported
}

/// Reports the current platform's Unix stream capability.
#[must_use]
#[cfg(not(unix))]
pub const fn unix_access_flow_capability() -> UnixAccessFlowCapability {
    UnixAccessFlowCapability::Unsupported
}

/// Reports whether this platform can establish an effective Unix peer UID.
#[must_use]
#[cfg(unix)]
pub const fn unix_peer_uid_capability() -> UnixPeerUidCapability {
    UnixPeerUidCapability::Available
}

/// Reports whether this platform can establish an effective Unix peer UID.
#[must_use]
#[cfg(not(unix))]
pub const fn unix_peer_uid_capability() -> UnixPeerUidCapability {
    UnixPeerUidCapability::Unsupported
}

/// Validated connector endpoint with no listener-publication policy.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct UnixAccessFlowEndpoint {
    path: NormalizedUnixSocketPath,
}

impl UnixAccessFlowEndpoint {
    /// Creates an endpoint from a target-neutral normalized path.
    #[must_use]
    pub const fn new(path: NormalizedUnixSocketPath) -> Self {
        Self { path }
    }

    /// Returns the normalized path.
    #[must_use]
    pub const fn path(&self) -> &NormalizedUnixSocketPath {
        &self.path
    }

    /// Validates pathname capacity and activation capability for a target.
    ///
    /// # Errors
    ///
    /// Returns a fixed unsupported-platform or path-capacity failure.
    pub fn validate_for(
        &self,
        target: UnixExecutionTarget,
    ) -> Result<(), UnixEndpointExecutionError> {
        let capacity = match target {
            UnixExecutionTarget::Linux => LINUX_UNIX_SOCKET_PATH_BYTES,
            UnixExecutionTarget::Current => CURRENT_UNIX_SOCKET_PATH_BYTES
                .ok_or(UnixEndpointExecutionError::UnsupportedPlatform)?,
        };

        if self.path.len() > capacity {
            Err(UnixEndpointExecutionError::PathTooLong)
        } else {
            Ok(())
        }
    }
}

/// Fixed endpoint execution failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnixEndpointExecutionError {
    /// Unix stream activation is unavailable.
    UnsupportedPlatform,
    /// The path exceeds the declared target ABI.
    PathTooLong,
}

impl Display for UnixEndpointExecutionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedPlatform => "Unix Access Flow is unsupported on this platform",
            Self::PathTooLong => "Unix socket path exceeds the execution target capacity",
        })
    }
}

impl Error for UnixEndpointExecutionError {}

/// Availability of effective peer-UID reporting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnixPeerUidCapability {
    /// The adapter established an effective peer UID.
    Available,
    /// The platform cannot establish an effective peer UID.
    Unsupported,
}

/// Physical Unix peer facts created only by this adapter.
///
/// These facts are not workload identity and have no public constructor.
pub struct UnixChannelPeer {
    uid: Option<u32>,
}

impl UnixChannelPeer {
    /// Returns the established effective peer UID when supported.
    #[must_use]
    pub const fn uid(&self) -> Option<u32> {
        self.uid
    }

    /// Reports whether effective peer UID information is available.
    #[must_use]
    pub const fn uid_capability(&self) -> UnixPeerUidCapability {
        if self.uid.is_some() {
            UnixPeerUidCapability::Available
        } else {
            UnixPeerUidCapability::Unsupported
        }
    }

    #[cfg(unix)]
    fn from_stream(stream: &UnixStream) -> Result<Self, UnixListenerAcceptError> {
        if unix_peer_uid_capability() == UnixPeerUidCapability::Available {
            let credential = stream
                .peer_cred()
                .map_err(|_| UnixListenerAcceptError::PeerCredentialUnavailable)?;
            Ok(Self {
                uid: Some(credential.uid()),
            })
        } else {
            Ok(Self { uid: None })
        }
    }
}

/// Stream produced by the Unix connector or listener adapter.
///
/// The wrapper remains present on non-Unix targets so generic relay code
/// compiles, but no public non-Unix constructor exists and activation returns a
/// deterministic unsupported-platform error.
///
/// ```compile_fail
/// let _ = access_flow_unix::UnixAccessFlowStream {};
/// ```
pub struct UnixAccessFlowStream {
    #[cfg(unix)]
    inner: UnixStream,
    #[cfg(not(unix))]
    _unsupported: UnsupportedUnixConstruction,
}

#[cfg(unix)]
impl UnixAccessFlowStream {
    fn new(inner: UnixStream) -> Self {
        Self { inner }
    }
}

#[cfg(unix)]
impl AsyncRead for UnixAccessFlowStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

#[cfg(not(unix))]
impl AsyncRead for UnixAccessFlowStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        _buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let _ = self;
        Poll::Ready(Err(io::Error::from(io::ErrorKind::Unsupported)))
    }
}

#[cfg(unix)]
impl AsyncWrite for UnixAccessFlowStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[cfg(not(unix))]
impl AsyncWrite for UnixAccessFlowStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        _buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let _ = self;
        Poll::Ready(Err(io::Error::from(io::ErrorKind::Unsupported)))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self;
        Poll::Ready(Err(io::Error::from(io::ErrorKind::Unsupported)))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self;
        Poll::Ready(Err(io::Error::from(io::ErrorKind::Unsupported)))
    }
}

/// Stateless Unix connector using the configured pathname for every flow.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnixAccessFlowConnector;

impl UnixAccessFlowConnector {
    /// Creates the stateless connector.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl AccessFlowConnector for UnixAccessFlowConnector {
    type Endpoint = UnixAccessFlowEndpoint;
    type Stream = UnixAccessFlowStream;

    fn connect<'a>(
        &'a self,
        endpoint: &'a Self::Endpoint,
        context: AccessFlowConnectContext<'a>,
    ) -> BoxAccessFuture<'a, Result<Self::Stream, AccessFlowChannelFailure>> {
        #[cfg(unix)]
        {
            Box::pin(async move { connect(endpoint, context).await })
        }
        #[cfg(not(unix))]
        {
            let _ = (endpoint, context);
            Box::pin(std::future::ready(Err(
                AccessFlowChannelFailure::UnsupportedPlatform,
            )))
        }
    }

    fn resource_projection(
        &self,
        endpoint: &Self::Endpoint,
    ) -> Result<AccessFlowChannelResourceCost, AccessFlowChannelFailure> {
        endpoint
            .validate_for(UnixExecutionTarget::Current)
            .map_err(map_execution_failure)?;
        AccessFlowChannelResourceCost::new(
            u64::try_from(endpoint.path().len())
                .map_err(|_| AccessFlowChannelFailure::ResourceExhausted)?,
            1,
            1,
            UNIX_CONNECT_SETUP_BYTES,
            0,
        )
    }
}

#[cfg(unix)]
async fn connect(
    endpoint: &UnixAccessFlowEndpoint,
    context: AccessFlowConnectContext<'_>,
) -> Result<UnixAccessFlowStream, AccessFlowChannelFailure> {
    endpoint
        .validate_for(UnixExecutionTarget::Current)
        .map_err(map_execution_failure)?;
    run_connect_until(
        context.deadline(),
        context.cancellation(),
        UnixStream::connect(endpoint.path().as_str()),
    )
    .await
    .map(UnixAccessFlowStream::new)
}

fn map_execution_failure(error: UnixEndpointExecutionError) -> AccessFlowChannelFailure {
    match error {
        UnixEndpointExecutionError::UnsupportedPlatform => {
            AccessFlowChannelFailure::UnsupportedPlatform
        }
        UnixEndpointExecutionError::PathTooLong => AccessFlowChannelFailure::InvalidEndpoint,
    }
}

#[cfg(unix)]
async fn run_connect_until<T>(
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
    operation: impl Future<Output = io::Result<T>>,
) -> Result<T, AccessFlowChannelFailure> {
    if cancellation.is_cancelled() {
        return Err(AccessFlowChannelFailure::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(AccessFlowChannelFailure::DeadlineExceeded);
    }

    let cancelled = cancellation.cancelled();
    let elapsed = tokio::time::sleep_until(TokioInstant::from_std(deadline));
    tokio::pin!(cancelled);
    tokio::pin!(elapsed);
    tokio::pin!(operation);
    tokio::select! {
        biased;
        () = &mut cancelled => Err(AccessFlowChannelFailure::Cancelled),
        () = &mut elapsed => Err(AccessFlowChannelFailure::DeadlineExceeded),
        result = &mut operation => result
            .map_err(|_| AccessFlowChannelFailure::Unavailable),
    }
}

/// Adapter over one application-owned, prebound Unix listener.
///
/// The application remains responsible for bind, lock, staged publication,
/// mode, readiness, stale-path cleanup, and shutdown ordering.
///
/// ```compile_fail
/// let _ = access_flow_unix::UnixAccessFlowListenerAdapter {};
/// ```
pub struct UnixAccessFlowListenerAdapter {
    #[cfg(unix)]
    listener: UnixListener,
    #[cfg(unix)]
    admission_timeout: Duration,
    #[cfg(not(unix))]
    _unsupported: UnsupportedUnixConstruction,
}

#[cfg(not(unix))]
struct UnsupportedUnixConstruction;

#[cfg(unix)]
impl UnixAccessFlowListenerAdapter {
    /// Adopts one already bound and published Tokio Unix listener.
    ///
    /// # Errors
    ///
    /// Rejects a zero admission timeout.
    pub fn from_prebound(
        listener: UnixListener,
        admission_timeout: Duration,
    ) -> Result<Self, UnixListenerAdapterConfigError> {
        if admission_timeout.is_zero() {
            return Err(UnixListenerAdapterConfigError);
        }
        Ok(Self {
            listener,
            admission_timeout,
        })
    }

    /// Accepts one channel, establishes physical peer facts, and hands the
    /// private stream to the channel-neutral Access Flow acceptor boundary.
    /// The server admission deadline starts only after channel acceptance.
    ///
    /// # Errors
    ///
    /// Returns only fixed listener, peer-credential, deadline, or cancellation
    /// categories. No path or underlying I/O text crosses this boundary.
    pub async fn accept(
        &self,
        cancellation: &dyn AccessCancellation,
    ) -> Result<AcceptedUnixAccessFlowChannel, UnixListenerAcceptError> {
        let (stream, _) = run_accept_until(cancellation, || self.listener.accept()).await?;
        let admission_deadline = Instant::now()
            .checked_add(self.admission_timeout)
            .ok_or(UnixListenerAcceptError::AdmissionDeadlineOverflow)?;
        let peer = UnixChannelPeer::from_stream(&stream)?;
        Ok(AcceptedUnixAccessFlowChannel {
            channel: EstablishedAccessFlowChannel::new(
                UnixAccessFlowStream::new(stream),
                peer,
                AccessFlowIngressOrigin::LocalWorkstation,
            ),
            admission_deadline,
        })
    }
}

#[cfg(not(unix))]
impl UnixAccessFlowListenerAdapter {
    /// Returns the deterministic listener activation failure on a non-Unix
    /// target.
    ///
    /// # Errors
    ///
    /// Always returns [`UnixListenerAcceptError::UnsupportedPlatform`].
    pub fn unsupported_activation() -> Result<Self, UnixListenerAcceptError> {
        Err(UnixListenerAcceptError::UnsupportedPlatform)
    }
}

#[cfg(unix)]
async fn run_accept_until<T, F, Fut>(
    cancellation: &dyn AccessCancellation,
    mut operation: F,
) -> Result<T, UnixListenerAcceptError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let mut resource_backoff = AcceptResourceBackoff::new();
    loop {
        if cancellation.is_cancelled() {
            return Err(UnixListenerAcceptError::Cancelled);
        }
        let result = tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                return Err(UnixListenerAcceptError::Cancelled);
            }
            result = operation() => result,
        };
        match result {
            Ok(accepted) => return Ok(accepted),
            Err(error) => match accept_error_disposition(&error, &mut resource_backoff) {
                UnixAcceptErrorDisposition::Retry => {
                    tokio::select! {
                        biased;
                        () = cancellation.cancelled() => {
                            return Err(UnixListenerAcceptError::Cancelled);
                        }
                        () = tokio::task::yield_now() => {}
                    }
                }
                UnixAcceptErrorDisposition::RetryAfter(delay) => {
                    tokio::select! {
                        biased;
                        () = cancellation.cancelled() => {
                            return Err(UnixListenerAcceptError::Cancelled);
                        }
                        () = tokio::time::sleep(delay) => {}
                    }
                }
                UnixAcceptErrorDisposition::Fatal(error) => return Err(error),
            },
        }
    }
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UnixAcceptErrorDisposition {
    Retry,
    RetryAfter(Duration),
    Fatal(UnixListenerAcceptError),
}

#[cfg(unix)]
struct AcceptResourceBackoff {
    failures: u8,
}

#[cfg(unix)]
impl AcceptResourceBackoff {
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

#[cfg(unix)]
fn accept_error_disposition(
    error: &io::Error,
    resource_backoff: &mut AcceptResourceBackoff,
) -> UnixAcceptErrorDisposition {
    let raw = error.raw_os_error();
    if matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
    ) || linux_pending_network_accept_error(raw)
    {
        return UnixAcceptErrorDisposition::Retry;
    }
    if raw.is_some_and(|raw| {
        [
            rustix::io::Errno::MFILE.raw_os_error(),
            rustix::io::Errno::NFILE.raw_os_error(),
        ]
        .contains(&raw)
    }) {
        return resource_backoff.next_delay().map_or(
            UnixAcceptErrorDisposition::Fatal(UnixListenerAcceptError::ResourceExhausted),
            UnixAcceptErrorDisposition::RetryAfter,
        );
    }
    UnixAcceptErrorDisposition::Fatal(UnixListenerAcceptError::Unavailable)
}

#[cfg(target_os = "linux")]
fn linux_pending_network_accept_error(raw: Option<i32>) -> bool {
    raw.is_some_and(|raw| {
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
    })
}

#[cfg(all(unix, not(target_os = "linux")))]
const fn linux_pending_network_accept_error(_raw: Option<i32>) -> bool {
    false
}

/// One adapter-accepted Unix channel and its newly started admission deadline.
pub struct AcceptedUnixAccessFlowChannel {
    channel: EstablishedAccessFlowChannel<UnixAccessFlowStream, UnixChannelPeer>,
    admission_deadline: Instant,
}

impl AcceptedUnixAccessFlowChannel {
    /// Returns the absolute deadline created at channel acceptance.
    #[must_use]
    pub const fn admission_deadline(&self) -> Instant {
        self.admission_deadline
    }

    /// Releases the opaque established channel and its exact deadline to the
    /// channel-neutral acceptor.
    #[must_use]
    pub fn into_access_flow(
        self,
    ) -> (
        EstablishedAccessFlowChannel<UnixAccessFlowStream, UnixChannelPeer>,
        Instant,
    ) {
        (self.channel, self.admission_deadline)
    }
}

/// Invalid prebound-listener adapter configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnixListenerAdapterConfigError;

impl Display for UnixListenerAdapterConfigError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("Unix Access Flow admission timeout must be positive")
    }
}

impl Error for UnixListenerAdapterConfigError {}

/// Fixed prebound-listener acceptance failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnixListenerAcceptError {
    /// Unix listener activation is unavailable on this platform.
    UnsupportedPlatform,
    /// The listener could not accept a channel.
    Unavailable,
    /// Listener descriptor resources remained exhausted after bounded retry.
    ResourceExhausted,
    /// Effective peer credentials were expected but unavailable.
    PeerCredentialUnavailable,
    /// The admission timeout could not produce a representable deadline.
    AdmissionDeadlineOverflow,
    /// Caller-owned cancellation became observable.
    Cancelled,
}

impl Display for UnixListenerAcceptError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedPlatform => {
                "Unix Access Flow listener is unsupported on this platform"
            }
            Self::Unavailable => "Unix Access Flow listener is unavailable",
            Self::ResourceExhausted => {
                "Unix Access Flow listener descriptor resources are exhausted"
            }
            Self::PeerCredentialUnavailable => "Unix peer credentials are unavailable",
            Self::AdmissionDeadlineOverflow => {
                "Unix Access Flow admission deadline is not representable"
            }
            Self::Cancelled => "Unix Access Flow listener acceptance was cancelled",
        })
    }
}

impl Error for UnixListenerAcceptError {}

#[cfg(test)]
mod tests;
