//! Bounded forwarding for a product-authorized, admitted TCP flow.

use std::fmt;
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use access_async_contracts::AccessCancellation;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::{AcceptedAccessFlow, AccessFlowDestination};

/// Checked resource bounds for one opaque TCP connection.
#[derive(Clone, Copy, Debug)]
pub struct AccessFlowTcpLimits {
    connect_timeout: Duration,
    idle_timeout: Duration,
    max_lifetime: Duration,
    buffer_bytes: usize,
}

impl AccessFlowTcpLimits {
    /// Checks positive timeouts (at most 365 days) and a per-direction buffer
    /// between one byte and one MiB. Lifetime includes outbound connection time.
    ///
    /// # Errors
    /// Returns an error if any bound is outside these limits.
    pub fn new(
        connect_timeout: Duration,
        idle_timeout: Duration,
        max_lifetime: Duration,
        buffer_bytes: usize,
    ) -> Result<Self, AccessFlowTcpLimitsError> {
        let maximum = Duration::from_hours(365 * 24);
        if [connect_timeout, idle_timeout, max_lifetime]
            .iter()
            .any(|duration| duration.is_zero() || *duration > maximum)
            || !(1..=1024 * 1024).contains(&buffer_bytes)
        {
            return Err(AccessFlowTcpLimitsError);
        }
        Ok(Self {
            connect_timeout,
            idle_timeout,
            max_lifetime,
            buffer_bytes,
        })
    }
}

/// An invalid forwarding resource bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessFlowTcpLimitsError;

impl fmt::Display for AccessFlowTcpLimitsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid access flow TCP forwarding limits")
    }
}
impl std::error::Error for AccessFlowTcpLimitsError {}

/// Sanitized termination classification; contains no application bytes or I/O diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessFlowTcpCloseReason {
    /// Both stream directions ended normally.
    Completed,
    /// Product cancellation stopped the flow.
    Cancelled,
    /// Outbound connection exceeded its bound.
    ConnectTimeout,
    /// Outbound connection failed.
    ConnectFailed,
    /// Neither direction successfully wrote payload within the idle bound.
    IdleTimeout,
    /// Absolute lifetime, including connection establishment, elapsed.
    LifetimeExceeded,
    /// A stream read, write, flush, or shutdown failed.
    IoError,
}

/// Counts successfully written payload bytes, including partial transfers on failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessFlowTcpOutcome {
    /// Bytes written to the destination socket.
    pub bytes_to_destination: u64,
    /// Bytes written back to the admitted client stream.
    pub bytes_to_client: u64,
    /// Sanitized termination reason.
    pub reason: AccessFlowTcpCloseReason,
}

/// Forwards to exactly the admitted original IPv4 destination.
///
/// The product MUST authorize opaque TCP handling and the destination (including
/// protected-target/network checks) before calling this function. Admission alone
/// does not imply TCP forwarding permission. No application bytes are read before
/// the outbound connection succeeds. No HTTP detection or fallback is performed.
/// Each EOF shuts down only the opposite write half, allowing the remaining
/// direction to drain until EOF or a bound expires. Idle time resets only when
/// payload bytes are successfully written, never on EOF or control activity.
pub async fn forward_access_flow_tcp<S, A, C>(
    accepted: AcceptedAccessFlow<S, A, C>,
    limits: &AccessFlowTcpLimits,
    cancellation: &dyn AccessCancellation,
) -> AccessFlowTcpOutcome
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let parts = accepted.into_parts();
    forward_tcp_stream(parts.io, parts.destination, limits, cancellation).await
}

/// Forwards a product-authorized stream to a checked IPv4 destination.
///
/// The caller must preserve the admitted destination and complete opaque TCP
/// policy and protected-target checks before calling. This lower-level entry
/// permits products to consume admission facts to build cancellation observers.
pub async fn forward_tcp_stream<S>(
    io: S,
    destination: AccessFlowDestination,
    limits: &AccessFlowTcpLimits,
    cancellation: &dyn AccessCancellation,
) -> AccessFlowTcpOutcome
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let started = Instant::now();
    let lifetime = started + limits.max_lifetime;
    let destination = SocketAddrV4::new(destination.address(), destination.port().get());
    let failed = |reason| AccessFlowTcpOutcome {
        bytes_to_destination: 0,
        bytes_to_client: 0,
        reason,
    };
    if cancellation.is_cancelled() {
        return failed(AccessFlowTcpCloseReason::Cancelled);
    }
    let socket = tokio::select! {
        biased;
        () = cancellation.cancelled() => return failed(AccessFlowTcpCloseReason::Cancelled),
        () = tokio::time::sleep_until(lifetime) => return failed(AccessFlowTcpCloseReason::LifetimeExceeded),
        () = tokio::time::sleep_until(started + limits.connect_timeout) => return failed(AccessFlowTcpCloseReason::ConnectTimeout),
        result = TcpStream::connect(destination) => match result {
            Ok(socket) => socket,
            Err(_) => return failed(AccessFlowTcpCloseReason::ConnectFailed),
        },
    };
    relay(io, socket, limits, lifetime, cancellation).await
}

async fn relay<S, T>(
    client: S,
    destination: T,
    limits: &AccessFlowTcpLimits,
    lifetime: Instant,
    cancellation: &dyn AccessCancellation,
) -> AccessFlowTcpOutcome
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (client_read, client_write) = tokio::io::split(client);
    let (destination_read, destination_write) = tokio::io::split(destination);
    let to_destination = AtomicU64::new(0);
    let to_client = AtomicU64::new(0);
    let (activity, _) = watch::channel(Instant::now());
    let copy = async {
        tokio::try_join!(
            pump(
                client_read,
                destination_write,
                limits.buffer_bytes,
                &to_destination,
                &activity
            ),
            pump(
                destination_read,
                client_write,
                limits.buffer_bytes,
                &to_client,
                &activity
            ),
        )
    };
    let idle = async {
        loop {
            let deadline = *activity.borrow() + limits.idle_timeout;
            tokio::time::sleep_until(deadline).await;
            if Instant::now() >= *activity.borrow() + limits.idle_timeout {
                break;
            }
        }
    };
    let reason = tokio::select! {
        biased;
        () = cancellation.cancelled() => AccessFlowTcpCloseReason::Cancelled,
        () = tokio::time::sleep_until(lifetime) => AccessFlowTcpCloseReason::LifetimeExceeded,
        () = idle => AccessFlowTcpCloseReason::IdleTimeout,
        result = copy => if result.is_ok() { AccessFlowTcpCloseReason::Completed } else { AccessFlowTcpCloseReason::IoError },
    };
    AccessFlowTcpOutcome {
        bytes_to_destination: to_destination.load(Ordering::Relaxed),
        bytes_to_client: to_client.load(Ordering::Relaxed),
        reason,
    }
}

async fn pump<R, W>(
    mut reader: R,
    mut writer: W,
    buffer_bytes: usize,
    count: &AtomicU64,
    activity: &watch::Sender<Instant>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0; buffer_bytes];
    loop {
        let length = reader.read(&mut buffer).await?;
        if length == 0 {
            return writer.shutdown().await;
        }
        let mut offset = 0;
        while offset < length {
            let written = writer.write(&buffer[offset..length]).await?;
            if written == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            count.fetch_add(written as u64, Ordering::Relaxed);
            activity.send_replace(Instant::now());
            offset += written;
        }
        writer.flush().await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use access_async_contracts::BoxAccessFuture;

    struct Cancellation(bool);
    impl AccessCancellation for Cancellation {
        fn is_cancelled(&self) -> bool {
            self.0
        }
        fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
            Box::pin(async move {
                if !self.0 {
                    std::future::pending::<()>().await;
                }
            })
        }
    }

    fn limits() -> AccessFlowTcpLimits {
        AccessFlowTcpLimits::new(
            Duration::from_secs(1),
            Duration::from_millis(50),
            Duration::from_secs(2),
            3,
        )
        .unwrap()
    }

    #[test]
    fn bounds_are_checked() {
        assert!(
            AccessFlowTcpLimits::new(
                Duration::ZERO,
                Duration::from_secs(1),
                Duration::from_secs(1),
                1
            )
            .is_err()
        );
        assert!(
            AccessFlowTcpLimits::new(
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::from_secs(1),
                0
            )
            .is_err()
        );
        assert!(
            AccessFlowTcpLimits::new(
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::from_secs(1),
                1024 * 1024 + 1
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn server_first_and_half_close_preserve_response_and_counts() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = AccessFlowDestination::new(
            std::net::Ipv4Addr::LOCALHOST,
            listener.local_addr().unwrap().port(),
        )
        .unwrap();
        let (mut client, ingress) = tokio::io::duplex(32);
        let server = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(b"greeting").await.unwrap();
            let mut request = Vec::new();
            socket.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");
            socket.write_all(b"response").await.unwrap();
            socket.shutdown().await.unwrap();
        };
        let application = async {
            let mut greeting = [0; 8];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"greeting");
            client.write_all(b"request").await.unwrap();
            client.shutdown().await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"response");
        };
        // Let the lifetime bound act as a watchdog without a shorter idle
        // deadline interrupting the half-close exchange.
        let watchdog = Duration::from_secs(30);
        let limits = AccessFlowTcpLimits::new(watchdog, watchdog, watchdog, 3).unwrap();
        let (outcome, (), ()) = tokio::join!(
            forward_tcp_stream(ingress, destination, &limits, &Cancellation(false)),
            server,
            application
        );
        assert_eq!(
            outcome,
            AccessFlowTcpOutcome {
                bytes_to_destination: 7,
                bytes_to_client: 16,
                reason: AccessFlowTcpCloseReason::Completed
            }
        );
    }

    #[tokio::test]
    async fn idle_and_lifetime_terminate_open_streams() {
        for (lifetime, expected) in [
            (
                Duration::from_secs(1),
                AccessFlowTcpCloseReason::IdleTimeout,
            ),
            (
                Duration::from_millis(5),
                AccessFlowTcpCloseReason::LifetimeExceeded,
            ),
        ] {
            let (_client, ingress) = tokio::io::duplex(8);
            let (destination, _server) = tokio::io::duplex(8);
            let outcome = relay(
                ingress,
                destination,
                &limits(),
                Instant::now() + lifetime,
                &Cancellation(false),
            )
            .await;
            assert_eq!(outcome.reason, expected);
            assert_eq!(outcome.bytes_to_destination, 0);
        }
    }

    #[tokio::test]
    async fn already_cancelled_does_not_connect_or_read_payload() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = AccessFlowDestination::new(
            std::net::Ipv4Addr::LOCALHOST,
            listener.local_addr().unwrap().port(),
        )
        .unwrap();
        let (_client, ingress) = tokio::io::duplex(8);
        let outcome =
            forward_tcp_stream(ingress, destination, &limits(), &Cancellation(true)).await;
        assert_eq!(outcome.reason, AccessFlowTcpCloseReason::Cancelled);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn blocked_write_is_idle_and_partial_bytes_are_counted() {
        let (mut client, ingress) = tokio::io::duplex(32);
        let (destination, _server) = tokio::io::duplex(4);
        client.write_all(b"0123456789").await.unwrap();
        let outcome = relay(
            ingress,
            destination,
            &limits(),
            Instant::now() + Duration::from_secs(1),
            &Cancellation(false),
        )
        .await;
        assert_eq!(outcome.reason, AccessFlowTcpCloseReason::IdleTimeout);
        assert_eq!(outcome.bytes_to_destination, 4);
    }
    #[tokio::test]
    async fn live_cancellation_interrupts_forwarding() {
        struct Stop(watch::Receiver<bool>);
        impl AccessCancellation for Stop {
            fn is_cancelled(&self) -> bool {
                *self.0.borrow()
            }
            fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
                let mut receiver = self.0.clone();
                Box::pin(async move {
                    loop {
                        if *receiver.borrow_and_update() {
                            return;
                        }
                        if receiver.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                })
            }
        }
        let (signal, receiver) = watch::channel(false);
        let stop = Stop(receiver);
        let (mut client, ingress) = tokio::io::duplex(32);
        let (destination, mut server) = tokio::io::duplex(32);
        let interaction = async {
            client.write_all(b"payload").await.unwrap();
            let mut bytes = [0; 7];
            server.read_exact(&mut bytes).await.unwrap();
            signal.send_replace(true);
        };
        let limits = limits();
        let (outcome, ()) = tokio::join!(
            relay(
                ingress,
                destination,
                &limits,
                Instant::now() + Duration::from_secs(1),
                &stop
            ),
            interaction
        );
        assert_eq!(outcome.reason, AccessFlowTcpCloseReason::Cancelled);
        assert_eq!(outcome.bytes_to_destination, 7);
    }
}
