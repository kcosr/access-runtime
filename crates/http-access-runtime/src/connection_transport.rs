use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use http_access_mitm::{
    MitmTlsAcceptor, MitmTlsError, MitmTlsSession, MitmTlsSniFailure, MitmTransport,
    PreparedConnectTlsAcceptor, StaticTlsAcceptor,
};
use http_access_types::{
    CanonicalAuthority, CanonicalHost, HttpProtocol, HttpProtocolSet, IngressMode,
};
use http_access_url::CanonicalConnectTarget;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::sleep_until;

use crate::listener::ConnectionShutdown;

const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub(crate) trait ConnectionIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> ConnectionIo for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

pub(crate) type BoxedConnectionIo = Box<dyn ConnectionIo>;

/// Sanitized connection activation outcomes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ConnectionActivationError {
    Shutdown,
    DeadlineExceeded,
    Invariant,
    Transport,
    Tls(MitmTlsError),
    TlsSni {
        phase: http_access_mitm::MitmTlsSniFailurePhase,
        error: MitmTlsError,
        server_name: Option<CanonicalHost>,
    },
}

/// Authoritative connection evidence that is independent of framed headers.
#[derive(Clone)]
pub(crate) enum ConnectionAuthority {
    ExplicitHttp,
    OriginHttp,
    TransparentHttp {
        original_destination: SocketAddr,
    },
    ExplicitHttps,
    OriginHttps,
    TransparentHttps {
        original_destination: SocketAddr,
        sni: CanonicalHost,
    },
    ConnectMitm {
        target: Box<CanonicalConnectTarget>,
        sni: Option<CanonicalHost>,
    },
}

pub(crate) struct ConnectionAuthorityEvidence<'a> {
    pub(crate) ingress_mode: IngressMode,
    pub(crate) connect_authority: Option<&'a CanonicalAuthority>,
    pub(crate) sni: Option<&'a CanonicalHost>,
    pub(crate) destination_port: Option<u16>,
}

impl ConnectionAuthority {
    pub(crate) fn request_evidence(&self) -> ConnectionAuthorityEvidence<'_> {
        match self {
            Self::ExplicitHttp => ConnectionAuthorityEvidence {
                ingress_mode: IngressMode::ExplicitHttp,
                connect_authority: None,
                sni: None,
                destination_port: None,
            },
            Self::OriginHttp => ConnectionAuthorityEvidence {
                ingress_mode: IngressMode::OriginHttp,
                connect_authority: None,
                sni: None,
                destination_port: None,
            },
            Self::TransparentHttp {
                original_destination,
            } => ConnectionAuthorityEvidence {
                ingress_mode: IngressMode::TransparentHttp,
                connect_authority: None,
                sni: None,
                destination_port: Some(original_destination.port()),
            },
            Self::ExplicitHttps => ConnectionAuthorityEvidence {
                ingress_mode: IngressMode::ExplicitHttps,
                connect_authority: None,
                sni: None,
                destination_port: None,
            },
            Self::OriginHttps => ConnectionAuthorityEvidence {
                ingress_mode: IngressMode::OriginHttps,
                connect_authority: None,
                sni: None,
                destination_port: None,
            },
            Self::TransparentHttps {
                original_destination,
                sni,
            } => ConnectionAuthorityEvidence {
                ingress_mode: IngressMode::TransparentHttps,
                connect_authority: None,
                sni: Some(sni),
                destination_port: Some(original_destination.port()),
            },
            Self::ConnectMitm { target, sni } => ConnectionAuthorityEvidence {
                ingress_mode: IngressMode::ConnectMitmInner,
                connect_authority: Some(target.authority()),
                sni: sni.as_ref(),
                destination_port: None,
            },
        }
    }
}

impl fmt::Debug for ConnectionAuthority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExplicitHttp => formatter.write_str("ExplicitHttp"),
            Self::OriginHttp => formatter.write_str("OriginHttp"),
            Self::TransparentHttp { .. } => formatter
                .debug_struct("TransparentHttp")
                .field("original_destination", &"[REDACTED]")
                .finish(),
            Self::ExplicitHttps => formatter.write_str("ExplicitHttps"),
            Self::OriginHttps => formatter.write_str("OriginHttps"),
            Self::TransparentHttps { .. } => formatter
                .debug_struct("TransparentHttps")
                .field("original_destination", &"[REDACTED]")
                .field("sni", &"[REDACTED]")
                .finish(),
            Self::ConnectMitm { .. } => formatter
                .debug_struct("ConnectMitm")
                .field("target", &"[REDACTED]")
                .field("sni", &"[REDACTED]")
                .finish(),
        }
    }
}

pub(crate) struct SelectedConnection {
    io: BoxedConnectionIo,
    protocol: HttpProtocol,
    authority: ConnectionAuthority,
}

impl SelectedConnection {
    pub(crate) fn into_parts(self) -> (BoxedConnectionIo, HttpProtocol, ConnectionAuthority) {
        (self.io, self.protocol, self.authority)
    }
}

/// Identity-complete CONNECT TLS state retained across successful response publication.
pub(crate) struct PreparedConnectTransport {
    acceptor: PreparedConnectTlsAcceptor,
    target: CanonicalConnectTarget,
}

pub(crate) async fn prepare_connect_tls(
    acceptor: &MitmTlsAcceptor,
    target: &CanonicalConnectTarget,
    absolute_deadline: Instant,
    shutdown: &mut ConnectionShutdown,
) -> Result<PreparedConnectTransport, ConnectionActivationError> {
    let prepared = activate_before_shutdown(
        shutdown,
        acceptor.prepare_connect(target, absolute_deadline),
    )
    .await?
    .map_err(map_tls_error)?;
    Ok(PreparedConnectTransport {
        acceptor: prepared,
        target: target.clone(),
    })
}

impl PreparedConnectTransport {
    pub(crate) async fn accept<T>(
        self,
        transport: T,
        shutdown: &mut ConnectionShutdown,
    ) -> Result<SelectedConnection, ConnectionActivationError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let session = Box::pin(activate_before_shutdown(
            shutdown,
            self.acceptor
                .accept(Box::new(TokioMitmTransport(transport))),
        ))
        .await?
        .map_err(map_tls_error)?;
        let sni = session.sni().cloned();
        Ok(selected_tls(
            session,
            ConnectionAuthority::ConnectMitm {
                target: Box::new(self.target),
                sni,
            },
        ))
    }
}

pub(crate) async fn activate_explicit_plaintext<T>(
    stream: T,
    protocols: &HttpProtocolSet,
    absolute_protocol_deadline: Instant,
    shutdown: &mut ConnectionShutdown,
) -> Result<SelectedConnection, ConnectionActivationError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    activate_plaintext(
        stream,
        protocols,
        absolute_protocol_deadline,
        ConnectionAuthority::ExplicitHttp,
        shutdown,
    )
    .await
}

pub(crate) async fn activate_origin_plaintext<T>(
    stream: T,
    protocols: &HttpProtocolSet,
    absolute_protocol_deadline: Instant,
    shutdown: &mut ConnectionShutdown,
) -> Result<SelectedConnection, ConnectionActivationError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    activate_plaintext(
        stream,
        protocols,
        absolute_protocol_deadline,
        ConnectionAuthority::OriginHttp,
        shutdown,
    )
    .await
}

pub(crate) async fn activate_transparent_plaintext<T>(
    stream: T,
    protocols: &HttpProtocolSet,
    original_destination: SocketAddr,
    absolute_protocol_deadline: Instant,
    shutdown: &mut ConnectionShutdown,
) -> Result<SelectedConnection, ConnectionActivationError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    activate_plaintext(
        stream,
        protocols,
        absolute_protocol_deadline,
        ConnectionAuthority::TransparentHttp {
            original_destination,
        },
        shutdown,
    )
    .await
}

pub(crate) async fn activate_explicit_tls<T>(
    stream: T,
    acceptor: &StaticTlsAcceptor,
    absolute_deadline: Instant,
    shutdown: &mut ConnectionShutdown,
) -> Result<SelectedConnection, ConnectionActivationError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    activate_static_tls(
        stream,
        acceptor,
        absolute_deadline,
        ConnectionAuthority::ExplicitHttps,
        shutdown,
    )
    .await
}

pub(crate) async fn activate_origin_tls<T>(
    stream: T,
    acceptor: &StaticTlsAcceptor,
    absolute_deadline: Instant,
    shutdown: &mut ConnectionShutdown,
) -> Result<SelectedConnection, ConnectionActivationError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    activate_static_tls(
        stream,
        acceptor,
        absolute_deadline,
        ConnectionAuthority::OriginHttps,
        shutdown,
    )
    .await
}

async fn activate_static_tls<T>(
    stream: T,
    acceptor: &StaticTlsAcceptor,
    absolute_deadline: Instant,
    authority: ConnectionAuthority,
    shutdown: &mut ConnectionShutdown,
) -> Result<SelectedConnection, ConnectionActivationError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let session = Box::pin(activate_before_shutdown(
        shutdown,
        acceptor.accept(Box::new(TokioMitmTransport(stream)), absolute_deadline),
    ))
    .await?
    .map_err(map_tls_error)?;
    Ok(selected_tls(session, authority))
}

pub(crate) async fn activate_transparent_tls<T>(
    stream: T,
    acceptor: &MitmTlsAcceptor,
    original_destination: SocketAddr,
    absolute_deadline: Instant,
    shutdown: &mut ConnectionShutdown,
) -> Result<SelectedConnection, ConnectionActivationError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let session = Box::pin(activate_before_shutdown(
        shutdown,
        acceptor.accept_sni(Box::new(TokioMitmTransport(stream)), absolute_deadline),
    ))
    .await?
    .map_err(|error| map_sni_tls_error(&error))?;
    let sni = session
        .sni()
        .cloned()
        .ok_or(ConnectionActivationError::Tls(
            MitmTlsError::MissingServerName,
        ))?;
    Ok(selected_tls(
        session,
        ConnectionAuthority::TransparentHttps {
            original_destination,
            sni,
        },
    ))
}

async fn activate_plaintext<T>(
    mut stream: T,
    protocols: &HttpProtocolSet,
    absolute_deadline: Instant,
    authority: ConnectionAuthority,
    shutdown: &mut ConnectionShutdown,
) -> Result<SelectedConnection, ConnectionActivationError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let configured = protocols.protocols();
    let (protocol, prefix) = match configured {
        [protocol] => (*protocol, Prefix::empty()),
        [HttpProtocol::Http1, HttpProtocol::Http2] | [HttpProtocol::Http2, HttpProtocol::Http1] => {
            detect_plaintext_protocol(&mut stream, absolute_deadline, shutdown).await?
        }
        _ => return Err(ConnectionActivationError::Invariant),
    };
    Ok(SelectedConnection {
        io: Box::new(PrefixedIo::new(stream, prefix)),
        protocol,
        authority,
    })
}

async fn detect_plaintext_protocol<T>(
    stream: &mut T,
    absolute_deadline: Instant,
    shutdown: &mut ConnectionShutdown,
) -> Result<(HttpProtocol, Prefix), ConnectionActivationError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut prefix = Prefix::empty();
    loop {
        if Instant::now() >= absolute_deadline {
            return Err(ConnectionActivationError::DeadlineExceeded);
        }
        let read = tokio::select! {
            biased;
            () = shutdown.requested() => return Err(ConnectionActivationError::Shutdown),
            () = sleep_until(absolute_deadline.into()) => {
                return Err(ConnectionActivationError::DeadlineExceeded);
            }
            result = stream.read(&mut prefix.bytes[prefix.len..]) => {
                result.map_err(|_| ConnectionActivationError::Transport)?
            }
        };
        if read == 0 {
            return Err(ConnectionActivationError::Transport);
        }
        prefix.len += read;
        if !HTTP2_PREFACE.starts_with(&prefix.bytes[..prefix.len]) {
            return Ok((HttpProtocol::Http1, prefix));
        }
        if prefix.len == HTTP2_PREFACE.len() {
            return Ok((HttpProtocol::Http2, prefix));
        }
    }
}

async fn activate_before_shutdown<T>(
    shutdown: &mut ConnectionShutdown,
    operation: impl std::future::Future<Output = T>,
) -> Result<T, ConnectionActivationError> {
    tokio::select! {
        biased;
        () = shutdown.requested() => Err(ConnectionActivationError::Shutdown),
        result = operation => Ok(result),
    }
}

fn selected_tls(session: MitmTlsSession, authority: ConnectionAuthority) -> SelectedConnection {
    let protocol = session.protocol();
    SelectedConnection {
        io: Box::new(TokioMitmTlsSession {
            session: Box::pin(session),
        }),
        protocol,
        authority,
    }
}

fn map_tls_error(error: MitmTlsError) -> ConnectionActivationError {
    match error {
        MitmTlsError::DeadlineExceeded => ConnectionActivationError::DeadlineExceeded,
        MitmTlsError::ShuttingDown => ConnectionActivationError::Shutdown,
        other => ConnectionActivationError::Tls(other),
    }
}

fn map_sni_tls_error(error: &MitmTlsSniFailure) -> ConnectionActivationError {
    match error.error() {
        MitmTlsError::ShuttingDown => ConnectionActivationError::Shutdown,
        tls_error => ConnectionActivationError::TlsSni {
            phase: error.phase(),
            error: tls_error,
            server_name: error.server_name().cloned(),
        },
    }
}

struct TokioMitmTransport<T>(T);

impl<T> MitmTransport for TokioMitmTransport<T>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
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

struct TokioMitmTlsSession {
    session: Pin<Box<MitmTlsSession>>,
}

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

struct Prefix {
    bytes: [u8; HTTP2_PREFACE.len()],
    len: usize,
}

impl Prefix {
    const fn empty() -> Self {
        Self {
            bytes: [0; HTTP2_PREFACE.len()],
            len: 0,
        }
    }
}

struct PrefixedIo<T> {
    inner: T,
    prefix: Prefix,
    consumed: usize,
}

impl<T> PrefixedIo<T> {
    const fn new(inner: T, prefix: Prefix) -> Self {
        Self {
            inner,
            prefix,
            consumed: 0,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PrefixedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.consumed < self.prefix.len && buffer.remaining() != 0 {
            let amount = buffer
                .remaining()
                .min(self.prefix.len.saturating_sub(self.consumed));
            let end = self.consumed + amount;
            buffer.put_slice(&self.prefix.bytes[self.consumed..end]);
            self.consumed = end;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<T> {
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

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;
    #[cfg(unix)]
    use std::path::PathBuf;
    #[cfg(unix)]
    use std::sync::Arc;
    #[cfg(unix)]
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    #[cfg(unix)]
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::net::{TcpListener, TcpStream};

    #[cfg(unix)]
    use http_access_mitm::{
        GeneratedCertificateAuthority, MitmLimits, PrivateStorageRoot, StaticTlsIdentity,
        StaticTlsIdentityId, TrustedIdentityFiles,
    };
    #[cfg(unix)]
    use http_access_types::HttpVersion;
    #[cfg(unix)]
    use http_access_url::{
        ConnectTargetEvidence, RequestMethod, RequestTargetEvidence, reconcile_connect_target,
    };
    #[cfg(unix)]
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    #[cfg(unix)]
    use rustls::crypto::{
        WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
    };
    #[cfg(unix)]
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    #[cfg(unix)]
    use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::watch;
    #[cfg(unix)]
    use tokio_rustls::TlsConnector;

    use super::*;

    #[cfg(unix)]
    const STATIC_CERTIFICATE_DER_BASE64: &str = "MIIBvTCCAWOgAwIBAgIUfZzK+c/bkzpOFY15IZR1upc+cGIwCgYIKoZIzj0EAwIwIjEgMB4GA1UEAwwXZWMtZml4dHVyZS5leGFtcGxlLnRlc3QwHhcNMjYwNzE3MjEyOTAxWhcNMzYwNzE0MjEyOTAxWjAiMSAwHgYDVQQDDBdlYy1maXh0dXJlLmV4YW1wbGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKjGfMXHtW2CxXWqtm8tqH2ey3oRlHZ8hPFIOXQg7sYRg3C0tHvxcjW9Sc5+UVMSyJz8ikMzBHfXchhDkGqEKh2jdzB1MB0GA1UdDgQWBBSH7pvX6ymCKRNKyJxTrQsyq9u0/jAfBgNVHSMEGDAWgBSH7pvX6ymCKRNKyJxTrQsyq9u0/jAPBgNVHRMBAf8EBTADAQH/MCIGA1UdEQQbMBmCF2VjLWZpeHR1cmUuZXhhbXBsZS50ZXN0MAoGCCqGSM49BAMCA0gAMEUCIQCai0tzOZvXio4y7cVNlTbFNRT1/7SIy2zc9I2G6jXNuQIgKSgeYQ1ZDjcH2gEvyaTbi/jBdgi15kW1sDL9abXUcaE=";
    #[cfg(unix)]
    const STATIC_PRIVATE_KEY_DER_BASE64: &str = "MHcCAQEEIIIAMY3o82/f3sE2rGzvoVlyZF2FHEX4JasBcJaGuaN6oAoGCCqGSM49AwEHoUQDQgAEqMZ8xce1bYLFdaq2by2ofZ7LehGUdnyE8Ug5dCDuxhGDcLS0e/FyNb1Jzn5RUxLInPyKQzMEd9dyGEOQaoQqHQ==";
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
                    "http-access-runtime-connection-transport-{}-{sequence}",
                    std::process::id()
                ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }

        fn root(&self) -> PrivateStorageRoot {
            PrivateStorageRoot::open_or_create(&self.0).unwrap()
        }

        fn write(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            path
        }
    }

    #[cfg(unix)]
    impl Drop for TlsTestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[derive(Debug)]
    struct InsecureServerVerifier {
        algorithms: WebPkiSupportedAlgorithms,
    }

    #[cfg(unix)]
    impl ServerCertVerifier for InsecureServerVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, RustlsError> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            certificate: &CertificateDer<'_>,
            signature: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            verify_tls12_signature(message, certificate, signature, &self.algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            certificate: &CertificateDer<'_>,
            signature: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            verify_tls13_signature(message, certificate, signature, &self.algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.algorithms.supported_schemes()
        }
    }

    fn protocols() -> HttpProtocolSet {
        HttpProtocolSet::new(vec![HttpProtocol::Http1, HttpProtocol::Http2]).unwrap()
    }

    fn shutdown_pair() -> (watch::Sender<bool>, ConnectionShutdown) {
        let (send, receive) = watch::channel(false);
        (send, ConnectionShutdown::test(receive))
    }

    async fn streams() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect(address);
        let server = async { listener.accept().await.unwrap().0 };
        let (client, server) = tokio::join!(client, server);
        (client.unwrap(), server)
    }

    #[cfg(unix)]
    fn pem(label: &str, der_base64: &str) -> Vec<u8> {
        format!("-----BEGIN {label}-----\n{der_base64}\n-----END {label}-----\n").into_bytes()
    }

    #[cfg(unix)]
    fn static_acceptor(directory: &TlsTestDirectory) -> Arc<StaticTlsAcceptor> {
        let certificate = directory.write(
            "static-certificate.pem",
            &pem("CERTIFICATE", STATIC_CERTIFICATE_DER_BASE64),
            0o644,
        );
        let private_key = directory.write(
            "static-private-key.pem",
            &pem("EC PRIVATE KEY", STATIC_PRIVATE_KEY_DER_BASE64),
            0o600,
        );
        let identity = StaticTlsIdentity::from_files(
            StaticTlsIdentityId::new("explicit-listener").unwrap(),
            TrustedIdentityFiles::open(&certificate, &private_key).unwrap(),
        )
        .unwrap()
        .activate()
        .unwrap();
        Arc::new(StaticTlsAcceptor::new(identity, Vec::new(), Vec::new(), protocols()).unwrap())
    }

    #[cfg(unix)]
    fn connector(alpn: &'static [u8]) -> TlsConnector {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureServerVerifier {
                algorithms: provider.signature_verification_algorithms,
            }))
            .with_no_client_auth();
        config.alpn_protocols = vec![alpn.to_vec()];
        TlsConnector::from(Arc::new(config))
    }

    #[cfg(unix)]
    fn generated_acceptor(
        directory: &TlsTestDirectory,
    ) -> (Arc<http_access_mitm::MitmIdentityManager>, MitmTlsAcceptor) {
        let now = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
        let authority = GeneratedCertificateAuthority::open_or_generate(directory.root(), now)
            .expect("generate transport test CA");
        let manager = Arc::new(
            authority
                .into_identity_manager(MitmLimits::new(4).unwrap())
                .expect("activate transport test identity manager"),
        );
        let acceptor = MitmTlsAcceptor::new(Arc::clone(&manager), protocols());
        (manager, acceptor)
    }

    #[cfg(unix)]
    fn connect_target(authority: &'static str) -> CanonicalConnectTarget {
        let hosts = [authority];
        reconcile_connect_target(ConnectTargetEvidence {
            version: HttpVersion::Http11,
            method: RequestMethod::Connect,
            target: RequestTargetEvidence::Http1Authority { authority },
            hosts: &hosts,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn dual_plaintext_selects_http1_and_replays_consumed_bytes() {
        let (mut client, server) = streams().await;
        client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        let (_shutdown_owner, mut shutdown) = shutdown_pair();
        let selected = activate_explicit_plaintext(
            server,
            &protocols(),
            Instant::now() + Duration::from_secs(1),
            &mut shutdown,
        )
        .await
        .unwrap();
        let (mut io, protocol, authority) = selected.into_parts();
        assert_eq!(protocol, HttpProtocol::Http1);
        assert_eq!(
            authority.request_evidence().ingress_mode,
            IngressMode::ExplicitHttp
        );
        let mut replay = [0_u8; 4];
        io.read_exact(&mut replay).await.unwrap();
        assert_eq!(&replay, b"GET ");
    }

    #[tokio::test]
    async fn dual_plaintext_selects_http2_and_replays_the_complete_preface() {
        let (mut client, server) = streams().await;
        client.write_all(HTTP2_PREFACE).await.unwrap();
        let (_shutdown_owner, mut shutdown) = shutdown_pair();
        let selected = activate_explicit_plaintext(
            server,
            &protocols(),
            Instant::now() + Duration::from_secs(1),
            &mut shutdown,
        )
        .await
        .unwrap();
        let (mut io, protocol, _) = selected.into_parts();
        assert_eq!(protocol, HttpProtocol::Http2);
        let mut replay = [0_u8; HTTP2_PREFACE.len()];
        io.read_exact(&mut replay).await.unwrap();
        assert_eq!(&replay, HTTP2_PREFACE);
    }

    #[tokio::test]
    async fn transparent_plaintext_retains_destination_port_for_both_protocols() {
        for (bytes, expected_protocol) in [
            (b"GET / HTTP/1.1\r\n".as_slice(), HttpProtocol::Http1),
            (HTTP2_PREFACE, HttpProtocol::Http2),
        ] {
            let (mut client, server) = streams().await;
            client.write_all(bytes).await.unwrap();
            let (_shutdown_owner, mut shutdown) = shutdown_pair();
            let selected = activate_transparent_plaintext(
                server,
                &protocols(),
                "192.0.2.1:8080".parse().unwrap(),
                Instant::now() + Duration::from_secs(1),
                &mut shutdown,
            )
            .await
            .unwrap();
            let (_, protocol, authority) = selected.into_parts();
            assert_eq!(protocol, expected_protocol);
            let evidence = authority.request_evidence();
            assert_eq!(evidence.ingress_mode, IngressMode::TransparentHttp);
            assert_eq!(evidence.destination_port, Some(8080));
            assert!(evidence.sni.is_none());
            assert!(!format!("{authority:?}").contains("192.0.2.1"));
        }
    }

    #[tokio::test]
    async fn origin_plaintext_reuses_protocol_detection_and_returns_origin_evidence() {
        let (mut client, server) = streams().await;
        client.write_all(HTTP2_PREFACE).await.unwrap();
        let (_shutdown_owner, mut shutdown) = shutdown_pair();
        let selected = activate_origin_plaintext(
            server,
            &protocols(),
            Instant::now() + Duration::from_secs(1),
            &mut shutdown,
        )
        .await
        .unwrap();
        let (mut io, protocol, authority) = selected.into_parts();
        assert_eq!(protocol, HttpProtocol::Http2);
        let evidence = authority.request_evidence();
        assert_eq!(evidence.ingress_mode, IngressMode::OriginHttp);
        assert!(evidence.connect_authority.is_none());
        assert!(evidence.sni.is_none());
        assert!(evidence.destination_port.is_none());
        let mut replay = [0_u8; HTTP2_PREFACE.len()];
        io.read_exact(&mut replay).await.unwrap();
        assert_eq!(&replay, HTTP2_PREFACE);
    }

    #[tokio::test]
    async fn partial_http2_preface_obeys_the_original_absolute_deadline() {
        let (mut client, server) = streams().await;
        client.write_all(&HTTP2_PREFACE[..8]).await.unwrap();
        let (_shutdown_owner, mut shutdown) = shutdown_pair();
        assert_eq!(
            activate_explicit_plaintext(
                server,
                &protocols(),
                Instant::now() + Duration::from_millis(10),
                &mut shutdown,
            )
            .await
            .err(),
            Some(ConnectionActivationError::DeadlineExceeded)
        );
    }

    #[tokio::test]
    async fn shutdown_wins_over_stalled_protocol_selection() {
        let (_client, server) = streams().await;
        let (send, mut shutdown) = shutdown_pair();
        send.send_replace(true);
        assert_eq!(
            activate_explicit_plaintext(
                server,
                &protocols(),
                Instant::now() + Duration::from_secs(1),
                &mut shutdown,
            )
            .await
            .err(),
            Some(ConnectionActivationError::Shutdown)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn static_tls_selects_exact_alpn_and_shutdown_cancels_a_stalled_handshake() {
        let directory = TlsTestDirectory::new();
        let acceptor = static_acceptor(&directory);
        let (client, server) = streams().await;
        let (_shutdown_owner, mut shutdown) = shutdown_pair();
        let server = activate_explicit_tls(
            server,
            acceptor.as_ref(),
            Instant::now() + Duration::from_secs(5),
            &mut shutdown,
        );
        let client = connector(b"h2").connect(
            ServerName::try_from("ec-fixture.example.test").unwrap(),
            client,
        );
        let (selected, client) = tokio::join!(server, client);
        let (mut io, protocol, authority) = selected.unwrap().into_parts();
        let mut client = client.unwrap();
        assert_eq!(protocol, HttpProtocol::Http2);
        assert_eq!(
            authority.request_evidence().ingress_mode,
            IngressMode::ExplicitHttps
        );
        client.write_all(b"static").await.unwrap();
        let mut received = [0_u8; 6];
        io.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"static");
        drop(io);
        drop(client);

        let (_stalled_client, stalled_server) = streams().await;
        let (shutdown_owner, mut stalled_shutdown) = shutdown_pair();
        let stalled_acceptor = Arc::clone(&acceptor);
        let stalled = tokio::spawn(async move {
            Box::pin(activate_explicit_tls(
                stalled_server,
                stalled_acceptor.as_ref(),
                Instant::now() + Duration::from_secs(5),
                &mut stalled_shutdown,
            ))
            .await
        });
        tokio::task::yield_now().await;
        shutdown_owner.send_replace(true);
        assert_eq!(
            stalled.await.unwrap().err(),
            Some(ConnectionActivationError::Shutdown)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn origin_tls_reuses_static_alpn_and_returns_only_origin_evidence() {
        let directory = TlsTestDirectory::new();
        let acceptor = static_acceptor(&directory);
        let (client, server) = streams().await;
        let (_shutdown_owner, mut shutdown) = shutdown_pair();
        let server = activate_origin_tls(
            server,
            acceptor.as_ref(),
            Instant::now() + Duration::from_secs(5),
            &mut shutdown,
        );
        let client = connector(b"h2").connect(
            ServerName::try_from("ec-fixture.example.test").unwrap(),
            client,
        );
        let (selected, client) = tokio::join!(server, client);
        let (io, protocol, authority) = selected.unwrap().into_parts();
        let client = client.unwrap();
        assert_eq!(protocol, HttpProtocol::Http2);
        let evidence = authority.request_evidence();
        assert_eq!(evidence.ingress_mode, IngressMode::OriginHttps);
        assert!(evidence.connect_authority.is_none());
        assert!(evidence.sni.is_none());
        assert!(evidence.destination_port.is_none());
        drop(io);
        drop(client);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn transparent_tls_retains_canonical_sni_and_exact_destination_port() {
        let directory = TlsTestDirectory::new();
        let (manager, acceptor) = generated_acceptor(&directory);
        let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 9443);
        let (client, server) = streams().await;
        let (_shutdown_owner, mut shutdown) = shutdown_pair();
        let server = activate_transparent_tls(
            server,
            &acceptor,
            destination,
            Instant::now() + Duration::from_secs(5),
            &mut shutdown,
        );
        let client = connector(b"http/1.1").connect(
            ServerName::try_from("transparent.example.test").unwrap(),
            client,
        );
        let (selected, client) = tokio::join!(server, client);
        let (io, protocol, authority) = selected.unwrap().into_parts();
        let client = client.unwrap();
        assert_eq!(protocol, HttpProtocol::Http1);
        let evidence = authority.request_evidence();
        assert_eq!(evidence.ingress_mode, IngressMode::TransparentHttps);
        assert_eq!(evidence.destination_port, Some(9443));
        assert_eq!(
            evidence.sni.map(CanonicalHost::as_str),
            Some("transparent.example.test")
        );
        drop(io);
        drop(client);
        drop(acceptor);
        manager.shutdown_and_join().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prepared_connect_selects_alpn_binds_target_and_does_not_reset_deadline() {
        let directory = TlsTestDirectory::new();
        let (manager, acceptor) = generated_acceptor(&directory);
        let target = connect_target("connect.example.test:443");
        let (_shutdown_owner, mut shutdown) = shutdown_pair();
        let prepared = prepare_connect_tls(
            &acceptor,
            &target,
            Instant::now() + Duration::from_secs(5),
            &mut shutdown,
        )
        .await
        .unwrap();
        let (client, server) = streams().await;
        let server = prepared.accept(server, &mut shutdown);
        let client = connector(b"h2").connect(
            ServerName::try_from("connect.example.test").unwrap(),
            client,
        );
        let (selected, client) = tokio::join!(server, client);
        let (io, protocol, authority) = selected.unwrap().into_parts();
        let client = client.unwrap();
        assert_eq!(protocol, HttpProtocol::Http2);
        let evidence = authority.request_evidence();
        assert_eq!(evidence.ingress_mode, IngressMode::ConnectMitmInner);
        assert_eq!(evidence.connect_authority, Some(target.authority()));
        assert_eq!(
            evidence.sni.map(CanonicalHost::as_str),
            Some("connect.example.test")
        );
        drop(io);
        drop(client);

        let deadline = Instant::now() + Duration::from_millis(100);
        let prepared = prepare_connect_tls(&acceptor, &target, deadline, &mut shutdown)
            .await
            .unwrap();
        sleep_until((deadline + Duration::from_millis(10)).into()).await;
        let (_client, server) = streams().await;
        assert_eq!(
            Box::pin(prepared.accept(server, &mut shutdown)).await.err(),
            Some(ConnectionActivationError::DeadlineExceeded)
        );
        drop(acceptor);
        manager.shutdown_and_join().await;
    }

    #[test]
    fn authority_evidence_is_exact_and_debug_is_redacted() {
        let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443);
        let sni = CanonicalHost::new("private.example").unwrap();
        let authority = ConnectionAuthority::TransparentHttps {
            original_destination: destination,
            sni,
        };
        let evidence = authority.request_evidence();
        assert_eq!(evidence.ingress_mode, IngressMode::TransparentHttps);
        assert_eq!(evidence.destination_port, Some(8443));
        assert!(evidence.connect_authority.is_none());
        assert_eq!(evidence.sni.unwrap().as_str(), "private.example");
        let debug = format!("{authority:?}");
        assert!(!debug.contains("private.example"));
        assert!(!debug.contains("8443"));
    }
}
