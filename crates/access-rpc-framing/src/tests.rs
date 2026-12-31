use super::*;
use access_async_contracts::BoxAccessFuture;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, duplex};

const MAGIC: [u8; 4] = *b"TFRM";

fn protocol(request: usize, response: usize) -> FrameProtocol {
    FrameProtocol::new(
        MAGIC,
        1,
        FrameBodyLimit::new(request).unwrap(),
        FrameBodyLimit::new(response).unwrap(),
    )
}

#[derive(Clone, Default)]
struct TestCancellation {
    cancelled: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
}

impl TestCancellation {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
}

impl AccessCancellation for TestCancellation {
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

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(2)
}

fn framing_error<T>(result: &Result<T, FrameError>) -> FrameError {
    match result {
        Ok(_) => panic!("operation unexpectedly succeeded"),
        Err(error) => *error,
    }
}

#[derive(Clone, Default)]
struct ShortIoStats {
    read_chunks: Arc<AtomicUsize>,
    write_chunks: Arc<AtomicUsize>,
}

struct ShortIo<S> {
    inner: S,
    read_limit: usize,
    write_limit: usize,
    stats: ShortIoStats,
}

impl<S> ShortIo<S> {
    fn new(inner: S, read_limit: usize, write_limit: usize) -> (Self, ShortIoStats) {
        assert!(read_limit > 0);
        assert!(write_limit > 0);
        let stats = ShortIoStats::default();
        (
            Self {
                inner,
                read_limit,
                write_limit,
                stats: stats.clone(),
            },
            stats,
        )
    }
}

impl<S> AsyncRead for ShortIo<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let limit = this.read_limit.min(buffer.remaining());
        if limit == 0 {
            return Poll::Ready(Ok(()));
        }

        let read = {
            let destination = buffer.initialize_unfilled_to(limit);
            let mut limited = ReadBuf::new(destination);
            match Pin::new(&mut this.inner).poll_read(context, &mut limited) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => limited.filled().len(),
            }
        };
        buffer.advance(read);
        if read > 0 {
            this.stats.read_chunks.fetch_add(1, Ordering::SeqCst);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S> AsyncWrite for ShortIo<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let limit = this.write_limit.min(buffer.len());
        match Pin::new(&mut this.inner).poll_write(context, &buffer[..limit]) {
            Poll::Ready(Ok(written)) => {
                if written > 0 {
                    this.stats.write_chunks.fetch_add(1, Ordering::SeqCst);
                }
                Poll::Ready(Ok(written))
            }
            result => result,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(context)
    }
}

#[test]
fn golden_request_and_response_headers_are_exact() {
    let protocol = protocol(1024, 2048);
    let request = protocol.header(FrameKind::Request, 4).unwrap();
    let response = protocol.header(FrameKind::Response, 3).unwrap();

    assert_eq!(
        request.encode(protocol),
        [b'T', b'F', b'R', b'M', 1, 1, 0, 0, 0, 4]
    );
    assert_eq!(
        response.encode(protocol),
        [b'T', b'F', b'R', b'M', 1, 2, 0, 0, 0, 3]
    );
    assert_eq!(
        protocol
            .decode_header(FrameKind::Request, request.encode(protocol))
            .unwrap(),
        request
    );
    assert_eq!(
        protocol
            .decode_header(FrameKind::Response, response.encode(protocol))
            .unwrap(),
        response
    );
}

#[test]
fn limits_and_projection_are_checked() {
    assert_eq!(FrameBodyLimit::new(0), Err(FrameError::InvalidLimit));
    if usize::BITS > 32 {
        assert_eq!(
            FrameBodyLimit::new((u32::MAX as usize) + 1),
            Err(FrameError::InvalidLimit)
        );
    }

    let protocol = protocol(4, 8);
    assert_eq!(
        protocol.header(FrameKind::Request, 0),
        Err(FrameError::EmptyBody)
    );
    assert_eq!(
        protocol.header(FrameKind::Request, 5),
        Err(FrameError::BodyTooLarge)
    );
    assert_eq!(
        protocol.projected_frame_bytes(FrameKind::Response),
        Ok(FRAME_HEADER_LEN + 8)
    );
}

#[test]
fn header_validation_precedes_body_work() {
    let protocol = protocol(4, 4);
    let valid = protocol
        .header(FrameKind::Request, 4)
        .unwrap()
        .encode(protocol);

    let mut wrong_magic = valid;
    wrong_magic[0] ^= 1;
    assert_eq!(
        protocol.decode_header(FrameKind::Request, wrong_magic),
        Err(FrameError::WrongMagic)
    );

    let mut wrong_version = valid;
    wrong_version[4] = 2;
    assert_eq!(
        protocol.decode_header(FrameKind::Request, wrong_version),
        Err(FrameError::WrongVersion)
    );

    assert_eq!(
        protocol.decode_header(FrameKind::Response, valid),
        Err(FrameError::WrongKind)
    );

    let mut empty = valid;
    empty[6..].copy_from_slice(&0_u32.to_be_bytes());
    assert_eq!(
        protocol.decode_header(FrameKind::Request, empty),
        Err(FrameError::EmptyBody)
    );

    let mut oversized = valid;
    oversized[6..].copy_from_slice(&5_u32.to_be_bytes());
    assert_eq!(
        protocol.decode_header(FrameKind::Request, oversized),
        Err(FrameError::BodyTooLarge)
    );
}

#[tokio::test]
async fn ordinary_exchange_observes_both_clean_half_closes() {
    let protocol = protocol(64, 64);
    let cancellation = TestCancellation::default();
    let (client, server) = duplex(256);
    let server_cancellation = cancellation.clone();

    let server_task = tokio::spawn(async move {
        let request = receive_request(server, protocol, deadline(), &server_cancellation)
            .await
            .unwrap();
        assert_eq!(request.body().as_bytes(), b"ping");
        request.ensure_live().unwrap();
        request
            .respond(&FrameBody::new(b"pong".to_vec()).unwrap())
            .await
            .unwrap();
    });

    let response = client_exchange(
        client,
        protocol,
        &FrameBody::new(b"ping".to_vec()).unwrap(),
        deadline(),
        &cancellation,
    )
    .await
    .unwrap();
    assert_eq!(response.as_bytes(), b"pong");
    server_task.await.unwrap();
}

#[tokio::test]
async fn complete_exchange_handles_short_reads_and_writes_in_both_directions() {
    const CHUNK_LIMIT: usize = 2;

    let protocol = protocol(128, 128);
    let cancellation = TestCancellation::default();
    let request_bytes = b"request split across polls";
    let response_bytes = b"response split across polls";
    let (client, server) = duplex(256);
    let (client, client_stats) = ShortIo::new(client, CHUNK_LIMIT, CHUNK_LIMIT);
    let (server, server_stats) = ShortIo::new(server, CHUNK_LIMIT, CHUNK_LIMIT);
    let server_cancellation = cancellation.clone();

    let server_task = tokio::spawn(async move {
        let request = receive_request(server, protocol, deadline(), &server_cancellation)
            .await
            .unwrap();
        assert_eq!(request.body().as_bytes(), request_bytes);
        request
            .respond(&FrameBody::new(response_bytes.to_vec()).unwrap())
            .await
            .unwrap();
    });

    let response = client_exchange(
        client,
        protocol,
        &FrameBody::new(request_bytes.to_vec()).unwrap(),
        deadline(),
        &cancellation,
    )
    .await
    .unwrap();
    assert_eq!(response.as_bytes(), response_bytes);
    server_task.await.unwrap();

    let request_chunks = (FRAME_HEADER_LEN + request_bytes.len()).div_ceil(CHUNK_LIMIT);
    let response_chunks = (FRAME_HEADER_LEN + response_bytes.len()).div_ceil(CHUNK_LIMIT);
    assert!(client_stats.write_chunks.load(Ordering::SeqCst) >= request_chunks);
    assert!(server_stats.read_chunks.load(Ordering::SeqCst) >= request_chunks);
    assert!(server_stats.write_chunks.load(Ordering::SeqCst) >= response_chunks);
    assert!(client_stats.read_chunks.load(Ordering::SeqCst) >= response_chunks);
}

#[tokio::test]
async fn sensitive_response_uses_scoped_exposure() {
    let protocol = protocol(64, 64);
    let cancellation = TestCancellation::default();
    let (client, server) = duplex(256);
    let server_cancellation = cancellation.clone();

    let server_task = tokio::spawn(async move {
        receive_request(server, protocol, deadline(), &server_cancellation)
            .await
            .unwrap()
            .respond_sensitive(&SensitiveFrameBody::new(b"secret".to_vec()).unwrap())
            .await
            .unwrap();
    });

    let response = client_exchange_sensitive_response(
        client,
        protocol,
        &FrameBody::new(b"request".to_vec()).unwrap(),
        deadline(),
        &cancellation,
    )
    .await
    .unwrap();
    assert_eq!(response.len(), 6);
    response.expose(|bytes| assert_eq!(bytes, b"secret"));
    server_task.await.unwrap();
}

#[tokio::test]
async fn sensitive_request_and_response_remain_sensitive_end_to_end() {
    let protocol = protocol(64, 64);
    let cancellation = TestCancellation::default();
    let (client, server) = duplex(256);
    let server_cancellation = cancellation.clone();

    let server_task = tokio::spawn(async move {
        let request = receive_sensitive_request(server, protocol, deadline(), &server_cancellation)
            .await
            .unwrap();
        request
            .body()
            .expose(|bytes| assert_eq!(bytes, b"sensitive request"));
        request
            .respond_sensitive(&SensitiveFrameBody::new(b"sensitive response".to_vec()).unwrap())
            .await
            .unwrap();
    });

    let response = client_exchange_sensitive(
        client,
        protocol,
        &SensitiveFrameBody::new(b"sensitive request".to_vec()).unwrap(),
        deadline(),
        &cancellation,
    )
    .await
    .unwrap();
    response.expose(|bytes| assert_eq!(bytes, b"sensitive response"));
    server_task.await.unwrap();
}

#[tokio::test]
async fn server_rejects_early_eof_in_header_and_body() {
    let protocol = protocol(64, 64);
    let cancellation = TestCancellation::default();

    let (mut writer, reader) = duplex(64);
    writer.write_all(b"TFRM\x01").await.unwrap();
    writer.shutdown().await.unwrap();
    assert_eq!(
        framing_error(&receive_request(reader, protocol, deadline(), &cancellation).await),
        FrameError::EarlyEof
    );

    let (mut writer, reader) = duplex(64);
    let header = protocol
        .header(FrameKind::Request, 4)
        .unwrap()
        .encode(protocol);
    writer.write_all(&header).await.unwrap();
    writer.write_all(b"ab").await.unwrap();
    writer.shutdown().await.unwrap();
    assert_eq!(
        framing_error(&receive_request(reader, protocol, deadline(), &cancellation).await),
        FrameError::EarlyEof
    );
}

#[tokio::test]
async fn trailing_byte_or_second_frame_is_rejected_before_dispatch() {
    let protocol = protocol(64, 64);
    let cancellation = TestCancellation::default();
    let body = b"one";
    let header = protocol
        .header(FrameKind::Request, body.len())
        .unwrap()
        .encode(protocol);

    for trailing in [vec![0xff], [header.as_slice(), body].concat()] {
        let (mut writer, reader) = duplex(128);
        writer.write_all(&header).await.unwrap();
        writer.write_all(body).await.unwrap();
        writer.write_all(&trailing).await.unwrap();
        writer.shutdown().await.unwrap();
        assert_eq!(
            framing_error(&receive_request(reader, protocol, deadline(), &cancellation).await),
            FrameError::TrailingData
        );
    }
}

#[tokio::test]
async fn malformed_responses_report_that_the_request_may_have_been_written() {
    let protocol = protocol(64, 64);
    let cancellation = TestCancellation::default();
    let response_header = protocol
        .header(FrameKind::Response, 1)
        .unwrap()
        .encode(protocol);
    let request_header = protocol
        .header(FrameKind::Request, 1)
        .unwrap()
        .encode(protocol);

    let malformed = [
        (
            "early EOF",
            [
                protocol
                    .header(FrameKind::Response, 4)
                    .unwrap()
                    .encode(protocol)
                    .as_slice(),
                b"ab",
            ]
            .concat(),
            FrameError::EarlyEof,
        ),
        (
            "request-tagged wrong kind",
            [request_header.as_slice(), b"a"].concat(),
            FrameError::WrongKind,
        ),
        (
            "trailing byte",
            [response_header.as_slice(), b"ab"].concat(),
            FrameError::TrailingData,
        ),
        (
            "second frame",
            [
                response_header.as_slice(),
                b"a",
                response_header.as_slice(),
                b"b",
            ]
            .concat(),
            FrameError::TrailingData,
        ),
    ];

    for (name, wire, expected) in malformed {
        let (client, mut server) = duplex(256);
        server.write_all(&wire).await.unwrap();
        server.shutdown().await.unwrap();

        let error = client_exchange(
            client,
            protocol,
            &FrameBody::new(b"ping".to_vec()).unwrap(),
            deadline(),
            &cancellation,
        )
        .await
        .unwrap_err();
        assert_eq!(error.error(), expected, "{name}");
        assert!(
            error.request_may_have_been_written(),
            "{name} occurred while reading the response"
        );
    }
}

#[tokio::test]
async fn clean_request_eof_is_required_before_dispatch() {
    let protocol = protocol(64, 64);
    let cancellation = TestCancellation::default();
    let (mut writer, reader) = duplex(128);
    let header = protocol
        .header(FrameKind::Request, 4)
        .unwrap()
        .encode(protocol);
    writer.write_all(&header).await.unwrap();
    writer.write_all(b"ping").await.unwrap();

    assert_eq!(
        framing_error(
            &receive_request(
                reader,
                protocol,
                Instant::now() + Duration::from_millis(20),
                &cancellation,
            )
            .await
        ),
        FrameError::DeadlineExceeded
    );
}

#[tokio::test]
async fn stalled_read_is_cancelled_independently_of_deadline() {
    let protocol = protocol(64, 64);
    let cancellation = TestCancellation::default();
    let trigger = cancellation.clone();
    let (_writer, reader) = duplex(64);

    let cancelling = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        trigger.cancel();
    });
    assert_eq!(
        framing_error(&receive_request(reader, protocol, deadline(), &cancellation).await),
        FrameError::Cancelled
    );
    cancelling.await.unwrap();
}

#[tokio::test]
async fn cancelled_before_client_write_reports_no_publication() {
    let protocol = protocol(64, 64);
    let cancellation = TestCancellation::default();
    cancellation.cancel();
    let (client, _server) = duplex(64);

    let error = client_exchange(
        client,
        protocol,
        &FrameBody::new(b"ping".to_vec()).unwrap(),
        deadline(),
        &cancellation,
    )
    .await
    .unwrap_err();
    assert_eq!(error.error(), FrameError::Cancelled);
    assert!(!error.request_may_have_been_written());
}

struct FailingWrite {
    writes: Arc<AtomicUsize>,
}

impl AsyncRead for FailingWrite {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _context: &mut Context<'_>,
        _buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for FailingWrite {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _context: &mut Context<'_>,
        _buffer: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        Poll::Ready(Err(io::Error::other("fixed test failure")))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn client_never_retries_after_a_write_attempt() {
    let writes = Arc::new(AtomicUsize::new(0));
    let stream = FailingWrite {
        writes: Arc::clone(&writes),
    };
    let cancellation = TestCancellation::default();

    let error = client_exchange(
        stream,
        protocol(64, 64),
        &FrameBody::new(b"ping".to_vec()).unwrap(),
        deadline(),
        &cancellation,
    )
    .await
    .unwrap_err();
    assert_eq!(error.error(), FrameError::Io(FrameIoOperation::WriteHeader));
    assert!(error.request_may_have_been_written());
    assert_eq!(writes.load(Ordering::SeqCst), 1);
}

#[test]
fn errors_and_sensitive_storage_do_not_format_body_bytes() {
    let secret = SensitiveFrameBody::new(b"credential-value".to_vec()).unwrap();
    assert_eq!(secret.len(), 16);
    assert!(
        !FrameError::TrailingData
            .to_string()
            .contains("credential-value")
    );
    assert!(
        !ClientFrameError {
            error: FrameError::BodyTooLarge,
            request_may_have_been_written: true,
        }
        .to_string()
        .contains("credential-value")
    );
}
