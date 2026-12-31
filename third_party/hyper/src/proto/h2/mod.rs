use std::error::Error as StdError;
use std::future::Future;
use std::io::{Cursor, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Buf;
use futures_core::ready;
use h2::SendStream;
use http::HeaderMap;
use http::header::{CONNECTION, HeaderName, TE, TRANSFER_ENCODING, UPGRADE};
use pin_project_lite::pin_project;

use crate::body::Body;

pub(crate) mod ping;
pub(crate) mod upgrade;

cfg_client! {
    pub(crate) mod client;
    pub(crate) use self::client::ClientTask;
}

cfg_server! {
    pub(crate) mod server;
    pub(crate) use self::server::Server;
}

/// Default initial stream window size defined in HTTP2 spec.
pub(crate) const SPEC_WINDOW_SIZE: u32 = 65_535;

// List of connection headers from RFC 9110 Section 7.6.1
//
// TE headers are allowed in HTTP/2 requests as long as the value is "trailers", so they're
// tested separately.
static CONNECTION_HEADERS: [HeaderName; 4] = [
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    TRANSFER_ENCODING,
    UPGRADE,
];

fn strip_connection_headers(headers: &mut HeaderMap, is_request: bool) {
    for header in &CONNECTION_HEADERS {
        if headers.remove(header).is_some() {
            warn!("Connection header illegal in HTTP/2: {}", header.as_str());
        }
    }

    if is_request {
        if headers
            .get(TE)
            .map_or(false, |te_header| te_header != "trailers")
        {
            warn!("TE headers not set to \"trailers\" are illegal in HTTP/2 requests");
            headers.remove(TE);
        }
    } else if headers.remove(TE).is_some() {
        warn!("TE headers illegal in HTTP/2 responses");
    }

    if let Some(header) = headers.remove(CONNECTION) {
        warn!(
            "Connection header illegal in HTTP/2: {}",
            CONNECTION.as_str()
        );
        // A `Connection` header may have a comma-separated list of names of other headers that
        // are meant for only this specific connection.
        //
        // Iterate these names and remove them as headers. Connection-specific headers are
        // forbidden in HTTP2, as that information has been moved into frame types of the h2
        // protocol.
        if let Ok(header_contents) = header.to_str() {
            for name in header_contents.split(',') {
                let name = name.trim();
                headers.remove(name);
            }
        }
    }
}

// body adapters used by both Client and Server

pin_project! {
    pub(crate) struct PipeToSendStream<S>
    where
        S: Body,
    {
        body_tx: SendStream<SendBuf<S::Data>>,
        data_done: bool,
        declared_remaining: Option<u64>,
        // A data chunk that has been polled from the body but is still waiting
        // for stream-level capacity before it can be shipped. Stored here so
        // it survives across `Poll::Pending` returns from `poll_capacity`; if
        // we left the chunk in a local, it would be dropped on every repoll.
        buffered_data: Option<Peeked<S::Data>>,
        body_publication: Option<crate::body::AccessRuntimeBodyPublication>,
        #[pin]
        stream: S,
    }
}

struct Peeked<D> {
    data: D,
    is_eos: bool,
}

impl<S> PipeToSendStream<S>
where
    S: Body,
{
    #[cfg(test)]
    fn new_with_declared_length(
        stream: S,
        tx: SendStream<SendBuf<S::Data>>,
        declared_remaining: Option<u64>,
    ) -> PipeToSendStream<S> {
        Self::new_with_declared_length_and_publication(stream, tx, declared_remaining, None)
    }

    fn new_with_declared_length_and_publication(
        stream: S,
        tx: SendStream<SendBuf<S::Data>>,
        declared_remaining: Option<u64>,
        body_publication: Option<crate::body::AccessRuntimeBodyPublication>,
    ) -> PipeToSendStream<S> {
        PipeToSendStream {
            body_tx: tx,
            data_done: false,
            declared_remaining,
            buffered_data: None,
            body_publication,
            stream,
        }
    }

    #[cfg(feature = "client")]
    fn send_reset(self: Pin<&mut Self>, reason: h2::Reason) {
        self.project().body_tx.send_reset(reason);
    }
}

impl<S> Future for PipeToSendStream<S>
where
    S: Body,
    S::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    type Output = crate::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut me = self.project();
        loop {
            // Register for RST_STREAM notification while we wait for the next
            // body chunk or for send capacity, so the task wakes up if the
            // peer resets the stream.
            if let Poll::Ready(reason) = me
                .body_tx
                .poll_reset(cx)
                .map_err(crate::Error::new_body_write)?
            {
                debug!("stream received RST_STREAM: {:?}", reason);
                return Poll::Ready(Err(crate::Error::new_body_write(::h2::Error::from(reason))));
            }

            // If a previously-polled chunk is still waiting for stream-level
            // send capacity, drive that to completion before touching the
            // body again.
            if me.buffered_data.is_some() {
                while me.body_tx.capacity() == 0 {
                    match ready!(me.body_tx.poll_capacity(cx)) {
                        Some(Ok(0)) => {}
                        Some(Ok(_)) => break,
                        Some(Err(e)) => return Poll::Ready(Err(crate::Error::new_body_write(e))),
                        None => {
                            // None means the stream is no longer in a
                            // streaming state, we either finished it
                            // somehow, or the remote reset us.
                            return Poll::Ready(Err(crate::Error::new_body_write(
                                "send stream capacity unexpectedly closed",
                            )));
                        }
                    }
                }

                let peeked = me.buffered_data.take().expect("checked is_some above");
                let buf = SendBuf::Buf(peeked.data);
                if let Some(segment) = me
                    .body_publication
                    .as_ref()
                    .and_then(|publication| publication.next_segment())
                {
                    me.body_tx
                        .access_runtime_send_data(buf, peeked.is_eos, segment.into_h2())
                        .map_err(crate::Error::new_body_write)?;
                } else {
                    me.body_tx
                        .send_data(buf, peeked.is_eos)
                        .map_err(crate::Error::new_body_write)?;
                }

                if peeked.is_eos {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }

            // Once a declared response body is complete, do not poll for EOF
            // or trailers until the stream can send at least one byte. The
            // probe is returned before touching the body, so a pending
            // producer never retains connection capacity.
            if matches!(me.declared_remaining, Some(0)) {
                if me.body_tx.capacity() == 0 {
                    me.body_tx.reserve_capacity(1);
                    while me.body_tx.capacity() == 0 {
                        match ready!(me.body_tx.poll_capacity(cx)) {
                            Some(Ok(0)) => {}
                            Some(Ok(_)) => break,
                            Some(Err(e)) => {
                                return Poll::Ready(Err(crate::Error::new_body_write(e)));
                            }
                            None => {
                                return Poll::Ready(Err(crate::Error::new_body_write(
                                    "send stream capacity unexpectedly closed",
                                )));
                            }
                        }
                    }
                }
                me.body_tx.reserve_capacity(0);
            }

            // Poll for the next body frame *before* reserving any connection
            // flow-control capacity. Reserving capacity speculatively (even a
            // single byte) pins that capacity on the connection-level window,
            // which can deadlock a second stream when talking to peers that
            // only emit WINDOW_UPDATE once their receive window is fully
            // exhausted. See #4003.
            match ready!(me.stream.as_mut().poll_frame(cx)) {
                Some(Ok(frame)) => {
                    if frame.is_data() {
                        let chunk = frame.into_data().unwrap_or_else(|_| unreachable!());
                        let is_eos = me.stream.is_end_stream();
                        let len = chunk.remaining();
                        if let Some(remaining) = *me.declared_remaining {
                            *me.declared_remaining = u64::try_from(len)
                                .ok()
                                .and_then(|len| remaining.checked_sub(len));
                        }
                        trace!("send body chunk: {} bytes, eos={}", len, is_eos);

                        if len == 0 {
                            // Zero-length data frames need no capacity; send
                            // them straight through so trailing empty frames
                            // (e.g. an explicit end-of-stream marker) are
                            // delivered.
                            let buf = SendBuf::Buf(chunk);
                            if let Some(segment) = me
                                .body_publication
                                .as_ref()
                                .and_then(|publication| publication.next_segment())
                            {
                                me.body_tx
                                    .access_runtime_send_data(buf, is_eos, segment.into_h2())
                                    .map_err(crate::Error::new_body_write)?;
                            } else {
                                me.body_tx
                                    .send_data(buf, is_eos)
                                    .map_err(crate::Error::new_body_write)?;
                            }

                            if is_eos {
                                return Poll::Ready(Ok(()));
                            }
                            continue;
                        }

                        // Reserve exactly the chunk size so we never pin more
                        // connection-level flow-control window than we are
                        // about to consume. Stash the chunk in `self` so it
                        // survives the upcoming `poll_capacity` wait even if
                        // it returns `Poll::Pending`.
                        me.body_tx.reserve_capacity(len);
                        *me.buffered_data = Some(Peeked {
                            data: chunk,
                            is_eos,
                        });
                    } else if frame.is_trailers() {
                        // no more DATA, so give any capacity back
                        me.body_tx.reserve_capacity(0);
                        let trailers = frame.into_trailers().unwrap_or_else(|_| unreachable!());
                        if let Some(segment) = me
                            .body_publication
                            .as_ref()
                            .and_then(|publication| publication.next_terminal())
                        {
                            me.body_tx
                                .access_runtime_send_trailers(trailers, segment.into_h2())
                                .map_err(crate::Error::new_body_write)?;
                        } else {
                            me.body_tx
                                .send_trailers(trailers)
                                .map_err(crate::Error::new_body_write)?;
                        }
                        return Poll::Ready(Ok(()));
                    } else {
                        trace!("discarding unknown frame");
                        // loop again
                    }
                }
                Some(Err(e)) => return Poll::Ready(Err(me.body_tx.on_user_err(e))),
                None => {
                    // no more frames means we're done here
                    // but at this point, we haven't sent an EOS DATA, or
                    // any trailers, so send an empty EOS DATA.
                    let terminal = me
                        .body_publication
                        .as_ref()
                        .and_then(|publication| publication.next_terminal());
                    return Poll::Ready(me.body_tx.send_eos_frame(terminal));
                }
            }
        }
    }
}

trait SendStreamExt {
    fn on_user_err<E>(&mut self, err: E) -> crate::Error
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>;
    fn send_eos_frame(
        &mut self,
        terminal: Option<crate::body::AccessRuntimeBodySegment>,
    ) -> crate::Result<()>;
}

impl<B: Buf> SendStreamExt for SendStream<SendBuf<B>> {
    fn on_user_err<E>(&mut self, err: E) -> crate::Error
    where
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let err = crate::Error::new_user_body(err);
        debug!("send body user stream error: {}", err);
        self.send_reset(err.h2_reason());
        err
    }

    fn send_eos_frame(
        &mut self,
        terminal: Option<crate::body::AccessRuntimeBodySegment>,
    ) -> crate::Result<()> {
        trace!("send body eos");
        match terminal {
            Some(segment) => self.access_runtime_send_data(SendBuf::None, true, segment.into_h2()),
            None => self.send_data(SendBuf::None, true),
        }
        .map_err(crate::Error::new_body_write)
    }
}

#[repr(usize)]
enum SendBuf<B> {
    Buf(B),
    Cursor(Cursor<Box<[u8]>>),
    None,
}

impl<B: Buf> Buf for SendBuf<B> {
    #[inline]
    fn remaining(&self) -> usize {
        match *self {
            Self::Buf(ref b) => b.remaining(),
            Self::Cursor(ref c) => Buf::remaining(c),
            Self::None => 0,
        }
    }

    #[inline]
    fn chunk(&self) -> &[u8] {
        match *self {
            Self::Buf(ref b) => b.chunk(),
            Self::Cursor(ref c) => c.chunk(),
            Self::None => &[],
        }
    }

    #[inline]
    fn advance(&mut self, cnt: usize) {
        match *self {
            Self::Buf(ref mut b) => b.advance(cnt),
            Self::Cursor(ref mut c) => c.advance(cnt),
            Self::None => {}
        }
    }

    fn chunks_vectored<'a>(&'a self, dst: &mut [IoSlice<'a>]) -> usize {
        match *self {
            Self::Buf(ref b) => b.chunks_vectored(dst),
            Self::Cursor(ref c) => c.chunks_vectored(dst),
            Self::None => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use bytes::Bytes;
    use http::{Request, Response};
    use http_body::{Frame, SizeHint};

    use super::*;

    struct PollCountingBody {
        data: Option<Bytes>,
        declared_length: u64,
        polls: Arc<AtomicUsize>,
    }

    impl Body for PollCountingBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(self.data.take().map(|data| Ok(Frame::data(data))))
        }

        fn is_end_stream(&self) -> bool {
            false
        }

        fn size_hint(&self) -> SizeHint {
            SizeHint::with_exact(self.declared_length)
        }
    }

    struct PendingBody {
        polls: Arc<AtomicUsize>,
    }

    impl Body for PendingBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            Poll::Pending
        }

        fn is_end_stream(&self) -> bool {
            false
        }

        fn size_hint(&self) -> SizeHint {
            SizeHint::with_exact(0)
        }
    }

    async fn assert_declared_eof_waits_for_capacity(data: Bytes, initial_window: u32) {
        let declared_length = data.len() as u64;
        let expected_polls = usize::from(!data.is_empty());
        let polls = Arc::new(AtomicUsize::new(0));
        let body = PollCountingBody {
            data: Some(data.clone()).filter(|data| !data.is_empty()),
            declared_length,
            polls: Arc::clone(&polls),
        };
        let (client_io, server_io) = tokio::io::duplex(4 * 1024);

        let mut client_builder = h2::client::Builder::new();
        client_builder.initial_window_size(initial_window);
        let (mut sender, client_connection) = client_builder
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        let client_task = tokio::spawn(client_connection);

        let mut server_connection = h2::server::Builder::new()
            .handshake::<_, SendBuf<Bytes>>(server_io)
            .await
            .unwrap();
        let (response, _request_body) = sender.send_request(Request::new(()), true).unwrap();
        let (_request, mut respond) = server_connection.accept().await.unwrap().unwrap();
        let body_tx = respond.send_response(Response::new(()), false).unwrap();
        let pipe_task = tokio::spawn(PipeToSendStream::new_with_declared_length(
            body,
            body_tx,
            Some(declared_length),
        ));
        let server_task = tokio::spawn(async move {
            while let Some(result) = server_connection.accept().await {
                let _ = result;
            }
        });

        let mut response = response.await.unwrap();
        if !data.is_empty() {
            assert_eq!(response.body_mut().data().await.unwrap().unwrap(), data);
        }
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(polls.load(Ordering::SeqCst), expected_polls);
        assert!(!pipe_task.is_finished());

        pipe_task.abort();
        server_task.abort();
        client_task.abort();
        let _ = pipe_task.await;
        let _ = server_task.await;
        let _ = client_task.await;
    }

    #[tokio::test]
    async fn declared_empty_body_does_not_poll_eof_at_zero_window() {
        assert_declared_eof_waits_for_capacity(Bytes::new(), 0).await;
    }

    #[tokio::test]
    async fn declared_exact_body_does_not_poll_eof_after_final_window_byte() {
        assert_declared_eof_waits_for_capacity(Bytes::from_static(b"xy"), 2).await;
    }

    #[tokio::test]
    async fn declared_pending_eof_releases_connection_capacity_for_sibling() {
        const SATURATING_BODY_LEN: usize = SPEC_WINDOW_SIZE as usize - 1;

        let polls = Arc::new(AtomicUsize::new(0));
        let body = PendingBody {
            polls: Arc::clone(&polls),
        };
        let (client_io, server_io) = tokio::io::duplex(128 * 1024);
        let mut client_builder = h2::client::Builder::new();
        client_builder
            .initial_window_size(SPEC_WINDOW_SIZE)
            .initial_connection_window_size(SPEC_WINDOW_SIZE);
        let (mut sender, client_connection) = client_builder
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        let client_task = tokio::spawn(client_connection);
        let mut server_connection = h2::server::Builder::new()
            .handshake::<_, SendBuf<Bytes>>(server_io)
            .await
            .unwrap();

        let (saturating_response, _saturating_request_body) =
            sender.send_request(Request::new(()), true).unwrap();
        let (_saturating_request, mut saturating_respond) =
            server_connection.accept().await.unwrap().unwrap();
        let mut saturating_body_tx = saturating_respond
            .send_response(Response::new(()), false)
            .unwrap();

        let (pending_response, _pending_request_body) =
            sender.send_request(Request::new(()), true).unwrap();
        let (_pending_request, mut pending_respond) =
            server_connection.accept().await.unwrap().unwrap();
        let pending_body_tx = pending_respond
            .send_response(Response::new(()), false)
            .unwrap();

        let (sibling_response, _sibling_request_body) =
            sender.send_request(Request::new(()), true).unwrap();
        let (_sibling_request, mut sibling_respond) =
            server_connection.accept().await.unwrap().unwrap();
        let mut sibling_body_tx = sibling_respond
            .send_response(Response::new(()), false)
            .unwrap();
        let server_task = tokio::spawn(async move {
            while let Some(result) = server_connection.accept().await {
                let _ = result;
            }
        });

        saturating_body_tx.reserve_capacity(SATURATING_BODY_LEN);
        let capacity = tokio::time::timeout(
            Duration::from_secs(1),
            std::future::poll_fn(|cx| saturating_body_tx.poll_capacity(cx)),
        )
        .await
        .expect("the saturating stream never acquired connection capacity")
        .expect("the saturating stream closed before capacity was assigned")
        .expect("the saturating stream failed before capacity was assigned");
        assert!(capacity >= SATURATING_BODY_LEN);
        saturating_body_tx
            .send_data(
                SendBuf::Buf(Bytes::from(vec![b'a'; SATURATING_BODY_LEN])),
                true,
            )
            .unwrap();
        let mut saturating_response = saturating_response.await.unwrap();
        let mut received = 0;
        while received < SATURATING_BODY_LEN {
            let data = tokio::time::timeout(
                Duration::from_secs(1),
                saturating_response.body_mut().data(),
            )
            .await
            .expect("the saturating stream stalled before consuming connection capacity")
            .expect("the saturating stream ended before its body")
            .expect("the saturating stream reset before its body");
            received += data.len();
        }

        let pending_pipe = tokio::spawn(PipeToSendStream::new_with_declared_length(
            body,
            pending_body_tx,
            Some(0),
        ));
        let _pending_response = pending_response.await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while polls.load(Ordering::SeqCst) < 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the declared-complete stream never reached its pending EOF poll");

        sibling_body_tx.reserve_capacity(1);
        let capacity = tokio::time::timeout(
            Duration::from_secs(1),
            std::future::poll_fn(|cx| sibling_body_tx.poll_capacity(cx)),
        )
        .await
        .expect("the declared-complete stream retained the sibling's connection capacity")
        .expect("the sibling stream closed before capacity was assigned")
        .expect("the sibling stream failed before capacity was assigned");
        assert!(capacity > 0);
        sibling_body_tx
            .send_data(SendBuf::Buf(Bytes::from_static(b"b")), true)
            .unwrap();
        let mut sibling_response = sibling_response.await.unwrap();
        let data = tokio::time::timeout(Duration::from_secs(1), sibling_response.body_mut().data())
            .await
            .expect("the sibling response data stalled")
            .expect("the sibling response ended before its data")
            .expect("the sibling response reset before its data");
        assert_eq!(data, Bytes::from_static(b"b"));

        pending_pipe.abort();
        server_task.abort();
        client_task.abort();
        let _ = pending_pipe.await;
        let _ = server_task.await;
        let _ = client_task.await;
    }
}
