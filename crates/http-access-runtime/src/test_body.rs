use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::HeaderMap;
use http_body::{Body, Frame, SizeHint};
use http_body_util::Channel;
use http_body_util::channel::{SendError, Sender};
use hyper::body::AccessRuntimeResponseTrailers;
use hyper::body::{Http1OrderedBody, Http1OrderedTrailers};

use crate::RuntimeError;

/// Controllable HTTP body used by transport tests.
pub(crate) struct TestBody {
    kind: TestBodyKind,
    pending_trailers: Option<HeaderMap>,
    data_done: bool,
}

enum TestBodyKind {
    Empty,
    Once(Option<Bytes>),
    Channel(Channel<Bytes, RuntimeError>),
}

pub(crate) struct TestBodySender(Sender<Bytes, RuntimeError>);

impl TestBody {
    pub(crate) fn empty() -> Self {
        Self {
            kind: TestBodyKind::Empty,
            pending_trailers: None,
            data_done: false,
        }
    }

    pub(crate) fn channel() -> (TestBodySender, Self) {
        let (sender, body) = Channel::new(1);
        (
            TestBodySender(sender),
            Self {
                kind: TestBodyKind::Channel(body),
                pending_trailers: None,
                data_done: false,
            },
        )
    }
}

impl From<Bytes> for TestBody {
    fn from(bytes: Bytes) -> Self {
        Self {
            kind: TestBodyKind::Once(Some(bytes)),
            pending_trailers: None,
            data_done: false,
        }
    }
}

impl TestBody {
    pub(crate) fn poll_data_only(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Bytes, RuntimeError>>> {
        if self.data_done {
            return Poll::Ready(None);
        }
        match self.as_mut().poll_frame(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                Ok(bytes) => Poll::Ready(Some(Ok(bytes))),
                Err(frame) => {
                    self.pending_trailers = frame.into_trailers().ok();
                    self.data_done = true;
                    Poll::Ready(None)
                }
            },
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(error))),
            Poll::Ready(None) => {
                self.data_done = true;
                Poll::Ready(None)
            }
        }
    }

    pub(crate) fn poll_ordered_trailers(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<AccessRuntimeResponseTrailers>, RuntimeError>> {
        if !self.data_done {
            match self.as_mut().poll_data_only(context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(_))) => return Poll::Ready(Err(RuntimeError::InvalidInput)),
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(error)),
                Poll::Ready(None) => {}
            }
        }
        Poll::Ready(Ok(self
            .pending_trailers
            .take()
            .map(AccessRuntimeResponseTrailers::Http2)))
    }
}

impl From<&'static str> for TestBody {
    fn from(value: &'static str) -> Self {
        Self::from(Bytes::from_static(value.as_bytes()))
    }
}

impl Body for TestBody {
    type Data = Bytes;
    type Error = RuntimeError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut self.kind {
            TestBodyKind::Empty => Poll::Ready(None),
            TestBodyKind::Once(bytes) => {
                Poll::Ready(bytes.take().map(|bytes| Ok(Frame::data(bytes))))
            }
            TestBodyKind::Channel(body) => Pin::new(body).poll_frame(context),
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.kind {
            TestBodyKind::Empty => true,
            TestBodyKind::Once(bytes) => bytes.is_none(),
            TestBodyKind::Channel(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.kind {
            TestBodyKind::Once(Some(bytes)) => SizeHint::with_exact(bytes.len() as u64),
            TestBodyKind::Empty | TestBodyKind::Once(None) => SizeHint::with_exact(0),
            TestBodyKind::Channel(body) => body.size_hint(),
        }
    }
}

impl Http1OrderedBody for TestBody {
    fn poll_http1_ordered_trailers(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<Result<Option<Http1OrderedTrailers>, Self::Error>> {
        Poll::Ready(Ok(None))
    }
}

impl TestBodySender {
    pub(crate) async fn send_data(&mut self, bytes: Bytes) -> Result<(), SendError> {
        self.0.send_data(bytes).await
    }

    pub(crate) async fn send_trailers(&mut self, trailers: HeaderMap) -> Result<(), SendError> {
        self.0.send_trailers(trailers).await
    }

    pub(crate) fn abort(self) {
        self.0.abort(RuntimeError::ServiceFailure);
    }
}
