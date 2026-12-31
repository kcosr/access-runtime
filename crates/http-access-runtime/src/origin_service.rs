//! Local, product-owned services on an Origin receiver.

use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::task::Poll;
use std::time::Duration;

use http_access_types::{CanonicalUrl, HttpVersion};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::{BoxFuture, StandaloneIngressBody};

const MAX_BODY_BYTES: usize = 1024 * 1024;
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// An optional service that owns a subset of a single Origin listener's URLs.
///
/// The runtime checks authority and transport framing. Claimed requests are
/// never sent through the ordinary identity, policy or forwarding path, even
/// on failure. Implementations must apply their own authorization.
pub trait OriginService: Send + Sync {
    /// Claims by canonical URL before inspecting private fields or content.
    fn claims(&self, url: &CanonicalUrl) -> bool;

    /// Handles a local request after framing checks. The request and private
    /// values are scoped to this exchange. Do not log or forward credentials.
    fn handle<'a>(
        &'a self,
        request: OriginServiceRequest<'a>,
    ) -> BoxFuture<'a, OriginServiceResponse>;
}

/// A checked request for an Origin-local service. Private headers are borrowed
/// and singly valued. Body reads are explicit so authorization can run first.
#[allow(clippy::struct_excessive_bools)]
pub struct OriginServiceRequest<'a> {
    /// HTTP method as received.
    pub method: &'a str,
    /// Checked target including its reconciled authority.
    pub url: &'a CanonicalUrl,
    /// Downstream protocol version.
    pub version: HttpVersion,
    /// Immediate transport peer.
    pub peer: SocketAddr,
    /// Private Authorization field. May contain sensitive credentials.
    pub authorization: Option<&'a [u8]>,
    /// Origin field, when present.
    pub origin: Option<&'a [u8]>,
    /// Content-Type field, when present.
    pub content_type: Option<&'a [u8]>,
    /// Declared Content-Length, independent of body availability.
    pub content_length: Option<u64>,
    /// Whether HTTP/1 chunked framing was selected.
    pub chunked: bool,
    /// Whether a Content-Encoding field was present.
    pub content_encoded: bool,
    /// Whether an Expect field was present.
    pub expect: bool,
    /// Whether a Trailer field was present.
    pub trailer_declared: bool,
    /// Whether the request had ended at its head.
    pub end_stream: bool,
    pub(crate) body: Option<&'a mut StandaloneIngressBody>,
    pub(crate) consumed: &'a mut bool,
}

/// Bounded local body read failure. No input values are carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OriginBodyError {
    /// The body exceeds the requested limit or the runtime ceiling.
    #[error("local request body too large")]
    TooLarge,
    /// The read exceeded the total deadline.
    #[error("local request body timed out")]
    Timeout,
    /// Invalid framing, trailers, interrupted transport or a repeated read.
    #[error("invalid local request body")]
    Invalid,
}

impl OriginServiceRequest<'_> {
    /// Collects the body once, bounded by `max_bytes` and a 1 MiB ceiling.
    /// The deadline covers the entire read. No content decoding is performed.
    ///
    /// # Errors
    ///
    /// Returns [`OriginBodyError`] on oversize, timeout, trailers, transport
    /// failure, a length mismatch or a second read.
    pub async fn read_body(
        &mut self,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, OriginBodyError> {
        let body = self.body.take().ok_or(OriginBodyError::Invalid)?;
        let max = max_bytes.min(MAX_BODY_BYTES);
        let expected = self.content_length;
        if expected.is_some_and(|len| len > max as u64) {
            return Err(OriginBodyError::TooLarge);
        }
        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .ok_or(OriginBodyError::Timeout)?;
        let result = tokio::time::timeout_at(deadline, async {
            let mut output = Zeroizing::new(Vec::new());
            while let Some(frame) = poll_fn(|cx| body.poll_local_frame(cx)).await {
                if tokio::time::Instant::now() >= deadline {
                    return Err(OriginBodyError::Timeout);
                }
                let data = frame
                    .map_err(|_| OriginBodyError::Invalid)?
                    .into_data()
                    .map_err(|_| OriginBodyError::Invalid)?;
                if data.len() > max - output.len() {
                    return Err(OriginBodyError::TooLarge);
                }
                output.extend_from_slice(&data);
            }
            if expected.is_some_and(|len| len != output.len() as u64) {
                return Err(OriginBodyError::Invalid);
            }
            Ok(output)
        })
        .await
        .map_err(|_| OriginBodyError::Timeout)??;
        *self.consumed = true;
        Ok(result)
    }
}

/// A fixed local response with optional lifetime-bound resource ownership.
/// Invalid response framing, headers or sizes fail closed at the transport.
pub struct OriginServiceResponse {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
    pub(crate) headers: Vec<(&'static str, &'static str)>,
    pub(crate) owner: Option<Box<dyn Send + Sync>>,
}

impl OriginServiceResponse {
    /// Creates a final response. Content is limited to 4 MiB.
    #[must_use]
    pub fn new(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            body,
            headers: Vec::new(),
            owner: None,
        }
    }

    /// Adds a static response header. The runtime owns framing and connection
    /// fields and limits the list to 32 fields and 8 KiB total name/value bytes.
    #[must_use]
    pub fn with_header(mut self, name: &'static str, value: &'static str) -> Self {
        self.headers.push((name, value));
        self
    }

    /// Holds a resource until transport completion, cancellation or expiry of
    /// the two-second write deadline.
    #[must_use]
    pub fn with_owner(mut self, owner: impl Send + Sync + 'static) -> Self {
        self.owner = Some(Box::new(owner));
        self
    }
}

// An H1 connection serializes writes. H2 has one independent task per stream.
// Arming the timer in that same scope also covers time spent waiting for
// socket capacity, when the body itself is never polled.
struct Write {
    timer: Pin<Box<tokio::time::Sleep>>,
    completed: Option<oneshot::Receiver<()>>,
    _owner: Option<Box<dyn Send + Sync>>,
}

tokio::task_local! {
    static CURRENT_WRITE: RefCell<Option<Write>>;
}

pub(crate) fn start_write(
    completed: Option<oneshot::Receiver<()>>,
    owner: Option<Box<dyn Send + Sync>>,
) {
    CURRENT_WRITE.with(|slot| {
        *slot.borrow_mut() = Some(Write {
            timer: Box::pin(tokio::time::sleep(WRITE_TIMEOUT)),
            completed,
            _owner: owner,
        });
    });
}

pub(crate) async fn with_write_timeout<F: Future>(future: F) -> Option<F::Output> {
    CURRENT_WRITE
        .scope(RefCell::new(None), async {
            let mut future = pin!(future);
            poll_fn(|cx| {
                if let Poll::Ready(value) = future.as_mut().poll(cx) {
                    return Poll::Ready(Some(value));
                }
                CURRENT_WRITE.with(|slot| {
                    let mut current = slot.borrow_mut();
                    if let Some(write) = current.as_mut() {
                        if write
                            .completed
                            .as_mut()
                            .is_some_and(|rx| Pin::new(rx).poll(cx).is_ready())
                        {
                            *current = None;
                        } else if write.timer.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(None);
                        }
                    }
                    Poll::Pending
                })
            })
            .await
        })
        .await
}
