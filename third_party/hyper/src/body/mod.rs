//! Streaming bodies for Requests and Responses.
//!
//! For both [Clients](crate::client) and [Servers](crate::server), requests and
//! responses use streaming bodies, instead of complete buffering. This
//! allows applications to not use memory they don't need, and allows exerting
//! back-pressure on connections by only reading when asked.
//!
//! There are two pieces to this in hyper:
//!
//! - **The [`Body`] trait** describes all possible bodies.
//!   hyper allows any body type that implements `Body`, allowing
//!   applications to have fine-grained control over their streaming.
//! - **The [`Incoming`] concrete type**, which is an implementation
//!   of `Body`, and returned by hyper as a "receive stream" (so, for server
//!   requests and client responses).
//!
//! There are additional implementations available in [`http-body-util`][],
//! such as a `Full` or `Empty` body.
//!
//! [`http-body-util`]: https://docs.rs/http-body-util

pub use bytes::{Buf, Bytes};
pub use http_body::Body;
pub use http_body::Frame;
pub use http_body::SizeHint;

pub use self::incoming::Incoming;

/// Runtime-owned notification that a server response head became observable.
///
/// HTTP/1 invokes this after the first successful nonzero socket write which
/// contains the response head. HTTP/2 invokes it when h2 accepts the response
/// HEADERS for transmission. The callback must be non-panicking and
/// internally exactly-once.
#[doc(hidden)]
#[derive(Clone)]
pub struct AccessRuntimeResponsePublication(std::sync::Arc<dyn Fn() + Send + Sync + 'static>);

impl AccessRuntimeResponsePublication {
    /// Creates a Runtime response-head publication callback.
    pub fn new(callback: std::sync::Arc<dyn Fn() + Send + Sync + 'static>) -> Self {
        Self(callback)
    }

    pub(crate) fn notify(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.0)()));
    }
}

impl std::fmt::Debug for AccessRuntimeResponsePublication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AccessRuntimeResponsePublication(..)")
    }
}

/// Runtime marker requiring body DATA buffers to remain transport-owned until
/// the HTTP implementation reports actual transport completion.
#[doc(hidden)]
#[derive(Clone)]
pub struct AccessRuntimeBodyPublication(
    std::sync::Arc<dyn Fn() -> Option<AccessRuntimeBodySegment> + Send + Sync + 'static>,
    std::sync::Arc<dyn Fn() -> Option<AccessRuntimeBodySegment> + Send + Sync + 'static>,
);

impl AccessRuntimeBodyPublication {
    /// Creates a per-DATA transport-completion source.
    pub fn new(
        next_data: std::sync::Arc<
            dyn Fn() -> Option<AccessRuntimeBodySegment> + Send + Sync + 'static,
        >,
        next_terminal: std::sync::Arc<
            dyn Fn() -> Option<AccessRuntimeBodySegment> + Send + Sync + 'static,
        >,
    ) -> Self {
        Self(next_data, next_terminal)
    }

    pub(crate) fn next_segment(&self) -> Option<AccessRuntimeBodySegment> {
        (self.0)()
    }

    pub(crate) fn next_terminal(&self) -> Option<AccessRuntimeBodySegment> {
        (self.1)()
    }
}

impl std::fmt::Debug for AccessRuntimeBodyPublication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AccessRuntimeBodyPublication(..)")
    }
}

/// Runtime-private completion for one outbound DATA segment.
#[doc(hidden)]
pub struct AccessRuntimeBodySegment(
    std::sync::Arc<dyn Fn() + Send + Sync + 'static>,
    std::sync::Arc<dyn Fn(bool) + Send + Sync + 'static>,
);

impl AccessRuntimeBodySegment {
    /// Creates a completion callback. `true` is successful transport
    /// completion; `false` is reset, cancellation, or I/O failure. Callbacks
    /// used with HTTP/2 run synchronously on the h2 connection task: they must
    /// return promptly, must not block, and must not call or wait on h2
    /// handles.
    pub fn new(
        accepted: std::sync::Arc<dyn Fn() + Send + Sync + 'static>,
        callback: std::sync::Arc<dyn Fn(bool) + Send + Sync + 'static>,
    ) -> Self {
        Self(accepted, callback)
    }

    #[cfg(feature = "http1")]
    pub(crate) fn accepted(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.0)()));
    }

    #[cfg(feature = "http1")]
    pub(crate) fn complete(self, succeeded: bool) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.1)(succeeded)));
    }

    #[cfg(feature = "http2")]
    pub(crate) fn into_h2(self) -> h2::AccessRuntimeTransportCompletion {
        h2::AccessRuntimeTransportCompletion::new(self.0, self.1)
    }
}

impl std::fmt::Debug for AccessRuntimeBodySegment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AccessRuntimeBodySegment(..)")
    }
}

#[cfg(feature = "http1")]
use std::fmt;
#[cfg(feature = "http1")]
use std::pin::Pin;
#[cfg(feature = "http1")]
use std::task::{Context, Poll};

#[cfg(feature = "http1")]
use http::HeaderName;

/// Trailer storage returned to the access-runtime integration.
#[cfg(any(feature = "http1", feature = "http2"))]
#[doc(hidden)]
#[derive(Debug)]
pub enum AccessRuntimeResponseTrailers {
    /// Validated HTTP/1 field lines in their received order.
    #[cfg(feature = "http1")]
    Http1Ordered(Vec<Vec<u8>>),
    /// HTTP/2 semantic fields moved directly from the receive stream.
    #[cfg(feature = "http2")]
    Http2(http::HeaderMap),
}

/// Opaque validated HTTP/1 trailer field lines.
#[cfg(feature = "http1")]
#[doc(hidden)]
#[derive(Debug)]
pub struct Http1OrderedTrailers {
    lines: Vec<Vec<u8>>,
    encoded_len: usize,
}

/// An invalid ordered HTTP/1 trailer representation.
#[cfg(feature = "http1")]
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct InvalidHttp1Trailers;

#[cfg(feature = "http1")]
impl fmt::Display for InvalidHttp1Trailers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid ordered HTTP/1 trailers")
    }
}

#[cfg(feature = "http1")]
impl std::error::Error for InvalidHttp1Trailers {}

#[cfg(feature = "http1")]
impl Http1OrderedTrailers {
    /// Validates raw field lines for exact HTTP/1 trailer publication.
    pub fn from_lines(lines: Vec<Vec<u8>>) -> Result<Self, InvalidHttp1Trailers> {
        let mut encoded_len = 5usize;
        for line in &lines {
            validate_http1_trailer_line(line)?;
            encoded_len = encoded_len
                .checked_add(line.len())
                .ok_or(InvalidHttp1Trailers)?;
        }
        Ok(Self { lines, encoded_len })
    }

    pub(crate) fn into_parts(self) -> (Vec<Vec<u8>>, usize) {
        (self.lines, self.encoded_len)
    }
}

/// HTTP/1 response bodies that can preserve exact trailer field order.
#[cfg(feature = "http1")]
#[doc(hidden)]
pub trait Http1OrderedBody: Body {
    /// Polls optional ordered trailers after ordinary body frames end.
    fn poll_http1_ordered_trailers(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Http1OrderedTrailers>, Self::Error>>;
}

#[cfg(feature = "http1")]
fn validate_http1_trailer_line(line: &[u8]) -> Result<(), InvalidHttp1Trailers> {
    let field = line.strip_suffix(b"\r\n").ok_or(InvalidHttp1Trailers)?;
    let colon = field
        .iter()
        .position(|byte| *byte == b':')
        .ok_or(InvalidHttp1Trailers)?;
    let name = HeaderName::from_bytes(&field[..colon]).map_err(|_| InvalidHttp1Trailers)?;
    let value = &field[colon + 1..];
    let value = &value[value
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count()..];
    http::HeaderValue::from_bytes(value).map_err(|_| InvalidHttp1Trailers)?;
    if !is_valid_http1_trailer_field(&name) {
        return Err(InvalidHttp1Trailers);
    }
    Ok(())
}

#[cfg(feature = "http1")]
fn is_valid_http1_trailer_field(name: &HeaderName) -> bool {
    !matches!(
        name.as_str(),
        "authorization"
            | "proxy-authorization"
            | "host"
            | "content-length"
            | "content-encoding"
            | "cache-control"
            | "content-range"
            | "content-type"
            | "max-forwards"
            | "cookie"
            | "set-cookie"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

#[cfg(all(any(feature = "client", feature = "server"), feature = "http1"))]
pub(crate) use self::incoming::Sender;
#[cfg(all(
    any(feature = "http1", feature = "http2"),
    any(feature = "client", feature = "server")
))]
pub(crate) use self::length::DecodedLength;

mod incoming;
#[cfg(all(
    any(feature = "http1", feature = "http2"),
    any(feature = "client", feature = "server")
))]
mod length;

fn _assert_send_sync() {
    fn _assert_send<T: Send>() {}
    fn _assert_sync<T: Sync>() {}

    _assert_send::<Incoming>();
    _assert_sync::<Incoming>();
}

#[cfg(all(test, feature = "http1"))]
mod access_runtime_tests {
    use super::Http1OrderedTrailers;

    #[test]
    fn ordered_trailers_reject_malformed_and_forbidden_fields() {
        for line in [
            b"missing-colon\r\n".to_vec(),
            b"x-test: embedded\r\nline\r\n".to_vec(),
            b"bad name: value\r\n".to_vec(),
            b"content-length: 1\r\n".to_vec(),
            b"proxy-authorization: secret\r\n".to_vec(),
            b"cookie: secret\r\n".to_vec(),
        ] {
            assert!(Http1OrderedTrailers::from_lines(vec![line]).is_err());
        }
    }

    #[test]
    fn ordered_trailers_accept_valid_global_interleaving() {
        assert!(
            Http1OrderedTrailers::from_lines(vec![
                b"x-sequence: first\r\n".to_vec(),
                b"x-other: middle\r\n".to_vec(),
                b"x-sequence: second\r\n".to_vec(),
            ])
            .is_ok()
        );
    }
}
