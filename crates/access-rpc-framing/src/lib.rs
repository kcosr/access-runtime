//! Channel-neutral, bounded one-request/one-response framing.
//!
//! Applications supply their own four-byte magic, wire version, body ceilings,
//! parser, endpoint, peer policy, concurrency admission, and failure policy.
//! This crate performs no negotiation, routing, retry, or application parsing.

use access_async_contracts::AccessCancellation;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::future::Future;
use std::io;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant as TokioInstant;
use zeroize::Zeroizing;

/// Exact byte length of every frame header.
pub const FRAME_HEADER_LEN: usize = 10;

const REQUEST_TAG: u8 = 0x01;
const RESPONSE_TAG: u8 = 0x02;

/// Whether a frame carries the one request or the one response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameKind {
    /// The application request.
    Request,
    /// The application response.
    Response,
}

impl FrameKind {
    const fn tag(self) -> u8 {
        match self {
            Self::Request => REQUEST_TAG,
            Self::Response => RESPONSE_TAG,
        }
    }
}

/// Validated body-byte ceiling for one frame direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameBodyLimit(u32);

impl FrameBodyLimit {
    /// Creates a positive body-byte ceiling representable by the wire.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::InvalidLimit`] for zero or a value larger than the
    /// wire's unsigned 32-bit body-length field.
    pub fn new(bytes: usize) -> Result<Self, FrameError> {
        let bytes = u32::try_from(bytes).map_err(|_| FrameError::InvalidLimit)?;
        if bytes == 0 {
            return Err(FrameError::InvalidLimit);
        }
        Ok(Self(bytes))
    }

    /// Returns the configured body-byte ceiling.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    fn contains(self, length: usize) -> bool {
        u32::try_from(length).is_ok_and(|length| length != 0 && length <= self.0)
    }
}

/// Exact caller-supplied protocol header values and directional bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameProtocol {
    magic: [u8; 4],
    version: u8,
    request_limit: FrameBodyLimit,
    response_limit: FrameBodyLimit,
}

impl FrameProtocol {
    /// Creates one exact application framing contract.
    #[must_use]
    pub const fn new(
        magic: [u8; 4],
        version: u8,
        request_limit: FrameBodyLimit,
        response_limit: FrameBodyLimit,
    ) -> Self {
        Self {
            magic,
            version,
            request_limit,
            response_limit,
        }
    }

    /// Returns the exact application magic.
    #[must_use]
    pub const fn magic(self) -> [u8; 4] {
        self.magic
    }

    /// Returns the exact application wire version.
    #[must_use]
    pub const fn version(self) -> u8 {
        self.version
    }

    /// Returns the request body ceiling.
    #[must_use]
    pub const fn request_limit(self) -> FrameBodyLimit {
        self.request_limit
    }

    /// Returns the response body ceiling.
    #[must_use]
    pub const fn response_limit(self) -> FrameBodyLimit {
        self.response_limit
    }

    const fn limit(self, kind: FrameKind) -> FrameBodyLimit {
        match kind {
            FrameKind::Request => self.request_limit,
            FrameKind::Response => self.response_limit,
        }
    }

    /// Checked maximum frame size, including the fixed header.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::LengthOverflow`] if the target cannot represent
    /// the complete projected size.
    pub fn projected_frame_bytes(self, kind: FrameKind) -> Result<usize, FrameError> {
        usize::try_from(self.limit(kind).get())
            .ok()
            .and_then(|body| FRAME_HEADER_LEN.checked_add(body))
            .ok_or(FrameError::LengthOverflow)
    }

    /// Builds a checked frame header for a nonempty body.
    ///
    /// # Errors
    ///
    /// Rejects empty, over-limit, or unrepresentable body lengths.
    pub fn header(self, kind: FrameKind, body_len: usize) -> Result<FrameHeader, FrameError> {
        let limit = self.limit(kind);
        if body_len == 0 {
            return Err(FrameError::EmptyBody);
        }
        if !limit.contains(body_len) {
            return Err(FrameError::BodyTooLarge);
        }
        let body_len = u32::try_from(body_len).map_err(|_| FrameError::BodyTooLarge)?;
        Ok(FrameHeader { kind, body_len })
    }

    /// Decodes and validates an exact header before any body allocation.
    ///
    /// # Errors
    ///
    /// Rejects a mismatched magic, version, kind, or body length.
    pub fn decode_header(
        self,
        expected_kind: FrameKind,
        bytes: [u8; FRAME_HEADER_LEN],
    ) -> Result<FrameHeader, FrameError> {
        if bytes[..4] != self.magic {
            return Err(FrameError::WrongMagic);
        }
        if bytes[4] != self.version {
            return Err(FrameError::WrongVersion);
        }
        if bytes[5] != expected_kind.tag() {
            return Err(FrameError::WrongKind);
        }

        let body_len = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
        if body_len == 0 {
            return Err(FrameError::EmptyBody);
        }
        if body_len > self.limit(expected_kind).get() {
            return Err(FrameError::BodyTooLarge);
        }

        Ok(FrameHeader {
            kind: expected_kind,
            body_len,
        })
    }
}

/// One validated frame header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameHeader {
    kind: FrameKind,
    body_len: u32,
}

impl FrameHeader {
    /// Returns the frame direction.
    #[must_use]
    pub const fn kind(self) -> FrameKind {
        self.kind
    }

    /// Returns the validated body length.
    #[must_use]
    pub const fn body_len(self) -> u32 {
        self.body_len
    }

    /// Encodes the exact fixed-size header for the supplied protocol.
    #[must_use]
    pub fn encode(self, protocol: FrameProtocol) -> [u8; FRAME_HEADER_LEN] {
        let mut bytes = [0_u8; FRAME_HEADER_LEN];
        bytes[..4].copy_from_slice(&protocol.magic);
        bytes[4] = protocol.version;
        bytes[5] = self.kind.tag();
        bytes[6..].copy_from_slice(&self.body_len.to_be_bytes());
        bytes
    }
}

/// Ordinary bounded frame body storage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrameBody(Vec<u8>);

impl FrameBody {
    /// Creates a nonempty body. Directional limits are checked when framed.
    ///
    /// # Errors
    ///
    /// Rejects an empty body or a body that cannot fit the wire length.
    pub fn new(bytes: Vec<u8>) -> Result<Self, FrameError> {
        validate_unbounded_body(&bytes)?;
        Ok(Self(bytes))
    }

    /// Returns the body bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the body length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether this body is empty.
    ///
    /// Valid constructed bodies are never empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Transfers the ordinary body bytes to the caller.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// Zeroizing bounded storage for a secret-bearing frame body.
///
/// The body has no raw `Debug`, `Display`, serde, `AsRef`, or `Deref`
/// implementation. Trusted application parsers receive a closure-scoped view
/// and must use zeroizing storage for any copies they create.
pub struct SensitiveFrameBody(Zeroizing<Vec<u8>>);

impl SensitiveFrameBody {
    /// Moves nonempty bytes into zeroizing storage.
    ///
    /// # Errors
    ///
    /// Rejects an empty body or a body that cannot fit the wire length.
    pub fn new(bytes: Vec<u8>) -> Result<Self, FrameError> {
        let bytes = Zeroizing::new(bytes);
        validate_unbounded_body(&bytes)?;
        Ok(Self(bytes))
    }

    /// Exposes the bytes only for the duration of `operation`.
    pub fn expose<T>(&self, operation: impl FnOnce(&[u8]) -> T) -> T {
        operation(self.0.as_slice())
    }

    /// Returns the body length without exposing its contents.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether this body is empty.
    ///
    /// Valid constructed bodies are never empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn validate_unbounded_body(bytes: &[u8]) -> Result<(), FrameError> {
    if bytes.is_empty() {
        return Err(FrameError::EmptyBody);
    }
    u32::try_from(bytes.len())
        .map(|_| ())
        .map_err(|_| FrameError::BodyTooLarge)
}

/// Fixed I/O stage associated with a sanitized framing failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameIoOperation {
    /// Reading the fixed frame header.
    ReadHeader,
    /// Reading the declared frame body.
    ReadBody,
    /// Reading the required clean EOF.
    ReadEof,
    /// Writing the fixed frame header.
    WriteHeader,
    /// Writing the declared frame body.
    WriteBody,
    /// Shutting down the stream's write half.
    ShutdownWrite,
}

/// Secret-free framing failure category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameError {
    /// A configured body ceiling is zero or not wire-representable.
    InvalidLimit,
    /// Complete frame-size arithmetic overflowed the target.
    LengthOverflow,
    /// The application magic does not match.
    WrongMagic,
    /// The application wire version does not match.
    WrongVersion,
    /// The request/response tag is not the required direction.
    WrongKind,
    /// Zero-length frames are prohibited.
    EmptyBody,
    /// The declared or supplied body exceeds its directional ceiling.
    BodyTooLarge,
    /// Allocation for a bounded declared body failed.
    AllocationFailed,
    /// EOF occurred before the declared header or body completed.
    EarlyEof,
    /// Bytes followed the sole expected frame.
    TrailingData,
    /// The owner cancelled the operation.
    Cancelled,
    /// The absolute operation deadline elapsed.
    DeadlineExceeded,
    /// Stream I/O failed in a fixed stage.
    Io(FrameIoOperation),
    /// A write returned zero before its input was complete.
    WriteZero(FrameIoOperation),
}

impl Display for FrameError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimit => "invalid frame body limit",
            Self::LengthOverflow => "frame size arithmetic overflow",
            Self::WrongMagic => "frame magic mismatch",
            Self::WrongVersion => "frame version mismatch",
            Self::WrongKind => "frame kind mismatch",
            Self::EmptyBody => "frame body is empty",
            Self::BodyTooLarge => "frame body exceeds its limit",
            Self::AllocationFailed => "frame body allocation failed",
            Self::EarlyEof => "frame ended before its declared boundary",
            Self::TrailingData => "frame has trailing data",
            Self::Cancelled => "frame operation cancelled",
            Self::DeadlineExceeded => "frame operation deadline elapsed",
            Self::Io(_) => "frame stream I/O failed",
            Self::WriteZero(_) => "frame stream write made no progress",
        })
    }
}

impl Error for FrameError {}

/// Client-side failure with conservative request-publication state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientFrameError {
    error: FrameError,
    request_may_have_been_written: bool,
}

impl ClientFrameError {
    /// Returns the secret-free framing failure.
    #[must_use]
    pub const fn error(self) -> FrameError {
        self.error
    }

    /// Whether any request byte may have reached the peer.
    ///
    /// Applications must not retry automatically when this is true.
    #[must_use]
    pub const fn request_may_have_been_written(self) -> bool {
        self.request_may_have_been_written
    }
}

impl Display for ClientFrameError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        self.error.fmt(formatter)
    }
}

impl Error for ClientFrameError {}

/// Rechecks one RPC operation's original deadline and cancellation.
///
/// Application parsers call this after bounded parsing and again immediately
/// before committing a semantic result. It deliberately does not create or
/// extend a deadline.
///
/// # Errors
///
/// Returns [`FrameError::Cancelled`] or [`FrameError::DeadlineExceeded`].
pub fn check_operation_live(
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<(), FrameError> {
    ensure_live(deadline, cancellation)
}

/// A request received only after its exact frame and clean request EOF.
///
/// Dropping this value without responding closes the owned stream. Application
/// parsing and dispatch must call [`Self::ensure_live`] before committing work.
pub struct ReceivedRequest<'a, S, B> {
    stream: S,
    body: B,
    protocol: FrameProtocol,
    deadline: Instant,
    cancellation: &'a dyn AccessCancellation,
}

impl<S, B> ReceivedRequest<'_, S, B> {
    /// Borrows the received body storage.
    #[must_use]
    pub const fn body(&self) -> &B {
        &self.body
    }

    /// Rechecks cancellation and the original absolute deadline.
    ///
    /// Applications call this after parsing and before semantic dispatch.
    ///
    /// # Errors
    ///
    /// Returns cancellation or deadline failure without releasing the stream.
    pub fn ensure_live(&self) -> Result<(), FrameError> {
        check_operation_live(self.deadline, self.cancellation)
    }
}

impl<S, B> ReceivedRequest<'_, S, B>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Writes one ordinary response, shuts down the response write half, and
    /// consumes the stream.
    ///
    /// # Errors
    ///
    /// Returns a bounded framing, I/O, deadline, or cancellation failure.
    pub async fn respond(self, response: &FrameBody) -> Result<(), FrameError> {
        write_server_response(self, response.as_bytes()).await
    }

    /// Writes one sensitive response without exposing its bytes through a
    /// generic body interface.
    ///
    /// # Errors
    ///
    /// Returns a bounded framing, I/O, deadline, or cancellation failure.
    pub async fn respond_sensitive(self, response: &SensitiveFrameBody) -> Result<(), FrameError> {
        write_server_response(self, response.0.as_slice()).await
    }
}

/// Receives one ordinary request frame and requires clean request EOF before
/// returning it for application parsing.
///
/// # Errors
///
/// Returns a bounded framing, I/O, deadline, or cancellation failure. The
/// consumed stream closes on every failure.
pub async fn receive_request<S>(
    mut stream: S,
    protocol: FrameProtocol,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<ReceivedRequest<'_, S, FrameBody>, FrameError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let body = read_ordinary_frame(
        &mut stream,
        protocol,
        FrameKind::Request,
        deadline,
        cancellation,
    )
    .await?;
    Ok(ReceivedRequest {
        stream,
        body,
        protocol,
        deadline,
        cancellation,
    })
}

/// Receives one sensitive request frame and requires clean request EOF before
/// returning it for application parsing.
///
/// # Errors
///
/// Returns a bounded framing, I/O, deadline, or cancellation failure. The
/// consumed stream closes on every failure.
pub async fn receive_sensitive_request<S>(
    mut stream: S,
    protocol: FrameProtocol,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<ReceivedRequest<'_, S, SensitiveFrameBody>, FrameError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let body = read_sensitive_frame(
        &mut stream,
        protocol,
        FrameKind::Request,
        deadline,
        cancellation,
    )
    .await?;
    Ok(ReceivedRequest {
        stream,
        body,
        protocol,
        deadline,
        cancellation,
    })
}

/// Performs one ordinary request/ordinary response client exchange.
///
/// The stream is consumed and closes on every outcome. The request write half
/// is shut down before response reading. A response is returned only after its
/// exact clean EOF.
///
/// # Errors
///
/// Returns a client failure that conservatively reports whether request bytes
/// may have reached the peer.
pub async fn client_exchange<S>(
    mut stream: S,
    protocol: FrameProtocol,
    request: &FrameBody,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<FrameBody, ClientFrameError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_client_request(
        &mut stream,
        protocol,
        request.as_bytes(),
        deadline,
        cancellation,
    )
    .await?;
    read_ordinary_frame(
        &mut stream,
        protocol,
        FrameKind::Response,
        deadline,
        cancellation,
    )
    .await
    .map_err(request_was_written)
}

/// Performs one ordinary request/sensitive response client exchange.
///
/// # Errors
///
/// Returns a client failure that conservatively reports whether request bytes
/// may have reached the peer.
pub async fn client_exchange_sensitive_response<S>(
    mut stream: S,
    protocol: FrameProtocol,
    request: &FrameBody,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<SensitiveFrameBody, ClientFrameError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_client_request(
        &mut stream,
        protocol,
        request.as_bytes(),
        deadline,
        cancellation,
    )
    .await?;
    read_sensitive_frame(
        &mut stream,
        protocol,
        FrameKind::Response,
        deadline,
        cancellation,
    )
    .await
    .map_err(request_was_written)
}

/// Performs one sensitive request/ordinary response client exchange.
///
/// # Errors
///
/// Returns a client failure that conservatively reports whether request bytes
/// may have reached the peer.
pub async fn client_exchange_sensitive_request<S>(
    mut stream: S,
    protocol: FrameProtocol,
    request: &SensitiveFrameBody,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<FrameBody, ClientFrameError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_client_request(
        &mut stream,
        protocol,
        request.0.as_slice(),
        deadline,
        cancellation,
    )
    .await?;
    read_ordinary_frame(
        &mut stream,
        protocol,
        FrameKind::Response,
        deadline,
        cancellation,
    )
    .await
    .map_err(request_was_written)
}

/// Performs one sensitive request/sensitive response client exchange.
///
/// Both message directions remain in zeroizing storage and expose bytes only
/// through [`SensitiveFrameBody::expose`].
///
/// # Errors
///
/// Returns a client failure that conservatively reports whether request bytes
/// may have reached the peer.
pub async fn client_exchange_sensitive<S>(
    mut stream: S,
    protocol: FrameProtocol,
    request: &SensitiveFrameBody,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<SensitiveFrameBody, ClientFrameError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_client_request(
        &mut stream,
        protocol,
        request.0.as_slice(),
        deadline,
        cancellation,
    )
    .await?;
    read_sensitive_frame(
        &mut stream,
        protocol,
        FrameKind::Response,
        deadline,
        cancellation,
    )
    .await
    .map_err(request_was_written)
}

async fn write_client_request<S>(
    stream: &mut S,
    protocol: FrameProtocol,
    request: &[u8],
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<(), ClientFrameError>
where
    S: AsyncWrite + Unpin,
{
    check_operation_live(deadline, cancellation).map_err(|error| ClientFrameError {
        error,
        request_may_have_been_written: false,
    })?;
    protocol
        .header(FrameKind::Request, request.len())
        .map_err(|error| ClientFrameError {
            error,
            request_may_have_been_written: false,
        })?;

    write_frame(
        stream,
        protocol,
        FrameKind::Request,
        request,
        deadline,
        cancellation,
    )
    .await
    .map_err(|failure| ClientFrameError {
        error: failure.error,
        request_may_have_been_written: failure.write_attempted,
    })?;

    shutdown_write(stream, deadline, cancellation)
        .await
        .map_err(|error| ClientFrameError {
            error,
            request_may_have_been_written: true,
        })
}

const fn request_was_written(error: FrameError) -> ClientFrameError {
    ClientFrameError {
        error,
        request_may_have_been_written: true,
    }
}

async fn write_server_response<S, B>(
    request: ReceivedRequest<'_, S, B>,
    response: &[u8],
) -> Result<(), FrameError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ReceivedRequest {
        mut stream,
        protocol,
        deadline,
        cancellation,
        ..
    } = request;

    write_frame(
        &mut stream,
        protocol,
        FrameKind::Response,
        response,
        deadline,
        cancellation,
    )
    .await
    .map_err(|failure| failure.error)?;
    shutdown_write(&mut stream, deadline, cancellation).await
}

#[derive(Clone, Copy)]
struct WriteFailure {
    error: FrameError,
    write_attempted: bool,
}

async fn write_frame<S>(
    stream: &mut S,
    protocol: FrameProtocol,
    kind: FrameKind,
    body: &[u8],
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<(), WriteFailure>
where
    S: AsyncWrite + Unpin,
{
    let header = protocol
        .header(kind, body.len())
        .map_err(|error| WriteFailure {
            error,
            write_attempted: false,
        })?
        .encode(protocol);

    let mut attempted = false;
    write_all_bounded(
        stream,
        &header,
        FrameIoOperation::WriteHeader,
        deadline,
        cancellation,
        &mut attempted,
    )
    .await
    .map_err(|error| WriteFailure {
        error,
        write_attempted: attempted,
    })?;
    write_all_bounded(
        stream,
        body,
        FrameIoOperation::WriteBody,
        deadline,
        cancellation,
        &mut attempted,
    )
    .await
    .map_err(|error| WriteFailure {
        error,
        write_attempted: attempted,
    })
}

async fn read_ordinary_frame<S>(
    stream: &mut S,
    protocol: FrameProtocol,
    expected_kind: FrameKind,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<FrameBody, FrameError>
where
    S: AsyncRead + Unpin,
{
    let header = read_header(stream, protocol, expected_kind, deadline, cancellation).await?;
    let length = usize::try_from(header.body_len).map_err(|_| FrameError::BodyTooLarge)?;
    let mut body = allocate_body(length)?;
    read_exact_bounded(
        stream,
        &mut body,
        FrameIoOperation::ReadBody,
        deadline,
        cancellation,
    )
    .await?;
    read_clean_eof(stream, deadline, cancellation).await?;
    check_operation_live(deadline, cancellation)?;
    Ok(FrameBody(body))
}

async fn read_sensitive_frame<S>(
    stream: &mut S,
    protocol: FrameProtocol,
    expected_kind: FrameKind,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<SensitiveFrameBody, FrameError>
where
    S: AsyncRead + Unpin,
{
    let header = read_header(stream, protocol, expected_kind, deadline, cancellation).await?;
    let length = usize::try_from(header.body_len).map_err(|_| FrameError::BodyTooLarge)?;
    let mut body = Zeroizing::new(allocate_body(length)?);
    read_exact_bounded(
        stream,
        body.as_mut_slice(),
        FrameIoOperation::ReadBody,
        deadline,
        cancellation,
    )
    .await?;
    read_clean_eof(stream, deadline, cancellation).await?;
    check_operation_live(deadline, cancellation)?;
    Ok(SensitiveFrameBody(body))
}

async fn read_header<S>(
    stream: &mut S,
    protocol: FrameProtocol,
    expected_kind: FrameKind,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<FrameHeader, FrameError>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0_u8; FRAME_HEADER_LEN];
    read_exact_bounded(
        stream,
        &mut header,
        FrameIoOperation::ReadHeader,
        deadline,
        cancellation,
    )
    .await?;
    protocol.decode_header(expected_kind, header)
}

fn allocate_body(length: usize) -> Result<Vec<u8>, FrameError> {
    let mut body = Vec::new();
    body.try_reserve_exact(length)
        .map_err(|_| FrameError::AllocationFailed)?;
    body.resize(length, 0);
    Ok(body)
}

async fn read_exact_bounded<S>(
    stream: &mut S,
    mut destination: &mut [u8],
    operation: FrameIoOperation,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<(), FrameError>
where
    S: AsyncRead + Unpin,
{
    while !destination.is_empty() {
        let read = race_io(stream.read(destination), deadline, cancellation, operation).await?;
        if read == 0 {
            return Err(FrameError::EarlyEof);
        }
        destination = &mut destination[read..];
    }
    Ok(())
}

async fn read_clean_eof<S>(
    stream: &mut S,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<(), FrameError>
where
    S: AsyncRead + Unpin,
{
    let mut trailing = [0_u8; 1];
    let read = race_io(
        stream.read(&mut trailing),
        deadline,
        cancellation,
        FrameIoOperation::ReadEof,
    )
    .await?;
    if read == 0 {
        Ok(())
    } else {
        Err(FrameError::TrailingData)
    }
}

async fn write_all_bounded<S>(
    stream: &mut S,
    mut source: &[u8],
    operation: FrameIoOperation,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
    attempted: &mut bool,
) -> Result<(), FrameError>
where
    S: AsyncWrite + Unpin,
{
    while !source.is_empty() {
        check_operation_live(deadline, cancellation)?;
        *attempted = true;
        let written = race_io(stream.write(source), deadline, cancellation, operation).await?;
        if written == 0 {
            return Err(FrameError::WriteZero(operation));
        }
        source = &source[written..];
    }
    Ok(())
}

async fn shutdown_write<S>(
    stream: &mut S,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<(), FrameError>
where
    S: AsyncWrite + Unpin,
{
    race_io(
        stream.shutdown(),
        deadline,
        cancellation,
        FrameIoOperation::ShutdownWrite,
    )
    .await
}

fn ensure_live(deadline: Instant, cancellation: &dyn AccessCancellation) -> Result<(), FrameError> {
    if cancellation.is_cancelled() {
        Err(FrameError::Cancelled)
    } else if Instant::now() >= deadline {
        Err(FrameError::DeadlineExceeded)
    } else {
        Ok(())
    }
}

async fn race_io<T>(
    operation: impl Future<Output = io::Result<T>>,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
    io_operation: FrameIoOperation,
) -> Result<T, FrameError> {
    check_operation_live(deadline, cancellation)?;
    let cancelled = cancellation.cancelled();
    let elapsed = tokio::time::sleep_until(TokioInstant::from_std(deadline));
    tokio::pin!(cancelled);
    tokio::pin!(elapsed);
    tokio::pin!(operation);

    tokio::select! {
        biased;
        () = &mut cancelled => Err(FrameError::Cancelled),
        () = &mut elapsed => Err(FrameError::DeadlineExceeded),
        result = &mut operation => result.map_err(|_| FrameError::Io(io_operation)),
    }
}

#[cfg(test)]
mod tests;
