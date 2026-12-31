//! Channel-neutral framing v2 for persistent, multiplexed receiver sessions.
//!
//! Callers own transports, connection admission, task scheduling, deadlines,
//! and semantic metadata parsing. This crate only defines and moves bounded
//! frames over caller-provided asynchronous byte streams and tracks the
//! bounded correlation lifecycle of the two request/reply pairs.
//!
//! # Wire shape
//!
//! Every frame starts with a fixed 24-byte header:
//!
//! ```text
//! offset  size  field
//! 0       4     magic `ARPS`
//! 4       1     framing version, exactly [`FRAMING_VERSION`]
//! 5       1     frame kind ([`FrameKind`])
//! 6       1     lane ([`Lane`])
//! 7       1     flags, reserved and must be zero
//! 8       8     big-endian correlation, zero means "none"
//! 16      4     big-endian metadata byte length
//! 20      4     big-endian concatenated attachment byte length
//! ```
//!
//! The metadata region immediately follows the header and the attachment
//! region immediately follows the metadata region; the two declared lengths
//! must consume the body exactly.
//!
//! # Frame-kind matrix
//!
//! | Kind | Value | Correlation | Metadata | Attachments | Reply |
//! | --- | --- | --- | --- | --- | --- |
//! | `hello` | 1 | none | required | forbidden | `hello_ack` |
//! | `hello_ack` | 2 | none | required | forbidden | none |
//! | `invoke` | 3 | new nonzero | required | allowed | `result` or `cancel` |
//! | `result` | 4 | pending invoke | required | allowed | none |
//! | `cancel` | 5 | pending invoke | required | forbidden | none |
//! | `shutdown` | 6 | none | required | forbidden | `shutdown_ack` |
//! | `ping` | 7 | none | forbidden | forbidden | `pong` |
//! | `pong` | 8 | none | forbidden | forbidden | none |
//! | `finalize` | 9 | new nonzero | required | forbidden | `finalize_ack` |
//! | `finalize_ack` | 10 | pending finalize | required | forbidden | none |
//! | `shutdown_ack` | 11 | none | required | forbidden | none |
//! | `protocol_error` | 12 | none | required | forbidden | none |
//!
//! Only `invoke/result` and `finalize/finalize_ack` are request/reply pairs;
//! completing either pair retires its correlation. `cancel` refers only to a
//! pending invoke and retires it locally. Metadata of every kind other than
//! `invoke` and `result` is bounded by the session control-frame limit.
//!
//! # Charged allocation
//!
//! The reader decodes and validates the fixed header, then asks the
//! caller-supplied [`FrameAdmission`] for a permit covering one frame and the
//! exact projected body bytes, and only then allocates the body. A denied
//! admission is a typed [`SessionError::AdmissionDenied`] that allocates
//! nothing. The permit lives inside the returned [`Frame`] and is released when
//! the frame is dropped.

use std::any::Any;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// Session framing magic.
pub const FRAME_MAGIC: [u8; 4] = *b"ARPS";
/// The only decoded framing version.
///
/// Version 2 is an exact-version cutover: version 1 frames are rejected as
/// [`SessionError::WrongVersion`].
pub const FRAMING_VERSION: u8 = 2;
/// Exact byte length of every session frame header.
pub const FRAME_HEADER_LEN: usize = 24;

/// The immutable purpose of one physical session.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum Lane {
    /// Inline active (authorization/processing) requests and results.
    Authorize = 1,
    /// Best-effort observation deliveries and acknowledgements.
    Observe = 2,
}

impl Lane {
    fn decode(value: u8) -> Result<Self, SessionError> {
        match value {
            1 => Ok(Self::Authorize),
            2 => Ok(Self::Observe),
            _ => Err(SessionError::UnknownLane),
        }
    }
}

/// The semantic role of one frame.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum FrameKind {
    /// Client session introduction.
    Hello = 1,
    /// Server acceptance of a session introduction.
    HelloAck = 2,
    /// One correlated invocation.
    Invoke = 3,
    /// One correlated invocation result or observation acknowledgement.
    Result = 4,
    /// Cancellation of one pending correlated invocation, with a bounded
    /// reason in metadata.
    Cancel = 5,
    /// Session shutdown request with bounded mode/budget metadata.
    Shutdown = 6,
    /// Connection liveness request.
    Ping = 7,
    /// Connection liveness response.
    Pong = 8,
    /// One correlated stateful-operation finalization attempt.
    Finalize = 9,
    /// Acknowledgement of one pending finalization attempt.
    FinalizeAck = 10,
    /// Acknowledgement of a shutdown request with bounded counts.
    ShutdownAck = 11,
    /// Sanitized protocol-violation report.
    ProtocolError = 12,
}

impl FrameKind {
    /// Every kind in wire order.
    pub const ALL: [Self; 12] = [
        Self::Hello,
        Self::HelloAck,
        Self::Invoke,
        Self::Result,
        Self::Cancel,
        Self::Shutdown,
        Self::Ping,
        Self::Pong,
        Self::Finalize,
        Self::FinalizeAck,
        Self::ShutdownAck,
        Self::ProtocolError,
    ];

    fn decode(value: u8) -> Result<Self, SessionError> {
        match value {
            1 => Ok(Self::Hello),
            2 => Ok(Self::HelloAck),
            3 => Ok(Self::Invoke),
            4 => Ok(Self::Result),
            5 => Ok(Self::Cancel),
            6 => Ok(Self::Shutdown),
            7 => Ok(Self::Ping),
            8 => Ok(Self::Pong),
            9 => Ok(Self::Finalize),
            10 => Ok(Self::FinalizeAck),
            11 => Ok(Self::ShutdownAck),
            12 => Ok(Self::ProtocolError),
            _ => Err(SessionError::UnknownFrameKind),
        }
    }

    /// Returns whether this kind must carry a nonzero correlation.
    #[must_use]
    pub const fn requires_correlation(self) -> bool {
        matches!(
            self,
            Self::Invoke | Self::Result | Self::Cancel | Self::Finalize | Self::FinalizeAck
        )
    }

    /// Returns whether this kind must carry nonempty metadata.
    #[must_use]
    pub const fn requires_metadata(self) -> bool {
        !matches!(self, Self::Ping | Self::Pong)
    }

    /// Returns whether this kind may carry attachments.
    #[must_use]
    pub const fn allows_attachments(self) -> bool {
        matches!(self, Self::Invoke | Self::Result)
    }

    /// Returns whether this kind is a control frame whose metadata is bounded
    /// by the session control-frame limit rather than the invocation
    /// metadata limit.
    #[must_use]
    pub const fn is_control(self) -> bool {
        !self.allows_attachments()
    }
}

/// A session-local, nonzero correlation identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CorrelationId(u64);

impl CorrelationId {
    /// Creates a nonzero correlation identifier.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::InvalidCorrelation`] for zero.
    pub const fn new(value: u64) -> Result<Self, SessionError> {
        if value == 0 {
            Err(SessionError::InvalidCorrelation)
        } else {
            Ok(Self(value))
        }
    }

    /// Returns the wire value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Validated per-frame byte ceilings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionLimits {
    metadata: u32,
    attachments: u32,
    frame_body: u32,
    control_metadata: u32,
}

impl SessionLimits {
    /// Creates byte ceilings.
    ///
    /// `metadata_bytes` and `attachment_bytes` bound `invoke` and `result`
    /// frames and may be zero to prohibit that part. `control_metadata_bytes`
    /// bounds the metadata of every other kind and must be positive because
    /// control frames require metadata. `frame_body_bytes` is the aggregate
    /// metadata plus attachment ceiling of any frame and must be positive.
    ///
    /// # Errors
    ///
    /// Rejects a zero aggregate or control limit, or an individual ceiling
    /// larger than the aggregate.
    pub const fn new(
        metadata_bytes: u32,
        attachment_bytes: u32,
        frame_body_bytes: u32,
        control_metadata_bytes: u32,
    ) -> Result<Self, SessionError> {
        if frame_body_bytes == 0
            || control_metadata_bytes == 0
            || metadata_bytes > frame_body_bytes
            || attachment_bytes > frame_body_bytes
            || control_metadata_bytes > frame_body_bytes
        {
            return Err(SessionError::InvalidLimits);
        }
        Ok(Self {
            metadata: metadata_bytes,
            attachments: attachment_bytes,
            frame_body: frame_body_bytes,
            control_metadata: control_metadata_bytes,
        })
    }

    /// Returns the invocation metadata ceiling.
    #[must_use]
    pub const fn metadata_bytes(self) -> u32 {
        self.metadata
    }

    /// Returns the concatenated attachment-byte ceiling.
    #[must_use]
    pub const fn attachment_bytes(self) -> u32 {
        self.attachments
    }

    /// Returns the aggregate metadata plus attachment ceiling.
    #[must_use]
    pub const fn frame_body_bytes(self) -> u32 {
        self.frame_body
    }

    /// Returns the control-frame metadata ceiling.
    #[must_use]
    pub const fn control_metadata_bytes(self) -> u32 {
        self.control_metadata
    }

    fn validate(
        self,
        kind: FrameKind,
        metadata: u32,
        attachments: u32,
    ) -> Result<(), SessionError> {
        if kind.is_control() {
            if metadata > self.control_metadata {
                return Err(SessionError::ControlFrameTooLarge);
            }
        } else if metadata > self.metadata {
            return Err(SessionError::MetadataTooLarge);
        }
        if attachments > self.attachments {
            return Err(SessionError::AttachmentsTooLarge);
        }
        let body = metadata
            .checked_add(attachments)
            .ok_or(SessionError::LengthOverflow)?;
        if body > self.frame_body {
            return Err(SessionError::FrameTooLarge);
        }
        Ok(())
    }
}

/// A validated fixed frame header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameHeader {
    kind: FrameKind,
    lane: Lane,
    correlation_id: Option<CorrelationId>,
    metadata_len: u32,
    attachment_len: u32,
}

impl FrameHeader {
    /// Builds a header after checking correlation, body shape, and lengths.
    ///
    /// # Errors
    ///
    /// Rejects illegal correlation use, an illegal body shape for the kind,
    /// unrepresentable lengths, and lengths outside `limits`.
    pub fn new(
        kind: FrameKind,
        lane: Lane,
        correlation_id: Option<CorrelationId>,
        metadata_len: usize,
        attachment_len: usize,
        limits: SessionLimits,
    ) -> Result<Self, SessionError> {
        validate_correlation(kind, correlation_id)?;
        let metadata_len =
            u32::try_from(metadata_len).map_err(|_| SessionError::MetadataTooLarge)?;
        let attachment_len =
            u32::try_from(attachment_len).map_err(|_| SessionError::AttachmentsTooLarge)?;
        validate_body_shape(kind, metadata_len, attachment_len)?;
        limits.validate(kind, metadata_len, attachment_len)?;
        Ok(Self {
            kind,
            lane,
            correlation_id,
            metadata_len,
            attachment_len,
        })
    }

    /// Returns the frame kind.
    #[must_use]
    pub const fn kind(self) -> FrameKind {
        self.kind
    }

    /// Returns the frame lane.
    #[must_use]
    pub const fn lane(self) -> Lane {
        self.lane
    }

    /// Returns the correlation identifier, if this kind uses one.
    #[must_use]
    pub const fn correlation_id(self) -> Option<CorrelationId> {
        self.correlation_id
    }

    /// Returns the metadata byte length.
    #[must_use]
    pub const fn metadata_len(self) -> u32 {
        self.metadata_len
    }

    /// Returns the concatenated attachment byte length.
    #[must_use]
    pub const fn attachment_len(self) -> u32 {
        self.attachment_len
    }

    /// Returns the checked body length, the exact projected metadata plus
    /// attachment bytes an admission permit must cover.
    #[must_use]
    pub const fn body_len(self) -> u32 {
        self.metadata_len + self.attachment_len
    }

    /// Encodes the exact framing v2 header.
    #[must_use]
    pub fn encode(self) -> [u8; FRAME_HEADER_LEN] {
        let mut bytes = [0_u8; FRAME_HEADER_LEN];
        bytes[..4].copy_from_slice(&FRAME_MAGIC);
        bytes[4] = FRAMING_VERSION;
        bytes[5] = self.kind as u8;
        bytes[6] = self.lane as u8;
        bytes[7] = 0;
        bytes[8..16].copy_from_slice(
            &self
                .correlation_id
                .map_or(0, CorrelationId::get)
                .to_be_bytes(),
        );
        bytes[16..20].copy_from_slice(&self.metadata_len.to_be_bytes());
        bytes[20..24].copy_from_slice(&self.attachment_len.to_be_bytes());
        bytes
    }

    /// Strictly decodes and bounds one exact framing v2 header before body
    /// allocation.
    ///
    /// # Errors
    ///
    /// Rejects unknown or reserved fields, a cross-lane frame, illegal
    /// correlation use, an illegal body shape, and any unsafe declared length.
    pub fn decode(
        bytes: [u8; FRAME_HEADER_LEN],
        expected_lane: Lane,
        limits: SessionLimits,
    ) -> Result<Self, SessionError> {
        let header = Self::decode_unbound(bytes, limits)?;
        if header.lane != expected_lane {
            return Err(SessionError::WrongLane);
        }
        Ok(header)
    }

    fn decode_unbound(
        bytes: [u8; FRAME_HEADER_LEN],
        limits: SessionLimits,
    ) -> Result<Self, SessionError> {
        if bytes[..4] != FRAME_MAGIC {
            return Err(SessionError::WrongMagic);
        }
        if bytes[4] != FRAMING_VERSION {
            return Err(SessionError::WrongVersion);
        }
        let kind = FrameKind::decode(bytes[5])?;
        let lane = Lane::decode(bytes[6])?;
        if bytes[7] != 0 {
            return Err(SessionError::UnsupportedFlags);
        }
        let raw_id = u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let correlation_id = if raw_id == 0 {
            None
        } else {
            Some(CorrelationId(raw_id))
        };
        validate_correlation(kind, correlation_id)?;
        let metadata_len = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let attachment_len = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        validate_body_shape(kind, metadata_len, attachment_len)?;
        limits.validate(kind, metadata_len, attachment_len)?;
        Ok(Self {
            kind,
            lane,
            correlation_id,
            metadata_len,
            attachment_len,
        })
    }
}

fn validate_correlation(
    kind: FrameKind,
    correlation_id: Option<CorrelationId>,
) -> Result<(), SessionError> {
    if kind.requires_correlation() == correlation_id.is_some() {
        Ok(())
    } else {
        Err(SessionError::InvalidCorrelation)
    }
}

fn validate_body_shape(
    kind: FrameKind,
    metadata_len: u32,
    attachment_len: u32,
) -> Result<(), SessionError> {
    let metadata_valid = if kind.requires_metadata() {
        metadata_len > 0
    } else {
        metadata_len == 0
    };
    let attachments_valid = kind.allows_attachments() || attachment_len == 0;
    if metadata_valid && attachments_valid {
        Ok(())
    } else {
        Err(SessionError::InvalidBodyShape)
    }
}

/// Typed reason a caller-supplied admission refused a decoded header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionDenied {
    /// No in-flight frame count permit is available for this kind.
    CountExhausted,
    /// The exact projected body bytes do not fit the caller's byte pool.
    BytesExhausted,
    /// The caller refuses this frame for a non-capacity reason such as a
    /// closing session.
    Refused,
}

/// Header-first charged allocation hook consulted before any body allocation.
///
/// Implementations reserve one count permit and exactly
/// [`FrameHeader::body_len`] bytes, routing control frames, invocations, and
/// finalizations to whichever separately budgeted pools they own. The returned
/// permit is moved into the decoded [`Frame`] and dropped with it, so every
/// exit releases what was charged.
pub trait FrameAdmission {
    /// Guard released when the admitted frame is dropped.
    type Permit: Send + Sync + 'static;

    /// Charges one decoded header.
    ///
    /// # Errors
    ///
    /// Returns a typed denial; the reader then fails without allocating.
    fn admit(&mut self, header: FrameHeader) -> Result<Self::Permit, AdmissionDenied>;
}

/// Admission for callers that bound frame bodies elsewhere.
///
/// Every decoded header is admitted; bodies remain bounded only by the session
/// limits.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UnchargedAdmission;

impl FrameAdmission for UnchargedAdmission {
    type Permit = ();

    fn admit(&mut self, _: FrameHeader) -> Result<(), AdmissionDenied> {
        Ok(())
    }
}

/// One complete frame body in zeroizing, non-cloneable storage together with
/// the admission permit charged for it.
pub struct Frame {
    header: FrameHeader,
    body: Zeroizing<Vec<u8>>,
    permit: Option<Box<dyn Any + Send + Sync>>,
}

impl Debug for Frame {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Frame")
            .field("header", &self.header)
            .field("charged", &self.permit.is_some())
            .finish_non_exhaustive()
    }
}

impl Frame {
    /// Creates a bounded uncharged frame and moves both parts into one
    /// zeroizing buffer.
    ///
    /// # Errors
    ///
    /// Returns a validation or allocation failure without writing anything.
    pub fn new(
        kind: FrameKind,
        lane: Lane,
        correlation_id: Option<CorrelationId>,
        metadata: Vec<u8>,
        attachments: Vec<u8>,
        limits: SessionLimits,
    ) -> Result<Self, SessionError> {
        let metadata = Zeroizing::new(metadata);
        let attachments = Zeroizing::new(attachments);
        let header = FrameHeader::new(
            kind,
            lane,
            correlation_id,
            metadata.len(),
            attachments.len(),
            limits,
        )?;
        let capacity = metadata
            .len()
            .checked_add(attachments.len())
            .ok_or(SessionError::LengthOverflow)?;
        let mut body = Vec::new();
        body.try_reserve_exact(capacity)
            .map_err(|_| SessionError::AllocationFailed)?;
        body.extend_from_slice(&metadata);
        body.extend_from_slice(&attachments);
        Ok(Self {
            header,
            body: Zeroizing::new(body),
            permit: None,
        })
    }

    /// Returns the public fixed header.
    #[must_use]
    pub const fn header(&self) -> FrameHeader {
        self.header
    }

    /// Returns whether an admission permit is held for this frame.
    #[must_use]
    pub const fn is_charged(&self) -> bool {
        self.permit.is_some()
    }

    /// Exposes metadata only for the duration of `operation`.
    pub fn expose_metadata<T>(&self, operation: impl FnOnce(&[u8]) -> T) -> T {
        let end = self.header.metadata_len as usize;
        operation(&self.body[..end])
    }

    /// Exposes the concatenated attachment region only for `operation`.
    pub fn expose_attachments<T>(&self, operation: impl FnOnce(&[u8]) -> T) -> T {
        let start = self.header.metadata_len as usize;
        operation(&self.body[start..])
    }

    /// Consumes the frame and returns its attachment region without a second
    /// allocation of the attachment bytes.
    ///
    /// The metadata prefix is removed in place and the zeroizing body buffer
    /// is handed over; the admission permit is released with the frame.
    #[must_use]
    pub fn into_attachments(self) -> Zeroizing<Vec<u8>> {
        let Frame {
            header, mut body, ..
        } = self;
        let start = header.metadata_len as usize;
        body.drain(..start);
        body
    }
}

/// Reads the next frame from a persistent stream.
///
/// A clean EOF before any header byte returns `Ok(None)`. EOF after any frame
/// byte is an error. The complete declared body is validated and charged to
/// `admission` before allocation.
///
/// # Errors
///
/// Returns a sanitized framing, admission, allocation, or stream-I/O failure.
pub async fn read_frame<R, A>(
    reader: &mut R,
    expected_lane: Lane,
    limits: SessionLimits,
    admission: &mut A,
) -> Result<Option<Frame>, SessionError>
where
    R: AsyncRead + Unpin,
    A: FrameAdmission,
{
    let mut bytes = [0_u8; FRAME_HEADER_LEN];
    if !read_header(reader, &mut bytes).await? {
        return Ok(None);
    }
    let header = FrameHeader::decode(bytes, expected_lane, limits)?;
    read_body(reader, header, admission).await.map(Some)
}

/// Reads the first client hello before a session lane has been negotiated.
///
/// The lane is discovered from the checked fixed header. Any other first frame
/// kind is rejected, so later session reads can use [`read_frame`] with the
/// immutable negotiated lane.
///
/// # Errors
///
/// Returns a sanitized framing, admission, allocation, or stream-I/O failure,
/// including [`SessionError::ExpectedHello`] when the first frame is not a
/// hello.
pub async fn read_hello_frame<R, A>(
    reader: &mut R,
    limits: SessionLimits,
    admission: &mut A,
) -> Result<Option<Frame>, SessionError>
where
    R: AsyncRead + Unpin,
    A: FrameAdmission,
{
    let mut bytes = [0_u8; FRAME_HEADER_LEN];
    if !read_header(reader, &mut bytes).await? {
        return Ok(None);
    }
    let header = FrameHeader::decode_unbound(bytes, limits)?;
    if header.kind != FrameKind::Hello {
        return Err(SessionError::ExpectedHello);
    }
    read_body(reader, header, admission).await.map(Some)
}

async fn read_header<R>(
    reader: &mut R,
    bytes: &mut [u8; FRAME_HEADER_LEN],
) -> Result<bool, SessionError>
where
    R: AsyncRead + Unpin,
{
    let first = reader
        .read(&mut bytes[..1])
        .await
        .map_err(|_| SessionError::Io(SessionIoOperation::ReadHeader))?;
    if first == 0 {
        return Ok(false);
    }
    read_exact(reader, &mut bytes[1..], SessionIoOperation::ReadHeader).await?;
    Ok(true)
}

async fn read_body<R, A>(
    reader: &mut R,
    header: FrameHeader,
    admission: &mut A,
) -> Result<Frame, SessionError>
where
    R: AsyncRead + Unpin,
    A: FrameAdmission,
{
    let permit = admission
        .admit(header)
        .map_err(SessionError::AdmissionDenied)?;
    let permit: Box<dyn Any + Send + Sync> = Box::new(permit);
    let body_len = usize::try_from(header.body_len()).map_err(|_| SessionError::LengthOverflow)?;
    let mut body = Zeroizing::new(allocate(body_len)?);
    read_exact(reader, body.as_mut_slice(), SessionIoOperation::ReadBody).await?;
    Ok(Frame {
        header,
        body,
        permit: Some(permit),
    })
}

/// Writes one complete frame and flushes it without closing the session.
///
/// # Errors
///
/// Revalidates the frame under `limits` before the first write and returns a
/// sanitized stream failure if output cannot complete.
pub async fn write_frame<W>(
    writer: &mut W,
    frame: &Frame,
    limits: SessionLimits,
) -> Result<(), SessionError>
where
    W: AsyncWrite + Unpin,
{
    FrameHeader::new(
        frame.header.kind,
        frame.header.lane,
        frame.header.correlation_id,
        frame.header.metadata_len as usize,
        frame.header.attachment_len as usize,
        limits,
    )?;
    write_all(
        writer,
        &frame.header.encode(),
        SessionIoOperation::WriteHeader,
    )
    .await?;
    write_all(writer, &frame.body, SessionIoOperation::WriteBody).await?;
    writer
        .flush()
        .await
        .map_err(|_| SessionError::Io(SessionIoOperation::Flush))
}

fn allocate(length: usize) -> Result<Vec<u8>, SessionError> {
    let mut body = Vec::new();
    body.try_reserve_exact(length)
        .map_err(|_| SessionError::AllocationFailed)?;
    body.resize(length, 0);
    Ok(body)
}

async fn read_exact<R>(
    reader: &mut R,
    mut output: &mut [u8],
    operation: SessionIoOperation,
) -> Result<(), SessionError>
where
    R: AsyncRead + Unpin,
{
    while !output.is_empty() {
        let read = reader
            .read(output)
            .await
            .map_err(|_| SessionError::Io(operation))?;
        if read == 0 {
            return Err(SessionError::EarlyEof(operation));
        }
        output = &mut output[read..];
    }
    Ok(())
}

async fn write_all<W>(
    writer: &mut W,
    mut input: &[u8],
    operation: SessionIoOperation,
) -> Result<(), SessionError>
where
    W: AsyncWrite + Unpin,
{
    while !input.is_empty() {
        let written = writer
            .write(input)
            .await
            .map_err(|_| SessionError::Io(operation))?;
        if written == 0 {
            return Err(SessionError::WriteZero(operation));
        }
        input = &input[written..];
    }
    Ok(())
}

/// Fixed I/O stage for sanitized session errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionIoOperation {
    /// Reading a header.
    ReadHeader,
    /// Reading a frame body.
    ReadBody,
    /// Writing a header.
    WriteHeader,
    /// Writing a frame body.
    WriteBody,
    /// Flushing a complete frame.
    Flush,
}

/// Secret-free session framing failure category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionError {
    /// Configured limits are internally inconsistent.
    InvalidLimits,
    /// The fixed magic does not match.
    WrongMagic,
    /// The fixed framing version is not [`FRAMING_VERSION`].
    WrongVersion,
    /// The frame-kind tag is unknown.
    UnknownFrameKind,
    /// The lane tag is unknown.
    UnknownLane,
    /// The frame belongs to another physical lane.
    WrongLane,
    /// The first frame on an unbound session was not a client hello.
    ExpectedHello,
    /// Nonzero reserved flags were supplied.
    UnsupportedFlags,
    /// Correlation presence is illegal for the frame kind.
    InvalidCorrelation,
    /// The frame kind requires or prohibits metadata or attachments that its
    /// declared lengths contradict.
    InvalidBodyShape,
    /// Invocation metadata exceeds its ceiling.
    MetadataTooLarge,
    /// Control-frame metadata exceeds the control-frame ceiling.
    ControlFrameTooLarge,
    /// Concatenated attachments exceed their ceiling.
    AttachmentsTooLarge,
    /// Aggregate body bytes exceed their ceiling.
    FrameTooLarge,
    /// Length arithmetic overflowed.
    LengthOverflow,
    /// The caller-supplied admission refused the decoded header before any
    /// body allocation.
    AdmissionDenied(AdmissionDenied),
    /// Bounded allocation failed.
    AllocationFailed,
    /// EOF occurred after a frame had begun.
    EarlyEof(SessionIoOperation),
    /// Stream I/O failed.
    Io(SessionIoOperation),
    /// A write made no progress.
    WriteZero(SessionIoOperation),
}

impl Display for SessionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid session frame limits",
            Self::WrongMagic => "session frame magic mismatch",
            Self::WrongVersion => "session framing version mismatch",
            Self::UnknownFrameKind => "unknown session frame kind",
            Self::UnknownLane => "unknown session lane",
            Self::WrongLane => "session frame lane mismatch",
            Self::ExpectedHello => "session must begin with a hello frame",
            Self::UnsupportedFlags => "unsupported session frame flags",
            Self::InvalidCorrelation => "invalid session correlation identifier",
            Self::InvalidBodyShape => "invalid body shape for session frame kind",
            Self::MetadataTooLarge => "session frame metadata exceeds its limit",
            Self::ControlFrameTooLarge => "session control frame exceeds its limit",
            Self::AttachmentsTooLarge => "session frame attachments exceed their limit",
            Self::FrameTooLarge => "session frame body exceeds its limit",
            Self::LengthOverflow => "session frame length arithmetic overflow",
            Self::AdmissionDenied(AdmissionDenied::CountExhausted) => {
                "session frame admission denied: count exhausted"
            }
            Self::AdmissionDenied(AdmissionDenied::BytesExhausted) => {
                "session frame admission denied: bytes exhausted"
            }
            Self::AdmissionDenied(AdmissionDenied::Refused) => "session frame admission refused",
            Self::AllocationFailed => "session frame allocation failed",
            Self::EarlyEof(_) => "session frame ended before its declared boundary",
            Self::Io(_) => "session stream I/O failed",
            Self::WriteZero(_) => "session stream write made no progress",
        })
    }
}

impl Error for SessionError {}

/// Final disposition retained for bounded stale-reply classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetiredCorrelation {
    /// A reply was already accepted.
    Completed,
    /// The invocation was cancelled or expired.
    Cancelled,
    /// The session disconnected before a reply arrived.
    Disconnected,
}

/// Which request/reply pair a correlation belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CorrelationFamily {
    /// `invoke`/`result`, cancellable.
    Invoke,
    /// `finalize`/`finalize_ack`, never cancelled.
    Finalize,
}

/// How a reply frame for a known correlation was handled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplyDisposition {
    /// The pending request was retired by this reply.
    Accepted,
    /// The correlation was already retired; the reply was ignored and counted.
    Ignored(RetiredCorrelation),
}

/// Fatal correlation-registry failure.
///
/// Every variant other than the capacity and allocation failures is a
/// protocol violation that closes the session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CorrelationError {
    /// The configured in-flight or retirement bound is zero.
    InvalidLimit,
    /// No additional invocation can be admitted.
    AtCapacity,
    /// No additional finalization attempt can be admitted.
    FinalizeAtCapacity,
    /// The monotonically increasing identifier space was exhausted.
    Exhausted,
    /// Memory for the configured bounded lifecycle could not be reserved.
    AllocationFailed,
    /// The identifier was never issued by, or admitted into, this registry.
    Unknown,
    /// The identifier is still pending in either family.
    LiveReuse,
    /// The identifier is in the bounded retirement history.
    RetiredReuse(RetiredCorrelation),
    /// The reply kind does not match the family of the pending or retired
    /// correlation it names.
    WrongFamily,
}

#[derive(Clone, Copy)]
struct Retired {
    family: CorrelationFamily,
    disposition: RetiredCorrelation,
}

/// Bounded session-local lifecycle for issued or peer-admitted correlations of
/// both request/reply families.
///
/// Invocations and finalizations share one identifier space but are budgeted
/// separately: a finalization never waits behind invoke admission and never
/// consumes an invoke slot. Locally issued identifiers are never reused and
/// increase monotonically. Peer identifiers are admitted against a high-water
/// mark and may arrive out of order only within the invoke-plus-finalize
/// admission window. An identifier below that window is not assumed to have
/// been issued: without an exact pending or retired record it is unknown and
/// therefore fatal. A reply for a correlation in the bounded exact retirement
/// history is ignored and counted; reuse of a live or exactly retired
/// identifier, a reply or cancel of the wrong family, or an unknown identifier
/// is fatal.
pub struct CorrelationRegistry {
    max_in_flight: usize,
    max_finalize_in_flight: usize,
    retired_limit: usize,
    next: u64,
    peer_high_water: u64,
    peer_holes: BTreeSet<u64>,
    pending_invokes: HashSet<CorrelationId>,
    pending_finalizes: HashSet<CorrelationId>,
    retired: HashMap<CorrelationId, Retired>,
    retired_order: VecDeque<CorrelationId>,
    ignored_results: u64,
    ignored_finalize_acks: u64,
}

impl CorrelationRegistry {
    /// Creates a registry with explicit invoke, finalize, and
    /// detailed-retirement bounds.
    ///
    /// `finalize_in_flight` may be zero on a session that never finalizes.
    ///
    /// # Errors
    ///
    /// Rejects a zero invoke or retirement bound, or when bounded storage
    /// cannot be reserved.
    pub fn new(
        max_in_flight: usize,
        finalize_in_flight: usize,
        retired_limit: usize,
    ) -> Result<Self, CorrelationError> {
        if max_in_flight == 0 || retired_limit == 0 {
            return Err(CorrelationError::InvalidLimit);
        }
        let mut pending_invokes = HashSet::new();
        pending_invokes
            .try_reserve(max_in_flight)
            .map_err(|_| CorrelationError::AllocationFailed)?;
        let mut pending_finalizes = HashSet::new();
        pending_finalizes
            .try_reserve(finalize_in_flight)
            .map_err(|_| CorrelationError::AllocationFailed)?;
        let mut retired = HashMap::new();
        retired
            .try_reserve(retired_limit)
            .map_err(|_| CorrelationError::AllocationFailed)?;
        let mut retired_order = VecDeque::new();
        retired_order
            .try_reserve_exact(retired_limit)
            .map_err(|_| CorrelationError::AllocationFailed)?;
        Ok(Self {
            max_in_flight,
            max_finalize_in_flight: finalize_in_flight,
            retired_limit,
            next: 1,
            peer_high_water: 0,
            peer_holes: BTreeSet::new(),
            pending_invokes,
            pending_finalizes,
            retired,
            retired_order,
            ignored_results: 0,
            ignored_finalize_acks: 0,
        })
    }

    /// Admits one caller-supplied peer invocation identifier.
    ///
    /// The identifier may arrive out of order only within the bounded
    /// out-of-order window described on the registry; an identifier at or
    /// below the peer high-water mark outside that window is unknown.
    ///
    /// # Errors
    ///
    /// Rejects invoke-capacity exhaustion, reuse of a live or exactly retired
    /// identifier, and identifiers outside the peer admission window.
    pub fn admit(&mut self, id: CorrelationId) -> Result<(), CorrelationError> {
        self.check_fresh(id)?;
        if self.pending_invokes.len() == self.max_in_flight {
            return Err(CorrelationError::AtCapacity);
        }
        self.pending_invokes
            .try_reserve(1)
            .map_err(|_| CorrelationError::AllocationFailed)?;
        self.note_peer_admitted(id);
        self.pending_invokes.insert(id);
        Ok(())
    }

    /// Admits one caller-supplied peer finalization identifier from the
    /// separate finalize budget under the same ordering rule as [`admit`].
    ///
    /// [`admit`]: Self::admit
    ///
    /// # Errors
    ///
    /// Rejects finalize-capacity exhaustion, reuse of a live or exactly
    /// retired identifier, and identifiers outside the peer admission window.
    pub fn admit_finalize(&mut self, id: CorrelationId) -> Result<(), CorrelationError> {
        self.check_fresh(id)?;
        if self.pending_finalizes.len() == self.max_finalize_in_flight {
            return Err(CorrelationError::FinalizeAtCapacity);
        }
        self.pending_finalizes
            .try_reserve(1)
            .map_err(|_| CorrelationError::AllocationFailed)?;
        self.note_peer_admitted(id);
        self.pending_finalizes.insert(id);
        Ok(())
    }

    /// Issues and admits one new invocation identifier.
    ///
    /// # Errors
    ///
    /// Returns invoke-capacity or identifier-exhaustion failures.
    pub fn begin(&mut self) -> Result<CorrelationId, CorrelationError> {
        if self.pending_invokes.len() == self.max_in_flight {
            return Err(CorrelationError::AtCapacity);
        }
        let id = self.issue()?;
        self.pending_invokes
            .try_reserve(1)
            .map_err(|_| CorrelationError::AllocationFailed)?;
        self.pending_invokes.insert(id);
        Ok(id)
    }

    /// Issues and admits one new finalization identifier from the separate
    /// finalize budget.
    ///
    /// # Errors
    ///
    /// Returns finalize-capacity or identifier-exhaustion failures.
    pub fn begin_finalize(&mut self) -> Result<CorrelationId, CorrelationError> {
        if self.pending_finalizes.len() == self.max_finalize_in_flight {
            return Err(CorrelationError::FinalizeAtCapacity);
        }
        let id = self.issue()?;
        self.pending_finalizes
            .try_reserve(1)
            .map_err(|_| CorrelationError::AllocationFailed)?;
        self.pending_finalizes.insert(id);
        Ok(id)
    }

    /// Applies one `result` and retires its pending invocation.
    ///
    /// # Errors
    ///
    /// A never-issued or future identifier is [`CorrelationError::Unknown`];
    /// a finalization identifier is [`CorrelationError::WrongFamily`]. A
    /// retired identifier is ignored, counted, and reported as
    /// [`ReplyDisposition::Ignored`].
    pub fn complete(&mut self, id: CorrelationId) -> Result<ReplyDisposition, CorrelationError> {
        if self.pending_invokes.remove(&id) {
            self.retire(id, CorrelationFamily::Invoke, RetiredCorrelation::Completed);
            return Ok(ReplyDisposition::Accepted);
        }
        if self.pending_finalizes.contains(&id) {
            return Err(CorrelationError::WrongFamily);
        }
        let disposition = self.retired_disposition(id, CorrelationFamily::Invoke)?;
        self.ignored_results = self.ignored_results.saturating_add(1);
        Ok(ReplyDisposition::Ignored(disposition))
    }

    /// Applies one `finalize_ack` and retires its pending finalization.
    ///
    /// # Errors
    ///
    /// A never-issued or future identifier is [`CorrelationError::Unknown`];
    /// an invocation identifier is [`CorrelationError::WrongFamily`]. A
    /// retired identifier is ignored, counted, and reported as
    /// [`ReplyDisposition::Ignored`].
    pub fn complete_finalize(
        &mut self,
        id: CorrelationId,
    ) -> Result<ReplyDisposition, CorrelationError> {
        if self.pending_finalizes.remove(&id) {
            self.retire(
                id,
                CorrelationFamily::Finalize,
                RetiredCorrelation::Completed,
            );
            return Ok(ReplyDisposition::Accepted);
        }
        if self.pending_invokes.contains(&id) {
            return Err(CorrelationError::WrongFamily);
        }
        let disposition = self.retired_disposition(id, CorrelationFamily::Finalize)?;
        self.ignored_finalize_acks = self.ignored_finalize_acks.saturating_add(1);
        Ok(ReplyDisposition::Ignored(disposition))
    }

    /// Cancels or expires one pending invocation, retiring it locally.
    ///
    /// Returns `Ok(true)` when the invocation was pending and is now
    /// retired, and `Ok(false)` for a benign late cancel naming an
    /// invocation that a racing reply already retired (the cancel is
    /// ignored).
    ///
    /// # Errors
    ///
    /// A never-issued or future identifier is [`CorrelationError::Unknown`]
    /// and a finalization identifier is [`CorrelationError::WrongFamily`];
    /// both are fatal because `cancel` refers only to a pending invoke.
    pub fn cancel(&mut self, id: CorrelationId) -> Result<bool, CorrelationError> {
        if self.pending_invokes.remove(&id) {
            self.retire(id, CorrelationFamily::Invoke, RetiredCorrelation::Cancelled);
            return Ok(true);
        }
        if self.pending_finalizes.contains(&id) {
            return Err(CorrelationError::WrongFamily);
        }
        self.retired_disposition(id, CorrelationFamily::Invoke)
            .map(|_| false)
    }

    /// Fails every pending identifier of both families on disconnect and
    /// releases in-flight capacity. Returns the number failed.
    pub fn disconnect(&mut self) -> usize {
        let mut count = 0;
        while let Some(id) = self.pending_invokes.iter().next().copied() {
            self.pending_invokes.remove(&id);
            self.retire(
                id,
                CorrelationFamily::Invoke,
                RetiredCorrelation::Disconnected,
            );
            count += 1;
        }
        while let Some(id) = self.pending_finalizes.iter().next().copied() {
            self.pending_finalizes.remove(&id);
            self.retire(
                id,
                CorrelationFamily::Finalize,
                RetiredCorrelation::Disconnected,
            );
            count += 1;
        }
        count
    }

    /// Returns the current pending invocation count.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.pending_invokes.len()
    }

    /// Returns the current pending finalization count.
    #[must_use]
    pub fn finalize_in_flight(&self) -> usize {
        self.pending_finalizes.len()
    }

    /// Returns how many `result` frames for retired correlations were ignored.
    #[must_use]
    pub const fn ignored_results(&self) -> u64 {
        self.ignored_results
    }

    /// Returns how many `finalize_ack` frames for retired correlations were
    /// ignored.
    #[must_use]
    pub const fn ignored_finalize_acks(&self) -> u64 {
        self.ignored_finalize_acks
    }

    fn check_fresh(&self, id: CorrelationId) -> Result<(), CorrelationError> {
        if self.pending_invokes.contains(&id) || self.pending_finalizes.contains(&id) {
            return Err(CorrelationError::LiveReuse);
        }
        if let Some(retired) = self.retired.get(&id) {
            return Err(CorrelationError::RetiredReuse(retired.disposition));
        }
        if self.peer_outside_window(id) {
            return Err(CorrelationError::Unknown);
        }
        Ok(())
    }

    /// The largest number of identifiers a conforming peer can have issued
    /// but not yet written, and therefore the bound on out-of-order holes.
    fn hole_budget(&self) -> u64 {
        u64::try_from(
            self.max_in_flight
                .saturating_add(self.max_finalize_in_flight),
        )
        .unwrap_or(u64::MAX)
    }

    /// Reports whether a peer identifier at or below the high-water mark is
    /// no longer an admissible out-of-order hole.
    fn peer_outside_window(&self, id: CorrelationId) -> bool {
        let id = id.get();
        id <= self.peer_high_water && !self.peer_holes.contains(&id)
    }

    /// Advances the peer high-water mark or fills one out-of-order hole.
    ///
    /// Newly skipped identifiers become holes; the hole set keeps at most the
    /// budget's highest identifiers. Once an unfilled hole leaves that bounded
    /// set, it becomes unknown rather than being guessed to be retired.
    fn note_peer_admitted(&mut self, id: CorrelationId) {
        let id = id.get();
        if id <= self.peer_high_water {
            self.peer_holes.remove(&id);
            return;
        }
        let budget = self.hole_budget();
        let first_hole = (self.peer_high_water + 1).max(id.saturating_sub(budget));
        for hole in first_hole..id {
            if u64::try_from(self.peer_holes.len()).unwrap_or(u64::MAX) >= budget {
                self.peer_holes.pop_first();
            }
            self.peer_holes.insert(hole);
        }
        self.peer_high_water = id;
    }

    fn issue(&mut self) -> Result<CorrelationId, CorrelationError> {
        loop {
            let id = CorrelationId::new(self.next).map_err(|_| CorrelationError::Exhausted)?;
            self.next = self
                .next
                .checked_add(1)
                .ok_or(CorrelationError::Exhausted)?;
            if !self.pending_invokes.contains(&id)
                && !self.pending_finalizes.contains(&id)
                && !self.retired.contains_key(&id)
            {
                return Ok(id);
            }
        }
    }

    fn retired_disposition(
        &self,
        id: CorrelationId,
        family: CorrelationFamily,
    ) -> Result<RetiredCorrelation, CorrelationError> {
        match self.retired.get(&id) {
            Some(retired) if retired.family == family => Ok(retired.disposition),
            Some(_) => Err(CorrelationError::WrongFamily),
            None => Err(CorrelationError::Unknown),
        }
    }

    fn retire(
        &mut self,
        id: CorrelationId,
        family: CorrelationFamily,
        disposition: RetiredCorrelation,
    ) {
        if self.retired_order.len() == self.retired_limit
            && let Some(expired) = self.retired_order.pop_front()
        {
            self.retired.remove(&expired);
        }
        self.retired.insert(
            id,
            Retired {
                family,
                disposition,
            },
        );
        self.retired_order.push_back(id);
    }
}

#[cfg(test)]
mod tests;
