//! Charged admission pools and the header-first charged frame reader.
//!
//! A [`Pool`] owns one count permit budget and one exact byte budget. Frames
//! are charged before their bodies are allocated: the reader decodes the
//! fixed header, immediately requests the permits the header projects, and
//! only then lets the framing crate allocate the body through its
//! [`FrameAdmission`] hook. Admission never waits: a receiver at
//! capacity refuses the invoke at once and keeps draining the stream. The
//! permit is shared between the decoded frame and the dispatched work so it
//! is released exactly when the last holder drops it.

use std::sync::Arc;

use access_rpc_session::{
    AdmissionDenied, FRAME_HEADER_LEN, Frame, FrameAdmission, FrameHeader, FrameKind, Lane,
    SessionError, SessionIoOperation, SessionLimits as FrameLimits, read_frame,
};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

use crate::metrics::{ResourceCharge, ResourceConnection, ResourceScope};

/// One count permit plus one exact byte permit, released on drop.
#[derive(Debug, Default)]
pub struct Charge {
    // Release telemetry before making permits available to another task, so
    // turnover cannot count the same physical capacity twice at high water.
    _metrics: Option<ResourceCharge>,
    _count: Option<OwnedSemaphorePermit>,
    _bytes: Option<OwnedSemaphorePermit>,
}

impl Charge {
    /// A charge that holds nothing.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            _count: None,
            _bytes: None,
            _metrics: None,
        }
    }
}

/// A charge shared between a decoded frame and the work it dispatched.
pub type SharedCharge = Arc<Charge>;

/// A count-plus-bytes admission budget.
#[derive(Clone, Debug)]
pub struct Pool {
    count: Arc<Semaphore>,
    bytes: Option<Arc<Semaphore>>,
    byte_capacity: u64,
    metrics: Option<ResourceScope>,
}

impl Pool {
    /// Creates a pool of `count` permits over `bytes` exact bytes.
    ///
    /// `bytes == 0` creates a count-only pool. Aggregate byte budgets are
    /// capped only by the semaphore's addressable permit ceiling; each
    /// individual charge remains a framing-v2 `u32` body length.
    #[must_use]
    pub fn new(count: usize, bytes: u64) -> Self {
        let count = count.min(Semaphore::MAX_PERMITS);
        let byte_capacity = bytes.min(Semaphore::MAX_PERMITS as u64);
        Self {
            count: Arc::new(Semaphore::new(count)),
            bytes: (bytes > 0).then(|| {
                Arc::new(Semaphore::new(
                    usize::try_from(byte_capacity).unwrap_or(Semaphore::MAX_PERMITS),
                ))
            }),
            byte_capacity,
            metrics: None,
        }
    }

    pub(crate) fn with_metrics(mut self, metrics: ResourceScope) -> Self {
        self.metrics = Some(metrics);
        self
    }

    pub(crate) fn connect_metrics(&self) -> Option<ResourceConnection> {
        self.metrics.as_ref().map(ResourceScope::connect)
    }

    /// Reports whether `bytes` could ever be charged to this pool.
    #[must_use]
    pub fn can_hold(&self, bytes: u32) -> bool {
        self.bytes.is_none() || u64::from(bytes) <= self.byte_capacity
    }

    /// Charges one count permit, then exactly `bytes`, without waiting.
    ///
    /// # Errors
    ///
    /// Returns the typed shortfall; nothing is charged on failure.
    pub fn try_acquire(&self, bytes: u32) -> Result<Charge, AdmissionDenied> {
        if let Some(metrics) = &self.metrics {
            metrics.attempt();
        }
        let result = self.acquire(bytes);
        if let (Err(reason), Some(metrics)) = (&result, &self.metrics) {
            metrics.denied(*reason);
        }
        result
    }

    fn acquire(&self, bytes: u32) -> Result<Charge, AdmissionDenied> {
        let count = Arc::clone(&self.count)
            .try_acquire_owned()
            .map_err(|_| AdmissionDenied::CountExhausted)?;
        let bytes_permit = match &self.bytes {
            Some(pool) => {
                if !self.can_hold(bytes) {
                    return Err(AdmissionDenied::BytesExhausted);
                }
                Some(
                    Arc::clone(pool)
                        .try_acquire_many_owned(bytes)
                        .map_err(|_| AdmissionDenied::BytesExhausted)?,
                )
            }
            None => None,
        };
        Ok(Charge {
            _count: Some(count),
            _bytes: bytes_permit,
            _metrics: self.metrics.as_ref().map(|metrics| {
                metrics.charge(
                    1,
                    if self.bytes.is_some() {
                        u64::from(bytes)
                    } else {
                        0
                    },
                )
            }),
        })
    }

    /// Returns the currently uncharged count permits.
    #[cfg(test)]
    pub fn available_count(&self) -> usize {
        self.count.available_permits()
    }

    /// Returns the currently uncharged bytes.
    #[cfg(test)]
    pub fn available_bytes(&self) -> usize {
        self.bytes
            .as_ref()
            .map_or(usize::MAX, |pool| pool.available_permits())
    }
}

/// Which pools charge which frame kinds on a reader.
#[derive(Clone, Debug)]
pub struct ReadPools {
    /// Pool charged for `invoke` frames; `None` charges nothing.
    pub invoke: Option<Pool>,
    /// Pool charged for `finalize` frames; `None` charges nothing.
    pub finalize: Option<Pool>,
}

impl ReadPools {
    /// Charges the pool the header's kind maps to without waiting.
    fn charge(&self, header: FrameHeader) -> Result<Charge, AdmissionDenied> {
        let pool = match header.kind() {
            FrameKind::Invoke => self.invoke.as_ref(),
            FrameKind::Finalize => self.finalize.as_ref(),
            _ => None,
        };
        match pool {
            Some(pool) => pool.try_acquire(header.body_len()),
            None => Ok(Charge::none()),
        }
    }
}

/// [`FrameAdmission`] that hands out a permit staged for one exact header.
struct StagedAdmission {
    staged: Option<(FrameHeader, SharedCharge)>,
}

impl FrameAdmission for StagedAdmission {
    type Permit = SharedCharge;

    fn admit(&mut self, header: FrameHeader) -> Result<Self::Permit, AdmissionDenied> {
        match self.staged.take() {
            Some((staged, charge)) if staged == header => Ok(charge),
            _ => Err(AdmissionDenied::Refused),
        }
    }
}

/// The outcome of reading one frame with charged admission.
pub enum ReadOutcome {
    /// One complete frame together with its shared charge.
    Frame(Frame, SharedCharge),
    /// An `invoke` that arrived while its pool was at capacity: admission
    /// was refused immediately, its metadata was read uncharged (bounded by
    /// the control-frame limit), and its attachment bytes were drained and
    /// discarded without allocation so the reader keeps draining the stream.
    Refused {
        /// Metadata-only frame retained for semantic validation and reply
        /// correlation.
        frame: Frame,
        /// Original raw attachment-region length from the validated header.
        attachment_len: u32,
        /// Admission shortfall that caused refusal.
        denied: AdmissionDenied,
    },
    /// A clean EOF at a frame boundary.
    Eof,
}

/// Bytes drained at a time when discarding a refused attachment region.
const DISCARD_BLOCK_BYTES: usize = 16 * 1024;

/// Reads the next frame, charging its exact projected body to `pools`
/// before the body is allocated.
///
/// The fixed header is read and validated first; the pool the header's kind
/// maps to is then charged immediately for one count permit plus exactly the
/// projected body bytes; finally the framing crate reads the body through its
/// admission hook, which moves the staged permit into the frame. Admission is
/// never awaited: an `invoke` at capacity is refused at once
/// ([`ReadOutcome::Refused`]) so control frames behind it stay live, and a
/// `finalize` at capacity is a fatal admission failure because the caller's
/// dedicated finalize budget can never legitimately exceed the receiver's.
///
/// # Errors
///
/// Returns a sanitized framing, admission, allocation, or stream failure.
pub async fn read_charged_frame<R>(
    reader: &mut R,
    lane: Lane,
    limits: FrameLimits,
    pools: &ReadPools,
) -> Result<ReadOutcome, SessionError>
where
    R: AsyncRead + Unpin,
{
    let mut bytes = [0_u8; FRAME_HEADER_LEN];
    let first = reader
        .read(&mut bytes[..1])
        .await
        .map_err(|_| SessionError::Io(SessionIoOperation::ReadHeader))?;
    if first == 0 {
        return Ok(ReadOutcome::Eof);
    }
    let mut filled = 1;
    while filled < FRAME_HEADER_LEN {
        let read = reader
            .read(&mut bytes[filled..])
            .await
            .map_err(|_| SessionError::Io(SessionIoOperation::ReadHeader))?;
        if read == 0 {
            return Err(SessionError::EarlyEof(SessionIoOperation::ReadHeader));
        }
        filled += read;
    }
    let header = FrameHeader::decode(bytes, lane, limits)?;
    let charge = match pools.charge(header) {
        Ok(charge) => Arc::new(charge),
        Err(denied) if header.kind() == FrameKind::Invoke => {
            let attachment_len = header.attachment_len();
            let frame = read_refused_invoke(reader, header, lane, limits).await?;
            return Ok(ReadOutcome::Refused {
                frame,
                attachment_len,
                denied,
            });
        }
        Err(denied) => return Err(SessionError::AdmissionDenied(denied)),
    };
    let mut admission = StagedAdmission {
        staged: Some((header, Arc::clone(&charge))),
    };
    let mut chained = (&bytes[..]).chain(&mut *reader);
    match read_frame(&mut chained, lane, limits, &mut admission).await? {
        Some(frame) => Ok(ReadOutcome::Frame(frame, charge)),
        None => Err(SessionError::EarlyEof(SessionIoOperation::ReadHeader)),
    }
}

/// Reads a refused invoke's metadata uncharged and discards its attachment
/// region without allocating it, returning a metadata-only frame.
async fn read_refused_invoke<R>(
    reader: &mut R,
    header: FrameHeader,
    lane: Lane,
    limits: FrameLimits,
) -> Result<Frame, SessionError>
where
    R: AsyncRead + Unpin,
{
    let metadata_len =
        usize::try_from(header.metadata_len()).map_err(|_| SessionError::MetadataTooLarge)?;
    let mut metadata = Zeroizing::new(Vec::new());
    metadata
        .try_reserve_exact(metadata_len)
        .map_err(|_| SessionError::AdmissionDenied(AdmissionDenied::Refused))?;
    metadata.resize(metadata_len, 0);
    reader
        .read_exact(&mut metadata)
        .await
        .map_err(|_| SessionError::EarlyEof(SessionIoOperation::ReadBody))?;
    let mut remaining =
        usize::try_from(header.attachment_len()).map_err(|_| SessionError::AttachmentsTooLarge)?;
    let mut scratch = Zeroizing::new(Vec::new());
    if remaining > 0 {
        scratch
            .try_reserve_exact(remaining.min(DISCARD_BLOCK_BYTES))
            .map_err(|_| SessionError::AdmissionDenied(AdmissionDenied::Refused))?;
        scratch.resize(remaining.min(DISCARD_BLOCK_BYTES), 0);
    }
    while remaining > 0 {
        let block = remaining.min(DISCARD_BLOCK_BYTES);
        reader
            .read_exact(&mut scratch[..block])
            .await
            .map_err(|_| SessionError::EarlyEof(SessionIoOperation::ReadBody))?;
        remaining -= block;
    }
    Frame::new(
        header.kind(),
        lane,
        header.correlation_id(),
        std::mem::take(&mut *metadata),
        Vec::new(),
        limits,
    )
}
