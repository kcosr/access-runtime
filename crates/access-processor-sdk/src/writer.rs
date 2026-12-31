//! Dedicated bounded frame writer shared by both roles.
//!
//! Every frame a role emits is enqueued without blocking and written by one
//! background task, so the role's driver loop keeps draining the reader and
//! its timers while a peer that has stopped reading its input leaves the
//! stream write-blocked. Each frame write is bounded by a progress timeout;
//! a write that makes no progress within it declares the peer wedged. The
//! queue and the local backlog behind it are bounded by both count and exact
//! aggregate body bytes. A
//! peer that stops reading while it keeps producing frames that require
//! replies (for example a ping flood) fills the queue, then the backlog, and
//! is then declared wedged at the ceiling instead of growing memory for the
//! rest of the progress window.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::metrics::{
    LatencyOutcome, LatencyTimer, ReceiverMetrics, ReceiverPhase, ReceiverPoolKind, ResourceCharge,
    ResourceConnection, ResourceScope,
};
use access_processor_protocol::SessionClass;
use access_rpc_session::{
    Frame, FrameHeader, SessionError, SessionIoOperation, SessionLimits as FrameLimits,
};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout, timeout_at};

/// Why the writer task stopped before its queue was closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WriterFailure {
    /// A frame write failed.
    Io(SessionError),
    /// A frame write made no progress within the progress timeout.
    Stalled,
    /// The bounded local backlog behind the full queue overflowed while the
    /// writer made no progress; the peer is wedged.
    Overflowed,
}

/// Nonblocking handle to the dedicated writer task.
///
/// Dropping the handle aborts the task, which releases the write half of the
/// stream even while a write is blocked.
pub(crate) struct FrameWriter {
    queue: mpsc::Sender<QueuedFrame>,
    backlog: VecDeque<QueuedFrame>,
    backlog_limit: usize,
    queued_bytes: Arc<AtomicU64>,
    queued_bytes_limit: u64,
    failed: watch::Sender<Option<WriterFailure>>,
    task: Option<JoinHandle<()>>,
    metrics: Option<WriterMetrics>,
    _connections: Vec<ResourceConnection>,
}

#[derive(Clone)]
struct WriterMetrics {
    collector: ReceiverMetrics,
    class: SessionClass,
    queue: ResourceScope,
    backlog: ResourceScope,
    bytes: ResourceScope,
}

/// One frame holding its exact place in the aggregate outbound byte budget.
struct QueuedFrame {
    frame: Frame,
    bytes: u64,
    queued_bytes: Arc<AtomicU64>,
    queued: Option<LatencyTimer>,
    count_charge: Option<ResourceCharge>,
    byte_charge: Option<ResourceCharge>,
}

impl Drop for QueuedFrame {
    fn drop(&mut self) {
        // Another enqueue may reuse these exact bytes as soon as fetch_sub
        // returns. Remove their telemetry charge before reopening that budget.
        drop(self.byte_charge.take());
        self.queued_bytes.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

impl Drop for FrameWriter {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl FrameWriter {
    /// Spawns the writer over `writer` with a queue of `capacity` frames, a
    /// local backlog of at most `backlog_limit` further frames, and at most
    /// `queued_bytes_limit` exact frame-body bytes across both.
    ///
    /// Returns the handle and the watch that reports the writer's failure.
    pub(crate) fn spawn<W>(
        mut writer: W,
        limits: FrameLimits,
        capacity: usize,
        backlog_limit: usize,
        queued_bytes_limit: u64,
        progress_timeout: Duration,
        telemetry: Option<(ReceiverMetrics, SessionClass)>,
    ) -> (Self, watch::Receiver<Option<WriterFailure>>)
    where
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let capacity = capacity.max(1);
        let backlog_limit = backlog_limit.max(1);
        let queued_bytes_limit = queued_bytes_limit.max(u64::from(limits.frame_body_bytes()));
        let metrics = telemetry.map(|(collector, class)| WriterMetrics {
            queue: collector.resource(class, ReceiverPoolKind::WriterQueue, capacity as u64, 0),
            backlog: collector.resource(
                class,
                ReceiverPoolKind::WriterBacklog,
                backlog_limit as u64,
                0,
            ),
            bytes: collector.resource(class, ReceiverPoolKind::WriterBytes, 0, queued_bytes_limit),
            collector,
            class,
        });
        let connections = metrics.as_ref().map_or_else(Vec::new, |metrics| {
            vec![
                metrics.queue.connect(),
                metrics.backlog.connect(),
                metrics.bytes.connect(),
            ]
        });
        let task_metrics = metrics.clone();
        let (queue, mut frames) = mpsc::channel::<QueuedFrame>(capacity);
        let (failed, failure) = watch::channel(None);
        let task_failed = failed.clone();
        let task = tokio::spawn(async move {
            while let Some(mut frame) = frames.recv().await {
                drop(frame.count_charge.take());
                let writing = frame.queued.take().and_then(|queued| {
                    queued.finish(LatencyOutcome::Success);
                    task_metrics.as_ref().map(|metrics| {
                        metrics
                            .collector
                            .timer(metrics.class, ReceiverPhase::ReplyWrite)
                    })
                });
                match write_frame_with_progress_timeout(
                    &mut writer,
                    &frame.frame,
                    limits,
                    progress_timeout,
                )
                .await
                {
                    Ok(()) => {
                        if let Some(writing) = writing {
                            writing.finish(LatencyOutcome::Success);
                        }
                    }
                    Err(WriteFailure::Io(error)) => {
                        if let Some(writing) = writing {
                            writing.finish(LatencyOutcome::Failure);
                        }
                        let _ = task_failed.send(Some(WriterFailure::Io(error)));
                        return;
                    }
                    Err(WriteFailure::Stalled) => {
                        if let Some(writing) = writing {
                            writing.finish(LatencyOutcome::Timeout);
                        }
                        let _ = task_failed.send(Some(WriterFailure::Stalled));
                        return;
                    }
                }
            }
        });
        let queued_bytes = Arc::new(AtomicU64::new(0));
        (
            Self {
                queue,
                backlog: VecDeque::new(),
                backlog_limit,
                queued_bytes,
                queued_bytes_limit,
                failed,
                task: Some(task),
                metrics,
                _connections: connections,
            },
            failure,
        )
    }

    /// Enqueues one frame without blocking; frames beyond the queue capacity
    /// wait in the bounded local backlog until [`push_backlog`] moves them.
    ///
    /// A frame that arrives while the backlog is at its ceiling is dropped
    /// and the writer reports [`WriterFailure::Overflowed`]: the queue only
    /// backs up while the peer is not reading, so the ceiling is the
    /// saturation signal rather than an unbounded buffer.
    ///
    /// [`push_backlog`]: Self::push_backlog
    pub(crate) fn enqueue(&mut self, frame: Frame) {
        self.enqueue_reply(frame, None);
    }

    pub(crate) fn enqueue_reply(&mut self, frame: Frame, queued: Option<LatencyTimer>) {
        let bytes = u64::from(frame.header().body_len());
        if let Some(metrics) = &self.metrics {
            metrics.bytes.attempt();
        }
        if self
            .queued_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current
                    .checked_add(bytes)
                    .filter(|next| *next <= self.queued_bytes_limit)
            })
            .is_err()
        {
            if let Some(metrics) = &self.metrics {
                metrics
                    .bytes
                    .denied(access_rpc_session::AdmissionDenied::BytesExhausted);
            }
            if let Some(queued) = queued {
                queued.finish(LatencyOutcome::Failure);
            }
            self.fail_overflow();
            return;
        }
        let mut frame = QueuedFrame {
            frame,
            bytes,
            queued_bytes: Arc::clone(&self.queued_bytes),
            queued,
            count_charge: None,
            byte_charge: self
                .metrics
                .as_ref()
                .map(|metrics| metrics.bytes.charge(0, bytes)),
        };
        if self.backlog.is_empty() {
            if let Some(metrics) = &self.metrics {
                metrics.queue.attempt();
            }
            let permit = self.queue.try_reserve();
            match permit {
                Ok(permit) => {
                    frame.count_charge = self
                        .metrics
                        .as_ref()
                        .map(|metrics| metrics.queue.charge(1, 0));
                    permit.send(frame);
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    if let Some(metrics) = &self.metrics {
                        metrics
                            .queue
                            .denied(access_rpc_session::AdmissionDenied::Refused);
                    }
                    return;
                }
                Err(mpsc::error::TrySendError::Full(())) => {
                    if let Some(metrics) = &self.metrics {
                        metrics
                            .queue
                            .denied(access_rpc_session::AdmissionDenied::CountExhausted);
                    }
                }
            }
        }
        if let Some(metrics) = &self.metrics {
            metrics.backlog.attempt();
        }
        if self.backlog.len() >= self.backlog_limit {
            if let Some(metrics) = &self.metrics {
                metrics
                    .backlog
                    .denied(access_rpc_session::AdmissionDenied::CountExhausted);
            }
            if let Some(queued) = frame.queued.take() {
                queued.finish(LatencyOutcome::Failure);
            }
            drop(frame);
            self.fail_overflow();
        } else {
            frame.count_charge = self
                .metrics
                .as_ref()
                .map(|metrics| metrics.backlog.charge(1, 0));
            self.backlog.push_back(frame);
        }
    }

    fn fail_overflow(&self) {
        self.failed.send_if_modified(|failure| {
            if failure.is_some() {
                return false;
            }
            *failure = Some(WriterFailure::Overflowed);
            true
        });
    }

    /// Returns the number of frames waiting in the local backlog.
    #[cfg(test)]
    pub(crate) fn backlog_len(&self) -> usize {
        self.backlog.len()
    }

    /// Reports whether frames are waiting in the local backlog.
    pub(crate) fn has_backlog(&self) -> bool {
        !self.backlog.is_empty()
    }

    /// Moves the oldest backlog frame into the queue once it has capacity.
    pub(crate) async fn push_backlog(&mut self) {
        let Ok(permit) = self.queue.clone().reserve_owned().await else {
            self.backlog.clear();
            return;
        };
        if let Some(mut frame) = self.backlog.pop_front() {
            drop(frame.count_charge.take());
            if let Some(metrics) = &self.metrics {
                metrics.queue.attempt();
                frame.count_charge = Some(metrics.queue.charge(1, 0));
            }
            permit.send(frame);
        }
    }

    /// Closes the queue and waits at most `grace` for the queued frames to be
    /// written, then aborts the writer.
    ///
    /// A writer that already failed (stalled, overflowed, or broken) is
    /// aborted at once: nothing further can reach the peer, so no flush is
    /// attempted.
    pub(crate) async fn finish(mut self, grace: Duration) {
        if self.failed.borrow().is_some() {
            self.backlog.clear();
            if let Some(task) = self.task.take() {
                task.abort();
            }
            return;
        }
        let deadline = Instant::now()
            .checked_add(grace)
            .unwrap_or_else(Instant::now);
        let Some(mut task) = self.task.take() else {
            return;
        };
        let drained = timeout_at(deadline, async {
            while self.has_backlog() {
                self.push_backlog().await;
            }
            let (closed, _) = mpsc::channel(1);
            drop(std::mem::replace(&mut self.queue, closed));
            (&mut task).await
        })
        .await;
        if drained.is_err() {
            task.abort();
            let _ = task.await;
        }
    }
}

enum WriteFailure {
    Io(SessionError),
    Stalled,
}

/// Writes one frame with a deadline that resets after every successful byte
/// write. This is a no-progress timeout, not a whole-frame duration limit.
async fn write_frame_with_progress_timeout<W>(
    writer: &mut W,
    frame: &Frame,
    limits: FrameLimits,
    progress_timeout: Duration,
) -> Result<(), WriteFailure>
where
    W: AsyncWrite + Unpin,
{
    FrameHeader::new(
        frame.header().kind(),
        frame.header().lane(),
        frame.header().correlation_id(),
        frame.header().metadata_len() as usize,
        frame.header().attachment_len() as usize,
        limits,
    )
    .map_err(WriteFailure::Io)?;
    let header = frame.header().encode();
    write_all_with_progress(
        writer,
        &header,
        SessionIoOperation::WriteHeader,
        progress_timeout,
    )
    .await?;
    write_frame_region(writer, frame, true, progress_timeout).await?;
    write_frame_region(writer, frame, false, progress_timeout).await?;
    match timeout(progress_timeout, writer.flush()).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(WriteFailure::Io(SessionError::Io(
            SessionIoOperation::Flush,
        ))),
        Err(_) => Err(WriteFailure::Stalled),
    }
}

/// Copies only one small, immediately-zeroized chunk at a time because the
/// framing contract deliberately does not expose a body slice across await.
async fn write_frame_region<W>(
    writer: &mut W,
    frame: &Frame,
    metadata: bool,
    progress_timeout: Duration,
) -> Result<(), WriteFailure>
where
    W: AsyncWrite + Unpin,
{
    const CHUNK: usize = 16 * 1024;
    let length = if metadata {
        frame.header().metadata_len() as usize
    } else {
        frame.header().attachment_len() as usize
    };
    let mut offset = 0;
    while offset < length {
        let end = offset.saturating_add(CHUNK).min(length);
        let chunk = if metadata {
            frame.expose_metadata(|bytes| zeroize::Zeroizing::new(bytes[offset..end].to_vec()))
        } else {
            frame.expose_attachments(|bytes| zeroize::Zeroizing::new(bytes[offset..end].to_vec()))
        };
        write_all_with_progress(
            writer,
            &chunk,
            SessionIoOperation::WriteBody,
            progress_timeout,
        )
        .await?;
        offset = end;
    }
    Ok(())
}

async fn write_all_with_progress<W>(
    writer: &mut W,
    mut bytes: &[u8],
    operation: SessionIoOperation,
    progress_timeout: Duration,
) -> Result<(), WriteFailure>
where
    W: AsyncWrite + Unpin,
{
    while !bytes.is_empty() {
        match timeout(progress_timeout, writer.write(bytes)).await {
            Ok(Ok(0)) => return Err(WriteFailure::Io(SessionError::WriteZero(operation))),
            Ok(Ok(written)) => bytes = &bytes[written..],
            Ok(Err(_)) => return Err(WriteFailure::Io(SessionError::Io(operation))),
            Err(_) => return Err(WriteFailure::Stalled),
        }
    }
    Ok(())
}

/// Resolves with the writer's failure; pending while the writer is healthy.
pub(crate) async fn writer_failed(
    failure: &mut watch::Receiver<Option<WriterFailure>>,
) -> WriterFailure {
    loop {
        if let Some(failure) = *failure.borrow_and_update() {
            return failure;
        }
        if failure.changed().await.is_err() {
            return std::future::pending().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use access_rpc_session::{FRAME_HEADER_LEN, FrameKind, Lane};
    use tokio::io::duplex;

    fn frame(limits: FrameLimits) -> Frame {
        Frame::new(
            FrameKind::Ping,
            Lane::Authorize,
            None,
            Vec::new(),
            Vec::new(),
            limits,
        )
        .expect("ping frame")
    }

    fn body_frame(limits: FrameLimits, bytes: usize) -> Frame {
        Frame::new(
            FrameKind::ProtocolError,
            Lane::Authorize,
            None,
            vec![b'x'; bytes],
            Vec::new(),
            limits,
        )
        .expect("body frame")
    }

    #[tokio::test(start_paused = true)]
    async fn receiver_metrics_separate_queued_frames_active_bytes_and_local_write_time() {
        use tokio::io::AsyncReadExt;

        let metrics = ReceiverMetrics::new();
        let limits = FrameLimits::new(1024, 1024, 2048, 1024).unwrap();
        let (writer_end, mut peer_end) = duplex(8);
        let (mut writer, _) = FrameWriter::spawn(
            writer_end,
            limits,
            1,
            2,
            4096,
            Duration::from_secs(10),
            Some((metrics.clone(), SessionClass::Observe)),
        );
        let queued: Vec<_> = (0..3)
            .map(|_| metrics.timer(SessionClass::Observe, ReceiverPhase::ReplyQueue))
            .collect();
        tokio::time::advance(Duration::from_millis(7)).await;
        for timer in queued {
            writer.enqueue_reply(body_frame(limits, 900), Some(timer));
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_millis(25)).await;
        let snapshot = metrics.snapshot();
        let row = |kind| {
            snapshot
                .pools
                .iter()
                .find(|row| row.class == SessionClass::Observe && row.pool == kind)
                .unwrap()
        };
        assert_eq!(row(ReceiverPoolKind::WriterQueue).count_used, 1);
        assert_eq!(row(ReceiverPoolKind::WriterQueue).count_high_water, None);
        assert_eq!(row(ReceiverPoolKind::WriterBacklog).count_used, 1);
        assert_eq!(row(ReceiverPoolKind::WriterBytes).bytes_used, 2700);
        let timing = |phase| {
            &snapshot
                .latencies
                .iter()
                .find(|row| row.class == SessionClass::Observe && row.phase == phase)
                .unwrap()
                .metrics
        };
        assert_eq!(timing(ReceiverPhase::ReplyWrite).pending, 1);
        assert_eq!(timing(ReceiverPhase::ReplyQueue).pending, 2);
        assert!(
            timing(ReceiverPhase::ReplyQueue)
                .oldest_pending_age
                .unwrap()
                >= Duration::from_millis(32)
        );
        let reader = tokio::spawn(async move {
            let mut output = Vec::new();
            peer_end.read_to_end(&mut output).await.unwrap();
            output.len()
        });
        writer.finish(Duration::from_secs(1)).await;
        assert_eq!(reader.await.unwrap(), 3 * (FRAME_HEADER_LEN + 900));
        let snapshot = metrics.snapshot();
        for row in snapshot
            .pools
            .iter()
            .filter(|row| row.class == SessionClass::Observe)
        {
            assert_eq!(row.count_used, 0);
            assert_eq!(row.bytes_used, 0);
            assert_eq!(row.count_capacity.unwrap_or_default(), 0);
            assert_eq!(row.byte_capacity.unwrap_or_default(), 0);
        }
        let timing = |phase| {
            &snapshot
                .latencies
                .iter()
                .find(|row| row.class == SessionClass::Observe && row.phase == phase)
                .unwrap()
                .metrics
        };
        assert_eq!(timing(ReceiverPhase::ReplyQueue).sample_count, 3);
        assert!(timing(ReceiverPhase::ReplyQueue).sum >= Duration::from_millis(71));
        assert_eq!(timing(ReceiverPhase::ReplyWrite).outcomes.success, 3);
        assert!(timing(ReceiverPhase::ReplyWrite).sum >= Duration::from_millis(25));
    }

    #[tokio::test(start_paused = true)]
    async fn failed_local_write_is_not_counted_as_successful_reply() {
        let metrics = ReceiverMetrics::new();
        let limits = FrameLimits::new(1024, 1024, 2048, 1024).unwrap();
        let (writer_end, _peer_end) = duplex(8);
        let (mut writer, mut failure) = FrameWriter::spawn(
            writer_end,
            limits,
            1,
            1,
            2048,
            Duration::from_millis(10),
            Some((metrics.clone(), SessionClass::Observe)),
        );
        writer.enqueue_reply(
            body_frame(limits, 900),
            Some(metrics.timer(SessionClass::Observe, ReceiverPhase::ReplyQueue)),
        );
        assert_eq!(writer_failed(&mut failure).await, WriterFailure::Stalled);
        writer.finish(Duration::from_millis(10)).await;
        let snapshot = metrics.snapshot();
        let timing = &snapshot
            .latencies
            .iter()
            .find(|row| {
                row.class == SessionClass::Observe && row.phase == ReceiverPhase::ReplyWrite
            })
            .unwrap()
            .metrics;
        assert_eq!(timing.outcomes.success, 0);
        assert_eq!(timing.outcomes.timeout, 1);
        assert_eq!(timing.pending, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_byte_budget_reuse_does_not_inflate_high_water() {
        use tokio::io::AsyncReadExt;

        let metrics = ReceiverMetrics::new();
        let limits = FrameLimits::new(1024, 1024, 2048, 1024).unwrap();
        let (writer_end, mut peer_end) = duplex(4096);
        let (mut writer, _) = FrameWriter::spawn(
            writer_end,
            limits,
            128,
            128,
            2048,
            Duration::from_secs(10),
            Some((metrics.clone(), SessionClass::Observe)),
        );
        let reader = tokio::spawn(async move {
            let mut count = 0;
            let mut buffer = [0_u8; 4096];
            loop {
                let read = peer_end.read(&mut buffer).await.unwrap();
                if read == 0 {
                    return count;
                }
                count += read;
            }
        });
        for _ in 0..10_000 {
            while writer.queued_bytes.load(Ordering::Acquire) + 900 > 2048 {
                tokio::task::yield_now().await;
            }
            writer.enqueue(body_frame(limits, 900));
        }
        writer.finish(Duration::from_secs(1)).await;
        assert_eq!(reader.await.unwrap(), 10_000 * (FRAME_HEADER_LEN + 900));
        let snapshot = metrics.snapshot();
        let bytes = snapshot
            .pools
            .iter()
            .find(|pool| {
                pool.class == SessionClass::Observe && pool.pool == ReceiverPoolKind::WriterBytes
            })
            .unwrap();
        assert_eq!(bytes.bytes_used, 0);
        assert!(bytes.bytes_high_water <= 2048);
        assert_eq!(bytes.admitted, 10_000);
        assert_eq!(bytes.bytes_exhausted, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn backlog_is_bounded_and_overflow_declares_the_peer_wedged() {
        // The peer never reads: after the tiny duplex buffer fills, the queue
        // (2) and then the backlog (3) fill; the next frame overflows and the
        // failure is reported before the progress timeout can fire.
        let limits = FrameLimits::new(1024, 1024, 2048, 1024).unwrap();
        let (writer_end, peer_end) = duplex(8);
        let (mut writer, mut failure) = FrameWriter::spawn(
            writer_end,
            limits,
            2,
            3,
            2048,
            Duration::from_secs(10),
            None,
        );
        for _ in 0..64 {
            writer.enqueue(frame(limits));
            tokio::task::yield_now().await;
        }
        assert!(writer.backlog_len() <= 3);
        assert_eq!(writer_failed(&mut failure).await, WriterFailure::Overflowed);
        assert_eq!(writer.backlog_len(), 3);
        drop(peer_end);
        writer.finish(Duration::from_millis(10)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn backlog_drains_into_the_queue_once_the_peer_reads() {
        let limits = FrameLimits::new(1024, 1024, 2048, 1024).unwrap();
        let (writer_end, mut peer_end) = duplex(8);
        let (mut writer, failure) = FrameWriter::spawn(
            writer_end,
            limits,
            1,
            4,
            4096,
            Duration::from_secs(10),
            None,
        );
        for _ in 0..4 {
            writer.enqueue(frame(limits));
            tokio::task::yield_now().await;
        }
        assert!(writer.has_backlog());
        let reader = tokio::spawn(async move {
            let mut total = 0;
            let mut buffer = [0_u8; 64];
            while total < 4 * 24 {
                let read = tokio::io::AsyncReadExt::read(&mut peer_end, &mut buffer)
                    .await
                    .unwrap();
                if read == 0 {
                    break;
                }
                total += read;
            }
            total
        });
        while writer.has_backlog() {
            writer.push_backlog().await;
        }
        writer.finish(Duration::from_secs(1)).await;
        assert_eq!(reader.await.unwrap(), 4 * 24);
        assert!(failure.borrow().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn aggregate_queued_body_bytes_are_bounded_exactly() {
        let limits = FrameLimits::new(1024, 1024, 2048, 1024).unwrap();
        let (writer_end, peer_end) = duplex(8);
        let (mut writer, mut failure) = FrameWriter::spawn(
            writer_end,
            limits,
            8,
            8,
            2048,
            Duration::from_secs(10),
            None,
        );
        for _ in 0..3 {
            writer.enqueue(body_frame(limits, 900));
            tokio::task::yield_now().await;
        }
        assert_eq!(writer_failed(&mut failure).await, WriterFailure::Overflowed);
        drop(peer_end);
        writer.finish(Duration::from_millis(10)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn finish_deadline_includes_backlog_drain_and_aborts_the_writer() {
        use tokio::io::AsyncReadExt;

        let limits = FrameLimits::new(1024, 1024, 2048, 1024).unwrap();
        let (writer_end, mut peer_end) = duplex(8);
        let (mut writer, _) = FrameWriter::spawn(
            writer_end,
            limits,
            1,
            2,
            4096,
            Duration::from_secs(10),
            None,
        );
        writer.enqueue(body_frame(limits, 900));
        tokio::task::yield_now().await;
        writer.enqueue(body_frame(limits, 900));
        writer.enqueue(body_frame(limits, 900));
        assert_eq!(writer.backlog_len(), 1);
        writer.finish(Duration::from_millis(50)).await;

        let mut observed = Vec::new();
        peer_end.read_to_end(&mut observed).await.unwrap();
        assert_ne!(observed, [] as [u8; 0]);
        assert!(observed.len() < 3 * (FRAME_HEADER_LEN + 900));
    }
}
