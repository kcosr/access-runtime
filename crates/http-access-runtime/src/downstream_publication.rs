//! Private transport publication acknowledgements shared by response relays.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use tokio::sync::oneshot;

const SEGMENT_QUEUED: u8 = 0;
const SEGMENT_STARTED: u8 = 1;
const SEGMENT_CONSUMED: u8 = 2;
const SEGMENT_REVOKED: u8 = 3;
const SEGMENT_ABORTED: u8 = 4;

#[derive(Clone)]
pub(crate) struct DownstreamFirstByte(Arc<FirstByteState>);

struct FirstByteState {
    written: AtomicBool,
    on_first: Arc<dyn Fn() + Send + Sync>,
    waker: std::sync::Mutex<Option<Waker>>,
}

impl DownstreamFirstByte {
    pub(crate) fn new(on_first: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self(Arc::new(FirstByteState {
            written: AtomicBool::new(false),
            on_first,
            waker: std::sync::Mutex::new(None),
        }))
    }

    pub(crate) fn written(&self) {
        if !self.0.written.swap(true, Ordering::AcqRel) {
            (self.0.on_first)();
            if let Some(waker) = self
                .0
                .waker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                waker.wake();
            }
        }
    }

    pub(crate) fn has_been_written(&self) -> bool {
        self.0.written.load(Ordering::Acquire)
    }

    pub(crate) fn poll_written(&self, context: &Context<'_>) -> Poll<()> {
        if self.has_been_written() {
            return Poll::Ready(());
        }
        let mut waker = self
            .0
            .waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.has_been_written() {
            Poll::Ready(())
        } else {
            if waker
                .as_ref()
                .is_none_or(|registered| !registered.will_wake(context.waker()))
            {
                *waker = Some(context.waker().clone());
            }
            Poll::Pending
        }
    }

    pub(crate) fn hyper_response_extension(&self) -> hyper::body::AccessRuntimeResponsePublication {
        let publication = self.clone();
        hyper::body::AccessRuntimeResponsePublication::new(Arc::new(move || {
            publication.written();
        }))
    }
}

/// Ack attached to a concrete downstream body segment.
///
/// Relays call `advance` only after a successful nonzero transport write. The
/// first such call crosses the unit fence, and consuming the final byte emits
/// the full-consumption acknowledgement. Dropping first emits cancellation.
pub(crate) struct DownstreamSegmentAck {
    state: QueuedSegmentState,
}

impl DownstreamSegmentAck {
    fn from_state(state: QueuedSegmentState) -> Self {
        Self { state }
    }

    pub(crate) fn advance(&mut self, count: usize, remaining_after: usize) {
        self.state.advance(count, remaining_after);
    }

    pub(crate) fn can_transport_write(&self) -> bool {
        self.state.can_transport_write()
    }
}

impl Drop for DownstreamSegmentAck {
    fn drop(&mut self) {
        self.state.finish_from_buffer_drop();
    }
}

#[derive(Clone)]
pub(crate) struct QueuedSegmentState(Arc<QueuedSegmentStateInner>);

struct QueuedSegmentStateInner {
    phase: std::sync::atomic::AtomicU8,
    transition: std::sync::Mutex<()>,
    first_byte: DownstreamFirstByte,
    completion: std::sync::Mutex<Option<oneshot::Sender<()>>>,
    fully_advanced: AtomicBool,
    transport_deferred: AtomicBool,
    on_negative_transport: Option<Arc<dyn Fn(bool) + Send + Sync>>,
}

impl QueuedSegmentState {
    pub(crate) fn new(first_byte: DownstreamFirstByte, completion: oneshot::Sender<()>) -> Self {
        Self::new_with_negative_transport(first_byte, completion, None)
    }

    pub(crate) fn new_with_negative_transport(
        first_byte: DownstreamFirstByte,
        completion: oneshot::Sender<()>,
        on_negative_transport: Option<Arc<dyn Fn(bool) + Send + Sync>>,
    ) -> Self {
        Self(Arc::new(QueuedSegmentStateInner {
            phase: std::sync::atomic::AtomicU8::new(SEGMENT_QUEUED),
            transition: std::sync::Mutex::new(()),
            first_byte,
            completion: std::sync::Mutex::new(Some(completion)),
            fully_advanced: AtomicBool::new(false),
            transport_deferred: AtomicBool::new(false),
            on_negative_transport,
        }))
    }

    pub(crate) fn is_deliverable(&self) -> bool {
        matches!(
            self.0.phase.load(Ordering::Acquire),
            SEGMENT_QUEUED | SEGMENT_STARTED
        )
    }

    fn can_transport_write(&self) -> bool {
        self.0.phase.load(Ordering::Acquire) != SEGMENT_REVOKED
    }

    fn advance(&self, count: usize, remaining_after: usize) {
        if count == 0 {
            return;
        }
        let _transition = self
            .0
            .transition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.0.phase.load(Ordering::Acquire) == SEGMENT_QUEUED {
            self.0.first_byte.written();
            self.0.phase.store(SEGMENT_STARTED, Ordering::Release);
        }
        if remaining_after == 0 {
            self.0.fully_advanced.store(true, Ordering::Release);
        }
    }

    fn finish_from_buffer_drop(&self) {
        if self.0.transport_deferred.load(Ordering::Acquire) {
            if !self.0.fully_advanced.load(Ordering::Acquire) {
                self.finish_transport(false);
            }
            return;
        }
        self.finish_transport(self.0.fully_advanced.load(Ordering::Acquire));
    }

    fn defer_transport_completion(&self) -> hyper::body::AccessRuntimeBodySegment {
        self.0.transport_deferred.store(true, Ordering::Release);
        let accepted_state = self.clone();
        let state = self.clone();
        hyper::body::AccessRuntimeBodySegment::new(
            Arc::new(move || accepted_state.accepted_for_transport()),
            Arc::new(move |delivered| state.finish_transport(delivered)),
        )
    }

    fn defer_terminal_transport_completion(&self) -> hyper::body::AccessRuntimeBodySegment {
        self.0.transport_deferred.store(true, Ordering::Release);
        let accepted_state = self.clone();
        let state = self.clone();
        hyper::body::AccessRuntimeBodySegment::new(
            Arc::new(move || accepted_state.accepted_for_terminal_transport()),
            Arc::new(move |delivered| state.finish_transport(delivered)),
        )
    }

    fn accepted_for_transport(&self) {
        let _transition = self
            .0
            .transition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.0.phase.load(Ordering::Acquire) == SEGMENT_QUEUED {
            self.0.first_byte.written();
            self.0.phase.store(SEGMENT_STARTED, Ordering::Release);
        }
    }

    fn accepted_for_terminal_transport(&self) {
        let _transition = self
            .0
            .transition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.0.phase.load(Ordering::Acquire) == SEGMENT_QUEUED {
            // HTTP/1 terminal ownership is armed while the response head is
            // only encoded. The independent response-head extension owns the
            // first successful nonzero socket-write fence, so terminal arming
            // must not cross it.
            self.0.phase.store(SEGMENT_STARTED, Ordering::Release);
        }
    }

    fn prepare_terminal_transport(&self) {
        let _transition = self
            .0
            .transition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.0.fully_advanced.store(true, Ordering::Release);
    }

    fn finish_transport(&self, delivered: bool) {
        let _transition = self
            .0
            .transition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.0.phase.load(Ordering::Acquire);
        if delivered && self.0.fully_advanced.load(Ordering::Acquire) {
            if current == SEGMENT_STARTED {
                self.0.phase.store(SEGMENT_CONSUMED, Ordering::Release);
                if let Some(completion) = self
                    .0
                    .completion
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    let _ = completion.send(());
                }
            }
        } else if matches!(current, SEGMENT_QUEUED | SEGMENT_STARTED) {
            self.0.phase.store(
                if current == SEGMENT_QUEUED {
                    SEGMENT_REVOKED
                } else {
                    SEGMENT_ABORTED
                },
                Ordering::Release,
            );
            self.0
                .completion
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(callback) = self.0.on_negative_transport.as_ref() {
                callback(current == SEGMENT_STARTED);
            }
        }
    }

    pub(crate) fn cancel(&self) {
        let _transition = self
            .0
            .transition
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.0.phase.load(Ordering::Acquire);
        let next = match current {
            SEGMENT_QUEUED => Some(SEGMENT_REVOKED),
            SEGMENT_STARTED => Some(SEGMENT_ABORTED),
            _ => None,
        };
        if let Some(next) = next {
            self.0.phase.store(next, Ordering::Release);
            self.0
                .completion
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(callback) = self.0.on_negative_transport.as_ref() {
                callback(current == SEGMENT_STARTED);
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct DownstreamBodyPublication {
    http1: bool,
    pending: Arc<std::sync::Mutex<VecDeque<QueuedSegmentLease>>>,
    terminal: Arc<std::sync::Mutex<VecDeque<QueuedSegmentLease>>>,
}

impl DownstreamBodyPublication {
    pub(crate) fn new(http1: bool) -> Self {
        Self {
            http1,
            pending: Arc::default(),
            terminal: Arc::default(),
        }
    }

    pub(crate) fn register_data(&self, mut lease: QueuedSegmentLease) -> DownstreamSegmentAck {
        let acknowledgement = DownstreamSegmentAck::from_state(lease.state().clone());
        if self.http1 {
            // HTTP/1 keeps the concrete DATA buffer until socket consumption.
            // Its acknowledgement owns cancellation from this handoff onward.
            lease.disarm();
        } else {
            // HTTP/2 also needs an owner until its transport callback is taken.
            self.pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push_back(lease);
        }
        acknowledgement
    }

    pub(crate) fn register_terminal(&self, lease: QueuedSegmentLease) {
        lease.state.prepare_terminal_transport();
        self.terminal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_back(lease);
    }

    pub(crate) fn hyper_extension(&self) -> hyper::body::AccessRuntimeBodyPublication {
        let pending = Arc::clone(&self.pending);
        let terminal = Arc::clone(&self.terminal);
        hyper::body::AccessRuntimeBodyPublication::new(
            Arc::new(move || {
                pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .pop_front()
                    .map(QueuedSegmentLease::into_hyper)
            }),
            Arc::new(move || {
                terminal
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .pop_front()
                    .map(QueuedSegmentLease::into_terminal_hyper)
            }),
        )
    }
}

/// Cancels a segment if its owner abandons it before transport takes ownership.
/// Consumer leases move through the command, source, and publication queues;
/// producer leases independently revoke abandoned publication attempts.
pub(crate) struct QueuedSegmentLease {
    state: QueuedSegmentState,
    armed: bool,
}

impl QueuedSegmentLease {
    pub(crate) fn new(state: QueuedSegmentState) -> Self {
        Self { state, armed: true }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }

    pub(crate) fn state(&self) -> &QueuedSegmentState {
        &self.state
    }

    fn into_hyper(mut self) -> hyper::body::AccessRuntimeBodySegment {
        let segment = self.state.defer_transport_completion();
        self.disarm();
        segment
    }

    fn into_terminal_hyper(mut self) -> hyper::body::AccessRuntimeBodySegment {
        let segment = self.state.defer_terminal_transport_completion();
        self.disarm();
        segment
    }
}

impl Drop for QueuedSegmentLease {
    fn drop(&mut self) {
        if self.armed {
            self.state.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_transport_acceptance_does_not_cross_first_byte_fence() {
        let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed_starts = Arc::clone(&starts);
        let first_byte = DownstreamFirstByte::new(Arc::new(move || {
            observed_starts.fetch_add(1, Ordering::SeqCst);
        }));
        let (completion, completed) = oneshot::channel();
        let state = QueuedSegmentState::new(first_byte.clone(), completion);

        state.prepare_terminal_transport();
        state.accepted_for_terminal_transport();
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        assert!(!first_byte.has_been_written());

        state.finish_transport(false);
        assert!(completed.blocking_recv().is_err());
    }
}
