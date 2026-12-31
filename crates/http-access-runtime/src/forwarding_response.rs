//! Transport-private upstream response ownership and neutral polling.

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use http_access_types::{HeaderField, HeaderName, HeaderValue, ResponsePolicy};
use http_body::Body as _;
use http_body::Frame;
use http_body_util::Channel;
use http_body_util::channel::Sender as ChannelSender;
use hyper::body::{AccessRuntimeResponseTrailers, Incoming};
use tokio::sync::oneshot;

use crate::forwarding_request::RequestBodyErrorState;
use crate::forwarding_resources::SharedForwardingObservation;
use crate::h2_stream_cancellation::H2StreamTaskSet;
use crate::header_hygiene::{HeaderHygieneError, sanitize_response_trailers};
use crate::{
    BodyStorageAccounting, BodyStorageChargeError, BoxFuture, Clock, ForwardingAdmission,
    ForwardingCancellation, ForwardingDeliveryCompletion, ForwardingDeliveryOutcome,
    ForwardingDownstreamAbort, ForwardingRetention, ForwardingSourceOutcome,
    ForwardingTerminalOutcome, ForwardingTerminalOwner, RuntimeError,
};

const MAX_CONSECUTIVE_EMPTY_RESPONSE_FRAMES: u64 = 65_536;
const MAX_INTERNAL_RESPONSE_EVENTS_PER_POLL: usize = 64;
const ABORTED_DRIVER_JOIN_MILLIS: u64 = 5_000;
const COMPLETED_DRIVER_DRAIN_MILLIS: u64 = 1_000;
const PUBLISHED_BODY_BUFFER_FRAMES: usize = 1;

type PublishedResponseBody = Channel<Bytes, RuntimeError>;
type PublishedResponseSender = ChannelSender<Bytes, RuntimeError>;

enum CompletionResult {
    Terminal(Result<(), RuntimeError>),
    Deadline,
}

const RESPONSE_CHUNK_ACCOUNTING_BYTES: usize =
    std::mem::size_of::<ChargedForwardingResponseStorage>()
        + 2 * std::mem::size_of::<ForwardingResponseChunk>()
        + 2 * std::mem::size_of::<usize>();

struct ForwardingResponseStorageReservation {
    accounting: Arc<dyn BodyStorageAccounting>,
    charged_bytes: usize,
    committed: bool,
}

impl ForwardingResponseStorageReservation {
    fn new(
        accounting: Arc<dyn BodyStorageAccounting>,
        payload_capacity: usize,
    ) -> Result<Self, RuntimeError> {
        let charged_bytes = payload_capacity
            .checked_add(RESPONSE_CHUNK_ACCOUNTING_BYTES)
            .ok_or(RuntimeError::LimitExceeded)?;
        accounting
            .try_charge(charged_bytes)
            .map_err(RuntimeError::BodyStorageCharge)?;
        Ok(Self {
            accounting,
            charged_bytes,
            committed: false,
        })
    }

    fn finish(mut self, bytes: Vec<u8>) -> Bytes {
        let storage = ChargedForwardingResponseStorage {
            bytes: Some(bytes),
            accounting: Arc::clone(&self.accounting),
            charged_bytes: self.charged_bytes,
        };
        self.committed = true;
        Bytes::from_owner(storage)
    }
}

impl Drop for ForwardingResponseStorageReservation {
    fn drop(&mut self) {
        if !self.committed {
            self.accounting.release(self.charged_bytes);
        }
    }
}

struct ChargedForwardingResponseStorage {
    bytes: Option<Vec<u8>>,
    accounting: Arc<dyn BodyStorageAccounting>,
    charged_bytes: usize,
}

impl AsRef<[u8]> for ChargedForwardingResponseStorage {
    fn as_ref(&self) -> &[u8] {
        self.bytes
            .as_deref()
            .expect("live response storage retains its byte allocation")
    }
}

impl Drop for ChargedForwardingResponseStorage {
    fn drop(&mut self) {
        drop(self.bytes.take());
        self.accounting.release(self.charged_bytes);
    }
}

fn copy_charged_response_chunk(
    bytes: &[u8],
    accounting: &Arc<dyn BodyStorageAccounting>,
) -> Result<Bytes, RuntimeError> {
    copy_charged_response_chunk_with_allocator(bytes, accounting, |capacity| {
        let mut owned = Vec::new();
        if owned.try_reserve_exact(capacity).is_err() || owned.capacity() != capacity {
            return Err(());
        }
        Ok(owned)
    })
}

fn copy_charged_response_chunk_with_allocator(
    bytes: &[u8],
    accounting: &Arc<dyn BodyStorageAccounting>,
    allocate: impl FnOnce(usize) -> Result<Vec<u8>, ()>,
) -> Result<Bytes, RuntimeError> {
    let reservation =
        ForwardingResponseStorageReservation::new(Arc::clone(accounting), bytes.len())?;
    let Ok(mut owned) = allocate(bytes.len()) else {
        drop(reservation);
        accounting.allocation_failed(bytes.len());
        return Err(RuntimeError::BodyStorageCharge(
            BodyStorageChargeError::Unavailable,
        ));
    };
    owned.extend_from_slice(bytes);
    Ok(reservation.finish(owned))
}

/// One bounded, transport-neutral upstream response-body chunk.
///
/// The private storage is a byte-exact runtime-owned allocation whose external
/// accounting remains charged until the final downstream owner drops it.
#[derive(Clone)]
pub struct ForwardingResponseChunk {
    bytes: Bytes,
    _resources: Arc<ForwardingResponseResources>,
    _delivery: Option<Arc<ForwardingResponseDeliveryGuard>>,
    #[cfg(test)]
    _test_lifetime: Option<Arc<()>>,
}

impl ForwardingResponseChunk {
    fn new(bytes: Bytes, resources: Arc<ForwardingResponseResources>) -> Self {
        Self {
            bytes,
            _resources: resources,
            _delivery: None,
            #[cfg(test)]
            _test_lifetime: None,
        }
    }

    fn delivered(
        bytes: Bytes,
        resources: Arc<ForwardingResponseResources>,
        delivery: Option<Arc<ForwardingResponseDeliveryGuard>>,
    ) -> Self {
        Self {
            bytes,
            _resources: resources,
            _delivery: delivery,
            #[cfg(test)]
            _test_lifetime: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn test_chunk(bytes: Bytes, lifetime: Arc<()>) -> Self {
        Self {
            bytes,
            _resources: Arc::new(ForwardingResponseResources {
                values: Mutex::new(None),
            }),
            _delivery: None,
            _test_lifetime: Some(lifetime),
        }
    }

    /// Returns the byte-exact response-body contents.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the number of response-body bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Reports whether this chunk is empty.
    ///
    /// Runtime-created chunks are always nonempty; this method keeps callers
    /// independent of that private transport invariant.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for ForwardingResponseChunk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ForwardingResponseChunk")
            .field("byte_length", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl PartialEq for ForwardingResponseChunk {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for ForwardingResponseChunk {}

struct ForwardingResponseDeliveryGuard {
    tracker: Weak<ForwardingResponseDeliveryTrackerInner>,
    active: AtomicBool,
}

enum ForwardingResponseFinalOutcome {
    Delivered,
    Cancelled,
    Failed,
}

enum ForwardResponseStop {
    Cancelled,
    Failed,
}

pub(crate) struct ForwardingResponseFinalDisposition {
    sender: Option<oneshot::Sender<ForwardingResponseFinalOutcome>>,
    cancel: Arc<Mutex<Option<oneshot::Sender<ForwardResponseStop>>>>,
}

impl ForwardingResponseFinalDisposition {
    pub(crate) fn delivered(&mut self) {
        if let Some(sender) = self.sender.take() {
            let _ = sender.send(ForwardingResponseFinalOutcome::Delivered);
        }
    }

    pub(crate) fn failed(&mut self) {
        if let Some(sender) = self.sender.take() {
            let _ = sender.send(ForwardingResponseFinalOutcome::Failed);
        }
    }
}

impl Drop for ForwardingResponseFinalDisposition {
    fn drop(&mut self) {
        if let Some(sender) = self.sender.take() {
            let cancel = self
                .cancel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(cancel) = cancel {
                let _ = cancel.send(ForwardResponseStop::Cancelled);
            }
            let _ = sender.send(ForwardingResponseFinalOutcome::Cancelled);
        }
    }
}

impl Drop for ForwardingResponseDeliveryGuard {
    fn drop(&mut self) {
        if !self.active.swap(false, Ordering::AcqRel) {
            return;
        }
        let Some(tracker) = self.tracker.upgrade() else {
            return;
        };
        let waker = {
            let mut state = tracker
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !state.active {
                return;
            }
            state.outstanding = state
                .outstanding
                .checked_sub(1)
                .expect("an active response delivery guard is outstanding");
            state.progress = state.progress.saturating_add(1);
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct ForwardingResponseDeliveryTracker {
    inner: Arc<ForwardingResponseDeliveryTrackerInner>,
}

struct ForwardingResponseDeliveryTrackerInner {
    state: Mutex<ForwardingResponseDeliveryState>,
}

struct ForwardingResponseDeliveryState {
    pending: VecDeque<Arc<ForwardingResponseDeliveryGuard>>,
    outstanding: usize,
    end_observed: bool,
    active: bool,
    progress: usize,
    wait_started: bool,
    waker: Option<Waker>,
}

impl ForwardingResponseDeliveryState {
    fn ready(&self) -> bool {
        self.outstanding == 0 && self.end_observed
    }
}

impl ForwardingResponseDeliveryTracker {
    fn new() -> Self {
        Self {
            inner: Arc::new(ForwardingResponseDeliveryTrackerInner {
                state: Mutex::new(ForwardingResponseDeliveryState {
                    pending: VecDeque::new(),
                    outstanding: 0,
                    end_observed: false,
                    active: true,
                    progress: 0,
                    wait_started: false,
                    waker: None,
                }),
            }),
        }
    }

    fn register(&self) -> Arc<ForwardingResponseDeliveryGuard> {
        let guard = Arc::new(ForwardingResponseDeliveryGuard {
            tracker: Arc::downgrade(&self.inner),
            active: AtomicBool::new(true),
        });
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(state.active, "response delivery tracker is active");
        state.outstanding = state
            .outstanding
            .checked_add(1)
            .expect("response delivery guard count fits usize");
        state.pending.push_back(Arc::clone(&guard));
        guard
    }

    fn take_next(&self) -> Option<Arc<ForwardingResponseDeliveryGuard>> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pending
            .pop_front()
    }

    fn rollback_tail(&self, guard: &Arc<ForwardingResponseDeliveryGuard>) -> bool {
        let removed = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !state
                .pending
                .back()
                .is_some_and(|pending| Arc::ptr_eq(pending, guard))
            {
                return false;
            }
            let removed = state.pending.pop_back();
            if guard.active.swap(false, Ordering::AcqRel) {
                state.outstanding = state
                    .outstanding
                    .checked_sub(1)
                    .expect("a rolled-back response delivery guard is outstanding");
            }
            removed
        };
        drop(removed);
        true
    }

    fn acknowledge_end(&self) {
        let waker = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !state.active {
                return;
            }
            state.end_observed = true;
            state.progress = state.progress.saturating_add(1);
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn poll_event(&self, context: &mut Context<'_>) -> Poll<ForwardingResponseDeliveryEvent> {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.ready() {
            state.progress = 0;
            return Poll::Ready(ForwardingResponseDeliveryEvent::Ready);
        }
        if state.progress != 0 {
            state.progress = 0;
            return Poll::Ready(ForwardingResponseDeliveryEvent::Progress);
        }
        state.waker = Some(context.waker().clone());
        Poll::Pending
    }

    fn begin_wait(&self) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.progress = 0;
        state.wait_started = true;
    }

    fn deactivate(&self) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Sender::abort preserves already-buffered body frames. Keep their
        // guards FIFO-aligned, but make every later drop accounting-inert.
        state.active = false;
        state.waker.take();
    }
}

enum ForwardingResponseDeliveryEvent {
    Progress,
    Ready,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ResponseDriverCompletion {
    Active,
    Complete { h2: bool },
    CleanupAborted { h2: bool },
}

impl ResponseDriverCompletion {
    const fn h2_response_complete(self) -> bool {
        matches!(
            self,
            Self::Complete { h2: true } | Self::CleanupAborted { h2: true }
        )
    }

    const fn cleanup_aborted(self) -> bool {
        matches!(self, Self::CleanupAborted { .. })
    }
}

/// Private owner for the Hyper connection driver serving one response.
pub(crate) struct ForwardingResponseDriver {
    handle: Option<tokio::task::JoinHandle<Result<(), hyper::Error>>>,
    h2_tasks: Option<H2StreamTaskSet>,
    handle_complete: bool,
    h2_tasks_complete: bool,
    completion: ResponseDriverCompletion,
    failed: bool,
}

impl ForwardingResponseDriver {
    pub(crate) fn spawn<F>(driver: F) -> Self
    where
        F: Future<Output = Result<(), hyper::Error>> + Send + 'static,
    {
        Self {
            handle: Some(tokio::spawn(driver)),
            h2_tasks: None,
            handle_complete: false,
            h2_tasks_complete: true,
            completion: ResponseDriverCompletion::Active,
            failed: false,
        }
    }

    pub(crate) fn spawn_h2<F>(driver: F, h2_tasks: H2StreamTaskSet) -> Self
    where
        F: Future<Output = Result<(), hyper::Error>> + Send + 'static,
    {
        Self {
            handle: Some(tokio::spawn(driver)),
            h2_tasks: Some(h2_tasks),
            handle_complete: false,
            h2_tasks_complete: false,
            completion: ResponseDriverCompletion::Active,
            failed: false,
        }
    }

    fn poll(&mut self, context: &mut Context<'_>) -> Poll<Result<(), ()>> {
        if !self.handle_complete {
            match self.handle.as_mut() {
                Some(handle) => match Pin::new(handle).poll(context) {
                    Poll::Pending => {}
                    Poll::Ready(result) => {
                        self.handle.take();
                        self.handle_complete = true;
                        match result {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) if self.completion.h2_response_complete() => {}
                            Err(error)
                                if error.is_cancelled() && self.completion.cleanup_aborted() => {}
                            Ok(Err(_)) | Err(_) => self.failed = true,
                        }
                        if let Some(h2_tasks) = self.h2_tasks.as_mut() {
                            h2_tasks.close_spawn_input();
                        }
                    }
                },
                None => self.handle_complete = true,
            }
        }

        if !self.h2_tasks_complete {
            let Some(h2_tasks) = self.h2_tasks.as_mut() else {
                self.h2_tasks_complete = true;
                return self.poll(context);
            };
            match h2_tasks.poll_joined(context) {
                Poll::Pending => {}
                Poll::Ready(result) => {
                    self.h2_tasks.take();
                    self.h2_tasks_complete = true;
                    if result.is_err() {
                        self.failed = true;
                        if let Some(handle) = self.handle.as_ref() {
                            handle.abort();
                        }
                    }
                }
            }
        }

        if self.failed
            && !self.h2_tasks_complete
            && let Some(h2_tasks) = self.h2_tasks.as_mut()
        {
            h2_tasks.begin_shutdown();
        }

        if self.handle_complete && self.h2_tasks_complete {
            Poll::Ready(if self.failed { Err(()) } else { Ok(()) })
        } else {
            Poll::Pending
        }
    }

    fn abort(&mut self) {
        if let Some(handle) = self.handle.as_ref() {
            handle.abort();
        }
        if let Some(h2_tasks) = self.h2_tasks.as_mut() {
            h2_tasks.begin_shutdown();
        }
    }

    fn mark_h2_response_complete(&mut self) {
        if self.h2_tasks.is_some() {
            self.completion = ResponseDriverCompletion::Complete { h2: true };
        }
    }

    fn has_h2_tasks(&self) -> bool {
        self.h2_tasks.is_some()
    }

    fn begin_completed_cleanup_fallback(&mut self) {
        let h2 = self.completion.h2_response_complete();
        self.completion = ResponseDriverCompletion::CleanupAborted { h2 };
        self.abort();
    }

    pub(crate) async fn abort_and_join(
        mut self,
        cancellation: &ForwardingCancellation,
        clock: Arc<dyn Clock>,
        absolute_deadline_millis: u64,
    ) -> Result<(), RuntimeError> {
        self.abort();
        self.drain_until(cancellation, clock, absolute_deadline_millis)
            .await
    }

    pub(crate) async fn abort_and_join_until(
        mut self,
        clock: Arc<dyn Clock>,
        cleanup_deadline: u64,
    ) -> Result<(), RuntimeError> {
        self.abort();
        self.drain_until_deadline(clock, cleanup_deadline).await
    }

    pub(crate) async fn join(
        mut self,
        cancellation: &ForwardingCancellation,
        clock: Arc<dyn Clock>,
        absolute_deadline_millis: u64,
    ) -> Result<(), RuntimeError> {
        let mut cancelled = cancellation.cancelled_owned();
        let mut deadline = clock.sleep_until(absolute_deadline_millis);
        let result = std::future::poll_fn(|context| {
            if cancellation.is_cancelled() || cancelled.as_mut().poll(context).is_ready() {
                return Poll::Ready(Err(RuntimeError::ServiceFailure));
            }
            if clock.monotonic_millis() >= absolute_deadline_millis
                || deadline.as_mut().poll(context).is_ready()
            {
                return Poll::Ready(Err(RuntimeError::DeadlineExceeded));
            }
            match self.poll(context) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(result) => Poll::Ready(Ok(result)),
            }
        })
        .await;
        let driver = match result {
            Ok(driver) => driver,
            Err(error) => {
                self.abort();
                let _ = self
                    .drain_until(cancellation, clock, absolute_deadline_millis)
                    .await;
                return Err(error);
            }
        };
        match driver {
            Ok(()) => Ok(()),
            Err(()) => Err(RuntimeError::ServiceFailure),
        }
    }

    async fn drain_until(
        &mut self,
        _cancellation: &ForwardingCancellation,
        clock: Arc<dyn Clock>,
        absolute_deadline_millis: u64,
    ) -> Result<(), RuntimeError> {
        let cleanup_deadline = clock
            .monotonic_millis()
            .saturating_add(ABORTED_DRIVER_JOIN_MILLIS)
            .min(absolute_deadline_millis);
        self.drain_until_deadline(clock, cleanup_deadline).await
    }

    async fn drain_until_deadline(
        &mut self,
        clock: Arc<dyn Clock>,
        cleanup_deadline: u64,
    ) -> Result<(), RuntimeError> {
        let mut deadline = clock.sleep_until(cleanup_deadline);
        std::future::poll_fn(|context| match self.poll(context) {
            Poll::Ready(_) => Poll::Ready(Ok(())),
            Poll::Pending
                if clock.monotonic_millis() >= cleanup_deadline
                    || deadline.as_mut().poll(context).is_ready() =>
            {
                Poll::Ready(Err(RuntimeError::DeadlineExceeded))
            }
            Poll::Pending => Poll::Pending,
        })
        .await
    }
}

impl Drop for ForwardingResponseDriver {
    fn drop(&mut self) {
        self.abort();
    }
}

struct ForwardingResponseLifetime {
    observation: Option<SharedForwardingObservation>,
    delivery_observation: Arc<ForwardingResponseDeliveryObservation>,
    resources: Arc<ForwardingResponseResources>,
    cancellation: ForwardingCancellation,
    cancelled: BoxFuture<'static, ()>,
    terminal: Option<ForwardingTerminalOwner>,
    terminal_finish: Option<BoxFuture<'static, Result<(), RuntimeError>>>,
}

struct ForwardingResponseResources {
    values: Mutex<Option<(ForwardingAdmission, ForwardingRetention)>>,
}

impl ForwardingResponseResources {
    fn new(admission: ForwardingAdmission, retention: ForwardingRetention) -> Self {
        Self {
            values: Mutex::new(Some((admission, retention))),
        }
    }

    fn release(&self) {
        self.values
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }
}

impl ForwardingResponseLifetime {
    fn new(
        observation: Option<SharedForwardingObservation>,
        delivery_observation: Arc<ForwardingResponseDeliveryObservation>,
        admission: ForwardingAdmission,
        retention: ForwardingRetention,
        cancellation: ForwardingCancellation,
        terminal: ForwardingTerminalOwner,
    ) -> Self {
        let cancelled = cancellation.cancelled_owned();
        Self {
            observation,
            delivery_observation,
            resources: Arc::new(ForwardingResponseResources::new(admission, retention)),
            cancellation,
            cancelled,
            terminal: Some(terminal),
            terminal_finish: None,
        }
    }

    fn poll_cancelled(&mut self, context: &mut Context<'_>) -> Poll<()> {
        if self.cancellation.is_cancelled() {
            Poll::Ready(())
        } else {
            self.cancelled.as_mut().poll(context)
        }
    }

    fn observe_body(&mut self, bytes: &[u8]) {
        if let Some(observation) = self.observation.as_ref() {
            observation.response_body(bytes);
        }
    }

    fn observe_trailers(&mut self, trailers: &[HeaderField]) {
        if let Some(observation) = self.observation.as_ref() {
            observation.response_trailers(trailers);
        }
    }

    /// Reports upstream source completion exactly once, independent of
    /// downstream delivery.
    fn observe_source_complete(&self, outcome: ForwardingSourceOutcome) {
        if let Some(observation) = self.observation.as_ref() {
            observation.response_source_complete(outcome);
        }
    }

    /// Reports the fate of the selected upstream response exactly once.
    fn observe_delivery_complete(&self, outcome: ForwardingDeliveryOutcome) {
        self.delivery_observation.source_complete(outcome);
    }

    fn resources(&self) -> Arc<ForwardingResponseResources> {
        Arc::clone(&self.resources)
    }

    fn poll_terminal(
        &mut self,
        context: &mut Context<'_>,
        outcome: ForwardingTerminalOutcome,
    ) -> Poll<Result<(), RuntimeError>> {
        if self.terminal_finish.is_none() {
            let Some(terminal) = self.terminal.as_mut() else {
                return Poll::Ready(Err(RuntimeError::ServiceFailure));
            };
            let finish = match terminal.begin_finish(outcome) {
                Ok(finish) => finish,
                Err(error) => return Poll::Ready(Err(error)),
            };
            self.terminal_finish = Some(finish);
        }
        let Some(finish) = self.terminal_finish.as_mut() else {
            return Poll::Ready(Err(RuntimeError::ServiceFailure));
        };
        let result = match finish.as_mut().poll(context) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(result) => result,
        };
        self.terminal_finish.take();
        if result.is_ok()
            && let Some(terminal) = self.terminal.as_mut()
        {
            terminal.complete();
        }
        self.terminal.take();
        Poll::Ready(result)
    }
}

#[derive(Clone, Copy)]
enum ForwardingDeliveryObservationState {
    Pending(Option<ForwardingDeliveryOutcome>),
    SourceSelected,
    EffectiveSelected,
}

/// Serializes source completion with finite-response selection.
///
/// A response starts pending so a fast source cannot publish upstream
/// provenance before the routing layer determines whether a finite processor
/// will select that source or a synthesized response. Non-finite routes select
/// the source explicitly. Dropping a still-pending body terminates the exchange
/// rather than losing its canonical delivery observation.
struct ForwardingResponseDeliveryObservation {
    observation: Option<SharedForwardingObservation>,
    state: Mutex<ForwardingDeliveryObservationState>,
}

impl ForwardingResponseDeliveryObservation {
    fn new(observation: Option<SharedForwardingObservation>) -> Self {
        Self {
            observation,
            state: Mutex::new(ForwardingDeliveryObservationState::Pending(None)),
        }
    }

    fn source_complete(&self, outcome: ForwardingDeliveryOutcome) {
        let emit = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match *state {
                ForwardingDeliveryObservationState::Pending(None) => {
                    *state = ForwardingDeliveryObservationState::Pending(Some(outcome));
                    None
                }
                ForwardingDeliveryObservationState::SourceSelected => Some(outcome),
                ForwardingDeliveryObservationState::Pending(Some(_))
                | ForwardingDeliveryObservationState::EffectiveSelected => None,
            }
        };
        if let (Some(observation), Some(outcome)) = (self.observation.as_ref(), emit) {
            observation.delivery_complete(outcome);
        }
    }

    fn select_source(&self) {
        let emit = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match *state {
                ForwardingDeliveryObservationState::Pending(outcome) => {
                    *state = ForwardingDeliveryObservationState::SourceSelected;
                    outcome
                }
                ForwardingDeliveryObservationState::SourceSelected
                | ForwardingDeliveryObservationState::EffectiveSelected => None,
            }
        };
        if let (Some(observation), Some(outcome)) = (self.observation.as_ref(), emit) {
            observation.delivery_complete(outcome);
        }
    }

    fn select_effective(&self, completion: ForwardingDeliveryCompletion) {
        let emit = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match *state {
                ForwardingDeliveryObservationState::Pending(_) => {
                    *state = ForwardingDeliveryObservationState::EffectiveSelected;
                    true
                }
                ForwardingDeliveryObservationState::SourceSelected
                | ForwardingDeliveryObservationState::EffectiveSelected => false,
            }
        };
        if emit && let Some(observation) = self.observation.as_ref() {
            observation.delivery_complete_with_provenance(completion);
        }
    }

    /// Releases the pending delivery slot without a record: a locally
    /// selected response will report the exchange terminal instead.
    fn relinquish(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*state, ForwardingDeliveryObservationState::Pending(_)) {
            *state = ForwardingDeliveryObservationState::EffectiveSelected;
        }
    }

    fn abandon_pending(&self) {
        let emit = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let ForwardingDeliveryObservationState::Pending(source_outcome) = *state else {
                return;
            };
            *state = ForwardingDeliveryObservationState::EffectiveSelected;
            Some(match source_outcome {
                Some(ForwardingDeliveryOutcome::DeliveryFailed) => {
                    ForwardingDeliveryOutcome::DeliveryFailed
                }
                Some(
                    ForwardingDeliveryOutcome::Delivered
                    | ForwardingDeliveryOutcome::DownstreamCancelled,
                )
                | None => ForwardingDeliveryOutcome::DownstreamCancelled,
            })
        };
        if let (Some(observation), Some(outcome)) = (self.observation.as_ref(), emit) {
            observation.delivery_complete(outcome);
        }
    }
}

#[derive(Clone, Copy)]
struct ResponseLimits {
    wire_bytes: u64,
    chunk_bytes: usize,
    trailer_count: u64,
    trailer_bytes: u64,
    idle_millis: u64,
}

pub(crate) struct ForwardingResponsePreparation {
    header_policy: crate::HttpIngressHeaderPolicy,
    clock: Arc<dyn Clock>,
    absolute_deadline_millis: u64,
    idle_deadline_millis: u64,
    limits: ResponseLimits,
    declared_over_limit: bool,
}

impl ForwardingResponsePreparation {
    pub(crate) fn with_header_policy(
        mut self,
        header_policy: crate::HttpIngressHeaderPolicy,
    ) -> Self {
        self.header_policy = header_policy;
        self
    }
}

pub(crate) trait UpstreamResponseBody: Send + Unpin {
    fn size_hint(&self) -> http_body::SizeHint;

    fn poll_data_only(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Bytes, ()>>>;

    fn poll_ordered_trailers(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<AccessRuntimeResponseTrailers>, ()>>;
}

impl UpstreamResponseBody for Incoming {
    fn size_hint(&self) -> http_body::SizeHint {
        http_body::Body::size_hint(self)
    }

    fn poll_data_only(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Bytes, ()>>> {
        Incoming::poll_data_only(self, context)
            .map(|item| item.map(|result| result.map_err(|_| ())))
    }

    fn poll_ordered_trailers(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<AccessRuntimeResponseTrailers>, ()>> {
        Incoming::poll_ordered_trailers(self, context).map_err(|_| ())
    }
}

#[cfg(test)]
impl UpstreamResponseBody for crate::test_body::TestBody {
    fn size_hint(&self) -> http_body::SizeHint {
        http_body::Body::size_hint(self)
    }

    fn poll_data_only(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Bytes, ()>>> {
        crate::test_body::TestBody::poll_data_only(self, context)
            .map(|item| item.map(|result| result.map_err(|_| ())))
    }

    fn poll_ordered_trailers(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<AccessRuntimeResponseTrailers>, ()>> {
        crate::test_body::TestBody::poll_ordered_trailers(self, context).map_err(|_| ())
    }
}

enum TrailerState {
    Unpolled,
    Ready(Option<Vec<HeaderField>>),
    Delivered,
}

/// Private bounded upstream source retained until downstream end publication.
///
/// Trailer polling joins the private connection driver but does not record
/// terminal success. The response actor publishes downstream EOF or trailers
/// before it starts the single successful terminal operation.
#[allow(clippy::struct_excessive_bools)]
struct ForwardingResponseSource {
    header_policy: crate::HttpIngressHeaderPolicy,
    body: Option<Box<dyn UpstreamResponseBody>>,
    driver: ForwardingResponseDriver,
    clock: Arc<dyn Clock>,
    absolute_deadline_millis: u64,
    idle_deadline_millis: u64,
    absolute_timer: BoxFuture<'static, ()>,
    absolute_deadline_reached: bool,
    idle_timer: BoxFuture<'static, ()>,
    limits: ResponseLimits,
    response_body_accounting: Arc<dyn BodyStorageAccounting>,
    lifetime: Option<ForwardingResponseLifetime>,
    pending_data: Option<Bytes>,
    observed_wire_bytes: u64,
    consecutive_empty_frames: u64,
    data_done: bool,
    trailers: TrailerState,
    driver_complete: bool,
    driver_drain_timer: Option<BoxFuture<'static, ()>>,
    driver_drain_expired: bool,
    terminal_error: Option<RuntimeError>,
    terminal_outcome: ForwardingTerminalOutcome,
    lifecycle: Option<crate::HttpTerminalLifecycle>,
    request_body_errors: Option<RequestBodyErrorState>,
    declared_over_limit: bool,
}

impl ForwardingResponseSource {
    pub(crate) fn prepare<B: UpstreamResponseBody>(
        body: &B,
        policy: ResponsePolicy,
        clock: Arc<dyn Clock>,
        absolute_deadline_millis: u64,
    ) -> Result<ForwardingResponsePreparation, RuntimeError> {
        let now = clock.monotonic_millis();
        let limits = policy.limits();
        let chunk_bytes =
            usize::try_from(limits.chunk_bytes()).map_err(|_| RuntimeError::LimitExceeded)?;
        if absolute_deadline_millis <= now || chunk_bytes == 0 {
            return Err(RuntimeError::DeadlineExceeded);
        }
        let idle_millis = policy.idle_ms();
        let idle_deadline_millis = now
            .saturating_add(idle_millis)
            .min(absolute_deadline_millis);
        let declared_over_limit = body
            .size_hint()
            .exact()
            .is_some_and(|bytes| bytes > limits.wire_bytes());
        Ok(ForwardingResponsePreparation {
            header_policy: crate::HttpIngressHeaderPolicy::default(),
            clock,
            absolute_deadline_millis,
            idle_deadline_millis,
            limits: ResponseLimits {
                wire_bytes: limits.wire_bytes(),
                chunk_bytes,
                trailer_count: limits.trailer_count(),
                trailer_bytes: limits.trailer_bytes(),
                idle_millis,
            },
            declared_over_limit,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn new<B: UpstreamResponseBody + 'static>(
        body: B,
        driver: ForwardingResponseDriver,
        preparation: ForwardingResponsePreparation,
        observation: Option<SharedForwardingObservation>,
        admission: ForwardingAdmission,
        retention: ForwardingRetention,
        cancellation: ForwardingCancellation,
        mut terminal: ForwardingTerminalOwner,
        request_body_errors: Option<RequestBodyErrorState>,
    ) -> Self {
        let ForwardingResponsePreparation {
            header_policy,
            clock,
            absolute_deadline_millis,
            idle_deadline_millis,
            limits,
            declared_over_limit,
        } = preparation;
        let absolute_timer = clock.sleep_until(absolute_deadline_millis);
        let idle_timer = clock.sleep_until(idle_deadline_millis);
        let response_body_accounting = admission.response_body_accounting();
        let lifecycle = terminal.take_lifecycle();
        Self {
            header_policy,
            body: Some(Box::new(body)),
            driver,
            clock,
            absolute_deadline_millis,
            idle_deadline_millis,
            absolute_timer,
            absolute_deadline_reached: false,
            idle_timer,
            limits,
            response_body_accounting,
            lifetime: Some(ForwardingResponseLifetime::new(
                observation.clone(),
                Arc::new(ForwardingResponseDeliveryObservation::new(observation)),
                admission,
                retention,
                cancellation,
                terminal,
            )),
            pending_data: None,
            observed_wire_bytes: 0,
            consecutive_empty_frames: 0,
            data_done: false,
            trailers: TrailerState::Unpolled,
            driver_complete: false,
            driver_drain_timer: None,
            driver_drain_expired: false,
            terminal_error: None,
            terminal_outcome: ForwardingTerminalOutcome::Failed,
            lifecycle,
            request_body_errors,
            declared_over_limit,
        }
    }

    fn resources(&self) -> Option<Arc<ForwardingResponseResources>> {
        self.lifetime
            .as_ref()
            .map(ForwardingResponseLifetime::resources)
    }

    fn delivery_observation(&self) -> Arc<ForwardingResponseDeliveryObservation> {
        Arc::clone(
            &self
                .lifetime
                .as_ref()
                .expect("an active response source owns its lifetime")
                .delivery_observation,
        )
    }

    async fn terminate(
        &mut self,
        error: RuntimeError,
        outcome: ForwardingTerminalOutcome,
    ) -> RuntimeError {
        self.terminal_outcome = outcome;
        std::future::poll_fn(|context| self.fail(context, error)).await
    }

    fn pending_failure_or(
        &self,
        error: RuntimeError,
        outcome: ForwardingTerminalOutcome,
    ) -> (RuntimeError, ForwardingTerminalOutcome) {
        self.terminal_error
            .map_or((error, outcome), |error| (error, self.terminal_outcome))
    }

    /// Polls one nonempty bounded response-body chunk.
    ///
    /// A source transport frame larger than the configured chunk bound is
    /// returned in allocation-sharing slices. The original frame is counted
    /// against the wire limit exactly once.
    pub fn poll_data(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<ForwardingResponseChunk>, RuntimeError>> {
        if self.terminal_error.is_some() {
            return self.poll_terminal_join(context).map(Err);
        }
        if let Poll::Ready((error, outcome)) = self.poll_absolute_or_cancelled(context) {
            self.terminal_outcome = outcome;
            if matches!(outcome, ForwardingTerminalOutcome::Cancelled) {
                self.close_lifecycle(crate::HttpTerminalCause::Cancelled);
            } else {
                self.close_lifecycle_at(
                    crate::HttpTerminalCause::RequestTimeout,
                    self.absolute_deadline_millis,
                );
            }
            return self.fail(context, error).map(Err);
        }
        if let Some(bytes) = self.next_data_slice() {
            let chunk = match self.ready_chunk(&bytes) {
                Ok(chunk) => chunk,
                Err(error) => return self.fail(context, error).map(Err),
            };
            self.observe_data(chunk.as_bytes());
            return Poll::Ready(Ok(Some(chunk)));
        }
        if self.data_done {
            return Poll::Ready(Ok(None));
        }
        if let Poll::Ready(error) = self.poll_idle(context) {
            self.close_lifecycle_at(
                crate::HttpTerminalCause::ResponseBodyIdleTimeout,
                self.idle_deadline_millis,
            );
            return self.fail(context, error).map(Err);
        }
        if let Poll::Ready(Err(error)) = self.poll_driver(context) {
            return self.fail(context, error).map(Err);
        }
        for _ in 0..MAX_INTERNAL_RESPONSE_EVENTS_PER_POLL {
            let Some(body) = self.body.as_mut() else {
                self.data_done = true;
                return Poll::Ready(Ok(None));
            };
            match Pin::new(body.as_mut()).poll_data_only(context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(bytes))) if bytes.is_empty() => {
                    self.consecutive_empty_frames = self.consecutive_empty_frames.saturating_add(1);
                    if self.consecutive_empty_frames > MAX_CONSECUTIVE_EMPTY_RESPONSE_FRAMES {
                        return self.fail(context, RuntimeError::LimitExceeded).map(Err);
                    }
                }
                Poll::Ready(Some(Ok(bytes))) => {
                    if let Err(error) = self.admit_data(bytes) {
                        return self.fail(context, error).map(Err);
                    }
                    self.consecutive_empty_frames = 0;
                    let Some(bytes) = self.next_data_slice() else {
                        return self.fail(context, RuntimeError::ServiceFailure).map(Err);
                    };
                    let chunk = match self.ready_chunk(&bytes) {
                        Ok(chunk) => chunk,
                        Err(error) => return self.fail(context, error).map(Err),
                    };
                    self.observe_data(chunk.as_bytes());
                    return Poll::Ready(Ok(Some(chunk)));
                }
                Poll::Ready(Some(Err(()))) => {
                    return self.fail(context, RuntimeError::ServiceFailure).map(Err);
                }
                Poll::Ready(None) => {
                    self.data_done = true;
                    return Poll::Ready(Ok(None));
                }
            }
        }
        context.waker().wake_by_ref();
        Poll::Pending
    }

    /// Polls the optional sanitized final response trailers after data EOF.
    ///
    /// Trailer limits are applied before hop-by-hop cleanup so stripped fields
    /// cannot bypass the checked count or byte ceilings. Completion also joins
    /// the private connection driver before releasing exchange resources.
    #[cfg(test)]
    pub fn poll_trailers(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<Vec<HeaderField>>, RuntimeError>> {
        match self.poll_trailers_ready(context) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        self.poll_completed_driver(context)
    }

    fn poll_trailers_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), RuntimeError>> {
        if self.terminal_error.is_some() {
            return self.poll_terminal_join(context).map(Err);
        }
        if !self.data_done {
            return Poll::Ready(Err(RuntimeError::InvalidInput));
        }
        if !matches!(self.trailers, TrailerState::Unpolled) {
            return Poll::Ready(Ok(()));
        }
        if let Poll::Ready((error, outcome)) = self.poll_absolute_or_cancelled(context) {
            self.terminal_outcome = outcome;
            if matches!(outcome, ForwardingTerminalOutcome::Cancelled) {
                self.close_lifecycle(crate::HttpTerminalCause::Cancelled);
            } else {
                self.close_lifecycle_at(
                    crate::HttpTerminalCause::RequestTimeout,
                    self.absolute_deadline_millis,
                );
            }
            return self.fail(context, error).map(Err);
        }
        if let Poll::Ready(error) = self.poll_idle(context) {
            self.close_lifecycle_at(
                crate::HttpTerminalCause::ResponseBodyIdleTimeout,
                self.idle_deadline_millis,
            );
            return self.fail(context, error).map(Err);
        }
        let trailers = match self.body.as_mut() {
            Some(body) => match Pin::new(body.as_mut()).poll_ordered_trailers(context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(trailers)) => trailers,
                Poll::Ready(Err(())) => {
                    return self.fail(context, RuntimeError::ServiceFailure).map(Err);
                }
            },
            None => None,
        };
        self.body.take();
        let trailers = match trailers {
            Some(trailers) => match self.admit_and_sanitize_trailers(trailers) {
                Ok(trailers) => Some(trailers),
                Err(error) => return self.fail(context, error).map(Err),
            },
            None => None,
        };
        if let Some(lifetime) = self.lifetime.as_mut() {
            if let Some(trailers) = trailers.as_ref() {
                lifetime.observe_trailers(trailers);
            }
            // The complete upstream source has now been consumed; usage
            // accounting learns this before any downstream delivery outcome.
            lifetime.observe_source_complete(ForwardingSourceOutcome::Complete);
        }
        self.trailers = TrailerState::Ready(trailers);
        // The complete upstream body and accepted trailers are now private
        // Runtime state. Allow this one-request H2 origin connection to drain
        // naturally; the bounded completed-driver timer remains the forced
        // cleanup fallback.
        self.driver.mark_h2_response_complete();
        let cleanup_deadline = self
            .clock
            .monotonic_millis()
            .saturating_add(COMPLETED_DRIVER_DRAIN_MILLIS)
            .min(self.absolute_deadline_millis);
        self.driver_drain_timer = Some(self.clock.sleep_until(cleanup_deadline));
        Poll::Ready(Ok(()))
    }

    fn poll_completed_driver(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<Vec<HeaderField>>, RuntimeError>> {
        if self.terminal_error.is_some() {
            return self.poll_terminal_join(context).map(Err);
        }
        if matches!(self.trailers, TrailerState::Delivered) {
            return Poll::Ready(Ok(None));
        }
        if matches!(self.trailers, TrailerState::Unpolled) {
            return Poll::Ready(Err(RuntimeError::InvalidInput));
        }
        if self.poll_cancelled(context) {
            self.terminal_outcome = ForwardingTerminalOutcome::Cancelled;
            return self.fail(context, RuntimeError::ServiceFailure).map(Err);
        }
        if self.driver_drain_expired {
            return match self.poll_driver(context) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(error)) => self.fail(context, error).map(Err),
                Poll::Ready(Ok(())) => self.poll_completed_trailers(context),
            };
        }
        match self.poll_driver(context) {
            Poll::Ready(Err(error)) => self.fail(context, error).map(Err),
            Poll::Ready(Ok(())) => self.poll_completed_trailers(context),
            Poll::Pending if self.poll_drain_timer(context) => {
                self.driver_drain_expired = true;
                self.driver.begin_completed_cleanup_fallback();
                match self.poll_driver(context) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(error)) => self.fail(context, error).map(Err),
                    Poll::Ready(Ok(())) => self.poll_completed_trailers(context),
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Whether the completed driver's drain timer has fired. A fired timer
    /// is dropped, never polled again: it is the product clock's future.
    fn poll_drain_timer(&mut self, context: &mut Context<'_>) -> bool {
        let fired = self
            .driver_drain_timer
            .as_mut()
            .is_some_and(|timer| timer.as_mut().poll(context).is_ready());
        if fired {
            self.driver_drain_timer = None;
        }
        fired
    }

    /// Drains an H2 driver after the response source has reached a checked end.
    /// Failures from the still-independent request half are cleanup-only here:
    /// they cannot revoke the already-complete response half.
    fn poll_completed_h2_driver_cleanup(&mut self, context: &mut Context<'_>) -> Poll<()> {
        if self.driver_drain_expired {
            // The driver is aborted; only its end is still awaited.
            return self.poll_driver(context).map(|_| ());
        }
        match self.poll_driver(context) {
            Poll::Ready(_) => Poll::Ready(()),
            Poll::Pending if self.poll_drain_timer(context) => {
                self.driver.begin_completed_cleanup_fallback();
                self.driver_drain_expired = true;
                match self.poll_driver(context) {
                    Poll::Ready(_) => Poll::Ready(()),
                    Poll::Pending => Poll::Pending,
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_completed_trailers(
        &mut self,
        _context: &mut Context<'_>,
    ) -> Poll<Result<Option<Vec<HeaderField>>, RuntimeError>> {
        let trailers = match std::mem::replace(&mut self.trailers, TrailerState::Delivered) {
            TrailerState::Ready(trailers) => trailers,
            TrailerState::Unpolled | TrailerState::Delivered => None,
        };
        Poll::Ready(Ok(trailers))
    }

    async fn complete(&mut self) -> Result<(), RuntimeError> {
        if let Some(error) = self.terminal_error {
            return Err(error);
        }
        if self.lifetime.is_none() {
            return Ok(());
        }
        let deadline = self.clock.sleep_until(self.absolute_deadline_millis);
        let terminal = std::future::poll_fn(|context| {
            self.poll_terminal(context, ForwardingTerminalOutcome::Completed)
        });
        tokio::pin!(terminal, deadline);
        let completion = tokio::select! {
            biased;
            result = &mut terminal => CompletionResult::Terminal(result),
            () = &mut deadline => CompletionResult::Deadline,
        };
        let result = match completion {
            CompletionResult::Terminal(Ok(())) => {
                self.close_lifecycle(crate::HttpTerminalCause::Completed);
                Ok(())
            }
            CompletionResult::Terminal(Err(error)) => {
                self.close_lifecycle(crate::HttpTerminalCause::LocalError);
                Err(error)
            }
            CompletionResult::Deadline => {
                self.close_lifecycle_at(
                    crate::HttpTerminalCause::RequestTimeout,
                    self.absolute_deadline_millis,
                );
                Err(RuntimeError::DeadlineExceeded)
            }
        };
        if let Some(lifetime) = self.lifetime.as_ref() {
            lifetime.observe_source_complete(ForwardingSourceOutcome::Complete);
            lifetime.observe_delivery_complete(if result.is_ok() {
                ForwardingDeliveryOutcome::Delivered
            } else {
                ForwardingDeliveryOutcome::DeliveryFailed
            });
        }
        if let Err(error) = result {
            self.terminal_error = Some(error);
        }
        self.lifetime.take();
        result
    }

    fn observe_data(&mut self, bytes: &[u8]) {
        if let Some(lifetime) = self.lifetime.as_mut() {
            lifetime.observe_body(bytes);
        }
    }

    fn ready_chunk(&self, bytes: &[u8]) -> Result<ForwardingResponseChunk, RuntimeError> {
        let Some(lifetime) = self.lifetime.as_ref() else {
            return Err(RuntimeError::ServiceFailure);
        };
        Ok(ForwardingResponseChunk::new(
            copy_charged_response_chunk(bytes, &self.response_body_accounting)?,
            lifetime.resources(),
        ))
    }

    fn next_data_slice(&mut self) -> Option<Bytes> {
        let pending = self.pending_data.as_mut()?;
        if pending.len() > self.limits.chunk_bytes {
            return Some(pending.split_to(self.limits.chunk_bytes));
        }
        self.pending_data.take()
    }

    fn admit_data(&mut self, bytes: Bytes) -> Result<(), RuntimeError> {
        let frame_bytes = u64::try_from(bytes.len()).map_err(|_| RuntimeError::LimitExceeded)?;
        self.observed_wire_bytes = self
            .observed_wire_bytes
            .checked_add(frame_bytes)
            .ok_or(RuntimeError::LimitExceeded)?;
        if self.observed_wire_bytes > self.limits.wire_bytes {
            return Err(RuntimeError::LimitExceeded);
        }
        self.reset_idle_deadline();
        self.pending_data = Some(bytes);
        Ok(())
    }

    fn admit_and_sanitize_trailers(
        &mut self,
        trailers: AccessRuntimeResponseTrailers,
    ) -> Result<Vec<HeaderField>, RuntimeError> {
        let fields = neutral_and_sanitize_response_trailers_with_policy(
            trailers,
            self.limits.trailer_count,
            self.limits.trailer_bytes,
            &self.header_policy,
        )?;
        if !fields.is_empty() {
            self.reset_idle_deadline();
        }
        Ok(fields)
    }

    fn reset_idle_deadline(&mut self) {
        let now = self.clock.monotonic_millis();
        self.idle_deadline_millis = now
            .saturating_add(self.limits.idle_millis)
            .min(self.absolute_deadline_millis);
        self.idle_timer = self.clock.sleep_until(self.idle_deadline_millis);
    }

    fn poll_absolute_or_cancelled(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<(RuntimeError, ForwardingTerminalOutcome)> {
        if self.poll_cancelled(context) {
            return Poll::Ready((
                RuntimeError::ServiceFailure,
                ForwardingTerminalOutcome::Cancelled,
            ));
        }
        if self.poll_absolute_deadline_reached(context) {
            return Poll::Ready((
                RuntimeError::DeadlineExceeded,
                ForwardingTerminalOutcome::Failed,
            ));
        }
        Poll::Pending
    }

    fn poll_cancelled(&mut self, context: &mut Context<'_>) -> bool {
        self.lifetime
            .as_mut()
            .is_some_and(|lifetime| lifetime.poll_cancelled(context).is_ready())
    }

    fn poll_idle(&mut self, context: &mut Context<'_>) -> Poll<RuntimeError> {
        if self.clock.monotonic_millis() >= self.idle_deadline_millis
            || self.idle_timer.as_mut().poll(context).is_ready()
        {
            Poll::Ready(RuntimeError::DeadlineExceeded)
        } else {
            Poll::Pending
        }
    }

    fn poll_terminal(
        &mut self,
        context: &mut Context<'_>,
        outcome: ForwardingTerminalOutcome,
    ) -> Poll<Result<(), RuntimeError>> {
        self.lifetime
            .as_mut()
            .map_or(Poll::Ready(Ok(())), |lifetime| {
                lifetime.poll_terminal(context, outcome)
            })
    }

    fn poll_driver(&mut self, context: &mut Context<'_>) -> Poll<Result<(), RuntimeError>> {
        if self.driver_complete {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = self
            .request_body_errors
            .as_ref()
            .and_then(RequestBodyErrorState::take)
        {
            return Poll::Ready(Err(error));
        }
        match self.driver.poll(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                if let Some(error) = self
                    .request_body_errors
                    .as_ref()
                    .and_then(RequestBodyErrorState::take)
                {
                    return Poll::Ready(Err(error));
                }
                self.driver_complete = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(())) => Poll::Ready(Err(self
                .request_body_errors
                .as_ref()
                .and_then(RequestBodyErrorState::take)
                .unwrap_or(RuntimeError::ServiceFailure))),
        }
    }

    fn fail(&mut self, context: &mut Context<'_>, error: RuntimeError) -> Poll<RuntimeError> {
        self.close_lifecycle(default_response_terminal_cause(
            error,
            self.terminal_outcome,
        ));
        if self.terminal_error.is_none()
            && let Some(lifetime) = self.lifetime.as_ref()
        {
            lifetime
                .observe_source_complete(source_outcome_for_failure(error, self.terminal_outcome));
            lifetime.observe_delivery_complete(
                if matches!(self.terminal_outcome, ForwardingTerminalOutcome::Cancelled) {
                    ForwardingDeliveryOutcome::DownstreamCancelled
                } else {
                    ForwardingDeliveryOutcome::DeliveryFailed
                },
            );
        }
        self.terminal_error.get_or_insert(error);
        self.body.take();
        self.pending_data.take();
        self.trailers = TrailerState::Delivered;
        self.driver.abort();
        self.poll_terminal_join(context)
    }

    fn poll_terminal_join(&mut self, context: &mut Context<'_>) -> Poll<RuntimeError> {
        self.driver.abort();
        if self.driver.poll(context).is_pending() {
            // Keep the absolute timer registered while the aborted task set
            // joins, but never publish the terminal ahead of transport release.
            let _ = self.poll_absolute_deadline_reached(context);
            return Poll::Pending;
        }
        if self
            .poll_terminal(context, self.terminal_outcome)
            .is_ready()
        {
            self.lifetime.take();
            return Poll::Ready(self.terminal_error.unwrap_or(RuntimeError::ServiceFailure));
        }
        if self.poll_absolute_deadline_reached(context) {
            self.lifetime.take();
            return Poll::Ready(self.terminal_error.unwrap_or(RuntimeError::ServiceFailure));
        }
        Poll::Pending
    }

    fn poll_absolute_deadline_reached(&mut self, context: &mut Context<'_>) -> bool {
        if !self.absolute_deadline_reached {
            self.absolute_deadline_reached = self.clock.monotonic_millis()
                >= self.absolute_deadline_millis
                || self.absolute_timer.as_mut().poll(context).is_ready();
        }
        self.absolute_deadline_reached
    }

    fn close_lifecycle(&mut self, cause: crate::HttpTerminalCause) {
        if let Some(lifecycle) = self.lifecycle.take() {
            lifecycle.close(cause);
        }
    }

    fn close_lifecycle_at(&mut self, cause: crate::HttpTerminalCause, at_millis: u64) {
        if let Some(lifecycle) = self.lifecycle.take() {
            lifecycle.close_at(cause, at_millis);
        }
    }
}

/// Maps a terminal source failure to the upstream source outcome.
///
/// Cancellation means the runtime stopped consuming the source; a byte or
/// storage bound cut it; anything else is a transport or framing failure.
const fn source_outcome_for_failure(
    error: RuntimeError,
    outcome: ForwardingTerminalOutcome,
) -> ForwardingSourceOutcome {
    if matches!(outcome, ForwardingTerminalOutcome::Cancelled) {
        return ForwardingSourceOutcome::PolicyCancelled;
    }
    match error {
        RuntimeError::LimitExceeded | RuntimeError::BodyStorageCharge(_) => {
            ForwardingSourceOutcome::Truncated
        }
        _ => ForwardingSourceOutcome::TransportFailure,
    }
}

const fn default_response_terminal_cause(
    error: RuntimeError,
    outcome: ForwardingTerminalOutcome,
) -> crate::HttpTerminalCause {
    if matches!(outcome, ForwardingTerminalOutcome::Cancelled) {
        return crate::HttpTerminalCause::Cancelled;
    }
    match error {
        RuntimeError::DeadlineExceeded => crate::HttpTerminalCause::RequestTimeout,
        RuntimeError::RequestBodyIdleDeadlineExceeded => {
            crate::HttpTerminalCause::RequestBodyIdleTimeout
        }
        RuntimeError::LimitExceeded | RuntimeError::BodyStorageCharge(_) => {
            crate::HttpTerminalCause::ResourceRejected
        }
        RuntimeError::PartialBody | RuntimeError::RequestRejected => {
            crate::HttpTerminalCause::RequestRejected
        }
        RuntimeError::ServiceFailure => crate::HttpTerminalCause::UpstreamError,
        _ => crate::HttpTerminalCause::LocalError,
    }
}

#[derive(Clone, Default)]
struct ForwardingResponseErrorState(Arc<Mutex<Option<RuntimeError>>>);

impl ForwardingResponseErrorState {
    fn record(&self, error: RuntimeError) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert(error);
    }

    fn get(&self) -> Option<RuntimeError> {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

enum PublishedTrailerState {
    Unpolled,
    Ready(Option<Vec<HeaderField>>),
    Delivered,
}

/// Runtime-owned bounded response receiver with a transport-neutral polling API.
///
/// A private actor continues enforcing origin and downstream-backpressure
/// deadlines even while the caller is not polling this receiver. Data EOF does
/// not complete the receiver contract; callers must poll trailers as well.
#[allow(clippy::struct_excessive_bools)]
pub struct ForwardingResponseBody {
    body: PublishedResponseBody,
    resources: Option<Arc<ForwardingResponseResources>>,
    delivery: Option<Arc<ForwardingResponseDeliveryTracker>>,
    cancel: Option<oneshot::Sender<ForwardResponseStop>>,
    data_eof: oneshot::Receiver<()>,
    data_eof_resolved: bool,
    data_eof_seen: bool,
    actor_completion: Option<oneshot::Receiver<Result<(), RuntimeError>>>,
    actor_completion_result: Option<Result<(), RuntimeError>>,
    errors: ForwardingResponseErrorState,
    terminal_error: Option<RuntimeError>,
    deferred_error: Option<RuntimeError>,
    data_done: bool,
    trailers: PublishedTrailerState,
    published_trailers: oneshot::Receiver<Result<Option<Vec<Vec<u8>>>, RuntimeError>>,
    delivery_observation: Arc<ForwardingResponseDeliveryObservation>,
    early_h2_end: bool,
    ordinary_final_delivery: Option<ForwardingResponseFinalDisposition>,
}

impl ForwardingResponseBody {
    pub(crate) fn select_source_delivery_observation(&self) {
        self.delivery_observation.select_source();
    }

    pub(crate) fn observe_selected_delivery(&self, completion: ForwardingDeliveryCompletion) {
        self.delivery_observation.select_effective(completion);
    }

    /// Hands the exchange delivery terminal to a locally selected response.
    pub(crate) fn relinquish_delivery_observation(&self) {
        self.delivery_observation.relinquish();
    }

    pub(crate) fn fail_delivery(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(ForwardResponseStop::Failed);
        }
    }

    /// Builds a real bounded forwarding body for response-stream adapter tests.
    ///
    /// The returned counter advances only after each body chunk has entered the
    /// one-frame publication channel, so tests can assert that an unpolled
    /// consumer applies backpressure to the producer.
    #[cfg(test)]
    pub(crate) fn for_stream_response_test(
        chunks: Vec<Vec<u8>>,
        trailers: Option<Vec<Vec<u8>>>,
    ) -> (Self, Arc<AtomicUsize>) {
        let resources = Arc::new(ForwardingResponseResources::new(
            ForwardingAdmission::for_test(()),
            ForwardingRetention::for_test(()),
        ));
        let (mut sender, body) = Channel::new(PUBLISHED_BODY_BUFFER_FRAMES);
        let (published_trailers, published_trailers_receiver) = oneshot::channel();
        let (cancel, _cancelled) = oneshot::channel();
        let (data_eof, data_eof_receiver) = oneshot::channel();
        let (actor_completion, actor_completion_receiver) = oneshot::channel();
        let published_chunks = Arc::new(AtomicUsize::new(0));
        let actor_published_chunks = Arc::clone(&published_chunks);
        drop(tokio::spawn(async move {
            for chunk in chunks {
                if sender.send_data(Bytes::from(chunk)).await.is_err() {
                    return;
                }
                actor_published_chunks.fetch_add(1, Ordering::Release);
            }
            drop(sender);
            let _ = data_eof.send(());
            let _ = published_trailers.send(Ok(trailers));
            let _ = actor_completion.send(Ok(()));
        }));

        (
            Self {
                body,
                resources: Some(resources),
                delivery: None,
                cancel: Some(cancel),
                data_eof: data_eof_receiver,
                data_eof_resolved: false,
                data_eof_seen: false,
                actor_completion: Some(actor_completion_receiver),
                actor_completion_result: None,
                errors: ForwardingResponseErrorState::default(),
                terminal_error: None,
                deferred_error: None,
                data_done: false,
                trailers: PublishedTrailerState::Unpolled,
                published_trailers: published_trailers_receiver,
                delivery_observation: Arc::new(ForwardingResponseDeliveryObservation::new(None)),
                early_h2_end: false,
                ordinary_final_delivery: None,
            },
            published_chunks,
        )
    }

    #[cfg(test)]
    pub(crate) fn test_from_chunks(chunks: Vec<Vec<u8>>) -> Self {
        Self::for_stream_response_test(chunks, None).0
    }

    pub(crate) fn prepare<B: UpstreamResponseBody>(
        body: &B,
        policy: ResponsePolicy,
        clock: Arc<dyn Clock>,
        absolute_deadline_millis: u64,
    ) -> Result<ForwardingResponsePreparation, RuntimeError> {
        ForwardingResponseSource::prepare(body, policy, clock, absolute_deadline_millis)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn<B: UpstreamResponseBody + 'static>(
        body: B,
        driver: ForwardingResponseDriver,
        preparation: ForwardingResponsePreparation,
        observation: Option<SharedForwardingObservation>,
        admission: ForwardingAdmission,
        retention: ForwardingRetention,
        cancellation: ForwardingCancellation,
        terminal: ForwardingTerminalOwner,
        request_body_errors: Option<RequestBodyErrorState>,
        mut downstream_abort: Option<Box<dyn ForwardingDownstreamAbort>>,
    ) -> Self {
        let early_h2_end = driver.has_h2_tasks();
        let mut source = ForwardingResponseSource::new(
            body,
            driver,
            preparation,
            observation,
            admission,
            retention,
            cancellation,
            terminal,
            request_body_errors,
        );
        let delivery_observation = source.delivery_observation();
        let resources = source
            .resources()
            .expect("a newly-created response source owns its lifetime resources");
        let declared_over_limit = source.declared_over_limit;
        let errors = ForwardingResponseErrorState::default();
        let actor_errors = errors.clone();
        let delivery = downstream_abort
            .as_ref()
            .map(|_| Arc::new(ForwardingResponseDeliveryTracker::new()));
        let actor_delivery = delivery.as_ref().map(Arc::clone);
        let (sender, body) = Channel::new(PUBLISHED_BODY_BUFFER_FRAMES);
        let (published_trailers, published_trailers_receiver) = oneshot::channel();
        let (cancel, cancelled) = oneshot::channel();
        let (data_eof, data_eof_receiver) = oneshot::channel();
        let (actor_completion, actor_completion_receiver) = oneshot::channel();

        if declared_over_limit {
            actor_errors.record(RuntimeError::LimitExceeded);
            if let Some(abort) = downstream_abort.take() {
                abort.abort();
            }
            sender.abort(RuntimeError::LimitExceeded);
            let cleanup_resources = Arc::clone(&resources);
            drop(tokio::spawn(async move {
                let _ = source
                    .terminate(
                        RuntimeError::LimitExceeded,
                        ForwardingTerminalOutcome::Failed,
                    )
                    .await;
                deactivate_delivery(actor_delivery.as_deref());
                cleanup_resources.release();
                let _ = actor_completion.send(Err(RuntimeError::LimitExceeded));
            }));
        } else {
            drop(tokio::spawn(run_forward_response_pump(
                source,
                sender,
                downstream_abort,
                cancelled,
                data_eof,
                actor_completion,
                actor_errors,
                Arc::clone(&resources),
                actor_delivery,
                published_trailers,
            )));
        }

        Self {
            body,
            resources: Some(resources),
            delivery,
            cancel: Some(cancel),
            data_eof: data_eof_receiver,
            data_eof_resolved: false,
            data_eof_seen: false,
            actor_completion: Some(actor_completion_receiver),
            actor_completion_result: None,
            errors,
            terminal_error: None,
            deferred_error: None,
            data_done: false,
            trailers: PublishedTrailerState::Unpolled,
            published_trailers: published_trailers_receiver,
            delivery_observation,
            early_h2_end,
            ordinary_final_delivery: None,
        }
    }

    /// Polls one nonempty bounded response-body chunk.
    pub fn poll_data(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<ForwardingResponseChunk>, RuntimeError>> {
        if let Some(error) = self.terminal_error {
            return Poll::Ready(Err(error));
        }
        if self.data_done {
            return Poll::Ready(Ok(None));
        }
        self.poll_data_eof(context);
        match Pin::new(&mut self.body).poll_frame(context) {
            Poll::Ready(Some(Ok(frame))) => {
                let Ok(bytes) = frame.into_data() else {
                    let error = RuntimeError::ServiceFailure;
                    self.terminal_error = Some(error);
                    self.cancel.take();
                    self.resources.take();
                    return Poll::Ready(Err(error));
                };
                let Some(resources) = self.resources.as_ref().map(Arc::clone) else {
                    let error = RuntimeError::ServiceFailure;
                    self.terminal_error = Some(error);
                    return Poll::Ready(Err(error));
                };
                let delivery = match self.delivery.as_ref().map(|tracker| tracker.take_next()) {
                    Some(None) => {
                        let error = RuntimeError::ServiceFailure;
                        self.terminal_error = Some(error);
                        self.cancel.take();
                        self.resources.take();
                        return Poll::Ready(Err(error));
                    }
                    Some(Some(delivery)) => Some(delivery),
                    None => None,
                };
                Poll::Ready(Ok(Some(ForwardingResponseChunk::delivered(
                    bytes, resources, delivery,
                ))))
            }
            Poll::Ready(Some(Err(_))) => {
                let error = self.errors.get().unwrap_or(RuntimeError::ServiceFailure);
                if self.data_eof_seen {
                    self.data_done = true;
                    self.deferred_error = Some(error);
                    return Poll::Ready(Ok(None));
                }
                self.terminal_error = Some(error);
                self.cancel.take();
                self.resources.take();
                Poll::Ready(Err(error))
            }
            Poll::Ready(None) => {
                self.data_done = true;
                Poll::Ready(Ok(None))
            }
            Poll::Pending if self.data_eof_seen => {
                self.data_done = true;
                Poll::Ready(Ok(None))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Polls the optional sanitized final response trailers after data EOF.
    pub fn poll_trailers(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<Vec<HeaderField>>, RuntimeError>> {
        match self.poll_end_metadata(context) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if matches!(self.trailers, PublishedTrailerState::Delivered) {
            return Poll::Ready(Ok(None));
        }
        match self.poll_actor_completion(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => {
                self.terminal_error = Some(error);
                self.cancel.take();
                self.resources.take();
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(())) => {
                let trailers =
                    match std::mem::replace(&mut self.trailers, PublishedTrailerState::Delivered) {
                        PublishedTrailerState::Ready(trailers) => trailers,
                        PublishedTrailerState::Unpolled | PublishedTrailerState::Delivered => None,
                    };
                self.cancel.take();
                self.resources.take();
                Poll::Ready(Ok(trailers))
            }
        }
    }

    pub(crate) fn poll_trailers_for_downstream(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<Vec<HeaderField>>, RuntimeError>> {
        if !self.early_h2_end {
            return self.poll_trailers(context);
        }
        match self.poll_end_metadata(context) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if matches!(self.trailers, PublishedTrailerState::Delivered) {
            return Poll::Ready(Ok(None));
        }
        let trailers = match &mut self.trailers {
            PublishedTrailerState::Ready(trailers) => trailers.take(),
            PublishedTrailerState::Unpolled | PublishedTrailerState::Delivered => None,
        };
        match self.handoff_final_delivery() {
            Ok(disposition) => {
                self.ordinary_final_delivery = Some(disposition);
                Poll::Ready(Ok(trailers))
            }
            Err(error) => {
                self.terminal_error = Some(error);
                Poll::Ready(Err(error))
            }
        }
    }

    /// Polls until the actor has published and validated response-end metadata.
    ///
    /// This deliberately does not await actor completion: a downstream adapter
    /// may still own the final delivery guard while validating an exact-length
    /// response before publishing its final chunk.
    pub(crate) fn poll_end_metadata(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), RuntimeError>> {
        if let Some(error) = self.terminal_error {
            return Poll::Ready(Err(error));
        }
        if let Some(error) = self.deferred_error {
            self.terminal_error = Some(error);
            self.cancel.take();
            self.resources.take();
            return Poll::Ready(Err(error));
        }
        if !self.data_done {
            return Poll::Ready(Err(RuntimeError::InvalidInput));
        }
        if matches!(self.trailers, PublishedTrailerState::Delivered) {
            return Poll::Ready(Ok(()));
        }
        if matches!(self.trailers, PublishedTrailerState::Unpolled) {
            let trailers = match Pin::new(&mut self.published_trailers).poll(context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(Ok(trailers))) => trailers,
                Poll::Ready(Ok(Err(error))) => {
                    self.terminal_error = Some(error);
                    self.cancel.take();
                    self.resources.take();
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Err(_)) => {
                    let error = self.errors.get().unwrap_or(RuntimeError::ServiceFailure);
                    self.terminal_error = Some(error);
                    self.cancel.take();
                    self.resources.take();
                    return Poll::Ready(Err(error));
                }
            };
            let trailers = match trailers
                .map(AccessRuntimeResponseTrailers::Http1Ordered)
                .map(neutral_ordered_response_trailers)
                .transpose()
            {
                Ok(trailers) => trailers,
                Err(error) => {
                    self.terminal_error = Some(error);
                    self.cancel.take();
                    self.resources.take();
                    return Poll::Ready(Err(error));
                }
            };
            self.trailers = PublishedTrailerState::Ready(trailers);
            if let Some(delivery) = self.delivery.as_ref() {
                delivery.acknowledge_end();
            }
        }
        Poll::Ready(Ok(()))
    }

    pub(crate) fn handoff_final_delivery(
        &mut self,
    ) -> Result<ForwardingResponseFinalDisposition, RuntimeError> {
        if self.terminal_error.is_some()
            || self.deferred_error.is_some()
            || !self.data_done
            || !matches!(self.trailers, PublishedTrailerState::Ready(_))
            || self.cancel.is_none()
            || self.actor_completion.is_none()
            || self.resources.is_none()
        {
            return Err(RuntimeError::InvalidInput);
        }
        let cancel = Arc::new(Mutex::new(Some(
            self.cancel.take().ok_or(RuntimeError::InvalidInput)?,
        )));
        let actor_completion = self
            .actor_completion
            .take()
            .ok_or(RuntimeError::InvalidInput)?;
        let resources = self.resources.take().ok_or(RuntimeError::InvalidInput)?;
        let (sender, disposition) = oneshot::channel();
        let cleanup_cancel = Arc::clone(&cancel);
        drop(tokio::spawn(async move {
            match disposition.await {
                Ok(ForwardingResponseFinalOutcome::Delivered) => {
                    let _ = actor_completion.await;
                }
                Ok(ForwardingResponseFinalOutcome::Cancelled) | Err(_) => {
                    let cancel = cleanup_cancel
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    if let Some(cancel) = cancel {
                        let _ = cancel.send(ForwardResponseStop::Cancelled);
                    }
                    let _ = actor_completion.await;
                }
                Ok(ForwardingResponseFinalOutcome::Failed) => {
                    let cancel = cleanup_cancel
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    if let Some(cancel) = cancel {
                        let _ = cancel.send(ForwardResponseStop::Failed);
                    }
                    let _ = actor_completion.await;
                }
            }
            cleanup_cancel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            drop(resources);
        }));
        self.trailers = PublishedTrailerState::Delivered;
        Ok(ForwardingResponseFinalDisposition {
            sender: Some(sender),
            cancel,
        })
    }

    pub(crate) fn complete_ordinary_delivery(&mut self, delivered: bool) {
        if let Some(mut disposition) = self.ordinary_final_delivery.take() {
            if delivered {
                disposition.delivered();
            } else {
                disposition.failed();
            }
        }
    }

    pub(crate) fn poll_complete_for_response_gate(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<(Vec<HeaderField>, ForwardingResponseFinalDisposition), RuntimeError>> {
        match self.poll_end_metadata(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let trailers = match &mut self.trailers {
                    PublishedTrailerState::Ready(trailers) => trailers.take().unwrap_or_default(),
                    PublishedTrailerState::Unpolled | PublishedTrailerState::Delivered => {
                        return Poll::Ready(Err(RuntimeError::InvalidInput));
                    }
                };
                Poll::Ready(
                    self.handoff_final_delivery()
                        .map(|delivery| (trailers, delivery)),
                )
            }
        }
    }

    fn poll_data_eof(&mut self, context: &mut Context<'_>) {
        if self.data_eof_resolved {
            return;
        }
        match Pin::new(&mut self.data_eof).poll(context) {
            Poll::Pending => {}
            Poll::Ready(result) => {
                self.data_eof_resolved = true;
                self.data_eof_seen = result.is_ok();
            }
        }
    }

    fn poll_actor_completion(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), RuntimeError>> {
        if let Some(result) = self.actor_completion_result {
            return Poll::Ready(result);
        }
        let Some(actor_completion) = self.actor_completion.as_mut() else {
            return Poll::Ready(Err(RuntimeError::ServiceFailure));
        };
        let result = match Pin::new(actor_completion).poll(context) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(result)) => result,
            Poll::Ready(Err(_)) => Err(self.errors.get().unwrap_or(RuntimeError::ServiceFailure)),
        };
        self.actor_completion_result = Some(result);
        Poll::Ready(result)
    }
}

impl Drop for ForwardingResponseBody {
    fn drop(&mut self) {
        self.delivery_observation.abandon_pending();
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(ForwardResponseStop::Cancelled);
        }
    }
}

enum ForwardResponsePumpEvent<T> {
    Output(T),
    DownstreamCancelled,
    DownstreamFailed,
    SharedCancelled,
    AbsoluteTimeout,
    IdleTimeout,
}

async fn select_forward_response_event<T>(
    output: impl Future<Output = T>,
    downstream_cancelled: &mut oneshot::Receiver<ForwardResponseStop>,
    cancellation: &ForwardingCancellation,
    clock: &Arc<dyn Clock>,
    absolute_deadline_millis: u64,
    idle_deadline_millis: u64,
) -> ForwardResponsePumpEvent<T> {
    let shared_cancelled = cancellation.cancelled();
    let absolute = clock.sleep_until(absolute_deadline_millis);
    let idle = clock.sleep_until(idle_deadline_millis);
    tokio::pin!(output, shared_cancelled, absolute, idle);
    tokio::select! {
        biased;
        result = downstream_cancelled => match result {
            Ok(ForwardResponseStop::Failed) => ForwardResponsePumpEvent::DownstreamFailed,
            Ok(ForwardResponseStop::Cancelled) | Err(_) => ForwardResponsePumpEvent::DownstreamCancelled,
        },
        () = &mut shared_cancelled => ForwardResponsePumpEvent::SharedCancelled,
        () = &mut absolute => ForwardResponsePumpEvent::AbsoluteTimeout,
        () = &mut idle => ForwardResponsePumpEvent::IdleTimeout,
        output = &mut output => ForwardResponsePumpEvent::Output(output),
    }
}

async fn select_completed_driver_event<T>(
    output: impl Future<Output = T>,
    downstream_cancelled: &mut oneshot::Receiver<ForwardResponseStop>,
    cancellation: &ForwardingCancellation,
) -> ForwardResponsePumpEvent<T> {
    let shared_cancelled = cancellation.cancelled();
    tokio::pin!(output, shared_cancelled);
    tokio::select! {
        biased;
        result = downstream_cancelled => match result {
            Ok(ForwardResponseStop::Failed) => ForwardResponsePumpEvent::DownstreamFailed,
            Ok(ForwardResponseStop::Cancelled) | Err(_) => ForwardResponsePumpEvent::DownstreamCancelled,
        },
        () = &mut shared_cancelled => ForwardResponsePumpEvent::SharedCancelled,
        output = &mut output => ForwardResponsePumpEvent::Output(output),
    }
}

async fn select_delivery_event(
    delivery: &ForwardingResponseDeliveryTracker,
    downstream_cancelled: &mut oneshot::Receiver<ForwardResponseStop>,
    cancellation: &ForwardingCancellation,
    clock: &Arc<dyn Clock>,
    absolute_deadline_millis: u64,
    idle_deadline_millis: u64,
) -> ForwardResponsePumpEvent<ForwardingResponseDeliveryEvent> {
    let output = std::future::poll_fn(|context| delivery.poll_event(context));
    let shared_cancelled = cancellation.cancelled();
    let absolute = clock.sleep_until(absolute_deadline_millis);
    let idle = clock.sleep_until(idle_deadline_millis);
    tokio::pin!(output, shared_cancelled, absolute, idle);
    tokio::select! {
        biased;
        result = downstream_cancelled => match result {
            Ok(ForwardResponseStop::Failed) => ForwardResponsePumpEvent::DownstreamFailed,
            Ok(ForwardResponseStop::Cancelled) | Err(_) => ForwardResponsePumpEvent::DownstreamCancelled,
        },
        () = &mut shared_cancelled => ForwardResponsePumpEvent::SharedCancelled,
        output = &mut output => ForwardResponsePumpEvent::Output(output),
        () = &mut absolute => ForwardResponsePumpEvent::AbsoluteTimeout,
        () = &mut idle => ForwardResponsePumpEvent::IdleTimeout,
    }
}

async fn select_delivery_event_after_h2_end(
    delivery: &ForwardingResponseDeliveryTracker,
    downstream_cancelled: &mut oneshot::Receiver<ForwardResponseStop>,
    clock: &Arc<dyn Clock>,
    absolute_deadline_millis: u64,
    idle_deadline_millis: u64,
) -> ForwardResponsePumpEvent<ForwardingResponseDeliveryEvent> {
    let output = std::future::poll_fn(|context| delivery.poll_event(context));
    let absolute = clock.sleep_until(absolute_deadline_millis);
    let idle = clock.sleep_until(idle_deadline_millis);
    tokio::pin!(output, absolute, idle);
    tokio::select! {
        biased;
        result = downstream_cancelled => match result {
            Ok(ForwardResponseStop::Failed) => ForwardResponsePumpEvent::DownstreamFailed,
            Ok(ForwardResponseStop::Cancelled) | Err(_) => ForwardResponsePumpEvent::DownstreamCancelled,
        },
        output = &mut output => ForwardResponsePumpEvent::Output(output),
        () = &mut absolute => ForwardResponsePumpEvent::AbsoluteTimeout,
        () = &mut idle => ForwardResponsePumpEvent::IdleTimeout,
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_forward_response_pump(
    mut source: ForwardingResponseSource,
    sender: PublishedResponseSender,
    mut downstream_abort: Option<Box<dyn ForwardingDownstreamAbort>>,
    mut downstream_cancelled: oneshot::Receiver<ForwardResponseStop>,
    data_eof: oneshot::Sender<()>,
    actor_completion: oneshot::Sender<Result<(), RuntimeError>>,
    errors: ForwardingResponseErrorState,
    resources: Arc<ForwardingResponseResources>,
    delivery: Option<Arc<ForwardingResponseDeliveryTracker>>,
    published_trailers: oneshot::Sender<Result<Option<Vec<Vec<u8>>>, RuntimeError>>,
) {
    let mut sender = Some(sender);
    let mut actor_completion = Some(actor_completion);
    let clock = Arc::clone(&source.clock);
    let absolute_deadline_millis = source.absolute_deadline_millis;
    let cancellation = source
        .lifetime
        .as_ref()
        .map(|lifetime| lifetime.cancellation.clone())
        .expect("an active response source owns cancellation");
    loop {
        let idle_deadline_millis = source.idle_deadline_millis;
        let data = std::future::poll_fn(|context| source.poll_data(context));
        let shared_cancelled = cancellation.cancelled();
        let absolute = clock.sleep_until(absolute_deadline_millis);
        let idle = clock.sleep_until(idle_deadline_millis);
        tokio::pin!(data);
        tokio::pin!(shared_cancelled, absolute, idle);
        let event = tokio::select! {
            biased;
            result = &mut downstream_cancelled => match result {
                Ok(ForwardResponseStop::Failed) => ForwardResponsePumpEvent::DownstreamFailed,
                Ok(ForwardResponseStop::Cancelled) | Err(_) => ForwardResponsePumpEvent::DownstreamCancelled,
            },
            () = &mut shared_cancelled => ForwardResponsePumpEvent::SharedCancelled,
            () = &mut absolute => ForwardResponsePumpEvent::AbsoluteTimeout,
            () = &mut idle => ForwardResponsePumpEvent::IdleTimeout,
            output = &mut data => ForwardResponsePumpEvent::Output(output),
        };
        let data = match event {
            ForwardResponsePumpEvent::Output(Ok(Some(chunk))) => chunk,
            ForwardResponsePumpEvent::Output(Ok(None)) => break,
            ForwardResponsePumpEvent::Output(Err(error)) => {
                fail_downstream_response(&mut sender, &mut downstream_abort, &errors, error);
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(error));
                return;
            }
            ForwardResponsePumpEvent::DownstreamFailed => {
                let (error, outcome) = source.pending_failure_or(
                    RuntimeError::ServiceFailure,
                    ForwardingTerminalOutcome::Failed,
                );
                let error = source.terminate(error, outcome).await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(error));
                return;
            }
            ForwardResponsePumpEvent::DownstreamCancelled => {
                let (error, outcome) = source.pending_failure_or(
                    RuntimeError::ServiceFailure,
                    ForwardingTerminalOutcome::Cancelled,
                );
                let error = source.terminate(error, outcome).await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(error));
                return;
            }
            ForwardResponsePumpEvent::SharedCancelled => {
                let (error, outcome) = source.pending_failure_or(
                    RuntimeError::ServiceFailure,
                    ForwardingTerminalOutcome::Cancelled,
                );
                fail_downstream_response(&mut sender, &mut downstream_abort, &errors, error);
                let error = source.terminate(error, outcome).await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(error));
                return;
            }
            timeout @ (ForwardResponsePumpEvent::AbsoluteTimeout
            | ForwardResponsePumpEvent::IdleTimeout) => {
                source.close_lifecycle_at(
                    if matches!(timeout, ForwardResponsePumpEvent::AbsoluteTimeout) {
                        crate::HttpTerminalCause::RequestTimeout
                    } else {
                        crate::HttpTerminalCause::ResponseBodyIdleTimeout
                    },
                    if matches!(timeout, ForwardResponsePumpEvent::AbsoluteTimeout) {
                        absolute_deadline_millis
                    } else {
                        idle_deadline_millis
                    },
                );
                let (error, outcome) = source.pending_failure_or(
                    RuntimeError::DeadlineExceeded,
                    ForwardingTerminalOutcome::Failed,
                );
                fail_downstream_response(&mut sender, &mut downstream_abort, &errors, error);
                let error = source.terminate(error, outcome).await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(error));
                return;
            }
        };
        let ForwardingResponseChunk { bytes, .. } = data;
        let guard = delivery.as_ref().map(|delivery| delivery.register());
        let bytes = match sender
            .as_mut()
            .expect("the active response pump owns its sender")
            .try_send(Frame::data(bytes))
        {
            Ok(()) => {
                drop(guard);
                continue;
            }
            Err(frame) => frame
                .into_data()
                .expect("the response pump only tries to publish data frames"),
        };
        let shared_cancelled = cancellation.cancelled();
        let absolute = clock.sleep_until(absolute_deadline_millis);
        let idle = clock.sleep_until(idle_deadline_millis);
        tokio::pin!(shared_cancelled, absolute, idle);
        let event = {
            let send = sender
                .as_mut()
                .expect("the active response pump owns its sender")
                .send_data(bytes);
            tokio::pin!(send);
            tokio::select! {
                biased;
                result = &mut downstream_cancelled => match result {
                    Ok(ForwardResponseStop::Failed) => ForwardResponsePumpEvent::DownstreamFailed,
                    Ok(ForwardResponseStop::Cancelled) | Err(_) => ForwardResponsePumpEvent::DownstreamCancelled,
                },
                () = &mut shared_cancelled => ForwardResponsePumpEvent::SharedCancelled,
                () = &mut absolute => ForwardResponsePumpEvent::AbsoluteTimeout,
                () = &mut idle => ForwardResponsePumpEvent::IdleTimeout,
                output = &mut send => ForwardResponsePumpEvent::Output(output),
            }
        };
        if !matches!(&event, ForwardResponsePumpEvent::Output(Ok(())))
            && let (Some(delivery), Some(guard)) = (delivery.as_ref(), guard.as_ref())
        {
            assert!(
                delivery.rollback_tail(guard),
                "an unsent response guard remains the FIFO tail"
            );
        }
        drop(guard);
        match event {
            ForwardResponsePumpEvent::Output(Ok(())) => {}
            ForwardResponsePumpEvent::DownstreamFailed => {
                let _ = source
                    .terminate(
                        RuntimeError::ServiceFailure,
                        ForwardingTerminalOutcome::Failed,
                    )
                    .await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(RuntimeError::ServiceFailure));
                return;
            }
            ForwardResponsePumpEvent::Output(Err(_))
            | ForwardResponsePumpEvent::DownstreamCancelled => {
                let _ = source
                    .terminate(
                        RuntimeError::ServiceFailure,
                        ForwardingTerminalOutcome::Cancelled,
                    )
                    .await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(RuntimeError::ServiceFailure));
                return;
            }
            ForwardResponsePumpEvent::SharedCancelled => {
                fail_downstream_response(
                    &mut sender,
                    &mut downstream_abort,
                    &errors,
                    RuntimeError::ServiceFailure,
                );
                let _ = source
                    .terminate(
                        RuntimeError::ServiceFailure,
                        ForwardingTerminalOutcome::Cancelled,
                    )
                    .await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(RuntimeError::ServiceFailure));
                return;
            }
            timeout @ (ForwardResponsePumpEvent::AbsoluteTimeout
            | ForwardResponsePumpEvent::IdleTimeout) => {
                source.close_lifecycle_at(
                    if matches!(timeout, ForwardResponsePumpEvent::AbsoluteTimeout) {
                        crate::HttpTerminalCause::RequestTimeout
                    } else {
                        crate::HttpTerminalCause::ResponseBodyIdleTimeout
                    },
                    if matches!(timeout, ForwardResponsePumpEvent::AbsoluteTimeout) {
                        absolute_deadline_millis
                    } else {
                        idle_deadline_millis
                    },
                );
                fail_downstream_response(
                    &mut sender,
                    &mut downstream_abort,
                    &errors,
                    RuntimeError::DeadlineExceeded,
                );
                let _ = source
                    .terminate(
                        RuntimeError::DeadlineExceeded,
                        ForwardingTerminalOutcome::Failed,
                    )
                    .await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(RuntimeError::DeadlineExceeded));
                return;
            }
        }
    }

    let _ = data_eof.send(());
    let idle_deadline_millis = source.idle_deadline_millis;
    let trailers_ready = std::future::poll_fn(|context| source.poll_trailers_ready(context));
    let trailers_ready = match select_forward_response_event(
        trailers_ready,
        &mut downstream_cancelled,
        &cancellation,
        &clock,
        absolute_deadline_millis,
        idle_deadline_millis,
    )
    .await
    {
        ForwardResponsePumpEvent::Output(result) => result,
        ForwardResponsePumpEvent::DownstreamFailed => {
            let (error, outcome) = source.pending_failure_or(
                RuntimeError::ServiceFailure,
                ForwardingTerminalOutcome::Failed,
            );
            let error = source.terminate(error, outcome).await;
            deactivate_delivery(delivery.as_deref());
            resources.release();
            signal_actor_completion(&mut actor_completion, Err(error));
            return;
        }
        ForwardResponsePumpEvent::DownstreamCancelled => {
            let (error, outcome) = source.pending_failure_or(
                RuntimeError::ServiceFailure,
                ForwardingTerminalOutcome::Cancelled,
            );
            let error = source.terminate(error, outcome).await;
            deactivate_delivery(delivery.as_deref());
            resources.release();
            signal_actor_completion(&mut actor_completion, Err(error));
            return;
        }
        ForwardResponsePumpEvent::SharedCancelled => {
            let (error, outcome) = source.pending_failure_or(
                RuntimeError::ServiceFailure,
                ForwardingTerminalOutcome::Cancelled,
            );
            fail_downstream_response(&mut sender, &mut downstream_abort, &errors, error);
            let error = source.terminate(error, outcome).await;
            deactivate_delivery(delivery.as_deref());
            resources.release();
            signal_actor_completion(&mut actor_completion, Err(error));
            return;
        }
        timeout @ (ForwardResponsePumpEvent::AbsoluteTimeout
        | ForwardResponsePumpEvent::IdleTimeout) => {
            source.close_lifecycle_at(
                if matches!(timeout, ForwardResponsePumpEvent::AbsoluteTimeout) {
                    crate::HttpTerminalCause::RequestTimeout
                } else {
                    crate::HttpTerminalCause::ResponseBodyIdleTimeout
                },
                if matches!(timeout, ForwardResponsePumpEvent::AbsoluteTimeout) {
                    absolute_deadline_millis
                } else {
                    idle_deadline_millis
                },
            );
            let (error, outcome) = source.pending_failure_or(
                RuntimeError::DeadlineExceeded,
                ForwardingTerminalOutcome::Failed,
            );
            fail_downstream_response(&mut sender, &mut downstream_abort, &errors, error);
            let error = source.terminate(error, outcome).await;
            deactivate_delivery(delivery.as_deref());
            resources.release();
            signal_actor_completion(&mut actor_completion, Err(error));
            return;
        }
    };
    if let Err(error) = trailers_ready {
        fail_downstream_response(&mut sender, &mut downstream_abort, &errors, error);
        deactivate_delivery(delivery.as_deref());
        resources.release();
        signal_actor_completion(&mut actor_completion, Err(error));
        return;
    }

    // HTTP/2 request and response halves are independent. Publish checked
    // response-end metadata to the response gate before draining the driver;
    // the gate's final-disposition owner retains cancellation, resources, and
    // actor completion until the still-live request half terminates.
    let publish_before_driver_drain = source.driver.has_h2_tasks();
    let mut published_trailers = Some(published_trailers);
    if publish_before_driver_drain {
        let trailers = match &mut source.trailers {
            TrailerState::Ready(trailers) => trailers.take(),
            TrailerState::Unpolled | TrailerState::Delivered => {
                fail_downstream_response(
                    &mut sender,
                    &mut downstream_abort,
                    &errors,
                    RuntimeError::ServiceFailure,
                );
                let error = source
                    .terminate(
                        RuntimeError::ServiceFailure,
                        ForwardingTerminalOutcome::Failed,
                    )
                    .await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(error));
                return;
            }
        };
        let trailers = match trailers.map(private_response_trailers).transpose() {
            Ok(trailers) => trailers,
            Err(error) => {
                fail_downstream_response(&mut sender, &mut downstream_abort, &errors, error);
                let error = source
                    .terminate(error, ForwardingTerminalOutcome::Failed)
                    .await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(error));
                return;
            }
        };
        if published_trailers
            .take()
            .is_none_or(|sender| sender.send(Ok(trailers)).is_err())
        {
            let error = source
                .terminate(
                    RuntimeError::ServiceFailure,
                    ForwardingTerminalOutcome::Cancelled,
                )
                .await;
            deactivate_delivery(delivery.as_deref());
            resources.release();
            signal_actor_completion(&mut actor_completion, Err(error));
            return;
        }
    }

    let driver_completion = if publish_before_driver_drain {
        let cleanup =
            std::future::poll_fn(|context| source.poll_completed_h2_driver_cleanup(context));
        match select_completed_driver_event(cleanup, &mut downstream_cancelled, &cancellation).await
        {
            ForwardResponsePumpEvent::Output(()) => Ok(None),
            ForwardResponsePumpEvent::SharedCancelled => {
                source.driver.begin_completed_cleanup_fallback();
                std::future::poll_fn(|context| source.poll_completed_h2_driver_cleanup(context))
                    .await;
                Ok(None)
            }
            ForwardResponsePumpEvent::DownstreamFailed => {
                let (error, outcome) = source.pending_failure_or(
                    RuntimeError::ServiceFailure,
                    ForwardingTerminalOutcome::Failed,
                );
                let error = source.terminate(error, outcome).await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(error));
                return;
            }
            ForwardResponsePumpEvent::DownstreamCancelled => {
                let (error, outcome) = source.pending_failure_or(
                    RuntimeError::ServiceFailure,
                    ForwardingTerminalOutcome::Cancelled,
                );
                let error = source.terminate(error, outcome).await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(error));
                return;
            }
            ForwardResponsePumpEvent::AbsoluteTimeout | ForwardResponsePumpEvent::IdleTimeout => {
                unreachable!("completed-driver selection has no response deadline")
            }
        }
    } else {
        let trailers = std::future::poll_fn(|context| source.poll_completed_driver(context));
        match select_completed_driver_event(trailers, &mut downstream_cancelled, &cancellation)
            .await
        {
            ForwardResponsePumpEvent::Output(trailers) => trailers,
            ForwardResponsePumpEvent::DownstreamFailed => {
                let (error, outcome) = source.pending_failure_or(
                    RuntimeError::ServiceFailure,
                    ForwardingTerminalOutcome::Failed,
                );
                let error = source.terminate(error, outcome).await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(error));
                return;
            }
            ForwardResponsePumpEvent::DownstreamCancelled => {
                let (error, outcome) = source.pending_failure_or(
                    RuntimeError::ServiceFailure,
                    ForwardingTerminalOutcome::Cancelled,
                );
                let error = source.terminate(error, outcome).await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(error));
                return;
            }
            ForwardResponsePumpEvent::SharedCancelled => {
                let (error, outcome) = source.pending_failure_or(
                    RuntimeError::ServiceFailure,
                    ForwardingTerminalOutcome::Cancelled,
                );
                fail_downstream_response(&mut sender, &mut downstream_abort, &errors, error);
                let error = source.terminate(error, outcome).await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(error));
                return;
            }
            ForwardResponsePumpEvent::AbsoluteTimeout | ForwardResponsePumpEvent::IdleTimeout => {
                unreachable!("completed-driver selection has no response deadline")
            }
        }
    };
    match driver_completion {
        Ok(trailers) if !publish_before_driver_drain => {
            let trailers = match trailers.map(private_response_trailers).transpose() {
                Ok(trailers) => trailers,
                Err(error) => {
                    fail_downstream_response(&mut sender, &mut downstream_abort, &errors, error);
                    let error = source
                        .terminate(error, ForwardingTerminalOutcome::Failed)
                        .await;
                    deactivate_delivery(delivery.as_deref());
                    resources.release();
                    signal_actor_completion(&mut actor_completion, Err(error));
                    return;
                }
            };
            if published_trailers
                .take()
                .is_none_or(|sender| sender.send(Ok(trailers)).is_err())
            {
                let error = source
                    .terminate(
                        RuntimeError::ServiceFailure,
                        ForwardingTerminalOutcome::Cancelled,
                    )
                    .await;
                deactivate_delivery(delivery.as_deref());
                resources.release();
                signal_actor_completion(&mut actor_completion, Err(error));
                return;
            }
        }
        Ok(_) => {}
        Err(error) => {
            fail_downstream_response(&mut sender, &mut downstream_abort, &errors, error);
            deactivate_delivery(delivery.as_deref());
            resources.release();
            signal_actor_completion(&mut actor_completion, Err(error));
            return;
        }
    }
    let publication_guard = if publish_before_driver_drain {
        tokio::select! {
            biased;
            result = &mut downstream_cancelled => match result {
                Ok(ForwardResponseStop::Failed) => ForwardResponsePumpEvent::DownstreamFailed,
                Ok(ForwardResponseStop::Cancelled) | Err(_) => ForwardResponsePumpEvent::DownstreamCancelled,
            },
            () = std::future::ready(()) => ForwardResponsePumpEvent::Output(()),
        }
    } else {
        let shared_cancelled = cancellation.cancelled();
        tokio::pin!(shared_cancelled);
        tokio::select! {
            biased;
            result = &mut downstream_cancelled => match result {
                Ok(ForwardResponseStop::Failed) => ForwardResponsePumpEvent::DownstreamFailed,
                Ok(ForwardResponseStop::Cancelled) | Err(_) => ForwardResponsePumpEvent::DownstreamCancelled,
            },
            () = &mut shared_cancelled => ForwardResponsePumpEvent::SharedCancelled,
            () = std::future::ready(()) => ForwardResponsePumpEvent::Output(()),
        }
    };
    match publication_guard {
        ForwardResponsePumpEvent::Output(()) => {}
        ForwardResponsePumpEvent::DownstreamFailed => {
            let error = RuntimeError::ServiceFailure;
            let _ = source
                .terminate(error, ForwardingTerminalOutcome::Failed)
                .await;
            deactivate_delivery(delivery.as_deref());
            resources.release();
            signal_actor_completion(&mut actor_completion, Err(error));
            return;
        }
        ForwardResponsePumpEvent::DownstreamCancelled => {
            let error = RuntimeError::ServiceFailure;
            let _ = source
                .terminate(error, ForwardingTerminalOutcome::Cancelled)
                .await;
            deactivate_delivery(delivery.as_deref());
            resources.release();
            signal_actor_completion(&mut actor_completion, Err(error));
            return;
        }
        ForwardResponsePumpEvent::SharedCancelled => {
            let error = RuntimeError::ServiceFailure;
            fail_downstream_response(&mut sender, &mut downstream_abort, &errors, error);
            let _ = source
                .terminate(error, ForwardingTerminalOutcome::Cancelled)
                .await;
            deactivate_delivery(delivery.as_deref());
            resources.release();
            signal_actor_completion(&mut actor_completion, Err(error));
            return;
        }
        ForwardResponsePumpEvent::AbsoluteTimeout | ForwardResponsePumpEvent::IdleTimeout => {
            unreachable!("end publication has no response timer")
        }
    }
    finish_forward_response_pump_after_end_publication(
        source,
        sender,
        downstream_abort,
        errors,
        resources,
        actor_completion,
        delivery,
        &mut downstream_cancelled,
        &cancellation,
        &clock,
        absolute_deadline_millis,
        publish_before_driver_drain,
    )
    .await;
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn finish_forward_response_pump(
    mut source: ForwardingResponseSource,
    mut sender: Option<PublishedResponseSender>,
    mut downstream_abort: Option<Box<dyn ForwardingDownstreamAbort>>,
    errors: ForwardingResponseErrorState,
    resources: Arc<ForwardingResponseResources>,
    mut actor_completion: Option<oneshot::Sender<Result<(), RuntimeError>>>,
    trailers: Result<Option<Vec<Vec<u8>>>, RuntimeError>,
    delivery: Option<Arc<ForwardingResponseDeliveryTracker>>,
    published_trailers: oneshot::Sender<Result<Option<Vec<Vec<u8>>>, RuntimeError>>,
    downstream_cancelled: &mut oneshot::Receiver<ForwardResponseStop>,
    cancellation: &ForwardingCancellation,
    clock: &Arc<dyn Clock>,
    absolute_deadline_millis: u64,
) {
    let trailers = match trailers {
        Ok(trailers) => trailers,
        Err(error) => {
            fail_downstream_response(&mut sender, &mut downstream_abort, &errors, error);
            let _ = source
                .terminate(error, ForwardingTerminalOutcome::Failed)
                .await;
            deactivate_delivery(delivery.as_deref());
            resources.release();
            signal_actor_completion(&mut actor_completion, Err(error));
            return;
        }
    };
    if published_trailers.send(Ok(trailers)).is_err() {
        let error = RuntimeError::ServiceFailure;
        let _ = source
            .terminate(error, ForwardingTerminalOutcome::Cancelled)
            .await;
        deactivate_delivery(delivery.as_deref());
        resources.release();
        signal_actor_completion(&mut actor_completion, Err(error));
        return;
    }
    finish_forward_response_pump_after_end_publication(
        source,
        sender,
        downstream_abort,
        errors,
        resources,
        actor_completion,
        delivery,
        downstream_cancelled,
        cancellation,
        clock,
        absolute_deadline_millis,
        false,
    )
    .await;
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn finish_forward_response_pump_after_end_publication(
    mut source: ForwardingResponseSource,
    mut sender: Option<PublishedResponseSender>,
    mut downstream_abort: Option<Box<dyn ForwardingDownstreamAbort>>,
    errors: ForwardingResponseErrorState,
    resources: Arc<ForwardingResponseResources>,
    mut actor_completion: Option<oneshot::Sender<Result<(), RuntimeError>>>,
    delivery: Option<Arc<ForwardingResponseDeliveryTracker>>,
    downstream_cancelled: &mut oneshot::Receiver<ForwardResponseStop>,
    cancellation: &ForwardingCancellation,
    clock: &Arc<dyn Clock>,
    absolute_deadline_millis: u64,
    ignore_shared_cancellation: bool,
) {
    if let Some(delivery) = delivery.as_ref() {
        delivery.begin_wait();
    }
    let publication = sender
        .take()
        .expect("the active response pump owns its sender");
    drop(publication);
    if delivery.is_some() {
        source.reset_idle_deadline();
    }

    if let Some(delivery) = delivery.as_ref() {
        loop {
            let event = if ignore_shared_cancellation {
                select_delivery_event_after_h2_end(
                    delivery,
                    downstream_cancelled,
                    clock,
                    absolute_deadline_millis,
                    source.idle_deadline_millis,
                )
                .await
            } else {
                select_delivery_event(
                    delivery,
                    downstream_cancelled,
                    cancellation,
                    clock,
                    absolute_deadline_millis,
                    source.idle_deadline_millis,
                )
                .await
            };
            match event {
                ForwardResponsePumpEvent::Output(ForwardingResponseDeliveryEvent::Ready) => break,
                ForwardResponsePumpEvent::Output(ForwardingResponseDeliveryEvent::Progress) => {
                    source.reset_idle_deadline();
                }
                ForwardResponsePumpEvent::DownstreamFailed => {
                    let error = RuntimeError::ServiceFailure;
                    let _ = source
                        .terminate(error, ForwardingTerminalOutcome::Failed)
                        .await;
                    delivery.deactivate();
                    resources.release();
                    signal_actor_completion(&mut actor_completion, Err(error));
                    return;
                }
                ForwardResponsePumpEvent::DownstreamCancelled => {
                    let error = RuntimeError::ServiceFailure;
                    let _ = source
                        .terminate(error, ForwardingTerminalOutcome::Cancelled)
                        .await;
                    delivery.deactivate();
                    resources.release();
                    signal_actor_completion(&mut actor_completion, Err(error));
                    return;
                }
                ForwardResponsePumpEvent::SharedCancelled => {
                    let error = RuntimeError::ServiceFailure;
                    fail_downstream_response(&mut sender, &mut downstream_abort, &errors, error);
                    let _ = source
                        .terminate(error, ForwardingTerminalOutcome::Cancelled)
                        .await;
                    delivery.deactivate();
                    resources.release();
                    signal_actor_completion(&mut actor_completion, Err(error));
                    return;
                }
                timeout @ (ForwardResponsePumpEvent::AbsoluteTimeout
                | ForwardResponsePumpEvent::IdleTimeout) => {
                    source.close_lifecycle_at(
                        if matches!(timeout, ForwardResponsePumpEvent::AbsoluteTimeout) {
                            crate::HttpTerminalCause::RequestTimeout
                        } else {
                            crate::HttpTerminalCause::ResponseBodyIdleTimeout
                        },
                        if matches!(timeout, ForwardResponsePumpEvent::AbsoluteTimeout) {
                            absolute_deadline_millis
                        } else {
                            source.idle_deadline_millis
                        },
                    );
                    let error = RuntimeError::DeadlineExceeded;
                    fail_downstream_response(&mut sender, &mut downstream_abort, &errors, error);
                    let _ = source
                        .terminate(error, ForwardingTerminalOutcome::Failed)
                        .await;
                    delivery.deactivate();
                    resources.release();
                    signal_actor_completion(&mut actor_completion, Err(error));
                    return;
                }
            }
        }
    }

    match source.complete().await {
        Ok(()) => {
            deactivate_delivery(delivery.as_deref());
            signal_actor_completion(&mut actor_completion, Ok(()));
        }
        Err(error) => {
            fail_downstream_response(&mut sender, &mut downstream_abort, &errors, error);
            deactivate_delivery(delivery.as_deref());
            resources.release();
            signal_actor_completion(&mut actor_completion, Err(error));
        }
    }
}

fn deactivate_delivery(delivery: Option<&ForwardingResponseDeliveryTracker>) {
    if let Some(delivery) = delivery {
        delivery.deactivate();
    }
}

fn signal_actor_completion(
    completion: &mut Option<oneshot::Sender<Result<(), RuntimeError>>>,
    result: Result<(), RuntimeError>,
) {
    if let Some(completion) = completion.take() {
        let _ = completion.send(result);
    }
}

fn fail_downstream_response(
    sender: &mut Option<PublishedResponseSender>,
    downstream_abort: &mut Option<Box<dyn ForwardingDownstreamAbort>>,
    errors: &ForwardingResponseErrorState,
    error: RuntimeError,
) {
    errors.record(error);
    if let Some(abort) = downstream_abort.take() {
        abort.abort();
    }
    if let Some(sender) = sender.take() {
        sender.abort(error);
    }
}

fn private_response_trailers(fields: Vec<HeaderField>) -> Result<Vec<Vec<u8>>, RuntimeError> {
    let mut trailers = Vec::new();
    trailers
        .try_reserve_exact(fields.len())
        .map_err(|_| RuntimeError::LimitExceeded)?;
    for field in fields {
        let mut line = Vec::new();
        line.try_reserve_exact(
            field
                .name()
                .as_str()
                .len()
                .checked_add(field.value().as_bytes().len())
                .and_then(|value| value.checked_add(4))
                .ok_or(RuntimeError::LimitExceeded)?,
        )
        .map_err(|_| RuntimeError::LimitExceeded)?;
        line.extend_from_slice(field.name().as_str().as_bytes());
        line.extend_from_slice(b": ");
        line.extend_from_slice(field.value().as_bytes());
        line.extend_from_slice(b"\r\n");
        trailers.push(line);
    }
    Ok(trailers)
}

fn neutral_ordered_response_trailers(
    trailers: AccessRuntimeResponseTrailers,
) -> Result<Vec<HeaderField>, RuntimeError> {
    let AccessRuntimeResponseTrailers::Http1Ordered(trailers) = trailers else {
        return Err(RuntimeError::ServiceFailure);
    };
    trailers
        .into_iter()
        .map(|mut line| {
            if !line.ends_with(b"\r\n") {
                return Err(RuntimeError::ServiceFailure);
            }
            line.truncate(line.len() - 2);
            let colon = line
                .iter()
                .position(|byte| *byte == b':')
                .ok_or(RuntimeError::ServiceFailure)?;
            let name = HeaderName::new(
                std::str::from_utf8(&line[..colon])
                    .map_err(|_| RuntimeError::ServiceFailure)?
                    .to_ascii_lowercase(),
            )
            .map_err(|_| RuntimeError::ServiceFailure)?;
            line.drain(..=colon);
            let leading = line
                .iter()
                .take_while(|byte| matches!(byte, b' ' | b'\t'))
                .count();
            line.drain(..leading);
            while line.last().is_some_and(|byte| matches!(byte, b' ' | b'\t')) {
                line.pop();
            }
            let value = HeaderValue::new(line).map_err(|_| RuntimeError::ServiceFailure)?;
            Ok(HeaderField::new(name, value))
        })
        .collect()
}

fn neutral_h2_response_trailers(
    trailers: http::HeaderMap,
    max_count: u64,
    max_bytes: u64,
) -> Result<Vec<HeaderField>, RuntimeError> {
    let count = u64::try_from(trailers.len()).map_err(|_| RuntimeError::LimitExceeded)?;
    if count > max_count {
        return Err(RuntimeError::LimitExceeded);
    }
    let bytes = trailers.iter().try_fold(0_u64, |total, (name, value)| {
        u64::try_from(name.as_str().len())
            .ok()
            .and_then(|name| name.checked_add(u64::try_from(value.as_bytes().len()).ok()?))
            .and_then(|field| total.checked_add(field))
    });
    if bytes.is_none_or(|bytes| bytes > max_bytes) {
        return Err(RuntimeError::LimitExceeded);
    }
    let mut fields = Vec::new();
    fields
        .try_reserve_exact(trailers.len())
        .map_err(|_| RuntimeError::LimitExceeded)?;
    let mut last_name = None;
    for (name, value) in trailers {
        if let Some(name) = name {
            last_name = Some(name);
        }
        let name = last_name.as_ref().ok_or(RuntimeError::ServiceFailure)?;
        let raw_name = name.as_str();
        let mut owned_name = String::new();
        owned_name
            .try_reserve_exact(raw_name.len())
            .map_err(|_| RuntimeError::LimitExceeded)?;
        owned_name.push_str(raw_name);
        let name = HeaderName::new(owned_name).map_err(|_| RuntimeError::ServiceFailure)?;
        let raw_value = value.as_bytes();
        let mut owned_value = Vec::new();
        owned_value
            .try_reserve_exact(raw_value.len())
            .map_err(|_| RuntimeError::LimitExceeded)?;
        owned_value.extend_from_slice(raw_value);
        let value = HeaderValue::new(owned_value).map_err(|_| RuntimeError::ServiceFailure)?;
        fields.push(HeaderField::new(name, value));
    }
    Ok(fields)
}

fn neutral_h1_response_trailers(
    trailers: Vec<Vec<u8>>,
    max_count: u64,
    max_bytes: u64,
) -> Result<Vec<HeaderField>, RuntimeError> {
    let count = u64::try_from(trailers.len()).map_err(|_| RuntimeError::LimitExceeded)?;
    if count > max_count {
        return Err(RuntimeError::LimitExceeded);
    }
    let mut bytes = 0_u64;
    let mut fields = Vec::new();
    fields
        .try_reserve_exact(trailers.len())
        .map_err(|_| RuntimeError::LimitExceeded)?;
    for mut line in trailers {
        if !line.ends_with(b"\r\n") {
            return Err(RuntimeError::ServiceFailure);
        }
        line.truncate(line.len() - 2);
        let colon = line
            .iter()
            .position(|byte| *byte == b':')
            .ok_or(RuntimeError::ServiceFailure)?;
        let raw_name =
            std::str::from_utf8(&line[..colon]).map_err(|_| RuntimeError::ServiceFailure)?;
        let mut owned_name = String::new();
        owned_name
            .try_reserve_exact(raw_name.len())
            .map_err(|_| RuntimeError::LimitExceeded)?;
        owned_name.push_str(raw_name);
        owned_name.make_ascii_lowercase();
        let name = HeaderName::new(owned_name).map_err(|_| RuntimeError::ServiceFailure)?;
        line.drain(..=colon);
        let leading = line
            .iter()
            .take_while(|byte| matches!(byte, b' ' | b'\t'))
            .count();
        line.drain(..leading);
        while line.last().is_some_and(|byte| matches!(byte, b' ' | b'\t')) {
            line.pop();
        }
        let field_bytes = name
            .as_str()
            .len()
            .checked_add(line.len())
            .and_then(|value| u64::try_from(value).ok())
            .ok_or(RuntimeError::LimitExceeded)?;
        bytes = bytes
            .checked_add(field_bytes)
            .ok_or(RuntimeError::LimitExceeded)?;
        let value = HeaderValue::new(line).map_err(|_| RuntimeError::ServiceFailure)?;
        fields.push(HeaderField::new(name, value));
    }
    if bytes > max_bytes {
        return Err(RuntimeError::LimitExceeded);
    }
    Ok(fields)
}

fn neutral_response_trailers(
    trailers: AccessRuntimeResponseTrailers,
    max_count: u64,
    max_bytes: u64,
) -> Result<Vec<HeaderField>, RuntimeError> {
    match trailers {
        AccessRuntimeResponseTrailers::Http1Ordered(lines) => {
            neutral_h1_response_trailers(lines, max_count, max_bytes)
        }
        AccessRuntimeResponseTrailers::Http2(headers) => {
            neutral_h2_response_trailers(headers, max_count, max_bytes)
        }
    }
}

fn sanitize_checked_response_trailers(
    fields: Vec<HeaderField>,
) -> Result<Vec<HeaderField>, RuntimeError> {
    sanitize_response_trailers(fields).map_err(|error| match error {
        HeaderHygieneError::LimitExceeded => RuntimeError::LimitExceeded,
        _ => RuntimeError::ServiceFailure,
    })
}

fn neutral_and_sanitize_response_trailers_with_policy(
    trailers: AccessRuntimeResponseTrailers,
    max_count: u64,
    max_bytes: u64,
    policy: &crate::HttpIngressHeaderPolicy,
) -> Result<Vec<HeaderField>, RuntimeError> {
    // Syntax and complete wire limits are checked before private fields are removed.
    let mut fields = neutral_response_trailers(trailers, max_count, max_bytes)?;
    fields.retain(|field| !policy.owns(field.name().as_str()));
    sanitize_checked_response_trailers(fields)
}

#[cfg(test)]
fn neutral_and_sanitize_response_trailers(
    trailers: AccessRuntimeResponseTrailers,
    max_count: u64,
    max_bytes: u64,
) -> Result<Vec<HeaderField>, RuntimeError> {
    sanitize_checked_response_trailers(neutral_response_trailers(trailers, max_count, max_bytes)?)
}

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::task::Waker;
    use std::time::{Duration, Instant};

    use http_access_types::{BodyLimits, HttpVersion, RedirectPolicy};
    use hyper::rt::Executor as _;

    use super::*;
    use crate::h2_stream_cancellation::H2StreamExecutor;
    use crate::test_body::TestBody;
    use crate::{
        ForwardingDeliveryCompletion, ForwardingLocalResponse, ForwardingSourceCompletion,
        ObservationDelivery, ObservationRecord,
    };

    struct H2TaskDropProbe(Option<oneshot::Sender<()>>);

    impl Drop for H2TaskDropProbe {
        fn drop(&mut self) {
            if let Some(completed) = self.0.take() {
                let _ = completed.send(());
            }
        }
    }

    struct H2TaskReleaseFlag(Arc<AtomicBool>);

    impl Drop for H2TaskReleaseFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    struct H2TaskOrderedTerminal {
        task_released: Arc<AtomicBool>,
        terminal_observed_release: Arc<AtomicBool>,
    }

    impl ForwardingTerminal for H2TaskOrderedTerminal {
        fn finish(
            &mut self,
            _outcome: ForwardingTerminalOutcome,
        ) -> BoxFuture<'static, Result<(), RuntimeError>> {
            self.terminal_observed_release.store(
                self.task_released.load(Ordering::Acquire),
                Ordering::Release,
            );
            Box::pin(std::future::ready(Ok(())))
        }

        fn abandon(&mut self) {}
    }

    #[tokio::test]
    async fn h2_response_driver_joins_every_executor_spawned_task_on_abort() {
        let (executor, task_set) = H2StreamExecutor::new_unscoped();
        let (started_tx, started_rx) = oneshot::channel();
        let (dropped_tx, mut dropped_rx) = oneshot::channel();
        executor.execute(async move {
            let _drop_probe = H2TaskDropProbe(Some(dropped_tx));
            let _ = started_tx.send(());
            pending::<()>().await;
        });
        started_rx.await.expect("owned H2 task starts");

        let driver =
            ForwardingResponseDriver::spawn_h2(async { Ok::<(), hyper::Error>(()) }, task_set);
        assert!(
            dropped_rx.try_recv().is_err(),
            "executor task remains owned before driver cleanup"
        );
        let cancellation = ForwardingCancellation::new();
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        driver
            .abort_and_join(&cancellation, clock, 10_000)
            .await
            .expect("driver cleanup joins its complete H2 task set");
        dropped_rx
            .await
            .expect("driver completion follows executor task release");
    }

    #[tokio::test]
    async fn h2_response_driver_completes_after_natural_child_drain_without_abort() {
        let (executor, task_set) = H2StreamExecutor::new_unscoped();
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        executor.execute(async move {
            let _ = started_tx.send(());
            let _ = release_rx.await;
        });
        started_rx.await.expect("owned H2 task starts");
        drop(executor);

        let cancellation = ForwardingCancellation::new();
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let driver =
            ForwardingResponseDriver::spawn_h2(async { Ok::<(), hyper::Error>(()) }, task_set);
        let join = tokio::spawn(async move { driver.join(&cancellation, clock, 10_000).await });
        tokio::task::yield_now().await;
        assert!(
            !join.is_finished(),
            "outer completion cannot bypass a live executor child"
        );
        release_tx.send(()).expect("release child");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), join)
                .await
                .expect("natural task drain does not use the forced timer")
                .expect("driver join task succeeds"),
            Ok(())
        );
    }

    #[tokio::test]
    async fn completed_h2_response_fallback_joins_outer_and_children_without_failure() {
        let (executor, task_set) = H2StreamExecutor::new_unscoped();
        let (started_tx, started_rx) = oneshot::channel();
        let (dropped_tx, dropped_rx) = oneshot::channel();
        executor.execute(async move {
            let _drop_probe = H2TaskDropProbe(Some(dropped_tx));
            let _ = started_tx.send(());
            pending::<()>().await;
        });
        started_rx.await.expect("owned H2 task starts");

        let cancellation = ForwardingCancellation::new();
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let mut driver = ForwardingResponseDriver::spawn_h2(std::future::pending(), task_set);
        driver.mark_h2_response_complete();
        driver.begin_completed_cleanup_fallback();
        assert_eq!(driver.join(&cancellation, clock, 10_000).await, Ok(()));
        dropped_rx
            .await
            .expect("successful cleanup joins the executor child");
    }

    #[tokio::test]
    async fn h2_response_driver_reports_nested_task_panic_after_joining_outer() {
        let (executor, task_set) = H2StreamExecutor::new_unscoped();
        executor.execute(async { panic!("injected nested H2 task panic") });
        drop(executor);
        let cancellation = ForwardingCancellation::new();
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let driver = ForwardingResponseDriver::spawn_h2(std::future::pending(), task_set);
        let mut driver = driver;
        driver.mark_h2_response_complete();
        assert_eq!(
            tokio::time::timeout(
                Duration::from_secs(1),
                driver.join(&cancellation, clock, 10_000),
            )
            .await
            .expect("nested task panic aborts and joins the outer driver"),
            Err(RuntimeError::ServiceFailure)
        );
    }

    #[tokio::test]
    async fn completed_h2_response_does_not_mask_outer_task_panic() {
        let (executor, task_set) = H2StreamExecutor::new_unscoped();
        drop(executor);
        let mut driver = ForwardingResponseDriver::spawn_h2(
            async {
                panic!("injected outer H2 task panic");
                #[allow(unreachable_code)]
                Ok::<(), hyper::Error>(())
            },
            task_set,
        );
        driver.mark_h2_response_complete();
        let cancellation = ForwardingCancellation::new();
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        assert_eq!(
            driver.join(&cancellation, clock, 10_000).await,
            Err(RuntimeError::ServiceFailure)
        );
    }

    #[tokio::test]
    async fn cancelled_h2_response_joins_task_set_before_terminal_finish() {
        let (executor, task_set) = H2StreamExecutor::new_unscoped();
        let task_released = Arc::new(AtomicBool::new(false));
        let task_release_probe = H2TaskReleaseFlag(Arc::clone(&task_released));
        let (started_tx, started_rx) = oneshot::channel();
        executor.execute(async move {
            let _task_release_probe = task_release_probe;
            let _ = started_tx.send(());
            pending::<()>().await;
        });
        started_rx.await.expect("owned H2 task starts");
        drop(executor);

        let (_upstream, source) = TestBody::channel();
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let preparation =
            ForwardingResponseSource::prepare(&source, policy(8, 8, 4, 128, 5_000), clock, 10_000)
                .unwrap();
        let cancellation = ForwardingCancellation::new();
        let terminal_observed_release = Arc::new(AtomicBool::new(false));
        let mut response = ForwardingResponseSource::new(
            source,
            ForwardingResponseDriver::spawn_h2(std::future::pending(), task_set),
            preparation,
            None,
            ForwardingAdmission::for_test(()),
            ForwardingRetention::for_test(()),
            cancellation.clone(),
            ForwardingTerminalOwner::new(H2TaskOrderedTerminal {
                task_released: Arc::clone(&task_released),
                terminal_observed_release: Arc::clone(&terminal_observed_release),
            }),
            None,
        );

        cancellation.cancel();
        assert_eq!(
            std::future::poll_fn(|context| response.poll_data(context)).await,
            Err(RuntimeError::ServiceFailure)
        );
        assert!(task_released.load(Ordering::Acquire));
        assert!(terminal_observed_release.load(Ordering::Acquire));
    }

    #[test]
    fn h2_trailer_semantic_limits_cover_zero_tiny_and_exact_boundaries() {
        assert_eq!(
            neutral_h2_response_trailers(http::HeaderMap::new(), 0, 0).unwrap(),
            Vec::new()
        );

        let mut tiny = http::HeaderMap::new();
        tiny.insert("x", http::HeaderValue::from_static(""));
        let tiny = neutral_h2_response_trailers(tiny, 1, 1).unwrap();
        assert_eq!(tiny.len(), 1);
        assert_eq!(tiny[0].name().as_str(), "x");

        let mut exact = http::HeaderMap::new();
        exact.insert("x", http::HeaderValue::from_static("a"));
        exact.insert("y", http::HeaderValue::from_static("bb"));
        let exact = neutral_h2_response_trailers(exact, 2, 5).unwrap();
        assert_eq!(exact.len(), 2);

        let mut repeated = http::HeaderMap::new();
        repeated.append("x-repeat", http::HeaderValue::from_static("one"));
        repeated.append("x-repeat", http::HeaderValue::from_static("two"));
        let repeated = neutral_h2_response_trailers(repeated, 2, 22).unwrap();
        assert_eq!(
            repeated
                .iter()
                .map(|field| (field.name().as_str(), field.value().as_bytes()))
                .collect::<Vec<_>>(),
            [
                ("x-repeat", b"one".as_slice()),
                ("x-repeat", b"two".as_slice())
            ]
        );
    }

    #[test]
    fn h2_trailer_semantic_limits_reject_count_and_logical_byte_one_over() {
        let mut count_over = http::HeaderMap::new();
        count_over.insert("x", http::HeaderValue::from_static(""));
        assert_eq!(
            neutral_h2_response_trailers(count_over, 0, 1),
            Err(RuntimeError::LimitExceeded)
        );

        let mut bytes_over = http::HeaderMap::new();
        bytes_over.insert("x", http::HeaderValue::from_static("a"));
        assert_eq!(
            neutral_h2_response_trailers(bytes_over, 1, 1),
            Err(RuntimeError::LimitExceeded)
        );
    }

    struct PrivateTrailerSource(Option<AccessRuntimeResponseTrailers>);
    impl UpstreamResponseBody for PrivateTrailerSource {
        fn size_hint(&self) -> http_body::SizeHint {
            http_body::SizeHint::with_exact(0)
        }
        fn poll_data_only(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Bytes, ()>>> {
            Poll::Ready(None)
        }
        fn poll_ordered_trailers(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Result<Option<AccessRuntimeResponseTrailers>, ()>> {
            Poll::Ready(Ok(self.0.take()))
        }
    }

    fn private_response_policy() -> crate::HttpIngressHeaderPolicy {
        crate::HttpIngressHeaderPolicy::new(
            vec![],
            vec![],
            [
                "x-private-subject",
                "x-private-caller",
                "x-aw-identity-token-sha256",
            ]
            .into_iter()
            .map(|name| http_access_types::HeaderName::new(name).unwrap())
            .collect(),
        )
        .unwrap()
    }

    fn private_response_trailers(h2: bool) -> AccessRuntimeResponseTrailers {
        if h2 {
            let mut headers = http::HeaderMap::new();
            for name in [
                "x-private-subject",
                "x-private-caller",
                "x-aw-identity-token-sha256",
            ] {
                headers.insert(name, http::HeaderValue::from_static("private-sentinel"));
            }
            headers.insert("x-safe", http::HeaderValue::from_static("public"));
            AccessRuntimeResponseTrailers::Http2(headers)
        } else {
            AccessRuntimeResponseTrailers::Http1Ordered(
                [
                    "x-private-subject: private-sentinel\r\n",
                    "x-private-caller: private-sentinel\r\n",
                    "x-aw-identity-token-sha256: private-sentinel\r\n",
                    "x-safe: public\r\n",
                ]
                .into_iter()
                .map(|line| line.as_bytes().to_vec())
                .collect(),
            )
        }
    }

    #[tokio::test]
    async fn protected_response_trailers_are_filtered_before_observation_for_h1_and_h2() {
        for h2 in [false, true] {
            let events = Arc::new(Mutex::new(Vec::new()));
            let observation = SharedForwardingObservation::new(Box::new(RecordingObservation {
                events: events.clone(),
            }));
            let head = ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, vec![]).unwrap();
            observation.response_head(&head);
            observation.response_selected(crate::ForwardingResponseSelection::Finite);
            let body = PrivateTrailerSource(Some(private_response_trailers(h2)));
            let preparation = ForwardingResponseSource::prepare(
                &body,
                policy(16, 16, 4, 512, 1000),
                Arc::new(TestClock::new()),
                10000,
            )
            .unwrap()
            .with_header_policy(private_response_policy());
            let mut source = ForwardingResponseSource::new(
                body,
                ForwardingResponseDriver::spawn(async { Ok(()) }),
                preparation,
                Some(observation),
                ForwardingAdmission::for_test(()),
                ForwardingRetention::for_test(()),
                ForwardingCancellation::new(),
                ForwardingTerminalOwner::new(RecordingTerminal {
                    outcomes: Arc::new(Mutex::new(vec![])),
                    abandons: Arc::new(AtomicUsize::new(0)),
                }),
                None,
            );
            assert!(
                std::future::poll_fn(|cx| source.poll_data(cx))
                    .await
                    .unwrap()
                    .is_none()
            );
            let trailers = std::future::poll_fn(|cx| source.poll_trailers(cx))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(trailers.len(), 1);
            assert_eq!(trailers[0].name().as_str(), "x-safe");
            let observed = events.lock().unwrap().join("\n");
            assert!(observed.contains("x-safe"));
            assert!(!observed.contains("x-private"));
            assert!(!observed.contains("identity-token"));
        }
    }

    #[test]
    fn private_trailer_filter_preserves_limits_and_unowned_forbidden_checks() {
        for h2 in [false, true] {
            assert!(matches!(
                neutral_and_sanitize_response_trailers_with_policy(
                    private_response_trailers(h2),
                    3,
                    512,
                    &private_response_policy()
                ),
                Err(RuntimeError::LimitExceeded)
            ));
            assert!(matches!(
                neutral_and_sanitize_response_trailers_with_policy(
                    private_response_trailers(h2),
                    4,
                    512,
                    &crate::HttpIngressHeaderPolicy::default()
                ),
                Err(RuntimeError::ServiceFailure)
            ));
        }
        let raw =
            AccessRuntimeResponseTrailers::Http1Ordered(vec![b"content-length: 1\r\n".to_vec()]);
        assert!(matches!(
            neutral_and_sanitize_response_trailers_with_policy(
                raw,
                4,
                512,
                &private_response_policy()
            ),
            Err(RuntimeError::ServiceFailure)
        ));
    }

    #[test]
    fn h1_forbidden_response_trailers_fail_before_publication() {
        for name in forbidden_response_trailer_names() {
            let line = format!("{name}: blocked\r\n").into_bytes();
            assert_eq!(
                neutral_and_sanitize_response_trailers(
                    AccessRuntimeResponseTrailers::Http1Ordered(vec![line]),
                    1,
                    256,
                ),
                Err(RuntimeError::ServiceFailure),
                "name={name}"
            );
        }
    }

    #[test]
    fn h2_forbidden_response_trailers_fail_before_h1_publication() {
        for name in forbidden_response_trailer_names() {
            let mut trailers = http::HeaderMap::new();
            trailers.insert(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                http::HeaderValue::from_static("blocked"),
            );
            assert_eq!(
                neutral_and_sanitize_response_trailers(
                    AccessRuntimeResponseTrailers::Http2(trailers),
                    1,
                    256,
                ),
                Err(RuntimeError::ServiceFailure),
                "name={name}"
            );
        }
    }

    fn forbidden_response_trailer_names() -> [&'static str; 11] {
        [
            "authorization",
            "proxy-authorization",
            "host",
            "content-length",
            "content-encoding",
            "cache-control",
            "content-range",
            "content-type",
            "max-forwards",
            "cookie",
            "set-cookie",
        ]
    }
    use crate::{
        ForwardingObservation, ForwardingRequestHead, ForwardingResponseHead, ForwardingTerminal,
    };

    struct TestClock {
        started: Instant,
    }

    impl TestClock {
        fn new() -> Self {
            Self {
                started: Instant::now(),
            }
        }
    }

    impl Clock for TestClock {
        fn monotonic_millis(&self) -> u64 {
            u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
        }

        fn unix_millis(&self) -> u64 {
            0
        }

        fn sleep_until(&self, deadline_millis: u64) -> BoxFuture<'static, ()> {
            let now = self.monotonic_millis();
            Box::pin(tokio::time::sleep(Duration::from_millis(
                deadline_millis.saturating_sub(now),
            )))
        }
    }

    #[derive(Clone)]
    struct ControlledClock {
        now: Arc<AtomicU64>,
        changed: tokio::sync::watch::Sender<u64>,
    }

    impl ControlledClock {
        fn new() -> Self {
            let (changed, _) = tokio::sync::watch::channel(0);
            Self {
                now: Arc::new(AtomicU64::new(0)),
                changed,
            }
        }

        fn expire(&self, deadline_millis: u64) {
            self.now.store(deadline_millis, Ordering::SeqCst);
            self.changed.send_replace(deadline_millis);
        }
    }

    impl Clock for ControlledClock {
        fn monotonic_millis(&self) -> u64 {
            self.now.load(Ordering::SeqCst)
        }

        fn unix_millis(&self) -> u64 {
            0
        }

        fn sleep_until(&self, deadline_millis: u64) -> BoxFuture<'static, ()> {
            let mut changed = self.changed.subscribe();
            Box::pin(async move {
                loop {
                    if *changed.borrow_and_update() >= deadline_millis {
                        return;
                    }
                    if changed.changed().await.is_err() {
                        return;
                    }
                }
            })
        }
    }

    struct DropCount(Arc<AtomicUsize>);

    impl Drop for DropCount {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct ExactResponseAccounting {
        live: AtomicUsize,
        limit: usize,
        rejection: BodyStorageChargeError,
        attempts: Mutex<Vec<usize>>,
        allocation_failures: Mutex<Vec<(usize, usize)>>,
    }

    impl ExactResponseAccounting {
        fn new(limit: usize, rejection: BodyStorageChargeError) -> Self {
            Self {
                live: AtomicUsize::new(0),
                limit,
                rejection,
                attempts: Mutex::new(Vec::new()),
                allocation_failures: Mutex::new(Vec::new()),
            }
        }

        fn live(&self) -> usize {
            self.live.load(Ordering::SeqCst)
        }
    }

    impl BodyStorageAccounting for ExactResponseAccounting {
        fn try_charge(&self, bytes: usize) -> Result<(), BodyStorageChargeError> {
            self.attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(bytes);
            self.live
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                    current
                        .checked_add(bytes)
                        .filter(|projected| *projected <= self.limit)
                })
                .map(|_| ())
                .map_err(|_| self.rejection)
        }

        fn allocation_failed(&self, requested_capacity: usize) {
            self.allocation_failures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((requested_capacity, self.live()));
        }

        fn release(&self, bytes: usize) {
            self.live
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                    current.checked_sub(bytes)
                })
                .expect("response storage releases only successful live charges");
        }
    }

    struct RecordingDownstreamAbort(Arc<AtomicUsize>);

    impl ForwardingDownstreamAbort for RecordingDownstreamAbort {
        fn abort(self: Box<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct ResourceOrderingAbort {
        drops: Arc<AtomicUsize>,
        observed_drops: Arc<AtomicUsize>,
        aborts: Arc<AtomicUsize>,
    }

    impl ForwardingDownstreamAbort for ResourceOrderingAbort {
        fn abort(self: Box<Self>) {
            self.observed_drops
                .store(self.drops.load(Ordering::SeqCst), Ordering::SeqCst);
            self.aborts.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct RecordingTerminal {
        outcomes: Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
        abandons: Arc<AtomicUsize>,
    }

    impl ForwardingTerminal for RecordingTerminal {
        fn finish(
            &mut self,
            outcome: ForwardingTerminalOutcome,
        ) -> BoxFuture<'static, Result<(), RuntimeError>> {
            self.outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(outcome);
            Box::pin(std::future::ready(Ok(())))
        }

        fn abandon(&mut self) {
            self.abandons.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct GatedTerminal {
        outcomes: Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
        abandons: Arc<AtomicUsize>,
        started: Option<oneshot::Sender<()>>,
        release: Option<oneshot::Receiver<()>>,
    }

    impl ForwardingTerminal for GatedTerminal {
        fn finish(
            &mut self,
            outcome: ForwardingTerminalOutcome,
        ) -> BoxFuture<'static, Result<(), RuntimeError>> {
            self.outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(outcome);
            if let Some(started) = self.started.take() {
                let _ = started.send(());
            }
            let release = self
                .release
                .take()
                .expect("the gated terminal is finished exactly once");
            Box::pin(async move {
                release.await.map_err(|_| RuntimeError::ServiceFailure)?;
                Ok(())
            })
        }

        fn abandon(&mut self) {
            self.abandons.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct PendingFailureTerminal {
        outcomes: Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
        finishes: Arc<AtomicUsize>,
        abandons: Arc<AtomicUsize>,
    }

    impl ForwardingTerminal for PendingFailureTerminal {
        fn finish(
            &mut self,
            outcome: ForwardingTerminalOutcome,
        ) -> BoxFuture<'static, Result<(), RuntimeError>> {
            self.outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(outcome);
            self.finishes.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending())
        }

        fn abandon(&mut self) {
            self.abandons.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct RecordingObservation {
        events: Arc<Mutex<Vec<String>>>,
    }

    impl ForwardingObservation for RecordingObservation {
        fn request_head_preparation_failed(&mut self) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn request_head(
            &mut self,
            _record: ObservationRecord,
            _head: &ForwardingRequestHead,
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn request_body(
            &mut self,
            _record: ObservationRecord,
            _bytes: &[u8],
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn request_trailers(
            &mut self,
            _record: ObservationRecord,
            _field_count: usize,
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn request_source_complete(&mut self, _completion: ForwardingSourceCompletion) {}

        fn local_response(&mut self, _response: &ForwardingLocalResponse) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn response_head(
            &mut self,
            record: ObservationRecord,
            _head: &ForwardingResponseHead,
        ) -> ObservationDelivery {
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!(
                    "head:{}:{}",
                    record.source_attempt_id().get(),
                    record.sequence()
                ));
            ObservationDelivery::Accepted
        }

        fn response_body(
            &mut self,
            record: ObservationRecord,
            bytes: &[u8],
        ) -> ObservationDelivery {
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!(
                    "body:{}:{}:{}",
                    record.source_attempt_id().get(),
                    record.sequence(),
                    String::from_utf8_lossy(bytes)
                ));
            ObservationDelivery::Accepted
        }

        fn response_trailers(
            &mut self,
            record: ObservationRecord,
            trailers: &[HeaderField],
        ) -> ObservationDelivery {
            let names = trailers
                .iter()
                .map(|field| field.name().as_str())
                .collect::<Vec<_>>()
                .join(",");
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!(
                    "trailers:{}:{}:{names}",
                    record.source_attempt_id().get(),
                    record.sequence()
                ));
            ObservationDelivery::Accepted
        }

        fn response_source_complete(&mut self, completion: ForwardingSourceCompletion) {
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!(
                    "source:{}:{}:{:?}:{:?}:last={}:dropped={}",
                    completion.record().source_attempt_id().get(),
                    completion.record().sequence(),
                    completion.outcome(),
                    completion.integrity(),
                    completion
                        .last_sequence()
                        .map_or(-1, |value| i64::try_from(value).unwrap()),
                    completion.dropped_count()
                ));
        }

        fn delivery_complete(&mut self, completion: ForwardingDeliveryCompletion) {
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!(
                    "delivery:{:?}:{:?}",
                    completion.outcome(),
                    completion.provenance()
                ));
        }
    }

    #[test]
    fn fast_source_delivery_waits_for_effective_response_selection() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observation = SharedForwardingObservation::new(Box::new(RecordingObservation {
            events: Arc::clone(&events),
        }));
        let head = ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, Vec::new()).unwrap();
        observation.response_head(&head);
        let delivery = ForwardingResponseDeliveryObservation::new(Some(observation));

        delivery.source_complete(ForwardingDeliveryOutcome::Delivered);
        assert_eq!(
            events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_slice(),
            ["head:1:0"]
        );

        delivery.select_effective(ForwardingDeliveryCompletion::local(
            ForwardingDeliveryOutcome::Delivered,
        ));
        delivery.select_source();
        assert_eq!(
            events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_slice(),
            ["head:1:0", "delivery:Delivered:Local"]
        );
    }

    #[test]
    fn relinquished_pending_delivery_emits_nothing_when_abandoned() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observation = SharedForwardingObservation::new(Box::new(RecordingObservation {
            events: Arc::clone(&events),
        }));
        let head = ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, Vec::new()).unwrap();
        observation.response_head(&head);
        observation.response_selected(crate::ForwardingResponseSelection::Finite);
        let delivery = ForwardingResponseDeliveryObservation::new(Some(observation.clone()));

        // A gate that selects a local response hands the terminal over.
        delivery.relinquish();
        delivery.source_complete(ForwardingDeliveryOutcome::DownstreamCancelled);
        delivery.abandon_pending();
        assert_eq!(
            events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_slice(),
            ["head:1:0"]
        );

        // The local response then reports the exchange terminal itself.
        observation.observe_local_response_once(&crate::ForwardingLocalResponse::selected(403));
        observation.delivery_complete(ForwardingDeliveryOutcome::Delivered);
        assert_eq!(
            events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_slice(),
            ["head:1:0", "delivery:Delivered:Local"]
        );
    }

    #[test]
    fn abandoned_pending_response_preserves_source_delivery_failure() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observation = SharedForwardingObservation::new(Box::new(RecordingObservation {
            events: Arc::clone(&events),
        }));
        let head = ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, Vec::new()).unwrap();
        observation.response_head(&head);
        let delivery = ForwardingResponseDeliveryObservation::new(Some(observation));

        delivery.source_complete(ForwardingDeliveryOutcome::DeliveryFailed);
        delivery.abandon_pending();
        delivery.abandon_pending();
        assert_eq!(
            events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_slice(),
            [
                "head:1:0",
                "delivery:DeliveryFailed:Upstream(SourceAttemptId(1))"
            ]
        );
    }

    #[tokio::test]
    async fn public_response_parts_select_successful_upstream_delivery() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observation = SharedForwardingObservation::new(Box::new(RecordingObservation {
            events: Arc::clone(&events),
        }));
        let head = ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, Vec::new()).unwrap();
        observation.response_head(&head);
        let source = TestBody::empty();
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let preparation =
            ForwardingResponseBody::prepare(&source, policy(8, 4, 4, 128, 1_000), clock, 10_000)
                .unwrap();
        let body = ForwardingResponseBody::spawn(
            source,
            ForwardingResponseDriver::spawn(async { Ok(()) }),
            preparation,
            Some(observation),
            ForwardingAdmission::for_test(()),
            ForwardingRetention::for_test(()),
            ForwardingCancellation::new(),
            ForwardingTerminalOwner::new(RecordingTerminal {
                outcomes: Arc::new(Mutex::new(Vec::new())),
                abandons: Arc::new(AtomicUsize::new(0)),
            }),
            None,
            None,
        );
        let response = crate::ForwardingResponse::from_state(
            head,
            crate::forwarding_executor::ForwardingResponseState::Ordinary(body),
        );
        let (_, mut body) = response.into_parts().expect("ordinary response");

        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            std::future::poll_fn(|context| body.poll_trailers(context))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .last()
                .map(String::as_str),
            Some("delivery:Delivered:Upstream(SourceAttemptId(1))")
        );
    }

    fn policy(
        wire_bytes: u64,
        chunk_bytes: u64,
        trailer_count: u64,
        trailer_bytes: u64,
        idle_millis: u64,
    ) -> ResponsePolicy {
        ResponsePolicy::new(
            BodyLimits::new(
                wire_bytes,
                wire_bytes,
                1,
                1,
                chunk_bytes,
                trailer_count,
                trailer_bytes,
            )
            .unwrap(),
            idle_millis,
            RedirectPolicy::ReturnToCaller,
        )
        .unwrap()
    }

    #[test]
    fn response_chunk_debug_reports_only_length() {
        let resources = Arc::new(ForwardingResponseResources::new(
            ForwardingAdmission::for_test(()),
            ForwardingRetention::for_test(()),
        ));
        let chunk = ForwardingResponseChunk::new(Bytes::from_static(b"secret-body"), resources);

        let debug = format!("{chunk:?}");
        assert!(debug.contains("byte_length: 11"));
        assert!(!debug.contains("secret-body"));
    }

    fn body(
        source: TestBody,
        driver: impl Future<Output = Result<(), hyper::Error>> + Send + 'static,
        policy: ResponsePolicy,
        cancellation: ForwardingCancellation,
        drops: Arc<AtomicUsize>,
    ) -> (
        ForwardingResponseSource,
        Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
        Arc<AtomicUsize>,
    ) {
        body_with_clock(
            source,
            driver,
            policy,
            cancellation,
            drops,
            Arc::new(TestClock::new()),
            10_000,
        )
    }

    fn body_with_clock(
        source: TestBody,
        driver: impl Future<Output = Result<(), hyper::Error>> + Send + 'static,
        policy: ResponsePolicy,
        cancellation: ForwardingCancellation,
        drops: Arc<AtomicUsize>,
        clock: Arc<dyn Clock>,
        absolute_deadline_millis: u64,
    ) -> (
        ForwardingResponseSource,
        Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
        Arc<AtomicUsize>,
    ) {
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let preparation =
            ForwardingResponseSource::prepare(&source, policy, clock, absolute_deadline_millis)
                .unwrap();
        let response = ForwardingResponseSource::new(
            source,
            ForwardingResponseDriver::spawn(driver),
            preparation,
            None,
            ForwardingAdmission::for_test(DropCount(Arc::clone(&drops))),
            ForwardingRetention::for_test(DropCount(drops)),
            cancellation,
            ForwardingTerminalOwner::new(RecordingTerminal {
                outcomes: Arc::clone(&outcomes),
                abandons: Arc::clone(&abandons),
            }),
            None,
        );
        (response, outcomes, abandons)
    }

    type TrackedForwardingBody = (
        ForwardingResponseBody,
        Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
    );

    fn pumped_body(
        source: TestBody,
        driver: impl Future<Output = Result<(), hyper::Error>> + Send + 'static,
        policy: ResponsePolicy,
        cancellation: ForwardingCancellation,
        drops: Arc<AtomicUsize>,
    ) -> TrackedForwardingBody {
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let aborts = Arc::new(AtomicUsize::new(0));
        let preparation =
            ForwardingResponseBody::prepare(&source, policy, Arc::clone(&clock), 10_000).unwrap();
        let response = ForwardingResponseBody::spawn(
            source,
            ForwardingResponseDriver::spawn(driver),
            preparation,
            None,
            ForwardingAdmission::for_test(DropCount(Arc::clone(&drops))),
            ForwardingRetention::for_test(DropCount(drops)),
            cancellation,
            ForwardingTerminalOwner::new(RecordingTerminal {
                outcomes: Arc::clone(&outcomes),
                abandons: Arc::clone(&abandons),
            }),
            None,
            Some(Box::new(RecordingDownstreamAbort(Arc::clone(&aborts)))),
        );
        (response, outcomes, abandons, aborts)
    }

    fn controlled_pumped_body(
        source: TestBody,
        clock: Arc<ControlledClock>,
        idle_millis: u64,
    ) -> TrackedForwardingBody {
        controlled_pumped_body_with_driver(source, async { Ok(()) }, clock, idle_millis, 100, true)
    }

    fn controlled_pumped_body_with_driver(
        source: TestBody,
        driver: impl Future<Output = Result<(), hyper::Error>> + Send + 'static,
        clock: Arc<ControlledClock>,
        idle_millis: u64,
        absolute_deadline_millis: u64,
        track_delivery: bool,
    ) -> TrackedForwardingBody {
        let runtime_clock: Arc<dyn Clock> = clock;
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let aborts = Arc::new(AtomicUsize::new(0));
        let preparation = ForwardingResponseBody::prepare(
            &source,
            policy(16, 16, 4, 128, idle_millis),
            runtime_clock,
            absolute_deadline_millis,
        )
        .unwrap();
        let response = ForwardingResponseBody::spawn(
            source,
            ForwardingResponseDriver::spawn(driver),
            preparation,
            None,
            ForwardingAdmission::for_test(()),
            ForwardingRetention::for_test(()),
            ForwardingCancellation::new(),
            ForwardingTerminalOwner::new(RecordingTerminal {
                outcomes: Arc::clone(&outcomes),
                abandons: Arc::clone(&abandons),
            }),
            None,
            track_delivery.then(|| {
                Box::new(RecordingDownstreamAbort(Arc::clone(&aborts)))
                    as Box<dyn ForwardingDownstreamAbort>
            }),
        );
        (response, outcomes, abandons, aborts)
    }

    async fn wait_for_count(count: &AtomicUsize, expected: usize) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while count.load(Ordering::SeqCst) != expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the response actor did not reach the expected state");
    }

    #[allow(clippy::too_many_arguments)]
    fn pumped_body_with_abort(
        source: TestBody,
        driver: impl Future<Output = Result<(), hyper::Error>> + Send + 'static,
        policy: ResponsePolicy,
        cancellation: ForwardingCancellation,
        drops: Arc<AtomicUsize>,
        outcomes: Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
        abandons: Arc<AtomicUsize>,
        abort: Box<dyn ForwardingDownstreamAbort>,
    ) -> ForwardingResponseBody {
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let preparation =
            ForwardingResponseBody::prepare(&source, policy, Arc::clone(&clock), 10_000).unwrap();
        ForwardingResponseBody::spawn(
            source,
            ForwardingResponseDriver::spawn(driver),
            preparation,
            None,
            ForwardingAdmission::for_test(DropCount(Arc::clone(&drops))),
            ForwardingRetention::for_test(DropCount(drops)),
            cancellation,
            ForwardingTerminalOwner::new(RecordingTerminal { outcomes, abandons }),
            None,
            Some(abort),
        )
    }

    fn response_source_for_end_publication(
        drops: Arc<AtomicUsize>,
        outcomes: Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
        abandons: Arc<AtomicUsize>,
    ) -> (ForwardingResponseSource, Arc<ForwardingResponseResources>) {
        let source = TestBody::empty();
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let preparation =
            ForwardingResponseSource::prepare(&source, policy(8, 4, 4, 128, 1_000), clock, 10_000)
                .unwrap();
        let source = ForwardingResponseSource::new(
            source,
            ForwardingResponseDriver::spawn(async { Ok(()) }),
            preparation,
            None,
            ForwardingAdmission::for_test(DropCount(Arc::clone(&drops))),
            ForwardingRetention::for_test(DropCount(drops)),
            ForwardingCancellation::new(),
            ForwardingTerminalOwner::new(RecordingTerminal { outcomes, abandons }),
            None,
        );
        let resources = source.resources().unwrap();
        (source, resources)
    }

    #[tokio::test]
    async fn slices_transport_frames_without_recounting_wire_bytes() {
        let drops = Arc::new(AtomicUsize::new(0));
        let (mut body, outcomes, abandons) = body(
            TestBody::from(Bytes::from_static(b"abcdef")),
            async { Ok(()) },
            policy(6, 2, 4, 128, 1_000),
            ForwardingCancellation::new(),
            Arc::clone(&drops),
        );
        for expected in [b"ab".as_slice(), b"cd", b"ef"] {
            let chunk = std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(chunk.as_bytes(), expected);
        }
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            std::future::poll_fn(|context| body.poll_trailers(context))
                .await
                .unwrap()
                .is_none()
        );
        body.complete().await.unwrap();
        assert_eq!(body.observed_wire_bytes, 6);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn response_chunks_charge_actual_capacity_until_final_downstream_owner_drops() {
        let accounting = Arc::new(ExactResponseAccounting::new(
            usize::MAX,
            BodyStorageChargeError::GlobalCapacityExceeded,
        ));
        let source = TestBody::from(Bytes::from_static(b"tiny"));
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let preparation = ForwardingResponseBody::prepare(
            &source,
            policy(1_073_741_824, 4, 4, 128, 1_000),
            clock,
            10_000,
        )
        .unwrap();
        let mut response = ForwardingResponseBody::spawn(
            source,
            ForwardingResponseDriver::spawn(async { Ok(()) }),
            preparation,
            None,
            ForwardingAdmission::for_test_with_body_accounting(
                (),
                Arc::clone(&accounting) as Arc<dyn BodyStorageAccounting>,
            ),
            ForwardingRetention::for_test(()),
            ForwardingCancellation::new(),
            ForwardingTerminalOwner::new(RecordingTerminal {
                outcomes: Arc::new(Mutex::new(Vec::new())),
                abandons: Arc::new(AtomicUsize::new(0)),
            }),
            None,
            None,
        );

        assert_eq!(accounting.live(), 0, "the semantic maximum is not reserved");
        let chunk = std::future::poll_fn(|context| response.poll_data(context))
            .await
            .unwrap()
            .unwrap();
        let charged = 4 + RESPONSE_CHUNK_ACCOUNTING_BYTES;
        assert_eq!(accounting.live(), charged);
        assert_eq!(
            *accounting
                .attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [charged]
        );

        let final_downstream_owner = chunk.clone();
        drop(response);
        drop(chunk);
        assert_eq!(accounting.live(), charged);
        drop(final_downstream_owner);
        assert_eq!(accounting.live(), 0);
    }

    #[test]
    fn response_allocator_failure_rolls_back_before_reporting_requested_capacity() {
        let accounting = Arc::new(ExactResponseAccounting::new(
            usize::MAX,
            BodyStorageChargeError::GlobalCapacityExceeded,
        ));
        let body_accounting = Arc::clone(&accounting) as Arc<dyn BodyStorageAccounting>;
        assert_eq!(
            copy_charged_response_chunk_with_allocator(b"tiny", &body_accounting, |_| Err(())),
            Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::Unavailable
            ))
        );
        assert_eq!(accounting.live(), 0);
        assert_eq!(
            *accounting
                .attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [4 + RESPONSE_CHUNK_ACCOUNTING_BYTES]
        );
        assert_eq!(
            *accounting
                .allocation_failures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [(4, 0)]
        );
    }

    #[tokio::test]
    async fn response_chunk_accounting_denials_are_exact_and_leave_no_charge() {
        for rejection in [
            BodyStorageChargeError::QuotaSubjectCapacityExceeded,
            BodyStorageChargeError::GlobalCapacityExceeded,
            BodyStorageChargeError::Unavailable,
        ] {
            let accounting = Arc::new(ExactResponseAccounting::new(0, rejection));
            let source = TestBody::from(Bytes::from_static(b"denied"));
            let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
            let preparation = ForwardingResponseBody::prepare(
                &source,
                policy(6, 6, 4, 128, 1_000),
                clock,
                10_000,
            )
            .unwrap();
            let mut response = ForwardingResponseBody::spawn(
                source,
                ForwardingResponseDriver::spawn(async { Ok(()) }),
                preparation,
                None,
                ForwardingAdmission::for_test_with_body_accounting(
                    (),
                    Arc::clone(&accounting) as Arc<dyn BodyStorageAccounting>,
                ),
                ForwardingRetention::for_test(()),
                ForwardingCancellation::new(),
                ForwardingTerminalOwner::new(RecordingTerminal {
                    outcomes: Arc::new(Mutex::new(Vec::new())),
                    abandons: Arc::new(AtomicUsize::new(0)),
                }),
                None,
                None,
            );

            assert_eq!(
                std::future::poll_fn(|context| response.poll_data(context)).await,
                Err(RuntimeError::BodyStorageCharge(rejection))
            );
            assert_eq!(accounting.live(), 0);
            assert_eq!(
                *accounting
                    .attempts
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                [6 + RESPONSE_CHUNK_ACCOUNTING_BYTES]
            );
        }
    }

    #[tokio::test]
    async fn buffered_slice_precedes_idle_timeout_without_reset() {
        let (mut body, outcomes, _) = body(
            TestBody::from(Bytes::from_static(b"abcdef")),
            async { Ok(()) },
            policy(6, 2, 4, 128, 5_000),
            ForwardingCancellation::new(),
            Arc::new(AtomicUsize::new(0)),
        );
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .unwrap()
                .as_bytes(),
            b"ab"
        );
        body.idle_timer = Box::pin(std::future::ready(()));

        for expected in [b"cd".as_slice(), b"ef"] {
            assert_eq!(
                std::future::poll_fn(|context| body.poll_data(context))
                    .await
                    .unwrap()
                    .unwrap()
                    .as_bytes(),
                expected
            );
        }
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::DeadlineExceeded)
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![ForwardingTerminalOutcome::Failed]
        );
    }

    #[tokio::test]
    async fn consecutive_empty_response_frames_are_work_bounded_and_fail_closed() {
        let (mut sender, source) = TestBody::channel();
        let producer = tokio::spawn(async move {
            for _ in 0..=MAX_CONSECUTIVE_EMPTY_RESPONSE_FRAMES {
                if sender.send_data(Bytes::new()).await.is_err() {
                    break;
                }
            }
        });
        let (mut body, outcomes, _) = body(
            source,
            std::future::pending(),
            policy(1, 1, 4, 128, 5_000),
            ForwardingCancellation::new(),
            Arc::new(AtomicUsize::new(0)),
        );
        let mut polls = 0_u64;
        let error = std::future::poll_fn(|context| {
            polls = polls.saturating_add(1);
            let before = body.consecutive_empty_frames;
            let result = body.poll_data(context);
            assert!(
                body.consecutive_empty_frames.saturating_sub(before)
                    <= u64::try_from(MAX_INTERNAL_RESPONSE_EVENTS_PER_POLL).unwrap()
            );
            result
        })
        .await
        .unwrap_err();

        assert_eq!(error, RuntimeError::LimitExceeded);
        assert_eq!(
            body.consecutive_empty_frames,
            MAX_CONSECUTIVE_EMPTY_RESPONSE_FRAMES + 1
        );
        assert!(
            polls
                > MAX_CONSECUTIVE_EMPTY_RESPONSE_FRAMES
                    / u64::try_from(MAX_INTERNAL_RESPONSE_EVENTS_PER_POLL).unwrap()
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![ForwardingTerminalOutcome::Failed]
        );
        producer.await.unwrap();
    }

    #[tokio::test]
    async fn interleaved_empty_response_frames_have_no_lifetime_total_cap() {
        let frame_pairs = MAX_CONSECUTIVE_EMPTY_RESPONSE_FRAMES + 1;
        let (mut sender, source) = TestBody::channel();
        let producer = tokio::spawn(async move {
            for _ in 0..frame_pairs {
                sender.send_data(Bytes::new()).await.unwrap();
                sender.send_data(Bytes::from_static(b"x")).await.unwrap();
            }
        });
        let (mut body, _outcomes, _) = body(
            source,
            std::future::pending(),
            policy(frame_pairs, 1, 4, 128, 5_000),
            ForwardingCancellation::new(),
            Arc::new(AtomicUsize::new(0)),
        );

        for _ in 0..frame_pairs {
            let chunk = std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(chunk.as_bytes(), b"x");
            assert_eq!(body.consecutive_empty_frames, 0);
        }
        producer.await.unwrap();
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Ok(None)
        );
        assert_eq!(body.observed_wire_bytes, frame_pairs);
    }

    #[tokio::test]
    async fn chunk_clones_retain_resources_after_body_drop() {
        let drops = Arc::new(AtomicUsize::new(0));
        let (mut body, outcomes, abandons) = body(
            TestBody::from(Bytes::from_static(b"retained")),
            async { Ok(()) },
            policy(8, 8, 4, 128, 1_000),
            ForwardingCancellation::new(),
            Arc::clone(&drops),
        );
        let chunk = std::future::poll_fn(|context| body.poll_data(context))
            .await
            .unwrap()
            .unwrap();
        let clone = chunk.clone();
        drop(body);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert!(
            outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 1);
        drop(chunk);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(clone);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn rejects_wire_bytes_above_the_checked_limit() {
        let (mut sender, source) = TestBody::channel();
        sender
            .send_data(Bytes::from_static(b"abcdef"))
            .await
            .unwrap();
        let (mut body, _, _) = body(
            source,
            async { Ok(()) },
            policy(5, 5, 4, 128, 1_000),
            ForwardingCancellation::new(),
            Arc::new(AtomicUsize::new(0)),
        );
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::LimitExceeded)
        );
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::LimitExceeded)
        );
    }

    #[tokio::test]
    async fn bounds_raw_trailers_before_sanitizing_hop_fields() {
        let (mut sender, source) = TestBody::channel();
        tokio::spawn(async move {
            let mut trailers = http::HeaderMap::new();
            trailers.append("connection", http::HeaderValue::from_static("x-nominated"));
            trailers.append("x-nominated", http::HeaderValue::from_static("stripped"));
            sender.send_trailers(trailers).await.unwrap();
        });
        let (mut body, _, _) = body(
            source,
            async { Ok(()) },
            policy(8, 4, 1, 128, 1_000),
            ForwardingCancellation::new(),
            Arc::new(AtomicUsize::new(0)),
        );
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            std::future::poll_fn(|context| body.poll_trailers(context)).await,
            Err(RuntimeError::LimitExceeded)
        );
    }

    #[tokio::test]
    async fn returns_sanitized_neutral_trailers_and_preserves_duplicates() {
        let (mut sender, source) = TestBody::channel();
        tokio::spawn(async move {
            let mut trailers = http::HeaderMap::new();
            trailers.append("connection", http::HeaderValue::from_static("x-nominated"));
            trailers.append("x-nominated", http::HeaderValue::from_static("stripped"));
            trailers.append("x-result", http::HeaderValue::from_static("one"));
            trailers.append("x-result", http::HeaderValue::from_static("two"));
            sender.send_trailers(trailers).await.unwrap();
        });
        let (mut body, _, _) = body(
            source,
            async { Ok(()) },
            policy(8, 4, 8, 256, 1_000),
            ForwardingCancellation::new(),
            Arc::new(AtomicUsize::new(0)),
        );
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        let trailers = std::future::poll_fn(|context| body.poll_trailers(context))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(trailers.len(), 2);
        assert!(
            trailers
                .iter()
                .all(|field| field.name().as_str() == "x-result")
        );
        assert_eq!(trailers[0].value().as_bytes(), b"one");
        assert_eq!(trailers[1].value().as_bytes(), b"two");
    }

    #[tokio::test]
    async fn shared_observation_receives_delivered_chunks_and_sanitized_trailers() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let observation = Some(SharedForwardingObservation::new(Box::new(
            RecordingObservation {
                events: Arc::clone(&events),
            },
        )));
        let admission = ForwardingAdmission::for_test(());
        let retention = ForwardingRetention::for_test(());
        let cancellation = ForwardingCancellation::new();
        let terminal = ForwardingTerminalOwner::new(RecordingTerminal { outcomes, abandons });
        let (mut sender, source) = TestBody::channel();
        tokio::spawn(async move {
            sender
                .send_data(Bytes::from_static(b"observed"))
                .await
                .unwrap();
            let mut trailers = http::HeaderMap::new();
            trailers.append("connection", http::HeaderValue::from_static("x-strip"));
            trailers.append("x-strip", http::HeaderValue::from_static("gone"));
            trailers.append("x-result", http::HeaderValue::from_static("ok"));
            sender.send_trailers(trailers).await.unwrap();
        });
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let head = ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, Vec::new()).unwrap();
        observation
            .as_ref()
            .expect("the test installs an observer")
            .response_head(&head);
        observation
            .as_ref()
            .expect("the test installs an observer")
            .response_selected(crate::ForwardingResponseSelection::Forwarded);
        let preparation = ForwardingResponseSource::prepare(
            &source,
            policy(16, 16, 8, 256, 1_000),
            Arc::clone(&clock),
            10_000,
        )
        .unwrap();
        let mut body = ForwardingResponseSource::new(
            source,
            ForwardingResponseDriver::spawn(async { Ok(()) }),
            preparation,
            observation,
            admission,
            retention,
            cancellation,
            terminal,
            None,
        );
        body.delivery_observation().select_source();
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .unwrap()
                .as_bytes(),
            b"observed"
        );
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        let _ = std::future::poll_fn(|context| body.poll_trailers(context))
            .await
            .unwrap();
        // Source completion is reported as soon as the upstream source is
        // consumed, before the downstream delivery outcome exists.
        assert_eq!(
            *events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![
                "head:1:0",
                "body:1:1:observed",
                "trailers:1:2:x-result",
                "source:1:3:Complete:Complete:last=2:dropped=0",
            ]
        );
        body.complete().await.unwrap();
        assert_eq!(
            events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .last()
                .map(String::as_str),
            Some("delivery:Delivered:Upstream(SourceAttemptId(1))")
        );
    }

    #[tokio::test]
    async fn source_completion_precedes_delivery_and_downstream_cancellation_is_distinct() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let observation = SharedForwardingObservation::new(Box::new(RecordingObservation {
            events: Arc::clone(&events),
        }));
        let head = ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, Vec::new()).unwrap();
        observation.response_head(&head);
        observation.response_selected(crate::ForwardingResponseSelection::Forwarded);
        let admission = ForwardingAdmission::for_test(());
        let retention = ForwardingRetention::for_test(());
        let cancellation = ForwardingCancellation::new();
        let terminal = ForwardingTerminalOwner::new(RecordingTerminal { outcomes, abandons });
        let (mut sender, source) = TestBody::channel();
        tokio::spawn(async move {
            sender
                .send_data(Bytes::from_static(b"partial"))
                .await
                .unwrap();
            std::future::pending::<()>().await;
        });
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let preparation = ForwardingResponseSource::prepare(
            &source,
            policy(16, 16, 8, 256, 1_000),
            Arc::clone(&clock),
            10_000,
        )
        .unwrap();
        let mut body = ForwardingResponseSource::new(
            source,
            ForwardingResponseDriver::spawn(async { Ok(()) }),
            preparation,
            Some(observation),
            admission,
            retention,
            cancellation.clone(),
            terminal,
            None,
        );
        body.delivery_observation().select_source();
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .unwrap()
                .as_bytes(),
            b"partial"
        );
        let _ = body
            .terminate(
                RuntimeError::ServiceFailure,
                ForwardingTerminalOutcome::Cancelled,
            )
            .await;
        assert_eq!(
            *events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![
                "head:1:0",
                "body:1:1:partial",
                "source:1:2:PolicyCancelled:Complete:last=1:dropped=0",
                "delivery:DownstreamCancelled:Upstream(SourceAttemptId(1))",
            ]
        );
    }

    #[tokio::test]
    async fn dropped_response_records_taint_integrity_and_still_reach_the_terminal() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observation = SharedForwardingObservation::new(Box::new(DroppingObservation {
            events: Arc::clone(&events),
        }));
        let head = ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, Vec::new()).unwrap();
        assert_eq!(observation.response_head(&head).get(), 1);
        observation.response_selected(crate::ForwardingResponseSelection::Forwarded);
        observation.response_body(b"one");
        observation.response_body(b"two");
        observation.response_source_complete(ForwardingSourceOutcome::Truncated);
        observation.response_source_complete(ForwardingSourceOutcome::Complete);
        observation.delivery_complete(ForwardingDeliveryOutcome::DeliveryFailed);
        observation.delivery_complete(ForwardingDeliveryOutcome::Delivered);
        assert_eq!(
            *events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![
                "head:1:0",
                "body:1:1",
                "body:1:2",
                "source:1:3:Truncated:Gap:last=2:dropped=2",
                "delivery:DeliveryFailed:Upstream(SourceAttemptId(1))",
            ]
        );

        let second =
            ForwardingResponseHead::ordinary(HttpVersion::Http11, 502, Vec::new()).unwrap();
        assert_eq!(observation.response_head(&second).get(), 2);
        observation.response_selected(crate::ForwardingResponseSelection::Forwarded);
        observation.response_source_complete(ForwardingSourceOutcome::TransportFailure);
        assert_eq!(
            events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .last()
                .map(String::as_str),
            Some("source:2:1:TransportFailure:Complete:last=0:dropped=0")
        );
    }

    struct DroppingObservation {
        events: Arc<Mutex<Vec<String>>>,
    }

    impl ForwardingObservation for DroppingObservation {
        fn request_head_preparation_failed(&mut self) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn request_head(
            &mut self,
            _record: ObservationRecord,
            _head: &ForwardingRequestHead,
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn request_body(
            &mut self,
            _record: ObservationRecord,
            _bytes: &[u8],
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn request_trailers(
            &mut self,
            _record: ObservationRecord,
            _field_count: usize,
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn request_source_complete(&mut self, _completion: ForwardingSourceCompletion) {}

        fn local_response(&mut self, _response: &ForwardingLocalResponse) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn response_head(
            &mut self,
            record: ObservationRecord,
            _head: &ForwardingResponseHead,
        ) -> ObservationDelivery {
            self.events.lock().unwrap().push(format!(
                "head:{}:{}",
                record.source_attempt_id().get(),
                record.sequence()
            ));
            ObservationDelivery::Accepted
        }

        fn response_body(
            &mut self,
            record: ObservationRecord,
            _bytes: &[u8],
        ) -> ObservationDelivery {
            self.events.lock().unwrap().push(format!(
                "body:{}:{}",
                record.source_attempt_id().get(),
                record.sequence()
            ));
            ObservationDelivery::Dropped
        }

        fn response_trailers(
            &mut self,
            _record: ObservationRecord,
            _trailers: &[HeaderField],
        ) -> ObservationDelivery {
            ObservationDelivery::Dropped
        }

        fn response_source_complete(&mut self, completion: ForwardingSourceCompletion) {
            self.events.lock().unwrap().push(format!(
                "source:{}:{}:{:?}:{:?}:last={}:dropped={}",
                completion.record().source_attempt_id().get(),
                completion.record().sequence(),
                completion.outcome(),
                completion.integrity(),
                completion
                    .last_sequence()
                    .map_or(-1, |value| i64::try_from(value).unwrap()),
                completion.dropped_count()
            ));
        }

        fn delivery_complete(&mut self, completion: ForwardingDeliveryCompletion) {
            self.events.lock().unwrap().push(format!(
                "delivery:{:?}:{:?}",
                completion.outcome(),
                completion.provenance()
            ));
        }
    }

    #[tokio::test]
    async fn cancellation_aborts_driver_and_releases_lifetime() {
        let drops = Arc::new(AtomicUsize::new(0));
        let cancellation = ForwardingCancellation::new();
        let (_sender, source) = TestBody::channel();
        let (mut body, outcomes, abandons) = body(
            source,
            std::future::pending(),
            policy(8, 4, 4, 128, 5_000),
            cancellation.clone(),
            Arc::clone(&drops),
        );
        cancellation.cancel();
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::ServiceFailure)
        );
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![ForwardingTerminalOutcome::Cancelled]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn transport_body_error_aborts_and_joins_the_driver() {
        let (sender, source) = TestBody::channel();
        sender.abort();
        let driver_drops = Arc::new(AtomicUsize::new(0));
        let driver_owner = DropCount(Arc::clone(&driver_drops));
        let resource_drops = Arc::new(AtomicUsize::new(0));
        let (mut body, outcomes, abandons) = body(
            source,
            async move {
                let _driver_owner = driver_owner;
                std::future::pending::<Result<(), hyper::Error>>().await
            },
            policy(8, 4, 4, 128, 5_000),
            ForwardingCancellation::new(),
            Arc::clone(&resource_drops),
        );

        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::ServiceFailure)
        );
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
        assert_eq!(resource_drops.load(Ordering::SeqCst), 2);
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn transport_body_error_remains_sticky_after_driver_join() {
        let (sender, source) = TestBody::channel();
        sender.abort();
        let (mut body, outcomes, abandons) = body(
            source,
            async { Ok(()) },
            policy(8, 4, 4, 128, 5_000),
            ForwardingCancellation::new(),
            Arc::new(AtomicUsize::new(0)),
        );
        tokio::task::yield_now().await;
        let mut context = Context::from_waker(Waker::noop());
        assert_eq!(body.poll_driver(&mut context), Poll::Ready(Ok(())));

        for _ in 0..2 {
            assert_eq!(
                std::future::poll_fn(|context| body.poll_data(context)).await,
                Err(RuntimeError::ServiceFailure)
            );
        }
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn http1_driver_error_is_sticky_without_trailer_polling() {
        let (_sender, source) = TestBody::channel();
        let resource_drops = Arc::new(AtomicUsize::new(0));
        let (mut body, outcomes, abandons) = body(
            source,
            async {
                tokio::task::yield_now().await;
                panic!("injected HTTP/1 driver failure");
            },
            policy(8, 4, 4, 128, 5_000),
            ForwardingCancellation::new(),
            Arc::clone(&resource_drops),
        );

        for _ in 0..2 {
            assert_eq!(
                std::future::poll_fn(|context| body.poll_data(context)).await,
                Err(RuntimeError::ServiceFailure)
            );
        }
        assert_eq!(resource_drops.load(Ordering::SeqCst), 2);
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn idle_deadline_fails_pending_body_and_records_failure() {
        let (_sender, source) = TestBody::channel();
        let (mut body, outcomes, _) = body(
            source,
            std::future::pending(),
            policy(8, 4, 4, 128, 10),
            ForwardingCancellation::new(),
            Arc::new(AtomicUsize::new(0)),
        );
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::DeadlineExceeded)
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![ForwardingTerminalOutcome::Failed]
        );
    }

    #[tokio::test]
    async fn absolute_deadline_has_priority_over_ready_transport_data() {
        let (mut body, outcomes, _) = body(
            TestBody::from(Bytes::from_static(b"ready")),
            async { Ok(()) },
            policy(8, 8, 4, 128, 5_000),
            ForwardingCancellation::new(),
            Arc::new(AtomicUsize::new(0)),
        );
        body.absolute_timer = Box::pin(std::future::ready(()));
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::DeadlineExceeded)
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![ForwardingTerminalOutcome::Failed]
        );
    }

    #[tokio::test]
    async fn cancellation_wins_when_absolute_deadline_is_also_ready() {
        let cancellation = ForwardingCancellation::new();
        let (mut body, outcomes, _) = body(
            TestBody::from(Bytes::from_static(b"ready")),
            async { Ok(()) },
            policy(8, 8, 4, 128, 5_000),
            cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
        );
        body.absolute_timer = Box::pin(std::future::ready(()));
        cancellation.cancel();
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::ServiceFailure)
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![ForwardingTerminalOutcome::Cancelled]
        );
    }

    struct PendingTerminal {
        abandons: Arc<AtomicUsize>,
    }

    impl ForwardingTerminal for PendingTerminal {
        fn finish(
            &mut self,
            _outcome: ForwardingTerminalOutcome,
        ) -> BoxFuture<'static, Result<(), RuntimeError>> {
            Box::pin(std::future::pending())
        }

        fn abandon(&mut self) {
            self.abandons.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn dropping_pending_response_finish_abandons_once() {
        let abandons = Arc::new(AtomicUsize::new(0));
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let source = TestBody::empty();
        let preparation = ForwardingResponseSource::prepare(
            &source,
            policy(8, 4, 4, 128, 5_000),
            Arc::clone(&clock),
            10_000,
        )
        .unwrap();
        let mut body = ForwardingResponseSource::new(
            source,
            ForwardingResponseDriver::spawn(async { Ok(()) }),
            preparation,
            None,
            ForwardingAdmission::for_test(()),
            ForwardingRetention::for_test(()),
            ForwardingCancellation::new(),
            ForwardingTerminalOwner::new(PendingTerminal {
                abandons: Arc::clone(&abandons),
            }),
            None,
        );
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            std::future::poll_fn(|context| body.poll_trailers(context))
                .await
                .unwrap()
                .is_none()
        );
        let mut finish = Box::pin(body.complete());
        let mut context = Context::from_waker(Waker::noop());
        assert!(finish.as_mut().poll(&mut context).is_pending());
        drop(finish);
        drop(body);
        assert_eq!(abandons.load(Ordering::SeqCst), 1);
    }

    struct ReadyErrorTerminal {
        finishes: Arc<AtomicUsize>,
        abandons: Arc<AtomicUsize>,
    }

    #[derive(Default)]
    struct RecordingTerminalLifecycle(Mutex<Vec<crate::TerminalLifecycleReport>>);

    impl crate::TerminalLifecycleObserver for RecordingTerminalLifecycle {
        fn terminal(&self, report: crate::TerminalLifecycleReport) {
            self.0.lock().unwrap().push(report);
        }
    }

    impl ForwardingTerminal for ReadyErrorTerminal {
        fn finish(
            &mut self,
            _outcome: ForwardingTerminalOutcome,
        ) -> BoxFuture<'static, Result<(), RuntimeError>> {
            self.finishes.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(Err(RuntimeError::AuditConflict)))
        }

        fn abandon(&mut self) {
            self.abandons.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn ready_response_terminal_error_is_sticky_and_abandoned_once() {
        let finishes = Arc::new(AtomicUsize::new(0));
        let abandons = Arc::new(AtomicUsize::new(0));
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let lifecycle_observer = Arc::new(RecordingTerminalLifecycle::default());
        let source = TestBody::empty();
        let preparation = ForwardingResponseSource::prepare(
            &source,
            policy(8, 4, 4, 128, 5_000),
            Arc::clone(&clock),
            10_000,
        )
        .unwrap();
        let mut body = ForwardingResponseSource::new(
            source,
            ForwardingResponseDriver::spawn(async { Ok(()) }),
            preparation,
            None,
            ForwardingAdmission::for_test(()),
            ForwardingRetention::for_test(()),
            ForwardingCancellation::new(),
            ForwardingTerminalOwner::new(ReadyErrorTerminal {
                finishes: Arc::clone(&finishes),
                abandons: Arc::clone(&abandons),
            })
            .with_lifecycle(crate::HttpTerminalLifecycle::new(
                Arc::clone(&clock),
                lifecycle_observer.clone(),
            )),
            None,
        );
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );

        assert!(
            std::future::poll_fn(|context| body.poll_trailers(context))
                .await
                .unwrap()
                .is_none()
        );

        for _ in 0..2 {
            assert_eq!(body.complete().await, Err(RuntimeError::AuditConflict));
        }
        assert_eq!(finishes.load(Ordering::SeqCst), 1);
        assert_eq!(abandons.load(Ordering::SeqCst), 1);
        assert!(matches!(
            lifecycle_observer.0.lock().unwrap().as_slice(),
            [crate::TerminalLifecycleReport::Http {
                cause: crate::HttpTerminalCause::LocalError,
                ..
            }]
        ));
    }

    #[tokio::test]
    async fn driver_join_cancellation_wins_over_ready_deadline() {
        let cancellation = ForwardingCancellation::new();
        cancellation.cancel();
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let driver = ForwardingResponseDriver::spawn(std::future::pending());
        assert_eq!(
            driver.join(&cancellation, clock, 0).await,
            Err(RuntimeError::ServiceFailure)
        );
    }

    #[tokio::test]
    async fn abort_and_join_completes_for_pending_driver() {
        let cancellation = ForwardingCancellation::new();
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let driver = ForwardingResponseDriver::spawn(std::future::pending());
        assert_eq!(
            driver.abort_and_join(&cancellation, clock, 10_000).await,
            Ok(())
        );
    }

    #[tokio::test]
    async fn pending_failed_terminal_expires_with_original_error_and_exact_cleanup() {
        let (mut upstream, source) = TestBody::channel();
        let controlled_clock = Arc::new(ControlledClock::new());
        let clock: Arc<dyn Clock> = controlled_clock.clone();
        let preparation =
            ForwardingResponseBody::prepare(&source, policy(4, 4, 4, 128, 1_000), clock, 100)
                .unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let driver_drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let finishes = Arc::new(AtomicUsize::new(0));
        let abandons = Arc::new(AtomicUsize::new(0));
        let aborts = Arc::new(AtomicUsize::new(0));
        let observed_drops = Arc::new(AtomicUsize::new(usize::MAX));
        let driver_probe = DropCount(Arc::clone(&driver_drops));
        let mut body = ForwardingResponseBody::spawn(
            source,
            ForwardingResponseDriver::spawn(async move {
                let _driver_probe = driver_probe;
                std::future::pending().await
            }),
            preparation,
            None,
            ForwardingAdmission::for_test(DropCount(Arc::clone(&drops))),
            ForwardingRetention::for_test(DropCount(Arc::clone(&drops))),
            ForwardingCancellation::new(),
            ForwardingTerminalOwner::new(PendingFailureTerminal {
                outcomes: Arc::clone(&outcomes),
                finishes: Arc::clone(&finishes),
                abandons: Arc::clone(&abandons),
            }),
            None,
            Some(Box::new(ResourceOrderingAbort {
                drops: Arc::clone(&drops),
                observed_drops: Arc::clone(&observed_drops),
                aborts: Arc::clone(&aborts),
            })),
        );

        upstream
            .send_data(Bytes::from_static(b"too-large"))
            .await
            .unwrap();
        wait_for_count(&finishes, 1).await;
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert_eq!(aborts.load(Ordering::SeqCst), 0);

        controlled_clock.expire(100);
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::LimitExceeded)
        );
        wait_for_count(&drops, 2).await;
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::LimitExceeded)
        );
        assert_eq!(finishes.load(Ordering::SeqCst), 1);
        assert_eq!(abandons.load(Ordering::SeqCst), 1);
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
        assert_eq!(observed_drops.load(Ordering::SeqCst), 0);
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Failed]
        );
        drop(body);
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(abandons.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn declared_over_limit_pending_terminal_expires_and_releases_exactly_once() {
        let source = TestBody::from(Bytes::from_static(b"too large"));
        let controlled_clock = Arc::new(ControlledClock::new());
        let clock: Arc<dyn Clock> = controlled_clock.clone();
        let preparation =
            ForwardingResponseBody::prepare(&source, policy(4, 4, 4, 128, 1_000), clock, 100)
                .unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let driver_drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let finishes = Arc::new(AtomicUsize::new(0));
        let abandons = Arc::new(AtomicUsize::new(0));
        let aborts = Arc::new(AtomicUsize::new(0));
        let observed_drops = Arc::new(AtomicUsize::new(usize::MAX));
        let driver_probe = DropCount(Arc::clone(&driver_drops));
        let mut body = ForwardingResponseBody::spawn(
            source,
            ForwardingResponseDriver::spawn(async move {
                let _driver_probe = driver_probe;
                std::future::pending().await
            }),
            preparation,
            None,
            ForwardingAdmission::for_test(DropCount(Arc::clone(&drops))),
            ForwardingRetention::for_test(DropCount(Arc::clone(&drops))),
            ForwardingCancellation::new(),
            ForwardingTerminalOwner::new(PendingFailureTerminal {
                outcomes: Arc::clone(&outcomes),
                finishes: Arc::clone(&finishes),
                abandons: Arc::clone(&abandons),
            }),
            None,
            Some(Box::new(ResourceOrderingAbort {
                drops: Arc::clone(&drops),
                observed_drops: Arc::clone(&observed_drops),
                aborts: Arc::clone(&aborts),
            })),
        );

        wait_for_count(&finishes, 1).await;
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
        assert_eq!(observed_drops.load(Ordering::SeqCst), 0);

        controlled_clock.expire(100);
        wait_for_count(&drops, 2).await;
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::LimitExceeded)
        );
        assert_eq!(finishes.load(Ordering::SeqCst), 1);
        assert_eq!(abandons.load(Ordering::SeqCst), 1);
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Failed]
        );
        drop(body);
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(abandons.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn declared_over_limit_aborts_before_body_publication() {
        let drops = Arc::new(AtomicUsize::new(0));
        let (mut body, outcomes, abandons, aborts) = pumped_body(
            TestBody::from(Bytes::from_static(b"too large")),
            std::future::pending(),
            policy(4, 4, 4, 128, 1_000),
            ForwardingCancellation::new(),
            Arc::clone(&drops),
        );

        assert_eq!(aborts.load(Ordering::SeqCst), 1);
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::LimitExceeded)
        );
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::LimitExceeded)
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("declared-limit cleanup did not finish");
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
        wait_for_count(&drops, 2).await;
        drop(body);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn wire_limit_aborts_downstream_before_releasing_resources() {
        let (mut upstream, source) = TestBody::channel();
        let producer = tokio::spawn(async move {
            upstream
                .send_data(Bytes::from_static(b"too-large"))
                .await
                .unwrap();
        });
        let drops = Arc::new(AtomicUsize::new(0));
        let observed_drops = Arc::new(AtomicUsize::new(usize::MAX));
        let aborts = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let mut body = pumped_body_with_abort(
            source,
            async { Ok(()) },
            policy(4, 4, 4, 128, 1_000),
            ForwardingCancellation::new(),
            Arc::clone(&drops),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
            Box::new(ResourceOrderingAbort {
                drops: Arc::clone(&drops),
                observed_drops: Arc::clone(&observed_drops),
                aborts: Arc::clone(&aborts),
            }),
        );

        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::LimitExceeded)
        );
        producer.await.unwrap();
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
        assert_eq!(observed_drops.load(Ordering::SeqCst), 0);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn downstream_drop_before_end_publication_records_cancelled() {
        let drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let aborts = Arc::new(AtomicUsize::new(0));
        let body = pumped_body_with_abort(
            TestBody::empty(),
            std::future::pending(),
            policy(8, 4, 4, 128, 1_000),
            ForwardingCancellation::new(),
            Arc::clone(&drops),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
            Box::new(RecordingDownstreamAbort(Arc::clone(&aborts))),
        );
        tokio::task::yield_now().await;

        drop(body);
        wait_for_count(&drops, 2).await;
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Cancelled]
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn shared_cancellation_before_end_publication_never_records_completed() {
        let drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let aborts = Arc::new(AtomicUsize::new(0));
        let cancellation = ForwardingCancellation::new();
        let mut body = pumped_body_with_abort(
            TestBody::empty(),
            std::future::pending(),
            policy(8, 4, 4, 128, 1_000),
            cancellation.clone(),
            Arc::clone(&drops),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
            Box::new(RecordingDownstreamAbort(Arc::clone(&aborts))),
        );
        tokio::task::yield_now().await;

        cancellation.cancel();
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            std::future::poll_fn(|context| body.poll_trailers(context)).await,
            Err(RuntimeError::ServiceFailure)
        );
        wait_for_count(&drops, 2).await;
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Cancelled]
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn deadline_before_end_publication_never_records_completed() {
        let (_upstream, source) = TestBody::channel();
        let drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let aborts = Arc::new(AtomicUsize::new(0));
        let mut body = pumped_body_with_abort(
            source,
            std::future::pending(),
            policy(8, 4, 4, 128, 10),
            ForwardingCancellation::new(),
            Arc::clone(&drops),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
            Box::new(RecordingDownstreamAbort(Arc::clone(&aborts))),
        );

        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::DeadlineExceeded)
        );
        wait_for_count(&drops, 2).await;
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn no_abort_response_completes_at_queue_publication() {
        let source = TestBody::empty();
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let preparation = ForwardingResponseBody::prepare(
            &source,
            policy(8, 4, 4, 128, 1_000),
            Arc::clone(&clock),
            10_000,
        )
        .unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let (started, started_receiver) = oneshot::channel();
        let (release, release_receiver) = oneshot::channel();
        let body = ForwardingResponseBody::spawn(
            source,
            ForwardingResponseDriver::spawn(async { Ok(()) }),
            preparation,
            None,
            ForwardingAdmission::for_test(DropCount(Arc::clone(&drops))),
            ForwardingRetention::for_test(DropCount(Arc::clone(&drops))),
            ForwardingCancellation::new(),
            ForwardingTerminalOwner::new(GatedTerminal {
                outcomes: Arc::clone(&outcomes),
                abandons: Arc::clone(&abandons),
                started: Some(started),
                release: Some(release_receiver),
            }),
            None,
            None,
        );

        started_receiver.await.unwrap();
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Completed]
        );
        drop(body);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        release.send(()).unwrap();
        wait_for_count(&drops, 2).await;
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn pending_completed_terminal_is_bounded_by_absolute_deadline() {
        let source = TestBody::empty();
        let test_clock = Arc::new(TestClock::new());
        let clock: Arc<dyn Clock> = test_clock.clone();
        let absolute_deadline = test_clock.monotonic_millis().saturating_add(100);
        let preparation = ForwardingResponseBody::prepare(
            &source,
            policy(8, 4, 4, 128, 1_000),
            clock,
            absolute_deadline,
        )
        .unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let aborts = Arc::new(AtomicUsize::new(0));
        let (started, started_receiver) = oneshot::channel();
        let (_release, release_receiver) = oneshot::channel();
        let mut body = ForwardingResponseBody::spawn(
            source,
            ForwardingResponseDriver::spawn(async { Ok(()) }),
            preparation,
            None,
            ForwardingAdmission::for_test(DropCount(Arc::clone(&drops))),
            ForwardingRetention::for_test(DropCount(Arc::clone(&drops))),
            ForwardingCancellation::new(),
            ForwardingTerminalOwner::new(GatedTerminal {
                outcomes: Arc::clone(&outcomes),
                abandons: Arc::clone(&abandons),
                started: Some(started),
                release: Some(release_receiver),
            }),
            None,
            Some(Box::new(RecordingDownstreamAbort(Arc::clone(&aborts)))),
        );

        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            body.poll_trailers(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        started_receiver.await.unwrap();
        assert_eq!(
            std::future::poll_fn(|context| body.poll_trailers(context)).await,
            Err(RuntimeError::DeadlineExceeded)
        );
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
        assert_eq!(abandons.load(Ordering::SeqCst), 1);
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Completed]
        );
    }

    #[tokio::test]
    async fn trailer_conversion_failure_aborts_before_release_and_records_failed() {
        let drops = Arc::new(AtomicUsize::new(0));
        let observed_drops = Arc::new(AtomicUsize::new(usize::MAX));
        let aborts = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let (source, resources) = response_source_for_end_publication(
            Arc::clone(&drops),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        );
        let (sender, mut body) = Channel::<Bytes, RuntimeError>::new(1);
        let (published_trailers, _published_trailers_receiver) = oneshot::channel();
        let errors = ForwardingResponseErrorState::default();
        let (completion, completion_receiver) = oneshot::channel();
        let (_downstream_cancel, mut downstream_cancelled) = oneshot::channel();
        let cancellation = ForwardingCancellation::new();
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());

        finish_forward_response_pump(
            source,
            Some(sender),
            Some(Box::new(ResourceOrderingAbort {
                drops: Arc::clone(&drops),
                observed_drops: Arc::clone(&observed_drops),
                aborts: Arc::clone(&aborts),
            })),
            errors.clone(),
            resources,
            Some(completion),
            Err(RuntimeError::LimitExceeded),
            None,
            published_trailers,
            &mut downstream_cancelled,
            &cancellation,
            &clock,
            10_000,
        )
        .await;

        assert_eq!(errors.get(), Some(RuntimeError::LimitExceeded));
        assert_eq!(
            completion_receiver.await.unwrap(),
            Err(RuntimeError::LimitExceeded)
        );
        assert!(
            Pin::new(&mut body)
                .poll_frame(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
        assert_eq!(observed_drops.load(Ordering::SeqCst), 0);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn closed_trailer_receiver_records_cancelled_before_release() {
        let drops = Arc::new(AtomicUsize::new(0));
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let abandons = Arc::new(AtomicUsize::new(0));
        let aborts = Arc::new(AtomicUsize::new(0));
        let (source, resources) = response_source_for_end_publication(
            Arc::clone(&drops),
            Arc::clone(&outcomes),
            Arc::clone(&abandons),
        );
        let (sender, body) = Channel::<Bytes, RuntimeError>::new(1);
        drop(body);
        let (published_trailers, published_trailers_receiver) = oneshot::channel();
        drop(published_trailers_receiver);
        let errors = ForwardingResponseErrorState::default();
        let (completion, completion_receiver) = oneshot::channel();
        let (_downstream_cancel, mut downstream_cancelled) = oneshot::channel();
        let cancellation = ForwardingCancellation::new();
        let clock: Arc<dyn Clock> = Arc::new(TestClock::new());
        let trailers = vec![b"x-result: complete\r\n".to_vec()];

        finish_forward_response_pump(
            source,
            Some(sender),
            Some(Box::new(RecordingDownstreamAbort(Arc::clone(&aborts)))),
            errors.clone(),
            resources,
            Some(completion),
            Ok(Some(trailers)),
            None,
            published_trailers,
            &mut downstream_cancelled,
            &cancellation,
            &clock,
            10_000,
        )
        .await;

        assert_eq!(errors.get(), None);
        assert_eq!(
            completion_receiver.await.unwrap(),
            Err(RuntimeError::ServiceFailure)
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Cancelled]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn complete_chunk_without_consumption_expires_delivery_watchdog() {
        let clock = Arc::new(ControlledClock::new());
        let (mut body, outcomes, abandons, aborts) = controlled_pumped_body(
            TestBody::from(Bytes::from_static(b"complete")),
            Arc::clone(&clock),
            10,
        );

        let delivery = body.delivery.as_ref().unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let published = delivery
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .outstanding
                    == 1;
                if published {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the response actor did not publish its complete chunk");
        assert_eq!(
            delivery
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .outstanding,
            1
        );
        clock.expire(10);
        wait_for_count(&aborts, 1).await;
        assert_eq!(
            tokio::time::timeout(
                Duration::from_secs(1),
                std::future::poll_fn(|context| body.poll_actor_completion(context)),
            )
            .await
            .expect("the zero-consumption actor did not finish"),
            Err(RuntimeError::DeadlineExceeded)
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn empty_response_without_end_observation_expires_delivery_watchdog() {
        let clock = Arc::new(ControlledClock::new());
        let (mut body, outcomes, abandons, aborts) =
            controlled_pumped_body(TestBody::empty(), Arc::clone(&clock), 10);

        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
        );
        clock.expire(10);
        wait_for_count(&aborts, 1).await;
        assert_eq!(
            std::future::poll_fn(|context| body.poll_trailers(context)).await,
            Err(RuntimeError::DeadlineExceeded)
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn blocked_trailer_publication_expires_delivery_watchdog() {
        let (mut upstream, source) = TestBody::channel();
        drop(tokio::spawn(async move {
            upstream
                .send_data(Bytes::from_static(b"data"))
                .await
                .unwrap();
            let mut trailers = http::HeaderMap::new();
            trailers.append("x-result", http::HeaderValue::from_static("complete"));
            upstream.send_trailers(trailers).await.unwrap();
        }));
        let clock = Arc::new(ControlledClock::new());
        let (mut body, outcomes, abandons, aborts) =
            controlled_pumped_body(source, Arc::clone(&clock), 10);
        let chunk = std::future::poll_fn(|context| body.poll_data(context))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(chunk.as_bytes(), b"data");
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        let delivery = body.delivery.as_ref().unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let publication_blocked = {
                    let state = delivery
                        .inner
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state.outstanding == 1 && state.wait_started
                };
                if publication_blocked {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the response actor did not block trailer publication behind data");

        clock.expire(10);
        wait_for_count(&aborts, 1).await;
        assert_eq!(
            std::future::poll_fn(|context| body.poll_trailers(context)).await,
            Err(RuntimeError::DeadlineExceeded)
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
        drop(chunk);
    }

    #[tokio::test]
    async fn final_delivery_and_end_ack_win_at_the_idle_boundary() {
        let clock = Arc::new(ControlledClock::new());
        let (mut body, outcomes, abandons, aborts) = controlled_pumped_body(
            TestBody::from(Bytes::from_static(b"done")),
            Arc::clone(&clock),
            10,
        );

        let chunk = std::future::poll_fn(|context| body.poll_data(context))
            .await
            .unwrap()
            .unwrap();
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            body.poll_trailers(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        clock.expire(10);
        drop(chunk);
        assert!(
            std::future::poll_fn(|context| body.poll_trailers(context))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn final_chunk_clone_controls_delivery_completion() {
        let drops = Arc::new(AtomicUsize::new(0));
        let (mut body, outcomes, abandons, aborts) = pumped_body(
            TestBody::from(Bytes::from_static(b"clone")),
            async { Ok(()) },
            policy(5, 5, 4, 128, 1_000),
            ForwardingCancellation::new(),
            drops,
        );

        let chunk = std::future::poll_fn(|context| body.poll_data(context))
            .await
            .unwrap()
            .unwrap();
        let first_clone = chunk.clone();
        let final_clone = chunk.clone();
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            body.poll_trailers(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(chunk);
        drop(first_clone);
        tokio::task::yield_now().await;
        assert!(
            outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
        );
        drop(final_clone);
        assert!(
            std::future::poll_fn(|context| body.poll_trailers(context))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn abort_capable_trailers_wait_for_final_chunk_and_complete_sanitized() {
        let (mut upstream, source) = TestBody::channel();
        drop(tokio::spawn(async move {
            upstream
                .send_data(Bytes::from_static(b"data"))
                .await
                .unwrap();
            let mut trailers = http::HeaderMap::new();
            trailers.append("connection", http::HeaderValue::from_static("x-strip"));
            trailers.append("x-strip", http::HeaderValue::from_static("removed"));
            trailers.append("x-result", http::HeaderValue::from_static("one"));
            trailers.append("x-result", http::HeaderValue::from_static("two"));
            upstream.send_trailers(trailers).await.unwrap();
        }));
        let drops = Arc::new(AtomicUsize::new(0));
        let (mut body, outcomes, abandons, aborts) = pumped_body(
            source,
            async { Ok(()) },
            policy(4, 4, 8, 256, 1_000),
            ForwardingCancellation::new(),
            Arc::clone(&drops),
        );

        let chunk = std::future::poll_fn(|context| body.poll_data(context))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(chunk.as_bytes(), b"data");
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        let delivery = Arc::clone(body.delivery.as_ref().unwrap());
        tokio::time::timeout(
            Duration::from_secs(1),
            std::future::poll_fn(|context| {
                assert!(body.poll_trailers(context).is_pending());
                let state = delivery
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.end_observed {
                    assert_eq!(state.outstanding, 1);
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
        )
        .await
        .expect("the public body did not observe the upstream trailers");
        assert!(
            outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
        );
        assert_eq!(drops.load(Ordering::SeqCst), 0);

        drop(chunk);
        let trailers = std::future::poll_fn(|context| body.poll_trailers(context))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(trailers.len(), 2);
        assert_eq!(trailers[0].name().as_str(), "x-result");
        assert_eq!(trailers[0].value().as_bytes(), b"one");
        assert_eq!(trailers[1].name().as_str(), "x-result");
        assert_eq!(trailers[1].value().as_bytes(), b"two");
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        drop(body);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn delivery_guards_are_fifo_with_exact_rollback_and_no_late_progress() {
        let delivery = ForwardingResponseDeliveryTracker::new();
        let first = delivery.register();
        let second = delivery.register();
        let unsent = delivery.register();

        let delivered_first = delivery.take_next().unwrap();
        assert!(Arc::ptr_eq(&first, &delivered_first));
        assert!(!delivery.rollback_tail(&first));
        assert!(delivery.rollback_tail(&unsent));
        let delivered_second = delivery.take_next().unwrap();
        assert!(Arc::ptr_eq(&second, &delivered_second));
        assert!(delivery.take_next().is_none());
        drop(unsent);
        drop(first);
        drop(delivered_first);
        delivery.begin_wait();
        assert!(
            delivery
                .poll_event(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );

        delivery.acknowledge_end();
        assert!(matches!(
            delivery.poll_event(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(ForwardingResponseDeliveryEvent::Progress)
        ));
        let final_clone = Arc::clone(&delivered_second);
        drop(second);
        drop(delivered_second);
        assert!(
            delivery
                .poll_event(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(final_clone);
        assert!(matches!(
            delivery.poll_event(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(ForwardingResponseDeliveryEvent::Ready)
        ));

        let late = delivery.register();
        let delivered_late = delivery.take_next().unwrap();
        drop(late);
        delivery.deactivate();
        let outstanding = delivery
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .outstanding;
        drop(delivered_late);
        let state = delivery
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.outstanding, outstanding);
        assert_eq!(state.progress, 0);
    }

    #[tokio::test]
    async fn idle_watchdog_fires_without_downstream_body_polling() {
        let (_upstream, source) = TestBody::channel();
        let drops = Arc::new(AtomicUsize::new(0));
        let (mut body, outcomes, abandons, aborts) = pumped_body(
            source,
            std::future::pending(),
            policy(8, 4, 4, 128, 10),
            ForwardingCancellation::new(),
            Arc::clone(&drops),
        );

        wait_for_count(&aborts, 1).await;
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::DeadlineExceeded)
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
        wait_for_count(&drops, 2).await;
        drop(body);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn full_downstream_channel_is_bounded_by_idle_watchdog() {
        let drops = Arc::new(AtomicUsize::new(0));
        let (mut body, outcomes, abandons, aborts) = pumped_body(
            TestBody::from(Bytes::from_static(b"abcdefgh")),
            std::future::pending(),
            policy(8, 1, 4, 128, 10),
            ForwardingCancellation::new(),
            Arc::clone(&drops),
        );

        wait_for_count(&aborts, 1).await;
        wait_for_count(&drops, 2).await;
        let queued = std::future::poll_fn(|context| body.poll_data(context))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(queued.as_bytes(), b"a");
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(
            std::future::poll_fn(|context| body.poll_data(context)).await,
            Err(RuntimeError::DeadlineExceeded)
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
        drop(body);
        drop(queued);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn clean_actor_waits_for_the_last_delivered_chunk() {
        let drops = Arc::new(AtomicUsize::new(0));
        let (mut body, outcomes, abandons, aborts) = pumped_body(
            TestBody::from(Bytes::from_static(b"ok")),
            async { Ok(()) },
            policy(2, 2, 4, 128, 1_000),
            ForwardingCancellation::new(),
            Arc::clone(&drops),
        );

        let chunk = std::future::poll_fn(|context| body.poll_data(context))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(chunk.as_bytes(), b"ok");
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            body.poll_trailers(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(
            outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
        );
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(chunk);
        assert!(
            std::future::poll_fn(|context| body.poll_trailers(context))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        drop(body);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn dropping_downstream_receiver_cancels_and_joins_without_abort_callback() {
        let (_upstream, source) = TestBody::channel();
        let drops = Arc::new(AtomicUsize::new(0));
        let (body, outcomes, abandons, aborts) = pumped_body(
            source,
            std::future::pending(),
            policy(8, 4, 4, 128, 1_000),
            ForwardingCancellation::new(),
            Arc::clone(&drops),
        );

        drop(body);
        wait_for_count(&drops, 2).await;
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Cancelled]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_completed_driver_cleanup_does_not_poll_its_fired_drain_timer_again() {
        let (mut sender, source) = TestBody::channel();
        tokio::spawn(async move {
            sender.send_trailers(http::HeaderMap::new()).await.unwrap();
        });
        let driver_drops = Arc::new(AtomicUsize::new(0));
        let driver_owner = DropCount(Arc::clone(&driver_drops));
        let clock = Arc::new(ControlledClock::new());
        let runtime_clock: Arc<dyn Clock> = clock.clone();
        let (mut body, _outcomes, _) = body_with_clock(
            source,
            async move {
                let _driver_owner = driver_owner;
                std::future::pending::<Result<(), hyper::Error>>().await
            },
            policy(8, 4, 4, 128, 10),
            ForwardingCancellation::new(),
            Arc::new(AtomicUsize::new(0)),
            runtime_clock,
            10_000,
        );
        tokio::task::yield_now().await;
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        let mut context = Context::from_waker(Waker::noop());
        // Reading the end arms the drain timer.
        assert!(body.poll_trailers(&mut context).is_pending());
        assert!(
            body.poll_completed_h2_driver_cleanup(&mut context)
                .is_pending()
        );
        clock.expire(1_000);
        // The timer fires and the driver is aborted; it has not ended yet.
        assert!(
            body.poll_completed_h2_driver_cleanup(&mut context)
                .is_pending()
        );
        assert!(body.driver_drain_expired);
        // Polled again before the aborted driver has ended.
        assert!(
            body.poll_completed_h2_driver_cleanup(&mut context)
                .is_pending()
        );
        std::future::poll_fn(|context| body.poll_completed_h2_driver_cleanup(context)).await;
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn terminal_driver_drain_is_bounded_after_trailers() {
        assert_eq!(COMPLETED_DRIVER_DRAIN_MILLIS, 1_000);
        assert_eq!(ABORTED_DRIVER_JOIN_MILLIS, 5_000);
        let (mut sender, source) = TestBody::channel();
        tokio::spawn(async move {
            let mut trailers = http::HeaderMap::new();
            trailers.append("x-result", http::HeaderValue::from_static("complete"));
            sender.send_trailers(trailers).await.unwrap();
        });
        let driver_drops = Arc::new(AtomicUsize::new(0));
        let driver_owner = DropCount(Arc::clone(&driver_drops));
        let resource_drops = Arc::new(AtomicUsize::new(0));
        let clock = Arc::new(ControlledClock::new());
        let runtime_clock: Arc<dyn Clock> = clock.clone();
        let (mut body, outcomes, _) = body_with_clock(
            source,
            async move {
                let _driver_owner = driver_owner;
                std::future::pending::<Result<(), hyper::Error>>().await
            },
            policy(8, 4, 4, 128, 10),
            ForwardingCancellation::new(),
            Arc::clone(&resource_drops),
            runtime_clock,
            10_000,
        );
        tokio::task::yield_now().await;
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        let mut context = Context::from_waker(Waker::noop());
        assert!(body.poll_trailers(&mut context).is_pending());
        clock.expire(999);
        assert!(body.poll_trailers(&mut context).is_pending());
        assert!(!body.driver_drain_expired);
        assert_eq!(driver_drops.load(Ordering::SeqCst), 0);
        clock.expire(1_000);
        assert!(body.poll_trailers(&mut context).is_pending());
        assert!(body.driver_drain_expired);
        let trailers = std::future::poll_fn(|context| body.poll_trailers(context))
            .await
            .unwrap()
            .unwrap();
        body.complete().await.unwrap();
        assert_eq!(trailers.len(), 1);
        assert_eq!(trailers[0].name().as_str(), "x-result");
        assert_eq!(trailers[0].value().as_bytes(), b"complete");
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
        assert_eq!(resource_drops.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn absolute_deadline_caps_completed_driver_cleanup_without_reclassifying_response() {
        let driver_drops = Arc::new(AtomicUsize::new(0));
        let driver_owner = DropCount(Arc::clone(&driver_drops));
        let resource_drops = Arc::new(AtomicUsize::new(0));
        let clock = Arc::new(ControlledClock::new());
        let runtime_clock: Arc<dyn Clock> = clock.clone();
        let (mut body, outcomes, _) = body_with_clock(
            TestBody::empty(),
            async move {
                let _driver_owner = driver_owner;
                std::future::pending::<Result<(), hyper::Error>>().await
            },
            policy(8, 4, 4, 128, 5_000),
            ForwardingCancellation::new(),
            Arc::clone(&resource_drops),
            runtime_clock,
            100,
        );
        tokio::task::yield_now().await;
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            body.poll_trailers(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(matches!(body.trailers, TrailerState::Ready(None)));

        clock.expire(100);
        let trailers = std::future::poll_fn(|context| body.poll_trailers(context))
            .await
            .unwrap();
        assert!(trailers.is_none());
        body.complete().await.unwrap();
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
        assert_eq!(resource_drops.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cancellation_after_response_end_still_cancels_completed_driver_cleanup() {
        let cancellation = ForwardingCancellation::new();
        let (mut body, outcomes, _) = body(
            TestBody::empty(),
            std::future::pending(),
            policy(8, 4, 4, 128, 5_000),
            cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
        );
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            body.poll_trailers(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(matches!(body.trailers, TrailerState::Ready(None)));

        cancellation.cancel();
        assert_eq!(
            std::future::poll_fn(|context| body.poll_trailers(context)).await,
            Err(RuntimeError::ServiceFailure)
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Cancelled]
        );
    }

    #[tokio::test]
    async fn pump_ignores_response_idle_while_draining_completed_driver() {
        let driver_drops = Arc::new(AtomicUsize::new(0));
        let driver_owner = DropCount(Arc::clone(&driver_drops));
        let clock = Arc::new(ControlledClock::new());
        let (mut body, outcomes, abandons, aborts) = controlled_pumped_body_with_driver(
            TestBody::empty(),
            async move {
                let _driver_owner = driver_owner;
                std::future::pending::<Result<(), hyper::Error>>().await
            },
            Arc::clone(&clock),
            10,
            10_000,
            true,
        );
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        tokio::task::yield_now().await;

        clock.expire(10);
        tokio::task::yield_now().await;
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        assert_eq!(driver_drops.load(Ordering::SeqCst), 0);
        assert!(
            outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
        );

        clock.expire(COMPLETED_DRIVER_DRAIN_MILLIS);
        assert!(
            std::future::poll_fn(|context| body.poll_trailers(context))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn tracked_end_delivery_still_fails_at_fresh_post_cleanup_idle_deadline() {
        let clock = Arc::new(ControlledClock::new());
        let (mut body, outcomes, abandons, aborts) = controlled_pumped_body_with_driver(
            TestBody::empty(),
            std::future::pending(),
            Arc::clone(&clock),
            10,
            10_000,
            true,
        );
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        tokio::task::yield_now().await;

        clock.expire(10);
        tokio::task::yield_now().await;
        assert_eq!(aborts.load(Ordering::SeqCst), 0);

        clock.expire(COMPLETED_DRIVER_DRAIN_MILLIS);
        let delivery = body.delivery.as_ref().unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let wait_started = delivery
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .wait_started;
                if wait_started {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the response actor did not begin downstream end delivery");

        clock.expire(COMPLETED_DRIVER_DRAIN_MILLIS + 9);
        tokio::task::yield_now().await;
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        clock.expire(COMPLETED_DRIVER_DRAIN_MILLIS + 10);
        wait_for_count(&aborts, 1).await;
        assert_eq!(
            std::future::poll_fn(|context| body.poll_trailers(context)).await,
            Err(RuntimeError::DeadlineExceeded)
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn pump_uses_absolute_deadline_as_successful_completed_driver_cleanup_cutoff() {
        let driver_drops = Arc::new(AtomicUsize::new(0));
        let driver_owner = DropCount(Arc::clone(&driver_drops));
        let clock = Arc::new(ControlledClock::new());
        let (mut body, outcomes, abandons, aborts) = controlled_pumped_body_with_driver(
            TestBody::empty(),
            async move {
                let _driver_owner = driver_owner;
                std::future::pending::<Result<(), hyper::Error>>().await
            },
            Arc::clone(&clock),
            5_000,
            100,
            false,
        );
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        tokio::task::yield_now().await;

        clock.expire(100);
        assert!(
            std::future::poll_fn(|context| body.poll_trailers(context))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Completed]
        );
        assert_eq!(aborts.load(Ordering::SeqCst), 0);
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn absolute_deadline_still_fails_outstanding_downstream_end_delivery() {
        let clock = Arc::new(ControlledClock::new());
        let (mut body, outcomes, abandons, aborts) = controlled_pumped_body_with_driver(
            TestBody::empty(),
            async { Ok(()) },
            Arc::clone(&clock),
            5_000,
            100,
            true,
        );
        assert!(
            std::future::poll_fn(|context| body.poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        let delivery = body.delivery.as_ref().unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let wait_started = delivery
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .wait_started;
                if wait_started {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the response actor did not begin downstream end delivery");

        clock.expire(100);
        wait_for_count(&aborts, 1).await;
        assert_eq!(
            std::future::poll_fn(|context| body.poll_trailers(context)).await,
            Err(RuntimeError::DeadlineExceeded)
        );
        assert_eq!(
            *outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [ForwardingTerminalOutcome::Failed]
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn drop_aborts_driver_and_releases_lifetime() {
        let drops = Arc::new(AtomicUsize::new(0));
        let (body, outcomes, abandons) = body(
            TestBody::empty(),
            std::future::pending(),
            policy(8, 4, 4, 128, 5_000),
            ForwardingCancellation::new(),
            Arc::clone(&drops),
        );
        drop(body);
        tokio::task::yield_now().await;
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert!(
            outcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
        );
        assert_eq!(abandons.load(Ordering::SeqCst), 1);
    }
}
