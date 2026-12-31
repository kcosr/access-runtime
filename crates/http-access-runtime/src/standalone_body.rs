use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::HeaderMap;
use http_body::Body;
use hyper::body::Incoming;

use crate::{
    BodyBounds, BodyBudget, BodyChunkCopy, BodySource, BodySourceEvent, BodyTrailerCopy, Clock,
    RuntimeBody, RuntimeError, RuntimeTrailers,
};

const COPY_BLOCK_BYTES: usize = 64 * 1024;
const MAX_INTERNAL_EVENTS_PER_POLL: usize = 64;

/// Non-cloneable ingress body staged before product resource selection.
pub struct StandaloneIngressBody {
    body: ConcreteIngressBody,
    initial_end_stream: bool,
    header_policy: crate::HttpIngressHeaderPolicy,
    trailer_declaration: bool,
}

impl StandaloneIngressBody {
    pub(crate) fn poll_local_frame(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, RuntimeError>>> {
        self.body.poll_frame(context)
    }

    pub(crate) fn from_concrete(body: Incoming) -> Self {
        let initial_end_stream = body.is_end_stream();
        Self {
            body: ConcreteIngressBody::Incoming(body),
            initial_end_stream,
            header_policy: crate::HttpIngressHeaderPolicy::default(),
            trailer_declaration: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_test_body<B>(body: B) -> Self
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: std::fmt::Debug,
    {
        use http_body_util::BodyExt as _;

        let initial_end_stream = body.is_end_stream();
        Self {
            body: ConcreteIngressBody::Test(
                body.map_err(|_| RuntimeError::ServiceFailure)
                    .boxed_unsync(),
            ),
            initial_end_stream,
            header_policy: crate::HttpIngressHeaderPolicy::default(),
            trailer_declaration: false,
        }
    }

    pub(crate) fn with_header_policy(mut self, policy: crate::HttpIngressHeaderPolicy) -> Self {
        self.header_policy = policy;
        self
    }

    pub(crate) fn with_trailer_declaration(mut self, declared: bool) -> Self {
        self.trailer_declaration = declared;
        self
    }

    pub(crate) const fn trailer_declaration(&self) -> bool {
        self.trailer_declaration
    }

    /// Reports whether the concrete body was already at end-of-stream when
    /// the listener staged it.
    #[must_use]
    pub const fn is_end_stream(&self) -> bool {
        self.initial_end_stream
    }

    /// Consumes the staged body into one bounded runtime body.
    ///
    /// The caller must retain its admitted wire resource guard and activate
    /// the paired deferred budget before polling the returned body.
    ///
    /// # Errors
    ///
    /// Returns the runtime constructor's bound or deadline error.
    pub fn into_runtime_body(
        self,
        bounds: BodyBounds,
        clock: Arc<dyn Clock>,
        budget: BodyBudget,
        absolute_deadline_millis: u64,
    ) -> Result<RuntimeBody, RuntimeError> {
        let guard = Arc::new(crate::HttpRequestTrailerGuard::default());
        let mut body = RuntimeBody::new(
            Box::pin(
                ConcreteBodySource::new(self.body, bounds)?
                    .with_header_policy(self.header_policy.clone())
                    .with_trailer_guard(guard.clone()),
            ),
            bounds,
            clock,
            budget,
            absolute_deadline_millis,
        )?;
        body.ingress_header_policy = self.header_policy;
        body.request_trailers.guard = Some(guard);
        body.request_trailers.declared = self.trailer_declaration;
        Ok(body)
    }
}

enum ConcreteIngressBody {
    Incoming(Incoming),
    #[cfg(test)]
    Test(http_body_util::combinators::UnsyncBoxBody<Bytes, RuntimeError>),
}

impl ConcreteIngressBody {
    fn poll_frame(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, RuntimeError>>> {
        match self {
            Self::Incoming(body) => Pin::new(body)
                .poll_frame(context)
                .map(|frame| frame.map(|result| result.map_err(|_| RuntimeError::ServiceFailure))),
            #[cfg(test)]
            Self::Test(body) => Pin::new(body).poll_frame(context),
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
struct ConcreteBodySource {
    body: ConcreteIngressBody,
    chunk_bytes: usize,
    trailer_count: usize,
    trailer_bytes: usize,
    frame: Option<Bytes>,
    frame_offset: usize,
    progress_pending: bool,
    chunk_copy: Option<BodyChunkCopy>,
    chunk_expected: usize,
    chunk_offset: usize,
    data_ended: bool,
    end_emitted: bool,
    pending_trailers: Option<HeaderMap>,
    replay_trailers: Option<HeaderMap>,
    trailers: Option<http::header::IntoIter<http::HeaderValue>>,
    last_trailer_name: Option<http::HeaderName>,
    trailer_value: Option<http::HeaderValue>,
    trailer_value_offset: usize,
    trailer_copy: Option<BodyTrailerCopy>,
    trailer_input_complete: bool,
    trailers_complete: bool,
    terminal_error: Option<RuntimeError>,
    header_policy: crate::HttpIngressHeaderPolicy,
    trailer_guard: Option<Arc<crate::HttpRequestTrailerGuard>>,
}

impl ConcreteBodySource {
    fn with_trailer_guard(mut self, guard: Arc<crate::HttpRequestTrailerGuard>) -> Self {
        self.trailer_guard = Some(guard);
        self
    }
    fn with_header_policy(mut self, policy: crate::HttpIngressHeaderPolicy) -> Self {
        self.header_policy = policy;
        self
    }

    fn new(body: ConcreteIngressBody, bounds: BodyBounds) -> Result<Self, RuntimeError> {
        Ok(Self {
            body,
            chunk_bytes: usize::try_from(bounds.chunk_bytes())
                .map_err(|_| RuntimeError::InvalidInput)?,
            trailer_count: usize::try_from(bounds.trailer_count())
                .map_err(|_| RuntimeError::InvalidInput)?,
            trailer_bytes: usize::try_from(bounds.trailer_bytes())
                .map_err(|_| RuntimeError::InvalidInput)?,
            frame: None,
            frame_offset: 0,
            progress_pending: false,
            chunk_copy: None,
            chunk_expected: 0,
            chunk_offset: 0,
            data_ended: false,
            end_emitted: false,
            pending_trailers: None,
            replay_trailers: None,
            trailers: None,
            last_trailer_name: None,
            trailer_value: None,
            trailer_value_offset: 0,
            trailer_copy: None,
            trailer_input_complete: false,
            trailers_complete: false,
            terminal_error: None,
            header_policy: crate::HttpIngressHeaderPolicy::default(),
            trailer_guard: None,
        })
    }

    fn fail<T>(&mut self, error: RuntimeError) -> Poll<Result<T, RuntimeError>> {
        self.terminal_error = Some(error);
        if matches!(
            error,
            RuntimeError::BodyStorageCharge(
                crate::BodyStorageChargeError::GlobalCapacityExceeded
                    | crate::BodyStorageChargeError::RequestCapacityExceeded
                    | crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded
                    | crate::BodyStorageChargeError::Unavailable
            )
        ) && (self.frame.is_some() || self.replay_trailers.is_some())
        {
            // A partially copied chunk has not advanced frame_offset. Keep its
            // original bytes and retry only after the gate installs its bounded
            // forwarding budget and drains the retained screening prefix.
            self.chunk_copy = None;
            self.chunk_offset = 0;
            self.chunk_expected = 0;
            if self.replay_trailers.is_some() {
                self.pending_trailers = self.replay_trailers.take();
                self.trailers = None;
                self.trailer_value = None;
                self.trailer_copy = None;
                self.last_trailer_name = None;
                self.trailer_value_offset = 0;
                self.trailer_input_complete = false;
            }
            return Poll::Ready(Err(error));
        }
        self.replay_trailers = None;
        self.frame = None;
        self.chunk_copy = None;
        self.trailers = None;
        self.trailer_value = None;
        self.trailer_copy = None;
        Poll::Ready(Err(error))
    }

    fn copy_frame(&mut self, budget: &BodyBudget) -> Result<Option<BodySourceEvent>, RuntimeError> {
        let frame = self.frame.as_ref().expect("frame exists while copying");
        if self.chunk_copy.is_none() {
            self.chunk_expected = (frame.len() - self.frame_offset).min(self.chunk_bytes);
            self.chunk_offset = 0;
            self.chunk_copy = Some(budget.begin_chunk_copy(
                u64::try_from(self.chunk_expected).map_err(|_| RuntimeError::LimitExceeded)?,
            )?);
        }
        let copied = (self.chunk_expected - self.chunk_offset).min(COPY_BLOCK_BYTES);
        let start = self.frame_offset + self.chunk_offset;
        let end = start + copied;
        self.chunk_copy
            .as_mut()
            .expect("active copy exists")
            .push_fragment(&frame[start..end])?;
        self.chunk_offset += copied;
        if self.chunk_offset != self.chunk_expected {
            return Ok(None);
        }
        self.frame_offset += self.chunk_expected;
        self.chunk_expected = 0;
        self.chunk_offset = 0;
        if self.frame_offset == frame.len() {
            self.frame = None;
            self.frame_offset = 0;
        }
        let copy = self.chunk_copy.take().expect("completed copy exists");
        Ok(Some(BodySourceEvent::Chunk(copy.finish()?)))
    }

    #[allow(clippy::too_many_lines)]
    fn poll_checked_trailers(
        &mut self,
        context: &mut Context<'_>,
        budget: &BodyBudget,
    ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
        if self.trailers.is_none() && self.trailer_copy.is_none() {
            match self.pending_trailers.take() {
                None => {
                    self.trailers_complete = true;
                    return Poll::Ready(Ok(None));
                }
                Some(trailers) if trailers.is_empty() => {
                    self.trailers_complete = true;
                    return Poll::Ready(Ok(None));
                }
                Some(trailers) => {
                    if trailers.len() > self.trailer_count {
                        return self.fail(RuntimeError::LimitExceeded);
                    }
                    self.replay_trailers = Some(trailers.clone());
                    self.trailer_copy = match budget.begin_trailer_copy(
                        u64::try_from(trailers.len()).unwrap_or(u64::MAX),
                        u64::try_from(self.trailer_bytes).unwrap_or(u64::MAX),
                    ) {
                        Ok(copy) => Some(copy),
                        Err(error) => return self.fail(error),
                    };
                    self.trailers = Some(trailers.into_iter());
                }
            }
        }

        if self.trailer_input_complete {
            return match self
                .trailer_copy
                .as_mut()
                .expect("complete trailer input has a copy")
                .poll_finish(context)
            {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(trailers)) => {
                    self.trailer_copy = None;
                    self.trailer_input_complete = false;
                    self.trailers_complete = true;
                    self.replay_trailers = None;
                    Poll::Ready(Ok(Some(trailers)))
                }
                Poll::Ready(Err(error)) => self.fail(error),
            };
        }

        for _ in 0..MAX_INTERNAL_EVENTS_PER_POLL {
            if let Some(value) = self.trailer_value.as_ref() {
                let end = self
                    .trailer_value_offset
                    .saturating_add(COPY_BLOCK_BYTES)
                    .min(value.as_bytes().len());
                let fragment = &value.as_bytes()[self.trailer_value_offset..end];
                if let Err(error) = self
                    .trailer_copy
                    .as_mut()
                    .expect("pending trailer value has a copy")
                    .push_value_fragment(fragment)
                {
                    return self.fail(error);
                }
                self.trailer_value_offset = end;
                if end == value.as_bytes().len() {
                    if let Err(error) = self
                        .trailer_copy
                        .as_mut()
                        .expect("completed trailer value has a copy")
                        .finish_field()
                    {
                        return self.fail(error);
                    }
                    self.trailer_value = None;
                    self.trailer_value_offset = 0;
                }
                continue;
            }

            if let Some((name, value)) = self.trailers.as_mut().and_then(Iterator::next) {
                if let Some(name) = name {
                    self.last_trailer_name = Some(name);
                }
                let Some(name) = self.last_trailer_name.as_ref() else {
                    return self.fail(RuntimeError::InvalidInput);
                };
                if let Err(error) = self
                    .trailer_copy
                    .as_mut()
                    .expect("pending trailer iterator has a copy")
                    .start_field(
                        name.as_str(),
                        u64::try_from(value.as_bytes().len()).unwrap_or(u64::MAX),
                    )
                {
                    return self.fail(error);
                }
                if value.as_bytes().is_empty() {
                    if let Err(error) = self
                        .trailer_copy
                        .as_mut()
                        .expect("empty trailer value has a copy")
                        .finish_field()
                    {
                        return self.fail(error);
                    }
                } else {
                    self.trailer_value = Some(value);
                }
            } else {
                self.trailers = None;
                self.last_trailer_name = None;
                self.trailer_input_complete = true;
                context.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
        context.waker().wake_by_ref();
        Poll::Pending
    }
}

impl BodySource for ConcreteBodySource {
    fn resume_after_capacity(mut self: Pin<&mut Self>) -> bool {
        if matches!(
            self.terminal_error,
            Some(RuntimeError::BodyStorageCharge(
                crate::BodyStorageChargeError::GlobalCapacityExceeded
                    | crate::BodyStorageChargeError::RequestCapacityExceeded
                    | crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded
                    | crate::BodyStorageChargeError::Unavailable
            ))
        ) && (self.frame.is_some() || self.pending_trailers.is_some())
        {
            self.terminal_error = None;
            true
        } else {
            false
        }
    }

    fn poll_next(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        budget: &BodyBudget,
    ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
        if let Some(error) = self.terminal_error {
            return Poll::Ready(Err(error));
        }
        if self.end_emitted {
            return self.fail(RuntimeError::InvalidInput);
        }
        for _ in 0..MAX_INTERNAL_EVENTS_PER_POLL {
            if self.progress_pending {
                self.progress_pending = false;
                return Poll::Ready(Ok(BodySourceEvent::Progress));
            }
            if self.frame.is_some() {
                match self.copy_frame(budget) {
                    Ok(Some(event)) => return Poll::Ready(Ok(event)),
                    Ok(None) => continue,
                    Err(error) => return self.fail(error),
                }
            }
            if self.data_ended {
                self.end_emitted = true;
                return Poll::Ready(Ok(BodySourceEvent::End));
            }
            match self.body.poll_frame(context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(_))) => return self.fail(RuntimeError::ServiceFailure),
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(frame) if frame.is_empty() => {}
                    Ok(frame) => {
                        self.frame = Some(frame);
                        self.frame_offset = 0;
                        self.progress_pending = true;
                    }
                    Err(frame) => {
                        let trailers = frame
                            .into_trailers()
                            .map_err(|_| RuntimeError::ServiceFailure);
                        match trailers {
                            Ok(trailers) => {
                                if let Some(guard) = self.trailer_guard.as_ref() {
                                    guard.seen.store(true, std::sync::atomic::Ordering::Release);
                                    if guard.forbidden.load(std::sync::atomic::Ordering::Acquire) {
                                        return self.fail(RuntimeError::RequestRejected);
                                    }
                                }
                                if trailers
                                    .keys()
                                    .any(|name| self.header_policy.protects(name.as_str()))
                                {
                                    return self.fail(RuntimeError::RequestRejected);
                                }
                                self.pending_trailers = Some(trailers);
                                self.data_ended = true;
                            }
                            Err(error) => return self.fail(error),
                        }
                    }
                },
                Poll::Ready(None) => self.data_ended = true,
            }
        }
        context.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_trailers(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        budget: &BodyBudget,
    ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
        if let Some(error) = self.terminal_error {
            return Poll::Ready(Err(error));
        }
        if !self.end_emitted || self.trailers_complete {
            return self.fail(RuntimeError::InvalidInput);
        }
        self.poll_checked_trailers(context, budget)
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use http::HeaderMap;
    use http_body_util::{Channel, Full};

    use super::*;
    use crate::BoxFuture;

    struct TestClock;

    impl Clock for TestClock {
        fn monotonic_millis(&self) -> u64 {
            1
        }
        fn unix_millis(&self) -> u64 {
            1
        }
        fn sleep_until(&self, _: u64) -> BoxFuture<'static, ()> {
            Box::pin(std::future::pending())
        }
    }

    fn bounds(trailer_count: u64, trailer_bytes: u64) -> BodyBounds {
        BodyBounds::new(1_024, 1_024, 4, trailer_count, trailer_bytes, 100).unwrap()
    }

    #[tokio::test]
    async fn opaque_body_splits_frames_and_copies_trailers_into_the_runtime_budget() {
        let (mut sender, body) = Channel::<Bytes, RuntimeError>::new(1);
        let producer = tokio::spawn(async move {
            sender
                .send_data(Bytes::from_static(b"abcdef"))
                .await
                .unwrap();
            let mut input_trailers = HeaderMap::new();
            input_trailers.append("x-check", "one".parse().unwrap());
            input_trailers.append("x-check", "two".parse().unwrap());
            sender.send_trailers(input_trailers).await.unwrap();
        });

        let (budget, activation) = BodyBudget::unarmed(crate::BodyRetention::Replayable);
        activation
            .activate(&budget, 4_096, Arc::new(crate::TestBodyStorageAccounting))
            .unwrap();
        let mut body = StandaloneIngressBody::from_test_body(body)
            .into_runtime_body(bounds(2, 32), Arc::new(TestClock), budget, 1_000)
            .unwrap();
        let first = poll_fn(|cx| body.poll_next_chunk(cx))
            .await
            .unwrap()
            .unwrap();
        let second = poll_fn(|cx| body.poll_next_chunk(cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.as_bytes(), b"abcd");
        assert_eq!(second.as_bytes(), b"ef");
        assert!(
            poll_fn(|cx| body.poll_next_chunk(cx))
                .await
                .unwrap()
                .is_none()
        );
        let trailers = poll_fn(|cx| body.poll_trailers(cx)).await.unwrap().unwrap();
        let values = trailers
            .iter()
            .map(|field| (field.name().to_owned(), field.value().to_vec()))
            .collect::<Vec<_>>();
        assert_eq!(
            values,
            [
                ("x-check".to_owned(), b"one".to_vec()),
                ("x-check".to_owned(), b"two".to_vec()),
            ]
        );
        producer.await.unwrap();
    }

    #[tokio::test]
    async fn deferred_budget_must_be_activated_before_ingress_body_polling() {
        let (budget, _activation) = BodyBudget::unarmed(crate::BodyRetention::Replayable);
        let mut body =
            StandaloneIngressBody::from_test_body(Full::new(Bytes::from_static(b"payload")))
                .into_runtime_body(bounds(0, 0), Arc::new(TestClock), budget, 1_000)
                .unwrap();
        assert_eq!(
            poll_fn(|cx| body.poll_next_chunk(cx)).await,
            Err(RuntimeError::InvalidInput)
        );
    }

    #[tokio::test]
    async fn concrete_capacity_retry_keeps_failed_frame_offset_and_prefix() {
        for (admitted, local) in [(0, false), (1, false), (0, true), (1, true)] {
            let charge =
                usize::try_from(BodyBudget::required_storage_bytes(4, 1).unwrap()).unwrap();
            let accounting = crate::PayloadBudget::new(if local {
                1024
            } else {
                (admitted * charge).max(1)
            })
            .unwrap();
            let budget = BodyBudget::new(
                if local {
                    (admitted * charge).max(1) as u64
                } else {
                    1024
                },
                accounting.clone(),
                crate::BodyRetention::Replayable,
            )
            .unwrap();
            let mut body =
                StandaloneIngressBody::from_test_body(Full::new(Bytes::from_static(b"abcdefgh")))
                    .into_runtime_body(bounds(0, 0), Arc::new(TestClock), budget, 1000)
                    .unwrap();
            let error = loop {
                match poll_fn(|cx| body.poll_next_chunk(cx)).await {
                    Ok(Some(_)) => {}
                    Ok(None) => panic!("expected injected capacity failure"),
                    Err(error) => break error,
                }
            };
            assert_eq!(
                error,
                RuntimeError::BodyStorageCharge(if local {
                    crate::BodyStorageChargeError::RequestCapacityExceeded
                } else {
                    crate::BodyStorageChargeError::GlobalCapacityExceeded
                })
            );
            let fallback = BodyBudget::new(
                1024,
                Arc::new(crate::TestBodyStorageAccounting),
                crate::BodyRetention::SinglePass,
            )
            .unwrap();
            body.resume_capacity_with_budget(fallback).unwrap();
            let mut bytes = Vec::new();
            while let Some(chunk) = poll_fn(|cx| body.poll_next_chunk(cx)).await.unwrap() {
                bytes.extend_from_slice(chunk.as_bytes());
            }
            assert_eq!(bytes, b"abcdefgh");
            assert!(
                poll_fn(|cx| body.poll_trailers(cx))
                    .await
                    .unwrap()
                    .is_none()
            );
            drop(body);
            assert_eq!(accounting.used_bytes(), 0);
        }
    }

    struct FailCharge {
        calls: std::sync::atomic::AtomicUsize,
        fail_at: usize,
        live: std::sync::atomic::AtomicUsize,
    }

    impl crate::BodyStorageAccounting for FailCharge {
        fn allocation_failed(&self, _requested_capacity: usize) {}
        fn try_charge(&self, bytes: usize) -> Result<(), crate::BodyStorageChargeError> {
            use std::sync::atomic::Ordering::SeqCst;
            if self.calls.fetch_add(1, SeqCst) + 1 == self.fail_at {
                return Err(crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded);
            }
            self.live.fetch_add(bytes, SeqCst);
            Ok(())
        }
        fn release(&self, bytes: usize) {
            self.live
                .fetch_sub(bytes, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn concrete_capacity_retry_restores_initial_and_partially_copied_trailers() {
        for fail_at in [1, 3] {
            let (mut sender, incoming) = Channel::<Bytes, RuntimeError>::new(1);
            let mut trailers = HeaderMap::new();
            trailers.append("x-check", "one".parse().unwrap());
            trailers.append("x-check", "two".parse().unwrap());
            sender.send_trailers(trailers).await.unwrap();
            drop(sender);
            let accounting = Arc::new(FailCharge {
                calls: std::sync::atomic::AtomicUsize::new(0),
                fail_at,
                live: std::sync::atomic::AtomicUsize::new(0),
            });
            let mut body = StandaloneIngressBody::from_test_body(incoming)
                .into_runtime_body(
                    bounds(2, 128),
                    Arc::new(TestClock),
                    BodyBudget::new(4096, accounting.clone(), crate::BodyRetention::Replayable)
                        .unwrap(),
                    1000,
                )
                .unwrap();
            assert!(
                poll_fn(|cx| body.poll_next_chunk(cx))
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                poll_fn(|cx| body.poll_trailers(cx)).await.unwrap_err(),
                RuntimeError::BodyStorageCharge(
                    crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded
                )
            );
            body.resume_capacity_with_budget(
                BodyBudget::new(
                    4096,
                    Arc::new(crate::TestBodyStorageAccounting),
                    crate::BodyRetention::SinglePass,
                )
                .unwrap(),
            )
            .unwrap();
            assert!(
                poll_fn(|cx| body.poll_next_chunk(cx))
                    .await
                    .unwrap()
                    .is_none()
            );
            let trailers = poll_fn(|cx| body.poll_trailers(cx)).await.unwrap().unwrap();
            assert_eq!(
                trailers
                    .iter()
                    .map(|field| field.value().to_vec())
                    .collect::<Vec<_>>(),
                [b"one".to_vec(), b"two".to_vec()]
            );
            drop(body);
            assert_eq!(accounting.live.load(std::sync::atomic::Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn concrete_hard_failure_is_not_capacity_recoverable() {
        let ingress = StandaloneIngressBody::from_test_body(Full::new(Bytes::from_static(b"abcd")));
        let mut source = Box::pin(ConcreteBodySource::new(ingress.body, bounds(0, 0)).unwrap());
        let budget = BodyBudget::new(
            1,
            Arc::new(crate::TestBodyStorageAccounting),
            crate::BodyRetention::SinglePass,
        )
        .unwrap();
        assert!(matches!(
            poll_fn(|cx| source.as_mut().poll_next(cx, &budget))
                .await
                .unwrap(),
            BodySourceEvent::Progress
        ));
        assert!(matches!(
            poll_fn(|cx| source.as_mut().poll_next(cx, &budget)).await,
            Err(RuntimeError::BodyStorageCharge(
                crate::BodyStorageChargeError::RequestCapacityExceeded
            ))
        ));
        // A pending frame permits a capacity retry, but must never turn an
        // unrelated terminal protocol/transfer error into a recoverable one.
        source.terminal_error = Some(RuntimeError::LimitExceeded);
        assert!(!source.as_mut().resume_after_capacity());
    }
    #[tokio::test]
    async fn undeclared_protected_trailer_aborts_before_frame_forwarding() {
        for name in ["authorization", "x-private-subject"] {
            let (mut sender, body) = Channel::<Bytes, RuntimeError>::new(1);
            let producer = tokio::spawn(async move {
                sender.send_data(Bytes::from_static(b"data")).await.unwrap();
                let mut trailers = HeaderMap::new();
                trailers.insert(name, "private-sentinel".parse().unwrap());
                sender.send_trailers(trailers).await.unwrap();
            });
            let policy = crate::HttpIngressHeaderPolicy::new(
                vec![http_access_types::HeaderName::new("x-private-subject").unwrap()],
                vec![],
                vec![],
            )
            .unwrap();
            let mut body = StandaloneIngressBody::from_test_body(body)
                .with_header_policy(policy)
                .into_runtime_body(
                    bounds(4, 128),
                    Arc::new(TestClock),
                    crate::test_body_budget(4096).unwrap(),
                    1000,
                )
                .unwrap();
            assert_eq!(
                poll_fn(|cx| body.poll_next_chunk(cx))
                    .await
                    .unwrap()
                    .unwrap()
                    .as_bytes(),
                b"data"
            );
            assert!(matches!(
                poll_fn(|cx| body.poll_next_chunk(cx)).await,
                Err(RuntimeError::RequestRejected)
            ));
            producer.await.unwrap();
        }
    }
    #[tokio::test]
    async fn recipient_guard_rejects_empty_and_nonempty_actual_trailer_frames() {
        for empty in [true, false] {
            let (mut sender, body) = Channel::<Bytes, RuntimeError>::new(1);
            let producer = tokio::spawn(async move {
                let mut trailers = HeaderMap::new();
                if !empty {
                    trailers.insert("x-final", "allowed-ordinarily".parse().unwrap());
                }
                sender.send_trailers(trailers).await.unwrap();
            });
            let ingress = StandaloneIngressBody::from_test_body(body);
            let guard = Arc::new(crate::HttpRequestTrailerGuard::default());
            guard
                .forbidden
                .store(true, std::sync::atomic::Ordering::Release);
            let mut source = Box::pin(
                ConcreteBodySource::new(ingress.body, bounds(4, 128))
                    .unwrap()
                    .with_trailer_guard(guard.clone()),
            );
            let budget = crate::test_body_budget(4096).unwrap();
            assert!(matches!(
                poll_fn(|cx| source.as_mut().poll_next(cx, &budget)).await,
                Err(RuntimeError::RequestRejected)
            ));
            assert!(guard.seen.load(std::sync::atomic::Ordering::Acquire));
            producer.await.unwrap();
        }
    }
}
