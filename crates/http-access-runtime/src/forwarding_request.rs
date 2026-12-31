//! Private Hyper request-body adaptation for one standalone exchange.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue};
use http_access_types::{BodyFraming, HttpProtocol, TrailerPolicy};
use http_body::{Body, Frame, SizeHint};

use crate::forwarding_resources::SharedForwardingObservation;
use crate::publication_fence::SharedPublicationFence;
use crate::{
    BodyChunk, ForwardingSourceOutcome, InterceptedRequestFacts, RuntimeError, RuntimeTrailers,
    StandaloneExchange,
};

pub(crate) trait ForwardingRequestExchange: Send {
    fn ingress_header_policy(&self) -> crate::HttpIngressHeaderPolicy {
        crate::HttpIngressHeaderPolicy::default()
    }
    fn plan(&self) -> &http_access_types::ForwardingPlan;
    fn facts(&self) -> &InterceptedRequestFacts;
    fn poll_body_chunk(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<BodyChunk>, RuntimeError>>;
    fn poll_trailers(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>>;
    /// Transfers the unit publication fence, if the exchange carries one.
    fn take_publication_fence(&mut self) -> Option<SharedPublicationFence> {
        None
    }
}

impl ForwardingRequestExchange for StandaloneExchange {
    fn ingress_header_policy(&self) -> crate::HttpIngressHeaderPolicy {
        self.request.body.ingress_header_policy.clone()
    }
    fn plan(&self) -> &http_access_types::ForwardingPlan {
        self.plan()
    }

    fn facts(&self) -> &InterceptedRequestFacts {
        self.facts()
    }

    fn poll_body_chunk(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<BodyChunk>, RuntimeError>> {
        self.poll_body_chunk(context)
    }

    fn poll_trailers(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
        self.poll_trailers(context)
    }

    fn take_publication_fence(&mut self) -> Option<SharedPublicationFence> {
        StandaloneExchange::take_publication_fence(self)
    }
}

#[derive(Clone, Default)]
pub(crate) struct RequestBodyErrorState(Arc<Mutex<Option<RuntimeError>>>);

impl RequestBodyErrorState {
    pub(crate) fn record(&self, error: RuntimeError) {
        let mut first = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        first.get_or_insert(error);
    }

    pub(crate) fn take(&self) -> Option<RuntimeError> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RequestBodyState {
    Data,
    Trailers,
    Complete,
    Failed,
}

pub(crate) struct ForwardingRequestBody {
    exchange: Box<dyn ForwardingRequestExchange>,
    observation: Option<SharedForwardingObservation>,
    publication: Arc<RequestChunkPublication>,
    publication_owner: Option<Arc<RequestPublicationOwner>>,
    fence: Option<SharedPublicationFence>,
    state: RequestBodyState,
    exact_remaining: Option<u64>,
    trailers_allowed: bool,
    origin_exposes_request_trailers: bool,
}

impl ForwardingRequestBody {
    pub(crate) fn ingress_header_policy(&self) -> crate::HttpIngressHeaderPolicy {
        self.exchange.ingress_header_policy()
    }
    pub(crate) fn new<E>(
        mut exchange: E,
        observation: Option<SharedForwardingObservation>,
        publication_owner: Option<Box<dyn Send>>,
    ) -> Self
    where
        E: ForwardingRequestExchange + 'static,
    {
        let fence = exchange.take_publication_fence();
        let framing = exchange.facts().body().framing();
        let exact_remaining = match framing {
            BodyFraming::None => Some(0),
            BodyFraming::ContentLength(length) => Some(length),
            BodyFraming::Chunked | BodyFraming::Http2Stream => None,
        };
        let trailers_allowed = matches!(
            exchange.plan().request_body().trailer_policy(),
            TrailerPolicy::Allow
        );
        let origin_exposes_request_trailers =
            exchange.plan().origin_protocol() == HttpProtocol::Http2;
        let state = initial_request_body_state(framing);
        let mut body = Self {
            exchange: Box::new(exchange),
            observation,
            publication: Arc::new(RequestChunkPublication::default()),
            publication_owner: publication_owner.map(|value| {
                Arc::new(RequestPublicationOwner {
                    _value: Mutex::new(value),
                })
            }),
            fence,
            state,
            exact_remaining,
            trailers_allowed,
            origin_exposes_request_trailers,
        };
        if state == RequestBodyState::Complete {
            body.source_complete();
        }
        body
    }

    /// Returns a handle used to mark the head/body handoff to the transport.
    pub(crate) fn publication_fence(&self) -> Option<SharedPublicationFence> {
        self.fence.clone()
    }

    fn source_complete(&mut self) {
        if let Some(observation) = &self.observation {
            observation.request_source_complete(ForwardingSourceOutcome::Complete);
        }
        if let Some(fence) = &self.fence {
            fence.transfer_complete();
        }
    }

    fn source_failed(&mut self, outcome: ForwardingSourceOutcome) {
        if let Some(observation) = &self.observation {
            observation.request_source_complete(outcome);
        }
        if let Some(fence) = &self.fence {
            fence.transfer_failed();
        }
    }

    #[cfg(test)]
    fn for_test<E>(exchange: E, framing: BodyFraming) -> Self
    where
        E: ForwardingRequestExchange + 'static,
    {
        let exact_remaining = match framing {
            BodyFraming::None => Some(0),
            BodyFraming::ContentLength(length) => Some(length),
            BodyFraming::Chunked | BodyFraming::Http2Stream => None,
        };
        Self {
            exchange: Box::new(exchange),
            observation: None,
            publication: Arc::new(RequestChunkPublication::default()),
            publication_owner: None,
            fence: None,
            state: initial_request_body_state(framing),
            exact_remaining,
            trailers_allowed: false,
            origin_exposes_request_trailers: false,
        }
    }

    fn fail(&mut self, error: RuntimeError) -> RuntimeError {
        if self.state != RequestBodyState::Failed {
            let outcome = match error {
                RuntimeError::LimitExceeded | RuntimeError::BodyStorageCharge(_) => {
                    ForwardingSourceOutcome::Truncated
                }
                _ => ForwardingSourceOutcome::TransportFailure,
            };
            self.source_failed(outcome);
        }
        self.state = RequestBodyState::Failed;
        self.exact_remaining = None;
        error
    }

    fn poll_trailer_event(
        &mut self,
        context: &mut Context<'_>,
        expose_trailers: bool,
    ) -> Poll<Result<Option<HeaderMap>, RuntimeError>> {
        match self.exchange.poll_trailers(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(trailers))) => {
                if let Err(error) = validate_request_trailer_event(self.trailers_allowed) {
                    let error = self.fail(error);
                    return Poll::Ready(Err(error));
                }
                let field_count = trailers.len();
                let converted = match convert_trailers(&trailers) {
                    Ok(trailers) => trailers,
                    Err(error) => {
                        let error = self.fail(error);
                        return Poll::Ready(Err(error));
                    }
                };
                if !expose_trailers {
                    let error = self.fail(RuntimeError::InvalidInput);
                    return Poll::Ready(Err(error));
                }
                if let Some(observation) = &self.observation {
                    observation.request_trailers(field_count);
                }
                self.source_complete();
                self.state = RequestBodyState::Complete;
                Poll::Ready(Ok(Some(converted)))
            }
            Poll::Ready(Ok(None)) => {
                self.source_complete();
                self.state = RequestBodyState::Complete;
                Poll::Ready(Ok(None))
            }
            Poll::Ready(Err(error)) => {
                let error = self.fail(error);
                Poll::Ready(Err(error))
            }
        }
    }

    fn poll_trailer_frame(
        &mut self,
        context: &mut Context<'_>,
        expose_trailers: bool,
    ) -> Poll<Option<Result<Frame<Bytes>, RuntimeError>>> {
        match self.poll_trailer_event(context, expose_trailers) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(trailers))) => Poll::Ready(Some(Ok(Frame::trailers(trailers)))),
            Poll::Ready(Ok(None)) => Poll::Ready(None),
            Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
        }
    }
}

impl Body for ForwardingRequestBody {
    type Data = Bytes;
    type Error = RuntimeError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.publication.poll_available(context).is_pending() {
            return Poll::Pending;
        }
        if self.state == RequestBodyState::Trailers && !self.origin_exposes_request_trailers {
            return self.poll_trailer_frame(context, false);
        }
        if self.state == RequestBodyState::Trailers {
            return self.poll_trailer_frame(context, true);
        }
        if self.state != RequestBodyState::Data {
            return Poll::Ready(None);
        }
        match self.exchange.poll_body_chunk(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(chunk))) => {
                let Ok(length) = u64::try_from(chunk.as_bytes().len()) else {
                    let error = self.fail(RuntimeError::LimitExceeded);
                    return Poll::Ready(Some(Err(error)));
                };
                if let Some(remaining) = self.exact_remaining.as_mut() {
                    let Some(next) = remaining.checked_sub(length) else {
                        let error = self.fail(RuntimeError::InvalidInput);
                        return Poll::Ready(Some(Err(error)));
                    };
                    *remaining = next;
                }
                if !chunk.as_bytes().is_empty()
                    && let Some(observation) = &self.observation
                {
                    observation.request_body(chunk.as_bytes());
                }
                let transport_chunk = match self
                    .publication
                    .publish(chunk, self.publication_owner.clone())
                {
                    Ok(chunk) => chunk,
                    Err(error) => {
                        let error = self.fail(error);
                        return Poll::Ready(Some(Err(error)));
                    }
                };
                if self.exact_remaining == Some(0) {
                    self.source_complete();
                    self.state = RequestBodyState::Complete;
                }
                Poll::Ready(Some(Ok(Frame::data(transport_chunk))))
            }
            Poll::Ready(Ok(None)) => {
                self.state = match next_request_body_state_after_data_eof(self.exact_remaining) {
                    Ok(state) => state,
                    Err(error) => {
                        let error = self.fail(error);
                        return Poll::Ready(Some(Err(error)));
                    }
                };
                if self.state == RequestBodyState::Complete {
                    self.source_complete();
                    return Poll::Ready(None);
                }
                let expose_trailers = self.origin_exposes_request_trailers;
                self.poll_trailer_frame(context, expose_trailers)
            }
            Poll::Ready(Err(error)) => {
                let error = self.fail(error);
                Poll::Ready(Some(Err(error)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        request_body_is_end_stream(self.state)
    }

    fn size_hint(&self) -> SizeHint {
        if self.state == RequestBodyState::Complete && self.exact_remaining == Some(0) {
            SizeHint::with_exact(0)
        } else {
            SizeHint::default()
        }
    }
}

impl Drop for ForwardingRequestBody {
    fn drop(&mut self) {
        if matches!(
            self.state,
            RequestBodyState::Data | RequestBodyState::Trailers
        ) {
            self.source_failed(ForwardingSourceOutcome::PolicyCancelled);
            self.state = RequestBodyState::Failed;
        }
    }
}

#[derive(Default)]
struct RequestChunkPublication {
    state: Mutex<RequestChunkPublicationState>,
}

#[derive(Default)]
struct RequestChunkPublicationState {
    in_flight: bool,
    waiter: Option<Waker>,
}

impl RequestChunkPublication {
    fn poll_available(&self, context: &Context<'_>) -> Poll<()> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.in_flight {
            return Poll::Ready(());
        }
        if state
            .waiter
            .as_ref()
            .is_none_or(|waiter| !waiter.will_wake(context.waker()))
        {
            state.waiter = Some(context.waker().clone());
        }
        Poll::Pending
    }

    fn publish(
        self: &Arc<Self>,
        chunk: BodyChunk,
        owner: Option<Arc<RequestPublicationOwner>>,
    ) -> Result<Bytes, RuntimeError> {
        let retention = chunk.retention().ok_or(RuntimeError::ServiceFailure)?;
        let publication = if retention == crate::BodyRetention::SinglePass {
            Some(Arc::clone(self))
        } else {
            None
        };
        if publication.is_none() {
            return Ok(Bytes::from_owner(PublishedRequestChunk {
                chunk: Some(chunk),
                publication,
                _owner: owner,
            }));
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.in_flight {
            return Err(RuntimeError::ServiceFailure);
        }
        state.in_flight = true;
        drop(state);
        Ok(Bytes::from_owner(PublishedRequestChunk {
            chunk: Some(chunk),
            publication,
            _owner: owner,
        }))
    }

    fn release(&self) {
        let waiter = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !state.in_flight {
                return;
            }
            state.in_flight = false;
            state.waiter.take()
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

struct PublishedRequestChunk {
    chunk: Option<BodyChunk>,
    publication: Option<Arc<RequestChunkPublication>>,
    _owner: Option<Arc<RequestPublicationOwner>>,
}

struct RequestPublicationOwner {
    _value: Mutex<Box<dyn Send>>,
}

impl AsRef<[u8]> for PublishedRequestChunk {
    fn as_ref(&self) -> &[u8] {
        self.chunk
            .as_ref()
            .expect("published request chunk remains live until owner drop")
            .as_bytes()
    }
}

impl Drop for PublishedRequestChunk {
    fn drop(&mut self) {
        drop(self.chunk.take());
        if let Some(publication) = &self.publication {
            publication.release();
        }
    }
}

fn initial_request_body_state(framing: BodyFraming) -> RequestBodyState {
    match framing {
        BodyFraming::None | BodyFraming::ContentLength(0) => RequestBodyState::Complete,
        BodyFraming::ContentLength(_) | BodyFraming::Chunked | BodyFraming::Http2Stream => {
            RequestBodyState::Data
        }
    }
}

fn request_body_is_end_stream(state: RequestBodyState) -> bool {
    matches!(state, RequestBodyState::Complete | RequestBodyState::Failed)
}

fn next_request_body_state_after_data_eof(
    exact_remaining: Option<u64>,
) -> Result<RequestBodyState, RuntimeError> {
    match exact_remaining {
        Some(0) => Ok(RequestBodyState::Complete),
        Some(_) => Err(RuntimeError::InvalidInput),
        None => Ok(RequestBodyState::Trailers),
    }
}

fn validate_request_trailer_event(trailers_allowed: bool) -> Result<(), RuntimeError> {
    if trailers_allowed {
        Ok(())
    } else {
        Err(RuntimeError::InvalidInput)
    }
}

fn convert_trailers(fields: &RuntimeTrailers) -> Result<HeaderMap, RuntimeError> {
    let transport_charge = fields.begin_transport_name_copy()?;
    let mut trailers = HeaderMap::new();
    trailers
        .try_reserve(fields.len())
        .map_err(|_| RuntimeError::LimitExceeded)?;
    for (index, field) in fields.iter().enumerate() {
        let name = HeaderName::from_bytes(field.name().as_bytes())
            .map_err(|_| RuntimeError::ServiceFailure)?;
        let owner = fields
            .value_owner(index, Arc::clone(&transport_charge))
            .ok_or(RuntimeError::ServiceFailure)?;
        let value = HeaderValue::from_maybe_shared(Bytes::from_owner(owner))
            .map_err(|_| RuntimeError::ServiceFailure)?;
        trailers
            .try_append(name, value)
            .map_err(|_| RuntimeError::LimitExceeded)?;
    }
    Ok(trailers)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    use super::*;
    use crate::{
        BodyBudget, BodyRetention, BodyStorageAccounting, BodyStorageChargeError,
        ForwardingDeliveryCompletion, ForwardingLocalResponse, ForwardingObservation,
        ForwardingRequestHead, ForwardingResponseHead, ForwardingSourceCompletion,
        ObservationDelivery, ObservationRecord,
    };
    use http_access_types::HeaderField;

    #[test]
    fn request_chunk_accounting_covers_the_exact_published_owner_layout() {
        let word = std::mem::size_of::<usize>();
        assert_eq!(
            std::mem::size_of::<PublishedRequestChunk>(),
            std::mem::size_of::<BodyChunk>() + 2 * word
        );
        assert_eq!(
            crate::BODY_CHUNK_ACCOUNTING_BYTES,
            std::mem::size_of::<crate::ChargedBodyAllocation>()
                + 2 * word
                + std::mem::size_of::<BodyChunk>()
                + word
                + std::mem::size_of::<PublishedRequestChunk>()
        );
    }

    #[derive(Debug)]
    struct ExactAccounting {
        limit: usize,
        live: AtomicUsize,
        peak: AtomicUsize,
    }

    impl BodyStorageAccounting for ExactAccounting {
        fn try_charge(&self, bytes: usize) -> Result<(), BodyStorageChargeError> {
            let previous = self
                .live
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |live| {
                    live.checked_add(bytes).filter(|next| *next <= self.limit)
                })
                .map_err(|_| BodyStorageChargeError::QuotaSubjectCapacityExceeded)?;
            self.peak.fetch_max(previous + bytes, Ordering::SeqCst);
            Ok(())
        }

        fn allocation_failed(&self, _requested_capacity: usize) {}

        fn release(&self, bytes: usize) {
            self.live.fetch_sub(bytes, Ordering::SeqCst);
        }
    }

    struct AccountingWakeObserver {
        accounting: Arc<ExactAccounting>,
        wake_count: AtomicUsize,
        live_at_wake: AtomicUsize,
    }

    struct DropCounter(Arc<AtomicUsize>);

    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Wake for AccountingWakeObserver {
        fn wake(self: Arc<Self>) {
            self.live_at_wake.store(
                self.accounting.live.load(Ordering::SeqCst),
                Ordering::SeqCst,
            );
            self.wake_count.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn runtime_trailers(budget: &BodyBudget, fields: &[(&str, &[u8])]) -> RuntimeTrailers {
        let payload = fields
            .iter()
            .map(|(name, value)| name.len() + value.len())
            .sum::<usize>();
        let mut copy = budget
            .begin_trailer_copy(
                u64::try_from(fields.len()).unwrap(),
                u64::try_from(payload).unwrap(),
            )
            .unwrap();
        for (name, value) in fields {
            copy.start_field(name, u64::try_from(value.len()).unwrap())
                .unwrap();
            if !value.is_empty() {
                copy.push_value_fragment(value).unwrap();
            }
            copy.finish_field().unwrap();
        }
        match copy.poll_finish(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Ok(trailers)) => trailers,
            other => panic!("unexpected trailer completion: {other:?}"),
        }
    }

    #[test]
    fn trailer_conversion_preserves_interleaved_duplicate_order() {
        let fields = [
            ("x-check", b"first".as_slice()),
            ("x-other", b"middle".as_slice()),
            ("x-check", b"last".as_slice()),
        ];
        let payload = fields
            .iter()
            .map(|(name, value)| name.len() + value.len())
            .sum::<usize>();
        let capacity = usize::try_from(
            BodyBudget::maximum_single_pass_live_storage_bytes(
                1,
                u64::try_from(fields.len()).unwrap(),
                u64::try_from(payload).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let accounting = Arc::new(ExactAccounting {
            limit: capacity,
            live: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        });
        let budget = BodyBudget::new(
            u64::try_from(capacity).unwrap(),
            Arc::clone(&accounting) as Arc<dyn BodyStorageAccounting>,
            BodyRetention::SinglePass,
        )
        .unwrap();
        let trailers = runtime_trailers(&budget, &fields);
        let retained_runtime_bytes = accounting.live.load(Ordering::SeqCst);
        let converted = convert_trailers(&trailers).unwrap();
        let retained_transport_bytes = accounting.live.load(Ordering::SeqCst);
        assert_eq!(
            retained_transport_bytes,
            retained_runtime_bytes
                + fields.iter().map(|(name, _)| name.len()).sum::<usize>()
                + crate::TRAILER_TRANSPORT_CHARGE_ACCOUNTING_BYTES
        );
        drop(trailers);
        assert_eq!(
            accounting.live.load(Ordering::SeqCst),
            retained_transport_bytes
        );
        assert_eq!(
            converted
                .get_all("x-check")
                .iter()
                .map(HeaderValue::as_bytes)
                .collect::<Vec<_>>(),
            [b"first".as_slice(), b"last".as_slice()]
        );
        assert_eq!(converted.get("x-other").unwrap(), "middle");
        drop(converted);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn empty_trailer_value_retains_runtime_and_transport_charges() {
        let fields = [("x-empty", b"".as_slice())];
        let capacity =
            usize::try_from(BodyBudget::maximum_single_pass_live_storage_bytes(1, 1, 7).unwrap())
                .unwrap();
        let accounting = Arc::new(ExactAccounting {
            limit: capacity,
            live: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        });
        let budget = BodyBudget::new(
            u64::try_from(capacity).unwrap(),
            Arc::clone(&accounting) as Arc<dyn BodyStorageAccounting>,
            BodyRetention::SinglePass,
        )
        .unwrap();
        let trailers = runtime_trailers(&budget, &fields);
        let converted = convert_trailers(&trailers).unwrap();
        let retained_transport_bytes = accounting.live.load(Ordering::SeqCst);
        assert!(retained_transport_bytes > 0);
        drop(trailers);
        assert_eq!(
            accounting.live.load(Ordering::SeqCst),
            retained_transport_bytes
        );
        assert_eq!(converted.get("x-empty").unwrap().as_bytes(), b"");
        drop(converted);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn transport_backpressure_keeps_exactly_one_single_pass_chunk_charged() {
        let capacity = usize::try_from(BodyBudget::required_storage_bytes(4, 1).unwrap()).unwrap();
        let accounting = Arc::new(ExactAccounting {
            limit: capacity,
            live: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        });
        let budget = BodyBudget::new(
            u64::try_from(capacity).unwrap(),
            Arc::clone(&accounting) as Arc<dyn BodyStorageAccounting>,
            BodyRetention::SinglePass,
        )
        .unwrap();
        let publication = Arc::new(RequestChunkPublication::default());
        let wake_count = Arc::new(AccountingWakeObserver {
            accounting: Arc::clone(&accounting),
            wake_count: AtomicUsize::new(0),
            live_at_wake: AtomicUsize::new(usize::MAX),
        });
        let poll_waker = Waker::from(Arc::clone(&wake_count));
        let context = Context::from_waker(&poll_waker);

        assert_eq!(publication.poll_available(&context), Poll::Ready(()));
        let retained_transport_chunk = publication
            .publish(budget.copy_chunk(b"body").unwrap(), None)
            .unwrap();
        assert_eq!(retained_transport_chunk.as_ref(), b"body");
        assert_eq!(accounting.live.load(Ordering::SeqCst), capacity);
        assert_eq!(publication.poll_available(&context), Poll::Pending);
        assert_eq!(
            budget.copy_chunk(b"next"),
            Err(RuntimeError::BodyStorageCharge(
                crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded
            )),
        );

        drop(retained_transport_chunk);
        assert_eq!(wake_count.wake_count.load(Ordering::SeqCst), 1);
        assert_eq!(wake_count.live_at_wake.load(Ordering::SeqCst), 0);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
        assert_eq!(publication.poll_available(&context), Poll::Ready(()));
        let second = publication
            .publish(budget.copy_chunk(b"next").unwrap(), None)
            .unwrap();
        assert_eq!(accounting.live.load(Ordering::SeqCst), capacity);
        drop(second);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
    }

    struct ScriptedBodyExchange {
        budget: BodyBudget,
        chunks: VecDeque<Vec<u8>>,
        source_polls: Arc<AtomicUsize>,
    }

    struct TerminalObservation {
        outcomes: Arc<Mutex<Vec<ForwardingSourceOutcome>>>,
    }

    impl ForwardingObservation for TerminalObservation {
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

        fn request_source_complete(&mut self, completion: ForwardingSourceCompletion) {
            self.outcomes.lock().unwrap().push(completion.outcome());
        }

        fn local_response(&mut self, _response: &ForwardingLocalResponse) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn response_head(
            &mut self,
            _record: ObservationRecord,
            _head: &ForwardingResponseHead,
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn response_body(
            &mut self,
            _record: ObservationRecord,
            _bytes: &[u8],
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn response_trailers(
            &mut self,
            _record: ObservationRecord,
            _trailers: &[HeaderField],
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn response_source_complete(&mut self, _completion: ForwardingSourceCompletion) {}

        fn delivery_complete(&mut self, _completion: ForwardingDeliveryCompletion) {}
    }

    fn observed_scripted_body(
        outcomes: Arc<Mutex<Vec<ForwardingSourceOutcome>>>,
    ) -> ForwardingRequestBody {
        let capacity = usize::try_from(BodyBudget::required_storage_bytes(4, 1).unwrap()).unwrap();
        let budget = BodyBudget::new(
            u64::try_from(capacity).unwrap(),
            Arc::new(ExactAccounting {
                limit: capacity,
                live: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
            }),
            BodyRetention::SinglePass,
        )
        .unwrap();
        let exchange = ScriptedBodyExchange {
            budget,
            chunks: [b"body".to_vec()].into(),
            source_polls: Arc::new(AtomicUsize::new(0)),
        };
        let mut body = ForwardingRequestBody::for_test(exchange, BodyFraming::ContentLength(4));
        body.observation = Some(SharedForwardingObservation::new(Box::new(
            TerminalObservation { outcomes },
        )));
        body
    }

    #[test]
    fn request_observation_reports_one_terminal_outcome() {
        let abandoned = Arc::new(Mutex::new(Vec::new()));
        drop(observed_scripted_body(Arc::clone(&abandoned)));
        assert_eq!(
            *abandoned.lock().unwrap(),
            [ForwardingSourceOutcome::PolicyCancelled]
        );

        let failed = Arc::new(Mutex::new(Vec::new()));
        let mut body = observed_scripted_body(Arc::clone(&failed));
        assert_eq!(
            body.fail(RuntimeError::InvalidInput),
            RuntimeError::InvalidInput
        );
        drop(body);
        assert_eq!(
            *failed.lock().unwrap(),
            [ForwardingSourceOutcome::TransportFailure]
        );

        let truncated = Arc::new(Mutex::new(Vec::new()));
        let mut body = observed_scripted_body(Arc::clone(&truncated));
        assert_eq!(
            body.fail(RuntimeError::LimitExceeded),
            RuntimeError::LimitExceeded
        );
        drop(body);
        assert_eq!(
            *truncated.lock().unwrap(),
            [ForwardingSourceOutcome::Truncated]
        );

        let complete = Arc::new(Mutex::new(Vec::new()));
        let mut body = observed_scripted_body(Arc::clone(&complete));
        let mut context = Context::from_waker(Waker::noop());
        let frame = match Pin::new(&mut body).poll_frame(&mut context) {
            Poll::Ready(Some(Ok(frame))) => frame,
            other => panic!("unexpected observed body frame: {other:?}"),
        };
        drop(frame);
        drop(body);
        assert_eq!(
            *complete.lock().unwrap(),
            [ForwardingSourceOutcome::Complete]
        );
    }

    impl ForwardingRequestExchange for ScriptedBodyExchange {
        fn plan(&self) -> &http_access_types::ForwardingPlan {
            panic!("the focused adapter test does not inspect a plan after construction")
        }

        fn facts(&self) -> &InterceptedRequestFacts {
            panic!("the focused adapter test does not inspect facts after construction")
        }

        fn poll_body_chunk(
            &mut self,
            _context: &mut Context<'_>,
        ) -> Poll<Result<Option<BodyChunk>, RuntimeError>> {
            self.source_polls.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(
                self.chunks
                    .pop_front()
                    .map(|bytes| self.budget.copy_chunk(&bytes))
                    .transpose(),
            )
        }

        fn poll_trailers(
            &mut self,
            _context: &mut Context<'_>,
        ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
            Poll::Ready(Ok(None))
        }
    }

    #[test]
    fn real_request_body_backpressures_without_polling_or_overcharging_source() {
        let capacity =
            usize::try_from(BodyBudget::maximum_single_pass_live_storage_bytes(4, 0, 0).unwrap())
                .unwrap();
        let accounting = Arc::new(ExactAccounting {
            limit: capacity,
            live: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        });
        let budget = BodyBudget::new(
            u64::try_from(capacity).unwrap(),
            Arc::clone(&accounting) as Arc<dyn BodyStorageAccounting>,
            BodyRetention::SinglePass,
        )
        .unwrap();
        let source_polls = Arc::new(AtomicUsize::new(0));
        let exchange = ScriptedBodyExchange {
            budget,
            chunks: [b"one!".to_vec(), b"two!".to_vec(), b"end!".to_vec()].into(),
            source_polls: Arc::clone(&source_polls),
        };
        let mut body = ForwardingRequestBody::for_test(exchange, BodyFraming::ContentLength(12));
        let wake_count = Arc::new(AccountingWakeObserver {
            accounting: Arc::clone(&accounting),
            wake_count: AtomicUsize::new(0),
            live_at_wake: AtomicUsize::new(usize::MAX),
        });
        let poll_waker = Waker::from(Arc::clone(&wake_count));
        let mut context = Context::from_waker(&poll_waker);

        for (index, expected) in [b"one!".as_slice(), b"two!", b"end!"]
            .into_iter()
            .enumerate()
        {
            let frame = match Pin::new(&mut body).poll_frame(&mut context) {
                Poll::Ready(Some(Ok(frame))) => frame,
                other => panic!("unexpected published frame: {other:?}"),
            };
            let retained = frame.into_data().expect("scripted frame is data");
            assert_eq!(retained.as_ref(), expected);
            assert_eq!(source_polls.load(Ordering::SeqCst), index + 1);
            assert_eq!(accounting.live.load(Ordering::SeqCst), capacity);

            for _ in 0..3 {
                assert!(Pin::new(&mut body).poll_frame(&mut context).is_pending());
                assert_eq!(source_polls.load(Ordering::SeqCst), index + 1);
                assert_eq!(accounting.live.load(Ordering::SeqCst), capacity);
            }

            drop(retained);
            assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
            assert_eq!(wake_count.wake_count.load(Ordering::SeqCst), index + 1);
            assert_eq!(wake_count.live_at_wake.load(Ordering::SeqCst), 0);
        }
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut context),
            Poll::Ready(None)
        ));
        assert_eq!(source_polls.load(Ordering::SeqCst), 3);
        assert_eq!(accounting.peak.load(Ordering::SeqCst), capacity);
    }

    #[test]
    fn request_publication_owner_outlives_body_and_every_retained_replay_frame() {
        let capacity = usize::try_from(BodyBudget::required_storage_bytes(8, 2).unwrap()).unwrap();
        let budget = BodyBudget::new(
            u64::try_from(capacity).unwrap(),
            Arc::new(ExactAccounting {
                limit: capacity,
                live: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
            }),
            BodyRetention::Replayable,
        )
        .unwrap();
        let exchange = ScriptedBodyExchange {
            budget,
            chunks: [b"one!".to_vec(), b"two!".to_vec()].into(),
            source_polls: Arc::new(AtomicUsize::new(0)),
        };
        let drops = Arc::new(AtomicUsize::new(0));
        let mut body = ForwardingRequestBody::for_test(exchange, BodyFraming::ContentLength(8));
        body.publication_owner = Some(Arc::new(RequestPublicationOwner {
            _value: Mutex::new(Box::new(DropCounter(Arc::clone(&drops)))),
        }));
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);

        let first = match Pin::new(&mut body).poll_frame(&mut context) {
            Poll::Ready(Some(Ok(frame))) => frame.into_data().expect("first frame is data"),
            other => panic!("unexpected first frame: {other:?}"),
        };
        let second = match Pin::new(&mut body).poll_frame(&mut context) {
            Poll::Ready(Some(Ok(frame))) => frame.into_data().expect("second frame is data"),
            other => panic!("unexpected second frame: {other:?}"),
        };
        assert_eq!(drops.load(Ordering::SeqCst), 0);

        drop(body);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(first);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(second);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn zero_byte_content_length_completes_without_a_trailer_phase() {
        assert_eq!(
            initial_request_body_state(BodyFraming::ContentLength(0)),
            RequestBodyState::Complete,
        );
        assert_eq!(
            initial_request_body_state(BodyFraming::Http2Stream),
            RequestBodyState::Data,
        );
        assert_eq!(
            initial_request_body_state(BodyFraming::None),
            RequestBodyState::Complete,
        );
        assert!(!request_body_is_end_stream(RequestBodyState::Data));
        assert!(request_body_is_end_stream(RequestBodyState::Complete));
    }

    #[test]
    fn denied_trailer_event_is_not_treated_as_request_completion() {
        assert_eq!(
            next_request_body_state_after_data_eof(None),
            Ok(RequestBodyState::Trailers),
        );
        assert_eq!(
            next_request_body_state_after_data_eof(Some(0)),
            Ok(RequestBodyState::Complete),
        );
        assert_eq!(
            validate_request_trailer_event(false),
            Err(RuntimeError::InvalidInput),
        );
        assert_eq!(validate_request_trailer_event(true), Ok(()));
    }
}
