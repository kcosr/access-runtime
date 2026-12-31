use std::collections::VecDeque;
use std::future::pending;
use std::io::Write;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use http_access_types::{
    BodyFraming, BodyMetadata, BodyRepresentation, CanonicalAuthority, CanonicalHost, CanonicalUrl,
    HeaderField, HeaderName, HeaderValue, HttpMethod, HttpScheme, HttpVersion, IngressMode,
    InterceptedRequestFacts, PolicyHeaderFacts,
};

use super::*;

struct Source {
    chunks: VecDeque<Result<Option<Vec<u8>>, RuntimeError>>,
    polls: Arc<Mutex<usize>>,
}

impl Source {
    fn new(chunks: impl IntoIterator<Item = Vec<u8>>) -> Self {
        let mut chunks = chunks
            .into_iter()
            .map(|chunk| Ok(Some(chunk)))
            .collect::<VecDeque<_>>();
        chunks.push_back(Ok(None));
        Self {
            chunks,
            polls: Arc::new(Mutex::new(0)),
        }
    }
}

impl StreamRequestSource for Source {
    fn next_chunk(
        &mut self,
        _max_bytes: usize,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, RuntimeError>> {
        *self.polls.lock().unwrap() += 1;
        let next = self.chunks.pop_front().unwrap_or(Ok(None));
        Box::pin(async move { next })
    }
}

struct PendingSource;

impl StreamRequestSource for PendingSource {
    fn next_chunk(
        &mut self,
        _max_bytes: usize,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, RuntimeError>> {
        Box::pin(std::future::pending())
    }
}

struct ExhaustingSequenceSource {
    wire: Option<Vec<u8>>,
    sequence: StreamRequestSequence,
}

impl StreamRequestSource for ExhaustingSequenceSource {
    fn next_chunk(
        &mut self,
        _max_bytes: usize,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, RuntimeError>> {
        if let Some(wire) = self.wire.take() {
            return Box::pin(async move { Ok(Some(wire)) });
        }
        let _ = self.sequence.next();
        Box::pin(async { Ok(None) })
    }
}

struct Sink {
    largest_portion: usize,
    head: usize,
    envelopes: Vec<Vec<u8>>,
    half_closes: usize,
    aborts: Vec<StreamRequestRelayErrorKind>,
    fail_half_close: bool,
    head_behavior: SinkBehavior,
    envelope_behavior: SinkBehavior,
}

#[derive(Clone, Copy, Default)]
enum SinkBehavior {
    #[default]
    Succeed,
    Fail,
    PublishThenFail,
    Pending,
    SucceedWithoutPublication,
}

impl Default for Sink {
    fn default() -> Self {
        Self {
            largest_portion: 0,
            head: 0,
            envelopes: Vec::new(),
            half_closes: 0,
            aborts: Vec::new(),
            fail_half_close: false,
            head_behavior: SinkBehavior::Succeed,
            envelope_behavior: SinkBehavior::Succeed,
        }
    }
}

impl StreamRequestSink for Sink {
    fn publish_head(
        &mut self,
        head_credentials: Option<crate::StreamHeadCredentials>,
        publication: Option<StreamRequestHeadPublication>,
    ) -> BoxFuture<'_, Result<(), RuntimeError>> {
        assert!(head_credentials.is_none());
        assert!(publication.is_none());
        self.head += 1;
        let behavior = self.head_behavior;
        Box::pin(async move {
            match behavior {
                SinkBehavior::Succeed | SinkBehavior::SucceedWithoutPublication => Ok(()),
                SinkBehavior::Fail | SinkBehavior::PublishThenFail => {
                    Err(RuntimeError::ServiceFailure)
                }
                SinkBehavior::Pending => std::future::pending().await,
            }
        })
    }

    fn publish_envelope<'a>(
        &'a mut self,
        envelope: &'a [u8],
        mut publication: StreamRequestEnvelopePublication,
    ) -> BoxFuture<'a, Result<(), RuntimeError>> {
        self.largest_portion = self.largest_portion.max(envelope.len());
        if let Some(previous) = self.envelopes.last_mut().filter(|previous| {
            previous.len() >= ENVELOPE_BYTES
                && previous.len()
                    < ENVELOPE_BYTES
                        + u32::from_be_bytes(previous[1..5].try_into().unwrap()) as usize
        }) {
            previous.extend_from_slice(envelope);
        } else {
            self.envelopes.push(envelope.to_vec());
        }
        let behavior = self.envelope_behavior;
        Box::pin(async move {
            match behavior {
                SinkBehavior::Succeed => {
                    publication.publication_started();
                    Ok(())
                }
                SinkBehavior::SucceedWithoutPublication => Ok(()),
                SinkBehavior::PublishThenFail => {
                    publication.publication_started();
                    Err(RuntimeError::ServiceFailure)
                }
                SinkBehavior::Fail => Err(RuntimeError::ServiceFailure),
                SinkBehavior::Pending => std::future::pending().await,
            }
        })
    }

    fn publish_half_close(&mut self) -> BoxFuture<'_, Result<(), RuntimeError>> {
        self.half_closes += 1;
        let fail = self.fail_half_close;
        Box::pin(async move {
            if fail {
                Err(RuntimeError::ServiceFailure)
            } else {
                Ok(())
            }
        })
    }

    fn abort(&mut self, reason: StreamRequestRelayErrorKind) {
        self.aborts.push(reason);
    }
}

enum HookAction {
    Retain,
    RetainFenced(Arc<Mutex<Vec<crate::PublicationFenceOutcome>>>),
    Replace(Vec<u8>),
    ReplaceFenced(Vec<u8>, Arc<Mutex<Vec<crate::PublicationFenceOutcome>>>),
    NativeCapacity(crate::BodyStorageChargeError),
    PublicationCapacity(crate::BodyStorageChargeError),
    Synthesize(crate::HttpUnitSyntheticResponse),
    Deny,
    Error,
    CredentialError,
    Wait(Arc<tokio::sync::Notify>),
}

struct RecordingFence(Arc<Mutex<Vec<crate::PublicationFenceOutcome>>>);

impl crate::PublicationFence for RecordingFence {
    fn publication_outcome(self: Box<Self>, outcome: crate::PublicationFenceOutcome) {
        self.0.lock().unwrap().push(outcome);
    }
}

type SeenMessages = Arc<Mutex<Vec<(u64, StreamRequestPublicationState, bool, Vec<u8>)>>>;

struct Hook {
    timeouts: Mutex<usize>,
    fallback_calls: Mutex<usize>,
    actions: Mutex<VecDeque<HookAction>>,
    seen: SeenMessages,
    skips: Mutex<
        Vec<(
            u64,
            u64,
            StreamRequestPublicationState,
            crate::BodyStorageChargeError,
        )>,
    >,
}

impl Hook {
    fn new(actions: impl IntoIterator<Item = HookAction>) -> Self {
        Self {
            timeouts: Mutex::new(0),
            fallback_calls: Mutex::new(0),
            actions: Mutex::new(actions.into_iter().collect()),
            seen: Arc::new(Mutex::new(Vec::new())),
            skips: Mutex::new(Vec::new()),
        }
    }
}

impl StreamRequestHook for Hook {
    fn decision_timed_out(&self) {
        *self.timeouts.lock().unwrap() += 1;
    }
    fn fallback_head_credentials(&self) -> Result<Option<StreamHeadCredentials>, RuntimeError> {
        *self.fallback_calls.lock().unwrap() += 1;
        Ok(None)
    }
    fn capacity_skipped(
        &self,
        sequence: u64,
        revision: u64,
        state: StreamRequestPublicationState,
        cause: crate::BodyStorageChargeError,
    ) {
        self.skips
            .lock()
            .unwrap()
            .push((sequence, revision, state, cause));
    }
    fn process<'a>(
        &'a self,
        control: StreamRequestMessageControl<'a>,
        message: StreamRequestMessage<'a>,
    ) -> BoxFuture<'a, StreamRequestDecision> {
        self.seen.lock().unwrap().push((
            message.sequence(),
            message.publication_state(),
            message.compressed_on_wire(),
            message.payload().to_vec(),
        ));
        let action = self
            .actions
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(HookAction::Retain);
        Box::pin(async move {
            match action {
                HookAction::Retain => StreamRequestDecision::Continue(
                    StreamRequestContinuation::new(StreamMessageContent::Retain, None, None),
                ),
                HookAction::RetainFenced(outcomes) => {
                    StreamRequestDecision::Continue(StreamRequestContinuation::new(
                        StreamMessageContent::Retain,
                        Some(Box::new(RecordingFence(outcomes))),
                        None,
                    ))
                }
                HookAction::Replace(bytes) => {
                    StreamRequestDecision::Continue(StreamRequestContinuation::new(
                        StreamMessageContent::Replace(StreamRequestReplacement::new(
                            message.revision(),
                            crate::ProcessingPayload::from_owned(
                                Zeroizing::new(bytes),
                                control.storage_accounting(),
                            )
                            .unwrap(),
                        )),
                        None,
                        None,
                    ))
                }
                HookAction::ReplaceFenced(bytes, outcomes) => {
                    StreamRequestDecision::Continue(StreamRequestContinuation::new(
                        StreamMessageContent::Replace(StreamRequestReplacement::new(
                            message.revision(),
                            crate::ProcessingPayload::from_owned(
                                Zeroizing::new(bytes),
                                control.storage_accounting(),
                            )
                            .unwrap(),
                        )),
                        Some(Box::new(RecordingFence(outcomes))),
                        None,
                    ))
                }
                HookAction::PublicationCapacity(cause) => StreamRequestDecision::Error(
                    StreamRequestHookFailure::PublicationCapacity(cause),
                ),
                HookAction::NativeCapacity(cause) => {
                    StreamRequestDecision::Error(StreamRequestHookFailure::ScreeningCapacity(cause))
                }
                HookAction::Synthesize(response) => StreamRequestDecision::Synthesize(response),
                HookAction::Deny => StreamRequestDecision::Deny,
                HookAction::Error => {
                    StreamRequestDecision::Error(StreamRequestHookFailure::Unavailable)
                }
                HookAction::CredentialError => {
                    StreamRequestDecision::Error(StreamRequestHookFailure::Credential)
                }
                HookAction::Wait(notify) => {
                    tokio::select! {
                        () = notify.notified() => StreamRequestDecision::Continue(
                            StreamRequestContinuation::new(
                                StreamMessageContent::Retain,
                                None,
                                None,
                            ),
                        ),
                        () = control.cancellation().cancelled() => StreamRequestDecision::Error(StreamRequestHookFailure::Failed),
                    }
                }
            }
        })
    }
}

struct StaticClock;

impl crate::Clock for StaticClock {
    fn monotonic_millis(&self) -> u64 {
        0
    }

    fn unix_millis(&self) -> u64 {
        0
    }

    fn sleep_until(&self, _deadline_millis: u64) -> BoxFuture<'static, ()> {
        Box::pin(pending())
    }
}

fn checked_synthetic_response() -> (
    StreamRequestSyntheticAuthority,
    crate::HttpUnitSyntheticResponse,
) {
    checked_synthetic_response_with(None)
}

/// A response body that never produces anything. When it is dropped it
/// notes whether the token in `token` had been cancelled by then.
#[derive(Default)]
struct PendingBody {
    token: Arc<Mutex<Option<ForwardingCancellation>>>,
    cancelled_at_drop: Arc<Mutex<Option<bool>>>,
}

impl Drop for PendingBody {
    fn drop(&mut self) {
        let token = self.token.lock().unwrap();
        *self.cancelled_at_drop.lock().unwrap() =
            token.as_ref().map(ForwardingCancellation::is_cancelled);
    }
}

impl crate::BodySource for PendingBody {
    fn poll_next(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        _budget: &crate::BodyBudget,
    ) -> Poll<Result<crate::BodySourceEvent, RuntimeError>> {
        Poll::Pending
    }

    fn poll_trailers(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        _budget: &crate::BodyBudget,
    ) -> Poll<Result<Option<crate::RuntimeTrailers>, RuntimeError>> {
        Poll::Pending
    }
}

fn checked_synthetic_response_with(
    body: Option<Pin<Box<dyn crate::BodySource>>>,
) -> (
    StreamRequestSyntheticAuthority,
    crate::HttpUnitSyntheticResponse,
) {
    let clock: Arc<dyn crate::Clock> = Arc::new(StaticClock);
    let request_bounds = crate::BodyBounds::new(64, 64, 64, 0, 0, 100).unwrap();
    let request_body = crate::RuntimeBody::from_chunks(
        Vec::new(),
        request_bounds,
        Arc::clone(&clock),
        crate::test_body_budget(4096).unwrap(),
        10_000,
    )
    .unwrap();
    let authority = CanonicalAuthority::new(
        HttpScheme::Https,
        CanonicalHost::new("example.test").unwrap(),
        443,
    )
    .unwrap();
    let facts = InterceptedRequestFacts::new(
        IngressMode::ExplicitHttps,
        HttpVersion::Http2,
        HttpMethod::new("POST").unwrap(),
        CanonicalUrl::new(HttpScheme::Https, authority, "/stream", None).unwrap(),
        Vec::new(),
        BodyMetadata::new(BodyFraming::Http2Stream),
        None,
    )
    .unwrap();
    let request = crate::RuntimeRequest::new(
        facts.clone(),
        "127.0.0.1".parse::<IpAddr>().unwrap(),
        PolicyHeaderFacts::new(Vec::new(), Vec::new()).unwrap(),
        BodyRepresentation::PreservedContentCoded,
        request_body,
        10_000,
        Arc::new(access_identity::IdentityContext::Disabled),
        None,
        crate::HttpIdentityProvenance::default(),
    )
    .unwrap();
    let response_bounds = crate::BodyBounds::new(64, 64, 64, 0, 0, 100).unwrap();
    let policy = request
        .local_response_policy(response_bounds, 16, 4096)
        .unwrap();
    let response_body = match body {
        Some(source) => crate::RuntimeBody::new(
            source,
            response_bounds,
            Arc::clone(&clock),
            crate::test_body_budget(4096).unwrap(),
            100,
        ),
        None => crate::RuntimeBody::from_chunks(
            vec![b"screened".to_vec()],
            response_bounds,
            Arc::clone(&clock),
            crate::test_body_budget(4096).unwrap(),
            100,
        ),
    }
    .unwrap();
    let response = crate::RuntimeResponse::new(403, Vec::new(), response_body, policy).unwrap();
    (
        request.stream_request_synthetic_authority().unwrap(),
        crate::HttpUnitSyntheticResponse::new(
            response,
            crate::HttpUnitConnectionDisposition::Close,
        ),
    )
}

#[derive(Default)]
struct Observer {
    messages: Vec<(u64, Vec<u8>)>,
    drop_first: bool,
    source: Vec<StreamRequestSourceCompletion>,
    delivery: Vec<StreamRequestDeliveryCompletion>,
    effective: Vec<(u64, Option<Vec<u8>>)>,
    views: Vec<StreamRequestViewCompletion>,
    effective_mode: Option<StreamRequestEffectiveMode>,
    drop_effective: bool,
    effective_compressed: Vec<bool>,
    effective_mode_calls: Arc<AtomicUsize>,
}

impl StreamRequestObservation for Observer {
    fn try_source_message(&mut self, message: StreamRequestMessage<'_>) -> ObservationDelivery {
        self.messages
            .push((message.sequence(), message.payload().to_vec()));
        if self.drop_first && self.messages.len() == 1 {
            ObservationDelivery::Dropped
        } else {
            ObservationDelivery::Accepted
        }
    }

    fn effective_mode(&self) -> Option<StreamRequestEffectiveMode> {
        self.effective_mode_calls.fetch_add(1, Ordering::Relaxed);
        self.effective_mode
    }

    fn try_effective_message(
        &mut self,
        message: StreamRequestEffectiveMessage<'_>,
    ) -> ObservationDelivery {
        self.effective_compressed.push(message.compressed_on_wire());
        self.effective.push((
            message.source_sequence(),
            message.payload().map(<[u8]>::to_vec),
        ));
        if self.drop_effective {
            ObservationDelivery::Dropped
        } else {
            ObservationDelivery::Accepted
        }
    }

    fn view_complete(&mut self, completion: StreamRequestViewCompletion) {
        self.views.push(completion);
    }

    fn source_complete(&mut self, completion: StreamRequestSourceCompletion) {
        self.source.push(completion);
    }

    fn delivery_complete(&mut self, completion: StreamRequestDeliveryCompletion) {
        self.delivery.push(completion);
    }
}

#[derive(Default)]
struct PassiveRecords {
    source_messages: Vec<Vec<u8>>,
    effective_messages: Vec<Vec<u8>>,
    views: Vec<StreamRequestViewCompletion>,
    source: Vec<StreamRequestSourceCompletion>,
    delivery: Vec<StreamRequestDeliveryCompletion>,
}

struct PassiveObserver(Arc<Mutex<PassiveRecords>>);

impl StreamRequestObservation for PassiveObserver {
    fn try_source_message(&mut self, message: StreamRequestMessage<'_>) -> ObservationDelivery {
        self.0
            .lock()
            .unwrap()
            .source_messages
            .push(message.payload().to_vec());
        ObservationDelivery::Accepted
    }

    fn effective_mode(&self) -> Option<StreamRequestEffectiveMode> {
        Some(StreamRequestEffectiveMode::Content)
    }

    fn try_effective_message(
        &mut self,
        message: StreamRequestEffectiveMessage<'_>,
    ) -> ObservationDelivery {
        self.0
            .lock()
            .unwrap()
            .effective_messages
            .push(message.payload().unwrap().to_vec());
        ObservationDelivery::Accepted
    }

    fn view_complete(&mut self, completion: StreamRequestViewCompletion) {
        self.0.lock().unwrap().views.push(completion);
    }

    fn source_complete(&mut self, completion: StreamRequestSourceCompletion) {
        self.0.lock().unwrap().source.push(completion);
    }

    fn delivery_complete(&mut self, completion: StreamRequestDeliveryCompletion) {
        self.0.lock().unwrap().delivery.push(completion);
    }
}

fn passive_processing(records: Arc<Mutex<PassiveRecords>>) -> StreamRequestObservationProcessing {
    passive_processing_with_limits(
        records,
        StreamRequestLimits::new(1_024, 1_024, 2_048).unwrap(),
    )
}

fn passive_processing_with_limits(
    records: Arc<Mutex<PassiveRecords>>,
    limits: StreamRequestLimits,
) -> StreamRequestObservationProcessing {
    StreamRequestObservationProcessing::new(
        StreamFramingProfile::Connect,
        limits,
        Arc::new(StreamRequestObservationAdmission::new(1, 64 * 1024 * 1024).unwrap()),
        StreamRequestSequence::after_head(0).unwrap(),
        Box::new(PassiveObserver(records)),
    )
}

async fn wait_for_passive_terminal(records: &Arc<Mutex<PassiveRecords>>) {
    for _ in 0..100 {
        if !records.lock().unwrap().delivery.is_empty() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("passive observer did not finish");
}

#[tokio::test]
async fn passive_split_envelope_reports_delivery_failure_after_partial_publication() {
    let records = Arc::new(Mutex::new(PassiveRecords::default()));
    let headers = [header("content-type", b"application/connect")];
    let mut tap =
        passive_processing(Arc::clone(&records)).attach(&headers, ForwardingCancellation::new());
    let wire = envelope(0, b"logical-request");

    let (first_signal, first_publication) = stream_request_passive_publication();
    tap.try_chunk(Bytes::copy_from_slice(&wire[..3]), first_publication);
    first_signal.publication_started();
    first_signal.finish(true);
    tokio::task::yield_now().await;

    let (last_signal, last_publication) = stream_request_passive_publication();
    tap.try_chunk(Bytes::copy_from_slice(&wire[3..]), last_publication);
    last_signal.finish(false);

    let (terminal_signal, terminal_publication) = stream_request_passive_publication();
    tap.source_complete(
        crate::ForwardingSourceOutcome::Complete,
        Some(terminal_publication),
    );
    terminal_signal.publication_started();
    terminal_signal.finish(true);
    wait_for_passive_terminal(&records).await;

    let records = records.lock().unwrap();
    assert_eq!(records.source_messages, [b"logical-request".to_vec()]);
    assert_eq!(records.effective_messages, [b"logical-request".to_vec()]);
    assert_eq!(records.views.len(), 1);
    assert_eq!(
        records.views[0].outcome(),
        StreamRequestViewOutcome::DeliveryFailed
    );
    assert_eq!(records.views[0].final_revision(), 0);
    assert_eq!(
        records.source[0].integrity(),
        ObservationIntegrity::Complete
    );
    assert_eq!(
        records.delivery[0].outcome(),
        StreamRequestDeliveryOutcome::Delivered
    );
}

#[tokio::test]
async fn passive_chunk_saturation_gaps_and_stops_semantic_parsing() {
    let records = Arc::new(Mutex::new(PassiveRecords::default()));
    let headers = [header("content-type", b"application/connect")];
    let mut tap =
        passive_processing(Arc::clone(&records)).attach(&headers, ForwardingCancellation::new());
    let wire = envelope(0, b"logical-request");

    for _ in 0..=StreamRequestLimits::new(1_024, 1_024, 2_048)
        .unwrap()
        .passive_queue_capacity()
    {
        let (signal, publication) = stream_request_passive_publication();
        tap.try_chunk(Bytes::copy_from_slice(&wire), publication);
        signal.publication_started();
        signal.finish(true);
    }
    assert!(
        tap.chunks.is_none(),
        "overflow disables observation without waiting"
    );
    tap.source_complete(crate::ForwardingSourceOutcome::Complete, None);
    wait_for_passive_terminal(&records).await;

    let records = records.lock().unwrap();
    assert!(
        records.source_messages.len() <= 16,
        "only the admitted prefix may be observed"
    );
    assert_eq!(records.source[0].integrity(), ObservationIntegrity::Gap);
    assert!(records.source[0].dropped_count() > 0);
}

#[tokio::test]
async fn passive_request_burst_before_worker_poll_preserves_all_messages() {
    for limits in [
        StreamRequestLimits::new(1024, 1024, 2048).unwrap(),
        StreamRequestLimits::new(64 * 1024, 16 * 1024 * 1024, 16 * 1024 * 1024).unwrap(),
    ] {
        let count = limits.passive_queue_capacity();
        let records = Arc::new(Mutex::new(PassiveRecords::default()));
        let mut tap = passive_processing_with_limits(Arc::clone(&records), limits).attach(
            &[header("content-type", b"application/connect")],
            ForwardingCancellation::new(),
        );
        let wire = envelope(0, b"logical-request");
        for _ in 0..count {
            let (signal, publication) = stream_request_passive_publication();
            tap.try_chunk(Bytes::copy_from_slice(&wire), publication);
            signal.publication_started();
            signal.finish(true);
        }
        assert!(tap.chunks.is_some());
        tap.source_complete(crate::ForwardingSourceOutcome::Complete, None);
        wait_for_passive_terminal(&records).await;
        let records = records.lock().unwrap();
        assert_eq!(
            records.source_messages,
            vec![b"logical-request".to_vec(); count]
        );
        assert_eq!(
            records.source[0].integrity(),
            ObservationIntegrity::Complete
        );
        assert_eq!(records.source[0].dropped_count(), 0);
    }
}

#[tokio::test]
async fn passive_request_oversize_chunk_is_never_queued() {
    let records = Arc::new(Mutex::new(PassiveRecords::default()));
    let mut tap = passive_processing(Arc::clone(&records)).attach(
        &[header("content-type", b"application/connect")],
        ForwardingCancellation::new(),
    );
    let (signal, publication) = stream_request_passive_publication();
    tap.try_chunk(Bytes::from(vec![0; 1025]), publication);
    signal.finish(true);
    assert!(tap.chunks.is_none());
    tap.source_complete(crate::ForwardingSourceOutcome::Complete, None);
    wait_for_passive_terminal(&records).await;
    let records = records.lock().unwrap();
    assert_eq!(records.source_messages, [] as [Vec<u8>; 0]);
    assert_eq!(records.source[0].integrity(), ObservationIntegrity::Gap);
}

#[test]
fn passive_request_queue_has_bounded_item_count() {
    let small = StreamRequestLimits::new(1024, 1024, 2048).unwrap();
    let dev = StreamRequestLimits::new(64 * 1024, 16 * 1024 * 1024, 16 * 1024 * 1024).unwrap();
    assert_eq!(small.passive_queue_capacity(), 16);
    assert_eq!(dev.passive_queue_capacity(), 256);
}

fn header(name: &str, value: &[u8]) -> HeaderField {
    HeaderField::new(
        HeaderName::new(name.to_owned()).unwrap(),
        HeaderValue::new(value.to_vec()).unwrap(),
    )
}

fn framing(profile: StreamFramingProfile, encoding: StreamMessageEncoding) -> StreamRequestFraming {
    let name = match profile {
        StreamFramingProfile::Connect => "connect-content-encoding",
        StreamFramingProfile::Grpc => "grpc-encoding",
    };
    StreamRequestFraming::from_headers(profile, &[header(name, encoding.token().as_bytes())])
        .unwrap()
}

fn envelope(flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(5 + payload.len());
    wire.push(flags);
    wire.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}

fn gzip(payload: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(payload).unwrap();
    encoder.finish().unwrap()
}

fn relay(
    hook: Arc<Hook>,
    profile: StreamFramingProfile,
    encoding: StreamMessageEncoding,
    on_failure: StreamRequestFailureAction,
    cancellation: ForwardingCancellation,
) -> StreamRequestRelay {
    let limits = StreamRequestLimits::new(1024, 1024, 2048).unwrap();
    let binding = StreamRequestBinding::new(
        StreamRequestBindingInput {
            on_capacity: crate::CapacityAction::Error,
            max_replacement_bytes: Some(2048),
            head_hold_budget: Duration::from_secs(30),
            decision_budget: Duration::from_secs(30),
            on_failure,
            on_empty: StreamRequestEmptyAction::Publish,
        },
        limits,
    )
    .unwrap();
    StreamRequestRelay::new(
        framing(profile, encoding),
        limits,
        binding,
        hook,
        cancellation,
        StreamRequestAdmission::new(4, 64 * 1024).unwrap(),
        StreamRequestSequence::after_head(0).unwrap(),
    )
}

#[test]
fn validates_identity_entity_and_profile_coding_headers() {
    assert_eq!(
        StreamRequestFraming::from_headers(
            StreamFramingProfile::Connect,
            &[header("content-encoding", b"gzip")],
        ),
        Err(StreamRequestFramingError::NonIdentityEntityCoding)
    );
    assert_eq!(
        StreamRequestFraming::from_headers(
            StreamFramingProfile::Grpc,
            &[header("grpc-encoding", b"br")],
        ),
        Err(StreamRequestFramingError::UnsupportedMessageCoding)
    );
    assert_eq!(
        StreamRequestFraming::from_headers(
            StreamFramingProfile::Connect,
            &[
                header("connect-content-encoding", b"gzip"),
                header("grpc-encoding", b"gzip"),
            ],
        ),
        Err(StreamRequestFramingError::ConflictingMessageCoding)
    );
    assert_eq!(
        StreamRequestFraming::from_headers(
            StreamFramingProfile::Grpc,
            &[
                header("grpc-encoding", b"gzip"),
                header("grpc-encoding", b"gzip"),
            ],
        ),
        Err(StreamRequestFramingError::AmbiguousMessageCoding)
    );
    assert_eq!(
        StreamRequestFraming::from_headers(
            StreamFramingProfile::Connect,
            &[header("connect-content-encoding", b"gzip, identity")],
        ),
        Err(StreamRequestFramingError::AmbiguousMessageCoding)
    );
}

#[tokio::test]
async fn reassembles_arbitrary_splits_and_multiple_envelopes_per_chunk() {
    let first = envelope(0, b"first");
    let second = envelope(0, b"second");
    let all = [first.clone(), second.clone()].concat();
    let chunks = vec![all[..2].to_vec(), all[2..9].to_vec(), all[9..].to_vec()];
    let hook = Arc::new(Hook::new([HookAction::Retain, HookAction::Retain]));
    let seen = Arc::clone(&hook.seen);
    let mut source = Source::new(chunks);
    let mut sink = Sink::default();
    let mut observer = Observer::default();
    let report = relay(
        hook,
        StreamFramingProfile::Connect,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await
    .unwrap();

    assert_eq!(report.published_messages(), 2);
    assert_eq!(sink.head, 1);
    assert_eq!(sink.envelopes, [first, second]);
    assert_eq!(sink.half_closes, 1);
    assert_eq!(seen.lock().unwrap()[0].3, b"first");
    assert_eq!(seen.lock().unwrap()[1].3, b"second");
    assert_eq!(
        seen.lock().unwrap()[0].1,
        StreamRequestPublicationState::HeadHeld
    );
    assert_eq!(
        seen.lock().unwrap()[1].1,
        StreamRequestPublicationState::HeadPublished
    );
    assert_eq!(
        observer.source[0].outcome(),
        crate::ForwardingSourceOutcome::Complete
    );
    assert_eq!(observer.source[0].sequence(), 3);
    assert_eq!(
        observer.delivery[0].outcome(),
        StreamRequestDeliveryOutcome::Delivered
    );
}

#[tokio::test]
async fn message_zero_can_select_a_checked_synthetic_response_before_the_head() {
    let (authority, response) = checked_synthetic_response();
    let hook = Arc::new(Hook::new([HookAction::Synthesize(response)]));
    let relay = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .with_synthetic_authority(authority);
    let mut source = Source::new([envelope(0, b"sensitive")]);
    let mut sink = Sink::default();
    let mut observer = Observer::default();

    let outcome = relay
        .run(&mut source, &mut sink, Some(&mut observer))
        .await
        .unwrap();

    let StreamRequestRelayOutcome::Synthetic(response) = outcome else {
        panic!("message zero synthesis must terminate locally");
    };
    assert_eq!(response.response().status(), 403);
    assert_eq!(sink.head, 0);
    assert_eq!(sink.envelopes, [] as [Vec<u8>; 0]);
    assert_eq!(sink.half_closes, 0);
    assert_eq!(observer.delivery.len(), 1);
    assert_eq!(
        observer.delivery[0].outcome(),
        StreamRequestDeliveryOutcome::Synthesized
    );
}

#[tokio::test]
async fn synthesis_after_head_publication_fails_and_aborts_the_stream() {
    let (_, response) = checked_synthetic_response();
    let hook = Arc::new(Hook::new([
        HookAction::Retain,
        HookAction::Synthesize(response),
    ]));
    let mut source = Source::new([envelope(0, b"published"), envelope(0, b"cannot-synthesize")]);
    let mut sink = Sink::default();

    let error = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap_err();

    assert_eq!(error.kind(), StreamRequestRelayErrorKind::InvalidDecision);
    assert_eq!(sink.head, 1);
    assert_eq!(sink.envelopes, [envelope(0, b"published")]);
    assert_eq!(sink.aborts, [StreamRequestRelayErrorKind::InvalidDecision]);
}

#[tokio::test]
async fn continued_message_fence_crosses_at_sink_first_byte_marker() {
    let outcomes = Arc::new(Mutex::new(Vec::new()));
    let hook = Arc::new(Hook::new([HookAction::RetainFenced(Arc::clone(&outcomes))]));
    let mut source = Source::new([envelope(0, b"screened")]);
    let mut sink = Sink::default();

    let outcome = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap();

    assert_eq!(outcome.published_messages(), 1);
    assert_eq!(
        *outcomes.lock().unwrap(),
        [crate::PublicationFenceOutcome::PublicationStarted]
    );
}

#[tokio::test]
async fn holds_head_and_source_poll_during_first_decision() {
    let release = Arc::new(tokio::sync::Notify::new());
    let hook = Arc::new(Hook::new([HookAction::Wait(Arc::clone(&release))]));
    let mut source = Source::new([envelope(0, b"held")]);
    let polls = Arc::clone(&source.polls);
    let mut sink = Sink::default();
    let relay = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    );
    let task = tokio::spawn(async move {
        let result = relay.run(&mut source, &mut sink, None).await;
        (result, sink)
    });
    tokio::task::yield_now().await;
    assert_eq!(*polls.lock().unwrap(), 1);
    release.notify_one();
    let (result, sink) = task.await.unwrap();
    result.unwrap();
    assert_eq!(sink.head, 1);
    assert_eq!(sink.envelopes.len(), 1);
}

#[tokio::test]
async fn decodes_gzip_and_replacement_clears_compression_flag() {
    let encoded = gzip(b"private");
    let hook = Arc::new(Hook::new([HookAction::Replace(b"redacted".to_vec())]));
    let seen = Arc::clone(&hook.seen);
    let mut source = Source::new([envelope(COMPRESSED_FLAG, &encoded)]);
    let mut sink = Sink::default();
    relay(
        hook,
        StreamFramingProfile::Connect,
        StreamMessageEncoding::Gzip,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap();

    assert_eq!(seen.lock().unwrap()[0].3, b"private");
    assert_eq!(sink.envelopes, [envelope(0, b"redacted")]);
}

#[tokio::test]
async fn message_n_denial_aborts_only_after_prior_publication() {
    let hook = Arc::new(Hook::new([HookAction::Retain, HookAction::Deny]));
    let first = envelope(0, b"one");
    let both = [first.clone(), envelope(0, b"two")].concat();
    let mut source = Source::new([both]);
    let mut sink = Sink::default();
    let error = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap_err();

    assert_eq!(error.kind(), StreamRequestRelayErrorKind::Denied);
    assert!(error.head_published());
    assert_eq!(sink.envelopes, [first]);
    assert_eq!(sink.aborts, [StreamRequestRelayErrorKind::Denied]);
}

#[tokio::test]
async fn first_message_denial_keeps_head_unpublished() {
    let hook = Arc::new(Hook::new([HookAction::Deny]));
    let mut source = Source::new([envelope(0, b"deny")]);
    let mut sink = Sink::default();
    let error = relay(
        hook,
        StreamFramingProfile::Connect,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap_err();

    assert!(!error.head_published());
    assert_eq!(sink.head, 0);
    assert_eq!(
        sink.aborts,
        [] as [crate::stream_request_relay::StreamRequestRelayErrorKind; 0]
    );
}

#[tokio::test]
async fn clean_zero_message_half_close_publishes_head_and_end() {
    let hook = Arc::new(Hook::new([]));
    let mut source = Source::new([]);
    let mut sink = Sink::default();
    let mut observer = Observer::default();
    let report = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await
    .unwrap();

    assert_eq!(report.published_messages(), 0);
    assert_eq!(sink.head, 1);
    assert_eq!(sink.half_closes, 1);
    assert_eq!(observer.source[0].sequence(), 1);
}

#[tokio::test]
async fn incomplete_half_close_fails_before_head_publication() {
    let hook = Arc::new(Hook::new([]));
    let mut source = Source::new([vec![0, 0, 0]]);
    let mut sink = Sink::default();
    let error = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap_err();
    assert_eq!(
        error.kind(),
        StreamRequestRelayErrorKind::IncompleteEnvelope
    );
    assert!(!error.head_published());
}

#[tokio::test]
async fn rejects_connect_response_end_stream_on_a_request() {
    let hook = Arc::new(Hook::new([]));
    let mut source = Source::new([envelope(0x02, b"terminal")]);
    let mut sink = Sink::default();
    let error = relay(
        hook,
        StreamFramingProfile::Connect,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap_err();
    assert_eq!(
        error.kind(),
        StreamRequestRelayErrorKind::InvalidEnvelopeFlags
    );
    assert!(!error.head_published());
}

#[tokio::test(start_paused = true)]
async fn deadline_cancels_hook_and_applies_failure_policy() {
    let notify = Arc::new(tokio::sync::Notify::new());
    let hook = Arc::new(Hook::new([HookAction::Wait(notify)]));
    let limits = StreamRequestLimits::new(1024, 1024, 2048).unwrap();
    let binding = StreamRequestBinding::new(
        StreamRequestBindingInput {
            on_capacity: crate::CapacityAction::Error,
            max_replacement_bytes: None,
            head_hold_budget: Duration::from_secs(30),
            decision_budget: Duration::from_secs(5),
            on_failure: StreamRequestFailureAction::Error,
            on_empty: StreamRequestEmptyAction::Publish,
        },
        limits,
    )
    .unwrap();
    let relay = StreamRequestRelay::new(
        framing(StreamFramingProfile::Grpc, StreamMessageEncoding::Identity),
        limits,
        binding,
        hook,
        ForwardingCancellation::new(),
        StreamRequestAdmission::new(1, 64 * 1024).unwrap(),
        StreamRequestSequence::after_head(0).unwrap(),
    );
    let mut source = Source::new([envelope(0, b"slow")]);
    let mut sink = Sink::default();
    let task = tokio::spawn(async move { relay.run(&mut source, &mut sink, None).await });
    tokio::time::advance(Duration::from_secs(6)).await;
    let error = task.await.unwrap().unwrap_err();
    assert_eq!(
        error.kind(),
        StreamRequestRelayErrorKind::DecisionDeadlineExceeded
    );
    assert!(!error.head_published());
}

#[tokio::test]
async fn cancellation_during_hold_keeps_head_unpublished() {
    let notify = Arc::new(tokio::sync::Notify::new());
    let hook = Arc::new(Hook::new([HookAction::Wait(notify)]));
    let cancellation = ForwardingCancellation::new();
    let cancel = cancellation.clone();
    let relay = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        cancellation,
    );
    let mut source = Source::new([envelope(0, b"slow")]);
    let mut sink = Sink::default();
    let task = tokio::spawn(async move { relay.run(&mut source, &mut sink, None).await });
    tokio::task::yield_now().await;
    cancel.cancel();
    let error = task.await.unwrap().unwrap_err();
    assert_eq!(error.kind(), StreamRequestRelayErrorKind::Cancelled);
    assert!(!error.head_published());
}

#[tokio::test]
async fn observation_gap_is_reported_at_source_completion() {
    let hook = Arc::new(Hook::new([HookAction::Retain]));
    let mut source = Source::new([envelope(0, b"one")]);
    let mut sink = Sink::default();
    let mut observer = Observer {
        drop_first: true,
        ..Observer::default()
    };
    relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await
    .unwrap();
    assert_eq!(observer.source[0].integrity(), ObservationIntegrity::Gap);
    assert_eq!(observer.source[0].dropped_count(), 1);
}

#[tokio::test]
async fn shared_count_admission_rejects_before_source_poll() {
    let limits = StreamRequestLimits::new(1024, 1024, 2048).unwrap();
    let binding = StreamRequestBinding::new(
        StreamRequestBindingInput {
            on_capacity: crate::CapacityAction::Error,
            max_replacement_bytes: Some(2048),
            head_hold_budget: Duration::from_secs(30),
            decision_budget: Duration::from_secs(1),
            on_failure: StreamRequestFailureAction::Error,
            on_empty: StreamRequestEmptyAction::Publish,
        },
        limits,
    )
    .unwrap();
    let admission = StreamRequestAdmission::new(1, 1).unwrap();
    let _held = admission.try_acquire().unwrap();
    let relay = StreamRequestRelay::new(
        framing(
            StreamFramingProfile::Connect,
            StreamMessageEncoding::Identity,
        ),
        limits,
        binding,
        Arc::new(Hook::new([])),
        ForwardingCancellation::new(),
        admission,
        StreamRequestSequence::after_head(0).unwrap(),
    );
    let mut source = Source::new([]);
    let polls = Arc::clone(&source.polls);
    let mut sink = Sink::default();
    let mut observer = Observer::default();
    let error = relay
        .run(&mut source, &mut sink, Some(&mut observer))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), StreamRequestRelayErrorKind::AtCapacity);
    assert_eq!(*polls.lock().unwrap(), 0);
    assert_eq!(observer.source.len(), 1);
    assert_eq!(
        observer.source[0].outcome(),
        crate::ForwardingSourceOutcome::PolicyCancelled
    );
    assert_eq!(observer.delivery.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn head_hold_deadline_bounds_wait_for_first_envelope() {
    for action in [
        crate::CapacityAction::Error,
        crate::CapacityAction::Continue,
    ] {
        let limits = StreamRequestLimits::new(1024, 1024, 2048).unwrap();
        let binding = StreamRequestBinding::new(
            StreamRequestBindingInput {
                on_capacity: action,
                max_replacement_bytes: None,
                head_hold_budget: Duration::from_secs(5),
                decision_budget: Duration::from_secs(30),
                on_failure: StreamRequestFailureAction::Error,
                on_empty: StreamRequestEmptyAction::Publish,
            },
            limits,
        )
        .unwrap();
        let admission = StreamRequestAdmission::new(1, 64 * 1024).unwrap();
        let _held =
            (action == crate::CapacityAction::Continue).then(|| admission.try_acquire().unwrap());
        let relay = StreamRequestRelay::new(
            framing(StreamFramingProfile::Grpc, StreamMessageEncoding::Identity),
            limits,
            binding,
            Arc::new(Hook::new([])),
            ForwardingCancellation::new(),
            admission,
            StreamRequestSequence::after_head(0).unwrap(),
        );
        let mut source = PendingSource;
        let mut sink = Sink::default();
        let task = tokio::spawn(async move { relay.run(&mut source, &mut sink, None).await });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(6)).await;
        let error = task.await.unwrap().unwrap_err();
        assert_eq!(
            error.kind(),
            StreamRequestRelayErrorKind::HeadHoldDeadlineExceeded
        );
        assert!(!error.head_published());
    }
}

#[tokio::test]
async fn rejects_flags_lengths_and_compression_bombs_under_bounds() {
    let cases = [
        (
            vec![0x80, 0, 0, 0, 0],
            StreamRequestRelayErrorKind::InvalidEnvelopeFlags,
        ),
        (
            vec![0, 0, 0, 8, 0],
            StreamRequestRelayErrorKind::EncodedMessageTooLarge,
        ),
    ];
    for (wire, expected) in cases {
        let limits = StreamRequestLimits::new(4096, 1024, 2048).unwrap();
        let binding = StreamRequestBinding::new(
            StreamRequestBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: None,
                head_hold_budget: Duration::from_secs(1),
                decision_budget: Duration::from_secs(1),
                on_failure: StreamRequestFailureAction::Error,
                on_empty: StreamRequestEmptyAction::Publish,
            },
            limits,
        )
        .unwrap();
        let relay = StreamRequestRelay::new(
            framing(StreamFramingProfile::Grpc, StreamMessageEncoding::Identity),
            limits,
            binding,
            Arc::new(Hook::new([])),
            ForwardingCancellation::new(),
            StreamRequestAdmission::new(1, 64 * 1024).unwrap(),
            StreamRequestSequence::after_head(0).unwrap(),
        );
        let mut source = Source::new([wire]);
        let mut sink = Sink::default();
        assert_eq!(
            relay
                .run(&mut source, &mut sink, None)
                .await
                .unwrap_err()
                .kind(),
            expected
        );
    }

    let decoded = vec![b'x'; 4096];
    let compressed = gzip(&decoded);
    let limits = StreamRequestLimits::new(4096, 1024, 2048).unwrap();
    let binding = StreamRequestBinding::new(
        StreamRequestBindingInput {
            on_capacity: crate::CapacityAction::Error,
            max_replacement_bytes: None,
            head_hold_budget: Duration::from_secs(1),
            decision_budget: Duration::from_secs(1),
            on_failure: StreamRequestFailureAction::Error,
            on_empty: StreamRequestEmptyAction::Publish,
        },
        limits,
    )
    .unwrap();
    let relay = StreamRequestRelay::new(
        framing(StreamFramingProfile::Grpc, StreamMessageEncoding::Gzip),
        limits,
        binding,
        Arc::new(Hook::new([])),
        ForwardingCancellation::new(),
        StreamRequestAdmission::new(1, 64 * 1024).unwrap(),
        StreamRequestSequence::after_head(0).unwrap(),
    );
    let mut source = Source::new([envelope(COMPRESSED_FLAG, &compressed)]);
    let mut sink = Sink::default();
    assert_eq!(
        relay
            .run(&mut source, &mut sink, None)
            .await
            .unwrap_err()
            .kind(),
        StreamRequestRelayErrorKind::DecodedMessageTooLarge
    );
}

#[tokio::test]
async fn invalid_replacement_can_fail_open_to_exact_source_envelope() {
    let wire = envelope(0, b"source");
    let hook = Arc::new(Hook::new([HookAction::Replace(b"candidate".to_vec())]));
    let limits = StreamRequestLimits::new(1024, 1024, 2048).unwrap();
    let binding = StreamRequestBinding::new(
        StreamRequestBindingInput {
            on_capacity: crate::CapacityAction::Continue,
            max_replacement_bytes: None,
            head_hold_budget: Duration::from_secs(1),
            decision_budget: Duration::from_secs(1),
            on_failure: StreamRequestFailureAction::Continue,
            on_empty: StreamRequestEmptyAction::Publish,
        },
        limits,
    )
    .unwrap();
    let relay = StreamRequestRelay::new(
        framing(
            StreamFramingProfile::Connect,
            StreamMessageEncoding::Identity,
        ),
        limits,
        binding,
        hook,
        ForwardingCancellation::new(),
        StreamRequestAdmission::new(1, 64 * 1024).unwrap(),
        StreamRequestSequence::after_head(0).unwrap(),
    );
    let mut source = Source::new([wire.clone()]);
    let mut sink = Sink::default();
    relay.run(&mut source, &mut sink, None).await.unwrap();
    assert_eq!(sink.envelopes, [wire]);
}

#[tokio::test]
async fn half_close_failure_keeps_source_complete_but_fails_delivery() {
    let hook = Arc::new(Hook::new([HookAction::Retain]));
    let mut source = Source::new([envelope(0, b"one")]);
    let mut sink = Sink {
        fail_half_close: true,
        ..Sink::default()
    };
    let mut observer = Observer::default();
    let error = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await
    .unwrap_err();
    assert_eq!(error.kind(), StreamRequestRelayErrorKind::SinkFailed);
    assert_eq!(
        observer.source[0].outcome(),
        crate::ForwardingSourceOutcome::Complete
    );
    assert_eq!(
        observer.delivery[0].outcome(),
        StreamRequestDeliveryOutcome::Failed
    );
    assert_eq!(sink.aborts, [StreamRequestRelayErrorKind::SinkFailed]);
}

#[tokio::test]
async fn empty_stream_binding_can_deny_before_head_publication() {
    let limits = StreamRequestLimits::new(1024, 1024, 2048).unwrap();
    let binding = StreamRequestBinding::new(
        StreamRequestBindingInput {
            on_capacity: crate::CapacityAction::Error,
            max_replacement_bytes: None,
            head_hold_budget: Duration::from_secs(1),
            decision_budget: Duration::from_secs(1),
            on_failure: StreamRequestFailureAction::Error,
            on_empty: StreamRequestEmptyAction::Deny,
        },
        limits,
    )
    .unwrap();
    let relay = StreamRequestRelay::new(
        framing(
            StreamFramingProfile::Connect,
            StreamMessageEncoding::Identity,
        ),
        limits,
        binding,
        Arc::new(Hook::new([])),
        ForwardingCancellation::new(),
        StreamRequestAdmission::new(1, 64 * 1024).unwrap(),
        StreamRequestSequence::after_head(0).unwrap(),
    );
    let mut source = Source::new([]);
    let mut sink = Sink::default();
    let error = relay.run(&mut source, &mut sink, None).await.unwrap_err();
    assert_eq!(error.kind(), StreamRequestRelayErrorKind::Denied);
    assert!(!error.head_published());
    assert_eq!(sink.head, 0);
    assert_eq!(sink.half_closes, 0);
}

#[tokio::test]
async fn effective_view_reports_replacement_and_publication() {
    let hook = Arc::new(Hook::new([HookAction::Replace(b"selected".to_vec())]));
    let mut source = Source::new([envelope(0, b"source")]);
    let mut sink = Sink::default();
    let mut observer = Observer {
        effective_mode: Some(StreamRequestEffectiveMode::Content),
        ..Observer::default()
    };
    let mode_calls = Arc::clone(&observer.effective_mode_calls);
    relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await
    .unwrap();
    assert_eq!(observer.effective, [(1, Some(b"selected".to_vec()))]);
    assert_eq!(observer.views.len(), 1);
    assert_eq!(
        observer.views[0].outcome(),
        StreamRequestViewOutcome::Published
    );
    assert_eq!(observer.views[0].final_revision(), 1);
    assert_eq!(mode_calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn effective_view_reports_delivery_failure_after_publication_started() {
    let hook = Arc::new(Hook::new([HookAction::Retain]));
    let mut source = Source::new([envelope(0, b"source")]);
    let mut sink = Sink {
        envelope_behavior: SinkBehavior::PublishThenFail,
        ..Sink::default()
    };
    let mut observer = Observer {
        effective_mode: Some(StreamRequestEffectiveMode::Content),
        ..Observer::default()
    };
    let error = relay(
        hook,
        StreamFramingProfile::Connect,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await
    .unwrap_err();
    assert_eq!(error.kind(), StreamRequestRelayErrorKind::SinkFailed);
    assert_eq!(observer.views.len(), 1);
    assert_eq!(
        observer.views[0].outcome(),
        StreamRequestViewOutcome::DeliveryFailed
    );
}

#[tokio::test]
async fn metadata_only_effective_view_and_denial_complete_without_content() {
    let hook = Arc::new(Hook::new([HookAction::Deny]));
    let mut source = Source::new([envelope(0, b"secret")]);
    let mut sink = Sink::default();
    let mut observer = Observer {
        effective_mode: Some(StreamRequestEffectiveMode::MetadataOnly),
        ..Observer::default()
    };
    let error = relay(
        hook,
        StreamFramingProfile::Connect,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await
    .unwrap_err();
    assert_eq!(error.kind(), StreamRequestRelayErrorKind::Denied);
    assert_eq!(observer.effective, [] as [(u64, Option<Vec<u8>>); 0]);
    assert_eq!(
        observer.views[0].outcome(),
        StreamRequestViewOutcome::NotPublished
    );
}

#[tokio::test]
async fn coding_mismatch_malformed_gzip_and_clear_flag_are_distinct() {
    let cases = [
        (
            StreamMessageEncoding::Identity,
            envelope(COMPRESSED_FLAG, b"not-gzip"),
            Some(StreamRequestRelayErrorKind::MessageCodingMismatch),
        ),
        (
            StreamMessageEncoding::Gzip,
            envelope(COMPRESSED_FLAG, b"not-gzip"),
            Some(StreamRequestRelayErrorKind::MalformedCompressedMessage),
        ),
        (StreamMessageEncoding::Gzip, envelope(0, b"plain"), None),
    ];
    for (encoding, wire, expected) in cases {
        let mut source = Source::new([wire]);
        let mut sink = Sink::default();
        let result = relay(
            Arc::new(Hook::new([HookAction::Retain])),
            StreamFramingProfile::Grpc,
            encoding,
            StreamRequestFailureAction::Error,
            ForwardingCancellation::new(),
        )
        .run(&mut source, &mut sink, None)
        .await;
        assert_eq!(result.err().map(StreamRequestRelayError::kind), expected);
    }
}

#[tokio::test]
async fn incomplete_envelope_is_transport_failure_and_sink_failures_are_post_fence() {
    let mut source = Source::new([vec![0, 0, 0]]);
    let mut sink = Sink::default();
    let mut observer = Observer::default();
    let _ = relay(
        Arc::new(Hook::new([])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await;
    assert_eq!(
        observer.source[0].outcome(),
        crate::ForwardingSourceOutcome::TransportFailure
    );

    for (head_behavior, envelope_behavior) in [
        (SinkBehavior::Fail, SinkBehavior::Succeed),
        (SinkBehavior::Succeed, SinkBehavior::Fail),
    ] {
        let mut source = Source::new([envelope(0, b"unit")]);
        let mut sink = Sink {
            head_behavior,
            envelope_behavior,
            ..Sink::default()
        };
        let error = relay(
            Arc::new(Hook::new([HookAction::Retain])),
            StreamFramingProfile::Grpc,
            StreamMessageEncoding::Identity,
            StreamRequestFailureAction::Error,
            ForwardingCancellation::new(),
        )
        .run(&mut source, &mut sink, None)
        .await
        .unwrap_err();
        assert_eq!(error.kind(), StreamRequestRelayErrorKind::SinkFailed);
        assert!(error.head_published());
    }
}

#[tokio::test]
async fn sink_cannot_report_success_without_crossing_publication() {
    let mut source = Source::new([envelope(0, b"unit")]);
    let mut sink = Sink {
        envelope_behavior: SinkBehavior::SucceedWithoutPublication,
        ..Sink::default()
    };
    let error = relay(
        Arc::new(Hook::new([HookAction::Retain])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap_err();

    assert_eq!(
        error.kind(),
        StreamRequestRelayErrorKind::PublicationContractViolation
    );
    assert!(error.head_published());
}

#[test]
fn rejects_unbounded_deadlines_and_accepts_large_shared_pools() {
    let limits = StreamRequestLimits::new(100, 200, 300).unwrap();
    let input = StreamRequestBindingInput {
        on_capacity: crate::CapacityAction::Error,
        max_replacement_bytes: None,
        head_hold_budget: MAX_PROCESSING_BUDGET + Duration::from_secs(1),
        decision_budget: Duration::from_secs(1),
        on_failure: StreamRequestFailureAction::Error,
        on_empty: StreamRequestEmptyAction::Publish,
    };
    assert!(matches!(
        StreamRequestBinding::new(input, limits),
        Err(StreamRequestBindingError::HeadHoldBudgetTooLarge)
    ));
    #[cfg(target_pointer_width = "64")]
    assert!(StreamRequestAdmission::new(1, u32::MAX as usize + 1).is_ok());
    let attempt_sequence = StreamRequestSequence::after_head(4).unwrap();
    let relay_sequence = attempt_sequence.clone();
    assert_eq!(relay_sequence.next().unwrap(), 5);
    assert_eq!(attempt_sequence.next().unwrap(), 6);
}

#[tokio::test]
async fn language_neutral_request_relay_fixture_vectors() {
    let fixture = include_str!("../../../../fixtures/stream-request-relay/vectors.txt");
    for line in fixture
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let fields = line.split('|').collect::<Vec<_>>();
        assert_eq!(fields.len(), 4);
        let profile = if fields[0] == "connect" {
            StreamFramingProfile::Connect
        } else {
            StreamFramingProfile::Grpc
        };
        let encoding = if fields[1] == "gzip" {
            StreamMessageEncoding::Gzip
        } else {
            StreamMessageEncoding::Identity
        };
        let wire = decode_hex(fields[2]);
        let mut source = Source::new([wire]);
        let mut sink = Sink::default();
        let result = relay(
            Arc::new(Hook::new([HookAction::Retain])),
            profile,
            encoding,
            StreamRequestFailureAction::Error,
            ForwardingCancellation::new(),
        )
        .run(&mut source, &mut sink, None)
        .await;
        match fields[3] {
            "invalid_envelope_flags" => assert_eq!(
                result.unwrap_err().kind(),
                StreamRequestRelayErrorKind::InvalidEnvelopeFlags
            ),
            "message_coding_mismatch" => assert_eq!(
                result.unwrap_err().kind(),
                StreamRequestRelayErrorKind::MessageCodingMismatch
            ),
            "malformed_compressed_message" => assert_eq!(
                result.unwrap_err().kind(),
                StreamRequestRelayErrorKind::MalformedCompressedMessage
            ),
            payload => {
                result.unwrap();
                assert_eq!(&sink.envelopes[0][ENVELOPE_BYTES..], decode_hex(payload));
            }
        }
    }
}

fn decode_hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(text, 16).unwrap()
        })
        .collect()
}

#[tokio::test]
async fn source_failure_is_transport_failure_before_publication() {
    let mut source = Source {
        chunks: VecDeque::from([Err(RuntimeError::ServiceFailure)]),
        polls: Arc::new(Mutex::new(0)),
    };
    let mut sink = Sink::default();
    let mut observer = Observer::default();
    let error = relay(
        Arc::new(Hook::new([])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await
    .unwrap_err();
    assert_eq!(error.kind(), StreamRequestRelayErrorKind::SourceFailed);
    assert!(!error.head_published());
    assert_eq!(
        observer.source[0].outcome(),
        crate::ForwardingSourceOutcome::TransportFailure
    );
}

#[tokio::test(start_paused = true)]
async fn head_publication_is_not_misreported_as_a_head_hold_timeout() {
    let cancellation = ForwardingCancellation::new();
    let mut source = Source::new([envelope(0, b"unit")]);
    let mut sink = Sink {
        head_behavior: SinkBehavior::Pending,
        ..Sink::default()
    };
    let task_cancellation = cancellation.clone();
    let task = tokio::spawn(async move {
        relay(
            Arc::new(Hook::new([HookAction::Retain])),
            StreamFramingProfile::Connect,
            StreamMessageEncoding::Identity,
            StreamRequestFailureAction::Error,
            task_cancellation,
        )
        .run(&mut source, &mut sink, None)
        .await
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(31)).await;
    assert!(!task.is_finished());
    cancellation.cancel();
    let error = task.await.unwrap().unwrap_err();
    assert_eq!(error.kind(), StreamRequestRelayErrorKind::Cancelled);
    assert!(error.head_published());
}

#[tokio::test]
async fn hook_failure_actions_continue_or_deny_before_publication() {
    for (action, expected_error) in [
        (StreamRequestFailureAction::Continue, None),
        (
            StreamRequestFailureAction::Deny,
            Some(StreamRequestRelayErrorKind::Denied),
        ),
    ] {
        let wire = envelope(0, b"unit");
        let mut source = Source::new([wire.clone()]);
        let mut sink = Sink::default();
        let result = relay(
            Arc::new(Hook::new([HookAction::Error])),
            StreamFramingProfile::Grpc,
            StreamMessageEncoding::Identity,
            action,
            ForwardingCancellation::new(),
        )
        .run(&mut source, &mut sink, None)
        .await;
        assert_eq!(
            result.err().map(StreamRequestRelayError::kind),
            expected_error
        );
        if action == StreamRequestFailureAction::Continue {
            assert_eq!(sink.envelopes, [wire]);
        } else {
            assert_eq!(sink.head, 0);
        }
    }
}

#[tokio::test]
async fn credential_hook_failure_is_local_and_never_fails_open() {
    let wire = envelope(0, b"unit");
    let mut source = Source::new([wire]);
    let mut sink = Sink::default();
    let error = relay(
        Arc::new(Hook::new([HookAction::CredentialError])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Continue,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap_err();
    assert_eq!(
        error.kind(),
        StreamRequestRelayErrorKind::HeadCredentialFailed
    );
    assert!(!error.head_published());
    assert_eq!(sink.head, 0);
    assert_eq!(sink.envelopes, [] as [Vec<u8>; 0]);
}

#[tokio::test(start_paused = true)]
async fn decision_timeout_can_apply_continue_failure_action() {
    let limits = StreamRequestLimits::new(1024, 1024, 2048).unwrap();
    let binding = StreamRequestBinding::new(
        StreamRequestBindingInput {
            on_capacity: crate::CapacityAction::Continue,
            max_replacement_bytes: None,
            head_hold_budget: Duration::from_secs(30),
            decision_budget: Duration::from_secs(5),
            on_failure: StreamRequestFailureAction::Continue,
            on_empty: StreamRequestEmptyAction::Publish,
        },
        limits,
    )
    .unwrap();
    let hook = Arc::new(Hook::new([HookAction::Wait(Arc::new(
        tokio::sync::Notify::new(),
    ))]));
    let relay = StreamRequestRelay::new(
        framing(StreamFramingProfile::Grpc, StreamMessageEncoding::Identity),
        limits,
        binding,
        hook.clone(),
        ForwardingCancellation::new(),
        StreamRequestAdmission::new(1, 64 * 1024).unwrap(),
        StreamRequestSequence::after_head(0).unwrap(),
    );
    let mut source = Source::new([envelope(0, b"unit")]);
    let mut sink = Sink::default();
    let task = tokio::spawn(async move {
        let result = relay.run(&mut source, &mut sink, None).await;
        (result, sink)
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(6)).await;
    let (result, sink) = task.await.unwrap();
    result.unwrap();
    assert_eq!(sink.envelopes, [envelope(0, b"unit")]);
    assert_eq!(*hook.fallback_calls.lock().unwrap(), 1);
    assert_eq!(*hook.timeouts.lock().unwrap(), 1);
}

#[tokio::test]
async fn retained_gzip_effective_content_is_decoded_and_preserves_wire_fact() {
    let compressed = gzip(b"decoded");
    let mut source = Source::new([envelope(COMPRESSED_FLAG, &compressed)]);
    let mut sink = Sink::default();
    let mut observer = Observer {
        effective_mode: Some(StreamRequestEffectiveMode::Content),
        ..Observer::default()
    };
    relay(
        Arc::new(Hook::new([HookAction::Retain])),
        StreamFramingProfile::Connect,
        StreamMessageEncoding::Gzip,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await
    .unwrap();
    assert_eq!(observer.effective, [(1, Some(b"decoded".to_vec()))]);
    assert_eq!(observer.effective_compressed, [true]);
}

#[tokio::test]
async fn dropped_effective_observation_taints_view_completion() {
    let mut source = Source::new([envelope(0, b"unit")]);
    let mut sink = Sink::default();
    let mut observer = Observer {
        effective_mode: Some(StreamRequestEffectiveMode::MetadataOnly),
        drop_effective: true,
        ..Observer::default()
    };
    relay(
        Arc::new(Hook::new([HookAction::Retain])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await
    .unwrap();
    assert_eq!(observer.effective, [(1, None)]);
    assert_eq!(observer.views[0].integrity(), ObservationIntegrity::Gap);
    assert_eq!(observer.views[0].last_sequence(), Some(0));
}

#[test]
fn limits_reject_unaddressable_buffers_but_large_binding_has_no_projection_gate() {
    assert!(StreamRequestLimits::new(usize::MAX, 1, 1).is_err());
    #[cfg(target_pointer_width = "64")]
    {
        let limits = StreamRequestLimits::new(u32::MAX as usize, 1, 1).unwrap();
        assert!(
            StreamRequestBinding::new(
                StreamRequestBindingInput {
                    on_capacity: crate::CapacityAction::Error,
                    max_replacement_bytes: None,
                    head_hold_budget: Duration::from_secs(1),
                    decision_budget: Duration::from_secs(1),
                    on_failure: StreamRequestFailureAction::Error,
                    on_empty: StreamRequestEmptyAction::Publish,
                },
                limits
            )
            .is_ok()
        );
    }
}

#[test]
fn blocking_decode_drop_guard_cancels_only_its_worker() {
    let worker = ForwardingCancellation::new();
    let exchange = ForwardingCancellation::new();
    drop(BlockingDecodeGuard(worker.clone()));
    assert!(worker.is_cancelled());
    assert!(!exchange.is_cancelled());
}

#[tokio::test]
async fn exhausted_terminal_sequence_marks_gap_and_still_half_closes_post_fence() {
    let limits = StreamRequestLimits::new(1024, 1024, 2048).unwrap();
    let binding = StreamRequestBinding::new(
        StreamRequestBindingInput {
            on_capacity: crate::CapacityAction::Error,
            max_replacement_bytes: None,
            head_hold_budget: Duration::from_secs(1),
            decision_budget: Duration::from_secs(1),
            on_failure: StreamRequestFailureAction::Error,
            on_empty: StreamRequestEmptyAction::Publish,
        },
        limits,
    )
    .unwrap();
    let sequence = StreamRequestSequence::after_head(u64::MAX - 3).unwrap();
    let mut source = ExhaustingSequenceSource {
        wire: Some(envelope(0, b"unit")),
        sequence: sequence.clone(),
    };
    let mut sink = Sink::default();
    let mut observer = Observer::default();
    StreamRequestRelay::new(
        framing(StreamFramingProfile::Grpc, StreamMessageEncoding::Identity),
        limits,
        binding,
        Arc::new(Hook::new([HookAction::Retain])),
        ForwardingCancellation::new(),
        StreamRequestAdmission::new(1, 64 * 1024).unwrap(),
        sequence,
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await
    .unwrap();

    assert_eq!(sink.head, 1);
    assert_eq!(sink.half_closes, 1);
    assert_eq!(
        sink.aborts,
        [] as [crate::stream_request_relay::StreamRequestRelayErrorKind; 0]
    );
    assert_eq!(observer.source[0].sequence(), u64::MAX);
    assert_eq!(observer.source[0].integrity(), ObservationIntegrity::Gap);
    assert_eq!(
        observer.delivery[0].outcome(),
        StreamRequestDeliveryOutcome::Delivered
    );
}

#[tokio::test]
async fn small_request_uses_actual_storage_and_releases_it_on_success_or_failure() {
    for (budget_bytes, chunks, succeeds) in [
        (1, vec![], true),
        (64, vec![envelope(0, b"hello")], true),
        (1, vec![envelope(0, b"hello")], false),
    ] {
        let mut relay = relay(
            Arc::new(Hook::new([])),
            StreamFramingProfile::Connect,
            StreamMessageEncoding::Identity,
            StreamRequestFailureAction::Error,
            ForwardingCancellation::new(),
        );
        let budget = PayloadBudget::new(budget_bytes).unwrap();
        let admission = StreamRequestAdmission::from_budget(1, budget.clone()).unwrap();
        relay.admission = admission.clone();
        let mut source = Source::new(chunks.clone());
        let mut sink = Sink::default();
        let result = relay.run(&mut source, &mut sink, None).await;
        assert_eq!(result.is_ok(), succeeds);
        if succeeds {
            assert_eq!(sink.envelopes, chunks);
        } else {
            assert_eq!(
                result.unwrap_err().kind(),
                StreamRequestRelayErrorKind::AtCapacity
            );
            assert_eq!(sink.head, 0);
        }
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(admission.available_permits(), (1, budget_bytes));
    }
}

#[tokio::test]
async fn concurrent_requests_share_storage_without_disrupting_the_existing_request() {
    use std::future::Future;
    let budget = PayloadBudget::new(20).unwrap();
    let admission = StreamRequestAdmission::from_budget(2, budget.clone()).unwrap();
    let release = Arc::new(tokio::sync::Notify::new());
    let mut first = relay(
        Arc::new(Hook::new([HookAction::Wait(release.clone())])),
        StreamFramingProfile::Connect,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    );
    first.admission = admission.clone();
    let mut first_source = Source::new([envelope(0, b"hello")]);
    let mut first_sink = Sink::default();
    let mut running = Box::pin(first.run(&mut first_source, &mut first_sink, None));
    std::future::poll_fn(|cx| {
        assert!(running.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    assert_eq!(budget.used_bytes(), 10);

    let mut second = relay(
        Arc::new(Hook::new([])),
        StreamFramingProfile::Connect,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    );
    second.admission = admission.clone();
    let mut second_source = Source::new([envelope(0, b"world")]);
    let mut second_sink = Sink::default();
    let error = second
        .run(&mut second_source, &mut second_sink, None)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), StreamRequestRelayErrorKind::AtCapacity);
    assert_eq!(second_sink.head, 0);
    assert_eq!(budget.used_bytes(), 10);
    release.notify_one();
    running.await.unwrap();
    assert_eq!(first_sink.envelopes, [envelope(0, b"hello")]);
    assert_eq!(budget.used_bytes(), 0);
    assert_eq!(admission.available_permits(), (2, 20));
}

#[tokio::test]
async fn capacity_continue_replays_partial_prefix_and_retries_next_unit() {
    // First envelope growth exceeds 20 bytes. Its retained prefix and failed
    // source chunk must be forwarded once; the next small unit is screened.
    let hook = Arc::new(Hook::new([HookAction::Replace(b"new".to_vec())]));
    let mut relay = relay(
        hook.clone(),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Deny,
        ForwardingCancellation::new(),
    );
    relay.binding.on_capacity = crate::CapacityAction::Continue;
    relay.binding.on_empty = StreamRequestEmptyAction::Deny;
    relay.admission = StreamRequestAdmission::new(1, 20).unwrap();
    let admission = relay.admission.clone();
    let first = envelope(0, b"longer than the pool");
    let mut source = Source::new([first[..5].to_vec(), first[5..].to_vec(), envelope(0, b"ok")]);
    let mut sink = Sink::default();
    let mut observer = Observer {
        effective_mode: Some(StreamRequestEffectiveMode::Content),
        ..Observer::default()
    };
    relay
        .run(&mut source, &mut sink, Some(&mut observer))
        .await
        .unwrap();
    assert_eq!(sink.envelopes, [first, envelope(0, b"new")]);
    assert_eq!(hook.seen.lock().unwrap().len(), 1);
    assert_eq!(observer.source[0].integrity(), ObservationIntegrity::Gap);
    assert_eq!(observer.views[0].integrity(), ObservationIntegrity::Gap);
    assert_eq!(admission.available_permits(), (1, 20));
}

#[tokio::test]
async fn accepted_replacement_publishes_without_another_message_allocation() {
    let replacement = vec![b'R'; 20_000];
    let outcomes = Arc::new(Mutex::new(Vec::new()));
    let hook = Arc::new(Hook::new([HookAction::ReplaceFenced(
        replacement.clone(),
        outcomes.clone(),
    )]));
    let mut relay = relay(
        hook.clone(),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Deny,
        ForwardingCancellation::new(),
    );
    relay.binding.on_capacity = crate::CapacityAction::Continue;
    relay.binding.max_replacement_bytes = Some(30_000);
    relay.limits = StreamRequestLimits::new(64, 30_000, 30_000).unwrap();
    relay.admission = StreamRequestAdmission::new(1, 20_022).unwrap();
    let admission = relay.admission.clone();
    let mut source = Source::new([envelope(0, b"source")]);
    let mut sink = Sink::default();
    relay.run(&mut source, &mut sink, None).await.unwrap();
    assert_eq!(sink.envelopes, [envelope(0, &replacement)]);
    assert_eq!(sink.largest_portion, DECODE_BUFFER_BYTES);
    assert_eq!(hook.seen.lock().unwrap().len(), 1);
    assert_eq!(
        *outcomes.lock().unwrap(),
        [crate::PublicationFenceOutcome::PublicationStarted]
    );
    assert!(hook.skips.lock().unwrap().is_empty());
    assert_eq!(admission.available_permits(), (1, 20_022));
}

#[tokio::test]
async fn capacity_continue_preserves_framing_and_compression_limits() {
    for (encoding, wire, expected) in [
        (
            StreamMessageEncoding::Identity,
            envelope(2, b"bad"),
            StreamRequestRelayErrorKind::InvalidEnvelopeFlags,
        ),
        (
            StreamMessageEncoding::Identity,
            envelope(1, b"bad"),
            StreamRequestRelayErrorKind::MessageCodingMismatch,
        ),
        (
            StreamMessageEncoding::Identity,
            envelope(0, &[b'x'; 1025]),
            StreamRequestRelayErrorKind::EncodedMessageTooLarge,
        ),
        (
            StreamMessageEncoding::Gzip,
            envelope(1, b"not gzip"),
            StreamRequestRelayErrorKind::MalformedCompressedMessage,
        ),
        (
            StreamMessageEncoding::Gzip,
            envelope(1, &gzip(&vec![b'x'; 2049])),
            StreamRequestRelayErrorKind::DecodedMessageTooLarge,
        ),
    ] {
        let hook = Arc::new(Hook::new([]));
        let mut relay = relay(
            hook.clone(),
            StreamFramingProfile::Grpc,
            encoding,
            StreamRequestFailureAction::Continue,
            ForwardingCancellation::new(),
        );
        relay.binding.on_capacity = crate::CapacityAction::Continue;
        relay.admission = StreamRequestAdmission::new(1, 1).unwrap();
        let mut source = Source::new(wire.chunks(512).map(<[u8]>::to_vec));
        let mut sink = Sink::default();
        let error = relay.run(&mut source, &mut sink, None).await.unwrap_err();
        assert_eq!(error.kind(), expected);
        assert!(hook.seen.lock().unwrap().is_empty());
        assert_eq!(sink.half_closes, 0);
    }
}

struct ReleasingAdmissionSource {
    source: Source,
    held: Option<OwnedSemaphorePermit>,
}
impl StreamRequestSource for ReleasingAdmissionSource {
    fn next_chunk(
        &mut self,
        maximum: usize,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, RuntimeError>> {
        self.held.take();
        self.source.next_chunk(maximum)
    }
}

#[tokio::test]
async fn count_capacity_continue_retries_at_the_next_boundary_without_waiting() {
    let hook = Arc::new(Hook::new([HookAction::Replace(b"screened".to_vec())]));
    let mut relay = relay(
        hook.clone(),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Deny,
        ForwardingCancellation::new(),
    );
    relay.binding.on_capacity = crate::CapacityAction::Continue;
    relay.admission = StreamRequestAdmission::new(1, 64 * 1024).unwrap();
    let admission = relay.admission.clone();
    let held = admission.try_acquire().unwrap();
    let first = envelope(0, b"first");
    let mut source = ReleasingAdmissionSource {
        source: Source::new([first.clone(), envelope(0, b"second")]),
        held: Some(held),
    };
    let mut sink = Sink::default();
    relay.run(&mut source, &mut sink, None).await.unwrap();
    assert_eq!(sink.envelopes, [first, envelope(0, b"screened")]);
    assert_eq!(hook.seen.lock().unwrap().len(), 1);
    assert_eq!(*hook.fallback_calls.lock().unwrap(), 1);
    assert_eq!(admission.available_permits().0, 1);
}

#[tokio::test]
async fn decoded_capacity_continue_validates_gzip_and_then_preserves_exact_wire() {
    let hook = Arc::new(Hook::new([]));
    let mut relay = relay(
        hook.clone(),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Gzip,
        StreamRequestFailureAction::Deny,
        ForwardingCancellation::new(),
    );
    relay.binding.on_capacity = crate::CapacityAction::Continue;
    let wire = envelope(1, &gzip(&vec![b'x'; 1500]));
    // Enough for both encoded representations, not the decoded body.
    relay.admission = StreamRequestAdmission::new(1, wire.len() * 2).unwrap();
    let mut source = Source::new([wire.clone()]);
    let mut sink = Sink::default();
    relay.run(&mut source, &mut sink, None).await.unwrap();
    assert_eq!(sink.envelopes, [wire]);
    assert!(hook.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn capacity_continue_does_not_override_a_completed_deny() {
    let hook = Arc::new(Hook::new([HookAction::Deny]));
    let mut relay = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Continue,
        ForwardingCancellation::new(),
    );
    relay.binding.on_capacity = crate::CapacityAction::Continue;
    let mut source = Source::new([envelope(0, b"denied")]);
    let mut sink = Sink::default();
    let error = relay.run(&mut source, &mut sink, None).await.unwrap_err();
    assert_eq!(error.kind(), StreamRequestRelayErrorKind::Denied);
    assert_eq!(sink.head, 0);
    assert_eq!(sink.envelopes, [] as [Vec<u8>; 0]);
}

#[tokio::test]
async fn cancelled_capacity_bypass_releases_held_prefix_and_aborts_only_published_stream() {
    use std::future::Future;
    let cancellation = ForwardingCancellation::new();
    let mut relay = relay(
        Arc::new(Hook::new([])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Continue,
        cancellation.clone(),
    );
    relay.binding.on_capacity = crate::CapacityAction::Continue;
    relay.admission = StreamRequestAdmission::new(1, 1).unwrap();
    let admission = relay.admission.clone();
    let mut source = Source::new([envelope(0, b"cancel")]);
    let mut sink = Sink {
        envelope_behavior: SinkBehavior::Pending,
        ..Sink::default()
    };
    let mut running = Box::pin(relay.run(&mut source, &mut sink, None));
    std::future::poll_fn(|cx| {
        assert!(running.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    cancellation.cancel();
    assert_eq!(
        running.await.unwrap_err().kind(),
        StreamRequestRelayErrorKind::Cancelled
    );
    assert_eq!(sink.aborts, [StreamRequestRelayErrorKind::Cancelled]);
    assert_eq!(admission.available_permits(), (1, 1));
}

#[tokio::test]
async fn native_screening_capacity_uses_direction_action_not_hook_failure_action() {
    for (action, cause, expected) in [
        (
            crate::CapacityAction::Continue,
            crate::BodyStorageChargeError::GlobalCapacityExceeded,
            None,
        ),
        (
            crate::CapacityAction::Error,
            crate::BodyStorageChargeError::GlobalCapacityExceeded,
            Some(StreamRequestRelayErrorKind::AtCapacity),
        ),
        (
            crate::CapacityAction::Error,
            crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded,
            Some(StreamRequestRelayErrorKind::QuotaSubjectAtCapacity),
        ),
        (
            crate::CapacityAction::Continue,
            crate::BodyStorageChargeError::Unavailable,
            Some(StreamRequestRelayErrorKind::StorageUnavailable),
        ),
    ] {
        let hook = Arc::new(Hook::new([HookAction::NativeCapacity(cause)]));
        let mut relay = relay(
            hook.clone(),
            StreamFramingProfile::Grpc,
            StreamMessageEncoding::Identity,
            StreamRequestFailureAction::Deny,
            ForwardingCancellation::new(),
        );
        relay.binding.on_capacity = action;
        let wire = envelope(0, b"native");
        let mut source = Source::new([wire.clone()]);
        let mut sink = Sink::default();
        let mut observer = Observer {
            effective_mode: Some(StreamRequestEffectiveMode::Content),
            ..Observer::default()
        };
        let result = relay.run(&mut source, &mut sink, Some(&mut observer)).await;
        if let Some(expected) = expected {
            assert_eq!(result.unwrap_err().kind(), expected);
            assert_eq!(sink.head, 0);
        } else {
            result.unwrap();
            assert_eq!(sink.envelopes, [wire]);
            assert_eq!(hook.skips.lock().unwrap().len(), 1);
            assert_eq!(hook.skips.lock().unwrap()[0].3, cause);
            assert_eq!(observer.views[0].integrity(), ObservationIntegrity::Gap);
            assert_eq!(
                observer.views[0].outcome(),
                StreamRequestViewOutcome::Published
            );
            assert_eq!(
                observer.source[0].outcome(),
                crate::ForwardingSourceOutcome::Complete
            );
        }
    }
}

#[tokio::test]
async fn capacity_bypass_truncation_marks_only_the_published_partial_unit_failed() {
    for prefix_length in [3, 7] {
        let mut relay = relay(
            Arc::new(Hook::new([])),
            StreamFramingProfile::Grpc,
            StreamMessageEncoding::Identity,
            StreamRequestFailureAction::Continue,
            ForwardingCancellation::new(),
        );
        relay.binding.on_capacity = crate::CapacityAction::Continue;
        relay.admission = StreamRequestAdmission::new(1, 1).unwrap();
        let admission = relay.admission.clone();
        let mut source = Source::new([envelope(0, b"incomplete")[..prefix_length].to_vec()]);
        let mut sink = Sink::default();
        let mut observer = Observer {
            effective_mode: Some(StreamRequestEffectiveMode::MetadataOnly),
            ..Observer::default()
        };
        let error = relay
            .run(&mut source, &mut sink, Some(&mut observer))
            .await
            .unwrap_err();
        assert_eq!(
            error.kind(),
            StreamRequestRelayErrorKind::IncompleteEnvelope
        );
        if prefix_length < ENVELOPE_BYTES {
            assert_eq!(sink.head, 0);
            assert_eq!(
                observer.views,
                [] as [crate::stream_request_relay::StreamRequestViewCompletion; 0]
            );
        } else {
            assert_eq!(sink.head, 1);
            assert_eq!(
                observer.views[0].outcome(),
                StreamRequestViewOutcome::DeliveryFailed
            );
            assert_eq!(observer.views[0].integrity(), ObservationIntegrity::Gap);
        }
        assert_eq!(
            observer.source[0].outcome(),
            crate::ForwardingSourceOutcome::TransportFailure
        );
        assert_eq!(admission.available_permits(), (1, 1));
    }
}

#[tokio::test]
async fn count_capacity_empty_stream_observes_eof_once() {
    let mut relay = relay(
        Arc::new(Hook::new([])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    );
    relay.binding.on_capacity = crate::CapacityAction::Continue;
    relay.admission = StreamRequestAdmission::new(1, 1).unwrap();
    let _held = relay.admission.try_acquire().unwrap();
    let mut source = Source::new([]);
    let polls = source.polls.clone();
    let mut sink = Sink::default();
    relay.run(&mut source, &mut sink, None).await.unwrap();
    assert_eq!(*polls.lock().unwrap(), 1);
    assert_eq!(sink.half_closes, 1);
}

#[tokio::test]
async fn bounded_bypass_preserves_next_envelope_already_in_retained_buffer() {
    let hook = Arc::new(Hook::new([]));
    let mut relay = relay(
        hook.clone(),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    );
    relay.binding.on_capacity = crate::CapacityAction::Continue;
    relay.limits = StreamRequestLimits::new(128, 200_000, 200_000).unwrap();
    let budget = PayloadBudget::new(200_000).unwrap();
    let mut state =
        RelayState::new(relay.limits, relay.sequence.clone(), None, budget.clone()).unwrap();
    let first = envelope(0, &vec![b'X'; 100_000]);
    let second = envelope(0, b"next");
    let wire = [first.clone(), second.clone()].concat();
    state.append(&wire).unwrap();
    let _held =
        StorageCharge::new(budget.clone(), budget.maximum_bytes() - budget.used_bytes()).unwrap();
    let mut source = Source::new([]);
    let mut sink = Sink::default();
    let mut observer = OptionalObservation(None);
    let deadline = Instant::now() + Duration::from_secs(30);
    assert!(
        relay
            .bypass_one(&mut source, &mut sink, &mut observer, &mut state, deadline)
            .await
            .unwrap()
    );
    assert_eq!(&*state.buffer, second.as_slice());
    assert_eq!(budget.used_bytes(), 200_000);
    assert!(
        relay
            .bypass_one(&mut source, &mut sink, &mut observer, &mut state, deadline)
            .await
            .unwrap()
    );
    assert_eq!(sink.envelopes, [first, second]);
    assert_eq!(*source.polls.lock().unwrap(), 0);
    assert!(hook.seen.lock().unwrap().is_empty());
    assert!(state.buffer.is_empty());
}

#[tokio::test]
async fn publication_capacity_preserves_original_and_record_order() {
    for (cause, expected) in [
        (
            crate::BodyStorageChargeError::RequestCapacityExceeded,
            StreamRequestRelayErrorKind::RequestAtCapacity,
        ),
        (
            crate::BodyStorageChargeError::GlobalCapacityExceeded,
            StreamRequestRelayErrorKind::AtCapacity,
        ),
        (
            crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded,
            StreamRequestRelayErrorKind::QuotaSubjectAtCapacity,
        ),
        (
            crate::BodyStorageChargeError::Unavailable,
            StreamRequestRelayErrorKind::StorageUnavailable,
        ),
    ] {
        for action in [
            StreamRequestFailureAction::Continue,
            StreamRequestFailureAction::Deny,
            StreamRequestFailureAction::Error,
        ] {
            let hook = Arc::new(Hook::new([HookAction::PublicationCapacity(cause)]));
            let mut relay = relay(
                hook.clone(),
                StreamFramingProfile::Grpc,
                StreamMessageEncoding::Identity,
                action,
                ForwardingCancellation::new(),
            );
            relay.binding.on_capacity = crate::CapacityAction::Continue;
            let first = envelope(0, b"original");
            let second = envelope(0, b"successor");
            let mut source = Source::new([first.clone(), second.clone()]);
            let mut sink = Sink::default();
            let result = relay.run(&mut source, &mut sink, None).await;
            match action {
                StreamRequestFailureAction::Continue => {
                    result.unwrap();
                    assert_eq!(sink.head, 1);
                    assert_eq!(sink.envelopes, vec![first, second]);
                }
                StreamRequestFailureAction::Deny => {
                    assert_eq!(
                        result.unwrap_err().kind(),
                        StreamRequestRelayErrorKind::Denied
                    );
                    assert_eq!(sink.envelopes, [] as [Vec<u8>; 0]);
                }
                StreamRequestFailureAction::Error => {
                    assert_eq!(result.unwrap_err().kind(), expected);
                    assert_eq!(sink.envelopes, [] as [Vec<u8>; 0]);
                }
            }
            assert!(hook.skips.lock().unwrap().is_empty());
        }
    }
}

#[test]
fn completed_envelope_moves_reassembly_and_releases_large_capacity_at_boundary() {
    let limits = StreamRequestLimits::new(1024, 1024, 2048).unwrap();
    let budget = crate::PayloadBudget::new(4096).unwrap();
    let mut state = RelayState::new(
        limits,
        StreamRequestSequence::after_head(0).unwrap(),
        None,
        budget.clone(),
    )
    .unwrap();
    let bytes = envelope(0, &[b'x'; 1000]);
    state.append(&bytes).unwrap();
    let charged = budget.used_bytes();
    let pointer = state.buffer.as_ptr();
    let message = state
        .next_envelope(
            framing(StreamFramingProfile::Grpc, StreamMessageEncoding::Identity),
            limits,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        message.wire.as_ptr(),
        pointer,
        "complete allocation moves without a copy"
    );
    assert_eq!(budget.used_bytes(), charged);
    assert_eq!(state.buffer.capacity(), 0);
    drop(message);
    assert_eq!(budget.used_bytes(), 0);
}

#[tokio::test]
async fn bypass_remainder_readmits_small_following_envelope() {
    let hook = Arc::new(Hook::new([HookAction::Retain]));
    let mut relay = relay(
        hook.clone(),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    );
    relay.binding.on_capacity = crate::CapacityAction::Continue;
    relay.admission = StreamRequestAdmission::new(1, 64).unwrap();
    let first = envelope(0, &[b'x'; 200]);
    let second = envelope(0, b"small");
    let mut chunk = first.clone();
    chunk.extend_from_slice(&second);
    assert!(chunk.capacity() > 64);
    let mut source = Source::new([chunk]);
    let mut sink = Sink::default();
    relay.run(&mut source, &mut sink, None).await.unwrap();
    assert_eq!(sink.envelopes.concat(), [first, second].concat());
    assert_eq!(hook.skips.lock().unwrap().len(), 1);
    assert_eq!(hook.seen.lock().unwrap().len(), 1);
    assert_eq!(hook.seen.lock().unwrap()[0].3, b"small");
}

#[tokio::test]
async fn synthetic_validation_storage_failure_is_terminal_local_capacity() {
    let (authority, response) = checked_synthetic_response();
    let (response, connection) = response.into_boxed_parts();
    response.body.budget.0.lock().unwrap().accounting = Some(PayloadBudget::new(1).unwrap());
    let hook = Arc::new(Hook::new([HookAction::Synthesize(
        crate::HttpUnitSyntheticResponse::from_boxed(response, connection),
    )]));
    let mut relay = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Continue,
        ForwardingCancellation::new(),
    )
    .with_synthetic_authority(authority);
    relay.binding.on_capacity = crate::CapacityAction::Continue;
    let mut source = Source::new([envelope(0, b"suppressed")]);
    let mut sink = Sink::default();
    let error = relay.run(&mut source, &mut sink, None).await.unwrap_err();
    assert_eq!(error.kind(), StreamRequestRelayErrorKind::AtCapacity);
    assert_eq!(sink.head, 0);
    assert_eq!(sink.envelopes, [] as [Vec<u8>; 0]);
}

#[test]
fn replacement_preview_checks_revision_grant_and_decoded_bound() {
    let cancellation = ForwardingCancellation::new();
    for grant in [None, Some(4), Some(8)] {
        let control = StreamRequestMessageControl {
            max_replacement_bytes: grant,
            max_decoded_message_bytes: 6,
            storage_accounting: PayloadBudget::new(1024).unwrap(),
            budget: Duration::from_secs(1),
            cancellation: &cancellation,
        };
        for (revision, bytes) in [
            (0, &b"okay"[..]),
            (1, &b"okay"[..]),
            (0, &b"12345"[..]),
            (0, &b"1234567"[..]),
        ] {
            let expected =
                revision == 0 && grant.is_some_and(|max| bytes.len() <= max) && bytes.len() <= 6;
            assert_eq!(
                control.validate_replacement_bytes(revision, bytes).is_ok(),
                expected
            );
        }
    }
}

fn poll_hook_once<F: std::future::Future + Unpin>(future: &mut F) -> std::task::Poll<F::Output> {
    std::pin::Pin::new(future).poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
}
/// Keeps the cancellation token it was given, then retains the message or
/// never decides.
struct TokenKeepingHook {
    kept: Arc<Mutex<Option<ForwardingCancellation>>>,
    decides: bool,
}

impl StreamRequestHook for TokenKeepingHook {
    fn process<'a>(
        &'a self,
        control: StreamRequestMessageControl<'a>,
        _message: StreamRequestMessage<'a>,
    ) -> BoxFuture<'a, StreamRequestDecision> {
        *self.kept.lock().unwrap() = Some(control.cancellation_handle());
        Box::pin(async move {
            if self.decides {
                StreamRequestDecision::Continue(StreamRequestContinuation::new(
                    StreamMessageContent::Retain,
                    None,
                    None,
                ))
            } else {
                pending().await
            }
        })
    }
}

/// Notes, from inside a destructor, whether a token had been cancelled by
/// the time its holder was dropped.
struct TokenAtDrop {
    token: ForwardingCancellation,
    cancelled_at_drop: Arc<Mutex<Option<bool>>>,
}

impl Drop for TokenAtDrop {
    fn drop(&mut self) {
        *self.cancelled_at_drop.lock().unwrap() = Some(self.token.is_cancelled());
    }
}

/// Never decides. Its future owns a [`TokenAtDrop`] for the token it was
/// given.
struct DropWitnessHook(Arc<Mutex<Option<bool>>>);

impl StreamRequestHook for DropWitnessHook {
    fn process<'a>(
        &'a self,
        control: StreamRequestMessageControl<'a>,
        _message: StreamRequestMessage<'a>,
    ) -> BoxFuture<'a, StreamRequestDecision> {
        let witness = TokenAtDrop {
            token: control.cancellation_handle(),
            cancelled_at_drop: Arc::clone(&self.0),
        };
        Box::pin(async move {
            let _witness = witness;
            pending().await
        })
    }
}

/// How a hook invocation ends before the hook has decided.
#[derive(Clone, Copy, Debug)]
pub(crate) enum UndecidedHookEnds {
    RelayDropped,
    ExchangeCancelled,
    DecisionDeadline,
}

impl UndecidedHookEnds {
    pub(crate) const EVERY: [Self; 3] = [
        Self::RelayDropped,
        Self::ExchangeCancelled,
        Self::DecisionDeadline,
    ];
}

/// A hook that passed its token on, for example to an external processor,
/// sends its correlated cancel from its future's destructor. The token must
/// therefore be cancelled before that future is dropped, however the
/// invocation ends.
#[tokio::test(start_paused = true)]
async fn a_message_hook_future_is_dropped_only_after_its_token_was_cancelled() {
    for ends in UndecidedHookEnds::EVERY {
        let seen = Arc::new(Mutex::new(None));
        let cancellation = ForwardingCancellation::new();
        let mut relay = relay(
            Arc::new(Hook::new([])),
            StreamFramingProfile::Grpc,
            StreamMessageEncoding::Identity,
            StreamRequestFailureAction::Error,
            cancellation.clone(),
        );
        relay.hook = Arc::new(DropWitnessHook(Arc::clone(&seen)));
        let budget = relay.binding.decision_budget;
        let mut source = Source::new([envelope(0, b"held")]);
        let mut sink = Sink::default();
        let mut running = Box::pin(relay.run(&mut source, &mut sink, None));
        assert!(poll_hook_once(&mut running).is_pending());
        assert_eq!(*seen.lock().unwrap(), None, "{ends:?}: the hook is running");
        match ends {
            UndecidedHookEnds::RelayDropped => drop(running),
            UndecidedHookEnds::ExchangeCancelled => {
                cancellation.cancel();
                assert!(poll_hook_once(&mut running).is_ready(), "{ends:?}");
            }
            UndecidedHookEnds::DecisionDeadline => {
                tokio::time::advance(budget + Duration::from_millis(1)).await;
                assert!(poll_hook_once(&mut running).is_ready(), "{ends:?}");
            }
        }
        assert_eq!(
            *seen.lock().unwrap(),
            Some(true),
            "{ends:?}: the hook future was dropped while its token was still live"
        );
    }
}

/// Keeps the token it was given and answers message zero with a synthetic
/// response.
struct TokenKeepingSyntheticHook {
    kept: Arc<Mutex<Option<ForwardingCancellation>>>,
    response: Mutex<Option<crate::HttpUnitSyntheticResponse>>,
}

impl StreamRequestHook for TokenKeepingSyntheticHook {
    fn process<'a>(
        &'a self,
        control: StreamRequestMessageControl<'a>,
        _message: StreamRequestMessage<'a>,
    ) -> BoxFuture<'a, StreamRequestDecision> {
        *self.kept.lock().unwrap() = Some(control.cancellation_handle());
        let response = self.response.lock().unwrap().take().unwrap();
        Box::pin(std::future::ready(StreamRequestDecision::Synthesize(
            response,
        )))
    }
}

/// A hook's synthetic response is validated after the hook returned, and
/// its body can still be pending then. The token the hook kept is not
/// finished with until the invocation is: a relay dropped during that
/// validation must cancel it.
#[tokio::test]
async fn dropping_a_relay_cancels_the_token_while_a_synthetic_response_is_validated() {
    let kept = Arc::new(Mutex::new(None));
    let body_dropped = Arc::new(Mutex::new(None));
    let (authority, response) = checked_synthetic_response_with(Some(Box::pin(PendingBody {
        token: Arc::clone(&kept),
        cancelled_at_drop: Arc::clone(&body_dropped),
    })));
    let mut relay = relay(
        Arc::new(Hook::new([])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .with_synthetic_authority(authority);
    relay.hook = Arc::new(TokenKeepingSyntheticHook {
        kept: Arc::clone(&kept),
        response: Mutex::new(Some(response)),
    });
    let mut source = Source::new([envelope(0, b"held")]);
    let mut sink = Sink::default();
    let mut running = Box::pin(relay.run(&mut source, &mut sink, None));
    assert!(
        poll_hook_once(&mut running).is_pending(),
        "the synthetic response's body is still pending"
    );
    let token = kept.lock().unwrap().clone().expect("the hook returned");
    assert!(!token.is_cancelled());
    assert_eq!(*body_dropped.lock().unwrap(), None);

    drop(running);
    assert!(
        token.is_cancelled(),
        "a relay dropped while it validated a synthetic response left the hook's token live"
    );
    assert_eq!(
        *body_dropped.lock().unwrap(),
        Some(true),
        "the synthetic response was dropped while the hook's token was still live"
    );
}

#[tokio::test]
async fn the_token_of_a_message_hook_that_returned_is_cancelled() {
    let kept = Arc::new(Mutex::new(None));
    let mut relay = relay(
        Arc::new(Hook::new([])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamRequestFailureAction::Error,
        ForwardingCancellation::new(),
    );
    relay.hook = Arc::new(TokenKeepingHook {
        kept: Arc::clone(&kept),
        decides: true,
    });
    let mut source = Source::new([envelope(0, b"kept")]);
    let mut sink = Sink::default();
    let outcome = relay.run(&mut source, &mut sink, None).await.unwrap();
    assert_eq!(outcome.published_messages(), 1);

    // The token of a message ends with the decision on that message.
    let token = kept.lock().unwrap().take().expect("the hook was called");
    assert!(
        token.is_cancelled(),
        "the token of a hook that returned stayed live"
    );
}

async fn wait_for_cancelled_request_progress(mut ready: impl FnMut() -> bool) {
    for _ in 0..1024 {
        if ready() {
            return;
        }
        tokio::task::yield_now().await;
    }
    assert!(ready(), "passive request worker made no expected progress");
}

#[allow(clippy::too_many_lines)]
async fn check_cancelled_request_wait(stop: &str) {
    let capacity = 1024 * 1024;
    let pool = StreamRequestObservationAdmission::new(1, capacity).unwrap();
    let records = Arc::new(Mutex::new(PassiveRecords::default()));
    let cancellation = ForwardingCancellation::new();
    let retirement = Arc::new(ForwardingCancellation::new());
    if stop == "idle" {
        cancellation
            .link_identity_lifetime(crate::HttpIdentityLifetime::from_retirement_for_test(
                retirement.clone(),
            ))
            .unwrap();
    }
    let headers = [header("content-type", b"application/connect")];
    let mut tap = StreamRequestObservationProcessing::new(
        StreamFramingProfile::Connect,
        StreamRequestLimits::new(1024, 1024, 2048).unwrap(),
        Arc::new(pool.clone()),
        StreamRequestSequence::after_head(0).unwrap(),
        Box::new(PassiveObserver(Arc::clone(&records))),
    )
    .attach(&headers, cancellation.clone());
    let (signal, publication) = stream_request_passive_publication();
    let (queued_signal, queued_publication) = stream_request_passive_publication();
    match stop {
        "idle" => {}
        "publication" | "published_delivery" => {
            if stop == "published_delivery" {
                signal.publication_started();
            }
            tap.try_chunk(Bytes::from(envelope(0, b"held")), publication);
            wait_for_cancelled_request_progress(|| {
                !records.lock().unwrap().source_messages.is_empty()
            })
            .await;
            // Retain another charged message in the queue while the first
            // message awaits publication or delivery.
            tap.try_chunk(Bytes::from(envelope(0, b"queued")), queued_publication);
            assert!(pool.available_permits().1 < capacity);
        }
        "source" => {
            drop(tap.chunks.take());
        }
        "delivery" => {
            tap.source_complete(crate::ForwardingSourceOutcome::Complete, Some(publication));
            wait_for_cancelled_request_progress(|| !records.lock().unwrap().source.is_empty())
                .await;
        }
        _ => unreachable!(),
    }
    // The task has an opportunity to enter the selected wait while all its
    // notification senders remain alive.
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert_eq!(pool.available_permits().0, 0);
    assert_eq!(
        records.lock().unwrap().delivery,
        Vec::<StreamRequestDeliveryCompletion>::new()
    );
    if stop == "idle" {
        retirement.cancel();
    } else {
        cancellation.cancel();
    }
    wait_for_cancelled_request_progress(|| {
        let (slots, bytes) = pool.available_permits();
        slots == 1 && bytes == capacity && Arc::strong_count(&records) == 1
    })
    .await;
    assert!(
        tap.chunks
            .as_ref()
            .is_none_or(tokio::sync::mpsc::Sender::is_closed)
    );
    let records = records.lock().unwrap();
    assert_eq!(records.source.len(), 1);
    assert_eq!(records.delivery.len(), 1);
    // Sender completion happens only after the resource assertions.
    signal.finish(false);
    queued_signal.finish(false);
}

// A product may cancel the exchange token as soon as the exchange completes,
// before this observer has decoded every compressed message it received.
// Decoding is bounded work and is not interrupted, so a completed and
// delivered exchange is still observed in full. A blocking-pool backlog makes
// the observer lag behind the cancellation deterministically.
#[test]
fn passive_request_observes_compressed_messages_of_a_completed_cancelled_exchange() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let (release, receiver) = std::sync::mpsc::channel::<()>();
    let (ready, started) = tokio::sync::oneshot::channel();
    let blocker = runtime.spawn_blocking(move || {
        ready.send(()).unwrap();
        let _ = receiver.recv();
    });
    let records = Arc::new(Mutex::new(PassiveRecords::default()));
    let payloads = [b"first".to_vec(), b"second".to_vec(), b"third".to_vec()];
    runtime.block_on(async {
        started.await.unwrap();
        let cancellation = ForwardingCancellation::new();
        let mut tap = passive_processing(Arc::clone(&records)).attach(
            &[
                header("content-type", b"application/connect"),
                header("connect-content-encoding", b"gzip"),
            ],
            cancellation.clone(),
        );
        for payload in &payloads {
            let (signal, publication) = stream_request_passive_publication();
            tap.try_chunk(Bytes::from(envelope(1, &gzip(payload))), publication);
            signal.publication_started();
            signal.finish(true);
        }
        let (end_signal, end_publication) = stream_request_passive_publication();
        end_signal.publication_started();
        end_signal.finish(true);
        tap.source_complete(
            crate::ForwardingSourceOutcome::Complete,
            Some(end_publication),
        );
        // The observer reaches its first decode, queued behind the blocker.
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            records.lock().unwrap().source_messages,
            Vec::<Vec<u8>>::new()
        );
        // The product cancels the token of its completed exchange.
        cancellation.cancel();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    });
    drop(release);
    runtime.block_on(blocker).unwrap();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            while records.lock().unwrap().delivery.is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the passive request observer did not finish");
    });
    let records = records.lock().unwrap();
    assert_eq!(records.source_messages, payloads);
    assert_eq!(records.source.len(), 1);
    assert_eq!(
        records.source[0].integrity(),
        ObservationIntegrity::Complete
    );
    assert_eq!(records.source[0].dropped_count(), 0);
    assert_eq!(records.delivery.len(), 1);
    assert_eq!(
        records.delivery[0].outcome(),
        StreamRequestDeliveryOutcome::Delivered
    );
}

#[tokio::test(flavor = "current_thread")]
async fn passive_request_idle_feed_ends_on_identity_retirement() {
    check_cancelled_request_wait("idle").await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_request_publication_wait_ends_on_cancellation() {
    check_cancelled_request_wait("publication").await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_request_message_delivery_wait_ends_on_cancellation() {
    check_cancelled_request_wait("published_delivery").await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_request_source_wait_ends_on_cancellation() {
    check_cancelled_request_wait("source").await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_request_final_delivery_wait_ends_on_cancellation() {
    check_cancelled_request_wait("delivery").await;
}
