use super::*;

use std::future::Future;
use std::task::Waker;

fn assert_pending<F: Future>(future: Pin<&mut F>) {
    assert!(
        future
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
}

fn active_body(
    commands: tokio::sync::mpsc::Receiver<ActiveResponseCommand>,
    publication: DownstreamBodyPublication,
) -> DownstreamResponseBody {
    DownstreamResponseBody::streaming(
        ResponseSource::Active(ActiveResponseSource {
            commands,
            end: None,
            completed: false,
            body_publication: publication,
            cancellation: ForwardingCancellation::new(),
        }),
        true,
        false,
        None,
        None,
        None,
    )
}

fn active_source(body: &mut DownstreamResponseBody) -> &mut ActiveResponseSource {
    let Some(ResponseSource::Active(source)) = body.source.as_mut() else {
        panic!("the test body must retain its active response source");
    };
    source
}

async fn expect_abandoned_finish(finish: impl Future<Output = Result<(), RuntimeError>>) {
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), finish)
            .await
            .expect("abandoning a queued End must resolve its acknowledgement"),
        Err(RuntimeError::RequestRejected)
    ));
}

#[tokio::test]
async fn queued_end_receiver_drop_resolves_finish() {
    let (commands, receiver) = tokio::sync::mpsc::channel(1);
    let mut sink = ActiveResponseSink::new(commands);
    let mut finish = Box::pin(sink.finish_with(None));
    assert_pending(finish.as_mut());
    assert_eq!(receiver.len(), 1);

    drop(receiver);
    expect_abandoned_finish(finish).await;
}

#[tokio::test]
async fn end_read_by_poll_data_is_rejected_when_body_drops() {
    let (commands, receiver) = tokio::sync::mpsc::channel(1);
    let mut sink = ActiveResponseSink::new(commands);
    let mut body = active_body(receiver, DownstreamBodyPublication::new(false));
    let mut finish = Box::pin(sink.finish_with(None));
    assert_pending(finish.as_mut());

    assert!(
        poll_fn(|context| active_source(&mut body).poll_data(context))
            .await
            .unwrap()
            .is_none()
    );
    assert!(active_source(&mut body).end.is_some());
    assert_pending(finish.as_mut());
    drop(body);
    expect_abandoned_finish(finish).await;
}

#[tokio::test]
async fn registered_end_waits_for_last_publication_owner_then_rejects_finish() {
    for read_data_first in [false, true] {
        let (commands, receiver) = tokio::sync::mpsc::channel(1);
        let mut sink = ActiveResponseSink::new(commands);
        let publication = DownstreamBodyPublication::new(false);
        let extension = publication.hyper_extension();
        let mut body = active_body(receiver, publication);
        let mut finish = Box::pin(sink.finish_with(Some(vec![field("x-result", b"complete")])));
        assert_pending(finish.as_mut());

        if read_data_first {
            assert!(
                poll_fn(|context| active_source(&mut body).poll_data(context))
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        let trailers = poll_fn(|context| active_source(&mut body).poll_trailers(context))
            .await
            .unwrap();
        assert_eq!(trailers, Some(vec![b"x-result: complete\r\n".to_vec()]));
        assert!(active_source(&mut body).completed);
        drop(body);
        assert_pending(finish.as_mut());

        drop(extension);
        expect_abandoned_finish(finish).await;
    }
}

#[tokio::test]
async fn queued_data_receiver_drop_resolves_publish() {
    let (commands, receiver) = tokio::sync::mpsc::channel(1);
    let mut sink = ActiveResponseSink::new(commands);
    let mut publish = Box::pin(sink.publish(
        b"data: example\n\n",
        DownstreamFirstByte::new(Arc::new(|| {})),
    ));
    assert_pending(publish.as_mut());
    assert_eq!(receiver.len(), 1);
    drop(receiver);
    expect_abandoned_finish(publish).await;
}

#[tokio::test]
async fn h1_data_buffer_keeps_delivery_after_publication_owner_drops() {
    let (commands, receiver) = tokio::sync::mpsc::channel(1);
    let mut sink = ActiveResponseSink::new(commands);
    let publication = DownstreamBodyPublication::new(true);
    let extension = publication.hyper_extension();
    let mut body = active_body(receiver, publication);
    let mut publish = Box::pin(sink.publish(b"example", DownstreamFirstByte::new(Arc::new(|| {}))));
    assert_pending(publish.as_mut());
    let mut chunk = poll_fn(|context| active_source(&mut body).poll_data(context))
        .await
        .unwrap()
        .unwrap();
    drop(body);
    drop(extension);
    assert_pending(publish.as_mut());
    assert_eq!(chunk.chunk(), b"example");
    chunk.advance(chunk.remaining());
    drop(chunk);
    tokio::time::timeout(Duration::from_secs(1), publish)
        .await
        .expect("HTTP/1 DATA completion belongs to its retained buffer")
        .unwrap();
}

#[tokio::test]
async fn h2_unclaimed_data_publication_drop_rejects_retained_buffer() {
    let (commands, receiver) = tokio::sync::mpsc::channel(1);
    let mut sink = ActiveResponseSink::new(commands);
    let publication = DownstreamBodyPublication::new(false);
    let extension = publication.hyper_extension();
    let mut body = active_body(receiver, publication);
    let mut publish = Box::pin(sink.publish(b"example", DownstreamFirstByte::new(Arc::new(|| {}))));
    assert_pending(publish.as_mut());
    let chunk = poll_fn(|context| active_source(&mut body).poll_data(context))
        .await
        .unwrap()
        .unwrap();
    drop(body);
    assert_pending(publish.as_mut());
    drop(extension);
    expect_abandoned_finish(publish).await;
    assert_eq!(
        chunk.remaining(),
        0,
        "unclaimed HTTP/2 DATA must be revoked"
    );
    drop(chunk);
}

#[tokio::test]
async fn finite_head_only_unclaimed_terminal_releases_publisher() {
    for decision in [
        HeadOnlyResponseDecision::Replace,
        HeadOnlyResponseDecision::Synthesize,
    ] {
        let (mut downstream, _, _, _) = tracked_exact_h1_body_with(Bytes::from_static(b"example"));
        let ResponseSource::Forwarded(body) = downstream.source.take().unwrap() else {
            panic!("the finite fixture must retain a forwarding source");
        };
        let response = ForwardingResponse::from_state(
            ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![
                    field("content-type", b"text/plain"),
                    field("content-length", b"7"),
                ],
            )
            .unwrap(),
            crate::forwarding_executor::ForwardingResponseState::Ordinary(*body),
        );
        let deliveries = Arc::new(Mutex::new(Vec::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let response = processed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            response_processing_for_hook(
                Arc::new(HeadOnlyResponseHook {
                    calls: Arc::clone(&calls),
                    decision,
                }),
                1024,
                crate::HttpResponseFailureAction::Error,
                crate::HttpResponseFailureAction::Error,
                Some(Box::new(FiniteDeliveryObservation(Arc::clone(&deliveries)))),
            ),
            Arc::new(TestClock(AtomicU64::new(0))),
            ForwardingCancellation::new(),
        )
        .await
        .unwrap();
        assert!(response.body().is_end_stream());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(deliveries.lock().unwrap().is_empty());
        drop(response);
        tokio::time::timeout(Duration::from_secs(1), async {
            while deliveries.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the finite publisher must not retain its unclaimed terminal queue");
        assert_eq!(
            *deliveries.lock().unwrap(),
            [ForwardingDeliveryOutcome::DownstreamCancelled]
        );
    }
}

// Covers the passive queue's fixed bookkeeping as well as parsed event storage.
const PASSIVE_CAPACITY: usize = 1024 * 1024;
const SSE_BYTES: &[u8] = b"data: first\n\ndata: second\n\n";
const STREAM_BYTES: &[u8] = b"\0\0\0\0\x05first\0\0\0\0\x06second";

#[derive(Clone, Copy)]
enum PassiveProfile {
    Sse,
    Stream,
}

impl PassiveProfile {
    fn wire_bytes(self) -> &'static [u8] {
        match self {
            Self::Sse => SSE_BYTES,
            Self::Stream => STREAM_BYTES,
        }
    }

    fn content_type(self) -> &'static [u8] {
        match self {
            Self::Sse => b"text/event-stream",
            Self::Stream => b"application/grpc",
        }
    }

    fn cancelled(self) -> PassiveDelivery {
        match self {
            Self::Sse => crate::SseResponseDeliveryOutcome::Cancelled.into(),
            Self::Stream => crate::StreamResponseDeliveryOutcome::Cancelled.into(),
        }
    }

    fn failed(self) -> PassiveDelivery {
        match self {
            Self::Sse => crate::SseResponseDeliveryOutcome::Failed.into(),
            Self::Stream => crate::StreamResponseDeliveryOutcome::Failed.into(),
        }
    }
}

#[derive(Debug, PartialEq)]
enum PassiveDelivery {
    Sse(crate::SseResponseDeliveryOutcome),
    Stream(crate::StreamResponseDeliveryOutcome),
}

impl From<crate::SseResponseDeliveryOutcome> for PassiveDelivery {
    fn from(outcome: crate::SseResponseDeliveryOutcome) -> Self {
        Self::Sse(outcome)
    }
}

impl From<crate::StreamResponseDeliveryOutcome> for PassiveDelivery {
    fn from(outcome: crate::StreamResponseDeliveryOutcome) -> Self {
        Self::Stream(outcome)
    }
}

struct CompletionSseObserver {
    source: PassiveSseObserver,
    deliveries: Arc<Mutex<Vec<PassiveDelivery>>>,
}

impl crate::SseResponseObservation for CompletionSseObserver {
    fn try_source_event(&mut self, event: crate::SseResponseEvent<'_>) -> ObservationDelivery {
        self.source.try_source_event(event)
    }

    fn effective_mode(&self) -> Option<crate::SseResponseEffectiveMode> {
        self.source.effective_mode()
    }

    fn try_effective_event(
        &mut self,
        event: crate::SseResponseEffectiveEvent<'_>,
    ) -> (
        ObservationDelivery,
        Option<Box<dyn crate::PublicationFence>>,
    ) {
        self.source.try_effective_event(event)
    }

    fn view_complete(&mut self, completion: crate::SseResponseViewCompletion) {
        self.source.view_complete(completion);
    }

    fn source_complete(&mut self, completion: crate::SseResponseSourceCompletion) {
        self.source.source_complete(completion);
    }

    fn delivery_complete(&mut self, completion: crate::SseResponseDeliveryCompletion) {
        self.deliveries
            .lock()
            .unwrap()
            .push(completion.outcome().into());
    }
}

struct CompletionStreamObserver {
    source: PassiveStreamObserver,
    deliveries: Arc<Mutex<Vec<PassiveDelivery>>>,
}

impl crate::StreamResponseObservation for CompletionStreamObserver {
    fn try_source_message(
        &mut self,
        message: crate::StreamResponseMessage<'_>,
    ) -> ObservationDelivery {
        self.source.try_source_message(message)
    }

    fn try_source_trailers(
        &mut self,
        trailers: crate::StreamResponseTrailers<'_>,
    ) -> ObservationDelivery {
        self.source.try_source_trailers(trailers)
    }

    fn effective_mode(&self) -> Option<crate::StreamResponseEffectiveMode> {
        self.source.effective_mode()
    }

    fn try_effective_message(
        &mut self,
        message: crate::StreamResponseEffectiveMessage<'_>,
    ) -> ObservationDelivery {
        self.source.try_effective_message(message)
    }

    fn view_complete(&mut self, completion: crate::StreamResponseViewCompletion) {
        self.source.view_complete(completion);
    }

    fn source_complete(&mut self, completion: crate::StreamResponseSourceCompletion) {
        self.source.source_complete(completion);
    }

    fn delivery_complete(&mut self, completion: crate::StreamResponseDeliveryCompletion) {
        self.deliveries
            .lock()
            .unwrap()
            .push(completion.outcome().into());
    }
}

struct CompletionBodyAccounting {
    budget: Arc<crate::PayloadBudget>,
    released_chunks: AtomicUsize,
}

impl crate::BodyStorageAccounting for CompletionBodyAccounting {
    fn try_charge(&self, bytes: usize) -> Result<(), crate::BodyStorageChargeError> {
        self.budget.try_charge(bytes)
    }

    fn allocation_failed(&self, requested_capacity: usize) {
        self.budget.allocation_failed(requested_capacity);
    }

    fn release(&self, bytes: usize) {
        self.budget.release(bytes);
        self.released_chunks.fetch_add(1, Ordering::SeqCst);
    }
}

struct CompletionProbe {
    request_drops: Arc<AtomicUsize>,
    body_drops: Arc<AtomicUsize>,
    admission: crate::StreamRequestObservationAdmission,
    source: Arc<Mutex<PassiveRecords>>,
    deliveries: Arc<Mutex<Vec<PassiveDelivery>>>,
    outcomes: Arc<Mutex<Vec<ForwardingTerminalOutcome>>>,
    abandons: Arc<AtomicUsize>,
    body_accounting: Arc<CompletionBodyAccounting>,
}

impl CompletionProbe {
    fn processing(&self, profile: PassiveProfile) -> crate::ForwardingResponseProcessing {
        match profile {
            PassiveProfile::Sse => crate::ForwardingResponseProcessing::new(
                None,
                None,
                None,
                None,
                Some(crate::SseResponseObservationProcessing::new(
                    crate::SseResponseLimits::new(1024, 128, 512).unwrap(),
                    Arc::new(self.admission.clone()),
                    Box::new(CompletionSseObserver {
                        source: PassiveSseObserver(Arc::clone(&self.source)),
                        deliveries: Arc::clone(&self.deliveries),
                    }),
                )),
            ),
            PassiveProfile::Stream => crate::ForwardingResponseProcessing::new(
                None,
                None,
                None,
                Some(crate::StreamResponseObservationProcessing::new(
                    crate::StreamFramingProfile::Grpc,
                    crate::StreamResponseLimits::new(1024, 1024, 2048, 16, 1024).unwrap(),
                    Arc::new(self.admission.clone()),
                    Box::new(CompletionStreamObserver {
                        source: PassiveStreamObserver(Arc::clone(&self.source)),
                        deliveries: Arc::clone(&self.deliveries),
                    }),
                )),
                None,
            ),
        }
        .unwrap()
    }

    fn assert_held(&self) {
        assert_eq!(self.request_drops.load(Ordering::SeqCst), 0);
        let (slots, bytes) = self.admission.available_permits();
        assert_eq!(slots, 0, "the real passive slot must remain held");
        assert!(
            bytes < PASSIVE_CAPACITY,
            "passive storage must remain charged"
        );
        assert!(self.deliveries.lock().unwrap().is_empty());
        assert!(
            self.outcomes
                .lock()
                .unwrap()
                .iter()
                .all(|outcome| *outcome == ForwardingTerminalOutcome::Completed)
        );
    }

    async fn expect_resources_released(&self, expected: PassiveDelivery) {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if self.request_drops.load(Ordering::SeqCst) == 1
                    && self.admission.available_permits() == (1, PASSIVE_CAPACITY)
                    && self.deliveries.lock().unwrap().len() == 1
                    && self.outcomes.lock().unwrap().len() == 1
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect(
            "final response completion must release request admission, passive slots and bytes",
        );
        assert_eq!(self.body_drops.load(Ordering::SeqCst), 1);
        assert_eq!(self.abandons.load(Ordering::SeqCst), 0);
        assert_eq!(*self.deliveries.lock().unwrap(), [expected]);
        assert_eq!(self.body_accounting.budget.used_bytes(), 0);
    }

    async fn expect_released(&self, expected: impl Into<PassiveDelivery>) {
        self.expect_resources_released(expected.into()).await;
        assert_eq!(
            *self.outcomes.lock().unwrap(),
            [ForwardingTerminalOutcome::Completed],
            "source completion remains independent of final downstream delivery"
        );
        let source = self.source.lock().unwrap();
        assert_eq!(source.terminal_count, 1);
        assert_eq!(source.payloads, [b"first".to_vec(), b"second".to_vec()]);
        if source.sse_source_outcome.is_some() {
            assert_eq!(
                source.sse_source_outcome,
                Some(crate::SseResponseSourceOutcome::Complete)
            );
        } else {
            assert_eq!(
                source.stream_source_outcome,
                Some(crate::ForwardingSourceOutcome::Complete)
            );
        }
        assert_eq!(
            source.terminal,
            Some((crate::ObservationIntegrity::Complete, 0))
        );
    }
}

async fn passive_complete_response(
    profile: PassiveProfile,
    version: HttpVersion,
) -> (Response<DownstreamResponseBody>, CompletionProbe) {
    passive_response(
        profile,
        version,
        TestBody::from(Bytes::from_static(profile.wire_bytes())),
        Some(profile.wire_bytes().len()),
    )
    .await
}

async fn passive_response(
    profile: PassiveProfile,
    version: HttpVersion,
    source: TestBody,
    content_length: Option<usize>,
) -> (Response<DownstreamResponseBody>, CompletionProbe) {
    let clock: Arc<dyn Clock> = Arc::new(TestClock(AtomicU64::new(0)));
    let preparation = ForwardingResponseBody::prepare(
        &source,
        forwarding_response_policy(1024),
        Arc::clone(&clock),
        10_000,
    )
    .unwrap();
    let probe = CompletionProbe {
        request_drops: Arc::new(AtomicUsize::new(0)),
        body_drops: Arc::new(AtomicUsize::new(0)),
        admission: crate::StreamRequestObservationAdmission::new(1, PASSIVE_CAPACITY).unwrap(),
        source: Arc::new(Mutex::new(PassiveRecords::default())),
        deliveries: Arc::new(Mutex::new(Vec::new())),
        outcomes: Arc::new(Mutex::new(Vec::new())),
        abandons: Arc::new(AtomicUsize::new(0)),
        body_accounting: Arc::new(CompletionBodyAccounting {
            budget: crate::PayloadBudget::new(PASSIVE_CAPACITY).unwrap(),
            released_chunks: AtomicUsize::new(0),
        }),
    };
    let forwarded = ForwardingResponseBody::spawn(
        source,
        ForwardingResponseDriver::spawn(async { Ok(()) }),
        preparation,
        None,
        ForwardingAdmission::for_test_with_body_accounting(
            DropCounter(Arc::clone(&probe.request_drops)),
            probe.body_accounting.clone(),
        ),
        ForwardingRetention::for_test(()),
        ForwardingCancellation::new(),
        ForwardingTerminalOwner::new(RecordingTerminal {
            outcomes: Arc::clone(&probe.outcomes),
            abandons: Arc::clone(&probe.abandons),
        }),
        None,
        None,
    );
    let mut headers = vec![field("content-type", profile.content_type())];
    if let Some(content_length) = content_length {
        headers.push(field(
            "content-length",
            content_length.to_string().as_bytes(),
        ));
    }
    let response = ForwardingResponse::from_state(
        ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, headers).unwrap(),
        crate::forwarding_executor::ForwardingResponseState::Ordinary(forwarded),
    );
    let processing = probe.processing(profile);
    let response = processed_forwarded_response(
        response,
        Box::new(DropCounter(Arc::clone(&probe.body_drops))),
        &method("GET"),
        version,
        processing,
        clock,
        ForwardingCancellation::new(),
    )
    .await
    .unwrap();
    (response, probe)
}

async fn wait_for_data_and_end(response: &mut Response<DownstreamResponseBody>) {
    tokio::time::timeout(Duration::from_secs(1), async {
        while active_source(response.body_mut()).commands.len() != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the real passive pump must reach source EOF and queue DATA followed by End");
}

#[derive(Clone, Copy)]
enum EndStage {
    Queued,
    Read,
    Registered,
}

async fn abandon_passive_end(profile: PassiveProfile, stage: EndStage) {
    let (mut response, probe) = passive_complete_response(profile, HttpVersion::Http11).await;
    wait_for_data_and_end(&mut response).await;
    probe.assert_held();
    if !matches!(stage, EndStage::Queued) {
        let mut chunk = poll_fn(|context| active_source(response.body_mut()).poll_data(context))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(chunk.chunk(), profile.wire_bytes());
        chunk.advance(chunk.remaining());
        drop(chunk);
        assert!(
            poll_fn(|context| active_source(response.body_mut()).poll_data(context))
                .await
                .unwrap()
                .is_none()
        );
        if matches!(stage, EndStage::Registered) {
            assert!(
                poll_fn(|context| active_source(response.body_mut()).poll_trailers(context))
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }
    drop(response);
    probe
        .expect_released(match stage {
            EndStage::Queued | EndStage::Read => profile.cancelled(),
            EndStage::Registered => profile.failed(),
        })
        .await;
}

#[tokio::test]
async fn passive_sse_queued_end_abandonment_releases_request_slot_and_bytes() {
    abandon_passive_end(PassiveProfile::Sse, EndStage::Queued).await;
}

#[tokio::test]
async fn passive_sse_read_end_abandonment_releases_request_slot_and_bytes() {
    abandon_passive_end(PassiveProfile::Sse, EndStage::Read).await;
}

#[tokio::test]
async fn passive_sse_registered_end_abandonment_releases_request_slot_and_bytes() {
    abandon_passive_end(PassiveProfile::Sse, EndStage::Registered).await;
}

#[tokio::test]
async fn passive_stream_queued_end_abandonment_releases_request_slot_and_bytes() {
    abandon_passive_end(PassiveProfile::Stream, EndStage::Queued).await;
}

#[tokio::test]
async fn passive_stream_read_end_abandonment_releases_request_slot_and_bytes() {
    abandon_passive_end(PassiveProfile::Stream, EndStage::Read).await;
}

#[tokio::test]
async fn passive_stream_registered_end_abandonment_releases_request_slot_and_bytes() {
    abandon_passive_end(PassiveProfile::Stream, EndStage::Registered).await;
}

async fn abandon_blocked_passive_data(profile: PassiveProfile) {
    let (mut upstream, source) = TestBody::channel();
    let (mut response, probe) = passive_response(profile, HttpVersion::Http11, source, None).await;
    for _ in 0..3 {
        upstream
            .send_data(Bytes::from_static(profile.wire_bytes()))
            .await
            .unwrap();
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        while probe.body_accounting.released_chunks.load(Ordering::SeqCst) != 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect(
        "the passive producer must consume the third source chunk before blocking on DATA send",
    );
    // Forwarding storage is released as each passive source copies its chunk.
    // With the third copy complete and both command slots still occupied, this
    // current-thread executor can only regain control at the blocked third send.
    assert_eq!(active_source(response.body_mut()).commands.len(), 2);
    assert!(active_source(response.body_mut()).end.is_none());
    assert!(
        probe.outcomes.lock().unwrap().is_empty(),
        "the upstream fixture remains open"
    );
    probe.assert_held();
    drop(response);
    probe.expect_resources_released(profile.cancelled()).await;
    let source = probe.source.lock().unwrap();
    assert_eq!(source.terminal_count, 1);
    match profile {
        PassiveProfile::Sse => assert_eq!(
            source.sse_source_outcome,
            Some(crate::SseResponseSourceOutcome::PolicyCancelled)
        ),
        PassiveProfile::Stream => assert_eq!(
            source.stream_source_outcome,
            Some(crate::ForwardingSourceOutcome::PolicyCancelled)
        ),
    }
    let expected_payloads: Vec<_> = (0..3)
        .flat_map(|_| [b"first".to_vec(), b"second".to_vec()])
        .collect();
    assert_eq!(source.payloads, expected_payloads);
    assert_eq!(
        source.terminal,
        Some((crate::ObservationIntegrity::Complete, 0))
    );
    drop(upstream);
}

#[tokio::test]
async fn passive_sse_blocked_data_abandonment_cancels_and_releases_resources() {
    abandon_blocked_passive_data(PassiveProfile::Sse).await;
}

#[tokio::test]
async fn passive_stream_blocked_data_abandonment_cancels_and_releases_resources() {
    abandon_blocked_passive_data(PassiveProfile::Stream).await;
}

/// Hold HTTP/1's final socket write or HTTP/2's codec flush after the response
/// body relinquishes its owner. These are the respective actual transport
/// acknowledgement boundaries; neither requires timing a task cancellation.
struct FinalTransportGate {
    body_drops: Arc<AtomicUsize>,
    block_writes: bool,
    blocked: AtomicBool,
    decision: AtomicU8,
    waker: Mutex<Option<Waker>>,
}

impl FinalTransportGate {
    fn new(body_drops: Arc<AtomicUsize>, block_writes: bool) -> Arc<Self> {
        Arc::new(Self {
            body_drops,
            block_writes,
            blocked: AtomicBool::new(false),
            decision: AtomicU8::new(0),
            waker: Mutex::new(None),
        })
    }

    async fn wait_until_blocked(&self) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while !self.blocked.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("Hyper must reach transport completion after ordinary body teardown");
        assert_eq!(self.body_drops.load(Ordering::SeqCst), 1);
    }

    fn release(&self, succeeded: bool) {
        self.decision
            .store(if succeeded { 1 } else { 2 }, Ordering::SeqCst);
        if let Some(waker) = self.waker.lock().unwrap().take() {
            waker.wake();
        }
    }

    fn poll_completion(&self, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.body_drops.load(Ordering::SeqCst) == 0 {
            return Poll::Ready(Ok(()));
        }
        *self.waker.lock().unwrap() = Some(context.waker().clone());
        match self.decision.load(Ordering::SeqCst) {
            0 => {
                self.blocked.store(true, Ordering::SeqCst);
                Poll::Pending
            }
            2 => Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
            _ => Poll::Ready(Ok(())),
        }
    }
}

struct FinalTransportIo {
    inner: tokio::io::DuplexStream,
    gate: Arc<FinalTransportGate>,
}

impl AsyncRead for FinalTransportIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl AsyncWrite for FinalTransportIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.gate.block_writes {
            std::task::ready!(self.gate.poll_completion(context))?;
        }
        Pin::new(&mut self.inner).poll_write(context, bytes)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.gate.block_writes {
            std::task::ready!(self.gate.poll_completion(context))?;
        }
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

async fn hyper_h1_passive_final_write(succeeded: bool) {
    let (mut response, probe) =
        passive_complete_response(PassiveProfile::Sse, HttpVersion::Http11).await;
    wait_for_data_and_end(&mut response).await;
    let gate = FinalTransportGate::new(Arc::clone(&probe.body_drops), true);
    let response = Arc::new(Mutex::new(Some(response)));
    let service = service_fn(move |_request| {
        let response = Arc::clone(&response);
        async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
    });
    let (mut client, server) = tokio::io::duplex(4096);
    let server = FinalTransportIo {
        inner: server,
        gate: Arc::clone(&gate),
    };
    let serving = tokio::spawn(async move {
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server), service)
            .await
    });
    let reading = tokio::spawn(async move {
        client
            .write_all(b"GET /events HTTP/1.1\r\nHost: runtime.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).await.unwrap();
        bytes
    });

    gate.wait_until_blocked().await;
    probe.assert_held();
    gate.release(succeeded);
    probe
        .expect_released(if succeeded {
            crate::SseResponseDeliveryOutcome::Delivered
        } else {
            crate::SseResponseDeliveryOutcome::Failed
        })
        .await;
    let result = tokio::time::timeout(Duration::from_secs(1), serving)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.is_ok(), succeeded);
    let bytes = reading.await.unwrap();
    if succeeded {
        assert!(bytes.ends_with(SSE_BYTES));
    }
}

#[tokio::test]
async fn hyper_h1_passive_end_preserves_admission_until_successful_final_write() {
    hyper_h1_passive_final_write(true).await;
}

#[tokio::test]
async fn hyper_h1_passive_end_failed_final_write_releases_admission() {
    hyper_h1_passive_final_write(false).await;
}

async fn hyper_h2_passive_final_flush(succeeded: bool) {
    let (mut response, probe) =
        passive_complete_response(PassiveProfile::Sse, HttpVersion::Http2).await;
    wait_for_data_and_end(&mut response).await;
    let gate = FinalTransportGate::new(Arc::clone(&probe.body_drops), false);
    let response = Arc::new(Mutex::new(Some(response)));
    let service = service_fn(move |_request| {
        let response = Arc::clone(&response);
        async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
    });
    let (client, server) = tokio::io::duplex(4096);
    let server = FinalTransportIo {
        inner: server,
        gate: Arc::clone(&gate),
    };
    let serving = tokio::spawn(async move {
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(server), service)
            .await
    });
    let (mut sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(client))
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    let reading = tokio::spawn(async move {
        let response = sender
            .send_request(
                Request::builder()
                    .version(Version::HTTP_2)
                    .uri("https://runtime.test/events")
                    .body(TestBody::empty())
                    .unwrap(),
            )
            .await?;
        response
            .into_body()
            .collect()
            .await
            .map(http_body_util::Collected::to_bytes)
    });

    gate.wait_until_blocked().await;
    probe.assert_held();
    gate.release(succeeded);
    probe
        .expect_released(if succeeded {
            crate::SseResponseDeliveryOutcome::Delivered
        } else {
            crate::SseResponseDeliveryOutcome::Failed
        })
        .await;
    let result = tokio::time::timeout(Duration::from_secs(1), reading)
        .await
        .unwrap()
        .unwrap();
    if succeeded {
        assert_eq!(result.unwrap(), SSE_BYTES);
    }
    connection.abort();
    serving.abort();
    let _ = connection.await;
    let _ = serving.await;
}

#[tokio::test]
async fn hyper_h2_passive_end_preserves_admission_until_successful_final_flush() {
    hyper_h2_passive_final_flush(true).await;
}

#[tokio::test]
async fn hyper_h2_passive_end_failed_final_flush_releases_admission() {
    hyper_h2_passive_final_flush(false).await;
}
