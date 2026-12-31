use super::*;

/// The observer attached to one passive response under test.
enum PassiveObservation {
    Sse(Box<dyn crate::SseResponseObservation>),
    Stream(Box<dyn crate::StreamResponseObservation>),
}

/// Builds a passive response whose exchange is linked to an identity
/// retirement. Returns the response, the count of upstream segments the pump
/// has consumed, and the retirement.
fn passive_response_observed_by(
    observation: PassiveObservation,
    segments: usize,
) -> (
    Response<DownstreamResponseBody>,
    Arc<AtomicUsize>,
    ForwardingCancellation,
) {
    let sse = matches!(observation, PassiveObservation::Sse(_));
    let wire = if sse {
        b"data: one\n\n".as_slice()
    } else {
        b"\0\0\0\0\x03one".as_slice()
    };
    let (body, published) =
        ForwardingResponseBody::for_stream_response_test(vec![wire.to_vec(); segments], None);
    let content_type = if sse {
        b"text/event-stream".as_slice()
    } else {
        b"application/grpc".as_slice()
    };
    let response = ForwardingResponse::from_state(
        ForwardingResponseHead::ordinary(
            HttpVersion::Http11,
            200,
            vec![field("content-type", content_type)],
        )
        .unwrap(),
        crate::forwarding_executor::ForwardingResponseState::Ordinary(body),
    );
    let retirement = ForwardingCancellation::new();
    let exchange = ForwardingCancellation::new();
    exchange
        .link_identity_lifetime(crate::HttpIdentityLifetime::from_retirement_for_test(
            Arc::new(retirement.clone()),
        ))
        .unwrap();
    let response = match observation {
        PassiveObservation::Sse(observer) => sse_observed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            crate::SseResponseObservationProcessing::new(
                crate::SseResponseLimits::new(1024, 128, 512).unwrap(),
                Arc::new(PassiveTestAdmission(true)),
                observer,
            ),
            &exchange,
        ),
        PassiveObservation::Stream(observer) => stream_observed_forwarded_response(
            response,
            Box::new(()),
            &method("GET"),
            HttpVersion::Http11,
            crate::StreamResponseObservationProcessing::new(
                crate::StreamFramingProfile::Grpc,
                crate::StreamResponseLimits::new(1024, 64, 64, 8, 256).unwrap(),
                Arc::new(PassiveTestAdmission(true)),
                observer,
            ),
            &exchange,
        ),
    }
    .unwrap();
    (response, published, retirement)
}

type PassiveResponse = (
    Response<DownstreamResponseBody>,
    Arc<AtomicUsize>,
    Arc<Mutex<PassiveRecords>>,
    ForwardingCancellation,
);

fn passive_response(sse: bool, segments: usize) -> PassiveResponse {
    let records = Arc::new(Mutex::new(PassiveRecords::default()));
    let observation = if sse {
        PassiveObservation::Sse(Box::new(PassiveSseObserver(Arc::clone(&records))))
    } else {
        PassiveObservation::Stream(Box::new(PassiveStreamObserver(Arc::clone(&records))))
    };
    let (response, published, retirement) = passive_response_observed_by(observation, segments);
    (response, published, records, retirement)
}

fn command_queue(response: &Response<DownstreamResponseBody>) -> &ActiveResponseSource {
    let Some(ResponseSource::Active(source)) = response.body().source.as_ref() else {
        panic!("the passive response must use the command queue");
    };
    source
}

/// Whether the pump task has ended. The pump owns the only command sender, so
/// the queue closes exactly when the pump itself is released. An observer
/// that reports its terminals on its own does not close it.
fn pump_released(response: &Response<DownstreamResponseBody>) -> bool {
    command_queue(response).commands.is_closed()
}

fn delivery_cancelled(records: &Mutex<PassiveRecords>, sse: bool) -> Option<bool> {
    let records = records.lock().unwrap();
    if sse {
        records.sse_delivery_outcome.map(|outcome| {
            assert!(matches!(
                outcome,
                crate::SseResponseDeliveryOutcome::Delivered
                    | crate::SseResponseDeliveryOutcome::Cancelled
            ));
            outcome == crate::SseResponseDeliveryOutcome::Cancelled
        })
    } else {
        records.stream_delivery_outcome.map(|outcome| {
            assert!(matches!(
                outcome,
                crate::StreamResponseDeliveryOutcome::Delivered
                    | crate::StreamResponseDeliveryOutcome::Cancelled
            ));
            outcome == crate::StreamResponseDeliveryOutcome::Cancelled
        })
    }
}

async fn wait_until(ready: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(1), async {
        while !ready() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the passive pump must reach the expected state");
}

async fn retirement_interrupts_passive_wait(sse: bool, segments: usize) {
    let (response, published, records, retirement) = passive_response(sse, segments);
    wait_until(|| {
        // With one segment the queue contains DATA and End, so the pump
        // awaits End acknowledgement. With eight, publication of the fourth
        // upstream segment proves the pump consumed the third; it is blocked
        // publishing that third segment into the full two-command queue.
        command_queue(&response).commands.len() == 2
            && (segments == 1 || published.load(Ordering::Acquire) >= 4)
    })
    .await;
    assert_eq!(delivery_cancelled(&records, sse), None);
    assert!(!pump_released(&response));
    retirement.cancel();
    // The response remains unread throughout: releasing the pump must not
    // depend on freeing queue space or acknowledging its terminal marker.
    // The observer follows the same retirement and reports by itself, so only
    // the closed command queue shows that the pump was released too.
    wait_until(|| pump_released(&response)).await;
    wait_until(|| delivery_cancelled(&records, sse).is_some()).await;
    assert_eq!(delivery_cancelled(&records, sse), Some(true));
    drop(response);
}

#[tokio::test]
async fn passive_sse_retirement_interrupts_full_queue() {
    retirement_interrupts_passive_wait(true, 8).await;
}

#[tokio::test]
async fn passive_stream_retirement_interrupts_full_queue() {
    retirement_interrupts_passive_wait(false, 8).await;
}

#[tokio::test]
async fn passive_sse_retirement_interrupts_end_delivery() {
    retirement_interrupts_passive_wait(true, 1).await;
}

#[tokio::test]
async fn passive_stream_retirement_interrupts_end_delivery() {
    retirement_interrupts_passive_wait(false, 1).await;
}

#[tokio::test]
async fn passive_pumps_deliver_normally_without_retirement() {
    for sse in [true, false] {
        let (response, _, records, _retirement) = passive_response(sse, 8);
        let expected = if sse {
            b"data: one\n\n".repeat(8)
        } else {
            b"\0\0\0\0\x03one".repeat(8)
        };
        let response = Arc::new(Mutex::new(Some(response)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let (client_io, server_io) = tokio::io::duplex(4096);
        let serving = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server_io), service)
                .await
        });
        let (mut client, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(client_io))
                .await
                .unwrap();
        let driving = tokio::spawn(connection);
        let actual = tokio::time::timeout(Duration::from_secs(1), async {
            client
                .send_request(
                    Request::builder()
                        .header("connection", "close")
                        .body(Empty::<Bytes>::new())
                        .unwrap(),
                )
                .await
                .unwrap()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
        })
        .await
        .expect("an ordinary passive response must finish");
        assert_eq!(actual.as_ref(), expected);
        serving.await.unwrap().unwrap();
        driving.await.unwrap().unwrap();
        wait_until(|| delivery_cancelled(&records, sse).is_some()).await;
        assert_eq!(delivery_cancelled(&records, sse), Some(false));
    }
}

/// What one passive observer learned about the publication of its message.
#[derive(Debug, Default, Eq, PartialEq)]
struct PublicationRecords {
    observed: usize,
    fences: Vec<crate::PublicationFenceOutcome>,
    sse_views: Vec<crate::SseResponseViewOutcome>,
    stream_views: Vec<crate::StreamResponseViewOutcome>,
    published_events: Option<u64>,
    delivered_messages: Option<u64>,
}

struct PublicationFenceRecorder(Arc<Mutex<PublicationRecords>>);

impl crate::PublicationFence for PublicationFenceRecorder {
    fn publication_outcome(self: Box<Self>, outcome: crate::PublicationFenceOutcome) {
        self.0.lock().unwrap().fences.push(outcome);
    }
}

struct PublicationSseObserver(Arc<Mutex<PublicationRecords>>);

impl crate::SseResponseObservation for PublicationSseObserver {
    fn try_source_event(&mut self, _event: crate::SseResponseEvent<'_>) -> ObservationDelivery {
        self.0.lock().unwrap().observed += 1;
        ObservationDelivery::Accepted
    }
    fn effective_mode(&self) -> Option<crate::SseResponseEffectiveMode> {
        Some(crate::SseResponseEffectiveMode::Content)
    }
    fn try_effective_event(
        &mut self,
        _event: crate::SseResponseEffectiveEvent<'_>,
    ) -> (
        ObservationDelivery,
        Option<Box<dyn crate::PublicationFence>>,
    ) {
        (
            ObservationDelivery::Accepted,
            Some(Box::new(PublicationFenceRecorder(Arc::clone(&self.0)))),
        )
    }
    fn view_complete(&mut self, completion: crate::SseResponseViewCompletion) {
        self.0.lock().unwrap().sse_views.push(completion.outcome());
    }
    fn source_complete(&mut self, _completion: crate::SseResponseSourceCompletion) {}
    fn delivery_complete(&mut self, completion: crate::SseResponseDeliveryCompletion) {
        self.0.lock().unwrap().published_events = Some(completion.published_events());
    }
}

struct PublicationStreamObserver(Arc<Mutex<PublicationRecords>>);

impl crate::StreamResponseObservation for PublicationStreamObserver {
    fn try_source_message(
        &mut self,
        _message: crate::StreamResponseMessage<'_>,
    ) -> ObservationDelivery {
        self.0.lock().unwrap().observed += 1;
        ObservationDelivery::Accepted
    }
    fn try_source_trailers(
        &mut self,
        _trailers: crate::StreamResponseTrailers<'_>,
    ) -> ObservationDelivery {
        ObservationDelivery::Accepted
    }
    fn effective_mode(&self) -> Option<crate::StreamResponseEffectiveMode> {
        Some(crate::StreamResponseEffectiveMode::Content)
    }
    fn try_effective_message(
        &mut self,
        _message: crate::StreamResponseEffectiveMessage<'_>,
    ) -> ObservationDelivery {
        ObservationDelivery::Accepted
    }
    fn view_complete(&mut self, completion: crate::StreamResponseViewCompletion) {
        self.0
            .lock()
            .unwrap()
            .stream_views
            .push(completion.outcome());
    }
    fn source_complete(&mut self, _completion: crate::StreamResponseSourceCompletion) {}
    fn delivery_complete(&mut self, completion: crate::StreamResponseDeliveryCompletion) {
        self.0.lock().unwrap().delivered_messages = Some(completion.delivered_messages());
    }
}

/// How a response ends after the first byte of its message was written.
#[derive(Clone, Copy, Debug)]
enum StartedThen {
    /// The identity is retired while the client stops reading.
    Retired,
    /// The client abandons the response: the body is dropped, then the
    /// transport releases the partly written segment.
    AbandonedBodyFirst,
    /// The transport releases the partly written segment, then the body.
    AbandonedSegmentFirst,
}

// A message whose first byte reached the transport has crossed the
// publication boundary. However the response is then cancelled, and whichever
// of the observer and the pump's delivery task learns of it first, the
// observer reports the message as published with a failed delivery: the SSE
// fence is committed and the event counted, never aborted as unpublished.
async fn started_publication_stays_published(sse: bool, ends: StartedThen) {
    let records = Arc::new(Mutex::new(PublicationRecords::default()));
    let observation = if sse {
        PassiveObservation::Sse(Box::new(PublicationSseObserver(Arc::clone(&records))))
    } else {
        PassiveObservation::Stream(Box::new(PublicationStreamObserver(Arc::clone(&records))))
    };
    let (mut response, _published, retirement) = passive_response_observed_by(observation, 1);
    wait_until(|| command_queue(&response).commands.len() == 2).await;

    // The transport takes the DATA segment and writes only its first byte.
    let frame = std::future::poll_fn(|context| Pin::new(response.body_mut()).poll_frame(context))
        .await
        .expect("the queued segment is published")
        .unwrap();
    let Ok(mut segment) = frame.into_data() else {
        panic!("the first frame is the DATA segment");
    };
    assert!(segment.remaining() > 1);
    segment.advance(1);
    // The observer has seen the message and waits for its publication.
    wait_until(|| records.lock().unwrap().observed == 1).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        *records.lock().unwrap(),
        PublicationRecords {
            observed: 1,
            ..PublicationRecords::default()
        },
        "{ends:?}: nothing is settled while the segment is in flight"
    );

    let held = match ends {
        StartedThen::Retired => {
            retirement.cancel();
            Some((segment, response))
        }
        StartedThen::AbandonedBodyFirst => {
            drop(response);
            drop(segment);
            None
        }
        StartedThen::AbandonedSegmentFirst => {
            drop(segment);
            drop(response);
            None
        }
    };
    wait_until(|| {
        let records = records.lock().unwrap();
        records.published_events.is_some() || records.delivered_messages.is_some()
    })
    .await;
    let expected = if sse {
        PublicationRecords {
            observed: 1,
            fences: vec![crate::PublicationFenceOutcome::PublicationStarted],
            sse_views: vec![crate::SseResponseViewOutcome::Published],
            published_events: Some(1),
            ..PublicationRecords::default()
        }
    } else {
        PublicationRecords {
            observed: 1,
            stream_views: vec![crate::StreamResponseViewOutcome::DeliveryFailed],
            delivered_messages: Some(0),
            ..PublicationRecords::default()
        }
    };
    assert_eq!(*records.lock().unwrap(), expected, "sse={sse} {ends:?}");
    drop(held);
}

#[tokio::test]
async fn passive_sse_started_publication_stays_published_after_retirement() {
    started_publication_stays_published(true, StartedThen::Retired).await;
}

#[tokio::test]
async fn passive_sse_started_publication_stays_published_after_body_first_abandonment() {
    started_publication_stays_published(true, StartedThen::AbandonedBodyFirst).await;
}

#[tokio::test]
async fn passive_sse_started_publication_stays_published_after_segment_first_abandonment() {
    started_publication_stays_published(true, StartedThen::AbandonedSegmentFirst).await;
}

#[tokio::test]
async fn passive_stream_started_publication_stays_published_after_retirement() {
    started_publication_stays_published(false, StartedThen::Retired).await;
}

#[tokio::test]
async fn passive_stream_started_publication_stays_published_after_body_first_abandonment() {
    started_publication_stays_published(false, StartedThen::AbandonedBodyFirst).await;
}

#[tokio::test]
async fn passive_stream_started_publication_stays_published_after_segment_first_abandonment() {
    started_publication_stays_published(false, StartedThen::AbandonedSegmentFirst).await;
}
