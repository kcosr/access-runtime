use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use http_access_types::{HeaderName, HeaderValue};

use super::*;
use crate::PublicationFenceOutcome;

#[tokio::test]
async fn message_control_owned_cancellation_preserves_sticky_identity() {
    let cancellation = ForwardingCancellation::new();
    let control = StreamResponseMessageControl {
        max_replacement_bytes: None,
        max_decoded_message_bytes: 1024,
        accounting: PayloadBudget::new(1024).unwrap(),
        budget: Duration::from_secs(1),
        cancellation: &cancellation,
    };
    let owned = control.cancellation_handle();

    assert!(!owned.is_cancelled());
    cancellation.cancel();
    owned.cancelled().await;
    assert!(owned.is_cancelled());
}

struct Source {
    items: VecDeque<Result<StreamResponseSourceItem, RuntimeError>>,
    polls: Arc<Mutex<usize>>,
}

impl Source {
    fn new(items: impl IntoIterator<Item = StreamResponseSourceItem>) -> Self {
        Self {
            items: items.into_iter().map(Ok).collect(),
            polls: Arc::new(Mutex::new(0)),
        }
    }
}

impl StreamResponseSource for Source {
    fn next_item(
        &mut self,
        _max_data_bytes: usize,
    ) -> BoxFuture<'_, Result<StreamResponseSourceItem, RuntimeError>> {
        *self.polls.lock().unwrap() += 1;
        let item = self
            .items
            .pop_front()
            .unwrap_or(Ok(StreamResponseSourceItem::End));
        Box::pin(async move { item })
    }
}

#[derive(Clone, Copy, Default)]
enum PublishBehavior {
    #[default]
    Succeed,
    SucceedWithoutFirstByte,
    FailBeforeFirstByte,
    FailAfterFirstByte,
    Pending,
}

#[derive(Default)]
struct Sink {
    envelopes: Vec<Vec<u8>>,
    trailers: Vec<Vec<HeaderField>>,
    finishes: usize,
    terminations: Vec<StreamResponseRelayErrorKind>,
    behavior: PublishBehavior,
    fail_finish: bool,
    fail_terminate: bool,
}

impl StreamResponseSink for Sink {
    fn publish_envelope<'a>(
        &'a mut self,
        envelope: &'a [u8],
        mut publication: StreamResponseEnvelopePublication,
    ) -> BoxFuture<'a, Result<(), RuntimeError>> {
        self.envelopes.push(envelope.to_vec());
        let behavior = self.behavior;
        Box::pin(async move {
            match behavior {
                PublishBehavior::Succeed => {
                    publication.first_byte_written();
                    Ok(())
                }
                PublishBehavior::SucceedWithoutFirstByte => Ok(()),
                PublishBehavior::FailBeforeFirstByte => Err(RuntimeError::ServiceFailure),
                PublishBehavior::FailAfterFirstByte => {
                    publication.first_byte_written();
                    Err(RuntimeError::ServiceFailure)
                }
                PublishBehavior::Pending => std::future::pending().await,
            }
        })
    }

    fn publish_unprocessed<'a>(
        &'a mut self,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<(), RuntimeError>> {
        self.envelopes.push(bytes.to_vec());
        Box::pin(async { Ok(()) })
    }

    fn publish_trailers<'a>(
        &'a mut self,
        trailers: &'a [HeaderField],
    ) -> BoxFuture<'a, Result<(), RuntimeError>> {
        self.trailers.push(trailers.to_vec());
        Box::pin(async { Ok(()) })
    }

    fn finish(&mut self) -> BoxFuture<'_, Result<(), RuntimeError>> {
        self.finishes += 1;
        let fail = self.fail_finish;
        Box::pin(async move {
            if fail {
                Err(RuntimeError::ServiceFailure)
            } else {
                Ok(())
            }
        })
    }

    fn terminate(
        &mut self,
        reason: StreamResponseRelayErrorKind,
    ) -> BoxFuture<'_, Result<(), RuntimeError>> {
        self.terminations.push(reason);
        let fail = self.fail_terminate;
        Box::pin(async move {
            if fail {
                Err(RuntimeError::ServiceFailure)
            } else {
                Ok(())
            }
        })
    }
}

enum HookAction {
    Retain,
    Replace(Vec<u8>),
    Deny,
    Error,
    Wait(Arc<tokio::sync::Notify>),
    RetainWithFence(Box<dyn PublicationFence>),
}

type Seen = Arc<Mutex<Vec<(u64, StreamResponseMessageKind, bool, Vec<u8>)>>>;

struct Hook {
    actions: Mutex<VecDeque<HookAction>>,
    seen: Seen,
}

impl Hook {
    fn new(actions: impl IntoIterator<Item = HookAction>) -> Self {
        Self {
            actions: Mutex::new(actions.into_iter().collect()),
            seen: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl StreamResponseHook for Hook {
    fn process<'a>(
        &'a self,
        control: StreamResponseMessageControl<'a>,
        message: StreamResponseMessage<'a>,
    ) -> BoxFuture<'a, StreamResponseDecision> {
        self.seen.lock().unwrap().push((
            message.sequence(),
            message.kind(),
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
                HookAction::Retain => StreamResponseDecision::Continue(
                    StreamResponseContinuation::new(StreamResponseContent::Retain, None),
                ),
                HookAction::Replace(bytes) => {
                    StreamResponseDecision::Continue(StreamResponseContinuation::new(
                        StreamResponseContent::Replace(test_replacement(message.revision(), bytes)),
                        None,
                    ))
                }
                HookAction::Deny => StreamResponseDecision::Deny,
                HookAction::Error => {
                    StreamResponseDecision::Error(StreamResponseHookFailure::Unavailable)
                }
                HookAction::Wait(notify) => {
                    tokio::select! {
                        () = notify.notified() => StreamResponseDecision::Continue(
                            StreamResponseContinuation::new(StreamResponseContent::Retain, None)
                        ),
                        () = control.cancellation().cancelled() => StreamResponseDecision::Error(
                            StreamResponseHookFailure::Failed
                        ),
                    }
                }
                HookAction::RetainWithFence(fence) => StreamResponseDecision::Continue(
                    StreamResponseContinuation::new(StreamResponseContent::Retain, Some(fence)),
                ),
            }
        })
    }
}

#[derive(Default)]
struct Observer {
    source_messages: Vec<(u64, StreamResponseMessageKind, Vec<u8>)>,
    source_trailers: Vec<(u64, usize)>,
    effective: Vec<(u64, StreamResponseMessageKind, u64, Option<Vec<u8>>)>,
    views: Vec<StreamResponseViewCompletion>,
    source_complete: Vec<StreamResponseSourceCompletion>,
    delivery_complete: Vec<StreamResponseDeliveryCompletion>,
    effective_mode: Option<StreamResponseEffectiveMode>,
    drop_source: bool,
    drop_effective: bool,
}

impl StreamResponseObservation for Observer {
    fn try_source_message(&mut self, message: StreamResponseMessage<'_>) -> ObservationDelivery {
        self.source_messages.push((
            message.sequence(),
            message.kind(),
            message.payload().to_vec(),
        ));
        if self.drop_source {
            ObservationDelivery::Dropped
        } else {
            ObservationDelivery::Accepted
        }
    }

    fn try_source_trailers(&mut self, trailers: StreamResponseTrailers<'_>) -> ObservationDelivery {
        self.source_trailers
            .push((trailers.sequence(), trailers.fields().len()));
        ObservationDelivery::Accepted
    }

    fn effective_mode(&self) -> Option<StreamResponseEffectiveMode> {
        self.effective_mode
    }

    fn try_effective_message(
        &mut self,
        message: StreamResponseEffectiveMessage<'_>,
    ) -> ObservationDelivery {
        self.effective.push((
            message.source_sequence(),
            message.kind(),
            message.revision(),
            message.payload().map(<[u8]>::to_vec),
        ));
        if self.drop_effective {
            ObservationDelivery::Dropped
        } else {
            ObservationDelivery::Accepted
        }
    }

    fn view_complete(&mut self, completion: StreamResponseViewCompletion) {
        self.views.push(completion);
    }

    fn source_complete(&mut self, completion: StreamResponseSourceCompletion) {
        self.source_complete.push(completion);
    }

    fn delivery_complete(&mut self, completion: StreamResponseDeliveryCompletion) {
        self.delivery_complete.push(completion);
    }
}

#[derive(Debug, Eq, PartialEq)]
struct TerminalMessageRecord {
    source_attempt: SourceAttemptId,
    sequence: u64,
    kind: StreamResponseMessageKind,
    payload: Vec<u8>,
    content: Vec<u8>,
    error_code: Option<String>,
    trailers: Vec<HeaderField>,
}

#[derive(Default)]
struct TerminalObserver {
    messages: Vec<TerminalMessageRecord>,
    http_trailers: Vec<(SourceAttemptId, u64, Vec<HeaderField>)>,
    source_complete: Vec<StreamResponseSourceCompletion>,
}

impl StreamResponseObservation for TerminalObserver {
    fn try_source_message(&mut self, message: StreamResponseMessage<'_>) -> ObservationDelivery {
        let end_stream = message
            .end_stream()
            .expect("terminal observer receives Connect end-stream envelopes");
        self.messages.push(TerminalMessageRecord {
            source_attempt: message.source_attempt_id(),
            sequence: message.sequence(),
            kind: message.kind(),
            payload: message.payload().to_vec(),
            content: end_stream.content().to_vec(),
            error_code: end_stream.error_code().map(str::to_owned),
            trailers: end_stream.trailers().to_vec(),
        });
        ObservationDelivery::Accepted
    }

    fn try_source_trailers(&mut self, trailers: StreamResponseTrailers<'_>) -> ObservationDelivery {
        self.http_trailers.push((
            trailers.source_attempt_id(),
            trailers.sequence(),
            trailers.fields().to_vec(),
        ));
        ObservationDelivery::Accepted
    }

    fn effective_mode(&self) -> Option<StreamResponseEffectiveMode> {
        None
    }

    fn try_effective_message(
        &mut self,
        _message: StreamResponseEffectiveMessage<'_>,
    ) -> ObservationDelivery {
        ObservationDelivery::Accepted
    }

    fn view_complete(&mut self, _completion: StreamResponseViewCompletion) {}

    fn source_complete(&mut self, completion: StreamResponseSourceCompletion) {
        self.source_complete.push(completion);
    }

    fn delivery_complete(&mut self, _completion: StreamResponseDeliveryCompletion) {}
}

struct RecordingFence(Arc<Mutex<Vec<PublicationFenceOutcome>>>);

impl PublicationFence for RecordingFence {
    fn publication_outcome(self: Box<Self>, outcome: PublicationFenceOutcome) {
        self.0.lock().unwrap().push(outcome);
    }
}

fn header(name: &str, value: &[u8]) -> HeaderField {
    HeaderField::new(
        HeaderName::new(name.to_owned()).unwrap(),
        HeaderValue::new(value.to_vec()).unwrap(),
    )
}

fn framing(
    profile: StreamFramingProfile,
    encoding: StreamMessageEncoding,
) -> StreamResponseFraming {
    let name = match profile {
        StreamFramingProfile::Connect => "connect-content-encoding",
        StreamFramingProfile::Grpc => "grpc-encoding",
    };
    StreamResponseFraming::from_headers(profile, &[header(name, encoding.token().as_bytes())])
        .unwrap()
}

fn envelope(flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(ENVELOPE_BYTES + payload.len());
    wire.push(flags);
    wire.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}

fn source_attempt() -> SourceAttemptId {
    SourceAttemptId::upstream(1).unwrap()
}

fn data(bytes: Vec<u8>) -> StreamResponseSourceItem {
    StreamResponseSourceItem::Data(StreamResponseData::new(bytes))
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
    action: StreamResponseFailureAction,
    cancellation: ForwardingCancellation,
) -> StreamResponseRelay {
    relay_with_source_context(
        hook,
        profile,
        encoding,
        action,
        cancellation,
        source_attempt(),
        0,
    )
}

fn relay_with_source_context(
    hook: Arc<Hook>,
    profile: StreamFramingProfile,
    encoding: StreamMessageEncoding,
    action: StreamResponseFailureAction,
    cancellation: ForwardingCancellation,
    source_attempt: SourceAttemptId,
    head_sequence: u64,
) -> StreamResponseRelay {
    let limits = StreamResponseLimits::new(1024, 1024, 2048, 16, 1024).unwrap();
    let binding = StreamResponseBinding::new(
        StreamResponseBindingInput {
            on_capacity: crate::CapacityAction::Error,
            max_replacement_bytes: Some(2048),
            decision_budget: Duration::from_secs(30),
            on_failure: action,
        },
        limits,
    )
    .unwrap();
    StreamResponseRelay::new(
        framing(profile, encoding),
        limits,
        binding,
        hook,
        cancellation,
        StreamResponseAdmission::new(4, 64 * 1024).unwrap(),
        source_attempt,
        StreamResponseSequence::after_head(head_sequence).unwrap(),
    )
}

#[test]
fn validates_response_headers_by_profile() {
    assert_eq!(
        StreamResponseFraming::from_headers(
            StreamFramingProfile::Connect,
            &[header("content-encoding", b"gzip")],
        ),
        Err(StreamResponseFramingError::NonIdentityEntityCoding)
    );
    assert_eq!(
        StreamResponseFraming::from_headers(
            StreamFramingProfile::Grpc,
            &[header("grpc-encoding", b"br")],
        ),
        Err(StreamResponseFramingError::UnsupportedMessageCoding)
    );
    assert_eq!(
        StreamResponseFraming::from_headers(
            StreamFramingProfile::Connect,
            &[
                header("connect-content-encoding", b"gzip"),
                header("grpc-encoding", b"gzip"),
            ],
        ),
        Err(StreamResponseFramingError::ConflictingMessageCoding)
    );
}

#[tokio::test]
async fn every_envelope_split_reassembles_and_replacement_reframes() {
    let original = envelope(0, b"captured-opaque-inner-message");
    for split in 0..=original.len() {
        let chunks = [original[..split].to_vec(), original[split..].to_vec()];
        let hook = Arc::new(Hook::new([HookAction::Replace(b"changed".to_vec())]));
        let seen = Arc::clone(&hook.seen);
        let mut source = Source::new([
            data(chunks[0].clone()),
            data(chunks[1].clone()),
            StreamResponseSourceItem::End,
        ]);
        let mut sink = Sink::default();
        let report = relay(
            hook,
            StreamFramingProfile::Connect,
            StreamMessageEncoding::Identity,
            StreamResponseFailureAction::Error,
            ForwardingCancellation::new(),
        )
        .run(&mut source, &mut sink, None)
        .await
        .unwrap();
        assert_eq!(report.delivered_messages(), 1);
        assert_eq!(seen.lock().unwrap()[0].3, b"captured-opaque-inner-message");
        assert_eq!(sink.envelopes, [envelope(0, b"changed")]);
    }
}

#[tokio::test]
async fn header_selected_gzip_decodes_but_retains_original_wire() {
    let inner = b"opaque protobuf bytes, never parsed by runtime";
    let wire = envelope(COMPRESSED_FLAG, &gzip(inner));
    let hook = Arc::new(Hook::new([HookAction::Retain]));
    let seen = Arc::clone(&hook.seen);
    let mut source = Source::new([data(wire.clone()), StreamResponseSourceItem::End]);
    let mut sink = Sink::default();
    relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Gzip,
        StreamResponseFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap();
    assert_eq!(seen.lock().unwrap()[0].3, inner);
    assert_eq!(sink.envelopes, [wire]);
}

#[tokio::test]
async fn connect_end_stream_is_observed_and_relayed_but_not_processed() {
    let data_envelope = envelope(0, b"data");
    let end = envelope(CONNECT_END_STREAM_FLAG, br#"{"metadata":{}}"#);
    let hook = Arc::new(Hook::new([HookAction::Retain]));
    let seen = Arc::clone(&hook.seen);
    let mut source = Source::new([
        data([data_envelope.clone(), end.clone()].concat()),
        StreamResponseSourceItem::End,
    ]);
    let mut sink = Sink::default();
    let mut observer = Observer {
        effective_mode: Some(StreamResponseEffectiveMode::Content),
        ..Observer::default()
    };
    let report = relay(
        hook,
        StreamFramingProfile::Connect,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await
    .unwrap();

    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(sink.envelopes, [data_envelope, end]);
    assert!(report.delivered_connect_end_stream());
    assert_eq!(observer.source_messages.len(), 2);
    assert_eq!(
        observer.source_messages[1].1,
        StreamResponseMessageKind::ConnectEndStream
    );
    assert_eq!(
        observer.effective[1].3.as_deref(),
        Some(br#"{"metadata":{}}"#.as_slice())
    );
    assert_eq!(
        observer.views[1].outcome(),
        StreamResponseViewOutcome::Delivered
    );
}

#[tokio::test]
async fn split_connect_end_stream_exposes_checked_terminal_and_http_trailer_lineage() {
    let content = br#"{"error":{"code":"unavailable","message":"opaque","details":[{"type":"ignored"}]},"metadata":{"X-Cost":["237","238"],"x-empty":[]},"application":{"opaque":true}}"#;
    let wire = envelope(CONNECT_END_STREAM_FLAG, content);
    let source_attempt = SourceAttemptId::upstream(7).unwrap();
    let http_trailers = vec![header("x-http-final", b"done")];
    let expected_connect_trailers = vec![header("x-cost", b"237"), header("x-cost", b"238")];

    for split in 0..=wire.len() {
        let hook = Arc::new(Hook::new([]));
        let seen = Arc::clone(&hook.seen);
        let mut items = Vec::new();
        if split != 0 {
            items.push(data(wire[..split].to_vec()));
        }
        if split != wire.len() {
            items.push(data(wire[split..].to_vec()));
        }
        items.push(StreamResponseSourceItem::Trailers(http_trailers.clone()));
        items.push(StreamResponseSourceItem::End);
        let mut source = Source::new(items);
        let mut sink = Sink::default();
        let mut observer = TerminalObserver::default();
        relay_with_source_context(
            hook,
            StreamFramingProfile::Connect,
            StreamMessageEncoding::Identity,
            StreamResponseFailureAction::Error,
            ForwardingCancellation::new(),
            source_attempt,
            9,
        )
        .run(&mut source, &mut sink, Some(&mut observer))
        .await
        .unwrap();

        assert!(seen.lock().unwrap().is_empty(), "split {split}");
        assert_eq!(sink.envelopes, std::slice::from_ref(&wire), "split {split}");
        assert_eq!(
            sink.trailers,
            std::slice::from_ref(&http_trailers),
            "split {split}"
        );
        assert_eq!(observer.messages.len(), 1, "split {split}");
        let record = &observer.messages[0];
        assert_eq!(record.source_attempt, source_attempt, "split {split}");
        assert_eq!(record.sequence, 10, "split {split}");
        assert_eq!(record.kind, StreamResponseMessageKind::ConnectEndStream);
        assert_eq!(record.payload, content, "split {split}");
        assert_eq!(record.content, content, "split {split}");
        assert_eq!(record.error_code.as_deref(), Some("unavailable"));
        assert_eq!(record.trailers, expected_connect_trailers, "split {split}");
        assert_eq!(
            observer.http_trailers,
            [(source_attempt, 11, http_trailers.clone())],
            "split {split}"
        );
        assert_eq!(observer.source_complete.len(), 1, "split {split}");
        let completion = observer.source_complete[0];
        assert_eq!(completion.source_attempt_id(), source_attempt);
        assert_eq!(completion.sequence(), 12);
        assert_eq!(completion.last_sequence(), Some(11));
        assert_eq!(completion.outcome(), ForwardingSourceOutcome::Complete);
    }
}

#[tokio::test]
async fn malformed_connect_end_stream_is_rejected_before_publication() {
    for content in [
        b"not-json".as_slice(),
        br#"{"error":null}"#,
        br#"{"error":{}}"#,
        br#"{"error":{"code":"Unavailable"}}"#,
        br#"{"metadata":{"x-value":"not-an-array"}}"#,
        br#"{"metadata":{"bad name":["value"]}}"#,
        br#"{"error":{"code":"unavailable","code":"internal"}}"#,
    ] {
        let mut source = Source::new([
            data(envelope(CONNECT_END_STREAM_FLAG, content)),
            StreamResponseSourceItem::End,
        ]);
        let mut sink = Sink::default();
        let error = relay(
            Arc::new(Hook::new([])),
            StreamFramingProfile::Connect,
            StreamMessageEncoding::Identity,
            StreamResponseFailureAction::Error,
            ForwardingCancellation::new(),
        )
        .run(&mut source, &mut sink, None)
        .await
        .unwrap_err();

        assert_eq!(
            error.kind(),
            StreamResponseRelayErrorKind::MalformedEndStream,
            "{}",
            String::from_utf8_lossy(content)
        );
        assert_eq!(sink.envelopes, [] as [Vec<u8>; 0]);
        assert_eq!(
            sink.terminations,
            [StreamResponseRelayErrorKind::MalformedEndStream]
        );
    }
}

#[tokio::test]
async fn fail_open_malformed_connect_end_stream_still_arms_the_post_terminal_guard() {
    let end = envelope(CONNECT_END_STREAM_FLAG, b"not-json");
    let mut source = Source::new([
        data([end.clone(), envelope(0, b"late")].concat()),
        StreamResponseSourceItem::End,
    ]);
    let mut sink = Sink::default();
    let report = relay(
        Arc::new(Hook::new([])),
        StreamFramingProfile::Connect,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Continue,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap();

    // Fail-open relays the unchecked terminal envelope exactly once, counts it
    // only as the delivered terminal, and then refuses to treat later
    // envelopes as ordinary data messages.
    assert!(report.delivered_connect_end_stream());
    assert_eq!(report.delivered_messages(), 0);
    assert_eq!(sink.envelopes, [end]);
    assert_eq!(
        sink.terminations,
        [] as [crate::stream_response_relay::StreamResponseRelayErrorKind; 0]
    );
}

#[tokio::test]
async fn grpc_rejects_connect_end_stream_and_connect_rejects_later_data() {
    let end = envelope(CONNECT_END_STREAM_FLAG, b"{}");
    let mut grpc_source = Source::new([data(end.clone()), StreamResponseSourceItem::End]);
    let mut grpc_sink = Sink::default();
    let error = relay(
        Arc::new(Hook::new([])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut grpc_source, &mut grpc_sink, None)
    .await
    .unwrap_err();
    assert_eq!(
        error.kind(),
        StreamResponseRelayErrorKind::InvalidEnvelopeFlags
    );
    assert_eq!(
        grpc_sink.terminations,
        [StreamResponseRelayErrorKind::InvalidEnvelopeFlags]
    );

    let mut connect_source = Source::new([
        data([end, envelope(0, b"late")].concat()),
        StreamResponseSourceItem::End,
    ]);
    let mut connect_sink = Sink::default();
    let error = relay(
        Arc::new(Hook::new([])),
        StreamFramingProfile::Connect,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut connect_source, &mut connect_sink, None)
    .await
    .unwrap_err();
    assert_eq!(
        error.kind(),
        StreamResponseRelayErrorKind::DataAfterConnectEndStream
    );
}

#[tokio::test]
async fn trailers_are_bounded_ordered_and_finish_after_source_complete() {
    let trailers = vec![header("grpc-status", b"0")];
    let mut source = Source::new([
        data(envelope(0, b"data")),
        StreamResponseSourceItem::Trailers(trailers.clone()),
        StreamResponseSourceItem::End,
    ]);
    let mut sink = Sink::default();
    let mut observer = Observer::default();
    let report = relay(
        Arc::new(Hook::new([HookAction::Retain])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await
    .unwrap();

    assert!(report.delivered_trailers());
    assert_eq!(sink.trailers, [trailers]);
    assert_eq!(sink.finishes, 1);
    assert_eq!(observer.source_trailers, [(2, 1)]);
    assert_eq!(observer.source_complete[0].sequence(), 3);
    assert_eq!(
        observer.source_complete[0].outcome(),
        ForwardingSourceOutcome::Complete
    );
    assert_eq!(
        observer.delivery_complete[0].outcome(),
        StreamResponseDeliveryOutcome::Delivered
    );
}

#[tokio::test]
async fn response_head_is_committed_and_deny_terminates_without_publishing_unit() {
    let hook = Arc::new(Hook::new([HookAction::Deny]));
    let mut source = Source::new([data(envelope(0, b"blocked")), StreamResponseSourceItem::End]);
    let mut sink = Sink::default();
    let mut observer = Observer {
        effective_mode: Some(StreamResponseEffectiveMode::MetadataOnly),
        ..Observer::default()
    };
    let error = relay(
        hook,
        StreamFramingProfile::Connect,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await
    .unwrap_err();
    assert!(error.response_head_committed());
    assert!(!error.current_message_published());
    assert_eq!(error.kind(), StreamResponseRelayErrorKind::Denied);
    assert_eq!(sink.envelopes, [] as [Vec<u8>; 0]);
    assert_eq!(sink.terminations, [StreamResponseRelayErrorKind::Denied]);
    assert_eq!(
        observer.views[0].outcome(),
        StreamResponseViewOutcome::NotPublished
    );
    assert_eq!(
        observer.delivery_complete[0].outcome(),
        StreamResponseDeliveryOutcome::PolicyDenied
    );
}

#[tokio::test]
async fn source_is_not_polled_ahead_while_message_decision_is_held() {
    let release = Arc::new(tokio::sync::Notify::new());
    let hook = Arc::new(Hook::new([HookAction::Wait(Arc::clone(&release))]));
    let mut source = Source::new([
        data(envelope(0, b"held")),
        data(envelope(0, b"later")),
        StreamResponseSourceItem::End,
    ]);
    let polls = Arc::clone(&source.polls);
    let mut sink = Sink::default();
    let running = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, None);
    tokio::pin!(running);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut running)
            .await
            .is_err()
    );
    assert_eq!(*polls.lock().unwrap(), 1);
    release.notify_one();
    running.await.unwrap();
    assert_eq!(*polls.lock().unwrap(), 3);
}

#[tokio::test]
async fn shared_admission_backpressures_other_response_streams() {
    let limits = StreamResponseLimits::new(1024, 1024, 2048, 16, 1024).unwrap();
    let projection = 16 * 1024 * 1024;
    let admission = StreamResponseAdmission::new(1, projection).unwrap();
    let binding = || {
        StreamResponseBinding::new(
            StreamResponseBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: Some(2048),
                decision_budget: Duration::from_secs(30),
                on_failure: StreamResponseFailureAction::Error,
            },
            limits,
        )
        .unwrap()
    };
    let release = Arc::new(tokio::sync::Notify::new());
    let cancellation = ForwardingCancellation::new();
    let first = StreamResponseRelay::new(
        framing(StreamFramingProfile::Grpc, StreamMessageEncoding::Identity),
        limits,
        binding(),
        Arc::new(Hook::new([HookAction::Wait(Arc::clone(&release))])),
        cancellation.clone(),
        admission.clone(),
        source_attempt(),
        StreamResponseSequence::after_head(0).unwrap(),
    );
    let mut first_source = Source::new([data(envelope(0, b"held")), StreamResponseSourceItem::End]);
    let mut first_sink = Sink::default();
    let first_run = first.run(&mut first_source, &mut first_sink, None);
    tokio::pin!(first_run);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut first_run)
            .await
            .is_err()
    );

    let second = StreamResponseRelay::new(
        framing(StreamFramingProfile::Grpc, StreamMessageEncoding::Identity),
        limits,
        binding(),
        Arc::new(Hook::new([])),
        ForwardingCancellation::new(),
        admission,
        source_attempt(),
        StreamResponseSequence::after_head(0).unwrap(),
    );
    let mut second_source = Source::new([StreamResponseSourceItem::End]);
    let mut second_sink = Sink::default();
    let error = second
        .run(&mut second_source, &mut second_sink, None)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), StreamResponseRelayErrorKind::AtCapacity);
    assert_eq!(*second_source.polls.lock().unwrap(), 0);

    cancellation.cancel();
    assert_eq!(
        first_run.await.unwrap_err().kind(),
        StreamResponseRelayErrorKind::Cancelled
    );
}

#[tokio::test]
async fn encoded_and_trailer_bounds_terminate_before_publication() {
    let oversized_header = vec![0, 0, 0, 8, 0];
    let mut source = Source::new([data(oversized_header), StreamResponseSourceItem::End]);
    let mut sink = Sink::default();
    let limits = StreamResponseLimits::new(8, 4, 4, 1, 8).unwrap();
    let relay = StreamResponseRelay::new(
        framing(StreamFramingProfile::Grpc, StreamMessageEncoding::Identity),
        limits,
        StreamResponseBinding::new(
            StreamResponseBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: None,
                decision_budget: Duration::from_secs(1),
                on_failure: StreamResponseFailureAction::Error,
            },
            limits,
        )
        .unwrap(),
        Arc::new(Hook::new([])),
        ForwardingCancellation::new(),
        StreamResponseAdmission::new(1, 16 * 1024 * 1024).unwrap(),
        source_attempt(),
        StreamResponseSequence::after_head(0).unwrap(),
    );
    let error = relay.run(&mut source, &mut sink, None).await.unwrap_err();
    assert_eq!(
        error.kind(),
        StreamResponseRelayErrorKind::EncodedMessageTooLarge
    );
    assert_eq!(sink.envelopes, [] as [Vec<u8>; 0]);

    let mut source = Source::new([
        StreamResponseSourceItem::Trailers(vec![header("grpc-status", b"0")]),
        StreamResponseSourceItem::End,
    ]);
    let mut sink = Sink::default();
    let limits = StreamResponseLimits::new(8, 4, 4, 1, 4).unwrap();
    let relay = StreamResponseRelay::new(
        framing(StreamFramingProfile::Grpc, StreamMessageEncoding::Identity),
        limits,
        StreamResponseBinding::new(
            StreamResponseBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: None,
                decision_budget: Duration::from_secs(1),
                on_failure: StreamResponseFailureAction::Error,
            },
            limits,
        )
        .unwrap(),
        Arc::new(Hook::new([])),
        ForwardingCancellation::new(),
        StreamResponseAdmission::new(1, 16 * 1024 * 1024).unwrap(),
        source_attempt(),
        StreamResponseSequence::after_head(0).unwrap(),
    );
    let error = relay.run(&mut source, &mut sink, None).await.unwrap_err();
    assert_eq!(error.kind(), StreamResponseRelayErrorKind::TrailersTooLarge);
    assert_eq!(
        sink.trailers,
        [] as [Vec<http_access_types::HeaderField>; 0]
    );
}

#[tokio::test]
async fn publication_fence_tracks_exact_first_byte_boundary() {
    for (behavior, expected, published, view) in [
        (
            PublishBehavior::FailBeforeFirstByte,
            PublicationFenceOutcome::NotPublished,
            false,
            StreamResponseViewOutcome::NotPublished,
        ),
        (
            PublishBehavior::FailAfterFirstByte,
            PublicationFenceOutcome::PublicationStarted,
            true,
            StreamResponseViewOutcome::DeliveryFailed,
        ),
    ] {
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let hook = Arc::new(Hook::new([HookAction::RetainWithFence(Box::new(
            RecordingFence(Arc::clone(&outcomes)),
        ))]));
        let mut source = Source::new([data(envelope(0, b"unit")), StreamResponseSourceItem::End]);
        let mut sink = Sink {
            behavior,
            ..Sink::default()
        };
        let mut observer = Observer {
            effective_mode: Some(StreamResponseEffectiveMode::MetadataOnly),
            ..Observer::default()
        };
        let error = relay(
            hook,
            StreamFramingProfile::Grpc,
            StreamMessageEncoding::Identity,
            StreamResponseFailureAction::Error,
            ForwardingCancellation::new(),
        )
        .run(&mut source, &mut sink, Some(&mut observer))
        .await
        .unwrap_err();
        assert_eq!(error.current_message_published(), published);
        assert_eq!(*outcomes.lock().unwrap(), [expected]);
        assert_eq!(observer.views[0].outcome(), view);
    }
}

#[tokio::test]
async fn sink_success_without_an_actual_first_byte_is_a_contract_violation() {
    let outcomes = Arc::new(Mutex::new(Vec::new()));
    let hook = Arc::new(Hook::new([HookAction::RetainWithFence(Box::new(
        RecordingFence(Arc::clone(&outcomes)),
    ))]));
    let mut source = Source::new([data(envelope(0, b"unit")), StreamResponseSourceItem::End]);
    let mut sink = Sink {
        behavior: PublishBehavior::SucceedWithoutFirstByte,
        ..Sink::default()
    };
    let error = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap_err();

    assert_eq!(
        error.kind(),
        StreamResponseRelayErrorKind::PublicationContractViolation
    );
    assert!(!error.current_message_published());
    assert_eq!(
        *outcomes.lock().unwrap(),
        [PublicationFenceOutcome::NotPublished]
    );
}

#[tokio::test]
async fn forwarding_body_adapter_preserves_channel_backpressure_and_trailers() {
    let wire = envelope(0, b"logical-message");
    let chunks = vec![wire[..2].to_vec(), wire[2..4].to_vec(), wire[4..].to_vec()];
    let (body, published_chunks) = ForwardingResponseBody::for_stream_response_test(
        chunks.clone(),
        Some(vec![b"grpc-status: 0\r\n".to_vec()]),
    );
    for _ in 0..100 {
        if published_chunks.load(Ordering::Acquire) == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(published_chunks.load(Ordering::Acquire), 1);

    let hook = Arc::new(Hook::new([HookAction::Retain]));
    let seen = Arc::clone(&hook.seen);
    let mut source = ForwardingStreamResponseSource::new(body);
    let mut sink = Sink::default();
    let report = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap();

    assert_eq!(published_chunks.load(Ordering::Acquire), chunks.len());
    assert_eq!(seen.lock().unwrap()[0].3, b"logical-message");
    assert_eq!(sink.envelopes, [wire]);
    assert_eq!(sink.trailers.len(), 1);
    assert_eq!(sink.trailers[0][0].name().as_str(), "grpc-status");
    assert_eq!(sink.trailers[0][0].value().as_bytes(), b"0");
    assert!(report.delivered_trailers());
}

#[tokio::test]
async fn cancellation_before_first_byte_reports_not_published() {
    let outcomes = Arc::new(Mutex::new(Vec::new()));
    let cancellation = ForwardingCancellation::new();
    let hook = Arc::new(Hook::new([HookAction::RetainWithFence(Box::new(
        RecordingFence(Arc::clone(&outcomes)),
    ))]));
    let mut source = Source::new([data(envelope(0, b"unit")), StreamResponseSourceItem::End]);
    let mut sink = Sink {
        behavior: PublishBehavior::Pending,
        ..Sink::default()
    };
    let running = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Error,
        cancellation.clone(),
    )
    .run(&mut source, &mut sink, None);
    tokio::pin!(running);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut running)
            .await
            .is_err()
    );
    cancellation.cancel();
    let error = running.await.unwrap_err();
    assert_eq!(error.kind(), StreamResponseRelayErrorKind::Cancelled);
    assert!(!error.current_message_published());
    assert_eq!(
        *outcomes.lock().unwrap(),
        [PublicationFenceOutcome::NotPublished]
    );
}

#[tokio::test]
async fn hook_error_obeys_fail_open_and_fail_closed_actions() {
    for (action, succeeds, expected_error) in [
        (StreamResponseFailureAction::Continue, true, None),
        (
            StreamResponseFailureAction::Deny,
            false,
            Some(StreamResponseRelayErrorKind::Denied),
        ),
        (
            StreamResponseFailureAction::Error,
            false,
            Some(StreamResponseRelayErrorKind::HookFailed),
        ),
    ] {
        let mut source = Source::new([data(envelope(0, b"unit")), StreamResponseSourceItem::End]);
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
        assert_eq!(result.is_ok(), succeeds);
        if let Some(expected) = expected_error {
            assert_eq!(result.unwrap_err().kind(), expected);
        } else {
            assert_eq!(sink.envelopes, [envelope(0, b"unit")]);
        }
    }
}

#[tokio::test]
async fn replacement_capacity_continue_preserves_accepted_revision_and_fence() {
    let mut relay = relay(
        Arc::new(Hook::new([])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Deny,
        ForwardingCancellation::new(),
    );
    relay.binding.on_capacity = crate::CapacityAction::Continue;
    let budget = PayloadBudget::new(64).unwrap();
    let source = envelope(0, b"secret");
    let mut wire = PayloadBuffer::new(budget.clone(), source.len());
    wire.extend_from_slice(&source).unwrap();
    let envelope = Envelope {
        wire: Arc::new(wire),
    };
    let outcomes = Arc::new(Mutex::new(Vec::new()));
    let replacement = vec![b'X'; 1000];
    let (selected, fence) = relay
        .select_wire(
            &envelope,
            StreamResponseDecision::Continue(StreamResponseContinuation::new(
                StreamResponseContent::Replace(test_replacement(0, replacement.clone())),
                Some(Box::new(RecordingFence(Arc::clone(&outcomes)))),
            )),
        )
        .unwrap();
    let SelectedWire::ForwardReplacement(bytes) = &selected else {
        panic!("expected bounded forwarding");
    };
    let mut sink = Sink::default();
    assert!(
        publish_replacement(&relay.cancellation, &mut sink, bytes, fence.as_ref())
            .await
            .is_ok()
    );
    fence.as_ref().unwrap().transfer_complete();
    assert_eq!(
        sink.envelopes.concat(),
        super::tests::envelope(0, &replacement)
    );
    assert_eq!(selected.revision(), 1);
    assert_eq!(
        *outcomes.lock().unwrap(),
        [PublicationFenceOutcome::PublicationStarted]
    );
    drop(selected);
    drop(envelope);
    assert_eq!(budget.used_bytes(), 0);
}

#[test]
fn replacement_capacity_error_is_not_overridden_by_generic_fail_open() {
    let relay = relay(
        Arc::new(Hook::new([])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Continue,
        ForwardingCancellation::new(),
    );
    let budget = PayloadBudget::new(64).unwrap();
    let mut wire = PayloadBuffer::new(budget, 11);
    wire.extend_from_slice(&envelope(0, b"secret")).unwrap();
    let envelope = Envelope {
        wire: Arc::new(wire),
    };
    let result = relay.select_wire(
        &envelope,
        StreamResponseDecision::Continue(StreamResponseContinuation::new(
            StreamResponseContent::Replace(test_replacement(0, vec![b'X'; 1000])),
            None,
        )),
    );
    assert!(matches!(
        result,
        Err(StreamResponseRelayErrorKind::AtCapacity)
    ));
}

#[tokio::test]
async fn source_effective_view_source_complete_and_delivery_remain_distinct() {
    let mut source = Source::new([data(envelope(0, b"source")), StreamResponseSourceItem::End]);
    let mut sink = Sink::default();
    let mut observer = Observer {
        effective_mode: Some(StreamResponseEffectiveMode::Content),
        drop_source: true,
        drop_effective: true,
        ..Observer::default()
    };
    relay(
        Arc::new(Hook::new([HookAction::Replace(b"effective".to_vec())])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Error,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, Some(&mut observer))
    .await
    .unwrap();

    assert_eq!(observer.source_messages[0].2, b"source");
    assert_eq!(observer.effective[0].2, 1);
    assert_eq!(
        observer.effective[0].3.as_deref(),
        Some(b"effective".as_slice())
    );
    assert_eq!(observer.views[0].integrity(), ObservationIntegrity::Gap);
    assert_eq!(
        observer.views[0].outcome(),
        StreamResponseViewOutcome::Delivered
    );
    assert_eq!(
        observer.source_complete[0].integrity(),
        ObservationIntegrity::Gap
    );
    assert_eq!(observer.source_complete[0].dropped_count(), 1);
    assert_eq!(
        observer.delivery_complete[0].outcome(),
        StreamResponseDeliveryOutcome::Delivered
    );
}

#[tokio::test]
async fn language_neutral_response_relay_vectors() {
    let fixture = include_str!("../../../../fixtures/stream-response-relay/vectors.txt");
    for line in fixture
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let fields = line.split('|').collect::<Vec<_>>();
        assert_eq!(fields.len(), 5);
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
        let hook = Arc::new(Hook::new([]));
        let seen = Arc::clone(&hook.seen);
        let mut source = Source::new([data(wire.clone()), StreamResponseSourceItem::End]);
        let mut sink = Sink::default();
        let result = relay(
            hook,
            profile,
            encoding,
            StreamResponseFailureAction::Error,
            ForwardingCancellation::new(),
        )
        .run(&mut source, &mut sink, None)
        .await;
        match fields[3] {
            "invalid_envelope_flags" => assert_eq!(
                result.unwrap_err().kind(),
                StreamResponseRelayErrorKind::InvalidEnvelopeFlags
            ),
            "message_coding_mismatch" => assert_eq!(
                result.unwrap_err().kind(),
                StreamResponseRelayErrorKind::MessageCodingMismatch
            ),
            "malformed_compressed_message" => assert_eq!(
                result.unwrap_err().kind(),
                StreamResponseRelayErrorKind::MalformedCompressedMessage
            ),
            "connect_end_stream" => {
                result.unwrap();
                assert!(seen.lock().unwrap().is_empty());
                assert_eq!(sink.envelopes, [wire]);
            }
            "data" => {
                result.unwrap();
                assert_eq!(seen.lock().unwrap()[0].3, decode_hex(fields[4]));
                assert_eq!(sink.envelopes, [wire]);
            }
            other => panic!("unknown expected fixture outcome: {other}"),
        }
    }
}

#[tokio::test]
#[ignore = "no sanitized captured response body is committed"]
async fn committed_captured_response_fixture_interface() {
    let manifest = include_str!("../../../../fixtures/stream-response-relay/captured-cases.tsv");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/stream-response-relay");
    for line in manifest
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let fields = line.split('\t').collect::<Vec<_>>();
        assert_eq!(fields.len(), 6);
        let profile = match fields[1] {
            "connect" => StreamFramingProfile::Connect,
            "grpc" => StreamFramingProfile::Grpc,
            other => panic!("unknown captured profile: {other}"),
        };
        let encoding = match fields[2] {
            "identity" => StreamMessageEncoding::Identity,
            "gzip" => StreamMessageEncoding::Gzip,
            other => panic!("unknown captured message coding: {other}"),
        };
        let body = std::fs::read(root.join(fields[3])).unwrap();
        let expected_data = fields[4].parse::<usize>().unwrap();
        let expected_end = fields[5].parse::<usize>().unwrap();
        let hook = Arc::new(Hook::new([]));
        let seen = Arc::clone(&hook.seen);
        let mut items = body
            .iter()
            .map(|byte| data(vec![*byte]))
            .collect::<Vec<_>>();
        items.push(StreamResponseSourceItem::End);
        let mut source = Source::new(items);
        let mut sink = Sink::default();
        let encoded_ceiling = body.len().max(1);
        let decoded_ceiling = encoded_ceiling
            .checked_mul(32)
            .unwrap_or(encoded_ceiling)
            .max(encoded_ceiling);
        let limits =
            StreamResponseLimits::new(1, encoded_ceiling, decoded_ceiling, 64, 64 * 1024).unwrap();
        let binding = StreamResponseBinding::new(
            StreamResponseBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: Some(decoded_ceiling),
                decision_budget: Duration::from_secs(30),
                on_failure: StreamResponseFailureAction::Error,
            },
            limits,
        )
        .unwrap();
        let projection = 16 * 1024 * 1024;
        let report = StreamResponseRelay::new(
            framing(profile, encoding),
            limits,
            binding,
            hook,
            ForwardingCancellation::new(),
            StreamResponseAdmission::new(1, projection).unwrap(),
            source_attempt(),
            StreamResponseSequence::after_head(0).unwrap(),
        )
        .run(&mut source, &mut sink, None)
        .await
        .unwrap();
        assert_eq!(seen.lock().unwrap().len(), expected_data, "{}", fields[0]);
        assert_eq!(
            usize::try_from(report.delivered_messages()).unwrap(),
            expected_data
        );
        assert_eq!(
            usize::from(report.delivered_connect_end_stream()),
            expected_end
        );
        assert_eq!(sink.envelopes.concat(), body);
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
async fn malformed_incomplete_envelope_fail_open_replays_exact_source() {
    let wire = vec![0, 0, 0, 0, 5, b'a', b'b'];
    let hook = Arc::new(Hook::new([]));
    let mut source = Source::new([data(wire.clone()), StreamResponseSourceItem::End]);
    let mut sink = Sink::default();
    let report = relay(
        hook,
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Continue,
        ForwardingCancellation::new(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap();

    assert_eq!(sink.envelopes.concat(), wire);
    assert_eq!(sink.finishes, 1);
    assert_eq!(
        sink.terminations,
        [] as [crate::stream_response_relay::StreamResponseRelayErrorKind; 0]
    );
    assert_eq!(report.delivered_messages(), 0);
}

struct SharedPassiveObserver(Arc<Mutex<Observer>>);

impl StreamResponseObservation for SharedPassiveObserver {
    fn try_source_message(&mut self, message: StreamResponseMessage<'_>) -> ObservationDelivery {
        self.0.lock().unwrap().try_source_message(message)
    }
    fn try_source_trailers(&mut self, trailers: StreamResponseTrailers<'_>) -> ObservationDelivery {
        self.0.lock().unwrap().try_source_trailers(trailers)
    }
    fn effective_mode(&self) -> Option<StreamResponseEffectiveMode> {
        self.0.lock().unwrap().effective_mode()
    }
    fn try_effective_message(
        &mut self,
        message: StreamResponseEffectiveMessage<'_>,
    ) -> ObservationDelivery {
        self.0.lock().unwrap().try_effective_message(message)
    }
    fn view_complete(&mut self, completion: StreamResponseViewCompletion) {
        self.0.lock().unwrap().view_complete(completion);
    }
    fn source_complete(&mut self, completion: StreamResponseSourceCompletion) {
        self.0.lock().unwrap().source_complete(completion);
    }
    fn delivery_complete(&mut self, completion: StreamResponseDeliveryCompletion) {
        self.0.lock().unwrap().delivery_complete(completion);
    }
}

#[tokio::test]
async fn source_completion_owner_runs_when_its_capturing_future_is_dropped() {
    let records = Arc::new(Mutex::new(Observer::default()));
    let observation = StreamSourceCompletionOwner::new(
        Box::new(SharedPassiveObserver(Arc::clone(&records))),
        SourceAttemptId::upstream(1).unwrap(),
    );
    let future = async move {
        drop(observation);
    };
    drop(future);
    let records = records.lock().unwrap();
    assert_eq!(records.source_complete.len(), 1);
    let completion = records.source_complete[0];
    assert_eq!(
        completion.outcome(),
        ForwardingSourceOutcome::PolicyCancelled
    );
    assert_eq!(completion.sequence(), 1);
    assert_eq!(completion.last_sequence(), None);
    assert_eq!(completion.integrity(), ObservationIntegrity::Complete);
    assert_eq!(completion.dropped_count(), 0);
}

#[test]
fn source_completion_owner_preserves_actual_loss_and_disarms_after_completion() {
    for explicitly_completed in [false, true] {
        let records = Arc::new(Mutex::new(Observer {
            drop_source: true,
            ..Observer::default()
        }));
        let attempt = SourceAttemptId::upstream(1).unwrap();
        let mut observation = StreamSourceCompletionOwner::new(
            Box::new(SharedPassiveObserver(Arc::clone(&records))),
            attempt,
        );
        assert_eq!(
            observation.try_source_message(StreamResponseMessage {
                source_attempt: attempt,
                framing: StreamResponseFraming::from_headers(StreamFramingProfile::Connect, &[])
                    .unwrap(),
                kind: StreamResponseMessageKind::Data,
                compressed_on_wire: false,
                sequence: 1,
                revision: 0,
                payload: b"x",
                end_stream: None
            }),
            ObservationDelivery::Dropped
        );
        if explicitly_completed {
            observation.source_complete(StreamResponseSourceCompletion {
                source_attempt: attempt,
                sequence: 2,
                outcome: ForwardingSourceOutcome::Complete,
                integrity: ObservationIntegrity::Gap,
                last_sequence: Some(1),
                dropped_count: 1,
            });
        }
        drop(observation);
        let records = records.lock().unwrap();
        assert_eq!(records.source_complete.len(), 1);
        let completion = records.source_complete[0];
        assert_eq!(
            completion.outcome(),
            if explicitly_completed {
                ForwardingSourceOutcome::Complete
            } else {
                ForwardingSourceOutcome::PolicyCancelled
            }
        );
        assert_eq!(completion.sequence(), 2);
        assert_eq!(completion.last_sequence(), Some(1));
        assert_eq!(completion.integrity(), ObservationIntegrity::Gap);
        assert_eq!(completion.dropped_count(), 1);
    }
}

fn passive_burst_tap(
    records: Arc<Mutex<Observer>>,
    capacity: Option<usize>,
) -> StreamResponsePassiveTap {
    passive_burst_tap_with_limits(
        records,
        capacity,
        StreamResponseLimits::new(1024, 1024, 2048, 16, 1024).unwrap(),
    )
}

fn passive_burst_tap_with_limits(
    records: Arc<Mutex<Observer>>,
    capacity: Option<usize>,
    limits: StreamResponseLimits,
) -> StreamResponsePassiveTap {
    let processing = StreamResponseObservationProcessing::new(
        StreamFramingProfile::Grpc,
        limits,
        Arc::new(
            crate::StreamRequestObservationAdmission::new(1, capacity.unwrap_or(16 * 1024 * 1024))
                .unwrap(),
        ),
        Box::new(SharedPassiveObserver(records)),
    );
    processing.attach(
        &[header("content-type", b"application/grpc")],
        SourceAttemptId::upstream(1).unwrap(),
        StreamResponseSequence::after_head(0).unwrap(),
        ForwardingCancellation::new(),
    )
}

fn passive_burst_chunk(tap: &mut StreamResponsePassiveTap, bytes: Vec<u8>) {
    let (signal, publication) = crate::response_observation::passive_response_publication();
    tap.try_data(Arc::new(Zeroizing::new(bytes)), publication);
    signal.finish(true);
}

async fn finish_passive_burst(tap: &mut StreamResponsePassiveTap, records: &Arc<Mutex<Observer>>) {
    tap.source_complete(ForwardingSourceOutcome::Complete);
    tap.delivery_complete(StreamResponseDeliveryOutcome::Delivered);
    tokio::time::timeout(Duration::from_secs(1), async {
        while records.lock().unwrap().delivery_complete.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn passive_response_burst_before_worker_poll_preserves_messages_and_trailers() {
    for limits in [
        StreamResponseLimits::new(1024, 1024, 2048, 16, 1024).unwrap(),
        StreamResponseLimits::new(
            64 * 1024,
            16 * 1024 * 1024,
            16 * 1024 * 1024,
            4096,
            1024 * 1024,
        )
        .unwrap(),
    ] {
        let count = limits.passive_queue_capacity() - 1;
        let records = Arc::new(Mutex::new(Observer::default()));
        let mut tap = passive_burst_tap_with_limits(records.clone(), None, limits);
        for _ in 0..count {
            passive_burst_chunk(&mut tap, b"\0\0\0\0\x03one".to_vec());
        }
        tap.try_trailers(vec![header("grpc-status", b"0")]);
        assert!(tap.items.is_some());
        finish_passive_burst(&mut tap, &records).await;
        let records = records.lock().unwrap();
        assert_eq!(records.source_messages.len(), count);
        assert!(
            records
                .source_messages
                .iter()
                .all(|message| message.2 == b"one")
        );
        assert_eq!(records.source_trailers.len(), 1);
        assert_eq!(
            records.source_complete[0].integrity(),
            ObservationIntegrity::Complete
        );
        assert_eq!(records.source_complete[0].dropped_count(), 0);
    }
}

#[tokio::test]
async fn passive_response_overflow_and_oversize_never_block_or_retain_invalid_items() {
    for case in 0..5 {
        let records = Arc::new(Mutex::new(Observer::default()));
        let mut tap = passive_burst_tap(records.clone(), None);
        match case {
            0 => {
                for _ in 0..17 {
                    passive_burst_chunk(&mut tap, b"\0\0\0\0\x03one".to_vec());
                }
            }
            1 => passive_burst_chunk(&mut tap, vec![0; 1025]),
            2 => tap.try_trailers(vec![header("too-long", &vec![b'x'; 1024])]),
            3 => {
                tap.try_trailers(vec![header("grpc-status", b"0")]);
                tap.try_trailers(vec![header("grpc-status", b"0")]);
            }
            _ => {
                tap.try_trailers(vec![header("grpc-status", b"0")]);
                passive_burst_chunk(&mut tap, b"\0\0\0\0\x03one".to_vec());
            }
        }
        assert!(tap.items.is_none());
        finish_passive_burst(&mut tap, &records).await;
        let records = records.lock().unwrap();
        assert_eq!(
            records.source_complete[0].integrity(),
            ObservationIntegrity::Gap
        );
        assert!(records.source_complete[0].dropped_count() > 0);
    }
}

#[tokio::test]
async fn passive_response_queue_charges_actual_retention_and_refusal_retains_no_items() {
    let records = Arc::new(Mutex::new(Observer::default()));
    let mut tap = passive_burst_tap(records.clone(), Some(1));
    assert!(tap.items.is_some());
    passive_burst_chunk(&mut tap, b"\0\0\0\0\x03one".to_vec());
    assert!(tap.items.is_none());
    finish_passive_burst(&mut tap, &records).await;
    let records = records.lock().unwrap();
    assert_eq!(
        records.source_messages,
        [] as [(
            u64,
            crate::stream_response_relay::StreamResponseMessageKind,
            Vec<u8>
        ); 0]
    );
    assert_eq!(
        records.source_complete[0].integrity(),
        ObservationIntegrity::Gap
    );
}

#[test]
fn passive_response_queue_has_bounded_item_count() {
    let small = StreamResponseLimits::new(1024, 1024, 2048, 16, 1024).unwrap();
    let large = StreamResponseLimits::new(
        64 * 1024,
        16 * 1024 * 1024,
        16 * 1024 * 1024,
        4096,
        1024 * 1024,
    )
    .unwrap();
    assert_eq!(small.passive_queue_capacity(), 16);
    assert_eq!(large.passive_queue_capacity(), 256);
}

#[tokio::test]
async fn capacity_growth_bypasses_one_envelope_then_screens_the_next() {
    let hook = Arc::new(Hook::new([HookAction::Replace(b"screened".to_vec())]));
    let mut relay = relay(
        hook.clone(),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Deny,
        ForwardingCancellation::new(),
    );
    relay.binding.on_capacity = crate::CapacityAction::Continue;
    let budget = PayloadBudget::new(64).unwrap();
    relay.admission = StreamResponseAdmission::from_budget(1, budget.clone()).unwrap();
    let skipped = envelope(0, &[b'A'; 100]);
    let mut source = Source::new([
        data(skipped.clone()),
        data(envelope(0, b"B")),
        StreamResponseSourceItem::End,
    ]);
    let mut sink = Sink::default();
    let mut observation = Observer::default();
    let report = relay
        .run(&mut source, &mut sink, Some(&mut observation))
        .await
        .unwrap();
    let expected = [skipped, envelope(0, b"screened")].concat();
    assert_eq!(sink.envelopes.concat(), expected);
    assert_eq!(
        hook.seen
            .lock()
            .unwrap()
            .iter()
            .map(|item| item.3.clone())
            .collect::<Vec<_>>(),
        [b"B".to_vec()]
    );
    assert_eq!(report.delivered_messages(), 2);
    assert_eq!(budget.used_bytes(), 0);
    assert_eq!(observation.source_complete.len(), 1);
}

#[tokio::test]
async fn capacity_error_does_not_inherit_generic_fail_open() {
    let hook = Arc::new(Hook::new([HookAction::Retain]));
    let mut relay = relay(
        hook.clone(),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Continue,
        ForwardingCancellation::new(),
    );
    let budget = PayloadBudget::new(1).unwrap();
    relay.admission = StreamResponseAdmission::from_budget(1, budget.clone()).unwrap();
    let mut source = Source::new([data(envelope(0, b"secret")), StreamResponseSourceItem::End]);
    let mut sink = Sink::default();
    assert_eq!(
        relay
            .run(&mut source, &mut sink, None)
            .await
            .unwrap_err()
            .kind(),
        StreamResponseRelayErrorKind::AtCapacity
    );
    assert_eq!(sink.envelopes, [] as [Vec<u8>; 0]);
    assert!(hook.seen.lock().unwrap().is_empty());
    assert_eq!(budget.used_bytes(), 0);
}

#[tokio::test]
async fn capacity_bypass_keeps_gzip_decoded_bound_and_explicit_deny() {
    let mut relay = relay(
        Arc::new(Hook::new([])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Gzip,
        StreamResponseFailureAction::Continue,
        ForwardingCancellation::new(),
    );
    relay.binding.on_capacity = crate::CapacityAction::Continue;
    relay.admission = StreamResponseAdmission::new(1, 1).unwrap();
    let mut source = Source::new([
        data(envelope(COMPRESSED_FLAG, &gzip(&vec![b'A'; 3000]))),
        StreamResponseSourceItem::End,
    ]);
    let mut sink = Sink::default();
    assert_eq!(
        relay
            .run(&mut source, &mut sink, None)
            .await
            .unwrap_err()
            .kind(),
        StreamResponseRelayErrorKind::DecodedMessageTooLarge
    );
    assert_eq!(sink.finishes, 0);

    let mut relay = self::relay(
        Arc::new(Hook::new([HookAction::Deny])),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Continue,
        ForwardingCancellation::new(),
    );
    relay.binding.on_capacity = crate::CapacityAction::Continue;
    let mut source = Source::new([data(envelope(0, b"deny")), StreamResponseSourceItem::End]);
    let mut sink = Sink::default();
    assert_eq!(
        relay
            .run(&mut source, &mut sink, None)
            .await
            .unwrap_err()
            .kind(),
        StreamResponseRelayErrorKind::Denied
    );
    assert_eq!(sink.envelopes, [] as [Vec<u8>; 0]);
}

fn test_replacement(revision: u64, bytes: Vec<u8>) -> StreamResponseReplacement {
    let owner = PayloadBudget::new(bytes.capacity().max(1)).unwrap();
    StreamResponseReplacement::new(
        revision,
        crate::ProcessingPayload::from_owned(Zeroizing::new(bytes), owner).unwrap(),
    )
}

#[tokio::test]
async fn capacity_fallback_preserves_every_partial_header_prefix() {
    for split in 1..=ENVELOPE_BYTES {
        let mut relay = relay(
            Arc::new(Hook::new([])),
            StreamFramingProfile::Grpc,
            StreamMessageEncoding::Identity,
            StreamResponseFailureAction::Deny,
            ForwardingCancellation::new(),
        );
        relay.binding.on_capacity = crate::CapacityAction::Continue;
        let budget = PayloadBudget::new(16).unwrap();
        relay.admission = StreamResponseAdmission::from_budget(1, budget.clone()).unwrap();
        let wire = envelope(0, &[b'A'; 100]);
        let mut source = Source::new([
            data(wire[..split].to_vec()),
            data(wire[split..].to_vec()),
            StreamResponseSourceItem::End,
        ]);
        let mut sink = Sink::default();
        relay.run(&mut source, &mut sink, None).await.unwrap();
        assert_eq!(sink.envelopes.concat(), wire, "split {split}");
        assert_eq!(budget.used_bytes(), 0);
    }
}

#[tokio::test]
async fn initial_count_capacity_continue_stays_bounded_and_releases_no_foreign_permit() {
    let hook = Arc::new(Hook::new([]));
    let mut relay = relay(
        hook.clone(),
        StreamFramingProfile::Grpc,
        StreamMessageEncoding::Identity,
        StreamResponseFailureAction::Deny,
        ForwardingCancellation::new(),
    );
    relay.binding.on_capacity = crate::CapacityAction::Continue;
    let admission = StreamResponseAdmission::new(1, 64).unwrap();
    let held = admission.try_acquire().unwrap();
    relay.admission = admission.clone();
    let wire = envelope(0, b"first");
    let mut source = Source::new([data(wire.clone()), StreamResponseSourceItem::End]);
    let mut sink = Sink::default();
    relay.run(&mut source, &mut sink, None).await.unwrap();
    assert_eq!(sink.envelopes.concat(), wire);
    assert!(hook.seen.lock().unwrap().is_empty());
    assert!(admission.try_acquire().is_err());
    drop(held);
    assert!(admission.try_acquire().is_ok());
    assert_eq!(admission.bytes.used_bytes(), 0);
}

struct FailureHook(StreamResponseHookFailure);
impl StreamResponseHook for FailureHook {
    fn process<'a>(
        &'a self,
        _: StreamResponseMessageControl<'a>,
        _: StreamResponseMessage<'a>,
    ) -> BoxFuture<'a, StreamResponseDecision> {
        Box::pin(async { StreamResponseDecision::Error(self.0) })
    }
}

#[tokio::test]
async fn native_quota_capacity_preserves_reason_and_receiver_capacity_keeps_failure_policy() {
    for (reason, expected) in [
        (
            StreamResponseHookFailure::ScreeningCapacity(
                crate::BodyStorageChargeError::RequestCapacityExceeded,
            ),
            StreamResponseRelayErrorKind::RequestAtCapacity,
        ),
        (
            StreamResponseHookFailure::ScreeningCapacity(
                crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded,
            ),
            StreamResponseRelayErrorKind::QuotaSubjectAtCapacity,
        ),
        (
            StreamResponseHookFailure::AtCapacity,
            StreamResponseRelayErrorKind::Denied,
        ),
    ] {
        let mut relay = relay(
            Arc::new(Hook::new([])),
            StreamFramingProfile::Grpc,
            StreamMessageEncoding::Identity,
            StreamResponseFailureAction::Deny,
            ForwardingCancellation::new(),
        );
        relay.hook = Arc::new(FailureHook(reason));
        let mut source =
            Source::new([data(envelope(0, b"content")), StreamResponseSourceItem::End]);
        let mut sink = Sink::default();
        assert_eq!(
            relay
                .run(&mut source, &mut sink, None)
                .await
                .unwrap_err()
                .kind(),
            expected
        );
        assert_eq!(sink.envelopes, [] as [Vec<u8>; 0]);
    }
}

#[tokio::test]
async fn prepublication_capacity_respects_failure_action_and_record_order() {
    let cause = crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded;
    for action in [
        StreamResponseFailureAction::Continue,
        StreamResponseFailureAction::Deny,
        StreamResponseFailureAction::Error,
    ] {
        let mut relay = relay(
            Arc::new(Hook::new([])),
            StreamFramingProfile::Grpc,
            StreamMessageEncoding::Identity,
            action,
            ForwardingCancellation::new(),
        );
        relay.hook = Arc::new(FailureHook(StreamResponseHookFailure::PublicationCapacity(
            cause,
        )));
        let first = envelope(0, b"original");
        let second = envelope(0, b"successor");
        let mut source = Source::new([
            data(first.clone()),
            data(second.clone()),
            StreamResponseSourceItem::End,
        ]);
        let mut sink = Sink::default();
        let result = relay.run(&mut source, &mut sink, None).await;
        match action {
            StreamResponseFailureAction::Continue => {
                assert!(result.is_ok());
                assert_eq!(sink.envelopes, vec![first, second]);
            }
            StreamResponseFailureAction::Deny => {
                assert_eq!(
                    result.unwrap_err().kind(),
                    StreamResponseRelayErrorKind::Denied
                );
                assert_eq!(sink.envelopes, [] as [Vec<u8>; 0]);
            }
            StreamResponseFailureAction::Error => {
                assert_eq!(
                    result.unwrap_err().kind(),
                    StreamResponseRelayErrorKind::PublicationCapacity(cause)
                );
                assert_eq!(sink.envelopes, [] as [Vec<u8>; 0]);
            }
        }
    }
}

#[test]
fn replacement_preview_checks_revision_grant_and_decoded_bound() {
    let cancellation = ForwardingCancellation::new();
    for grant in [None, Some(4), Some(8)] {
        let control = StreamResponseMessageControl {
            max_replacement_bytes: grant,
            max_decoded_message_bytes: 6,
            accounting: PayloadBudget::new(1024).unwrap(),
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
#[derive(Clone, Copy, Debug)]
enum HookStop {
    RelayDropped,
    ExchangeCancelled,
    DecisionDeadline,
}

impl HookStop {
    const EVERY: [Self; 3] = [
        Self::RelayDropped,
        Self::ExchangeCancelled,
        Self::DecisionDeadline,
    ];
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

impl StreamResponseHook for DropWitnessHook {
    fn process<'a>(
        &'a self,
        control: StreamResponseMessageControl<'a>,
        _message: StreamResponseMessage<'a>,
    ) -> BoxFuture<'a, StreamResponseDecision> {
        let witness = TokenAtDrop {
            token: control.cancellation_handle(),
            cancelled_at_drop: Arc::clone(&self.0),
        };
        Box::pin(async move {
            let _witness = witness;
            std::future::pending().await
        })
    }
}

/// The token is cancelled before the hook future is dropped, however the
/// invocation ends before the hook has decided.
#[tokio::test(start_paused = true)]
async fn a_message_hook_future_is_dropped_only_after_its_token_was_cancelled() {
    for ends in HookStop::EVERY {
        let seen = Arc::new(Mutex::new(None));
        let cancellation = ForwardingCancellation::new();
        let budget = Duration::from_secs(30);
        let limits = StreamResponseLimits::new(1024, 1024, 2048, 16, 1024).unwrap();
        let binding = StreamResponseBinding::new(
            StreamResponseBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: None,
                decision_budget: budget,
                on_failure: StreamResponseFailureAction::Error,
            },
            limits,
        )
        .unwrap();
        let relay = StreamResponseRelay::new(
            framing(StreamFramingProfile::Grpc, StreamMessageEncoding::Identity),
            limits,
            binding,
            Arc::new(DropWitnessHook(Arc::clone(&seen))),
            cancellation.clone(),
            StreamResponseAdmission::new(1, 64 * 1024).unwrap(),
            source_attempt(),
            StreamResponseSequence::after_head(0).unwrap(),
        );
        let mut source = Source::new([data(envelope(0, b"held")), StreamResponseSourceItem::End]);
        let mut sink = Sink::default();
        let mut running = Box::pin(relay.run(&mut source, &mut sink, None));
        assert!(poll_hook_once(&mut running).is_pending());
        assert_eq!(*seen.lock().unwrap(), None, "{ends:?}: the hook is running");
        match ends {
            HookStop::RelayDropped => drop(running),
            HookStop::ExchangeCancelled => {
                cancellation.cancel();
                assert!(poll_hook_once(&mut running).is_ready(), "{ends:?}");
            }
            HookStop::DecisionDeadline => {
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

/// Keeps the cancellation token it was given and retains the message.
struct TokenKeepingRetainHook(Arc<Mutex<Option<ForwardingCancellation>>>);

impl StreamResponseHook for TokenKeepingRetainHook {
    fn process<'a>(
        &'a self,
        control: StreamResponseMessageControl<'a>,
        _message: StreamResponseMessage<'a>,
    ) -> BoxFuture<'a, StreamResponseDecision> {
        *self.0.lock().unwrap() = Some(control.cancellation_handle());
        Box::pin(std::future::ready(StreamResponseDecision::Continue(
            StreamResponseContinuation::new(StreamResponseContent::Retain, None),
        )))
    }
}

#[tokio::test]
async fn the_token_of_a_message_hook_that_returned_is_cancelled() {
    let kept = Arc::new(Mutex::new(None));
    let limits = StreamResponseLimits::new(1024, 1024, 2048, 16, 1024).unwrap();
    let binding = StreamResponseBinding::new(
        StreamResponseBindingInput {
            on_capacity: crate::CapacityAction::Error,
            max_replacement_bytes: None,
            decision_budget: Duration::from_secs(30),
            on_failure: StreamResponseFailureAction::Error,
        },
        limits,
    )
    .unwrap();
    let relay = StreamResponseRelay::new(
        framing(StreamFramingProfile::Grpc, StreamMessageEncoding::Identity),
        limits,
        binding,
        Arc::new(TokenKeepingRetainHook(Arc::clone(&kept))),
        ForwardingCancellation::new(),
        StreamResponseAdmission::new(1, 64 * 1024).unwrap(),
        source_attempt(),
        StreamResponseSequence::after_head(0).unwrap(),
    );
    let mut source = Source::new([data(envelope(0, b"kept")), StreamResponseSourceItem::End]);
    let mut sink = Sink::default();
    let report = relay.run(&mut source, &mut sink, None).await.unwrap();
    assert_eq!(report.delivered_messages(), 1);

    // The token of a message ends with the decision on that message.
    let token = kept.lock().unwrap().take().expect("the hook was called");
    assert!(
        token.is_cancelled(),
        "the token of a hook that returned stayed live"
    );
}

async fn wait_for_cancelled_response_progress(mut ready: impl FnMut() -> bool) {
    for _ in 0..1024 {
        if ready() {
            return;
        }
        tokio::task::yield_now().await;
    }
    assert!(ready(), "passive response worker made no expected progress");
}

#[allow(clippy::too_many_lines)]
async fn check_cancelled_response_wait(stop: &str) {
    let capacity = 1024 * 1024;
    let pool = crate::StreamRequestObservationAdmission::new(1, capacity).unwrap();
    let records = Arc::new(Mutex::new(Observer::default()));
    let cancellation = ForwardingCancellation::new();
    let retirement = Arc::new(ForwardingCancellation::new());
    if stop == "idle" {
        cancellation
            .link_identity_lifetime(crate::HttpIdentityLifetime::from_retirement_for_test(
                retirement.clone(),
            ))
            .unwrap();
    }
    let response_cancellation = cancellation.response_scope();
    let headers = [header("content-type", b"application/grpc")];
    let mut tap = StreamResponseObservationProcessing::new(
        StreamFramingProfile::Grpc,
        StreamResponseLimits::new(1024, 1024, 2048, 16, 1024).unwrap(),
        Arc::new(pool.clone()),
        Box::new(SharedPassiveObserver(Arc::clone(&records))),
    )
    .attach(
        &headers,
        SourceAttemptId::upstream(1).unwrap(),
        StreamResponseSequence::after_head(0).unwrap(),
        response_cancellation.clone(),
    );
    let (signal, publication) = crate::response_observation::passive_response_publication();
    let (queued_signal, queued_publication) =
        crate::response_observation::passive_response_publication();
    match stop {
        "idle" => {}
        "publication" => {
            tap.try_data(
                Arc::new(Zeroizing::new(b"\0\0\0\0\x04held".to_vec())),
                publication,
            );
            wait_for_cancelled_response_progress(|| {
                !records.lock().unwrap().source_messages.is_empty()
            })
            .await;
            tap.try_data(
                Arc::new(Zeroizing::new(b"\0\0\0\0\x06queued".to_vec())),
                queued_publication,
            );
            assert!(pool.available_permits().1 < capacity);
        }
        "source" => {
            drop(tap.items.take());
        }
        "delivery" => {
            tap.source_complete(ForwardingSourceOutcome::Complete);
            wait_for_cancelled_response_progress(|| {
                !records.lock().unwrap().source_complete.is_empty()
            })
            .await;
        }
        _ => unreachable!(),
    }
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert_eq!(pool.available_permits().0, 0);
    assert_eq!(
        records.lock().unwrap().delivery_complete,
        Vec::<StreamResponseDeliveryCompletion>::new()
    );
    if stop == "idle" {
        retirement.cancel();
    } else {
        response_cancellation.cancel();
    }
    wait_for_cancelled_response_progress(|| {
        let (slots, bytes) = pool.available_permits();
        slots == 1 && bytes == capacity && Arc::strong_count(&records) == 1
    })
    .await;
    assert!(
        tap.items
            .as_ref()
            .is_none_or(tokio::sync::mpsc::Sender::is_closed)
    );
    let records = records.lock().unwrap();
    assert_eq!(records.source_complete.len(), 1);
    assert_eq!(records.delivery_complete.len(), 1);
    signal.finish(false);
    queued_signal.finish(false);
}

// Compressed messages the observer has already received are still decoded
// and observed when the response is cancelled (here by identity retirement)
// before the observer catches up. Decoding is bounded work and is not
// interrupted. A blocking-pool backlog makes the lag deterministic.
#[test]
fn passive_response_observes_received_compressed_messages_after_cancellation() {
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
    let records = Arc::new(Mutex::new(Observer::default()));
    let payloads = [b"first".to_vec(), b"second".to_vec(), b"third".to_vec()];
    runtime.block_on(async {
        started.await.unwrap();
        let cancellation = ForwardingCancellation::new();
        let retirement = Arc::new(ForwardingCancellation::new());
        cancellation
            .link_identity_lifetime(crate::HttpIdentityLifetime::from_retirement_for_test(
                retirement.clone(),
            ))
            .unwrap();
        let mut tap = StreamResponseObservationProcessing::new(
            StreamFramingProfile::Grpc,
            StreamResponseLimits::new(1024, 1024, 2048, 16, 1024).unwrap(),
            Arc::new(crate::StreamRequestObservationAdmission::new(1, 1024 * 1024).unwrap()),
            Box::new(SharedPassiveObserver(Arc::clone(&records))),
        )
        .attach(
            &[
                header("content-type", b"application/grpc"),
                header("grpc-encoding", b"gzip"),
            ],
            SourceAttemptId::upstream(1).unwrap(),
            StreamResponseSequence::after_head(0).unwrap(),
            cancellation.response_scope(),
        );
        for payload in &payloads {
            let (signal, publication) = crate::response_observation::passive_response_publication();
            tap.try_data(
                Arc::new(Zeroizing::new(envelope(1, &gzip(payload)))),
                publication,
            );
            signal.finish(true);
        }
        tap.source_complete(ForwardingSourceOutcome::Complete);
        tap.delivery_complete(StreamResponseDeliveryOutcome::Delivered);
        // The observer reaches its first decode, queued behind the blocker.
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            records.lock().unwrap().source_messages,
            Vec::<(u64, StreamResponseMessageKind, Vec<u8>)>::new()
        );
        retirement.cancel();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    });
    drop(release);
    runtime.block_on(blocker).unwrap();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            while records.lock().unwrap().delivery_complete.is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the passive response observer did not finish");
    });
    let records = records.lock().unwrap();
    let observed: Vec<Vec<u8>> = records
        .source_messages
        .iter()
        .map(|(_, _, payload)| payload.clone())
        .collect();
    assert_eq!(observed, payloads);
    assert_eq!(records.source_complete.len(), 1);
    assert_eq!(
        records.source_complete[0].integrity(),
        ObservationIntegrity::Complete
    );
    assert_eq!(records.delivery_complete.len(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn passive_response_idle_feed_ends_on_identity_retirement() {
    check_cancelled_response_wait("idle").await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_response_publication_wait_ends_on_cancellation() {
    check_cancelled_response_wait("publication").await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_response_source_wait_ends_on_cancellation() {
    check_cancelled_response_wait("source").await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_response_final_delivery_wait_ends_on_cancellation() {
    check_cancelled_response_wait("delivery").await;
}

// A publication whose first byte reached the transport has crossed the
// publication boundary. When cancellation ends the observer's wait before
// the delivery task reports, the message is a failed delivery, never an
// unpublished one. A message whose publication never began stays unpublished.
async fn check_started_response_publication_stays_published(retire: bool) {
    let records = Arc::new(Mutex::new(Observer {
        effective_mode: Some(StreamResponseEffectiveMode::Content),
        ..Observer::default()
    }));
    let exchange = ForwardingCancellation::new();
    let retirement = Arc::new(ForwardingCancellation::new());
    exchange
        .link_identity_lifetime(crate::HttpIdentityLifetime::from_retirement_for_test(
            retirement.clone(),
        ))
        .unwrap();
    let response_cancellation = exchange.response_scope();
    let mut tap = StreamResponseObservationProcessing::new(
        StreamFramingProfile::Grpc,
        StreamResponseLimits::new(1024, 1024, 2048, 16, 1024).unwrap(),
        Arc::new(crate::StreamRequestObservationAdmission::new(1, 1024 * 1024).unwrap()),
        Box::new(SharedPassiveObserver(Arc::clone(&records))),
    )
    .attach(
        &[header("content-type", b"application/grpc")],
        SourceAttemptId::upstream(1).unwrap(),
        StreamResponseSequence::after_head(0).unwrap(),
        response_cancellation.clone(),
    );
    let (started_signal, started) = crate::response_observation::passive_response_publication();
    let (queued_signal, queued) = crate::response_observation::passive_response_publication();
    tap.try_data(
        Arc::new(Zeroizing::new(b"\0\0\0\0\x07started".to_vec())),
        started,
    );
    // The transport wrote the first byte of the first message downstream.
    started_signal.downstream_first_byte().written();
    // The observer has seen the message and waits for its publication.
    wait_for_cancelled_response_progress(|| records.lock().unwrap().source_messages.len() == 1)
        .await;
    tap.try_data(
        Arc::new(Zeroizing::new(b"\0\0\0\0\x06queued".to_vec())),
        queued,
    );
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        records.lock().unwrap().views,
        Vec::<StreamResponseViewCompletion>::new()
    );

    if retire {
        retirement.cancel();
    } else {
        response_cancellation.cancel();
    }
    wait_for_cancelled_response_progress(|| !records.lock().unwrap().delivery_complete.is_empty())
        .await;
    // The delivery task woken by the same cancellation reports only now.
    started_signal.finish(false);
    queued_signal.finish(false);

    let records = records.lock().unwrap();
    assert_eq!(
        records
            .views
            .iter()
            .map(|view| (view.source_sequence(), view.outcome()))
            .collect::<Vec<_>>(),
        [
            (1, StreamResponseViewOutcome::DeliveryFailed),
            (2, StreamResponseViewOutcome::NotPublished),
        ],
        "retire={retire}"
    );
    assert_eq!(records.delivery_complete.len(), 1);
    assert_eq!(records.delivery_complete[0].delivered_messages(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn passive_response_started_publication_stays_published_after_cancellation() {
    check_started_response_publication_stays_published(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_response_started_publication_stays_published_after_identity_retirement() {
    check_started_response_publication_stays_published(true).await;
}
