use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

use super::*;
use crate::PublicationFenceOutcome;

#[tokio::test]
async fn event_control_owned_cancellation_preserves_sticky_identity() {
    let cancellation = ForwardingCancellation::new();
    let block = EventBlock {
        data: String::new(),
        has_data: false,
        event_type: None,
        id: None,
        retry: None,
        comments: Vec::new(),
        has_recognized_line: false,
        source_wire_bytes: 0,
        storage: EventStorage::new(None),
    };
    let control = SseResponseEventControl {
        block: &block,
        limits: limits(),
        max_replacement_bytes: None,
        accounting: PayloadBudget::new(1024).unwrap(),
        budget: std::time::Duration::from_secs(1),
        cancellation: &cancellation,
    };
    let owned = control.cancellation_handle();

    assert!(!owned.is_cancelled());
    cancellation.cancel();
    owned.cancelled().await;
    assert!(owned.is_cancelled());
}

#[test]
fn replacement_preview_includes_serialized_metadata_and_line_overhead() {
    let cancellation = ForwardingCancellation::new();
    let budget = PayloadBudget::new(1024).unwrap();
    let block = EventBlock {
        data: "old".into(),
        has_data: true,
        event_type: None,
        id: Some("identifier".into()),
        retry: None,
        comments: vec!["comment".into()],
        has_recognized_line: true,
        source_wire_bytes: 0,
        storage: EventStorage::new(None),
    };
    let mut control = SseResponseEventControl {
        block: &block,
        limits: SseResponseLimits::new(64, 16, 40).unwrap(),
        max_replacement_bytes: Some(64),
        accounting: budget.clone(),
        budget: Duration::from_secs(1),
        cancellation: &cancellation,
    };
    assert!(control.validate_replacement_bytes(0, b"valid").is_ok());
    for (revision, data) in [
        (1, b"valid".as_slice()),
        (0, b"012345678901".as_slice()),
        (0, b"one\ntwo\nthree".as_slice()),
        (0, b"bad\rline".as_slice()),
        (0, &[0xff]),
    ] {
        assert!(control.validate_replacement_bytes(revision, data).is_err());
    }
    control.max_replacement_bytes = None;
    assert!(control.validate_replacement_bytes(0, b"valid").is_err());
    assert_eq!(budget.used_bytes(), 0);
}

type SeenEvent = (u64, String, Option<String>, Option<String>);
type SeenEvents = Arc<Mutex<Vec<SeenEvent>>>;

struct Chunks {
    chunks: VecDeque<Vec<u8>>,
    polls: Arc<AtomicUsize>,
}

impl Chunks {
    fn new(chunks: impl IntoIterator<Item = Vec<u8>>) -> (Self, Arc<AtomicUsize>) {
        let polls = Arc::new(AtomicUsize::new(0));
        (
            Self {
                chunks: chunks.into_iter().collect(),
                polls: Arc::clone(&polls),
            },
            polls,
        )
    }
}

impl SseResponseSource for Chunks {
    fn next_chunk(
        &mut self,
        _max_bytes: usize,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, RuntimeError>> {
        self.polls.fetch_add(1, Ordering::AcqRel);
        let next = self.chunks.pop_front();
        Box::pin(async move { Ok(next) })
    }

    fn finish(&mut self) -> BoxFuture<'_, Result<Option<Vec<HeaderField>>, RuntimeError>> {
        Box::pin(async { Ok(None) })
    }
}

#[derive(Clone, Copy)]
enum WriteMode {
    Complete,
    FailBefore,
    FailAfter,
}

struct RecordingSink {
    output: Arc<Mutex<Vec<u8>>>,
    mode: WriteMode,
    terminated: Arc<Mutex<Vec<SseResponseRelayErrorKind>>>,
    finished: Arc<AtomicUsize>,
}

impl RecordingSink {
    fn new(mode: WriteMode) -> Self {
        Self {
            output: Arc::new(Mutex::new(Vec::new())),
            mode,
            terminated: Arc::new(Mutex::new(Vec::new())),
            finished: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        self.output.lock().unwrap().clone()
    }
}

impl SseResponseSink for RecordingSink {
    fn publish_event<'a>(
        &'a mut self,
        bytes: &'a [u8],
        publication: &'a SseResponseEventPublication,
    ) -> BoxFuture<'a, Result<(), RuntimeError>> {
        let output = Arc::clone(&self.output);
        let mode = self.mode;
        Box::pin(async move {
            match mode {
                WriteMode::Complete => {
                    publication.first_byte_written();
                    output.lock().unwrap().extend_from_slice(bytes);
                    Ok(())
                }
                WriteMode::FailBefore => Err(RuntimeError::InvalidInput),
                WriteMode::FailAfter => {
                    publication.first_byte_written();
                    output.lock().unwrap().push(bytes[0]);
                    Err(RuntimeError::InvalidInput)
                }
            }
        })
    }

    fn publish_unprocessed<'a>(
        &'a mut self,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<(), RuntimeError>> {
        let output = Arc::clone(&self.output);
        Box::pin(async move {
            output.lock().unwrap().extend_from_slice(bytes);
            Ok(())
        })
    }

    fn finish(
        &mut self,
        _trailers: Option<Vec<HeaderField>>,
    ) -> BoxFuture<'_, Result<(), RuntimeError>> {
        self.finished.fetch_add(1, Ordering::AcqRel);
        Box::pin(async { Ok(()) })
    }

    fn terminate(&mut self, reason: SseResponseRelayErrorKind) {
        self.terminated.lock().unwrap().push(reason);
    }
}

struct RetainHook {
    seen: SeenEvents,
}

impl RetainHook {
    fn new() -> (Arc<Self>, SeenEvents) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        (
            Arc::new(Self {
                seen: Arc::clone(&seen),
            }),
            seen,
        )
    }
}

impl SseResponseHook for RetainHook {
    fn process<'a>(
        &'a self,
        _control: SseResponseEventControl<'a>,
        event: SseResponseEvent<'a>,
    ) -> BoxFuture<'a, SseResponseDecision> {
        self.seen.lock().unwrap().push((
            event.sequence(),
            event.data().to_owned(),
            event.event_type().map(str::to_owned),
            event.id().map(str::to_owned),
        ));
        Box::pin(async {
            SseResponseDecision::Continue(SseResponseContinuation::new(
                SseResponseContent::Retain,
                None,
            ))
        })
    }
}

struct DecisionHook(Mutex<Option<SseResponseDecision>>);

impl SseResponseHook for DecisionHook {
    fn process<'a>(
        &'a self,
        _control: SseResponseEventControl<'a>,
        _event: SseResponseEvent<'a>,
    ) -> BoxFuture<'a, SseResponseDecision> {
        let decision = self.0.lock().unwrap().take().unwrap();
        Box::pin(async move { decision })
    }
}

fn limits() -> SseResponseLimits {
    SseResponseLimits::new(4_096, 1_024, 4_096).unwrap()
}

fn binding(replacement: Option<usize>, on_failure: SseResponseFailureAction) -> SseResponseBinding {
    SseResponseBinding::new(
        SseResponseBindingInput {
            on_capacity: crate::CapacityAction::Error,
            max_replacement_bytes: replacement,
            decision_budget: Duration::from_secs(1),
            on_failure,
        },
        limits(),
    )
    .unwrap()
}

fn admission() -> SseResponseAdmission {
    SseResponseAdmission::new(8, 1024 * 1024).unwrap()
}

fn source_attempt() -> SourceAttemptId {
    SourceAttemptId::upstream(1).unwrap()
}

fn sequence() -> SseResponseSequence {
    SseResponseSequence::after_head(0).unwrap()
}

#[derive(Default)]
struct LinkageState {
    hook: Vec<(SourceAttemptId, u64)>,
    source: Vec<(SourceAttemptId, u64)>,
    effective_tokens: Vec<(u64, u64)>,
    operations: BTreeMap<u64, u64>,
    views: Vec<SseResponseViewCompletion>,
    completion: Option<SseResponseSourceCompletion>,
}

struct LinkageHook(Arc<Mutex<LinkageState>>);

impl SseResponseHook for LinkageHook {
    fn process<'a>(
        &'a self,
        _control: SseResponseEventControl<'a>,
        event: SseResponseEvent<'a>,
    ) -> BoxFuture<'a, SseResponseDecision> {
        let state = Arc::clone(&self.0);
        Box::pin(async move {
            let sequence = event.sequence();
            let deny = event.data() == "deny";
            {
                let mut state = state.lock().unwrap();
                state.hook.push((event.source_attempt_id(), sequence));
                assert!(
                    state
                        .operations
                        .insert(sequence, sequence + 1_000)
                        .is_none()
                );
            }
            tokio::task::yield_now().await;
            if deny {
                SseResponseDecision::Deny
            } else {
                SseResponseDecision::Continue(SseResponseContinuation::new(
                    SseResponseContent::Retain,
                    None,
                ))
            }
        })
    }
}

struct LinkageObservation(Arc<Mutex<LinkageState>>);

impl SseResponseObservation for LinkageObservation {
    fn try_source_event(&mut self, event: SseResponseEvent<'_>) -> ObservationDelivery {
        self.0
            .lock()
            .unwrap()
            .source
            .push((event.source_attempt_id(), event.sequence()));
        ObservationDelivery::Accepted
    }

    fn effective_mode(&self) -> Option<SseResponseEffectiveMode> {
        Some(SseResponseEffectiveMode::MetadataOnly)
    }

    fn try_effective_event(
        &mut self,
        event: SseResponseEffectiveEvent<'_>,
    ) -> (ObservationDelivery, Option<Box<dyn PublicationFence>>) {
        let mut state = self.0.lock().unwrap();
        let operation = state.operations[&event.source_sequence()];
        state
            .effective_tokens
            .push((event.source_sequence(), operation));
        (ObservationDelivery::Accepted, None)
    }

    fn view_complete(&mut self, completion: SseResponseViewCompletion) {
        let mut state = self.0.lock().unwrap();
        assert!(
            state
                .operations
                .remove(&completion.source_sequence())
                .is_some()
        );
        state.views.push(completion);
    }

    fn source_complete(&mut self, completion: SseResponseSourceCompletion) {
        let replaced = self.0.lock().unwrap().completion.replace(completion);
        assert!(replaced.is_none());
    }

    fn delivery_complete(&mut self, _completion: SseResponseDeliveryCompletion) {}
}

#[tokio::test]
async fn attempt_sequence_and_hook_effective_lineage_are_contiguous_and_race_free() {
    let attempt = SourceAttemptId::upstream(9).unwrap();
    let state = Arc::new(Mutex::new(LinkageState::default()));
    let hook = Arc::new(LinkageHook(Arc::clone(&state)));
    let mut observation = LinkageObservation(Arc::clone(&state));
    let (mut source, _) = Chunks::new([b"data:continue\n\ndata:deny\n\n".to_vec()]);
    let mut sink = RecordingSink::new(WriteMode::Complete);

    let error = SseResponseRelay::new(
        limits(),
        binding(None, SseResponseFailureAction::Error),
        hook,
        ForwardingCancellation::new(),
        admission(),
        attempt,
        SseResponseSequence::after_head(40).unwrap(),
    )
    .run(&mut source, &mut sink, Some(&mut observation))
    .await
    .unwrap_err();

    assert_eq!(error.kind(), SseResponseRelayErrorKind::Denied);
    let state = state.lock().unwrap();
    assert_eq!(state.hook, [(attempt, 41), (attempt, 42)]);
    assert_eq!(state.source, state.hook);
    assert_eq!(state.effective_tokens, [(41, 1_041)]);
    assert!(state.operations.is_empty());
    assert_eq!(state.views.len(), 2);
    assert_eq!(state.views[0].source_sequence(), 41);
    assert_eq!(state.views[1].source_sequence(), 42);
    let completion = state.completion.unwrap();
    assert_eq!(completion.source_attempt_id(), attempt);
    assert_eq!(completion.sequence(), 43);
    assert_eq!(completion.last_sequence(), Some(42));
}

#[tokio::test]
async fn exhausted_event_sequence_reserves_the_contiguous_source_terminal() {
    let attempt = SourceAttemptId::upstream(3).unwrap();
    let (hook, _) = RetainHook::new();
    let mut observation = RecordingObservation::default();
    let (mut source, _) = Chunks::new([b"data:unsequenced\n\n".to_vec()]);
    let mut sink = RecordingSink::new(WriteMode::Complete);

    let error = SseResponseRelay::new(
        limits(),
        binding(None, SseResponseFailureAction::Error),
        hook,
        ForwardingCancellation::new(),
        admission(),
        attempt,
        SseResponseSequence::after_head(u64::MAX - 2).unwrap(),
    )
    .run(&mut source, &mut sink, Some(&mut observation))
    .await
    .unwrap_err();

    assert_eq!(error.kind(), SseResponseRelayErrorKind::AtCapacity);
    assert_eq!(observation.source, [] as [String; 0]);
    let completion = observation.source_completion[0];
    assert_eq!(completion.source_attempt_id(), attempt);
    assert_eq!(completion.sequence(), u64::MAX - 1);
    assert_eq!(completion.last_sequence(), None);
    assert_eq!(completion.integrity(), ObservationIntegrity::Complete);
}

async fn relay_bytes(chunks: impl IntoIterator<Item = Vec<u8>>) -> (Vec<u8>, Vec<SeenEvent>) {
    let (mut source, _) = Chunks::new(chunks);
    let mut sink = RecordingSink::new(WriteMode::Complete);
    let (hook, seen) = RetainHook::new();
    SseResponseRelay::new(
        limits(),
        binding(None, SseResponseFailureAction::Error),
        hook,
        ForwardingCancellation::new(),
        admission(),
        source_attempt(),
        sequence(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap();
    let records = seen.lock().unwrap().clone();
    (sink.bytes(), records)
}

#[tokio::test]
async fn every_single_split_reconstructs_fields_and_logical_data() {
    let input = b"\xef\xbb\xbf: keep\r\nevent: update\rid: 7\nretry:20\nignored:value\ndata: one\r\ndata:two\n\n";
    let expected = b": keep\nevent:update\nid:7\nretry:20\ndata:one\ndata:two\n\n";
    for split in 1..input.len() {
        let (output, seen) = relay_bytes([input[..split].to_vec(), input[split..].to_vec()]).await;
        assert_eq!(output, expected, "split {split}");
        assert_eq!(
            seen,
            [(
                1,
                "one\ntwo".to_owned(),
                Some("update".to_owned()),
                Some("7".to_owned())
            )],
            "split {split}"
        );
    }
}

#[tokio::test]
async fn one_byte_chunks_keep_events_ordered_and_do_not_merge_boundaries() {
    let input = b"data:first\r\n\r\ndata:second\r\r";
    let chunks = input.iter().map(|byte| vec![*byte]).collect::<Vec<_>>();
    let (output, seen) = relay_bytes(chunks).await;
    assert_eq!(output, b"data:first\n\ndata:second\n\n");
    assert_eq!(
        seen.iter()
            .map(|record| (record.0, record.1.as_str()))
            .collect::<Vec<_>>(),
        [(1, "first"), (2, "second")]
    );
}

struct RecordingFence(Arc<Mutex<Vec<PublicationFenceOutcome>>>);

impl PublicationFence for RecordingFence {
    fn publication_outcome(self: Box<Self>, outcome: PublicationFenceOutcome) {
        self.0.lock().unwrap().push(outcome);
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct FanoutIntegrityState {
    source_data: Vec<String>,
    source_sequences: Vec<u64>,
    effective: Vec<(u64, u64, String)>,
    views: Vec<SseResponseViewCompletion>,
    sources: Vec<SseResponseSourceCompletion>,
    deliveries: Vec<SseResponseDeliveryCompletion>,
}

struct FanoutIntegrityObservation {
    state: Arc<Mutex<FanoutIntegrityState>>,
    drop_records: bool,
    fences: Option<Arc<Mutex<Vec<PublicationFenceOutcome>>>>,
}

impl SseResponseObservation for FanoutIntegrityObservation {
    fn try_source_event(&mut self, event: SseResponseEvent<'_>) -> ObservationDelivery {
        let mut state = self.state.lock().unwrap();
        state.source_data.push(event.data().to_owned());
        state.source_sequences.push(event.sequence());
        if self.drop_records {
            ObservationDelivery::Dropped
        } else {
            ObservationDelivery::Accepted
        }
    }

    fn effective_mode(&self) -> Option<SseResponseEffectiveMode> {
        Some(SseResponseEffectiveMode::Content)
    }

    fn try_effective_event(
        &mut self,
        event: SseResponseEffectiveEvent<'_>,
    ) -> (ObservationDelivery, Option<Box<dyn PublicationFence>>) {
        self.state.lock().unwrap().effective.push((
            event.source_sequence(),
            event.revision(),
            event.data().unwrap_or_default().to_owned(),
        ));
        let delivery = if self.drop_records {
            ObservationDelivery::Dropped
        } else {
            ObservationDelivery::Accepted
        };
        (
            delivery,
            self.fences.as_ref().map(|fences| {
                Box::new(RecordingFence(Arc::clone(fences))) as Box<dyn PublicationFence>
            }),
        )
    }

    fn view_complete(&mut self, completion: SseResponseViewCompletion) {
        self.state.lock().unwrap().views.push(completion);
    }

    fn source_complete(&mut self, completion: SseResponseSourceCompletion) {
        self.state.lock().unwrap().sources.push(completion);
    }

    fn delivery_complete(&mut self, completion: SseResponseDeliveryCompletion) {
        self.state.lock().unwrap().deliveries.push(completion);
    }
}

#[tokio::test]
async fn source_completion_owner_runs_when_its_capturing_future_is_dropped() {
    let state = Arc::new(Mutex::new(FanoutIntegrityState::default()));
    let observation = SseSourceCompletionOwner::new(
        Box::new(FanoutIntegrityObservation {
            state: Arc::clone(&state),
            drop_records: false,
            fences: None,
        }),
        source_attempt(),
    );
    let future = async move {
        drop(observation);
    };
    drop(future);
    let state = state.lock().unwrap();
    assert_eq!(state.sources.len(), 1);
    let completion = state.sources[0];
    assert_eq!(
        completion.outcome(),
        SseResponseSourceOutcome::PolicyCancelled
    );
    assert_eq!(completion.sequence(), 1);
    assert_eq!(completion.last_sequence(), None);
    assert_eq!(completion.integrity(), ObservationIntegrity::Complete);
    assert_eq!(completion.dropped_count(), 0);
}

#[test]
fn source_completion_owner_preserves_actual_loss_and_disarms_after_completion() {
    for explicitly_completed in [false, true] {
        let state = Arc::new(Mutex::new(FanoutIntegrityState::default()));
        let mut observation = SseSourceCompletionOwner::new(
            Box::new(FanoutIntegrityObservation {
                state: Arc::clone(&state),
                drop_records: true,
                fences: None,
            }),
            source_attempt(),
        );
        assert_eq!(
            observation.try_source_event(SseResponseEvent {
                source_attempt: source_attempt(),
                sequence: 1,
                revision: 0,
                data: "event",
                event_type: None,
                id: None,
                retry: None,
                comments: &[]
            }),
            ObservationDelivery::Dropped
        );
        if explicitly_completed {
            observation.source_complete(SseResponseSourceCompletion {
                source_attempt: source_attempt(),
                sequence: 2,
                outcome: SseResponseSourceOutcome::Complete,
                integrity: ObservationIntegrity::Gap,
                last_sequence: Some(1),
                dropped_count: 1,
                incomplete_event_discarded: false,
            });
        }
        drop(observation);
        let state = state.lock().unwrap();
        assert_eq!(state.sources.len(), 1);
        let completion = state.sources[0];
        assert_eq!(
            completion.outcome(),
            if explicitly_completed {
                SseResponseSourceOutcome::Complete
            } else {
                SseResponseSourceOutcome::PolicyCancelled
            }
        );
        assert_eq!(completion.sequence(), 2);
        assert_eq!(completion.last_sequence(), Some(1));
        assert_eq!(completion.integrity(), ObservationIntegrity::Gap);
        assert_eq!(completion.dropped_count(), 1);
    }
}

#[test]
fn active_and_passive_fanout_keep_integrity_independent() {
    let active = Arc::new(Mutex::new(FanoutIntegrityState::default()));
    let passive = Arc::new(Mutex::new(FanoutIntegrityState::default()));
    let mut fanout = FanoutSseObservation::new(
        Box::new(FanoutIntegrityObservation {
            state: Arc::clone(&active),
            drop_records: false,
            fences: None,
        }),
        Box::new(FanoutIntegrityObservation {
            state: Arc::clone(&passive),
            drop_records: true,
            fences: None,
        }),
    );
    assert_eq!(
        fanout.try_source_event(SseResponseEvent {
            source_attempt: source_attempt(),
            sequence: 1,
            revision: 0,
            data: "event",
            event_type: None,
            id: None,
            retry: None,
            comments: &[],
        }),
        ObservationDelivery::Accepted
    );
    assert_eq!(
        fanout
            .try_effective_event(SseResponseEffectiveEvent {
                source_sequence: 1,
                revision: 0,
                data: Some("event"),
                event_type: None,
                id: None,
                retry: None,
            })
            .0,
        ObservationDelivery::Accepted
    );
    fanout.view_complete(SseResponseViewCompletion {
        source_sequence: 1,
        outcome: SseResponseViewOutcome::Published,
        integrity: ObservationIntegrity::Complete,
        final_revision: 0,
    });
    fanout.source_complete(SseResponseSourceCompletion {
        source_attempt: source_attempt(),
        sequence: 2,
        outcome: SseResponseSourceOutcome::Complete,
        integrity: ObservationIntegrity::Complete,
        last_sequence: Some(1),
        dropped_count: 0,
        incomplete_event_discarded: false,
    });

    let active = active.lock().unwrap();
    assert_eq!(active.views[0].integrity(), ObservationIntegrity::Complete);
    assert_eq!(
        active.sources[0].integrity(),
        ObservationIntegrity::Complete
    );
    assert_eq!(active.sources[0].dropped_count(), 0);
    let passive = passive.lock().unwrap();
    assert_eq!(passive.views[0].integrity(), ObservationIntegrity::Gap);
    assert_eq!(passive.sources[0].integrity(), ObservationIntegrity::Gap);
    assert_eq!(passive.sources[0].dropped_count(), 1);
}

#[derive(Default)]
struct RecordingObservation {
    source: Vec<String>,
    effective: Vec<(u64, String)>,
    views: Vec<SseResponseViewCompletion>,
    source_completion: Vec<SseResponseSourceCompletion>,
    delivery: Vec<SseResponseDeliveryCompletion>,
    fence: Option<Arc<Mutex<Vec<PublicationFenceOutcome>>>>,
}

impl SseResponseObservation for RecordingObservation {
    fn try_source_event(&mut self, event: SseResponseEvent<'_>) -> ObservationDelivery {
        self.source.push(event.data().to_owned());
        ObservationDelivery::Accepted
    }

    fn effective_mode(&self) -> Option<SseResponseEffectiveMode> {
        Some(SseResponseEffectiveMode::Content)
    }

    fn try_effective_event(
        &mut self,
        event: SseResponseEffectiveEvent<'_>,
    ) -> (ObservationDelivery, Option<Box<dyn PublicationFence>>) {
        self.effective.push((
            event.revision(),
            event.data().unwrap_or_default().to_owned(),
        ));
        let fence = self.fence.as_ref().map(|outcomes| {
            Box::new(RecordingFence(Arc::clone(outcomes))) as Box<dyn PublicationFence>
        });
        (ObservationDelivery::Accepted, fence)
    }

    fn view_complete(&mut self, completion: SseResponseViewCompletion) {
        self.views.push(completion);
    }

    fn source_complete(&mut self, completion: SseResponseSourceCompletion) {
        self.source_completion.push(completion);
    }

    fn delivery_complete(&mut self, completion: SseResponseDeliveryCompletion) {
        self.delivery.push(completion);
    }
}

#[tokio::test]
async fn data_only_replacement_preserves_runtime_fields_and_crosses_both_fences() {
    let active_outcomes = Arc::new(Mutex::new(Vec::new()));
    let observation_outcomes = Arc::new(Mutex::new(Vec::new()));
    let decision = SseResponseDecision::Continue(SseResponseContinuation::new(
        SseResponseContent::Replace(test_replacement(0, b"new\nvalue".to_vec())),
        Some(Box::new(RecordingFence(Arc::clone(&active_outcomes)))),
    ));
    let hook = Arc::new(DecisionHook(Mutex::new(Some(decision))));
    let (mut source, _) = Chunks::new([b":c\nevent:e\nid:i\nretry:9\ndata:old\n\n".to_vec()]);
    let mut sink = RecordingSink::new(WriteMode::Complete);
    let mut observation = RecordingObservation {
        fence: Some(Arc::clone(&observation_outcomes)),
        ..RecordingObservation::default()
    };

    let report = SseResponseRelay::new(
        limits(),
        binding(Some(1_024), SseResponseFailureAction::Error),
        hook,
        ForwardingCancellation::new(),
        admission(),
        source_attempt(),
        sequence(),
    )
    .run(&mut source, &mut sink, Some(&mut observation))
    .await
    .unwrap();

    assert_eq!(report.published_events(), 1);
    assert_eq!(
        sink.bytes(),
        b":c\nevent:e\nid:i\nretry:9\ndata:new\ndata:value\n\n"
    );
    assert_eq!(observation.source, ["old"]);
    assert_eq!(observation.effective, [(1, "new\nvalue".to_owned())]);
    assert_eq!(observation.views.len(), 1);
    assert_eq!(
        observation.views[0].outcome(),
        SseResponseViewOutcome::Published
    );
    assert_eq!(observation.views[0].final_revision(), 1);
    assert_eq!(
        observation.source_completion[0].outcome(),
        SseResponseSourceOutcome::Complete
    );
    assert_eq!(
        observation.delivery[0].outcome(),
        SseResponseDeliveryOutcome::Delivered
    );
    assert_eq!(
        *active_outcomes.lock().unwrap(),
        [PublicationFenceOutcome::PublicationStarted]
    );
    assert_eq!(
        *observation_outcomes.lock().unwrap(),
        [PublicationFenceOutcome::PublicationStarted]
    );
}

#[tokio::test]
async fn write_failure_reports_exact_pre_and_post_event_fence_state() {
    for (mode, expected_started, expected_fence) in [
        (
            WriteMode::FailBefore,
            false,
            PublicationFenceOutcome::NotPublished,
        ),
        (
            WriteMode::FailAfter,
            true,
            PublicationFenceOutcome::PublicationStarted,
        ),
    ] {
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let decision = SseResponseDecision::Continue(SseResponseContinuation::new(
            SseResponseContent::Retain,
            Some(Box::new(RecordingFence(Arc::clone(&outcomes)))),
        ));
        let hook = Arc::new(DecisionHook(Mutex::new(Some(decision))));
        let (mut source, _) = Chunks::new([b"data:x\n\n".to_vec()]);
        let mut sink = RecordingSink::new(mode);
        let mut observation = RecordingObservation::default();
        let error = SseResponseRelay::new(
            limits(),
            binding(None, SseResponseFailureAction::Error),
            hook,
            ForwardingCancellation::new(),
            admission(),
            source_attempt(),
            sequence(),
        )
        .run(&mut source, &mut sink, Some(&mut observation))
        .await
        .unwrap_err();
        assert_eq!(error.kind(), SseResponseRelayErrorKind::SinkFailed);
        assert_eq!(error.current_event_publication_started(), expected_started);
        assert_eq!(*outcomes.lock().unwrap(), [expected_fence]);
        assert_eq!(
            observation.views[0].outcome(),
            if expected_started {
                SseResponseViewOutcome::Published
            } else {
                SseResponseViewOutcome::NotPublished
            }
        );
        assert_eq!(
            observation.delivery[0].outcome(),
            SseResponseDeliveryOutcome::Failed
        );
    }
}

#[tokio::test]
async fn malformed_utf8_and_oversize_units_terminate_before_current_bytes_publish() {
    let cases = [
        (
            SseResponseLimits::new(64, 16, 32).unwrap(),
            vec![b"data:".to_vec(), vec![0xff], b"\n\n".to_vec()],
            SseResponseRelayErrorKind::MalformedUtf8,
        ),
        (
            SseResponseLimits::new(64, 5, 16).unwrap(),
            vec![b"data:xx\n\n".to_vec()],
            SseResponseRelayErrorKind::LineTooLarge,
        ),
        (
            SseResponseLimits::new(64, 12, 14).unwrap(),
            vec![b"data:1\ndata:2\n\n".to_vec()],
            SseResponseRelayErrorKind::EventTooLarge,
        ),
    ];
    for (limits, chunks, expected) in cases {
        let (mut source, _) = Chunks::new(chunks);
        let mut sink = RecordingSink::new(WriteMode::Complete);
        let (hook, _) = RetainHook::new();
        let binding = SseResponseBinding::new(
            SseResponseBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: None,
                decision_budget: Duration::from_secs(1),
                on_failure: SseResponseFailureAction::Error,
            },
            limits,
        )
        .unwrap();
        let error = SseResponseRelay::new(
            limits,
            binding,
            hook,
            ForwardingCancellation::new(),
            SseResponseAdmission::new(1, 4096).unwrap(),
            source_attempt(),
            sequence(),
        )
        .run(&mut source, &mut sink, None)
        .await
        .unwrap_err();
        assert_eq!(error.kind(), expected);
        assert!(!error.current_event_publication_started());
        assert_eq!(sink.bytes(), [] as [u8; 0]);
    }
}

#[tokio::test]
async fn eof_discards_unterminated_event_but_rejects_malformed_trailing_utf8() {
    let (output, seen) = relay_bytes([b"data:complete\n\ndata:discarded".to_vec()]).await;
    assert_eq!(output, b"data:complete\n\n");
    assert_eq!(seen.len(), 1);

    let (mut source, _) = Chunks::new([vec![b'd', b'a', b't', b'a', b':', 0xe2]]);
    let mut sink = RecordingSink::new(WriteMode::Complete);
    let (hook, _) = RetainHook::new();
    let error = SseResponseRelay::new(
        limits(),
        binding(None, SseResponseFailureAction::Error),
        hook,
        ForwardingCancellation::new(),
        admission(),
        source_attempt(),
        sequence(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap_err();
    assert_eq!(error.kind(), SseResponseRelayErrorKind::MalformedUtf8);
}

#[tokio::test]
async fn denial_suppresses_current_event_and_terminates_stream() {
    let hook = Arc::new(DecisionHook(Mutex::new(Some(SseResponseDecision::Deny))));
    let (mut source, _) = Chunks::new([b"data:secret\n\n".to_vec()]);
    let mut sink = RecordingSink::new(WriteMode::Complete);
    let mut observation = RecordingObservation::default();
    let error = SseResponseRelay::new(
        limits(),
        binding(None, SseResponseFailureAction::Error),
        hook,
        ForwardingCancellation::new(),
        admission(),
        source_attempt(),
        sequence(),
    )
    .run(&mut source, &mut sink, Some(&mut observation))
    .await
    .unwrap_err();
    assert_eq!(error.kind(), SseResponseRelayErrorKind::Denied);
    assert_eq!(sink.bytes(), [] as [u8; 0]);
    assert_eq!(
        *sink.terminated.lock().unwrap(),
        [SseResponseRelayErrorKind::Denied]
    );
    assert_eq!(observation.source, ["secret"]);
    assert_eq!(observation.effective, [] as [(u64, String); 0]);
    assert_eq!(observation.views.len(), 1);
    assert_eq!(
        observation.views[0].outcome(),
        SseResponseViewOutcome::NotPublished
    );
    assert_eq!(
        observation.source_completion[0].outcome(),
        SseResponseSourceOutcome::PolicyCancelled
    );
    assert_eq!(
        observation.delivery[0].outcome(),
        SseResponseDeliveryOutcome::PolicyDenied
    );
}

struct BlockingHook {
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl SseResponseHook for BlockingHook {
    fn process<'a>(
        &'a self,
        _control: SseResponseEventControl<'a>,
        _event: SseResponseEvent<'a>,
    ) -> BoxFuture<'a, SseResponseDecision> {
        Box::pin(async move {
            self.entered.notify_one();
            self.release.notified().await;
            SseResponseDecision::Continue(SseResponseContinuation::new(
                SseResponseContent::Retain,
                None,
            ))
        })
    }
}

#[tokio::test]
async fn held_event_backpressures_source_until_decision_and_publication() {
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let hook = Arc::new(BlockingHook {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    let (mut source, polls) =
        Chunks::new([b"data:first\n\n".to_vec(), b"data:second\n\n".to_vec()]);
    let sink = RecordingSink::new(WriteMode::Complete);
    let output = Arc::clone(&sink.output);
    let task = tokio::spawn(async move {
        let mut sink = sink;
        SseResponseRelay::new(
            limits(),
            binding(None, SseResponseFailureAction::Error),
            hook,
            ForwardingCancellation::new(),
            admission(),
            source_attempt(),
            sequence(),
        )
        .run(&mut source, &mut sink, None)
        .await
    });
    entered.notified().await;
    tokio::task::yield_now().await;
    assert_eq!(polls.load(Ordering::Acquire), 1);
    assert!(output.lock().unwrap().is_empty());
    release.notify_waiters();
    entered.notified().await;
    assert_eq!(polls.load(Ordering::Acquire), 2);
    release.notify_waiters();
    task.await.unwrap().unwrap();
    assert_eq!(*output.lock().unwrap(), b"data:first\n\ndata:second\n\n");
}

#[tokio::test]
async fn owner_cancellation_cancels_held_hook_and_releases_without_publication() {
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let hook = Arc::new(BlockingHook {
        entered: Arc::clone(&entered),
        release,
    });
    let cancellation = ForwardingCancellation::new();
    let cancel = cancellation.clone();
    let (mut source, _) = Chunks::new([b"data:held\n\n".to_vec()]);
    let sink = RecordingSink::new(WriteMode::Complete);
    let output = Arc::clone(&sink.output);
    let task = tokio::spawn(async move {
        let mut sink = sink;
        let mut observation = RecordingObservation::default();
        let result = SseResponseRelay::new(
            limits(),
            binding(None, SseResponseFailureAction::Error),
            hook,
            cancellation,
            admission(),
            source_attempt(),
            sequence(),
        )
        .run(&mut source, &mut sink, Some(&mut observation))
        .await;
        (result, observation)
    });
    entered.notified().await;
    cancel.cancel();
    let (result, observation) = task.await.unwrap();
    let error = result.unwrap_err();
    assert_eq!(error.kind(), SseResponseRelayErrorKind::Cancelled);
    assert!(!error.current_event_publication_started());
    assert!(output.lock().unwrap().is_empty());
    assert_eq!(
        observation.views[0].outcome(),
        SseResponseViewOutcome::NotPublished
    );
    assert_eq!(
        observation.delivery[0].outcome(),
        SseResponseDeliveryOutcome::Cancelled
    );
}

#[tokio::test]
async fn count_admission_rejects_before_polling_or_allocating_source() {
    let limits = limits();
    let admission = SseResponseAdmission::new(1, 1).unwrap();
    let _held = admission.try_acquire().unwrap();
    let (mut source, polls) = Chunks::new([b"data:x\n\n".to_vec()]);
    let mut sink = RecordingSink::new(WriteMode::Complete);
    let (hook, _) = RetainHook::new();
    let error = SseResponseRelay::new(
        limits,
        binding(None, SseResponseFailureAction::Error),
        hook,
        ForwardingCancellation::new(),
        admission,
        source_attempt(),
        sequence(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap_err();
    assert_eq!(error.kind(), SseResponseRelayErrorKind::AtCapacity);
    assert_eq!(polls.load(Ordering::Acquire), 0);
    assert_eq!(sink.bytes(), [] as [u8; 0]);
}

#[tokio::test]
async fn concrete_forwarding_body_adapter_processes_only_selected_sse() {
    let selected_body = ForwardingResponseBody::test_from_chunks(vec![
        b"event:x\r\ndata:hel".to_vec(),
        b"lo\r\n\r\n".to_vec(),
    ]);
    let mut selected_source = SseForwardingResponseSource::new(selected_body);
    let mut sink = RecordingSink::new(WriteMode::Complete);
    let (hook, seen) = RetainHook::new();
    SseResponseRelay::new(
        limits(),
        binding(None, SseResponseFailureAction::Error),
        hook,
        ForwardingCancellation::new(),
        admission(),
        source_attempt(),
        sequence(),
    )
    .run(&mut selected_source, &mut sink, None)
    .await
    .unwrap();
    assert_eq!(sink.bytes(), b"event:x\ndata:hello\n\n");
    assert_eq!(seen.lock().unwrap()[0].1, "hello");

    let mut unselected_body =
        ForwardingResponseBody::test_from_chunks(vec![b"data:raw\r\n\r\n".to_vec()]);
    let raw = std::future::poll_fn(|context| unselected_body.poll_data(context))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(raw.as_bytes(), b"data:raw\r\n\r\n");
    assert!(
        std::future::poll_fn(|context| unselected_body.poll_data(context))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        std::future::poll_fn(|context| unselected_body.poll_trailers(context))
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
fn binding_and_projection_reject_unbounded_shapes() {
    assert_eq!(
        SseResponseLimits::new(1, 8, 9),
        Err(RuntimeError::InvalidInput)
    );
    let limits = limits();
    assert!(matches!(
        SseResponseBinding::new(
            SseResponseBindingInput {
                on_capacity: crate::CapacityAction::Error,
                max_replacement_bytes: Some(0),
                decision_budget: Duration::from_secs(1),
                on_failure: SseResponseFailureAction::Error,
            },
            limits,
        ),
        Err(SseResponseBindingError::InvalidReplacementBound)
    ));
}

#[tokio::test]
async fn oversized_sse_line_fail_open_replays_exact_source_and_remainder() {
    let small = SseResponseLimits::new(64, 4, 16).unwrap();
    let input = b"data:oversized\n\ndata:ok\n\n".to_vec();
    let (mut source, _) = Chunks::new([input[..10].to_vec(), input[10..].to_vec()]);
    let mut sink = RecordingSink::new(WriteMode::Complete);
    let (hook, _) = RetainHook::new();
    let binding = SseResponseBinding::new(
        SseResponseBindingInput {
            on_capacity: crate::CapacityAction::Continue,
            max_replacement_bytes: None,
            decision_budget: Duration::from_secs(1),
            on_failure: SseResponseFailureAction::Continue,
        },
        small,
    )
    .unwrap();
    SseResponseRelay::new(
        small,
        binding,
        hook,
        ForwardingCancellation::new(),
        SseResponseAdmission::new(1, 64 * 1024).unwrap(),
        source_attempt(),
        sequence(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap();

    assert_eq!(sink.bytes(), input);
    assert_eq!(sink.finished.load(Ordering::Acquire), 1);
    assert!(sink.terminated.lock().unwrap().is_empty());
}

#[derive(Clone)]
struct PassiveQueueAdmission {
    maximum: usize,
    requested: Arc<AtomicUsize>,
    live: Arc<AtomicUsize>,
}

impl crate::PassiveObservationAdmission for PassiveQueueAdmission {
    fn try_acquire_slot(&self) -> Option<Box<dyn Send>> {
        Some(Box::new(()))
    }

    fn byte_accounting(&self) -> Arc<dyn crate::BodyStorageAccounting> {
        Arc::new(self.clone())
    }
}

impl crate::BodyStorageAccounting for PassiveQueueAdmission {
    fn try_charge(&self, bytes: usize) -> Result<(), crate::BodyStorageChargeError> {
        self.live
            .try_update(Ordering::AcqRel, Ordering::Acquire, |live| {
                let requested = live.checked_add(bytes)?;
                self.requested.fetch_max(requested, Ordering::AcqRel);
                (requested <= self.maximum).then_some(requested)
            })
            .map(|_| ())
            .map_err(|_| crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded)
    }

    fn allocation_failed(&self, _: usize) {
        panic!("unexpected allocator failure");
    }

    fn release(&self, bytes: usize) {
        self.live
            .try_update(Ordering::AcqRel, Ordering::Acquire, |live| {
                live.checked_sub(bytes)
            })
            .expect("balanced passive accounting release");
    }
}

fn passive_queue_tap(
    limits: SseResponseLimits,
    maximum: usize,
) -> (
    SseResponsePassiveTap,
    Arc<Mutex<FanoutIntegrityState>>,
    Arc<AtomicUsize>,
) {
    passive_queue_tap_with_headers(limits, maximum, &[])
}

fn passive_queue_tap_with_headers(
    limits: SseResponseLimits,
    maximum: usize,
    headers: &[HeaderField],
) -> (
    SseResponsePassiveTap,
    Arc<Mutex<FanoutIntegrityState>>,
    Arc<AtomicUsize>,
) {
    let state = Arc::new(Mutex::new(FanoutIntegrityState::default()));
    let requested = Arc::new(AtomicUsize::new(0));
    let tap = SseResponseObservationProcessing::new(
        limits,
        Arc::new(PassiveQueueAdmission {
            maximum,
            requested: Arc::clone(&requested),
            live: Arc::new(AtomicUsize::new(0)),
        }),
        Box::new(FanoutIntegrityObservation {
            state: Arc::clone(&state),
            drop_records: false,
            fences: None,
        }),
    )
    .attach(
        headers,
        source_attempt(),
        sequence(),
        ForwardingCancellation::new(),
    );
    (tap, state, requested)
}

fn enqueue_passive_chunk(tap: &mut SseResponsePassiveTap, bytes: Bytes) {
    let (signal, publication) = crate::response_observation::passive_response_publication();
    tap.try_chunk(bytes, publication);
    signal.finish(true);
}

async fn finish_passive_queue(
    mut tap: SseResponsePassiveTap,
    state: &Arc<Mutex<FanoutIntegrityState>>,
) {
    tap.source_complete(SseResponseSourceOutcome::Complete);
    tap.delivery_complete(SseResponseDeliveryOutcome::Delivered);
    tokio::time::timeout(Duration::from_secs(1), async {
        while state.lock().unwrap().sources.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[derive(Debug, Eq, PartialEq)]
struct PassiveFramingRecords {
    observation: FanoutIntegrityState,
    fences: Vec<PublicationFenceOutcome>,
}

async fn passive_framing_records(
    chunks: &[(Vec<u8>, bool)],
    headers: &[HeaderField],
) -> PassiveFramingRecords {
    let state = Arc::new(Mutex::new(FanoutIntegrityState::default()));
    let fences = Arc::new(Mutex::new(Vec::new()));
    let mut tap = SseResponseObservationProcessing::new(
        SseResponseLimits::new(512, 128, 4096).unwrap(),
        Arc::new(PassiveQueueAdmission {
            maximum: usize::MAX,
            requested: Arc::new(AtomicUsize::new(0)),
            live: Arc::new(AtomicUsize::new(0)),
        }),
        Box::new(FanoutIntegrityObservation {
            state: Arc::clone(&state),
            drop_records: false,
            fences: Some(Arc::clone(&fences)),
        }),
    )
    .attach(
        headers,
        source_attempt(),
        sequence(),
        ForwardingCancellation::new(),
    );
    for (bytes, delivered) in chunks {
        let (signal, publication) = crate::response_observation::passive_response_publication();
        tap.try_chunk(Bytes::copy_from_slice(bytes), publication);
        signal.finish(*delivered);
    }
    tap.source_complete(SseResponseSourceOutcome::Complete);
    tap.delivery_complete(if chunks.iter().all(|(_, delivered)| *delivered) {
        SseResponseDeliveryOutcome::Delivered
    } else {
        SseResponseDeliveryOutcome::Failed
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        while state.lock().unwrap().deliveries.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("passive source and delivery terminals must complete");
    let observation = state.lock().unwrap().clone();
    let fences = fences.lock().unwrap().clone();
    PassiveFramingRecords {
        observation,
        fences,
    }
}

fn assert_passive_framing_records(
    records: &PassiveFramingRecords,
    events: &[(&str, bool)],
    outcome: SseResponseDeliveryOutcome,
) {
    let count = u64::try_from(events.len()).unwrap();
    let expected = FanoutIntegrityState {
        source_data: events.iter().map(|(data, _)| (*data).to_owned()).collect(),
        source_sequences: (1..=count).collect(),
        effective: events
            .iter()
            .zip(1..)
            .map(|((data, _), sequence)| (sequence, 0, (*data).to_owned()))
            .collect(),
        views: events
            .iter()
            .zip(1..)
            .map(
                |((_, published), source_sequence)| SseResponseViewCompletion {
                    source_sequence,
                    outcome: if *published {
                        SseResponseViewOutcome::Published
                    } else {
                        SseResponseViewOutcome::NotPublished
                    },
                    integrity: ObservationIntegrity::Complete,
                    final_revision: 0,
                },
            )
            .collect(),
        sources: vec![SseResponseSourceCompletion {
            source_attempt: source_attempt(),
            sequence: count + 1,
            outcome: SseResponseSourceOutcome::Complete,
            integrity: ObservationIntegrity::Complete,
            last_sequence: (count != 0).then_some(count),
            dropped_count: 0,
            incomplete_event_discarded: false,
        }],
        deliveries: vec![SseResponseDeliveryCompletion {
            outcome,
            published_events: events
                .iter()
                .map(|(_, published)| u64::from(*published))
                .sum(),
        }],
    };
    assert_eq!(records.observation, expected);
    assert_eq!(
        records.fences,
        events
            .iter()
            .map(|(_, published)| if *published {
                PublicationFenceOutcome::PublicationStarted
            } else {
                PublicationFenceOutcome::NotPublished
            })
            .collect::<Vec<_>>()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn passive_sse_framing_extra_blank_lines_preserve_data_records() {
    let baseline = passive_framing_records(&[(b"data: x\n\n".to_vec(), true)], &[]).await;
    assert_passive_framing_records(
        &baseline,
        &[("x", true)],
        SseResponseDeliveryOutcome::Delivered,
    );
    for extra in [1, 2, 5] {
        let mut bytes = b"data: x\n\n".to_vec();
        bytes.extend(vec![b'\n'; extra]);
        for chunks in [
            vec![(bytes.clone(), true)],
            // Split the data event's terminating blank line across chunks.
            vec![(bytes[..8].to_vec(), true), (bytes[8..].to_vec(), true)],
        ] {
            assert_eq!(passive_framing_records(&chunks, &[]).await, baseline);
        }
        let encoded = gzip_sse_fixture(&bytes);
        for chunks in [
            vec![(encoded.clone(), true)],
            vec![
                (encoded[..10].to_vec(), true),
                (encoded[10..].to_vec(), true),
            ],
        ] {
            assert_eq!(
                passive_framing_records(&chunks, &[content_coding_header("gzip")]).await,
                baseline
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn passive_sse_framing_non_data_blocks_preserve_each_event_publication() {
    for (first, framing, second) in [
        (true, true, true),
        (true, false, false),
        (false, false, true),
    ] {
        let chunks = [
            // A data event and the start of a heartbeat share this chunk.
            (b"data: first\n\n: heartbeat\n".to_vec(), first),
            // Finish the heartbeat delimiter, then include an empty block.
            (b"\n\n".to_vec(), framing),
            (b"data: second\n\n".to_vec(), second),
        ];
        let records = passive_framing_records(&chunks, &[]).await;
        assert_passive_framing_records(
            &records,
            &[("first", first), ("second", second)],
            if first && framing && second {
                SseResponseDeliveryOutcome::Delivered
            } else {
                SseResponseDeliveryOutcome::Failed
            },
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn passive_sse_framing_non_data_only_stream_has_normal_terminals() {
    for delivered in [true, false] {
        let chunks = [
            (b"\n: heartbeat\n".to_vec(), delivered),
            (
                b"\n\nid: marker\nevent: update\nretry: 1\n\n".to_vec(),
                delivered,
            ),
        ];
        let records = passive_framing_records(&chunks, &[]).await;
        assert_passive_framing_records(
            &records,
            &[],
            if delivered {
                SseResponseDeliveryOutcome::Delivered
            } else {
                SseResponseDeliveryOutcome::Failed
            },
        );
    }
    let encoded = gzip_sse_fixture(b"\n: heartbeat\n\n\n");
    let records =
        passive_framing_records(&[(encoded, true)], &[content_coding_header("gzip")]).await;
    assert_passive_framing_records(&records, &[], SseResponseDeliveryOutcome::Delivered);
}

#[tokio::test(flavor = "current_thread")]
async fn passive_sse_framing_empty_data_field_remains_a_logical_event() {
    for gzip in [false, true] {
        let (bytes, headers) = if gzip {
            (
                gzip_sse_fixture(b"data:\n\n"),
                vec![content_coding_header("gzip")],
            )
        } else {
            (b"data:\n\n".to_vec(), Vec::new())
        };
        let records = passive_framing_records(&[(bytes, true)], &headers).await;
        assert_passive_framing_records(
            &records,
            &[("", true)],
            SseResponseDeliveryOutcome::Delivered,
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn passive_queue_retains_unscheduled_burst_with_charged_storage() {
    let limits = SseResponseLimits::new(64, 64, 1025).unwrap();
    assert_eq!(limits.passive_queue_capacity(), 17);
    let (mut tap, state, requested) = passive_queue_tap(limits, usize::MAX);
    let initial = requested.load(Ordering::Acquire);
    for _ in 0..17 {
        enqueue_passive_chunk(&mut tap, Bytes::from_static(b"data:x\n\n"));
    }
    assert_eq!(
        requested.load(Ordering::Acquire),
        initial + 17 * b"data:x\n\n".len()
    );
    assert_eq!(tap.chunks.as_ref().unwrap().capacity(), 0);
    finish_passive_queue(tap, &state).await;
    let state = state.lock().unwrap();
    assert_eq!(state.views.len(), 17);
    assert_eq!(state.sources[0].integrity(), ObservationIntegrity::Complete);
    assert_eq!(state.sources[0].dropped_count(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn passive_queue_overflow_permanently_records_gap() {
    let limits = SseResponseLimits::new(64, 64, 128).unwrap();
    let capacity = limits.passive_queue_capacity();
    let (mut tap, state, _) = passive_queue_tap(limits, usize::MAX);
    for _ in 0..=capacity {
        enqueue_passive_chunk(&mut tap, Bytes::from_static(b"data:x\n\n"));
    }
    assert!(tap.chunks.is_none());
    enqueue_passive_chunk(&mut tap, Bytes::from_static(b"data:later\n\n"));
    finish_passive_queue(tap, &state).await;
    let state = state.lock().unwrap();
    assert_eq!(state.views.len(), capacity);
    assert_eq!(state.sources[0].integrity(), ObservationIntegrity::Gap);
    assert_eq!(state.sources[0].dropped_count(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn passive_queue_rejects_oversize_and_malformed_chunks() {
    let limits = SseResponseLimits::new(64, 8, 32).unwrap();
    for bytes in [
        Bytes::from(vec![b'x'; 65]),
        Bytes::from_static(b"data:too-long\n\n"),
    ] {
        let oversized = bytes.len() > 64;
        let (mut tap, state, _) = passive_queue_tap(limits, usize::MAX);
        enqueue_passive_chunk(&mut tap, bytes);
        if oversized {
            assert!(tap.chunks.is_none());
        }
        enqueue_passive_chunk(&mut tap, Bytes::from_static(b"data:x\n\n"));
        finish_passive_queue(tap, &state).await;
        let state = state.lock().unwrap();
        assert_eq!(
            state.views,
            [] as [crate::sse_response::SseResponseViewCompletion; 0]
        );
        assert_eq!(state.sources[0].integrity(), ObservationIntegrity::Gap);
        assert_eq!(state.sources[0].dropped_count(), 1);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn passive_queue_admission_failure_retains_no_chunks() {
    let limits = SseResponseLimits::new(64, 64, 128).unwrap();
    let (mut tap, state, requested) = passive_queue_tap(limits, 0);
    assert!(tap.chunks.is_none());
    enqueue_passive_chunk(&mut tap, Bytes::from_static(b"data:x\n\n"));
    assert!(requested.load(Ordering::Acquire) > 0);
    finish_passive_queue(tap, &state).await;
    let state = state.lock().unwrap();
    assert_eq!(
        state.views,
        [] as [crate::sse_response::SseResponseViewCompletion; 0]
    );
    assert_eq!(state.sources[0].integrity(), ObservationIntegrity::Gap);
    assert_eq!(state.sources[0].dropped_count(), 1);
}

#[test]
fn passive_queue_capacity_is_bounded_at_both_extremes() {
    assert_eq!(
        SseResponseLimits::new(64, 8, 32)
            .unwrap()
            .passive_queue_capacity(),
        16
    );
    assert_eq!(
        SseResponseLimits::new(1, 8, 4096)
            .unwrap()
            .passive_queue_capacity(),
        256
    );
}

#[test]
fn passive_queue_fixed_metadata_is_independent_of_semantic_maximum() {
    let small = SseResponseLimits::new(128, 64, 256).unwrap();
    let large = SseResponseLimits::new(128 * 1024, 64 * 1024, 256 * 1024).unwrap();
    assert_eq!(
        small.passive_queue_capacity(),
        large.passive_queue_capacity()
    );
    assert_eq!(
        small.passive_state_projection(),
        large.passive_state_projection()
    );
}

fn gzip_sse_fixture(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn content_coding_header(coding: &str) -> HeaderField {
    HeaderField::new(
        http_access_types::HeaderName::new("content-encoding".to_owned()).unwrap(),
        http_access_types::HeaderValue::new(coding.as_bytes().to_vec()).unwrap(),
    )
}

#[tokio::test(flavor = "current_thread")]
async fn passive_gzip_sse_decodes_bytewise_header_body_and_trailer() {
    let limits = SseResponseLimits::new(1, 128, 256).unwrap();
    let (mut tap, state, _) =
        passive_queue_tap_with_headers(limits, usize::MAX, &[content_coding_header("gzip")]);
    let fixture = gzip_sse_fixture(b"data:first\n\ndata:second\n\n");
    assert!(fixture.len() <= limits.passive_queue_capacity());
    for byte in fixture {
        enqueue_passive_chunk(&mut tap, Bytes::from(vec![byte]));
    }
    finish_passive_queue(tap, &state).await;
    let state = state.lock().unwrap();
    assert_eq!(state.source_data, ["first", "second"]);
    assert_eq!(state.views.len(), 2);
    assert_eq!(state.sources[0].integrity(), ObservationIntegrity::Complete);
}

#[tokio::test(flavor = "current_thread")]
async fn passive_gzip_sse_decodes_multiple_members_and_many_events() {
    let limits = SseResponseLimits::new(512, 128, 8192).unwrap();
    let (mut tap, state, _) =
        passive_queue_tap_with_headers(limits, usize::MAX, &[content_coding_header("gzip")]);
    let mut fixture = gzip_sse_fixture(b"data:first\n\n");
    fixture.extend(gzip_sse_fixture(&b"data:repeat\n\n".repeat(128)));
    assert!(fixture.len() <= limits.max_source_chunk_bytes());
    enqueue_passive_chunk(&mut tap, Bytes::from(fixture));
    finish_passive_queue(tap, &state).await;
    let state = state.lock().unwrap();
    assert_eq!(state.source_data.len(), 129);
    assert_eq!(state.source_data[0], "first");
    assert!(state.source_data[1..].iter().all(|data| data == "repeat"));
    assert_eq!(state.views.len(), 129);
    assert_eq!(state.sources[0].integrity(), ObservationIntegrity::Complete);
}

#[tokio::test(flavor = "current_thread")]
async fn passive_gzip_sse_reports_corrupt_or_truncated_tail_after_valid_prefix() {
    let limits = SseResponseLimits::new(1, 128, 256).unwrap();
    for corrupt_crc in [false, true] {
        let (mut tap, state, _) =
            passive_queue_tap_with_headers(limits, usize::MAX, &[content_coding_header("gzip")]);
        let mut fixture = gzip_sse_fixture(b"data:prefix\n\n");
        if corrupt_crc {
            let crc_offset = fixture.len() - 8;
            fixture[crc_offset] ^= 1;
        } else {
            fixture.truncate(fixture.len() - 4);
        }
        for byte in fixture {
            enqueue_passive_chunk(&mut tap, Bytes::from(vec![byte]));
        }
        finish_passive_queue(tap, &state).await;
        let state = state.lock().unwrap();
        assert_eq!(state.source_data, ["prefix"]);
        assert_eq!(state.views.len(), 1);
        assert_eq!(state.sources[0].integrity(), ObservationIntegrity::Gap);
        assert!(state.sources[0].dropped_count() >= 1);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn passive_gzip_sse_reports_decoded_oversize_as_gap() {
    let limits = SseResponseLimits::new(128, 16, 32).unwrap();
    let (mut tap, state, _) =
        passive_queue_tap_with_headers(limits, usize::MAX, &[content_coding_header("gzip")]);
    let fixture = gzip_sse_fixture(&[b"data:".as_slice(), &[b'x'; 4096], b"\n\n"].concat());
    assert!(fixture.len() <= limits.max_source_chunk_bytes());
    enqueue_passive_chunk(&mut tap, Bytes::from(fixture));
    finish_passive_queue(tap, &state).await;
    let state = state.lock().unwrap();
    assert_eq!(state.source_data, [] as [String; 0]);
    assert_eq!(state.sources[0].integrity(), ObservationIntegrity::Gap);
    assert!(state.sources[0].dropped_count() >= 1);
}

#[tokio::test(flavor = "current_thread")]
async fn passive_sse_unsupported_content_coding_reports_gap() {
    let limits = SseResponseLimits::new(128, 64, 256).unwrap();
    for coding in ["br", "gzip, gzip", "gzip, identity"] {
        let (mut tap, state, _) =
            passive_queue_tap_with_headers(limits, usize::MAX, &[content_coding_header(coding)]);
        enqueue_passive_chunk(&mut tap, Bytes::from_static(b"data:must-not-parse\n\n"));
        finish_passive_queue(tap, &state).await;
        let state = state.lock().unwrap();
        assert_eq!(state.source_data, [] as [String; 0]);
        assert_eq!(state.sources[0].integrity(), ObservationIntegrity::Gap);
        assert!(state.sources[0].dropped_count() >= 1);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn passive_gzip_sse_admission_charges_decoder_workspace() {
    let limits = SseResponseLimits::new(128, 64, 256).unwrap();
    let (plain, plain_state, plain_requested) = passive_queue_tap(limits, usize::MAX);
    let plain_initial = plain_requested.load(Ordering::Acquire);
    finish_passive_queue(plain, &plain_state).await;
    let (gzip, gzip_state, gzip_requested) =
        passive_queue_tap_with_headers(limits, usize::MAX, &[content_coding_header("gzip")]);
    let gzip_projection = gzip_requested.load(Ordering::Acquire);
    finish_passive_queue(gzip, &gzip_state).await;
    assert!(gzip_projection > plain_initial);
    let (mut tap, state, _) = passive_queue_tap_with_headers(
        limits,
        gzip_projection - 1,
        &[content_coding_header("gzip")],
    );
    assert!(tap.chunks.is_none());
    enqueue_passive_chunk(&mut tap, Bytes::from(gzip_sse_fixture(b"data:x\n\n")));
    finish_passive_queue(tap, &state).await;
    let state = state.lock().unwrap();
    assert_eq!(state.source_data, [] as [String; 0]);
    assert_eq!(state.sources[0].integrity(), ObservationIntegrity::Gap);
}

#[tokio::test(flavor = "current_thread")]
async fn passive_gzip_publication_includes_header_chunks_without_decoded_output() {
    use crate::response_observation::PassiveResponsePublicationOutcome;
    assert_eq!(
        combine_sse_publication(
            Some(PassiveResponsePublicationOutcome::NotPublished),
            PassiveResponsePublicationOutcome::Delivered
        ),
        PassiveResponsePublicationOutcome::DeliveryFailed
    );
    for body_delivered in [true, false] {
        let state = Arc::new(Mutex::new(FanoutIntegrityState::default()));
        let fences = Arc::new(Mutex::new(Vec::new()));
        let processing = SseResponseObservationProcessing::new(
            SseResponseLimits::new(128, 128, 256).unwrap(),
            Arc::new(PassiveQueueAdmission {
                maximum: usize::MAX,
                requested: Arc::new(AtomicUsize::new(0)),
                live: Arc::new(AtomicUsize::new(0)),
            }),
            Box::new(FanoutIntegrityObservation {
                state: state.clone(),
                drop_records: false,
                fences: Some(fences.clone()),
            }),
        );
        let mut tap = processing.attach(
            &[content_coding_header("gzip")],
            source_attempt(),
            SseResponseSequence::after_head(0).unwrap(),
            ForwardingCancellation::new(),
        );
        let wire = gzip_sse_fixture(b"data:example\n\n");
        let (header_signal, header_publication) =
            crate::response_observation::passive_response_publication();
        tap.try_chunk(Bytes::copy_from_slice(&wire[..10]), header_publication);
        header_signal.finish(false);
        let (body_signal, body_publication) =
            crate::response_observation::passive_response_publication();
        tap.try_chunk(Bytes::copy_from_slice(&wire[10..]), body_publication);
        body_signal.finish(body_delivered);
        finish_passive_queue(tap, &state).await;
        assert_eq!(state.lock().unwrap().source_data, ["example"]);
        assert_eq!(
            *fences.lock().unwrap(),
            [if body_delivered {
                PublicationFenceOutcome::PublicationStarted
            } else {
                PublicationFenceOutcome::NotPublished
            }]
        );
    }
}

#[test]
fn passive_sse_publication_metadata_is_bounded_and_identical_decoded_ranges_coalesce() {
    let mut contributions = VecDeque::new();
    let (_, raw) = crate::response_observation::passive_response_publication();
    let raw = PassiveSsePublication::Encoded(raw);
    for _ in 0..16 {
        push_sse_contribution(&mut contributions, 1, &raw, 16).unwrap();
    }
    assert!(push_sse_contribution(&mut contributions, 1, &raw, 16).is_none());
    contributions.clear();
    let decoded = PassiveSsePublication::Decoded(
        crate::response_observation::PassiveResponsePublicationOutcome::Delivered,
    );
    for _ in 0..1024 {
        push_sse_contribution(&mut contributions, 1, &decoded, 16).unwrap();
    }
    assert_eq!(contributions.len(), 1);
    assert_eq!(contributions[0].remaining, 1024);
    assert!(take_sse_publications(&mut contributions, 1024).is_some());
    assert!(contributions.is_empty());
}

fn concrete_passive_tap(
    pool: &crate::StreamRequestObservationAdmission,
    limits: SseResponseLimits,
) -> (SseResponsePassiveTap, Arc<Mutex<FanoutIntegrityState>>) {
    let state = Arc::new(Mutex::new(FanoutIntegrityState::default()));
    let tap = SseResponseObservationProcessing::new(
        limits,
        Arc::new(pool.clone()),
        Box::new(FanoutIntegrityObservation {
            state: Arc::clone(&state),
            drop_records: false,
            fences: None,
        }),
    )
    .attach(
        &[],
        source_attempt(),
        sequence(),
        ForwardingCancellation::new(),
    );
    (tap, state)
}

async fn wait_pool_released(
    pool: &crate::StreamRequestObservationAdmission,
    expected: (usize, usize),
) {
    tokio::time::timeout(Duration::from_secs(1), async {
        while pool.available_permits() != expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("all passive owners must release slots and bytes");
}

#[tokio::test(flavor = "current_thread")]
async fn passive_actual_pool_two_tiny_streams_do_not_reserve_semantic_maximum() {
    let capacity = 128 * 1024 * 1024;
    let pool = crate::StreamRequestObservationAdmission::new(2, capacity).unwrap();
    let limits = SseResponseLimits::new(64 * 1024, 16 * 1024 * 1024 - 2, 16 * 1024 * 1024).unwrap();
    let (mut first, first_state) = concrete_passive_tap(&pool, limits);
    let (mut second, second_state) = concrete_passive_tap(&pool, limits);
    assert!(first.chunks.is_some() && second.chunks.is_some());
    assert_eq!(pool.available_permits().0, 0);
    let overhead = 2 * limits.passive_state_projection().unwrap();
    assert!(overhead < 16 * 1024 * 1024);
    assert_eq!(capacity - pool.available_permits().1, overhead);
    // A tiny slice of a large-capacity Vec must not keep that backing allocation
    // alive in the passive queue: the observer owns an exact charged copy.
    let mut spare = Vec::with_capacity(8 * 1024 * 1024);
    spare.extend_from_slice(b"data:x\n\n");
    enqueue_passive_chunk(&mut first, Bytes::from(spare));
    enqueue_passive_chunk(&mut second, Bytes::from_static(b"data:y\n\n"));
    assert_eq!(capacity - pool.available_permits().1, overhead + 16);
    finish_passive_queue(first, &first_state).await;
    finish_passive_queue(second, &second_state).await;
    for state in [&first_state, &second_state] {
        let state = state.lock().unwrap();
        assert_eq!(state.views.len(), 1);
        assert_eq!(state.sources[0].integrity(), ObservationIntegrity::Complete);
        assert_eq!(state.sources[0].dropped_count(), 0);
    }
    wait_pool_released(&pool, (2, capacity)).await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_actual_pool_slot_failure_and_cancellation_release_independently() {
    let capacity = 1024 * 1024;
    let pool = crate::StreamRequestObservationAdmission::new(1, capacity).unwrap();
    let limits = SseResponseLimits::new(64, 64, 1024).unwrap();
    let (mut first, first_state) = concrete_passive_tap(&pool, limits);
    let before = pool.available_permits();
    let (second, second_state) = concrete_passive_tap(&pool, limits);
    assert!(second.chunks.is_none());
    assert_eq!(pool.available_permits(), before);
    enqueue_passive_chunk(&mut first, Bytes::from_static(b"data:unfinished"));
    drop(first);
    finish_passive_queue(second, &second_state).await;
    wait_pool_released(&pool, (1, capacity)).await;
    assert_eq!(
        first_state.lock().unwrap().sources[0].outcome(),
        SseResponseSourceOutcome::PolicyCancelled
    );
    assert_eq!(second_state.lock().unwrap().sources[0].dropped_count(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn passive_actual_pool_growth_failure_does_not_consume_extra_slots() {
    let capacity = 1024 * 1024;
    let pool = crate::StreamRequestObservationAdmission::new(2, capacity).unwrap();
    let limits = SseResponseLimits::new(64, 64, 1024).unwrap();
    let (mut tap, state) = concrete_passive_tap(&pool, limits);
    let accounting = crate::PassiveObservationAdmission::byte_accounting(&pool);
    let remaining = pool.available_permits().1;
    accounting.try_charge(remaining).unwrap();
    enqueue_passive_chunk(&mut tap, Bytes::from_static(b"data:x\n\n"));
    assert!(tap.chunks.is_none());
    assert_eq!(pool.available_permits(), (1, 0));
    accounting.release(remaining);
    finish_passive_queue(tap, &state).await;
    assert_eq!(
        state.lock().unwrap().views,
        [] as [crate::sse_response::SseResponseViewCompletion; 0]
    );
    assert_eq!(state.lock().unwrap().sources[0].dropped_count(), 1);
    wait_pool_released(&pool, (2, capacity)).await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_stream_overhead_survives_publication_wait_after_tap_drop() {
    let capacity = 1024 * 1024;
    let pool = crate::StreamRequestObservationAdmission::new(1, capacity).unwrap();
    let limits = SseResponseLimits::new(64, 64, 1024).unwrap();
    let (mut tap, observation) = concrete_passive_tap(&pool, limits);
    let overhead = limits.passive_state_projection().unwrap();
    let (signal, publication) = crate::response_observation::passive_response_publication();
    tap.try_chunk(Bytes::from_static(b"data:held\n\n"), publication);
    tokio::task::yield_now().await;
    drop(tap);
    tokio::task::yield_now().await;
    assert_eq!(pool.available_permits().0, 0);
    assert!(capacity - pool.available_permits().1 >= overhead);
    assert_eq!(
        observation.lock().unwrap().sources,
        [] as [crate::sse_response::SseResponseSourceCompletion; 0]
    );
    signal.finish(true);
    wait_pool_released(&pool, (1, capacity)).await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_actual_pool_publication_cancellation_releases_with_sender_clone_alive() {
    let capacity = 1024 * 1024;
    let pool = crate::StreamRequestObservationAdmission::new(1, capacity).unwrap();
    let limits = SseResponseLimits::new(64, 64, 1024).unwrap();
    let (mut tap, state) = concrete_passive_tap(&pool, limits);
    let (signal, publication) = crate::response_observation::passive_response_publication();
    let held_signal = signal.clone();
    tap.try_chunk(Bytes::from_static(b"data:cancelled\n\n"), publication);
    tokio::task::yield_now().await;
    // The real downstream sink resolves its publication signal on cancellation;
    // retaining another sender must not retain the observer's storage lease.
    signal.finish(false);
    drop(tap);
    wait_pool_released(&pool, (1, capacity)).await;
    assert_eq!(
        state.lock().unwrap().sources[0].outcome(),
        SseResponseSourceOutcome::PolicyCancelled
    );
    drop(held_signal);
}

#[tokio::test]
async fn accepted_replacement_uses_bounded_writer_when_screening_pool_is_full() {
    let limits = SseResponseLimits::new(64, 32 * 1024, 64 * 1024).unwrap();
    let binding = SseResponseBinding::new(
        SseResponseBindingInput {
            on_capacity: crate::CapacityAction::Continue,
            max_replacement_bytes: Some(32 * 1024),
            decision_budget: Duration::from_secs(1),
            on_failure: SseResponseFailureAction::Deny,
        },
        limits,
    )
    .unwrap();
    let replacement = vec![b'X'; 20_000];
    let hook = Arc::new(DecisionHook(Mutex::new(Some(
        SseResponseDecision::Continue(SseResponseContinuation::new(
            SseResponseContent::Replace(test_replacement(0, replacement.clone())),
            None,
        )),
    ))));
    let budget = PayloadBudget::new(256).unwrap();
    let (mut source, _) = Chunks::new([b"data:secret\n\n".to_vec()]);
    let mut sink = RecordingSink::new(WriteMode::Complete);
    let result = SseResponseRelay::new(
        limits,
        binding,
        hook,
        ForwardingCancellation::new(),
        SseResponseAdmission::from_budget(1, budget.clone()).unwrap(),
        source_attempt(),
        sequence(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap();
    let mut expected = b"data:".to_vec();
    expected.extend_from_slice(&replacement);
    expected.extend_from_slice(b"\n\n");
    assert_eq!(sink.bytes(), expected);
    assert_eq!(result.published_events(), 1);
    assert_eq!(budget.used_bytes(), 0);
}

#[tokio::test]
async fn capacity_growth_skips_one_event_then_screens_the_next() {
    let limits = SseResponseLimits::new(1024, 1024, 2048).unwrap();
    let binding = SseResponseBinding::new(
        SseResponseBindingInput {
            on_capacity: crate::CapacityAction::Continue,
            max_replacement_bytes: Some(1024),
            decision_budget: Duration::from_secs(1),
            on_failure: SseResponseFailureAction::Deny,
        },
        limits,
    )
    .unwrap();
    let hook = Arc::new(DecisionHook(Mutex::new(Some(
        SseResponseDecision::Continue(SseResponseContinuation::new(
            SseResponseContent::Replace(test_replacement(0, b"screened".to_vec())),
            None,
        )),
    ))));
    let budget = PayloadBudget::new(128).unwrap();
    let skipped = [b"data:".as_slice(), &[b'A'; 256], b"\r\n\r\n"].concat();
    let (mut source, _) = Chunks::new([skipped.clone(), b"data:B\n\n".to_vec()]);
    let mut sink = RecordingSink::new(WriteMode::Complete);
    let report = SseResponseRelay::new(
        limits,
        binding,
        hook.clone(),
        ForwardingCancellation::new(),
        SseResponseAdmission::from_budget(1, budget.clone()).unwrap(),
        source_attempt(),
        sequence(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap();
    assert_eq!(
        sink.bytes(),
        [skipped, b"data:screened\n\n".to_vec()].concat()
    );
    assert!(hook.0.lock().unwrap().is_none());
    assert_eq!(report.published_events(), 2);
    assert_eq!(budget.used_bytes(), 0);
}

#[tokio::test]
async fn capacity_bypass_keeps_line_bound_even_when_other_failures_continue() {
    let limits = SseResponseLimits::new(1024, 32, 128).unwrap();
    let binding = SseResponseBinding::new(
        SseResponseBindingInput {
            on_capacity: crate::CapacityAction::Continue,
            max_replacement_bytes: None,
            decision_budget: Duration::from_secs(1),
            on_failure: SseResponseFailureAction::Continue,
        },
        limits,
    )
    .unwrap();
    let (mut source, _) = Chunks::new([[b"data:".as_slice(), &[b'A'; 64], b"\n\n"].concat()]);
    let mut sink = RecordingSink::new(WriteMode::Complete);
    let budget = PayloadBudget::new(1).unwrap();
    let error = SseResponseRelay::new(
        limits,
        binding,
        Arc::new(DecisionHook(Mutex::new(None))),
        ForwardingCancellation::new(),
        SseResponseAdmission::from_budget(1, budget.clone()).unwrap(),
        source_attempt(),
        sequence(),
    )
    .run(&mut source, &mut sink, None)
    .await
    .unwrap_err();
    assert_eq!(error.kind(), SseResponseRelayErrorKind::LineTooLarge);
    assert_eq!(sink.finished.load(Ordering::Acquire), 0);
    assert_eq!(budget.used_bytes(), 0);
}

#[test]
fn capacity_event_scanner_handles_split_crlf_utf8_and_event_bounds() {
    let limits = SseResponseLimits::new(32, 32, 64).unwrap();
    for split in 0..=14 {
        let bytes = "data:秘密\r\n\r\n".as_bytes();
        let split = split.min(bytes.len());
        let mut scanner = CapacityEventScanner::default();
        let first = scanner.scan(&bytes[..split], limits).unwrap();
        let second = if first.1 {
            first
        } else {
            scanner.scan(&bytes[split..], limits).unwrap()
        };
        assert!(second.1, "split {split}");
    }
    let mut scanner = CapacityEventScanner::default();
    assert!(scanner.scan(b"data:\xff\n\n", limits).is_err());
}

fn test_replacement(revision: u64, bytes: Vec<u8>) -> SseResponseReplacement {
    let owner = PayloadBudget::new(bytes.capacity().max(1)).unwrap();
    SseResponseReplacement::new(
        revision,
        crate::ProcessingPayload::from_owned(Zeroizing::new(bytes), owner).unwrap(),
    )
}

#[test]
fn capacity_scanner_ignores_initial_bom_without_extra_limit_headroom() {
    let limits = SseResponseLimits::new(16, 1, 3).unwrap();
    let mut scanner = CapacityEventScanner {
        allow_bom: true,
        ..CapacityEventScanner::default()
    };
    assert_eq!(
        scanner.scan(b"\xef\xbb\xbfx\n\n", limits).unwrap(),
        (6, true)
    );
}

#[tokio::test]
async fn capacity_fallback_preserves_partial_line_and_lone_cr_boundary() {
    for split in 1..=5 {
        let mut binding = binding(None, SseResponseFailureAction::Deny);
        binding.on_capacity = crate::CapacityAction::Continue;
        let budget = PayloadBudget::new(32).unwrap();
        let wire = [b"data:".as_slice(), &[b'A'; 100], b"\r\r"].concat();
        let (mut source, _) = Chunks::new([wire[..split].to_vec(), wire[split..].to_vec()]);
        let mut sink = RecordingSink::new(WriteMode::Complete);
        let report = SseResponseRelay::new(
            limits(),
            binding,
            Arc::new(DecisionHook(Mutex::new(None))),
            ForwardingCancellation::new(),
            SseResponseAdmission::from_budget(1, budget.clone()).unwrap(),
            source_attempt(),
            sequence(),
        )
        .run(&mut source, &mut sink, None)
        .await
        .unwrap();
        assert_eq!(sink.bytes(), wire, "split {split}");
        assert_eq!(report.published_events(), 1);
        assert_eq!(budget.used_bytes(), 0);
    }
}

#[tokio::test]
async fn prepublication_capacity_respects_failure_action_and_record_order() {
    let cause = crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded;
    for action in [
        SseResponseFailureAction::Continue,
        SseResponseFailureAction::Deny,
        SseResponseFailureAction::Error,
    ] {
        struct CapacityHook(crate::BodyStorageChargeError);
        impl SseResponseHook for CapacityHook {
            fn process<'a>(
                &'a self,
                _control: SseResponseEventControl<'a>,
                _event: SseResponseEvent<'a>,
            ) -> BoxFuture<'a, SseResponseDecision> {
                Box::pin(async move {
                    SseResponseDecision::Error(SseResponseHookFailure::PublicationCapacity(self.0))
                })
            }
        }
        let hook = Arc::new(CapacityHook(cause));
        let wire = b"data:original\n\ndata:successor\n\n";
        let (mut source, _) = Chunks::new([wire.to_vec()]);
        let mut sink = RecordingSink::new(WriteMode::Complete);
        let result = SseResponseRelay::new(
            limits(),
            binding(None, action),
            hook,
            ForwardingCancellation::new(),
            admission(),
            source_attempt(),
            sequence(),
        )
        .run(&mut source, &mut sink, None)
        .await;
        match action {
            SseResponseFailureAction::Continue => {
                assert_eq!(result.unwrap().published_events(), 2);
                assert_eq!(sink.bytes(), wire);
            }
            SseResponseFailureAction::Deny => {
                assert_eq!(
                    result.unwrap_err().kind(),
                    SseResponseRelayErrorKind::Denied
                );
                assert_eq!(sink.bytes(), [] as [u8; 0]);
            }
            SseResponseFailureAction::Error => {
                assert_eq!(
                    result.unwrap_err().kind(),
                    SseResponseRelayErrorKind::PublicationCapacity(cause)
                );
                assert_eq!(sink.bytes(), [] as [u8; 0]);
            }
        }
    }
}

#[tokio::test]
async fn request_local_screening_capacity_uses_capacity_policy_and_preserves_cause() {
    for action in [
        crate::CapacityAction::Error,
        crate::CapacityAction::Continue,
    ] {
        let hook = Arc::new(DecisionHook(Mutex::new(Some(SseResponseDecision::Error(
            SseResponseHookFailure::ScreeningCapacity(
                crate::BodyStorageChargeError::RequestCapacityExceeded,
            ),
        )))));
        let wire = b"data:secret\n\n".to_vec();
        let (mut source, _) = Chunks::new([wire.clone()]);
        let mut sink = RecordingSink::new(WriteMode::Complete);
        let mut policy = binding(None, SseResponseFailureAction::Deny);
        policy.on_capacity = action;
        let result = SseResponseRelay::new(
            limits(),
            policy,
            hook,
            ForwardingCancellation::new(),
            admission(),
            source_attempt(),
            sequence(),
        )
        .run(&mut source, &mut sink, None)
        .await;
        if action == crate::CapacityAction::Error {
            assert_eq!(
                result.unwrap_err().kind(),
                SseResponseRelayErrorKind::RequestAtCapacity
            );
            assert_eq!(sink.bytes(), [] as [u8; 0]);
        } else {
            result.unwrap();
            assert_eq!(sink.bytes(), wire);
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

impl SseResponseHook for DropWitnessHook {
    fn process<'a>(
        &'a self,
        control: SseResponseEventControl<'a>,
        _event: SseResponseEvent<'a>,
    ) -> BoxFuture<'a, SseResponseDecision> {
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
async fn an_event_hook_future_is_dropped_only_after_its_token_was_cancelled() {
    for ends in HookStop::EVERY {
        let seen = Arc::new(Mutex::new(None));
        let cancellation = ForwardingCancellation::new();
        let binding = binding(None, SseResponseFailureAction::Error);
        let budget = binding.decision_budget;
        let (mut source, _) = Chunks::new([b"data:held\n\n".to_vec()]);
        let mut sink = RecordingSink::new(WriteMode::Complete);
        let relay = SseResponseRelay::new(
            limits(),
            binding,
            Arc::new(DropWitnessHook(Arc::clone(&seen))),
            cancellation.clone(),
            admission(),
            source_attempt(),
            sequence(),
        );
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

/// Keeps the cancellation token it was given and retains the event.
struct TokenKeepingRetainHook(Arc<Mutex<Option<ForwardingCancellation>>>);

impl SseResponseHook for TokenKeepingRetainHook {
    fn process<'a>(
        &'a self,
        control: SseResponseEventControl<'a>,
        _event: SseResponseEvent<'a>,
    ) -> BoxFuture<'a, SseResponseDecision> {
        *self.0.lock().unwrap() = Some(control.cancellation_handle());
        Box::pin(std::future::ready(SseResponseDecision::Continue(
            SseResponseContinuation::new(SseResponseContent::Retain, None),
        )))
    }
}

#[tokio::test]
async fn the_token_of_an_event_hook_that_returned_is_cancelled() {
    let kept = Arc::new(Mutex::new(None));
    let (mut source, _) = Chunks::new([b"data:kept\n\n".to_vec()]);
    let mut sink = RecordingSink::new(WriteMode::Complete);
    let relay = SseResponseRelay::new(
        limits(),
        binding(None, SseResponseFailureAction::Error),
        Arc::new(TokenKeepingRetainHook(Arc::clone(&kept))),
        ForwardingCancellation::new(),
        admission(),
        source_attempt(),
        sequence(),
    );
    assert!(relay.run(&mut source, &mut sink, None).await.is_ok());

    // The token of an event ends with the decision on that event.
    let token = kept.lock().unwrap().take().expect("the hook was called");
    assert!(
        token.is_cancelled(),
        "the token of a hook that returned stayed live"
    );
}

async fn wait_for_cancelled_sse_progress(mut ready: impl FnMut() -> bool) {
    for _ in 0..1024 {
        if ready() {
            return;
        }
        tokio::task::yield_now().await;
    }
    assert!(ready(), "passive SSE worker made no expected progress");
}

#[allow(clippy::too_many_lines)]
async fn check_cancelled_sse_wait(stop: &str) {
    let capacity = 1024 * 1024;
    let pool = crate::StreamRequestObservationAdmission::new(1, capacity).unwrap();
    let limits = SseResponseLimits::new(128, 128, 1024).unwrap();
    let fixed = limits.passive_state_projection().unwrap();
    let records = Arc::new(Mutex::new(FanoutIntegrityState::default()));
    let cancellation = ForwardingCancellation::new();
    let retirement = Arc::new(ForwardingCancellation::new());
    if stop == "idle" {
        cancellation
            .link_identity_lifetime(crate::HttpIdentityLifetime::from_retirement_for_test(
                retirement.clone(),
            ))
            .unwrap();
    }
    let headers = if stop == "encoded_publication" {
        vec![content_coding_header("gzip")]
    } else {
        Vec::new()
    };
    let response_cancellation = cancellation.response_scope();
    let mut tap = SseResponseObservationProcessing::new(
        limits,
        Arc::new(pool.clone()),
        Box::new(FanoutIntegrityObservation {
            state: Arc::clone(&records),
            drop_records: false,
            fences: None,
        }),
    )
    .attach(
        &headers,
        source_attempt(),
        sequence(),
        response_cancellation.clone(),
    );
    let (signal, publication) = crate::response_observation::passive_response_publication();
    let (queued_signal, queued_publication) =
        crate::response_observation::passive_response_publication();
    match stop {
        "idle" => {}
        "publication" => {
            tap.try_chunk(Bytes::from_static(b"data:held\n\n"), publication);
            wait_for_cancelled_sse_progress(|| !records.lock().unwrap().source_data.is_empty())
                .await;
            tap.try_chunk(Bytes::from_static(b"data:queued\n\n"), queued_publication);
            assert!(pool.available_permits().1 < capacity - fixed);
        }
        "encoded_publication" => {
            tap.try_chunk(Bytes::from(gzip_sse_fixture(b"data:held\n\n")), publication);
            wait_for_cancelled_sse_progress(|| {
                tap.chunks.as_ref().unwrap().capacity() == limits.passive_queue_capacity()
            })
            .await;
            assert_eq!(records.lock().unwrap().source_data, Vec::<String>::new());
            assert!(pool.available_permits().1 < capacity - fixed);
        }
        "source" => {
            drop(tap.chunks.take());
        }
        "delivery" => {
            tap.source_complete(SseResponseSourceOutcome::Complete);
            wait_for_cancelled_sse_progress(|| !records.lock().unwrap().sources.is_empty()).await;
        }
        _ => unreachable!(),
    }
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert_eq!(pool.available_permits().0, 0);
    assert_eq!(
        records.lock().unwrap().deliveries,
        Vec::<SseResponseDeliveryCompletion>::new()
    );
    if stop == "idle" {
        retirement.cancel();
    } else {
        response_cancellation.cancel();
    }
    // The open tap still owns real fixed metadata; only its admission slot,
    // worker, decoder and queued payload allocations should be released.
    wait_for_cancelled_sse_progress(|| {
        pool.available_permits() == (1, capacity - fixed) && Arc::strong_count(&records) == 1
    })
    .await;
    assert!(
        tap.chunks
            .as_ref()
            .is_none_or(tokio::sync::mpsc::Sender::is_closed)
    );
    assert!(!tap.live.as_ref().unwrap().load(Ordering::Acquire));
    {
        let records = records.lock().unwrap();
        assert_eq!(records.sources.len(), 1);
        assert_eq!(records.deliveries.len(), 1);
    }
    signal.finish(false);
    queued_signal.finish(false);
    drop(tap);
    assert_eq!(pool.available_permits(), (1, capacity));
}

#[tokio::test(flavor = "current_thread")]
async fn passive_sse_idle_feed_ends_on_identity_retirement() {
    check_cancelled_sse_wait("idle").await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_sse_publication_wait_ends_on_cancellation() {
    check_cancelled_sse_wait("publication").await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_sse_encoded_publication_wait_ends_on_cancellation() {
    check_cancelled_sse_wait("encoded_publication").await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_sse_source_wait_ends_on_cancellation() {
    check_cancelled_sse_wait("source").await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_sse_final_delivery_wait_ends_on_cancellation() {
    check_cancelled_sse_wait("delivery").await;
}

// A publication whose first byte reached the transport has crossed the
// publication fence. When cancellation ends the observer's wait before the
// delivery task reports, its events stay published: the fence is committed and
// the event counts as published. An event whose publication never began stays
// unpublished. The content-coded path waits per chunk rather than per event.
#[allow(clippy::too_many_lines)]
async fn check_started_sse_publication_stays_published(retire: bool, gzip: bool) {
    let state = Arc::new(Mutex::new(FanoutIntegrityState::default()));
    let fences = Arc::new(Mutex::new(Vec::new()));
    let exchange = ForwardingCancellation::new();
    let retirement = Arc::new(ForwardingCancellation::new());
    exchange
        .link_identity_lifetime(crate::HttpIdentityLifetime::from_retirement_for_test(
            retirement.clone(),
        ))
        .unwrap();
    let response_cancellation = exchange.response_scope();
    let limits = SseResponseLimits::new(128, 128, 1024).unwrap();
    let headers = if gzip {
        vec![content_coding_header("gzip")]
    } else {
        Vec::new()
    };
    let mut tap = SseResponseObservationProcessing::new(
        limits,
        Arc::new(PassiveQueueAdmission {
            maximum: usize::MAX,
            requested: Arc::new(AtomicUsize::new(0)),
            live: Arc::new(AtomicUsize::new(0)),
        }),
        Box::new(FanoutIntegrityObservation {
            state: Arc::clone(&state),
            drop_records: false,
            fences: Some(Arc::clone(&fences)),
        }),
    )
    .attach(
        &headers,
        source_attempt(),
        sequence(),
        response_cancellation.clone(),
    );
    let wire = |event: &[u8]| {
        if gzip {
            Bytes::from(gzip_sse_fixture(event))
        } else {
            Bytes::copy_from_slice(event)
        }
    };
    let (started_signal, started) = crate::response_observation::passive_response_publication();
    let (queued_signal, queued) = crate::response_observation::passive_response_publication();
    tap.try_chunk(wire(b"data:started\n\n"), started);
    // The transport wrote the first byte of the first chunk downstream.
    started_signal.downstream_first_byte().written();
    // The observer has taken the chunk and waits for its publication.
    wait_for_cancelled_sse_progress(|| {
        tap.chunks.as_ref().unwrap().capacity() == limits.passive_queue_capacity()
    })
    .await;
    tap.try_chunk(wire(b"data:queued\n\n"), queued);
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        state.lock().unwrap().views,
        Vec::<SseResponseViewCompletion>::new()
    );

    if retire {
        retirement.cancel();
    } else {
        response_cancellation.cancel();
    }
    wait_for_cancelled_sse_progress(|| !state.lock().unwrap().deliveries.is_empty()).await;
    // The delivery task woken by the same cancellation reports only now.
    started_signal.finish(false);
    queued_signal.finish(false);

    let state = state.lock().unwrap();
    assert_eq!(state.source_data, ["started", "queued"]);
    assert_eq!(
        state.views,
        [
            SseResponseViewCompletion {
                source_sequence: 1,
                outcome: SseResponseViewOutcome::Published,
                integrity: ObservationIntegrity::Complete,
                final_revision: 0,
            },
            SseResponseViewCompletion {
                source_sequence: 2,
                outcome: SseResponseViewOutcome::NotPublished,
                integrity: ObservationIntegrity::Complete,
                final_revision: 0,
            },
        ],
        "retire={retire} gzip={gzip}"
    );
    assert_eq!(
        state.deliveries,
        [SseResponseDeliveryCompletion {
            outcome: SseResponseDeliveryOutcome::Cancelled,
            published_events: 1,
        }]
    );
    assert_eq!(
        *fences.lock().unwrap(),
        [
            PublicationFenceOutcome::PublicationStarted,
            PublicationFenceOutcome::NotPublished,
        ]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn passive_sse_started_publication_stays_published_after_cancellation() {
    check_started_sse_publication_stays_published(false, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_sse_started_publication_stays_published_after_identity_retirement() {
    check_started_sse_publication_stays_published(true, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn passive_sse_started_encoded_publication_stays_published_after_cancellation() {
    check_started_sse_publication_stays_published(false, true).await;
}
