use std::collections::VecDeque;
use std::future::{pending, poll_fn};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use http_access_types::{
    BodyFraming, BodyMetadata, BodyRepresentation, CanonicalAuthority, CanonicalHost, CanonicalUrl,
    CredentialRef, CredentialTransportRequirement, HeaderField, HeaderName, HeaderValue,
    HttpMethod, HttpScheme, HttpVersion, IngressMode, InterceptedRequestFacts, PolicyHeaderFacts,
    SnapshotIdentity, StableId, TransportSecurity,
};

use super::*;
use crate::entity_decoding::tests::{gzip, zlib, zstd_frame};
use crate::publication_fence::PublicationFenceOutcome;
use crate::{
    BodyBounds, BodyBudget, BodyChunk, BodyRetention, BodySource, BodySourceEvent, Clock,
    ForwardingCancellation, RuntimeBody, StreamFramingProfile, TestBodyStorageAccounting,
};

fn fixture_forwarding_budget() -> BodyBudget {
    BodyBudget::new(
        4096,
        Arc::new(TestBodyStorageAccounting),
        BodyRetention::SinglePass,
    )
    .unwrap()
}

fn fixture_payload(bytes: Vec<u8>) -> crate::ProcessingPayload {
    crate::ProcessingPayload::from_owned(Zeroizing::new(bytes), Arc::new(TestBodyStorageAccounting))
        .unwrap()
}

struct FakeClock {
    monotonic_millis: AtomicU64,
    sleepers: Mutex<Vec<Waker>>,
}

impl FakeClock {
    fn new(now: u64) -> Self {
        Self {
            monotonic_millis: AtomicU64::new(now),
            sleepers: Mutex::new(Vec::new()),
        }
    }

    fn advance_to(&self, now: u64) {
        self.monotonic_millis.store(now, Ordering::SeqCst);
        for sleeper in lock(&self.sleepers).drain(..) {
            sleeper.wake();
        }
    }
}

impl Clock for FakeClock {
    fn monotonic_millis(&self) -> u64 {
        self.monotonic_millis.load(Ordering::SeqCst)
    }

    fn unix_millis(&self) -> u64 {
        0
    }

    fn sleep_until(&self, deadline_millis: u64) -> BoxFuture<'static, ()> {
        let now = self.monotonic_millis.load(Ordering::SeqCst);
        if now >= deadline_millis {
            return Box::pin(async {});
        }
        Box::pin(pending())
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A wakeable clock for deadline-driven tests.
struct WakingClock(Arc<FakeClock>);

impl Clock for WakingClock {
    fn monotonic_millis(&self) -> u64 {
        self.0.monotonic_millis()
    }

    fn unix_millis(&self) -> u64 {
        0
    }

    fn sleep_until(&self, deadline_millis: u64) -> BoxFuture<'static, ()> {
        let clock = Arc::clone(&self.0);
        Box::pin(poll_fn(move |context| {
            if clock.monotonic_millis() >= deadline_millis {
                Poll::Ready(())
            } else {
                lock(&clock.sleepers).push(context.waker().clone());
                Poll::Pending
            }
        }))
    }
}

struct ScriptedSource {
    chunks: VecDeque<Vec<u8>>,
    pending: Option<Vec<u8>>,
    trailers: Option<Vec<HeaderField>>,
    polls: Option<Arc<AtomicU64>>,
}

impl BodySource for ScriptedSource {
    fn poll_next(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        budget: &BodyBudget,
    ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
        if let Some(polls) = &self.polls {
            polls.fetch_add(1, Ordering::SeqCst);
        }
        if let Some(chunk) = self.pending.take() {
            let length = u64::try_from(chunk.len()).unwrap();
            let mut copy = match budget.begin_chunk_copy(length) {
                Ok(copy) => copy,
                Err(error) => return Poll::Ready(Err(error)),
            };
            if let Err(error) = copy.push_fragment(&chunk) {
                return Poll::Ready(Err(error));
            }
            return Poll::Ready(copy.finish().map(BodySourceEvent::Chunk));
        }
        match self.chunks.pop_front() {
            Some(chunk) => {
                self.pending = Some(chunk);
                Poll::Ready(Ok(BodySourceEvent::Progress))
            }
            None => Poll::Ready(Ok(BodySourceEvent::End)),
        }
    }

    fn poll_trailers(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        budget: &BodyBudget,
    ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
        Poll::Ready(
            self.get_mut()
                .trailers
                .take()
                .map(|fields| copy_trailers(budget, &fields))
                .transpose(),
        )
    }
}

fn copy_trailers(
    budget: &BodyBudget,
    fields: &[HeaderField],
) -> Result<RuntimeTrailers, RuntimeError> {
    let payload = fields
        .iter()
        .map(|field| field.name().as_str().len() + field.value().as_bytes().len())
        .sum::<usize>();
    let mut copy = budget.begin_trailer_copy(
        u64::try_from(fields.len()).unwrap(),
        u64::try_from(payload).unwrap(),
    )?;
    for field in fields {
        copy.start_field(
            field.name().as_str(),
            u64::try_from(field.value().as_bytes().len()).unwrap(),
        )?;
        copy.push_value_fragment(field.value().as_bytes())?;
        copy.finish_field()?;
    }
    loop {
        match copy.poll_finish(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(result) => return result,
            Poll::Pending => {}
        }
    }
}

fn field(name: &str, value: &[u8]) -> HeaderField {
    HeaderField::new(
        HeaderName::new(name.to_owned()).unwrap(),
        HeaderValue::new(value.to_vec()).unwrap(),
    )
}

struct RequestSpec {
    version: HttpVersion,
    method: &'static str,
    headers: Vec<HeaderField>,
    chunks: Vec<Vec<u8>>,
    framing: BodyFraming,
    trailers: Option<Vec<HeaderField>>,
    source_limit: u64,
    canonical_limit: u64,
    polls: Option<Arc<AtomicU64>>,
}

impl RequestSpec {
    fn post(chunks: Vec<Vec<u8>>) -> Self {
        let length = chunks.iter().map(Vec::len).sum::<usize>();
        Self {
            version: HttpVersion::Http11,
            method: "POST",
            headers: vec![field("content-length", length.to_string().as_bytes())],
            chunks,
            framing: BodyFraming::ContentLength(u64::try_from(length).unwrap()),
            trailers: None,
            source_limit: 4_096,
            canonical_limit: 4_096,
            polls: None,
        }
    }

    fn with_header(mut self, name: &str, value: &[u8]) -> Self {
        self.headers.push(field(name, value));
        self
    }
}

fn unit_request(clock: Arc<dyn Clock>, spec: RequestSpec) -> RuntimeRequest {
    unit_request_with_budget(clock, spec, 1 << 20)
}

fn unit_request_with_budget(
    clock: Arc<dyn Clock>,
    spec: RequestSpec,
    budget: u64,
) -> RuntimeRequest {
    let RequestSpec {
        version,
        method,
        mut headers,
        chunks,
        framing,
        trailers,
        source_limit,
        canonical_limit,
        polls,
    } = spec;
    headers.sort_by(|left, right| left.name().cmp(right.name()));
    let (trailer_count, trailer_bytes) = if trailers.is_some() {
        (16, 4_096)
    } else {
        (0, 0)
    };
    let bounds = BodyBounds::new(
        source_limit,
        canonical_limit,
        source_limit.min(canonical_limit),
        trailer_count,
        trailer_bytes,
        100,
    )
    .unwrap();
    let body = RuntimeBody::new(
        Box::pin(ScriptedSource {
            chunks: chunks.into(),
            pending: None,
            trailers,
            polls,
        }),
        bounds,
        clock,
        crate::test_body_budget(budget).unwrap(),
        1_000,
    )
    .unwrap();
    let authority = CanonicalAuthority::new(
        HttpScheme::Https,
        CanonicalHost::new("example.test").unwrap(),
        443,
    )
    .unwrap();
    let url = CanonicalUrl::new(HttpScheme::Https, authority, "/resource", None).unwrap();
    let facts = InterceptedRequestFacts::new(
        IngressMode::ExplicitHttps,
        version,
        HttpMethod::new(method).unwrap(),
        url,
        headers,
        BodyMetadata::new(framing),
        None,
    )
    .unwrap();
    RuntimeRequest::new(
        facts.clone(),
        "127.0.0.1".parse::<IpAddr>().unwrap(),
        PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
        BodyRepresentation::PreservedContentCoded,
        body,
        1_000,
        Arc::new(access_identity::IdentityContext::Disabled),
        None,
        crate::HttpIdentityProvenance::default(),
    )
    .unwrap()
}

/// What the hook observed about the unit it was handed.
#[derive(Default)]
struct Seen {
    resolved_failures: Mutex<Vec<(HttpUnitError, HttpUnitFailureAction)>>,
    capacity_skips: AtomicU64,
    invoked: AtomicBool,
    representation: Mutex<Option<BodyRepresentation>>,
    codings: Mutex<Vec<EntityCoding>>,
    content: Mutex<Vec<u8>>,
    header_names: Mutex<Vec<String>>,
    trailer_count: Mutex<Option<usize>>,
    integrity_bound: AtomicBool,
    revision: AtomicU64,
    source_content_len: AtomicU64,
    cancellation: Mutex<Option<ForwardingCancellation>>,
}

enum Script {
    ForwardOriginal,
    Forward,
    Replace(Vec<u8>),
    ReplaceAtBasis(u64, Vec<u8>),
    ForwardWithOutputs(Vec<(CredentialRef, Vec<u8>)>),
    RestoreOriginalWithOutputs(Vec<(CredentialRef, Vec<u8>)>),
    Deny,
    Synthesize(HttpUnitSyntheticResponse),
    Error(HttpUnitHookFailure),
    Pending,
    AdvanceToDeadline(Arc<FakeClock>),
    Cancel(Arc<ForwardingCancellation>),
}

struct ScriptedHook {
    script: Mutex<Option<Script>>,
    seen: Arc<Seen>,
}

impl ScriptedHook {
    fn new(script: Script) -> (Arc<Self>, Arc<Seen>) {
        let seen = Arc::new(Seen::default());
        (
            Arc::new(Self {
                script: Mutex::new(Some(script)),
                seen: Arc::clone(&seen),
            }),
            seen,
        )
    }
}

impl HttpUnitHook for ScriptedHook {
    fn failure_resolved(&self, error: HttpUnitError, action: HttpUnitFailureAction) {
        lock(&self.seen.resolved_failures).push((error, action));
    }
    fn capacity_skipped(&self, _cause: BodyStorageChargeError) {
        self.seen.capacity_skips.fetch_add(1, Ordering::SeqCst);
    }
    fn process<'a>(
        &'a self,
        control: HttpUnitControl<'a>,
        unit: HttpRequestUnit<'a>,
    ) -> BoxFuture<'a, HttpUnitDecision> {
        self.seen.invoked.store(true, Ordering::SeqCst);
        assert!(!control.cancellation().is_cancelled());
        assert_eq!(unit.identity(), &access_identity::IdentityContext::Disabled);
        *lock(&self.seen.representation) = Some(unit.representation());
        *lock(&self.seen.codings) = unit.content_codings().to_vec();
        unit.visit_content(|bytes| lock(&self.seen.content).extend_from_slice(bytes));
        *lock(&self.seen.header_names) = unit
            .headers()
            .iter()
            .map(|field| field.name().as_str().to_owned())
            .collect();
        *lock(&self.seen.trailer_count) = unit.trailers().map(RuntimeTrailers::len);
        self.seen
            .integrity_bound
            .store(unit.is_integrity_bound(), Ordering::SeqCst);
        self.seen.revision.store(unit.revision(), Ordering::SeqCst);
        self.seen
            .source_content_len
            .store(unit.source_content_len(), Ordering::SeqCst);
        *lock(&self.seen.cancellation) = Some(control.cancellation_handle());
        let script = lock(&self.script).take().expect("hook invoked once");
        let basis = unit.revision();
        Box::pin(async move {
            match script {
                Script::ForwardOriginal => HttpUnitDecision::ForwardOriginal,
                Script::Forward => HttpUnitDecision::Forward {
                    content: HttpUnitContent::Retain,
                    outputs: HttpUnitStagedOutputs::new(),
                },
                Script::Replace(bytes) => HttpUnitDecision::Forward {
                    content: HttpUnitContent::Replace(HttpUnitReplacement::new(
                        basis,
                        fixture_payload(bytes),
                    )),
                    outputs: HttpUnitStagedOutputs::new(),
                },
                Script::ReplaceAtBasis(basis, bytes) => HttpUnitDecision::Forward {
                    content: HttpUnitContent::Replace(HttpUnitReplacement::new(
                        basis,
                        fixture_payload(bytes),
                    )),
                    outputs: HttpUnitStagedOutputs::new(),
                },
                Script::RestoreOriginalWithOutputs(values) => {
                    let mut outputs = HttpUnitStagedOutputs::new();
                    for (slot, value) in values {
                        outputs.stage(slot, zeroize::Zeroizing::new(value)).unwrap();
                    }
                    HttpUnitDecision::Forward {
                        content: HttpUnitContent::RestoreOriginal,
                        outputs,
                    }
                }
                Script::ForwardWithOutputs(values) => {
                    let mut outputs = HttpUnitStagedOutputs::new();
                    for (slot, value) in values {
                        outputs.stage(slot, zeroize::Zeroizing::new(value)).unwrap();
                    }
                    HttpUnitDecision::Forward {
                        content: HttpUnitContent::Retain,
                        outputs,
                    }
                }
                Script::Deny => HttpUnitDecision::Deny(ProcessingDenialReason::ExplicitRejection),
                Script::Synthesize(response) => HttpUnitDecision::Synthesize(response),
                Script::Error(failure) => HttpUnitDecision::Error(failure),
                Script::Pending => pending().await,
                Script::AdvanceToDeadline(clock) => {
                    poll_fn(move |context| {
                        clock.advance_to(control.deadline_millis());
                        context.waker().wake_by_ref();
                        Poll::Pending
                    })
                    .await
                }
                Script::Cancel(cancellation) => {
                    cancellation.cancel();
                    pending().await
                }
            }
        })
    }
}

struct RecordingFence(Arc<Mutex<Vec<PublicationFenceOutcome>>>);

impl PublicationFence for RecordingFence {
    fn publication_outcome(self: Box<Self>, outcome: PublicationFenceOutcome) {
        lock(&self.0).push(outcome);
    }
}

fn decoders() -> HttpEntityDecoders {
    HttpEntityDecoders::new(&[EntityCoding::Gzip, EntityCoding::Deflate], 4_096).unwrap()
}

fn binding_input() -> HttpUnitBindingInput {
    HttpUnitBindingInput {
        representation: BodyRepresentation::PreservedContentCoded,
        replacement: Some(HttpUnitReplacementGrant::new(1_024)),
        outputs: Vec::new(),
        entity_decoders: Some(decoders()),
        integrity_bound: IntegrityBoundEntityPolicy::RejectMutation,
        on_failure: HttpUnitFailureAction::Error,
        on_capacity: CapacityAction::Error,
        capacity_forwarding_budget: None,
        on_unsupported: HttpUnitFailureAction::Error,
        on_oversize: HttpUnitFailureAction::Error,
        streaming_guard: None,
    }
}

fn preserved_binding_input() -> HttpUnitBindingInput {
    HttpUnitBindingInput {
        replacement: None,
        entity_decoders: None,
        ..binding_input()
    }
}

struct Harness {
    hook: Arc<ScriptedHook>,
    seen: Arc<Seen>,
    binding: HttpUnitBinding,
    deadline: u64,
    cancellation: Arc<ForwardingCancellation>,
    fence: Arc<Mutex<Vec<PublicationFenceOutcome>>>,
}

impl Harness {
    fn new(script: Script, input: HttpUnitBindingInput) -> Self {
        let (hook, seen) = ScriptedHook::new(script);
        Self {
            hook,
            seen,
            binding: HttpUnitBinding::new(input).unwrap(),
            deadline: 900,
            cancellation: Arc::new(ForwardingCancellation::new()),
            fence: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn call(&self) -> HttpUnitCall {
        HttpUnitGate::new(
            Arc::clone(&self.hook) as Arc<dyn HttpUnitHook>,
            self.binding.clone(),
        )
        .bind(
            self.deadline,
            Arc::clone(&self.cancellation) as Arc<dyn AccessCancellation>,
            Some(Box::new(RecordingFence(Arc::clone(&self.fence)))),
        )
    }

    async fn execute(&self, request: RuntimeRequest) -> Result<CompletedHttpUnit, HttpUnitFailure> {
        self.call().execute(request).await
    }

    fn fence_outcomes(&self) -> Vec<PublicationFenceOutcome> {
        lock(&self.fence).clone()
    }
}

fn expect_forward(
    result: Result<CompletedHttpUnit, HttpUnitFailure>,
) -> (Box<RuntimeRequest>, HttpUnitEffects) {
    match result {
        Ok(CompletedHttpUnit::Forward(request, effects)) => (request, effects),
        Ok(CompletedHttpUnit::Deny(_)) => panic!("unexpected deny"),
        Ok(CompletedHttpUnit::Synthesize(_)) => panic!("unexpected synthesis"),
        Err(error) => panic!("unit failed: {:?}", error.error()),
    }
}

fn expect_err(result: Result<CompletedHttpUnit, HttpUnitFailure>) -> HttpUnitError {
    match result {
        Ok(_) => panic!("unit unexpectedly succeeded"),
        Err(error) => error.error(),
    }
}

fn header_names(request: &RuntimeRequest) -> Vec<&str> {
    request
        .facts()
        .headers()
        .iter()
        .map(|field| field.name().as_str())
        .collect()
}

/// Replays the retained body exactly as the forwarding exchange would.
fn replay(request: &mut RuntimeRequest) -> Vec<u8> {
    let mut body = Vec::new();
    while let Some(chunk) = request.body.next_replay_chunk().unwrap() {
        body.extend_from_slice(chunk.as_bytes());
    }
    body
}

fn retained(request: &RuntimeRequest) -> Vec<u8> {
    request
        .body
        .observed_chunks
        .iter()
        .flat_map(BodyChunk::as_bytes)
        .copied()
        .collect()
}

fn slot(id: &str) -> CredentialRef {
    static IDENTITY: std::sync::OnceLock<SnapshotIdentity> = std::sync::OnceLock::new();
    let identity = IDENTITY.get_or_init(SnapshotIdentity::new).clone();
    CredentialRef::new(identity, StableId::new(id).unwrap(), 1).unwrap()
}

#[tokio::test]
async fn h1_fixed_length_unit_is_normalized_to_canonical_identity_and_forwarded() {
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Forward, binding_input());
    let spec = RequestSpec::post(vec![b"alpha".to_vec(), b"-omega".to_vec()])
        .with_header("content-type", b"application/json");
    let (request, effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);

    assert_eq!(
        *lock(&harness.seen.representation),
        Some(BodyRepresentation::CanonicalIdentity)
    );
    assert!(lock(&harness.seen.codings).is_empty());
    assert_eq!(*lock(&harness.seen.content), b"alpha-omega");
    assert_eq!(*lock(&harness.seen.header_names), ["content-type"]);
    // The hook sees the request's actual revision (admission progress plus
    // the normalization step), never a constant.
    assert_eq!(
        harness.seen.revision.load(Ordering::SeqCst),
        request.revision()
    );
    assert!(request.revision() > RuntimeRequest::INITIAL_REVISION);
    assert_eq!(
        request.body_representation(),
        BodyRepresentation::CanonicalIdentity
    );
    assert_eq!(
        request.facts().body().framing(),
        BodyFraming::ContentLength(11)
    );
    assert_eq!(retained(&request), b"alpha-omega");
    assert!(effects.fence.is_some());
    assert!(effects.outputs.is_empty());
    assert_eq!(
        harness.fence_outcomes(),
        [] as [crate::publication_fence::PublicationFenceOutcome; 0]
    );
    drop(effects);
    assert_eq!(
        harness.fence_outcomes(),
        [PublicationFenceOutcome::NotPublished]
    );
}

#[tokio::test]
async fn h1_chunked_unit_normalizes_to_content_length_framing() {
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Forward, binding_input());
    let spec = RequestSpec {
        headers: vec![field("transfer-encoding", b"chunked")],
        framing: BodyFraming::Chunked,
        ..RequestSpec::post(vec![b"chunk-one".to_vec(), b"chunk-two".to_vec()])
    };
    let (request, _effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);

    assert_eq!(
        request.facts().body().framing(),
        BodyFraming::ContentLength(18)
    );
    assert_eq!(header_names(&request), [] as [&str; 0]);
    assert_eq!(*lock(&harness.seen.content), b"chunk-onechunk-two");
}

#[tokio::test]
async fn h2_unit_replacement_keeps_stream_framing_and_strips_length_headers() {
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(
        Script::Replace(b"replaced-entity".to_vec()),
        binding_input(),
    );
    let spec = RequestSpec {
        version: HttpVersion::Http2,
        headers: vec![
            field("content-length", b"8"),
            field("content-type", b"text/plain"),
        ],
        framing: BodyFraming::Http2Stream,
        ..RequestSpec::post(vec![b"original".to_vec()])
    };
    let (mut request, _effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);

    assert_eq!(request.facts().body().framing(), BodyFraming::Http2Stream);
    assert_eq!(header_names(&request), ["content-type"]);
    assert_eq!(
        request.body_representation(),
        BodyRepresentation::CanonicalIdentity
    );
    assert_eq!(replay(&mut request), b"replaced-entity");
    assert_eq!(request.facts().method().as_str(), "POST");
    assert_eq!(request.facts().url().path(), "/resource");
}

#[tokio::test]
async fn h2_streaming_rpc_media_type_resolves_before_body_poll_or_hook() {
    for action in [
        HttpUnitFailureAction::Error,
        HttpUnitFailureAction::Deny,
        HttpUnitFailureAction::Continue,
    ] {
        let polls = Arc::new(AtomicU64::new(0));
        let clock = Arc::new(FakeClock::new(1));
        let harness = Harness::new(
            Script::Forward,
            HttpUnitBindingInput {
                on_unsupported: action,
                streaming_guard: Some(StreamFramingProfile::Connect),
                ..binding_input()
            },
        );
        let spec = RequestSpec {
            version: HttpVersion::Http2,
            framing: BodyFraming::Http2Stream,
            polls: Some(Arc::clone(&polls)),
            ..RequestSpec::post(vec![b"unpolled-envelope".to_vec()])
                .with_header("content-type", b"application/connect+proto")
        };
        let result = harness.execute(unit_request(clock, spec)).await;

        assert_eq!(polls.load(Ordering::SeqCst), 0);
        assert!(!harness.seen.invoked.load(Ordering::SeqCst));
        match action {
            HttpUnitFailureAction::Error => assert_eq!(
                expect_err(result),
                HttpUnitError::StreamingRpcRequiresLogicalProcessing
            ),
            HttpUnitFailureAction::Deny => {
                assert!(matches!(
                    result,
                    Ok(CompletedHttpUnit::Deny(ProcessingDenialReason::Failure))
                ));
            }
            HttpUnitFailureAction::Continue => {
                let (mut request, _effects) = expect_forward(result);
                assert_eq!(polls.load(Ordering::SeqCst), 0);
                let mut forwarded = Vec::new();
                while let Some(chunk) = poll_fn(|context| request.poll_body_chunk(context))
                    .await
                    .unwrap()
                {
                    forwarded.extend_from_slice(chunk.as_bytes());
                }
                assert_eq!(forwarded, b"unpolled-envelope");
            }
        }
    }
}

#[tokio::test]
async fn streaming_guard_is_profile_and_http_version_specific() {
    for (version, content_type) in [
        (HttpVersion::Http2, b"application/json".as_slice()),
        (HttpVersion::Http11, b"application/connect".as_slice()),
    ] {
        let polls = Arc::new(AtomicU64::new(0));
        let clock = Arc::new(FakeClock::new(1));
        let harness = Harness::new(
            Script::Forward,
            HttpUnitBindingInput {
                streaming_guard: Some(StreamFramingProfile::Connect),
                ..binding_input()
            },
        );
        let spec = RequestSpec {
            version,
            framing: if version == HttpVersion::Http2 {
                BodyFraming::Http2Stream
            } else {
                BodyFraming::ContentLength(4)
            },
            polls: Some(Arc::clone(&polls)),
            ..RequestSpec::post(vec![b"body".to_vec()]).with_header("content-type", content_type)
        };

        let (_request, _effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);
        assert!(polls.load(Ordering::SeqCst) > 0);
        assert!(harness.seen.invoked.load(Ordering::SeqCst));
    }
}

#[tokio::test]
async fn empty_body_unit_is_processed_without_inventing_framing() {
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Forward, binding_input());
    let spec = RequestSpec {
        method: "GET",
        headers: Vec::new(),
        framing: BodyFraming::None,
        ..RequestSpec::post(Vec::new())
    };
    let (request, _effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);

    assert!(harness.seen.invoked.load(Ordering::SeqCst));
    assert!(lock(&harness.seen.content).is_empty());
    assert_eq!(
        *lock(&harness.seen.representation),
        Some(BodyRepresentation::CanonicalIdentity)
    );
    assert!(lock(&harness.seen.header_names).is_empty());
    assert_eq!(request.facts().body().framing(), BodyFraming::None);
    assert_eq!(
        request.body_representation(),
        BodyRepresentation::CanonicalIdentity
    );

    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Forward, binding_input());
    let spec = RequestSpec::post(Vec::new());
    let (request, _effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);
    assert_eq!(
        request.facts().body().framing(),
        BodyFraming::ContentLength(0)
    );
    assert_eq!(
        request.body_representation(),
        BodyRepresentation::CanonicalIdentity
    );
}

#[tokio::test]
async fn preserved_units_expose_trailers_and_content_codings_without_decoders() {
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Forward, preserved_binding_input());
    let encoded = gzip(b"compressed payload");
    let spec = RequestSpec {
        headers: vec![
            field("content-encoding", b"gzip"),
            field("trailer", b"x-checksum"),
            field("transfer-encoding", b"chunked"),
        ],
        framing: BodyFraming::Chunked,
        trailers: Some(vec![field("x-checksum", b"ok")]),
        ..RequestSpec::post(vec![encoded.clone()])
    };
    let (request, _effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);

    assert_eq!(
        *lock(&harness.seen.representation),
        Some(BodyRepresentation::PreservedContentCoded)
    );
    assert_eq!(*lock(&harness.seen.codings), [EntityCoding::Gzip]);
    assert_eq!(*lock(&harness.seen.content), encoded);
    assert_eq!(*lock(&harness.seen.trailer_count), Some(1));
    assert_eq!(
        request.body_representation(),
        BodyRepresentation::PreservedContentCoded
    );
    assert_eq!(request.facts().body().framing(), BodyFraming::Chunked);
    assert!(request.body.trailers.is_some());
}

#[tokio::test]
async fn bounded_decoders_normalize_gzip_and_deflate_entities() {
    for (coding, encoded) in [
        ("gzip", gzip(b"{\"secret\":\"decoded\"}")),
        ("x-gzip", gzip(b"{\"secret\":\"decoded\"}")),
        ("deflate", zlib(b"{\"secret\":\"decoded\"}")),
    ] {
        let clock = Arc::new(FakeClock::new(1));
        let harness = Harness::new(Script::Forward, binding_input());
        let split = encoded.len() / 2;
        let spec = RequestSpec::post(vec![encoded[..split].to_vec(), encoded[split..].to_vec()])
            .with_header("content-encoding", coding.as_bytes());
        let (request, _effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);

        assert_eq!(*lock(&harness.seen.content), b"{\"secret\":\"decoded\"}");
        assert_eq!(
            harness.seen.source_content_len.load(Ordering::SeqCst),
            u64::try_from(encoded.len()).expect("encoded length")
        );
        assert_eq!(20, request.body.observed_bytes);
        assert!(lock(&harness.seen.codings).is_empty());
        assert!(header_names(&request).is_empty(), "{coding}");
        assert_eq!(retained(&request), b"{\"secret\":\"decoded\"}");
        assert_eq!(
            request.facts().body().framing(),
            BodyFraming::ContentLength(20)
        );
    }
}

#[tokio::test]
async fn bounded_zstd_request_reaches_hook_as_canonical_identity() {
    let payload = b"{\"secret\":\"decoded\"}";
    let encoded = zstd_frame(payload);
    let binding = HttpUnitBindingInput {
        entity_decoders: Some(HttpEntityDecoders::new(&[EntityCoding::Zstd], 4096).unwrap()),
        ..binding_input()
    };
    let harness = Harness::new(Script::Forward, binding);
    let spec = RequestSpec::post(encoded.chunks(3).map(<[u8]>::to_vec).collect())
        .with_header("content-encoding", b"zstd");
    let (request, _) = expect_forward(
        harness
            .execute(unit_request_with_budget(
                Arc::new(FakeClock::new(1)),
                spec,
                1 << 25,
            ))
            .await,
    );
    assert_eq!(*lock(&harness.seen.content), payload);
    assert_eq!(
        harness.seen.source_content_len.load(Ordering::SeqCst),
        u64::try_from(encoded.len()).unwrap()
    );
    assert!(lock(&harness.seen.codings).is_empty());
    assert_eq!(header_names(&request), [] as [&str; 0]);
    assert_eq!(retained(&request), payload);
    assert_eq!(
        request.facts().body().framing(),
        BodyFraming::ContentLength(20)
    );
}

#[tokio::test]
async fn decoding_rejections_follow_the_unsupported_action() {
    let cases: Vec<(&[u8], Vec<u8>, EntityDecodeError)> = vec![
        (
            b"deflate",
            zlib(b"x"),
            EntityDecodeError::DecoderDisabled(EntityCoding::Deflate),
        ),
        (
            b"br",
            b"not-brotli".to_vec(),
            EntityDecodeError::UnsupportedCoding(EntityCoding::Brotli),
        ),
        (
            b"zstd",
            b"not-zstd".to_vec(),
            EntityDecodeError::DecoderDisabled(EntityCoding::Zstd),
        ),
        (b"compress", b"x".to_vec(), EntityDecodeError::UnknownCoding),
        (
            b"gzip, identity",
            gzip(b"x"),
            EntityDecodeError::AmbiguousCoding,
        ),
        (
            b"gzip",
            b"not gzip at all".to_vec(),
            EntityDecodeError::Malformed,
        ),
    ];
    for (coding, body, expected) in cases {
        let gzip_only = HttpUnitBindingInput {
            entity_decoders: Some(HttpEntityDecoders::new(&[EntityCoding::Gzip], 4_096).unwrap()),
            ..binding_input()
        };
        let clock = Arc::new(FakeClock::new(1));
        let harness = Harness::new(Script::Forward, gzip_only);
        let spec = RequestSpec::post(vec![body.clone()]).with_header("content-encoding", coding);
        assert_eq!(
            expect_err(harness.execute(unit_request(clock, spec)).await),
            HttpUnitError::Decode(expected)
        );
        assert!(!harness.seen.invoked.load(Ordering::SeqCst));
        assert_eq!(
            harness.fence_outcomes(),
            [PublicationFenceOutcome::NotPublished]
        );

        let deny = HttpUnitBindingInput {
            entity_decoders: Some(HttpEntityDecoders::new(&[EntityCoding::Gzip], 4_096).unwrap()),
            on_unsupported: HttpUnitFailureAction::Deny,
            ..binding_input()
        };
        let clock = Arc::new(FakeClock::new(1));
        let harness = Harness::new(Script::Forward, deny);
        let spec = RequestSpec::post(vec![body.clone()]).with_header("content-encoding", coding);
        assert!(matches!(
            harness.execute(unit_request(clock, spec)).await,
            Ok(CompletedHttpUnit::Deny(ProcessingDenialReason::Failure))
        ));

        let cont = HttpUnitBindingInput {
            entity_decoders: Some(HttpEntityDecoders::new(&[EntityCoding::Gzip], 4_096).unwrap()),
            on_unsupported: HttpUnitFailureAction::Continue,
            ..binding_input()
        };
        let clock = Arc::new(FakeClock::new(1));
        let harness = Harness::new(Script::Forward, cont);
        let spec = RequestSpec::post(vec![body.clone()]).with_header("content-encoding", coding);
        let (request, _effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);
        assert!(!harness.seen.invoked.load(Ordering::SeqCst));
        assert_eq!(retained(&request), body);
        assert_eq!(
            request.body_representation(),
            BodyRepresentation::PreservedContentCoded
        );
    }
}

#[tokio::test]
async fn oversized_decoded_entities_follow_the_oversize_action() {
    let encoded = gzip(&[b'a'; 300]);
    for (action, expect_deny) in [
        (HttpUnitFailureAction::Error, false),
        (HttpUnitFailureAction::Deny, true),
    ] {
        let clock = Arc::new(FakeClock::new(1));
        let harness = Harness::new(
            Script::Forward,
            HttpUnitBindingInput {
                entity_decoders: Some(HttpEntityDecoders::new(&[EntityCoding::Gzip], 299).unwrap()),
                on_oversize: action,
                ..binding_input()
            },
        );
        let spec =
            RequestSpec::post(vec![encoded.clone()]).with_header("content-encoding", b"gzip");
        let result = harness.execute(unit_request(clock, spec)).await;
        if expect_deny {
            assert!(matches!(
                result,
                Ok(CompletedHttpUnit::Deny(ProcessingDenialReason::Failure))
            ));
        } else {
            assert_eq!(
                expect_err(result),
                HttpUnitError::Decode(EntityDecodeError::DecodedTooLarge)
            );
        }
        assert!(!harness.seen.invoked.load(Ordering::SeqCst));
    }

    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(
        Script::Forward,
        HttpUnitBindingInput {
            entity_decoders: Some(HttpEntityDecoders::new(&[EntityCoding::Gzip], 300).unwrap()),
            ..binding_input()
        },
    );
    let spec = RequestSpec::post(vec![encoded]).with_header("content-encoding", b"gzip");
    let (request, _effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);
    assert_eq!(retained(&request).len(), 300);
}

#[tokio::test]
async fn replacement_repairs_declarations_and_preserves_admitted_trailers() {
    // HTTP/1.1: the preserved trailer set requires chunked framing.
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Replace(b"clean".to_vec()), binding_input());
    let spec = RequestSpec {
        headers: vec![
            field("content-encoding", b"gzip"),
            field("content-type", b"application/json"),
            field("trailer", b"x-checksum"),
            field("transfer-encoding", b"chunked"),
        ],
        framing: BodyFraming::Chunked,
        trailers: Some(vec![field("x-checksum", b"ok")]),
        ..RequestSpec::post(vec![gzip(b"{\"secret\":true}")])
    };
    let (mut request, _effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);

    assert_eq!(*lock(&harness.seen.content), b"{\"secret\":true}");
    assert_eq!(*lock(&harness.seen.trailer_count), Some(1));
    assert_eq!(header_names(&request), ["content-type"]);
    assert_eq!(request.facts().body().framing(), BodyFraming::Chunked);
    assert_eq!(
        request.body_representation(),
        BodyRepresentation::CanonicalIdentity
    );
    let trailers = request.body.trailers.clone().expect("trailers preserved");
    assert_eq!(trailers.len(), 1);
    let preserved = trailers.iter().next().unwrap();
    assert_eq!(preserved.name(), "x-checksum");
    assert_eq!(preserved.value(), b"ok");
    assert_eq!(request.body.bounds().trailer_count(), 16);
    assert_eq!(replay(&mut request), b"clean");
    assert!(request.body.replay_trailers().unwrap().is_some());
    assert!(request.revision() > RuntimeRequest::INITIAL_REVISION);

    // HTTP/2 keeps stream framing with the trailers.
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Replace(b"clean".to_vec()), binding_input());
    let spec = RequestSpec {
        version: HttpVersion::Http2,
        headers: vec![
            field("content-encoding", b"gzip"),
            field("content-type", b"application/json"),
        ],
        framing: BodyFraming::Http2Stream,
        trailers: Some(vec![field("x-checksum", b"ok")]),
        ..RequestSpec::post(vec![gzip(b"{\"secret\":true}")])
    };
    let (request, _effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);
    assert_eq!(request.facts().body().framing(), BodyFraming::Http2Stream);
    assert_eq!(header_names(&request), ["content-type"]);
    assert_eq!(
        request.body.trailers.as_ref().map(RuntimeTrailers::len),
        Some(1)
    );

    // Without trailers an HTTP/1.1 replacement is content-length framed.
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Replace(b"clean".to_vec()), binding_input());
    let spec = RequestSpec {
        headers: vec![
            field("content-encoding", b"gzip"),
            field("transfer-encoding", b"chunked"),
        ],
        framing: BodyFraming::Chunked,
        ..RequestSpec::post(vec![gzip(b"{\"secret\":true}")])
    };
    let (request, _effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);
    assert_eq!(
        request.facts().body().framing(),
        BodyFraming::ContentLength(5)
    );
    assert!(request.body.trailers.is_none());
}

#[tokio::test]
async fn a_unit_whose_representation_differs_from_the_binding_fails_closed() {
    // A binding compiled against canonical identity with a replacement grant
    // and no decoder satisfies the 10.3 compile rule; a preserved
    // content-coded entity reaching it at run time would hand the hook coded
    // bytes the rule never admitted. The mismatch is not configurable: even
    // `on_failure = continue` fails closed, the hook never runs, and the
    // fence reports `NotPublished`.
    for on_failure in [
        HttpUnitFailureAction::Error,
        HttpUnitFailureAction::Continue,
        HttpUnitFailureAction::Deny,
    ] {
        let clock = Arc::new(FakeClock::new(1));
        let harness = Harness::new(
            Script::Forward,
            HttpUnitBindingInput {
                representation: BodyRepresentation::CanonicalIdentity,
                entity_decoders: None,
                on_failure,
                on_unsupported: on_failure,
                ..binding_input()
            },
        );
        let spec = RequestSpec::post(vec![gzip(b"{\"secret\":true}")])
            .with_header("content-encoding", b"gzip");
        let error = expect_err(harness.execute(unit_request(clock, spec)).await);
        assert_eq!(error, HttpUnitError::RepresentationMismatch);
        assert!(!harness.seen.invoked.load(Ordering::SeqCst));
        assert_eq!(
            harness.fence_outcomes(),
            [PublicationFenceOutcome::NotPublished]
        );
    }
}

#[tokio::test]
async fn identity_entities_are_canonicalized_without_a_second_copy() {
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Forward, binding_input());
    let spec = RequestSpec {
        headers: vec![field("transfer-encoding", b"chunked")],
        framing: BodyFraming::Chunked,
        trailers: Some(vec![field("x-checksum", b"ok")]),
        ..RequestSpec::post(vec![b"alpha".to_vec(), b"-omega".to_vec()])
    };
    let (mut request, _effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);
    assert_eq!(
        *lock(&harness.seen.representation),
        Some(BodyRepresentation::CanonicalIdentity)
    );
    // The retained chunks are the admitted ones (a copy would have merged
    // them into one replacement allocation).
    assert_eq!(request.body.observed_chunks.len(), 2);
    assert_eq!(request.facts().body().framing(), BodyFraming::Chunked);
    assert_eq!(header_names(&request), [] as [&str; 0]);
    assert_eq!(
        request.body.trailers.as_ref().map(RuntimeTrailers::len),
        Some(1)
    );
    assert_eq!(replay(&mut request), b"alpha-omega");
    assert!(request.revision() > RuntimeRequest::INITIAL_REVISION);
}

#[tokio::test]
async fn replacement_requires_a_grant_exact_basis_and_bounded_length() {
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(
        Script::Replace(b"x".to_vec()),
        HttpUnitBindingInput {
            replacement: None,
            ..binding_input()
        },
    );
    assert_eq!(
        expect_err(
            harness
                .execute(unit_request(clock, RequestSpec::post(vec![b"a".to_vec()])))
                .await
        ),
        HttpUnitError::InvalidDecision
    );

    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(
        Script::ReplaceAtBasis(u64::MAX, b"x".to_vec()),
        binding_input(),
    );
    assert_eq!(
        expect_err(
            harness
                .execute(unit_request(clock, RequestSpec::post(vec![b"a".to_vec()])))
                .await
        ),
        HttpUnitError::InvalidDecision
    );

    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(
        Script::Replace(vec![b'x'; 9]),
        HttpUnitBindingInput {
            replacement: Some(HttpUnitReplacementGrant::new(8)),
            ..binding_input()
        },
    );
    assert_eq!(
        expect_err(
            harness
                .execute(unit_request(clock, RequestSpec::post(vec![b"a".to_vec()])))
                .await
        ),
        HttpUnitError::InvalidDecision
    );

    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(
        Script::Replace(vec![b'x'; 9]),
        HttpUnitBindingInput {
            replacement: Some(HttpUnitReplacementGrant::new(8)),
            on_failure: HttpUnitFailureAction::Continue,
            ..binding_input()
        },
    );
    let (request, _effects) = expect_forward(
        harness
            .execute(unit_request(clock, RequestSpec::post(vec![b"a".to_vec()])))
            .await,
    );
    assert_eq!(retained(&request), b"a");
}

#[tokio::test]
async fn integrity_bound_entities_reject_mutation_unless_explicitly_allowed() {
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Forward, binding_input());
    let spec = RequestSpec::post(vec![gzip(b"signed")])
        .with_header("content-encoding", b"gzip")
        .with_header("content-digest", b"sha-256=:abc:");
    assert_eq!(
        expect_err(harness.execute(unit_request(clock, spec)).await),
        HttpUnitError::IntegrityBoundEntity
    );
    assert!(!harness.seen.invoked.load(Ordering::SeqCst));

    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Replace(b"tampered".to_vec()), binding_input());
    let spec =
        RequestSpec::post(vec![b"signed".to_vec()]).with_header("signature-input", b"sig=()");
    assert_eq!(
        expect_err(harness.execute(unit_request(clock, spec)).await),
        HttpUnitError::IntegrityBoundEntity
    );
    assert!(!harness.seen.invoked.load(Ordering::SeqCst));

    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Forward, binding_input());
    let spec = RequestSpec::post(vec![b"signed".to_vec()]).with_header("content-md5", b"Q2hlY2s=");
    assert_eq!(
        expect_err(harness.execute(unit_request(clock, spec)).await),
        HttpUnitError::IntegrityBoundEntity
    );
    assert!(!harness.seen.invoked.load(Ordering::SeqCst));

    // Retaining an integrity-bound identity entity without normalization is
    // safe: the hook may observe it, but replacement remains prohibited.
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Forward, preserved_binding_input());
    let spec = RequestSpec::post(vec![b"signed".to_vec()]).with_header("content-md5", b"Q2hlY2s=");
    let (request, _effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);
    assert_eq!(retained(&request), b"signed");
    assert!(harness.seen.integrity_bound.load(Ordering::SeqCst));

    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(
        Script::Replace(b"allowed".to_vec()),
        HttpUnitBindingInput {
            integrity_bound: IntegrityBoundEntityPolicy::AllowMutation,
            ..binding_input()
        },
    );
    let spec = RequestSpec::post(vec![gzip(b"signed")])
        .with_header("content-encoding", b"gzip")
        .with_header("content-digest", b"sha-256=:abc:");
    let (request, _effects) = expect_forward(harness.execute(unit_request(clock, spec)).await);
    assert_eq!(retained(&request), b"allowed");
}

#[tokio::test]
async fn trailer_integrity_fields_bind_identity_normalization() {
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Forward, binding_input());
    let spec = RequestSpec {
        headers: vec![field("transfer-encoding", b"chunked")],
        framing: BodyFraming::Chunked,
        trailers: Some(vec![field("signature", b"sig=:abc:")]),
        ..RequestSpec::post(vec![b"signed".to_vec()])
    };
    assert_eq!(
        expect_err(harness.execute(unit_request(clock, spec)).await),
        HttpUnitError::IntegrityBoundEntity
    );
    assert!(!harness.seen.invoked.load(Ordering::SeqCst));
}

#[tokio::test]
async fn deny_and_synthesis_suppress_the_unit_and_report_not_published() {
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Deny, binding_input());
    assert!(matches!(
        harness
            .execute(unit_request(
                clock,
                RequestSpec::post(vec![b"denied".to_vec()])
            ))
            .await,
        Ok(CompletedHttpUnit::Deny(
            ProcessingDenialReason::ExplicitRejection
        ))
    ));
    assert_eq!(
        harness.fence_outcomes(),
        [PublicationFenceOutcome::NotPublished]
    );

    let clock = Arc::new(FakeClock::new(1));
    let input = unit_request(clock.clone(), RequestSpec::post(vec![b"input".to_vec()]));
    let response = response(clock, &input, 429, vec![b"limited".to_vec()]);
    let harness = Harness::new(Script::Synthesize(synthetic(response)), binding_input());
    let Ok(CompletedHttpUnit::Synthesize(response)) = harness.execute(input).await else {
        panic!("synthetic outcome expected");
    };
    assert_eq!(response.connection(), HttpUnitConnectionDisposition::Close);
    let (mut response, connection) = response.into_parts();
    assert_eq!(connection, HttpUnitConnectionDisposition::Close);
    assert_eq!(response.status(), 429);
    let mut body = Vec::new();
    while let Some(chunk) = poll_fn(|context| response.poll_body_chunk(context))
        .await
        .unwrap()
    {
        body.extend_from_slice(chunk.as_bytes());
    }
    assert_eq!(body, b"limited");
    assert_eq!(
        harness.fence_outcomes(),
        [PublicationFenceOutcome::NotPublished]
    );
}

#[tokio::test]
async fn synthesis_rejects_invalid_complete_responses() {
    let clock = Arc::new(FakeClock::new(1));
    let input = unit_request(clock.clone(), RequestSpec::post(Vec::new()));
    let coded = response_with(
        clock.clone(),
        &input,
        200,
        Vec::new(),
        vec![field("content-encoding", b"gzip")],
        BodyRetention::Replayable,
    );
    assert_invalid_synthetic(input, coded).await;

    let input = unit_request(clock.clone(), RequestSpec::post(Vec::new()));
    let single_pass = response_with(
        clock.clone(),
        &input,
        200,
        vec![b"single-pass".to_vec()],
        Vec::new(),
        BodyRetention::SinglePass,
    );
    assert_invalid_synthetic(input, single_pass).await;

    let input = unit_request(clock.clone(), RequestSpec::post(Vec::new()));
    let no_body_status = response(clock.clone(), &input, 204, vec![b"forbidden".to_vec()]);
    assert_invalid_synthetic(input, no_body_status).await;

    let head = unit_request(
        clock.clone(),
        RequestSpec {
            method: "HEAD",
            ..RequestSpec::post(Vec::new())
        },
    );
    let head_body = response(clock, &head, 200, vec![b"forbidden".to_vec()]);
    assert_invalid_synthetic(head, head_body).await;
}

#[tokio::test]
async fn invalid_synthesis_obeys_the_failure_action() {
    for action in [HttpUnitFailureAction::Continue, HttpUnitFailureAction::Deny] {
        let clock = Arc::new(FakeClock::new(1));
        let input = unit_request(clock.clone(), RequestSpec::post(vec![b"original".to_vec()]));
        let invalid = response_with(
            clock,
            &input,
            200,
            Vec::new(),
            vec![field("content-encoding", b"gzip")],
            BodyRetention::Replayable,
        );
        let harness = Harness::new(
            Script::Synthesize(synthetic(invalid)),
            HttpUnitBindingInput {
                on_failure: action,
                ..binding_input()
            },
        );
        let result = harness.execute(input).await;
        if action == HttpUnitFailureAction::Continue {
            let (request, _effects) = expect_forward(result);
            assert_eq!(retained(&request), b"original");
        } else {
            assert!(matches!(
                result,
                Ok(CompletedHttpUnit::Deny(ProcessingDenialReason::Failure))
            ));
        }
    }
}

#[tokio::test]
async fn synthetic_response_is_bound_to_the_request_that_derived_its_policy() {
    let clock = Arc::new(FakeClock::new(1));
    let first = unit_request(clock.clone(), RequestSpec::post(Vec::new()));
    let foreign_response = response(clock.clone(), &first, 200, Vec::new());
    let second = unit_request(clock, RequestSpec::post(Vec::new()));
    let harness = Harness::new(
        Script::Synthesize(synthetic(foreign_response)),
        binding_input(),
    );
    assert_eq!(
        expect_err(harness.execute(second).await),
        HttpUnitError::InvalidSyntheticResponse
    );
}

#[tokio::test]
async fn hook_failures_follow_the_failure_action() {
    for (action, check) in [
        (HttpUnitFailureAction::Error, "error"),
        (HttpUnitFailureAction::Deny, "deny"),
        (HttpUnitFailureAction::Continue, "continue"),
    ] {
        let clock = Arc::new(FakeClock::new(1));
        let harness = Harness::new(
            Script::Error(HttpUnitHookFailure::AtCapacity),
            HttpUnitBindingInput {
                on_failure: action,
                ..binding_input()
            },
        );
        let result = harness
            .execute(unit_request(
                clock,
                RequestSpec::post(vec![b"payload".to_vec()]),
            ))
            .await;
        match check {
            "error" => assert_eq!(
                expect_err(result),
                HttpUnitError::Hook(HttpUnitHookFailure::AtCapacity)
            ),
            "deny" => assert!(matches!(
                result,
                Ok(CompletedHttpUnit::Deny(ProcessingDenialReason::Failure))
            )),
            _ => {
                let (request, _effects) = expect_forward(result);
                assert_eq!(retained(&request), b"payload");
            }
        }
    }
}

#[tokio::test]
async fn deadline_during_hook_applies_failure_action_but_cancellation_never_fails_open() {
    for action in [HttpUnitFailureAction::Continue, HttpUnitFailureAction::Deny] {
        let fake = Arc::new(FakeClock::new(1));
        let clock: Arc<dyn Clock> = Arc::new(WakingClock(Arc::clone(&fake)));
        let harness = Harness::new(
            Script::AdvanceToDeadline(Arc::clone(&fake)),
            HttpUnitBindingInput {
                on_failure: action,
                ..binding_input()
            },
        );
        let result = harness
            .execute(unit_request(
                clock,
                RequestSpec::post(vec![b"late".to_vec()]),
            ))
            .await;
        if action == HttpUnitFailureAction::Continue {
            let (request, _effects) = expect_forward(result);
            assert_eq!(retained(&request), b"late");
        } else {
            assert!(matches!(
                result,
                Ok(CompletedHttpUnit::Deny(ProcessingDenialReason::Failure))
            ));
        }
        // The deadline made the hook's own token sticky before the hook
        // future was dropped.
        assert!(
            lock(&harness.seen.cancellation)
                .as_ref()
                .is_some_and(ForwardingCancellation::is_cancelled),
            "deadline cancels the hook token"
        );
    }

    let fake = Arc::new(FakeClock::new(1));
    let clock: Arc<dyn Clock> = Arc::new(WakingClock(Arc::clone(&fake)));
    let harness = Harness::new(
        Script::AdvanceToDeadline(Arc::clone(&fake)),
        HttpUnitBindingInput {
            on_failure: HttpUnitFailureAction::Error,
            on_capacity: CapacityAction::Error,
            capacity_forwarding_budget: None,
            ..binding_input()
        },
    );
    assert_eq!(
        expect_err(
            harness
                .execute(unit_request(
                    clock,
                    RequestSpec::post(vec![b"late".to_vec()])
                ))
                .await
        ),
        HttpUnitError::DeadlineExceeded
    );

    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(
        Script::Pending,
        HttpUnitBindingInput {
            on_failure: HttpUnitFailureAction::Continue,
            ..binding_input()
        },
    );
    let (hook, seen) = ScriptedHook::new(Script::Cancel(Arc::clone(&harness.cancellation)));
    let harness = Harness {
        hook,
        seen,
        ..harness
    };
    assert_eq!(
        expect_err(
            harness
                .execute(unit_request(
                    clock,
                    RequestSpec::post(vec![b"never".to_vec()])
                ))
                .await
        ),
        HttpUnitError::Cancelled
    );
    assert!(
        lock(&harness.seen.cancellation)
            .as_ref()
            .is_some_and(ForwardingCancellation::is_cancelled),
        "owner cancellation cancels the hook token"
    );
    assert_eq!(
        harness.fence_outcomes(),
        [PublicationFenceOutcome::NotPublished]
    );
}

#[tokio::test]
async fn cancellation_and_deadline_before_the_hook_stop_processing() {
    let clock = Arc::new(FakeClock::new(10));
    let harness = Harness::new(Script::Pending, binding_input());
    harness.cancellation.cancel();
    assert_eq!(
        expect_err(
            harness
                .execute(unit_request(clock.clone(), RequestSpec::post(Vec::new())))
                .await
        ),
        HttpUnitError::Cancelled
    );
    assert!(!harness.seen.invoked.load(Ordering::SeqCst));

    let harness = Harness {
        deadline: 10,
        ..Harness::new(Script::Pending, binding_input())
    };
    assert_eq!(
        expect_err(
            harness
                .execute(unit_request(clock, RequestSpec::post(Vec::new())))
                .await
        ),
        HttpUnitError::DeadlineExceeded
    );
    assert!(!harness.seen.invoked.load(Ordering::SeqCst));
}

struct DeadlineSource {
    stage: u8,
    pending_copy: Option<crate::BodyChunkCopy>,
    clock: Arc<FakeClock>,
}
impl BodySource for DeadlineSource {
    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        budget: &BodyBudget,
    ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
        let bytes: &[u8] = match self.stage {
            0 => b"prefix-",
            1 => {
                let mut copy = budget.begin_chunk_copy(4).unwrap();
                copy.push_fragment(b"ta").unwrap();
                self.pending_copy = Some(copy);
                self.stage = 2;
                self.clock.advance_to(10);
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            2 => {
                let mut copy = self.pending_copy.take().unwrap();
                copy.push_fragment(b"il").unwrap();
                self.stage = 3;
                return Poll::Ready(copy.finish().map(BodySourceEvent::Chunk));
            }
            _ => return Poll::Ready(Ok(BodySourceEvent::End)),
        };
        self.stage += 1;
        let mut copy = budget.begin_chunk_copy(bytes.len() as u64).unwrap();
        copy.push_fragment(bytes).unwrap();
        Poll::Ready(copy.finish().map(BodySourceEvent::Chunk))
    }
    fn poll_trailers(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _budget: &BodyBudget,
    ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
        Poll::Ready(Ok(None))
    }
}

#[tokio::test]
async fn processing_deadlines_forward_intact_original_under_continue() {
    for (read_prefix, expire_before_call) in [(false, true), (true, true), (false, false)] {
        for explicit_budget in [false, true] {
            for action in [
                HttpUnitFailureAction::Continue,
                HttpUnitFailureAction::Deny,
                HttpUnitFailureAction::Error,
            ] {
                let clock = Arc::new(FakeClock::new(1));
                let mut request = unit_request(
                    Arc::new(WakingClock(clock.clone())),
                    RequestSpec::post(vec![b"prefix-tail".to_vec()]),
                );
                let original_budget = request.body.budget.clone();
                request.body.source = Box::pin(DeadlineSource {
                    stage: 0,
                    pending_copy: None,
                    clock: clock.clone(),
                });
                if read_prefix {
                    assert_eq!(
                        poll_fn(|cx| request.poll_body_chunk(cx))
                            .await
                            .unwrap()
                            .unwrap()
                            .as_bytes(),
                        b"prefix-"
                    );
                }
                if expire_before_call {
                    clock.advance_to(10);
                }
                let harness = Harness {
                    deadline: 10,
                    ..Harness::new(
                        Script::Deny,
                        HttpUnitBindingInput {
                            on_failure: action,
                            capacity_forwarding_budget: explicit_budget
                                .then(fixture_forwarding_budget),
                            ..preserved_binding_input()
                        },
                    )
                };
                let result = harness.execute(request).await;
                match action {
                    HttpUnitFailureAction::Continue => {
                        let (mut request, effects) = expect_forward(result);
                        assert!(request.binding().is_ok());
                        assert!(Arc::ptr_eq(&request.body.budget.0, &original_budget.0));
                        let mut bytes = Vec::new();
                        while let Some(chunk) =
                            poll_fn(|cx| request.poll_body_chunk(cx)).await.unwrap()
                        {
                            bytes.extend_from_slice(chunk.as_bytes());
                        }
                        assert_eq!(bytes, b"prefix-tail");
                        assert!(effects.fence.is_none());
                        assert!(effects.outputs.is_empty());
                    }
                    HttpUnitFailureAction::Deny => {
                        assert!(matches!(
                            result,
                            Ok(CompletedHttpUnit::Deny(ProcessingDenialReason::Failure))
                        ));
                    }
                    HttpUnitFailureAction::Error => {
                        assert_eq!(expect_err(result), HttpUnitError::DeadlineExceeded);
                    }
                }
                assert!(!harness.seen.invoked.load(Ordering::SeqCst));
                assert_eq!(
                    *lock(&harness.seen.resolved_failures),
                    vec![(HttpUnitError::DeadlineExceeded, action)]
                );
                assert_eq!(
                    harness.fence_outcomes(),
                    [PublicationFenceOutcome::NotPublished]
                );
            }
        }
    }
}

#[tokio::test]
async fn failed_replacement_fallback_restores_original_and_aborts_candidate_fence() {
    let budget = fixture_forwarding_budget();
    let harness = Harness::new(
        Script::Replace(vec![b'X'; 1024]),
        HttpUnitBindingInput {
            on_capacity: CapacityAction::Continue,
            capacity_forwarding_budget: Some(budget.clone()),
            on_failure: HttpUnitFailureAction::Continue,
            ..binding_input()
        },
    );
    // Invalidate the alternative storage after binding validation to exercise
    // failure of the fallback itself, rather than the initial candidate copy.
    budget.0.lock().unwrap().retention = Some(BodyRetention::Replayable);
    let source = unit_request_with_budget(
        Arc::new(FakeClock::new(1)),
        RequestSpec::post(vec![b"original".to_vec()]),
        256,
    );
    let (request, effects) = expect_forward(harness.execute(source).await);
    assert_eq!(retained(&request), b"original");
    assert!(effects.fence.is_none());
    assert_eq!(
        harness.fence_outcomes(),
        [PublicationFenceOutcome::NotPublished]
    );
}

#[tokio::test]
async fn deadline_binding_and_body_bounds_are_checked_before_the_hook() {
    for deadline in [1_000, 1_001] {
        let clock = Arc::new(FakeClock::new(1));
        let harness = Harness {
            deadline,
            ..Harness::new(Script::Forward, binding_input())
        };
        assert_eq!(
            expect_err(
                harness
                    .execute(unit_request(clock, RequestSpec::post(Vec::new())))
                    .await
            ),
            HttpUnitError::InvalidDeadlineBinding
        );
        assert!(!harness.seen.invoked.load(Ordering::SeqCst));
    }

    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Forward, binding_input());
    let spec = RequestSpec {
        source_limit: 4,
        canonical_limit: 64,
        ..RequestSpec::post(vec![b"oversized".to_vec()])
    };
    assert_eq!(
        expect_err(harness.execute(unit_request(clock, spec)).await),
        HttpUnitError::Body(RuntimeError::LimitExceeded)
    );
    assert!(!harness.seen.invoked.load(Ordering::SeqCst));
}

#[tokio::test]
async fn publication_fence_follows_forwarding_progress() {
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Forward, binding_input());
    let (_request, effects) = expect_forward(
        harness
            .execute(unit_request(
                clock,
                RequestSpec::post(vec![b"body".to_vec()]),
            ))
            .await,
    );
    let fence = effects
        .fence
        .clone()
        .expect("forwarded units carry the fence");
    fence.cross();
    assert_eq!(
        harness.fence_outcomes(),
        [PublicationFenceOutcome::PublicationStarted]
    );
    fence.transfer_complete();
    drop(fence);
    drop(effects);
    assert_eq!(
        harness.fence_outcomes(),
        [PublicationFenceOutcome::PublicationStarted]
    );

    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Forward, binding_input());
    let (_request, effects) = expect_forward(
        harness
            .execute(unit_request(
                clock,
                RequestSpec::post(vec![b"body".to_vec()]),
            ))
            .await,
    );
    let fence = effects.fence.clone().unwrap();
    fence.cross();
    fence.transfer_failed();
    assert_eq!(
        harness.fence_outcomes(),
        [PublicationFenceOutcome::PublicationStarted]
    );
}

#[test]
fn dropping_a_bound_call_before_execution_aborts_the_fence() {
    let harness = Harness::new(Script::Forward, binding_input());
    drop(harness.call());
    assert_eq!(
        harness.fence_outcomes(),
        [PublicationFenceOutcome::NotPublished]
    );
}

#[test]
fn unit_call_preserves_send_and_sync_contract() {
    fn requires<T: Send + Sync>() {}
    requires::<HttpUnitCall>();
}

#[tokio::test]
async fn original_selection_restores_encoded_source_and_replacement_retains_rollback() {
    let encoded = gzip(b"original secret");
    for original in [true, false] {
        let script = if original {
            Script::ForwardOriginal
        } else {
            Script::Replace(b"candidate".to_vec())
        };
        let harness = Harness::new(script, binding_input());
        let mut source = unit_request(
            Arc::new(FakeClock::new(1)),
            RequestSpec::post(vec![encoded.clone()]).with_header("content-encoding", b"gzip"),
        );
        // Body completion advances the request's revision independently of
        // processing. Rollback must retain that completed-source binding.
        while poll_fn(|context| source.poll_body_chunk(context))
            .await
            .unwrap()
            .is_some()
        {}
        let _ = poll_fn(|context| source.poll_trailers(context))
            .await
            .unwrap();
        let original_revision = source.revision();
        let original_headers = source.facts().headers().to_vec();
        let (mut request, mut effects) = expect_forward(harness.execute(source).await);
        assert_eq!(effects.original_selected, original);
        if original {
            assert!(effects.original.is_none());
        } else {
            assert_eq!(retained(&request), b"candidate");
            effects
                .original
                .take()
                .expect("candidate keeps exact source until admission")
                .restore(&mut request);
        }
        assert_eq!(retained(&request), encoded);
        assert_eq!(request.revision(), original_revision);
        assert_eq!(request.facts().headers(), original_headers);
        assert_eq!(
            request.body_representation(),
            BodyRepresentation::PreservedContentCoded
        );
    }
}

#[tokio::test]
async fn explicit_original_forward_discards_processing_outputs_without_claiming_success() {
    let input = HttpUnitBindingInput {
        outputs: vec![HttpUnitOutputGrant::new(
            slot("processor-token"),
            16,
            CredentialTransportRequirement::TlsRequired,
        )],
        ..binding_input()
    };
    let harness = Harness::new(Script::ForwardOriginal, input);
    let (_request, effects) = expect_forward(
        harness
            .execute(unit_request(
                Arc::new(FakeClock::new(1)),
                RequestSpec::post(vec![b"original".to_vec()]),
            ))
            .await,
    );
    assert!(effects.outputs_suppressed);
    assert!(effects.outputs.is_empty());
    assert!(effects.output_grants.is_empty());
}

#[tokio::test]
async fn restored_original_preserves_validated_outputs_fence_and_late_rollback() {
    let encoded = gzip(b"decoded content");
    let granted = slot("accepted-token");
    let harness = Harness::new(
        Script::RestoreOriginalWithOutputs(vec![(granted.clone(), b"secret".to_vec())]),
        HttpUnitBindingInput {
            outputs: vec![HttpUnitOutputGrant::new(
                granted.clone(),
                16,
                CredentialTransportRequirement::TlsRequired,
            )],
            ..binding_input()
        },
    );
    let source = unit_request(
        Arc::new(FakeClock::new(1)),
        RequestSpec::post(vec![encoded.clone()]).with_header("content-encoding", b"gzip"),
    );
    let headers = source.facts().headers().to_vec();
    let (mut request, mut effects) = expect_forward(harness.execute(source).await);
    assert_eq!(*lock(&harness.seen.content), b"decoded content");
    assert_eq!(retained(&request), encoded);
    assert_eq!(request.facts().headers(), headers);
    assert_eq!(
        request.body_representation(),
        BodyRepresentation::PreservedContentCoded
    );
    assert!(!effects.outputs_suppressed);
    assert!(effects.original_selected);
    assert_eq!(effects.outputs.slots().collect::<Vec<_>>(), [&granted]);
    assert_eq!(effects.output_grants.len(), 1);
    assert_eq!(
        harness.fence_outcomes(),
        [] as [crate::publication_fence::PublicationFenceOutcome; 0]
    );
    effects
        .original
        .take()
        .expect("late rollback retained")
        .restore(&mut request);
    assert_eq!(retained(&request), encoded);
    effects
        .fence
        .as_ref()
        .expect("successful selection fence retained")
        .cross();
    assert_eq!(
        harness.fence_outcomes(),
        [PublicationFenceOutcome::PublicationStarted]
    );
}

#[tokio::test]
async fn restored_original_rejects_ungranted_outputs() {
    let harness = Harness::new(
        Script::RestoreOriginalWithOutputs(vec![(slot("ungranted"), b"secret".to_vec())]),
        HttpUnitBindingInput {
            on_failure: HttpUnitFailureAction::Deny,
            ..binding_input()
        },
    );
    assert!(matches!(
        harness
            .execute(unit_request(
                Arc::new(FakeClock::new(1)),
                RequestSpec::post(vec![b"original".to_vec()]),
            ))
            .await,
        Ok(CompletedHttpUnit::Deny(ProcessingDenialReason::Failure))
    ));
    assert_eq!(
        harness.fence_outcomes(),
        [PublicationFenceOutcome::NotPublished]
    );
}

#[test]
fn staged_output_rollback_preserves_accepted_slots_and_releases_removed_slots() {
    let accepted = slot("accepted");
    let rejected = slot("rejected");
    let mut outputs = HttpUnitStagedOutputs::new();
    outputs
        .stage(accepted.clone(), zeroize::Zeroizing::new(b"kept".to_vec()))
        .unwrap();
    let checkpoint = outputs.len();
    outputs
        .stage(
            rejected.clone(),
            zeroize::Zeroizing::new(b"discarded".to_vec()),
        )
        .unwrap();
    outputs.truncate(checkpoint);
    assert_eq!(outputs.slots().collect::<Vec<_>>(), [&accepted]);
    outputs
        .stage(rejected.clone(), zeroize::Zeroizing::new(b"new".to_vec()))
        .unwrap();
    outputs.truncate(usize::MAX);
    assert_eq!(outputs.len(), 2);
    outputs.truncate(0);
    assert!(outputs.is_empty());
}

#[tokio::test]
async fn staged_outputs_are_validated_against_grants_and_transport() {
    let granted = slot("origin-bearer");
    let input = HttpUnitBindingInput {
        outputs: vec![HttpUnitOutputGrant::new(
            granted.clone(),
            8,
            CredentialTransportRequirement::TlsRequired,
        )],
        ..binding_input()
    };
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(
        Script::ForwardWithOutputs(vec![(granted.clone(), b"secret".to_vec())]),
        HttpUnitBindingInput {
            outputs: input.outputs.clone(),
            on_capacity: CapacityAction::Continue,
            capacity_forwarding_budget: Some(fixture_forwarding_budget()),
            ..binding_input()
        },
    );
    let (_request, effects) = expect_forward(
        harness
            .execute(unit_request(
                clock,
                RequestSpec::post(vec![b"body".to_vec()]),
            ))
            .await,
    );
    assert_eq!(effects.outputs.len(), 1);
    assert_eq!(effects.outputs.slots().collect::<Vec<_>>(), [&granted]);
    let tls = TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
        CanonicalHost::new("example.test").unwrap(),
        http_access_types::TlsTrust::SystemRoots,
    ));
    assert!(
        effects
            .outputs
            .transport_requirement_met(&effects.output_grants, &tls)
    );
    assert!(
        !effects
            .outputs
            .transport_requirement_met(&effects.output_grants, &TransportSecurity::Cleartext)
    );

    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(
        Script::ForwardWithOutputs(vec![(slot("unknown"), b"secret".to_vec())]),
        HttpUnitBindingInput {
            outputs: input.outputs.clone(),
            ..binding_input()
        },
    );
    assert_eq!(
        expect_err(
            harness
                .execute(unit_request(
                    clock,
                    RequestSpec::post(vec![b"body".to_vec()])
                ))
                .await
        ),
        HttpUnitError::InvalidDecision
    );

    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(
        Script::ForwardWithOutputs(vec![(granted.clone(), b"nine-bytes".to_vec())]),
        HttpUnitBindingInput {
            outputs: input.outputs,
            ..binding_input()
        },
    );
    assert_eq!(
        expect_err(
            harness
                .execute(unit_request(
                    clock,
                    RequestSpec::post(vec![b"body".to_vec()])
                ))
                .await
        ),
        HttpUnitError::InvalidDecision
    );

    let mut outputs = HttpUnitStagedOutputs::new();
    outputs
        .stage(granted.clone(), zeroize::Zeroizing::new(b"a".to_vec()))
        .unwrap();
    assert_eq!(
        outputs.stage(granted.clone(), zeroize::Zeroizing::new(b"b".to_vec())),
        Err(HttpUnitOutputError::DuplicateSlot)
    );
    assert_eq!(
        outputs.stage(slot("empty"), zeroize::Zeroizing::new(Vec::new())),
        Err(HttpUnitOutputError::InvalidValue)
    );
    assert_eq!(
        outputs.stage(
            slot("large"),
            zeroize::Zeroizing::new(vec![0; MAX_HTTP_UNIT_OUTPUT_BYTES + 1])
        ),
        Err(HttpUnitOutputError::InvalidValue)
    );
}

#[test]
fn binding_compile_rules_reject_replacement_without_decoder_and_invalid_grants() {
    assert_eq!(
        HttpUnitBinding::new(HttpUnitBindingInput {
            entity_decoders: None,
            ..binding_input()
        })
        .map(|_| ()),
        Err(HttpUnitBindingError::ReplacementRequiresEntityDecoder)
    );
    assert!(
        HttpUnitBinding::new(HttpUnitBindingInput {
            representation: BodyRepresentation::CanonicalIdentity,
            entity_decoders: None,
            ..binding_input()
        })
        .is_ok()
    );
    assert!(
        HttpUnitBinding::new(HttpUnitBindingInput {
            replacement: None,
            entity_decoders: None,
            ..binding_input()
        })
        .is_ok_and(|binding| !binding.normalizes_to_canonical_identity())
    );
    assert_eq!(
        HttpUnitBinding::new(HttpUnitBindingInput {
            replacement: Some(HttpUnitReplacementGrant::new(0)),
            ..binding_input()
        })
        .map(|_| ()),
        Err(HttpUnitBindingError::InvalidReplacementBound)
    );
    assert_eq!(
        HttpUnitBinding::new(HttpUnitBindingInput {
            outputs: vec![
                HttpUnitOutputGrant::new(slot("a"), 8, CredentialTransportRequirement::TlsRequired),
                HttpUnitOutputGrant::new(slot("a"), 8, CredentialTransportRequirement::TlsRequired),
            ],
            ..binding_input()
        })
        .map(|_| ()),
        Err(HttpUnitBindingError::DuplicateOutputSlot)
    );
    assert_eq!(
        HttpUnitBinding::new(HttpUnitBindingInput {
            outputs: vec![HttpUnitOutputGrant::new(
                slot("a"),
                0,
                CredentialTransportRequirement::TlsRequired
            )],
            ..binding_input()
        })
        .map(|_| ()),
        Err(HttpUnitBindingError::InvalidOutputBound)
    );
    assert_eq!(
        HttpUnitBinding::new(HttpUnitBindingInput {
            outputs: (0..=MAX_HTTP_UNIT_OUTPUT_SLOTS)
                .map(|index| HttpUnitOutputGrant::new(
                    slot(&format!("slot-{index}")),
                    8,
                    CredentialTransportRequirement::CleartextAllowed
                ))
                .collect(),
            ..binding_input()
        })
        .map(|_| ()),
        Err(HttpUnitBindingError::TooManyOutputSlots)
    );
}

fn response(
    clock: Arc<FakeClock>,
    request: &RuntimeRequest,
    status: u16,
    chunks: Vec<Vec<u8>>,
) -> RuntimeResponse {
    response_with(
        clock,
        request,
        status,
        chunks,
        Vec::new(),
        BodyRetention::Replayable,
    )
}

fn synthetic(response: RuntimeResponse) -> HttpUnitSyntheticResponse {
    HttpUnitSyntheticResponse::new(response, HttpUnitConnectionDisposition::Close)
}

fn response_with(
    clock: Arc<FakeClock>,
    request: &RuntimeRequest,
    status: u16,
    chunks: Vec<Vec<u8>>,
    headers: Vec<HeaderField>,
    retention: BodyRetention,
) -> RuntimeResponse {
    let bounds = BodyBounds::new(64, 64, 64, 0, 0, 100).unwrap();
    let policy = request.local_response_policy(bounds, 16, 4_096).unwrap();
    let budget = BodyBudget::new(4_096, Arc::new(TestBodyStorageAccounting), retention).unwrap();
    let body = RuntimeBody::from_chunks(chunks, bounds, clock, budget, 90).unwrap();
    RuntimeResponse::new(status, headers, body, policy).unwrap()
}

async fn assert_invalid_synthetic(request: RuntimeRequest, response: RuntimeResponse) {
    let harness = Harness {
        deadline: 90,
        ..Harness::new(Script::Synthesize(synthetic(response)), binding_input())
    };
    assert_eq!(
        expect_err(harness.execute(request).await),
        HttpUnitError::InvalidSyntheticResponse
    );
}

#[tokio::test]
async fn screening_capacity_policy_is_independent_of_receiver_failure_policy() {
    for reason in [
        BodyStorageChargeError::Unavailable,
        BodyStorageChargeError::GlobalCapacityExceeded,
        BodyStorageChargeError::QuotaSubjectCapacityExceeded,
    ] {
        for (capacity, failure_action) in [
            (CapacityAction::Continue, HttpUnitFailureAction::Deny),
            (CapacityAction::Error, HttpUnitFailureAction::Continue),
        ] {
            let harness = Harness::new(
                Script::Error(HttpUnitHookFailure::ScreeningCapacity(reason)),
                HttpUnitBindingInput {
                    on_capacity: capacity,
                    capacity_forwarding_budget: Some(fixture_forwarding_budget()),
                    on_failure: failure_action,
                    outputs: vec![HttpUnitOutputGrant::new(
                        slot("optional"),
                        64,
                        CredentialTransportRequirement::CleartextAllowed,
                    )],
                    ..preserved_binding_input()
                },
            );
            let result = harness
                .execute(unit_request(
                    Arc::new(FakeClock::new(1)),
                    RequestSpec::post(vec![b"original".to_vec()]),
                ))
                .await;
            if capacity == CapacityAction::Continue {
                let (request, effects) = expect_forward(result);
                assert_eq!(retained(&request), b"original");
                assert!(effects.outputs.is_empty());
            } else {
                assert_eq!(
                    expect_err(result),
                    HttpUnitError::Hook(HttpUnitHookFailure::ScreeningCapacity(reason))
                );
            }
        }
    }
}

#[tokio::test]
async fn required_output_capacity_failure_never_forwards_or_publishes() {
    for reason in [
        BodyStorageChargeError::GlobalCapacityExceeded,
        BodyStorageChargeError::QuotaSubjectCapacityExceeded,
    ] {
        let harness = Harness::new(
            Script::Error(HttpUnitHookFailure::ScreeningCapacity(reason)),
            HttpUnitBindingInput {
                on_capacity: CapacityAction::Error,
                on_failure: HttpUnitFailureAction::Continue,
                outputs: vec![HttpUnitOutputGrant::new(
                    slot("required-origin-credential"),
                    64,
                    CredentialTransportRequirement::TlsRequired,
                )],
                ..preserved_binding_input()
            },
        );
        let result = harness
            .execute(unit_request(
                Arc::new(FakeClock::new(1)),
                RequestSpec::post(vec![b"original".to_vec()]),
            ))
            .await;
        assert_eq!(
            expect_err(result),
            HttpUnitError::Hook(HttpUnitHookFailure::ScreeningCapacity(reason))
        );
        assert_eq!(
            harness.fence_outcomes(),
            [PublicationFenceOutcome::NotPublished],
            "missing output must never reach the publication fence"
        );
    }
}

#[tokio::test]
async fn capacity_growth_preserves_prefix_tail_and_hard_source_ceiling() {
    for (admitted_chunks, source_limit) in [(0, 8), (1, 8), (1, 6)] {
        let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(1));
        let mut request = unit_request(
            Arc::clone(&clock),
            RequestSpec::post(vec![b"abcd".to_vec(), b"efgh".to_vec()]),
        );
        let charge = usize::try_from(BodyBudget::required_storage_bytes(4, 1).unwrap()).unwrap();
        let accounting = crate::PayloadBudget::new((charge * admitted_chunks).max(1)).unwrap();
        let original_budget =
            BodyBudget::new(1024, accounting.clone(), BodyRetention::Replayable).unwrap();
        request.body = RuntimeBody::from_chunks(
            vec![b"abcd".to_vec(), b"efgh".to_vec()],
            BodyBounds::new(source_limit, 8, 4, 0, 0, 100).unwrap(),
            clock,
            original_budget,
            1000,
        )
        .unwrap();
        let fallback = BodyBudget::new(
            1024,
            Arc::new(TestBodyStorageAccounting),
            BodyRetention::SinglePass,
        )
        .unwrap();
        let harness = Harness::new(
            Script::Error(HttpUnitHookFailure::Failed),
            HttpUnitBindingInput {
                on_capacity: CapacityAction::Continue,
                capacity_forwarding_budget: Some(fallback),
                ..preserved_binding_input()
            },
        );
        let result = harness.execute(request).await;
        // A hard ceiling can be encountered before the capacity charge on the
        // source, or after fallback; both outcomes must remain hard failures.
        let (mut request, _) = expect_forward(result);
        assert_eq!(harness.seen.capacity_skips.load(Ordering::SeqCst), 1);
        assert!(!harness.seen.invoked.load(Ordering::SeqCst));
        assert!(request.binding().is_ok());
        let mut bytes = Vec::new();
        let outcome = loop {
            match poll_fn(|cx| request.poll_body_chunk(cx)).await {
                Ok(Some(chunk)) => {
                    bytes.extend_from_slice(chunk.as_bytes());
                    assert_eq!(request.binding(), Err(RuntimeError::PartialBody));
                }
                Ok(None) => break Ok(()),
                Err(error) => break Err(error),
            }
        };
        if source_limit == 8 {
            assert_eq!(outcome, Ok(()));
            assert_eq!(bytes, b"abcdefgh");
            assert!(
                poll_fn(|cx| request.poll_trailers(cx))
                    .await
                    .unwrap()
                    .is_none()
            );
        } else {
            assert_eq!(outcome, Err(RuntimeError::LimitExceeded));
            assert_eq!(bytes, b"abcd");
        }
        drop(request);
        assert_eq!(accounting.used_bytes(), 0);
    }
}

#[tokio::test]
async fn capacity_replacement_keeps_selected_content_and_canonical_framing() {
    for request_cap in [false, true] {
        let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(1));
        let mut request = unit_request(
            Arc::clone(&clock),
            RequestSpec::post(vec![b"secret".to_vec()]),
        );
        let charge = usize::try_from(BodyBudget::required_storage_bytes(6, 1).unwrap()).unwrap();
        let accounting =
            crate::PayloadBudget::new(if request_cap { 2048 } else { charge }).unwrap();
        request.body = RuntimeBody::from_chunks(
            vec![b"secret".to_vec()],
            BodyBounds::new(1024, 1024, 4, 0, 0, 100).unwrap(),
            clock,
            BodyBudget::new(charge as u64, accounting.clone(), BodyRetention::Replayable).unwrap(),
            1000,
        )
        .unwrap();
        // The source's admitted chunks must fit its transport chunk bound.
        request.body.bounds = BodyBounds::new(1024, 1024, 8, 0, 0, 100).unwrap();
        let harness = Harness::new(
            Script::Replace(b"[REDACTED]".to_vec()),
            HttpUnitBindingInput {
                on_capacity: CapacityAction::Continue,
                capacity_forwarding_budget: Some(
                    BodyBudget::new(
                        1024,
                        Arc::new(TestBodyStorageAccounting),
                        BodyRetention::SinglePass,
                    )
                    .unwrap(),
                ),
                ..binding_input()
            },
        );
        let (mut request, _) = expect_forward(harness.execute(request).await);
        assert_eq!(
            request.body_representation(),
            BodyRepresentation::CanonicalIdentity
        );
        assert_eq!(
            request.facts().body().framing(),
            BodyFraming::ContentLength(10)
        );
        let mut bytes = Vec::new();
        while let Some(chunk) = poll_fn(|cx| request.poll_body_chunk(cx)).await.unwrap() {
            assert!(chunk.as_bytes().len() <= 8);
            bytes.extend_from_slice(chunk.as_bytes());
        }
        assert_eq!(bytes, b"[REDACTED]");
        assert_eq!(accounting.used_bytes(), 0);
        assert_eq!(harness.seen.capacity_skips.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn capacity_continue_never_overrides_an_explicit_deny() {
    let harness = Harness::new(
        Script::Deny,
        HttpUnitBindingInput {
            on_capacity: CapacityAction::Continue,
            capacity_forwarding_budget: Some(fixture_forwarding_budget()),
            ..preserved_binding_input()
        },
    );
    assert!(matches!(
        harness
            .execute(unit_request(
                Arc::new(FakeClock::new(1)),
                RequestSpec::post(vec![b"deny".to_vec()])
            ))
            .await,
        Ok(CompletedHttpUnit::Deny(
            ProcessingDenialReason::ExplicitRejection
        ))
    ));
}

#[test]
fn capacity_continue_can_skip_optional_output_grants() {
    let result = HttpUnitBinding::new(HttpUnitBindingInput {
        on_capacity: CapacityAction::Continue,
        capacity_forwarding_budget: Some(fixture_forwarding_budget()),
        outputs: vec![HttpUnitOutputGrant::new(
            slot("credential"),
            64,
            CredentialTransportRequirement::CleartextAllowed,
        )],
        ..binding_input()
    });
    assert!(result.is_ok());
}

#[tokio::test]
async fn dropping_capacity_fallback_releases_retained_prefix_without_reading_tail() {
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(1));
    let mut request = unit_request(
        Arc::clone(&clock),
        RequestSpec::post(vec![b"abcd".to_vec(), b"tail".to_vec()]),
    );
    let charge = usize::try_from(BodyBudget::required_storage_bytes(4, 1).unwrap()).unwrap();
    let accounting = crate::PayloadBudget::new(charge).unwrap();
    request.body = RuntimeBody::from_chunks(
        vec![b"abcd".to_vec(), b"tail".to_vec()],
        BodyBounds::new(8, 8, 4, 0, 0, 100).unwrap(),
        clock,
        BodyBudget::new(1024, accounting.clone(), BodyRetention::Replayable).unwrap(),
        1000,
    )
    .unwrap();
    let harness = Harness::new(
        Script::Forward,
        HttpUnitBindingInput {
            on_capacity: CapacityAction::Continue,
            capacity_forwarding_budget: Some(
                BodyBudget::new(
                    1024,
                    Arc::new(TestBodyStorageAccounting),
                    BodyRetention::SinglePass,
                )
                .unwrap(),
            ),
            ..preserved_binding_input()
        },
    );
    let (request, _) = expect_forward(harness.execute(request).await);
    assert_eq!(accounting.used_bytes(), charge);
    assert_eq!(harness.seen.capacity_skips.load(Ordering::SeqCst), 1);
    drop(request);
    assert_eq!(accounting.used_bytes(), 0);
}

#[tokio::test]
async fn capacity_replacement_keeps_admitted_trailers_visible_before_publication() {
    let mut spec = RequestSpec::post(vec![b"original".to_vec()]);
    spec.trailers = Some(vec![field("x-check", b"value")]);
    let mut request = unit_request(Arc::new(FakeClock::new(1)), spec);
    while poll_fn(|cx| request.poll_body_chunk(cx))
        .await
        .unwrap()
        .is_some()
    {}
    poll_fn(|cx| request.poll_trailers(cx)).await.unwrap();
    let revision = request.revision();
    install_capacity_replacement(
        &mut request,
        HttpUnitReplacement::new(revision, fixture_payload(b"safe".to_vec())),
        BodyBudget::new(
            4096,
            Arc::new(TestBodyStorageAccounting),
            BodyRetention::SinglePass,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(request.retains_trailers());
    assert_eq!(request.facts().body().framing(), BodyFraming::Chunked);
    let mut bytes = Vec::new();
    while let Some(chunk) = poll_fn(|cx| request.poll_body_chunk(cx)).await.unwrap() {
        bytes.extend_from_slice(chunk.as_bytes());
    }
    assert_eq!(bytes, b"safe");
    let trailers = poll_fn(|cx| request.poll_trailers(cx))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(trailers.iter().next().unwrap().value(), b"value");
    assert!(!request.retains_trailers());
}

#[tokio::test]
async fn capacity_replacement_releases_candidate_after_last_forwarding_copy() {
    let mut request = unit_request(
        Arc::new(FakeClock::new(1)),
        RequestSpec::post(vec![b"original".to_vec()]),
    );
    while poll_fn(|cx| request.poll_body_chunk(cx))
        .await
        .unwrap()
        .is_some()
    {}
    poll_fn(|cx| request.poll_trailers(cx)).await.unwrap();
    let accounting = crate::PayloadBudget::new(64).unwrap();
    let candidate = crate::ProcessingPayload::from_owned(
        Zeroizing::new(b"replacement".to_vec()),
        accounting.clone(),
    )
    .unwrap();
    assert!(accounting.used_bytes() >= 11);
    let revision = request.revision();
    install_capacity_replacement(
        &mut request,
        HttpUnitReplacement::new(revision, candidate),
        BodyBudget::new(
            4096,
            Arc::new(TestBodyStorageAccounting),
            BodyRetention::SinglePass,
        )
        .unwrap(),
    )
    .unwrap();
    let chunk = poll_fn(|cx| request.poll_body_chunk(cx))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(chunk.as_bytes(), b"replacement");
    assert_eq!(accounting.used_bytes(), 0);
    // The request and the outbound copy remain live after candidate release.
    assert!(
        poll_fn(|cx| request.poll_body_chunk(cx))
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
fn capacity_continue_requires_armed_single_pass_forwarding_authority() {
    let (unarmed, _) = BodyBudget::unarmed(BodyRetention::SinglePass);
    for budget in [
        None,
        Some(unarmed),
        Some(crate::test_body_budget(4096).unwrap()),
    ] {
        let result = HttpUnitBinding::new(HttpUnitBindingInput {
            on_capacity: CapacityAction::Continue,
            capacity_forwarding_budget: budget,
            ..binding_input()
        });
        assert!(matches!(
            result,
            Err(HttpUnitBindingError::InvalidCapacityForwardingBudget)
        ));
    }
}

#[tokio::test]
async fn capacity_fallback_restores_transport_limit_after_screening_promotion() {
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(1));
    let mut spec = RequestSpec::post(Vec::new());
    spec.framing = BodyFraming::ContentLength(9 * 1024 * 1024);
    spec.headers = vec![field("content-length", b"9437184")];
    let mut request = unit_request(Arc::clone(&clock), spec);
    let accounting = crate::PayloadBudget::new(1).unwrap();
    let chunks = vec![vec![b'x'; 64 * 1024]; 144];
    let bounds = BodyBounds::new(16 * 1024 * 1024, 16 * 1024 * 1024, 64 * 1024, 0, 0, 100).unwrap();
    request.body = RuntimeBody::from_chunks(
        chunks,
        bounds,
        clock,
        BodyBudget::new(16 * 1024 * 1024, accounting, BodyRetention::SinglePass).unwrap(),
        1000,
    )
    .unwrap();
    request
        .promote_body_to_replayable(8 * 1024 * 1024, 8 * 1024 * 1024, 16 * 1024 * 1024)
        .unwrap();
    let harness = Harness::new(
        Script::Forward,
        HttpUnitBindingInput {
            on_capacity: CapacityAction::Continue,
            capacity_forwarding_budget: Some(
                BodyBudget::new(
                    128 * 1024,
                    Arc::new(TestBodyStorageAccounting),
                    BodyRetention::SinglePass,
                )
                .unwrap(),
            ),
            ..preserved_binding_input()
        },
    );
    let (mut request, _) = expect_forward(harness.execute(request).await);
    assert_eq!(request.body_bounds(), bounds);
    assert!(request.binding().is_ok());
    let mut length = 0;
    while let Some(chunk) = poll_fn(|cx| request.poll_body_chunk(cx)).await.unwrap() {
        length += chunk.as_bytes().len();
    }
    assert_eq!(length, 9 * 1024 * 1024);
}

#[tokio::test]
async fn retained_descriptor_capacity_continues_exact_bytes_and_preserves_deadlines() {
    for expire_before_pending in [false, true] {
        let clock = Arc::new(FakeClock::new(1));
        let length = crate::MAX_RUNTIME_BODY_CHUNKS + 1;
        let mut spec = RequestSpec::post(Vec::new());
        spec.framing = BodyFraming::ContentLength(length as u64);
        spec.headers = vec![field("content-length", length.to_string().as_bytes())];
        let mut request = unit_request(clock.clone(), spec);
        request.body = RuntimeBody::from_chunks(
            vec![vec![b'x']; length],
            BodyBounds::new(length as u64, length as u64, 1, 0, 0, 100).unwrap(),
            clock.clone(),
            BodyBudget::new(
                64 * 1024 * 1024,
                Arc::new(TestBodyStorageAccounting),
                BodyRetention::Replayable,
            )
            .unwrap(),
            1000,
        )
        .unwrap();
        let harness = Harness::new(
            Script::Forward,
            HttpUnitBindingInput {
                on_capacity: CapacityAction::Continue,
                capacity_forwarding_budget: Some(fixture_forwarding_budget()),
                ..preserved_binding_input()
            },
        );
        let (mut request, _) = expect_forward(harness.execute(request).await);
        assert_eq!(harness.seen.capacity_skips.load(Ordering::SeqCst), 1);
        for _ in 0..crate::MAX_RUNTIME_BODY_CHUNKS {
            let chunk = poll_fn(|cx| request.poll_body_chunk(cx))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(chunk.as_bytes(), b"x");
        }
        if expire_before_pending {
            clock.advance_to(102);
            assert_eq!(
                poll_fn(|cx| request.poll_body_chunk(cx)).await,
                Err(RuntimeError::RequestBodyIdleDeadlineExceeded)
            );
        } else {
            let chunk = poll_fn(|cx| request.poll_body_chunk(cx))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(chunk.as_bytes(), b"x");
            drop(chunk);
            assert!(
                poll_fn(|cx| request.poll_body_chunk(cx))
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }
}

#[tokio::test]
async fn publication_capacity_respects_prepublication_failure_action() {
    for cause in [
        BodyStorageChargeError::GlobalCapacityExceeded,
        BodyStorageChargeError::QuotaSubjectCapacityExceeded,
    ] {
        for action in [
            HttpUnitFailureAction::Continue,
            HttpUnitFailureAction::Deny,
            HttpUnitFailureAction::Error,
        ] {
            let harness = Harness::new(
                Script::Error(HttpUnitHookFailure::PublicationCapacity(cause)),
                HttpUnitBindingInput {
                    on_capacity: CapacityAction::Continue,
                    on_failure: action,
                    capacity_forwarding_budget: Some(fixture_forwarding_budget()),
                    ..preserved_binding_input()
                },
            );
            let result = harness
                .execute(unit_request(
                    Arc::new(FakeClock::new(1)),
                    RequestSpec::post(vec![b"intercepted".to_vec()]),
                ))
                .await;
            match action {
                HttpUnitFailureAction::Continue => {
                    let (request, effects) = expect_forward(result);
                    assert_eq!(retained(&request), b"intercepted");
                    assert!(effects.outputs.is_empty());
                }
                HttpUnitFailureAction::Deny => {
                    assert!(matches!(
                        result,
                        Ok(CompletedHttpUnit::Deny(ProcessingDenialReason::Failure))
                    ));
                }
                HttpUnitFailureAction::Error => assert!(
                    matches!(result, Err(error) if error.error() == HttpUnitError::Retention(RuntimeError::BodyStorageCharge(cause)))
                ),
            }
            assert_eq!(
                harness.seen.capacity_skips.load(Ordering::SeqCst),
                u64::from(action == HttpUnitFailureAction::Continue)
            );
        }
    }
}

#[tokio::test]
async fn capacity_replacement_splits_large_transport_chunks_and_trailer_values() {
    let mut spec = RequestSpec::post(vec![b"original".to_vec()]);
    spec.source_limit = 256 * 1024;
    spec.canonical_limit = 256 * 1024;
    let mut request = unit_request(Arc::new(FakeClock::new(1)), spec);
    while poll_fn(|cx| request.poll_body_chunk(cx))
        .await
        .unwrap()
        .is_some()
    {}
    poll_fn(|cx| request.poll_trailers(cx)).await.unwrap();
    request.body.bounds =
        BodyBounds::new(256 * 1024, 256 * 1024, 128 * 1024, 1, 128 * 1024, 100).unwrap();
    let trailer_value = vec![b't'; 96 * 1024];
    let trailer_budget = crate::test_body_budget(1024 * 1024).unwrap();
    let mut copy = trailer_budget
        .begin_trailer_copy(1, ("x-check".len() + trailer_value.len()) as u64)
        .unwrap();
    copy.start_field("x-check", trailer_value.len() as u64)
        .unwrap();
    for fragment in trailer_value.chunks(crate::BODY_REPLACEMENT_COPY_BLOCK_BYTES) {
        copy.push_value_fragment(fragment).unwrap();
    }
    copy.finish_field().unwrap();
    request.body.trailers = Some(poll_fn(|cx| copy.poll_finish(cx)).await.unwrap());
    let revision = request.revision();
    let replacement = vec![b'r'; 192 * 1024];
    install_capacity_replacement(
        &mut request,
        HttpUnitReplacement::new(revision, fixture_payload(replacement.clone())),
        BodyBudget::new(
            1024 * 1024,
            Arc::new(TestBodyStorageAccounting),
            BodyRetention::SinglePass,
        )
        .unwrap(),
    )
    .unwrap();
    let mut bytes = Vec::new();
    while let Some(chunk) = poll_fn(|cx| request.poll_body_chunk(cx)).await.unwrap() {
        assert!(chunk.as_bytes().len() <= 64 * 1024);
        bytes.extend_from_slice(chunk.as_bytes());
    }
    assert_eq!(bytes, replacement);
    let trailers = poll_fn(|cx| request.poll_trailers(cx))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(trailers.iter().next().unwrap().value(), trailer_value);
}

#[tokio::test]
async fn retained_request_cap_uses_capacity_action_and_preserves_unread_tail() {
    for action in [CapacityAction::Continue, CapacityAction::Error] {
        let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(1));
        let mut request = unit_request(
            clock.clone(),
            RequestSpec::post(vec![b"abcd".to_vec(), b"tail".to_vec()]),
        );
        let cap = BodyBudget::required_storage_bytes(4, 1).unwrap();
        request.body = RuntimeBody::from_chunks(
            vec![b"abcd".to_vec(), b"tail".to_vec()],
            BodyBounds::new(8, 8, 4, 0, 0, 100).unwrap(),
            clock,
            BodyBudget::new(
                cap,
                Arc::new(TestBodyStorageAccounting),
                BodyRetention::Replayable,
            )
            .unwrap(),
            1000,
        )
        .unwrap();
        let harness = Harness::new(
            Script::Forward,
            HttpUnitBindingInput {
                on_capacity: action,
                on_failure: HttpUnitFailureAction::Continue,
                capacity_forwarding_budget: Some(fixture_forwarding_budget()),
                ..preserved_binding_input()
            },
        );
        let result = harness.execute(request).await;
        assert!(!harness.seen.invoked.load(Ordering::SeqCst));
        if action == CapacityAction::Continue {
            let (mut request, _) = expect_forward(result);
            let mut bytes = Vec::new();
            while let Some(chunk) = poll_fn(|cx| request.poll_body_chunk(cx)).await.unwrap() {
                bytes.extend_from_slice(chunk.as_bytes());
            }
            assert_eq!(bytes, b"abcdtail");
            assert_eq!(harness.seen.capacity_skips.load(Ordering::SeqCst), 1);
        } else {
            assert!(
                matches!(result, Err(error) if error.error() == HttpUnitError::Body(RuntimeError::BodyStorageCharge(BodyStorageChargeError::RequestCapacityExceeded)))
            );
        }
    }
}

#[tokio::test]
async fn retained_request_cap_during_decode_preserves_original_encoded_body() {
    let encoded = gzip(&vec![b'x'; 32768]);
    let spec = RequestSpec::post(vec![encoded.clone()]).with_header("content-encoding", b"gzip");
    let request = unit_request_with_budget(Arc::new(FakeClock::new(1)), spec, 4096);
    let harness = Harness::new(
        Script::Forward,
        HttpUnitBindingInput {
            on_capacity: CapacityAction::Continue,
            capacity_forwarding_budget: Some(fixture_forwarding_budget()),
            ..binding_input()
        },
    );
    let (request, _) = expect_forward(harness.execute(request).await);
    assert!(!harness.seen.invoked.load(Ordering::SeqCst));
    assert_eq!(harness.seen.capacity_skips.load(Ordering::SeqCst), 1);
    let mut bytes = Vec::new();
    for chunk in &request.body.observed_chunks {
        bytes.extend_from_slice(chunk.as_bytes());
    }
    assert_eq!(bytes, encoded);
}

#[test]
fn http_replacement_preview_rejects_integrity_stale_and_bound_violations() {
    let cancellation = ForwardingCancellation::new();
    let accounting: Arc<dyn crate::BodyStorageAccounting> = Arc::new(TestBodyStorageAccounting);
    for grant in [None, Some(HttpUnitReplacementGrant::new(8))] {
        let binding = HttpUnitBinding::new(HttpUnitBindingInput {
            replacement: grant,
            ..binding_input()
        })
        .unwrap();
        for integrity_bound in [false, true] {
            let control = HttpUnitControl {
                replacement_binding: &binding,
                revision: 7,
                canonical_bytes: 4,
                integrity_bound,
                deadline_millis: 10,
                cancellation: &cancellation,
                storage_accounting: &accounting,
            };
            for (basis, bytes) in [
                (7, &b"okay"[..]),
                (6, &b"okay"[..]),
                (7, &b"12345"[..]),
                (7, &b"123456789"[..]),
            ] {
                let expected =
                    grant.is_some() && !integrity_bound && basis == 7 && bytes.len() <= 4;
                assert_eq!(
                    control.validate_replacement_bytes(basis, bytes).is_ok(),
                    expected
                );
            }
        }
    }
}

fn poll_hook_once<F: std::future::Future + Unpin>(future: &mut F) -> std::task::Poll<F::Output> {
    std::pin::Pin::new(future).poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
}
#[tokio::test]
async fn dropping_a_unit_call_cancels_the_token_of_a_hook_still_running() {
    let clock = Arc::new(FakeClock::new(1));
    let harness = Harness::new(Script::Pending, binding_input());
    let mut running = Box::pin(harness.execute(unit_request(
        clock,
        RequestSpec::post(vec![b"held".to_vec()]),
    )));
    assert!(poll_hook_once(&mut running).is_pending());
    let token = lock(&harness.seen.cancellation)
        .clone()
        .expect("the hook is running");
    assert!(!token.is_cancelled());

    // The exchange ends by dropping its unit call, as when the future that
    // awaits it loses a race against the retirement of its identity.
    drop(running);
    assert!(
        token.is_cancelled(),
        "work a dropped hook invocation left behind still holds a live token"
    );
}

#[tokio::test]
async fn a_unit_hook_that_returned_keeps_its_token_live() {
    let harness = Harness::new(Script::Forward, binding_input());
    let _ = expect_forward(
        harness
            .execute(unit_request(
                Arc::new(FakeClock::new(1)),
                RequestSpec::post(vec![b"kept".to_vec()]),
            ))
            .await,
    );
    // Work a product tied to the token may outlive the hook: only owner
    // cancellation, the decision deadline, and a call dropped while the hook
    // runs cancel it.
    assert!(
        lock(&harness.seen.cancellation)
            .as_ref()
            .is_some_and(|token| !token.is_cancelled()),
        "the token of a hook that returned was cancelled"
    );
}
