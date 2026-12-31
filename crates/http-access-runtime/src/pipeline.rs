use crate::{
    BoxFuture, DecisionProvider, HttpUnitSyntheticResponse, ProcessingDenialReason,
    ProviderOutcome, RuntimeRequest, RuntimeResponse, StandaloneExchange,
    prepare_standalone_exchange, rebind_standalone_exchange_after_http_unit,
    unit_processing::{CompletedHttpUnit, HttpUnitError},
};

/// Fail-closed errors produced while converting a provider outcome into a
/// terminal standalone dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum RequestPipelineError {
    /// The provider returned a plan/request pair that did not belong to the
    /// admitted request lineage or current request revision.
    #[error("standalone provider returned an invalid forwarding result")]
    InvalidProviderOutput,
    /// Unit processing denied forwarding.
    #[error("complete request unit processing denied forwarding")]
    HttpUnitDenied(ProcessingDenialReason),
    /// Unit processing failed before a forwarding decision; the sanitized
    /// category names the terminal cause.
    #[error("complete request unit processing failed")]
    HttpUnitFailed(HttpUnitError),
}

/// Terminal standalone dispatch operations paired with one decision provider.
pub trait StandaloneDispatch: Send + Sync {
    /// Product-owned terminal result returned to its ingress adapter.
    type Output;

    /// Fails closed without forwarding after invalid provider output.
    fn fail_closed(&self, error: RequestPipelineError) -> BoxFuture<'_, Self::Output>;

    /// Applies product-owned denial behavior with its processing provenance.
    fn deny(&self, reason: ProcessingDenialReason) -> BoxFuture<'_, Self::Output> {
        dispatch_fail_closed(self, RequestPipelineError::HttpUnitDenied(reason))
    }

    /// Dispatches one checked local response.
    fn respond(&self, response: RuntimeResponse) -> BoxFuture<'_, Self::Output>;

    /// Dispatches a checked complete-unit synthetic response while honoring
    /// its downstream connection disposition.
    fn synthesize(&self, response: HttpUnitSyntheticResponse) -> BoxFuture<'_, Self::Output>;

    /// Dispatches one checked forwarding exchange.
    fn forward(&self, exchange: StandaloneExchange) -> BoxFuture<'_, Self::Output>;
}

/// One request-scoped context that owns both decision and terminal dispatch.
pub trait StandaloneRequestContext: DecisionProvider + StandaloneDispatch {}

impl<T> StandaloneRequestContext for T where T: DecisionProvider + StandaloneDispatch {}

enum PipelineTerminal {
    Respond(Box<RuntimeResponse>),
    Synthesize(HttpUnitSyntheticResponse),
    Forward(Box<StandaloneExchange>),
    Deny(ProcessingDenialReason),
    FailClosed(RequestPipelineError),
}

fn dispatch_fail_closed<C>(context: &C, error: RequestPipelineError) -> BoxFuture<'_, C::Output>
where
    C: StandaloneDispatch + ?Sized,
{
    context.fail_closed(error)
}

/// Single-use standalone decision and terminal-dispatch orchestrator.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequestPipeline;

impl RequestPipeline {
    /// Creates the stateless standalone request pipeline.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Consumes one request context and admitted request into exactly one
    /// terminal response, forward, or fail-closed dispatch.
    pub async fn execute<C>(&self, context: C, request: RuntimeRequest) -> C::Output
    where
        C: StandaloneRequestContext,
    {
        self.execute_ref(&context, request).await
    }

    /// Executes one admitted request through a borrowed request-scoped context.
    pub async fn execute_ref<C>(&self, context: &C, request: RuntimeRequest) -> C::Output
    where
        C: StandaloneRequestContext + ?Sized,
    {
        let facts = request.facts().clone();
        let lineage = request.begin_provider_invocation();
        let terminal = match context.decide(&facts, request).await {
            ProviderOutcome::Respond(response) => PipelineTerminal::Respond(Box::new(response)),
            ProviderOutcome::Forward { plan, request } => {
                match prepare_standalone_exchange(lineage, plan, request) {
                    Ok(exchange) => PipelineTerminal::Forward(Box::new(exchange)),
                    Err(_) => {
                        PipelineTerminal::FailClosed(RequestPipelineError::InvalidProviderOutput)
                    }
                }
            }
            ProviderOutcome::ProcessHttpUnit {
                plan,
                request,
                unit,
            } => {
                let Ok(pending) = prepare_standalone_exchange(lineage, plan, request) else {
                    return dispatch_fail_closed(
                        context,
                        RequestPipelineError::InvalidProviderOutput,
                    )
                    .await;
                };
                let (plan, request) = pending.into_parts();
                match unit.execute(request).await {
                    Ok(CompletedHttpUnit::Forward(request, effects)) => {
                        match rebind_standalone_exchange_after_http_unit(&plan, *request, effects) {
                            Ok(exchange) => PipelineTerminal::Forward(Box::new(exchange)),
                            Err(error) => {
                                PipelineTerminal::FailClosed(RequestPipelineError::HttpUnitFailed(
                                    HttpUnitError::Retention(error),
                                ))
                            }
                        }
                    }
                    Ok(CompletedHttpUnit::Deny(reason)) => PipelineTerminal::Deny(reason),
                    Ok(CompletedHttpUnit::Synthesize(response)) => {
                        PipelineTerminal::Synthesize(response)
                    }
                    Err(failure) => PipelineTerminal::FailClosed(
                        RequestPipelineError::HttpUnitFailed(failure.error()),
                    ),
                }
            }
        };
        match terminal {
            PipelineTerminal::Respond(response) => context.respond(*response).await,
            PipelineTerminal::Synthesize(response) => context.synthesize(response).await,
            PipelineTerminal::Forward(exchange) => context.forward(*exchange).await,
            PipelineTerminal::Deny(reason) => context.deny(reason).await,
            PipelineTerminal::FailClosed(error) => dispatch_fail_closed(context, error).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::task::{Context, Poll, Waker};

    use crate::{
        BodyBudget, BodySource, BodySourceEvent, BoxFuture, Clock, DecisionProvider,
        ForwardingCancellation, HttpRequestUnit, HttpUnitBinding, HttpUnitBindingInput,
        HttpUnitConnectionDisposition, HttpUnitContent, HttpUnitControl, HttpUnitDecision,
        HttpUnitFailureAction, HttpUnitGate, HttpUnitHook, HttpUnitHookFailure,
        HttpUnitReplacement, HttpUnitReplacementGrant, HttpUnitStagedOutputs,
        HttpUnitSyntheticResponse, IntegrityBoundEntityPolicy, ProcessingDenialReason,
        ProviderOutcome, PublicationFence, PublicationFenceOutcome, RuntimeBody, RuntimeError,
        RuntimeRequest, RuntimeResourceLimits, RuntimeResponse, RuntimeTrailers, SnapshotLease,
        SnapshotRegistries, StandaloneExchange, StandaloneTrusted,
    };
    use http_access_types::{
        BodyFraming, BodyLimits, BodyMetadata, BodyRepresentation, CanonicalAuthority,
        CanonicalHost, CanonicalUrl, DecisionProvenance, DecisionReason, DecisionReasonCategory,
        EffectivePolicy, ForwardingPlan, ForwardingPlanInput, HttpMethod, HttpScheme, HttpVersion,
        IngressMode, PolicyGeneration, PolicyHeaderFacts, RedirectPolicy, RequestBinding,
        RequestBodyPolicy, ResponsePolicy, Route, SnapshotIdentity, StageTimeouts, TrailerPolicy,
        TransportSecurity, UpgradePolicy,
    };

    use super::{
        RequestPipeline, RequestPipelineError, StandaloneDispatch, StandaloneRequestContext,
    };

    fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    struct FakeClock {
        monotonic_millis: Arc<AtomicU64>,
        sleepers: Arc<Mutex<Vec<Waker>>>,
    }

    impl FakeClock {
        fn new(monotonic_millis: u64) -> Self {
            Self {
                monotonic_millis: Arc::new(AtomicU64::new(monotonic_millis)),
                sleepers: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn advance_to(&self, monotonic_millis: u64) {
            self.monotonic_millis
                .store(monotonic_millis, Ordering::SeqCst);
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
            let monotonic_millis = Arc::clone(&self.monotonic_millis);
            let sleepers = Arc::clone(&self.sleepers);
            Box::pin(std::future::poll_fn(move |context| {
                if monotonic_millis.load(Ordering::SeqCst) >= deadline_millis {
                    Poll::Ready(())
                } else {
                    lock(&sleepers).push(context.waker().clone());
                    Poll::Pending
                }
            }))
        }
    }

    struct DropProbe {
        drops: Arc<AtomicUsize>,
    }

    impl DropProbe {
        fn new(drops: Arc<AtomicUsize>) -> Self {
            Self { drops }
        }
    }

    impl Drop for DropProbe {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct DropBodySource {
        _drop_probe: DropProbe,
    }

    impl BodySource for DropBodySource {
        fn poll_next(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
            Poll::Pending
        }

        fn poll_trailers(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _budget: &BodyBudget,
        ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
            Poll::Pending
        }
    }

    #[derive(Clone, Copy)]
    enum DecisionMode {
        ForwardInput,
        ForeignCompletePair,
        StalePlanForRevisedInput,
        Respond(u16),
        UnitForward,
        UnitReplace,
        UnitDeny,
        UnitSynthesize(HttpUnitConnectionDisposition),
        UnitFailureContinue,
        UnitFailureDeny,
        UnitDeadlineContinue,
    }

    enum DispatchMode {
        Ready,
        Pending(Arc<AtomicUsize>),
    }

    #[derive(Default)]
    struct Observed {
        decide_calls: AtomicUsize,
        response_calls: AtomicUsize,
        forward_calls: AtomicUsize,
        fail_closed_calls: AtomicUsize,
        facts_match_request: AtomicBool,
        events: Mutex<Vec<&'static str>>,
        forwarded_body: Mutex<Vec<u8>>,
        forwarded_representation: Mutex<Option<BodyRepresentation>>,
        fence_outcomes: Mutex<Vec<PublicationFenceOutcome>>,
    }

    struct ObservedFence(Arc<Observed>);

    impl PublicationFence for ObservedFence {
        fn publication_outcome(self: Box<Self>, outcome: PublicationFenceOutcome) {
            lock(&self.0.fence_outcomes).push(outcome);
        }
    }

    struct FakeContext {
        decision: DecisionMode,
        dispatch: DispatchMode,
        clock: Arc<FakeClock>,
        observed: Arc<Observed>,
        _context_drop: DropProbe,
        _sidecar_drop: DropProbe,
        response_body_drops: Option<Arc<AtomicUsize>>,
    }

    impl FakeContext {
        fn new(decision: DecisionMode, observed: Arc<Observed>) -> (Self, DropCounters) {
            Self::with_dispatch(decision, DispatchMode::Ready, observed, None)
        }

        fn pending(
            decision: DecisionMode,
            observed: Arc<Observed>,
            pending_future_drops: Arc<AtomicUsize>,
            response_body_drops: Option<Arc<AtomicUsize>>,
        ) -> (Self, DropCounters) {
            Self::with_dispatch(
                decision,
                DispatchMode::Pending(pending_future_drops),
                observed,
                response_body_drops,
            )
        }

        fn with_dispatch(
            decision: DecisionMode,
            dispatch: DispatchMode,
            observed: Arc<Observed>,
            response_body_drops: Option<Arc<AtomicUsize>>,
        ) -> (Self, DropCounters) {
            let counters = DropCounters::default();
            (
                Self {
                    decision,
                    dispatch,
                    clock: Arc::new(FakeClock::new(1)),
                    observed,
                    _context_drop: DropProbe::new(counters.context.clone()),
                    _sidecar_drop: DropProbe::new(counters.sidecar.clone()),
                    response_body_drops,
                },
                counters,
            )
        }

        fn terminal_future<T: Send + 'static>(
            &self,
            owned: T,
            ready: Terminal,
        ) -> BoxFuture<'_, Terminal> {
            match &self.dispatch {
                DispatchMode::Ready => Box::pin(async move {
                    drop(owned);
                    ready
                }),
                DispatchMode::Pending(drops) => Box::pin(PendingOwned {
                    _owned: owned,
                    drops: drops.clone(),
                }),
            }
        }
    }

    impl DecisionProvider for FakeContext {
        fn decide<'a>(
            &'a self,
            facts: &'a http_access_types::InterceptedRequestFacts,
            mut request: RuntimeRequest,
        ) -> BoxFuture<'a, ProviderOutcome> {
            self.observed.decide_calls.fetch_add(1, Ordering::SeqCst);
            lock(&self.observed.events).push("decide");
            self.observed.facts_match_request.store(
                facts.url().as_str() == request.facts().url().as_str()
                    && facts.method() == request.facts().method()
                    && facts.ingress_mode() == request.facts().ingress_mode(),
                Ordering::SeqCst,
            );
            let outcome = match self.decision {
                DecisionMode::ForwardInput => forward_outcome(request),
                DecisionMode::ForeignCompletePair => {
                    drop(request);
                    forward_outcome(runtime_request(Arc::new(FakeClock::new(1))))
                }
                DecisionMode::StalePlanForRevisedInput => {
                    let plan = standalone_plan(&request);
                    request
                        .apply_header_mutation_batches(&[])
                        .expect("the test mutation advances the request revision");
                    ProviderOutcome::Forward { plan, request }
                }
                DecisionMode::Respond(status) => {
                    let response = match &self.response_body_drops {
                        Some(drops) => {
                            tracked_response(self.clock.clone(), &request, status, drops)
                        }
                        None => response(self.clock.clone(), &request, status),
                    };
                    ProviderOutcome::Respond(response)
                }
                DecisionMode::UnitForward
                | DecisionMode::UnitReplace
                | DecisionMode::UnitDeny
                | DecisionMode::UnitSynthesize(_)
                | DecisionMode::UnitFailureContinue
                | DecisionMode::UnitFailureDeny
                | DecisionMode::UnitDeadlineContinue => {
                    let plan = standalone_plan(&request);
                    let decision = match self.decision {
                        DecisionMode::UnitForward => UnitTestDecision::Forward,
                        DecisionMode::UnitReplace => UnitTestDecision::Replace,
                        DecisionMode::UnitDeny => UnitTestDecision::Deny,
                        DecisionMode::UnitSynthesize(connection) => {
                            UnitTestDecision::Synthesize(HttpUnitSyntheticResponse::new(
                                response(self.clock.clone(), &request, 429),
                                connection,
                            ))
                        }
                        DecisionMode::UnitFailureContinue | DecisionMode::UnitFailureDeny => {
                            UnitTestDecision::Failure
                        }
                        DecisionMode::UnitDeadlineContinue => {
                            UnitTestDecision::Deadline(self.clock.clone())
                        }
                        DecisionMode::ForwardInput
                        | DecisionMode::ForeignCompletePair
                        | DecisionMode::StalePlanForRevisedInput
                        | DecisionMode::Respond(_) => unreachable!(),
                    };
                    let on_failure = match self.decision {
                        DecisionMode::UnitFailureContinue | DecisionMode::UnitDeadlineContinue => {
                            HttpUnitFailureAction::Continue
                        }
                        _ => HttpUnitFailureAction::Deny,
                    };
                    let hook = Arc::new(UnitTestHook(Mutex::new(Some(decision))));
                    let binding = HttpUnitBinding::new(HttpUnitBindingInput {
                        on_capacity: crate::CapacityAction::Error,
                        capacity_forwarding_budget: None,
                        representation: BodyRepresentation::PreservedContentCoded,
                        replacement: Some(HttpUnitReplacementGrant::new(1_024)),
                        outputs: Vec::new(),
                        entity_decoders: Some(
                            crate::HttpEntityDecoders::new(&[crate::EntityCoding::Gzip], 1_024)
                                .unwrap(),
                        ),
                        integrity_bound: IntegrityBoundEntityPolicy::RejectMutation,
                        on_failure,
                        on_unsupported: HttpUnitFailureAction::Error,
                        on_oversize: HttpUnitFailureAction::Error,
                        streaming_guard: None,
                    })
                    .unwrap();
                    let unit = HttpUnitGate::new(hook, binding).bind(
                        request.absolute_deadline_millis() - 1,
                        Arc::new(ForwardingCancellation::new()),
                        Some(Box::new(ObservedFence(Arc::clone(&self.observed)))),
                    );
                    ProviderOutcome::ProcessHttpUnit {
                        plan,
                        request,
                        unit,
                    }
                }
            };
            Box::pin(async move { outcome })
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    enum Terminal {
        Response(u16),
        Synthetic(u16, HttpUnitConnectionDisposition),
        Forward(String),
        FailClosed(RequestPipelineError),
    }

    impl StandaloneDispatch for FakeContext {
        type Output = Terminal;

        fn fail_closed(&self, error: RequestPipelineError) -> BoxFuture<'_, Self::Output> {
            self.observed
                .fail_closed_calls
                .fetch_add(1, Ordering::SeqCst);
            lock(&self.observed.events).push("fail_closed");
            self.terminal_future(error, Terminal::FailClosed(error))
        }

        fn respond(&self, response: RuntimeResponse) -> BoxFuture<'_, Self::Output> {
            self.observed.response_calls.fetch_add(1, Ordering::SeqCst);
            lock(&self.observed.events).push("respond");
            let status = response.status();
            self.terminal_future(response, Terminal::Response(status))
        }

        fn synthesize(&self, response: HttpUnitSyntheticResponse) -> BoxFuture<'_, Self::Output> {
            self.observed.response_calls.fetch_add(1, Ordering::SeqCst);
            lock(&self.observed.events).push("synthesize");
            let status = response.response().status();
            let connection = response.connection();
            self.terminal_future(response, Terminal::Synthetic(status, connection))
        }

        fn forward(&self, mut exchange: StandaloneExchange) -> BoxFuture<'_, Self::Output> {
            self.observed.forward_calls.fetch_add(1, Ordering::SeqCst);
            lock(&self.observed.events).push("forward");
            let path = exchange.facts().url().path().to_owned();
            *lock(&self.observed.forwarded_representation) =
                Some(exchange.plan().request_body().representation());
            if matches!(self.dispatch, DispatchMode::Pending(_)) {
                return self.terminal_future(exchange, Terminal::Forward(path));
            }
            let observed = Arc::clone(&self.observed);
            Box::pin(async move {
                while let Some(chunk) =
                    std::future::poll_fn(|context| exchange.poll_body_chunk(context))
                        .await
                        .expect("forwarded test body")
                {
                    lock(&observed.forwarded_body).extend_from_slice(chunk.as_bytes());
                }
                let _ = std::future::poll_fn(|context| exchange.poll_trailers(context))
                    .await
                    .expect("forwarded test trailers");
                Terminal::Forward(path)
            })
        }
    }

    enum UnitTestDecision {
        Forward,
        Replace,
        Deny,
        Synthesize(HttpUnitSyntheticResponse),
        Failure,
        Deadline(Arc<FakeClock>),
    }

    struct UnitTestHook(Mutex<Option<UnitTestDecision>>);

    impl HttpUnitHook for UnitTestHook {
        fn process<'a>(
            &'a self,
            control: HttpUnitControl<'a>,
            unit: HttpRequestUnit<'a>,
        ) -> BoxFuture<'a, HttpUnitDecision> {
            let decision = lock(&self.0).take().expect("unit test invoked once");
            assert_eq!(unit.representation(), BodyRepresentation::CanonicalIdentity);
            let basis = unit.revision();
            Box::pin(async move {
                match decision {
                    UnitTestDecision::Forward => HttpUnitDecision::Forward {
                        content: HttpUnitContent::Retain,
                        outputs: HttpUnitStagedOutputs::new(),
                    },
                    UnitTestDecision::Replace => HttpUnitDecision::Forward {
                        content: HttpUnitContent::Replace(HttpUnitReplacement::new(
                            basis,
                            crate::processing_payload::test_payload(b"replaced".to_vec()),
                        )),
                        outputs: HttpUnitStagedOutputs::new(),
                    },
                    UnitTestDecision::Deny => {
                        HttpUnitDecision::Deny(ProcessingDenialReason::ExplicitRejection)
                    }
                    UnitTestDecision::Synthesize(response) => {
                        HttpUnitDecision::Synthesize(response)
                    }
                    UnitTestDecision::Failure => {
                        HttpUnitDecision::Error(HttpUnitHookFailure::Unavailable)
                    }
                    UnitTestDecision::Deadline(clock) => {
                        std::future::poll_fn(move |context| {
                            clock.advance_to(control.deadline_millis());
                            context.waker().wake_by_ref();
                            Poll::Pending
                        })
                        .await
                    }
                }
            })
        }
    }

    #[derive(Default)]
    struct DropCounters {
        context: Arc<AtomicUsize>,
        sidecar: Arc<AtomicUsize>,
    }

    struct PendingOwned<T> {
        _owned: T,
        drops: Arc<AtomicUsize>,
    }

    impl<T> Future for PendingOwned<T> {
        type Output = Terminal;

        fn poll(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<Self::Output> {
            Poll::Pending
        }
    }

    impl<T> Drop for PendingOwned<T> {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn response_dispatches_once_without_forwarding() {
        let observed = Arc::new(Observed::default());
        let (context, drops) = FakeContext::new(DecisionMode::Respond(403), observed.clone());

        let result = RequestPipeline::new()
            .execute(context, runtime_request(Arc::new(FakeClock::new(1))))
            .await;

        assert_eq!(result, Terminal::Response(403));
        assert_counts(&observed, 1, 1, 0, 0);
        assert_eq!(*lock(&observed.events), ["decide", "respond"]);
        assert!(observed.facts_match_request.load(Ordering::SeqCst));
        assert_drop_counts(&drops, 1, 1);
    }

    #[tokio::test]
    async fn valid_forward_pair_is_built_from_its_actual_input_and_dispatched_once() {
        let observed = Arc::new(Observed::default());
        let (context, drops) = FakeContext::new(DecisionMode::ForwardInput, observed.clone());

        let result = RequestPipeline::new()
            .execute(context, runtime_request(Arc::new(FakeClock::new(1))))
            .await;

        assert_eq!(result, Terminal::Forward("/resource".to_owned()));
        assert_counts(&observed, 1, 0, 1, 0);
        assert_eq!(*lock(&observed.events), ["decide", "forward"]);
        assert!(observed.facts_match_request.load(Ordering::SeqCst));
        assert_drop_counts(&drops, 1, 1);
    }

    #[tokio::test]
    async fn complete_unit_forward_retains_byte_exact_normalized_entity() {
        let observed = Arc::new(Observed::default());
        let (context, drops) = FakeContext::new(DecisionMode::UnitForward, observed.clone());

        let result = RequestPipeline::new()
            .execute(
                context,
                request_with_chunks(vec![b"alpha".to_vec(), b"-omega".to_vec()], 64),
            )
            .await;

        assert_eq!(result, Terminal::Forward("/resource".to_owned()));
        assert_counts(&observed, 1, 0, 1, 0);
        assert_eq!(*lock(&observed.forwarded_body), b"alpha-omega");
        assert_eq!(
            *lock(&observed.fence_outcomes),
            [PublicationFenceOutcome::NotPublished],
            "the fake dispatch never crosses the fence"
        );
        assert_drop_counts(&drops, 1, 1);
    }

    #[tokio::test]
    async fn complete_unit_replacement_rebinds_the_plan_to_canonical_identity() {
        let observed = Arc::new(Observed::default());
        let (context, drops) = FakeContext::new(DecisionMode::UnitReplace, observed.clone());

        let result = RequestPipeline::new()
            .execute(context, request_with_chunks(vec![b"original".to_vec()], 64))
            .await;

        assert_eq!(result, Terminal::Forward("/resource".to_owned()));
        assert_counts(&observed, 1, 0, 1, 0);
        assert_eq!(*lock(&observed.forwarded_body), b"replaced");
        assert_eq!(
            *lock(&observed.forwarded_representation),
            Some(BodyRepresentation::CanonicalIdentity)
        );
        assert_drop_counts(&drops, 1, 1);
    }

    #[tokio::test]
    async fn complete_unit_deny_never_forwards_and_reports_not_published() {
        let observed = Arc::new(Observed::default());
        let (context, drops) = FakeContext::new(DecisionMode::UnitDeny, observed.clone());

        let result = RequestPipeline::new()
            .execute(context, request_with_chunks(vec![b"denied".to_vec()], 64))
            .await;

        assert_eq!(
            result,
            Terminal::FailClosed(RequestPipelineError::HttpUnitDenied(
                ProcessingDenialReason::ExplicitRejection
            ))
        );
        assert_counts(&observed, 1, 0, 0, 1);
        assert!(lock(&observed.forwarded_body).is_empty());
        assert_eq!(
            *lock(&observed.fence_outcomes),
            [PublicationFenceOutcome::NotPublished]
        );
        assert_drop_counts(&drops, 1, 1);
    }

    #[tokio::test]
    async fn complete_unit_synthesis_never_forwards() {
        for connection in [
            HttpUnitConnectionDisposition::KeepAlive,
            HttpUnitConnectionDisposition::Close,
        ] {
            let observed = Arc::new(Observed::default());
            let (context, drops) =
                FakeContext::new(DecisionMode::UnitSynthesize(connection), observed.clone());

            let result = RequestPipeline::new()
                .execute(context, request_with_chunks(vec![b"limited".to_vec()], 64))
                .await;

            assert_eq!(result, Terminal::Synthetic(429, connection));
            assert_counts(&observed, 1, 1, 0, 0);
            assert_eq!(*lock(&observed.events), ["decide", "synthesize"]);
            assert!(lock(&observed.forwarded_body).is_empty());
            assert_eq!(
                *lock(&observed.fence_outcomes),
                [PublicationFenceOutcome::NotPublished]
            );
            assert_drop_counts(&drops, 1, 1);
        }
    }

    #[tokio::test]
    async fn complete_unit_hook_failure_can_continue_byte_exact() {
        let observed = Arc::new(Observed::default());
        let (context, drops) =
            FakeContext::new(DecisionMode::UnitFailureContinue, observed.clone());

        let result = RequestPipeline::new()
            .execute(
                context,
                request_with_chunks(vec![b"fail-".to_vec(), b"open".to_vec()], 64),
            )
            .await;

        assert_eq!(result, Terminal::Forward("/resource".to_owned()));
        assert_counts(&observed, 1, 0, 1, 0);
        assert_eq!(*lock(&observed.forwarded_body), b"fail-open");
        assert_drop_counts(&drops, 1, 1);
    }

    #[tokio::test]
    async fn complete_unit_hook_deadline_can_continue_byte_exact() {
        let observed = Arc::new(Observed::default());
        let (context, drops) =
            FakeContext::new(DecisionMode::UnitDeadlineContinue, observed.clone());
        let request_clock = Arc::clone(&context.clock);

        let result = RequestPipeline::new()
            .execute(
                context,
                request_with_chunks_on_clock(
                    request_clock,
                    vec![b"deadline-".to_vec(), b"open".to_vec()],
                    64,
                ),
            )
            .await;

        assert_eq!(result, Terminal::Forward("/resource".to_owned()));
        assert_counts(&observed, 1, 0, 1, 0);
        assert_eq!(*lock(&observed.forwarded_body), b"deadline-open");
        assert_drop_counts(&drops, 1, 1);
    }

    #[tokio::test]
    async fn complete_unit_hook_failure_can_deny() {
        let observed = Arc::new(Observed::default());
        let (context, drops) = FakeContext::new(DecisionMode::UnitFailureDeny, observed.clone());

        let result = RequestPipeline::new()
            .execute(
                context,
                request_with_chunks(vec![b"suppressed".to_vec()], 64),
            )
            .await;

        assert_eq!(
            result,
            Terminal::FailClosed(RequestPipelineError::HttpUnitDenied(
                ProcessingDenialReason::Failure
            ))
        );
        assert_counts(&observed, 1, 0, 0, 1);
        assert!(lock(&observed.forwarded_body).is_empty());
        assert_drop_counts(&drops, 1, 1);
    }

    #[tokio::test]
    async fn semantically_identical_foreign_complete_pair_fails_closed() {
        let observed = Arc::new(Observed::default());
        let (context, drops) =
            FakeContext::new(DecisionMode::ForeignCompletePair, observed.clone());

        let result = RequestPipeline::new()
            .execute(context, runtime_request(Arc::new(FakeClock::new(1))))
            .await;

        assert_eq!(
            result,
            Terminal::FailClosed(RequestPipelineError::InvalidProviderOutput)
        );
        assert_counts(&observed, 1, 0, 0, 1);
        assert_eq!(*lock(&observed.events), ["decide", "fail_closed"]);
        assert_drop_counts(&drops, 1, 1);
    }

    #[tokio::test]
    async fn stale_plan_and_newer_same_lineage_request_fail_closed() {
        let observed = Arc::new(Observed::default());
        let (context, drops) =
            FakeContext::new(DecisionMode::StalePlanForRevisedInput, observed.clone());

        let result = RequestPipeline::new()
            .execute(context, runtime_request(Arc::new(FakeClock::new(1))))
            .await;

        assert_eq!(
            result,
            Terminal::FailClosed(RequestPipelineError::InvalidProviderOutput)
        );
        assert_counts(&observed, 1, 0, 0, 1);
        assert_eq!(*lock(&observed.events), ["decide", "fail_closed"]);
        assert_drop_counts(&drops, 1, 1);
    }

    struct PendingDecisionContext {
        observed: Arc<Observed>,
        future_drops: Arc<AtomicUsize>,
        _context_drop: DropProbe,
        _sidecar_drop: DropProbe,
    }

    impl DecisionProvider for PendingDecisionContext {
        fn decide<'a>(
            &'a self,
            facts: &'a http_access_types::InterceptedRequestFacts,
            request: RuntimeRequest,
        ) -> BoxFuture<'a, ProviderOutcome> {
            self.observed.decide_calls.fetch_add(1, Ordering::SeqCst);
            self.observed.facts_match_request.store(
                facts.url().as_str() == request.facts().url().as_str(),
                Ordering::SeqCst,
            );
            Box::pin(PendingDecision {
                _request: request,
                drops: self.future_drops.clone(),
            })
        }
    }

    impl StandaloneDispatch for PendingDecisionContext {
        type Output = Terminal;

        fn fail_closed(&self, error: RequestPipelineError) -> BoxFuture<'_, Self::Output> {
            self.observed
                .fail_closed_calls
                .fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Terminal::FailClosed(error) })
        }

        fn respond(&self, _response: RuntimeResponse) -> BoxFuture<'_, Self::Output> {
            self.observed.response_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending())
        }

        fn synthesize(&self, _response: HttpUnitSyntheticResponse) -> BoxFuture<'_, Self::Output> {
            self.observed.response_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending())
        }

        fn forward(&self, _exchange: StandaloneExchange) -> BoxFuture<'_, Self::Output> {
            self.observed.forward_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending())
        }
    }

    struct PendingDecision {
        _request: RuntimeRequest,
        drops: Arc<AtomicUsize>,
    }

    impl Future for PendingDecision {
        type Output = ProviderOutcome;

        fn poll(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<Self::Output> {
            Poll::Pending
        }
    }

    impl Drop for PendingDecision {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn dropping_pending_decision_drops_request_context_and_sidecar() {
        let observed = Arc::new(Observed::default());
        let drops = DropCounters::default();
        let future_drops = Arc::new(AtomicUsize::new(0));
        let body_drops = Arc::new(AtomicUsize::new(0));
        let context = PendingDecisionContext {
            observed: observed.clone(),
            future_drops: future_drops.clone(),
            _context_drop: DropProbe::new(drops.context.clone()),
            _sidecar_drop: DropProbe::new(drops.sidecar.clone()),
        };
        let pipeline = RequestPipeline::new();
        let mut execution = Box::pin(pipeline.execute(
            context,
            tracked_request(Arc::new(FakeClock::new(1)), &body_drops),
        ));

        assert_pending(execution.as_mut());
        assert_eq!(observed.decide_calls.load(Ordering::SeqCst), 1);
        assert!(observed.facts_match_request.load(Ordering::SeqCst));
        assert_eq!(body_drops.load(Ordering::SeqCst), 0);
        assert_drop_counts(&drops, 0, 0);

        drop(execution);

        assert_eq!(future_drops.load(Ordering::SeqCst), 1);
        assert_eq!(body_drops.load(Ordering::SeqCst), 1);
        assert_counts(&observed, 1, 0, 0, 0);
        assert_drop_counts(&drops, 1, 1);
    }

    #[test]
    fn dropping_pending_response_drops_response_context_and_sidecar() {
        let observed = Arc::new(Observed::default());
        let pending_future_drops = Arc::new(AtomicUsize::new(0));
        let request_body_drops = Arc::new(AtomicUsize::new(0));
        let response_body_drops = Arc::new(AtomicUsize::new(0));
        let (context, drops) = FakeContext::pending(
            DecisionMode::Respond(202),
            observed.clone(),
            pending_future_drops.clone(),
            Some(response_body_drops.clone()),
        );
        let pipeline = RequestPipeline::new();
        let mut execution = Box::pin(pipeline.execute(
            context,
            tracked_request(Arc::new(FakeClock::new(1)), &request_body_drops),
        ));

        assert_pending(execution.as_mut());
        assert_eq!(request_body_drops.load(Ordering::SeqCst), 1);
        assert_eq!(response_body_drops.load(Ordering::SeqCst), 0);
        assert_eq!(pending_future_drops.load(Ordering::SeqCst), 0);
        assert_counts(&observed, 1, 1, 0, 0);
        assert_drop_counts(&drops, 0, 0);

        drop(execution);

        assert_eq!(response_body_drops.load(Ordering::SeqCst), 1);
        assert_eq!(pending_future_drops.load(Ordering::SeqCst), 1);
        assert_drop_counts(&drops, 1, 1);
    }

    #[test]
    fn dropping_pending_forward_drops_exchange_context_and_sidecar() {
        let observed = Arc::new(Observed::default());
        let pending_future_drops = Arc::new(AtomicUsize::new(0));
        let request_body_drops = Arc::new(AtomicUsize::new(0));
        let (context, drops) = FakeContext::pending(
            DecisionMode::ForwardInput,
            observed.clone(),
            pending_future_drops.clone(),
            None,
        );
        let pipeline = RequestPipeline::new();
        let mut execution = Box::pin(pipeline.execute(
            context,
            tracked_request(Arc::new(FakeClock::new(1)), &request_body_drops),
        ));

        assert_pending(execution.as_mut());
        assert_eq!(request_body_drops.load(Ordering::SeqCst), 0);
        assert_eq!(pending_future_drops.load(Ordering::SeqCst), 0);
        assert_counts(&observed, 1, 0, 1, 0);
        assert_drop_counts(&drops, 0, 0);

        drop(execution);

        assert_eq!(request_body_drops.load(Ordering::SeqCst), 1);
        assert_eq!(pending_future_drops.load(Ordering::SeqCst), 1);
        assert_drop_counts(&drops, 1, 1);
    }

    #[test]
    fn dropping_pending_fail_closed_drops_error_context_and_sidecar() {
        let observed = Arc::new(Observed::default());
        let pending_future_drops = Arc::new(AtomicUsize::new(0));
        let request_body_drops = Arc::new(AtomicUsize::new(0));
        let (context, drops) = FakeContext::pending(
            DecisionMode::ForeignCompletePair,
            observed.clone(),
            pending_future_drops.clone(),
            None,
        );
        let pipeline = RequestPipeline::new();
        let mut execution = Box::pin(pipeline.execute(
            context,
            tracked_request(Arc::new(FakeClock::new(1)), &request_body_drops),
        ));

        assert_pending(execution.as_mut());
        assert_eq!(request_body_drops.load(Ordering::SeqCst), 1);
        assert_eq!(pending_future_drops.load(Ordering::SeqCst), 0);
        assert_counts(&observed, 1, 0, 0, 1);
        assert_drop_counts(&drops, 0, 0);

        drop(execution);

        assert_eq!(pending_future_drops.load(Ordering::SeqCst), 1);
        assert_drop_counts(&drops, 1, 1);
    }

    #[test]
    fn execution_consumes_one_non_clone_context_by_signature() {
        fn execute_once<C: StandaloneRequestContext>(
            pipeline: RequestPipeline,
            context: C,
            request: RuntimeRequest,
        ) {
            drop(pipeline.execute(context, request));
        }

        let observed = Arc::new(Observed::default());
        let (context, drops) = FakeContext::new(DecisionMode::ForwardInput, observed.clone());
        execute_once(
            RequestPipeline::new(),
            context,
            runtime_request(Arc::new(FakeClock::new(1))),
        );

        assert_counts(&observed, 0, 0, 0, 0);
        assert_drop_counts(&drops, 1, 1);
    }

    fn assert_pending<T>(mut future: Pin<&mut T>)
    where
        T: Future,
    {
        assert!(matches!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(std::task::Waker::noop())),
            Poll::Pending
        ));
    }

    fn assert_counts(
        observed: &Observed,
        decide: usize,
        respond: usize,
        forward: usize,
        fail_closed: usize,
    ) {
        assert_eq!(observed.decide_calls.load(Ordering::SeqCst), decide);
        assert_eq!(observed.response_calls.load(Ordering::SeqCst), respond);
        assert_eq!(observed.forward_calls.load(Ordering::SeqCst), forward);
        assert_eq!(
            observed.fail_closed_calls.load(Ordering::SeqCst),
            fail_closed
        );
    }

    fn assert_drop_counts(counters: &DropCounters, context: usize, sidecar: usize) {
        assert_eq!(counters.context.load(Ordering::SeqCst), context);
        assert_eq!(counters.sidecar.load(Ordering::SeqCst), sidecar);
    }

    fn runtime_request(clock: Arc<FakeClock>) -> RuntimeRequest {
        let body_bounds = body_bounds();
        let body = RuntimeBody::from_chunks(
            Vec::new(),
            body_bounds,
            clock,
            crate::test_body_budget(4_096).unwrap(),
            1_000,
        )
        .unwrap();
        request_with_body(body)
    }

    fn request_with_chunks(chunks: Vec<Vec<u8>>, source_limit: u64) -> RuntimeRequest {
        request_with_chunks_on_clock(Arc::new(FakeClock::new(1)), chunks, source_limit)
    }

    fn request_with_chunks_on_clock(
        clock: Arc<FakeClock>,
        chunks: Vec<Vec<u8>>,
        source_limit: u64,
    ) -> RuntimeRequest {
        let length = chunks.iter().map(Vec::len).sum::<usize>() as u64;
        let body_bounds = crate::BodyBounds::new(
            source_limit,
            source_limit.max(1_024),
            source_limit,
            0,
            0,
            100,
        )
        .unwrap();
        let body = RuntimeBody::from_chunks(
            chunks,
            body_bounds,
            clock,
            crate::test_body_budget(4_096).unwrap(),
            1_000,
        )
        .unwrap();
        let facts = http_access_types::InterceptedRequestFacts::new(
            IngressMode::ExplicitHttps,
            HttpVersion::Http11,
            HttpMethod::new("POST").unwrap(),
            canonical_url(),
            Vec::new(),
            BodyMetadata::new(BodyFraming::ContentLength(length)),
            None,
        )
        .unwrap();
        RuntimeRequest::new(
            facts.clone(),
            "127.0.0.1".parse().unwrap(),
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

    fn tracked_request(clock: Arc<FakeClock>, drops: &Arc<AtomicUsize>) -> RuntimeRequest {
        let body = RuntimeBody::new(
            Box::pin(DropBodySource {
                _drop_probe: DropProbe::new(drops.clone()),
            }),
            body_bounds(),
            clock,
            crate::test_body_budget(4_096).unwrap(),
            1_000,
        )
        .unwrap();
        request_with_body(body)
    }

    fn request_with_body(body: RuntimeBody) -> RuntimeRequest {
        let facts = facts();
        RuntimeRequest::new(
            facts.clone(),
            "127.0.0.1".parse().unwrap(),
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

    fn response(clock: Arc<FakeClock>, request: &RuntimeRequest, status: u16) -> RuntimeResponse {
        let policy = request
            .local_response_policy(body_bounds(), 16, 4_096)
            .unwrap();
        let deadline = clock.monotonic_millis() + body_bounds().idle_millis();
        let body = RuntimeBody::from_chunks(
            Vec::new(),
            body_bounds(),
            clock,
            crate::test_body_budget(4_096).unwrap(),
            deadline,
        )
        .unwrap();
        RuntimeResponse::new(status, Vec::new(), body, policy).unwrap()
    }

    fn tracked_response(
        clock: Arc<FakeClock>,
        request: &RuntimeRequest,
        status: u16,
        drops: &Arc<AtomicUsize>,
    ) -> RuntimeResponse {
        let policy = request
            .local_response_policy(body_bounds(), 16, 4_096)
            .unwrap();
        let deadline = clock.monotonic_millis() + body_bounds().idle_millis();
        let body = RuntimeBody::new(
            Box::pin(DropBodySource {
                _drop_probe: DropProbe::new(drops.clone()),
            }),
            body_bounds(),
            clock,
            crate::test_body_budget(4_096).unwrap(),
            deadline,
        )
        .unwrap();
        RuntimeResponse::new(status, Vec::new(), body, policy).unwrap()
    }

    fn body_bounds() -> crate::BodyBounds {
        crate::BodyBounds::new(1_024, 1_024, 512, 0, 0, 100).unwrap()
    }

    fn facts() -> http_access_types::InterceptedRequestFacts {
        http_access_types::InterceptedRequestFacts::new(
            IngressMode::ExplicitHttps,
            HttpVersion::Http11,
            HttpMethod::new("GET").unwrap(),
            canonical_url(),
            Vec::new(),
            BodyMetadata::new(BodyFraming::None),
            None,
        )
        .unwrap()
    }

    fn canonical_url() -> CanonicalUrl {
        let authority = CanonicalAuthority::new(
            HttpScheme::Https,
            CanonicalHost::new("example.test").unwrap(),
            443,
        )
        .unwrap();
        CanonicalUrl::new(HttpScheme::Https, authority, "/resource", None).unwrap()
    }

    fn forward_outcome(request: RuntimeRequest) -> ProviderOutcome {
        let plan = standalone_plan(&request);
        ProviderOutcome::Forward { plan, request }
    }

    fn standalone_plan(request: &RuntimeRequest) -> crate::StandalonePlan {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let plan = forwarding_plan(identity.clone(), generation, request.binding().unwrap());
        let snapshot = snapshot(&identity, generation);
        StandaloneTrusted::validate(plan, request, &snapshot).unwrap()
    }

    fn snapshot(identity: &SnapshotIdentity, generation: PolicyGeneration) -> SnapshotLease {
        SnapshotLease::new(crate::SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(identity),
            managed_network_policies: Vec::new(),
            tls_trust: vec![crate::tls_trust::test_system_registration(generation)],
            resource_limits: RuntimeResourceLimits::new(
                1_024 * 1_024,
                1_024 * 1_024,
                1_024 * 1_024,
            )
            .unwrap(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap()
    }

    fn forwarding_plan(
        identity: SnapshotIdentity,
        generation: PolicyGeneration,
        request_binding: RequestBinding,
    ) -> ForwardingPlan {
        let limits = BodyLimits::new(1_024, 1_024, 1, 1, 512, 0, 0).unwrap();
        ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity,
            request_binding,
            origin: canonical_url(),
            origin_protocol: http_access_types::HttpProtocol::Http1,
            route: Route::direct_origin(),
            origin_security: TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
                canonical_url().authority().host().clone(),
                http_access_types::TlsTrust::SystemRoots,
            )),
            managed_network_policy: None,
            timeouts: StageTimeouts::new(100, 100, 100, 100).unwrap(),
            request_body: RequestBodyPolicy::new(
                BodyRepresentation::PreservedContentCoded,
                limits,
                TrailerPolicy::Deny,
            )
            .unwrap(),
            response: ResponsePolicy::new(limits, 100, RedirectPolicy::ReturnToCaller).unwrap(),
            request_mutation_batches: Vec::new(),
            response_mutation_batches: Vec::new(),
            redaction: None,
            capture: None,
            upgrade: UpgradePolicy::Deny,
            provenance: DecisionProvenance::new(
                generation,
                EffectivePolicy::Default,
                DecisionReason::new(DecisionReasonCategory::Policy, 1),
                None,
            ),
            credential_mutations: Vec::new(),
        })
        .unwrap()
    }
}
