//! Private HTTP/1 upgrade publication and coordinator handoff.

use std::sync::{Arc, Mutex};

use http::{Response, StatusCode};
use http_access_types::{HeaderField, HttpVersion, UpgradeIntent, UpgradePolicy, UpgradeProtocol};
use hyper_util::rt::TokioIo;

use crate::RuntimeError;
use crate::concrete_http::headers::concrete_headers;
use crate::downstream_response::{DownstreamResponseBody, empty_response};
use crate::forwarding_executor::{
    ForwardingError, ForwardingExecutor, ForwardingResponse, ForwardingResponseState,
    PrivateUpstreamUpgrade,
};
use crate::forwarding_resources::SharedForwardingObservation;
use crate::forwarding_response::ForwardingResponseDriver;
use crate::http1::IngressValidationTicket;
use crate::upgrade_relay::{EstablishedUpgradeKind, PreparedUpgradeRelay};
use crate::upgrade_runtime::{
    CommittedUpgrade, UpgradeEntryPlan, UpgradeHandshake, UpgradeRuntime, UpgradeTerminalCause,
    UpgradeTerminalControl,
};
use crate::{
    ForwardingCancellation, ForwardingTerminalOutcome, OpaqueFinalOwner, StandaloneForwarding,
};

const UPGRADE_CLEANUP_MILLIS: u64 = 1_000;

pub(crate) enum HttpUpgradeDispatch {
    Ordinary {
        response: ForwardingResponse,
        sidecar: Box<dyn Send>,
        downstream_owner: Box<dyn Send>,
        validation_ticket: Option<IngressValidationTicket>,
        response_processing: Option<Box<PendingResponseProcessing>>,
    },
    Switching {
        response: Box<Response<DownstreamResponseBody>>,
        committed: CommittedUpgrade,
        publication: DownstreamUpgradePublication,
        validation_ticket: Option<IngressValidationTicket>,
    },
}

pub(crate) struct PendingResponseProcessing {
    pub(crate) processing: crate::ForwardingResponseProcessing,
    pub(crate) clock: Arc<dyn crate::Clock>,
    pub(crate) cancellation: ForwardingCancellation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HttpUpgradeError {
    Forwarding(ForwardingError),
    Admission,
    ResourceDenied(crate::UpgradeAdmissionDenial),
    Internal,
    Invalid,
}

pub(crate) struct HttpUpgradeFailure {
    error: HttpUpgradeError,
    downstream_owner: Box<dyn Send>,
    validation_ticket: Option<IngressValidationTicket>,
}

impl HttpUpgradeFailure {
    fn new(
        error: HttpUpgradeError,
        downstream_owner: hyper::upgrade::OnUpgrade,
        validation_ticket: Option<IngressValidationTicket>,
    ) -> Self {
        Self {
            error,
            downstream_owner: Box::new(downstream_owner),
            validation_ticket,
        }
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        HttpUpgradeError,
        Box<dyn Send>,
        Option<IngressValidationTicket>,
    ) {
        (self.error, self.downstream_owner, self.validation_ticket)
    }

    fn retain_owner(mut self, owner: Box<dyn Send>) -> Self {
        self.downstream_owner = Box::new((self.downstream_owner, owner));
        self
    }
}

#[derive(Clone)]
struct PendingDownstreamUpgrade(Arc<Mutex<Option<hyper::upgrade::OnUpgrade>>>);

impl PendingDownstreamUpgrade {
    fn new(on_upgrade: hyper::upgrade::OnUpgrade) -> Self {
        Self(Arc::new(Mutex::new(Some(on_upgrade))))
    }

    fn take(&self) -> hyper::upgrade::OnUpgrade {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .expect("downstream upgrade ownership is transferred exactly once")
    }
}

#[derive(Clone)]
struct PendingIngressValidationTicket(Arc<Mutex<Option<IngressValidationTicket>>>);

impl PendingIngressValidationTicket {
    fn new(ticket: Option<IngressValidationTicket>) -> Self {
        Self(Arc::new(Mutex::new(ticket)))
    }

    fn take(&self) -> Option<IngressValidationTicket> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

pub(crate) struct DownstreamUpgradePublication {
    downstream_upgrade: PendingDownstreamUpgrade,
    release: Option<tokio::sync::oneshot::Sender<()>>,
}

impl DownstreamUpgradePublication {
    pub(crate) fn cancel(mut self) -> Box<dyn Send> {
        drop(self.release.take());
        Box::new(self.downstream_upgrade.take())
    }
}

impl Drop for DownstreamUpgradePublication {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
    }
}

struct RequestWaitGuard {
    cancellation: Option<ForwardingCancellation>,
}

impl RequestWaitGuard {
    fn new(cancellation: ForwardingCancellation) -> Self {
        Self {
            cancellation: Some(cancellation),
        }
    }

    fn disarm(&mut self) {
        self.cancellation.take();
    }
}

impl Drop for RequestWaitGuard {
    fn drop(&mut self) {
        if let Some(cancellation) = self.cancellation.take() {
            cancellation.cancel();
        }
    }
}

struct UpgradeHandshakeExecution {
    executor: Arc<ForwardingExecutor>,
    exchange: crate::StandaloneExchange,
    target: crate::ResolvedForwardingTarget,
    resources: Arc<Mutex<Option<crate::ForwardingResources>>>,
    cancellation: ForwardingCancellation,
    sidecar: OpaqueFinalOwner,
    downstream_upgrade: PendingDownstreamUpgrade,
    protocol: UpgradeProtocol,
    wire_redaction: Option<http_access_redaction::RedactionProfile>,
    upgrade_capture: Option<Arc<dyn crate::UpgradeCaptureFactory>>,
    health_permit: Option<crate::endpoint_health::RequestHealthPermit>,
    validation_ticket: PendingIngressValidationTicket,
    response_processing: Option<Box<PendingResponseProcessing>>,
}

async fn execute_upgrade_handshake(
    execution: UpgradeHandshakeExecution,
    handshake: UpgradeHandshake,
) -> Result<HttpUpgradeDispatch, HttpUpgradeError> {
    let UpgradeHandshakeExecution {
        executor,
        exchange,
        target,
        resources,
        cancellation,
        sidecar,
        downstream_upgrade,
        protocol,
        wire_redaction,
        upgrade_capture,
        health_permit,
        validation_ticket,
        response_processing,
    } = execution;
    let message_processing_limits = handshake.message_processing_limits();
    let resources = resources
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        .expect("registered upgrade handshake takes resources once")
        .with_upgrade_handshake(handshake);
    let execution = async move {
        match health_permit {
            Some(health_permit) => {
                executor
                    .execute_with_health_permit(exchange, target, resources, health_permit)
                    .await
            }
            None => executor.execute(exchange, target, resources).await,
        }
    };
    tokio::pin!(execution);
    let response = tokio::select! {
        biased;
        result = &mut execution => result,
        () = cancellation.cancelled() => execution.await,
    };
    match response {
        Ok(response) if cancellation.is_cancelled() => {
            discard_unpublished_response(response).await;
            Err(HttpUpgradeError::Forwarding(ForwardingError::Cancelled))
        }
        Ok(response) => {
            prepare_dispatch(UpgradePreparation {
                response,
                sidecar: sidecar.boxed_handle(),
                downstream_upgrade,
                protocol,
                wire_redaction,
                message_processing_limits,
                upgrade_capture,
                validation_ticket,
                response_processing,
                #[cfg(test)]
                setup_gate: None,
            })
            .await
        }
        Err(error) => Err(HttpUpgradeError::Forwarding(error)),
    }
}

#[cfg(test)]
pub(crate) struct DispatchResultTestGate {
    pub(crate) entered: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Notify,
    pub(crate) lose_sender: bool,
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static DISPATCH_RESULT_TEST_GATE: Arc<DispatchResultTestGate>;
}

#[cfg(test)]
struct TestHandshakeExecution {
    execution: UpgradeHandshakeExecution,
    gate: Option<Arc<DispatchResultTestGate>>,
}

#[cfg(test)]
impl TestHandshakeExecution {
    fn new(execution: UpgradeHandshakeExecution) -> Self {
        Self {
            execution,
            gate: DISPATCH_RESULT_TEST_GATE.try_with(Arc::clone).ok(),
        }
    }

    async fn run(
        self,
        handshake: UpgradeHandshake,
        result_tx: tokio::sync::oneshot::Sender<Result<HttpUpgradeDispatch, HttpUpgradeError>>,
    ) {
        if let Some(gate) = self.gate.as_ref().filter(|gate| gate.lose_sender) {
            gate.entered.notify_one();
            gate.release.notified().await;
            drop(result_tx);
            return;
        }
        let result = Box::pin(execute_upgrade_handshake(self.execution, handshake)).await;
        if let Some(gate) = self.gate {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
        send_dispatch_result(result_tx, result).await;
    }
}

pub(crate) async fn dispatch_upgrade(
    runtime: Arc<UpgradeRuntime>,
    forwarding: Box<StandaloneForwarding>,
    downstream_on_upgrade: hyper::upgrade::OnUpgrade,
    validation_ticket: Option<IngressValidationTicket>,
) -> Result<HttpUpgradeDispatch, HttpUpgradeFailure> {
    let downstream_upgrade = PendingDownstreamUpgrade::new(downstream_on_upgrade);
    let validation_ticket = PendingIngressValidationTicket::new(validation_ticket);
    let (
        executor,
        exchange,
        target,
        resources,
        sidecar,
        upgrade_admission,
        upgrade_capture,
        health_permit,
        request_stream_processing,
        response_processing,
    ) = forwarding.into_parts();
    debug_assert!(request_stream_processing.is_none());
    drop(request_stream_processing);
    let sidecar = OpaqueFinalOwner::new(sidecar);
    let take_failure = |error| {
        upgrade_failure(error, &downstream_upgrade, &validation_ticket)
            .retain_owner(sidecar.boxed_handle())
    };
    let cancellation = resources.cancellation();
    let mut request_wait = RequestWaitGuard::new(cancellation.clone());

    let cleanup_clock = exchange.clock();
    let response_processing = response_processing.map(|processing| {
        Box::new(PendingResponseProcessing {
            processing,
            clock: Arc::clone(&cleanup_clock),
            cancellation: cancellation.clone(),
        })
    });
    let validation = validate_preflight_upgrade(&exchange, cleanup_clock.as_ref());
    let (protocol, resources) =
        match retain_validated_upgrade(validation, resources, Arc::clone(&cleanup_clock)).await {
            Ok(validated) => validated,
            Err(error) => return Err(take_failure(error)),
        };
    let Some(admission) = upgrade_admission else {
        cleanup_unexecuted_resources(resources, cleanup_clock, UnexecutedUpgradeOutcome::Failed)
            .await;
        return Err(take_failure(HttpUpgradeError::Invalid));
    };
    let wire_redaction = admission.wire_redaction().cloned();
    let (result_tx, result_rx) = tokio::sync::oneshot::channel();
    let resources = Arc::new(Mutex::new(Some(resources)));
    let execution = UpgradeHandshakeExecution {
        executor,
        exchange,
        target,
        resources: Arc::clone(&resources),
        cancellation: cancellation.clone(),
        sidecar: sidecar.clone(),
        downstream_upgrade: downstream_upgrade.clone(),
        protocol,
        wire_redaction,
        upgrade_capture,
        health_permit,
        validation_ticket: validation_ticket.clone(),
        response_processing,
    };

    #[cfg(test)]
    let execution = TestHandshakeExecution::new(execution);
    let spawn = runtime.try_spawn_handshake(
        admission,
        cancellation.clone(),
        move |handshake| async move {
            #[cfg(test)]
            execution.run(handshake, result_tx).await;
            #[cfg(not(test))]
            {
                let result = Box::pin(execute_upgrade_handshake(execution, handshake)).await;
                send_dispatch_result(result_tx, result).await;
            }
        },
    );
    if let Err(failure) = spawn {
        let (spawn_error, build) = failure.into_parts();
        drop(build);
        let resources = resources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .expect("rejected upgrade handshake returns unexecuted resources");
        let outcome = UnexecutedUpgradeOutcome::Cancelled;
        cleanup_unexecuted_resources(resources, cleanup_clock, outcome).await;
        let error = match spawn_error {
            crate::upgrade_runtime::UpgradeHandshakeSpawnError::Admission(
                crate::upgrade_runtime::UpgradeAdmissionError::ResourceDenied(denial),
            ) => HttpUpgradeError::ResourceDenied(denial),
            _ => HttpUpgradeError::Admission,
        };
        return Err(take_failure(error));
    }

    let result =
        await_owned_dispatch_result(result_rx, &downstream_upgrade, &validation_ticket).await;
    request_wait.disarm();
    result.map_err(|failure| failure.retain_owner(sidecar.boxed_handle()))
}

async fn send_dispatch_result(
    result_tx: tokio::sync::oneshot::Sender<Result<HttpUpgradeDispatch, HttpUpgradeError>>,
    result: Result<HttpUpgradeDispatch, HttpUpgradeError>,
) {
    if let Err(Ok(HttpUpgradeDispatch::Switching { committed, .. })) = result_tx.send(result) {
        committed.submit_terminal(UpgradeTerminalCause::Cancelled);
        let _ = committed.wait_closed().await;
    }
}

fn upgrade_failure(
    error: HttpUpgradeError,
    downstream_upgrade: &PendingDownstreamUpgrade,
    validation_ticket: &PendingIngressValidationTicket,
) -> HttpUpgradeFailure {
    HttpUpgradeFailure::new(error, downstream_upgrade.take(), validation_ticket.take())
}

async fn await_owned_dispatch_result(
    result_rx: tokio::sync::oneshot::Receiver<Result<HttpUpgradeDispatch, HttpUpgradeError>>,
    downstream_upgrade: &PendingDownstreamUpgrade,
    validation_ticket: &PendingIngressValidationTicket,
) -> Result<HttpUpgradeDispatch, HttpUpgradeFailure> {
    match await_dispatch_result(result_rx).await {
        Ok(dispatch) => Ok(dispatch),
        Err(error) => Err(HttpUpgradeFailure::new(
            error,
            downstream_upgrade.take(),
            validation_ticket.take(),
        )),
    }
}

async fn await_dispatch_result(
    result_rx: tokio::sync::oneshot::Receiver<Result<HttpUpgradeDispatch, HttpUpgradeError>>,
) -> Result<HttpUpgradeDispatch, HttpUpgradeError> {
    result_rx.await.map_err(|_| HttpUpgradeError::Internal)?
}

struct UpgradePreparation {
    response: ForwardingResponse,
    sidecar: Box<dyn Send>,
    downstream_upgrade: PendingDownstreamUpgrade,
    protocol: UpgradeProtocol,
    wire_redaction: Option<http_access_redaction::RedactionProfile>,
    message_processing_limits: Option<crate::UpgradeMessageLimits>,
    upgrade_capture: Option<Arc<dyn crate::UpgradeCaptureFactory>>,
    validation_ticket: PendingIngressValidationTicket,
    response_processing: Option<Box<PendingResponseProcessing>>,
    #[cfg(test)]
    setup_gate: Option<tokio::sync::oneshot::Receiver<()>>,
}

async fn prepare_dispatch(
    preparation: UpgradePreparation,
) -> Result<HttpUpgradeDispatch, HttpUpgradeError> {
    prepare_dispatch_with_hook(preparation, || {}).await
}

fn websocket_upgrade_headers_are_consistent(
    protocol: &UpgradeProtocol,
    upstream: &PrivateUpstreamUpgrade,
    published_response_headers: &[HeaderField],
) -> bool {
    !protocol.as_str().eq_ignore_ascii_case("websocket")
        || (crate::upgrade_relay::websocket_extension_headers_match(
            &upstream.response_extension_headers,
            published_response_headers,
        ) && crate::upgrade_relay::websocket_extension_headers_unchanged_or_removed(
            &upstream.downstream_extension_headers,
            &upstream.request_extension_headers,
        ))
}

#[allow(clippy::too_many_lines)]
async fn prepare_dispatch_with_hook<Hook>(
    preparation: UpgradePreparation,
    after_upgrade_extraction: Hook,
) -> Result<HttpUpgradeDispatch, HttpUpgradeError>
where
    Hook: FnOnce(),
{
    let UpgradePreparation {
        response,
        sidecar,
        downstream_upgrade,
        protocol,
        wire_redaction,
        message_processing_limits,
        upgrade_capture,
        validation_ticket,
        response_processing,
        #[cfg(test)]
        setup_gate,
    } = preparation;
    let observation = response.observation();
    let (head, state) = response.into_state();
    let upstream = match state {
        ForwardingResponseState::Ordinary(body) => {
            return Ok(HttpUpgradeDispatch::Ordinary {
                response: ForwardingResponse::from_state(
                    head,
                    ForwardingResponseState::Ordinary(body),
                )
                .with_observation(observation),
                sidecar,
                downstream_owner: Box::new(downstream_upgrade.take()),
                validation_ticket: validation_ticket.take(),
                response_processing,
            });
        }
        ForwardingResponseState::Upgrade(upstream) => upstream,
    };
    if let Some(observation) = observation.as_ref() {
        observation.response_selected(crate::ForwardingResponseSelection::Upgrade);
    }
    if !websocket_upgrade_headers_are_consistent(&protocol, &upstream, head.headers()) {
        cleanup_unpublished_upgrade(*upstream, ForwardingTerminalOutcome::Failed).await;
        return Err(HttpUpgradeError::Invalid);
    }
    let Ok(established) = EstablishedUpgradeKind::from_handshake(
        &protocol,
        &upstream.request_extension_headers,
        &upstream.response_extension_headers,
        wire_redaction.as_ref(),
        message_processing_limits,
    ) else {
        cleanup_unpublished_upgrade(*upstream, ForwardingTerminalOutcome::Failed).await;
        return Err(HttpUpgradeError::Invalid);
    };
    let established = established.prepare(upgrade_capture);
    let mut response = empty_response(StatusCode::SWITCHING_PROTOCOLS, HttpVersion::Http11);
    let Ok(headers) = concrete_headers(head.headers()) else {
        cleanup_unpublished_upgrade(*upstream, ForwardingTerminalOutcome::Failed).await;
        return Err(HttpUpgradeError::Invalid);
    };
    *response.headers_mut() = headers;

    let PrivateUpstreamUpgrade {
        on_upgrade: upstream_on_upgrade,
        driver,
        admission,
        retention,
        cancellation,
        terminal,
        body_errors: _,
        observation,
        handshake,
        downstream_extension_headers: _,
        request_extension_headers: _,
        response_extension_headers: _,
        downstream_abort,
        clock,
        absolute_deadline,
    } = *upstream;
    let resources = establish_precommit(
        PrecommitUpgrade {
            upstream_on_upgrade,
            driver,
            admission,
            retention,
            cancellation,
            terminal,
            observation,
            handshake,
            downstream_abort,
            clock,
            absolute_deadline,
        },
        after_upgrade_extraction,
    )
    .await?;
    publish_upgrade(
        UpgradePublication {
            response,
            sidecar,
            downstream_upgrade,
            established,
            validation_ticket,
            #[cfg(test)]
            setup_gate,
        },
        resources,
    )
    .await
}

struct PrecommitUpgrade {
    upstream_on_upgrade: hyper::upgrade::OnUpgrade,
    driver: ForwardingResponseDriver,
    admission: crate::ForwardingAdmission,
    retention: crate::ForwardingRetention,
    cancellation: ForwardingCancellation,
    terminal: crate::ForwardingTerminalOwner,
    observation: Option<SharedForwardingObservation>,
    handshake: UpgradeHandshake,
    downstream_abort: Option<Box<dyn crate::ForwardingDownstreamAbort>>,
    clock: Arc<dyn crate::Clock>,
    absolute_deadline: u64,
}

struct EstablishedPrecommitUpgrade {
    upstream: hyper::upgrade::Upgraded,
    admission: crate::ForwardingAdmission,
    retention: crate::ForwardingRetention,
    cancellation: ForwardingCancellation,
    terminal: crate::ForwardingTerminalOwner,
    observation: Option<SharedForwardingObservation>,
    handshake: UpgradeHandshake,
    downstream_abort: Option<Box<dyn crate::ForwardingDownstreamAbort>>,
    clock: Arc<dyn crate::Clock>,
}

struct UpgradePublication {
    response: Response<DownstreamResponseBody>,
    sidecar: Box<dyn Send>,
    downstream_upgrade: PendingDownstreamUpgrade,
    established: PreparedUpgradeRelay,
    validation_ticket: PendingIngressValidationTicket,
    #[cfg(test)]
    setup_gate: Option<tokio::sync::oneshot::Receiver<()>>,
}

fn precommit_stop(
    cancelled: bool,
    deadline_expired: bool,
    absolute_deadline: u64,
) -> Option<(
    crate::HttpTerminalCause,
    ForwardingTerminalOutcome,
    ForwardingError,
)> {
    if cancelled {
        return Some((
            crate::HttpTerminalCause::Cancelled,
            ForwardingTerminalOutcome::Cancelled,
            ForwardingError::Cancelled,
        ));
    }
    deadline_expired.then_some((
        crate::HttpTerminalCause::RequestTimeout,
        ForwardingTerminalOutcome::Failed,
        ForwardingError::Timeout {
            cause: crate::HttpTerminalCause::RequestTimeout,
            deadline_millis: Some(absolute_deadline),
        },
    ))
}

#[allow(clippy::too_many_lines)]
async fn establish_precommit<Hook>(
    preparation: PrecommitUpgrade,
    after_upgrade_extraction: Hook,
) -> Result<EstablishedPrecommitUpgrade, HttpUpgradeError>
where
    Hook: FnOnce(),
{
    let PrecommitUpgrade {
        upstream_on_upgrade,
        driver,
        admission,
        retention,
        cancellation,
        mut terminal,
        observation,
        handshake,
        downstream_abort,
        clock,
        absolute_deadline,
    } = preparation;
    let mut panic_cleanup = PrecommitPanicCleanup::new(cancellation.clone(), downstream_abort);
    after_upgrade_extraction();
    if let Some((cause, outcome, error)) = precommit_stop(
        cancellation.is_cancelled(),
        clock.monotonic_millis() >= absolute_deadline,
        absolute_deadline,
    ) {
        if let Some(lifecycle) = terminal.take_lifecycle() {
            if cause == crate::HttpTerminalCause::RequestTimeout {
                lifecycle.close_at(cause, absolute_deadline);
            } else {
                lifecycle.close(cause);
            }
        }
        cleanup_unpublished_driver(
            driver,
            cancellation,
            terminal,
            panic_cleanup.take_downstream_abort(),
            clock,
            outcome,
        )
        .await;
        complete_unpublished_observation(observation.as_ref(), outcome);
        drop(handshake);
        drop(admission);
        drop(retention);
        return Err(HttpUpgradeError::Forwarding(error));
    }
    let upstream = match await_upstream_upgrade(
        upstream_on_upgrade,
        &cancellation,
        Arc::clone(&clock),
        absolute_deadline,
    )
    .await
    {
        Ok(upstream) => upstream,
        Err(error) => {
            if let Some(lifecycle) = terminal.take_lifecycle() {
                lifecycle.close(match error {
                    ForwardingError::Timeout { cause, .. } => cause,
                    ForwardingError::Cancelled => crate::HttpTerminalCause::Cancelled,
                    _ => crate::HttpTerminalCause::UpstreamError,
                });
            }
            cleanup_unpublished_driver(
                driver,
                cancellation,
                terminal,
                panic_cleanup.take_downstream_abort(),
                clock,
                ForwardingTerminalOutcome::Failed,
            )
            .await;
            complete_unpublished_observation(
                observation.as_ref(),
                ForwardingTerminalOutcome::Failed,
            );
            drop(handshake);
            drop(admission);
            drop(retention);
            return Err(HttpUpgradeError::Forwarding(error));
        }
    };
    if let Err(error) = driver
        .join(&cancellation, Arc::clone(&clock), absolute_deadline)
        .await
    {
        if let Some(lifecycle) = terminal.take_lifecycle() {
            match error {
                RuntimeError::DeadlineExceeded => {
                    lifecycle.close_at(crate::HttpTerminalCause::RequestTimeout, absolute_deadline);
                }
                RuntimeError::ServiceFailure if cancellation.is_cancelled() => {
                    lifecycle.close(crate::HttpTerminalCause::Cancelled);
                }
                _ => lifecycle.close(crate::HttpTerminalCause::UpstreamError),
            }
        }
        drop(upstream);
        cleanup_unpublished_resources(
            cancellation,
            terminal,
            panic_cleanup.take_downstream_abort(),
            clock,
            ForwardingTerminalOutcome::Failed,
        )
        .await;
        complete_unpublished_observation(observation.as_ref(), ForwardingTerminalOutcome::Failed);
        drop(handshake);
        drop(admission);
        drop(retention);
        return Err(HttpUpgradeError::Forwarding(ForwardingError::Upgrade));
    }
    Ok(EstablishedPrecommitUpgrade {
        upstream,
        admission,
        retention,
        cancellation,
        terminal,
        observation,
        handshake,
        downstream_abort: panic_cleanup.disarm(),
        clock,
    })
}

async fn publish_upgrade(
    publication: UpgradePublication,
    resources: EstablishedPrecommitUpgrade,
) -> Result<HttpUpgradeDispatch, HttpUpgradeError> {
    let UpgradePublication {
        response,
        sidecar,
        downstream_upgrade,
        established,
        validation_ticket,
        #[cfg(test)]
        setup_gate,
    } = publication;
    let EstablishedPrecommitUpgrade {
        upstream,
        admission,
        retention,
        cancellation,
        terminal,
        observation,
        handshake,
        downstream_abort,
        clock,
    } = resources;
    let (publication_tx, publication_rx) = tokio::sync::oneshot::channel();
    let setup_downstream_upgrade = downstream_upgrade.clone();
    let terminal_control = UpgradeTerminalControl::new(move |_| async move {
        if let Some(abort) = downstream_abort {
            abort.abort();
        }
    });
    let entry_plan = UpgradeEntryPlan::new(
        admission,
        retention,
        cancellation,
        terminal,
        terminal_control,
        move |snapshot| async move {
            publication_rx
                .await
                .map_err(|_| UpgradeTerminalCause::SetupFailed)?;
            #[cfg(test)]
            if let Some(setup_gate) = setup_gate {
                setup_gate
                    .await
                    .map_err(|_| UpgradeTerminalCause::SetupFailed)?;
            }
            let downstream = setup_downstream_upgrade
                .take()
                .await
                .map_err(|_| UpgradeTerminalCause::SetupFailed)?;
            established
                .establish(TokioIo::new(downstream), TokioIo::new(upstream), snapshot)
                .map_err(|_| UpgradeTerminalCause::SetupFailed)
        },
    )
    .with_observation(observation);
    let committed = match handshake.commit(entry_plan) {
        Ok(committed) => committed,
        Err(failure) => {
            let (error, entry_plan) = failure.into_parts();
            let cause = match error {
                crate::upgrade_runtime::UpgradeCommitError::AdmissionClosed
                | crate::upgrade_runtime::UpgradeCommitError::SupervisorStopped => {
                    crate::HttpTerminalCause::ResourceRejected
                }
                crate::upgrade_runtime::UpgradeCommitError::HandshakeReleased
                | crate::upgrade_runtime::UpgradeCommitError::LifetimeOverflow
                | crate::upgrade_runtime::UpgradeCommitError::IdleTimeoutOverflow => {
                    crate::HttpTerminalCause::LocalError
                }
            };
            entry_plan
                .fail_before_commit(
                    ForwardingTerminalOutcome::Cancelled,
                    cause,
                    clock,
                    UPGRADE_CLEANUP_MILLIS,
                )
                .await;
            return Err(HttpUpgradeError::Admission);
        }
    };
    drop(sidecar);
    Ok(HttpUpgradeDispatch::Switching {
        response: Box::new(response),
        committed,
        publication: DownstreamUpgradePublication {
            downstream_upgrade,
            release: Some(publication_tx),
        },
        validation_ticket: validation_ticket.take(),
    })
}

struct PrecommitPanicCleanup {
    cancellation: ForwardingCancellation,
    downstream_abort: Option<Box<dyn crate::ForwardingDownstreamAbort>>,
    armed: bool,
}

impl PrecommitPanicCleanup {
    fn new(
        cancellation: ForwardingCancellation,
        downstream_abort: Option<Box<dyn crate::ForwardingDownstreamAbort>>,
    ) -> Self {
        Self {
            cancellation,
            downstream_abort,
            armed: true,
        }
    }

    fn take_downstream_abort(&mut self) -> Option<Box<dyn crate::ForwardingDownstreamAbort>> {
        self.downstream_abort.take()
    }

    fn disarm(mut self) -> Option<Box<dyn crate::ForwardingDownstreamAbort>> {
        self.armed = false;
        self.downstream_abort.take()
    }
}

impl Drop for PrecommitPanicCleanup {
    fn drop(&mut self) {
        if self.armed {
            self.cancellation.cancel();
            if let Some(abort) = self.downstream_abort.take() {
                abort.abort();
            }
        }
    }
}

async fn await_upstream_upgrade(
    on_upgrade: hyper::upgrade::OnUpgrade,
    cancellation: &ForwardingCancellation,
    clock: Arc<dyn crate::Clock>,
    absolute_deadline: u64,
) -> Result<hyper::upgrade::Upgraded, ForwardingError> {
    let mut on_upgrade = Box::pin(on_upgrade);
    let mut cancelled = cancellation.cancelled_owned();
    let mut deadline = clock.sleep_until(absolute_deadline);
    tokio::select! {
        biased;
        () = &mut cancelled => Err(ForwardingError::Cancelled),
        () = &mut deadline => Err(ForwardingError::Timeout {
            cause: crate::HttpTerminalCause::RequestTimeout,
            deadline_millis: Some(absolute_deadline),
        }),
        result = &mut on_upgrade => result.map_err(|_| ForwardingError::Upgrade),
    }
}

fn checked_upgrade_protocol(
    intent: Option<&UpgradeIntent>,
    policy: &UpgradePolicy,
) -> Result<UpgradeProtocol, HttpUpgradeError> {
    match (intent, policy) {
        (Some(UpgradeIntent::WebSocket), UpgradePolicy::WebSocket) => {
            UpgradeProtocol::new("websocket").map_err(|_| HttpUpgradeError::Invalid)
        }
        (Some(UpgradeIntent::Other(intent)), UpgradePolicy::Opaque(policy)) if intent == policy => {
            Ok(intent.clone())
        }
        _ => Err(HttpUpgradeError::Invalid),
    }
}

fn validate_upgrade_preflight(
    version: HttpVersion,
    now_millis: u64,
    absolute_deadline_millis: u64,
    intent: Option<&UpgradeIntent>,
    policy: &UpgradePolicy,
) -> Result<UpgradeProtocol, HttpUpgradeError> {
    if version != HttpVersion::Http11 || now_millis >= absolute_deadline_millis {
        return Err(HttpUpgradeError::Invalid);
    }
    checked_upgrade_protocol(intent, policy)
}

fn validate_preflight_upgrade(
    exchange: &crate::StandaloneExchange,
    clock: &dyn crate::Clock,
) -> Result<UpgradeProtocol, HttpUpgradeError> {
    validate_upgrade_preflight(
        exchange.facts().version(),
        clock.monotonic_millis(),
        exchange.absolute_deadline_millis(),
        exchange.facts().upgrade(),
        exchange.plan().upgrade(),
    )
}

async fn retain_validated_upgrade(
    validation: Result<UpgradeProtocol, HttpUpgradeError>,
    resources: crate::ForwardingResources,
    clock: Arc<dyn crate::Clock>,
) -> Result<(UpgradeProtocol, crate::ForwardingResources), HttpUpgradeError> {
    match validation {
        Ok(protocol) => Ok((protocol, resources)),
        Err(error) => {
            cleanup_unexecuted_resources(resources, clock, UnexecutedUpgradeOutcome::Failed).await;
            Err(error)
        }
    }
}

async fn discard_unpublished_response(response: ForwardingResponse) {
    let (_, state) = response.into_state();
    if let ForwardingResponseState::Upgrade(upgrade) = state {
        cleanup_unpublished_upgrade(*upgrade, ForwardingTerminalOutcome::Cancelled).await;
    }
}

async fn cleanup_unpublished_upgrade(
    upgrade: PrivateUpstreamUpgrade,
    outcome: ForwardingTerminalOutcome,
) {
    let PrivateUpstreamUpgrade {
        on_upgrade,
        driver,
        admission: _,
        retention: _,
        cancellation,
        terminal,
        body_errors: _,
        observation,
        handshake: _,
        downstream_extension_headers: _,
        request_extension_headers: _,
        response_extension_headers: _,
        downstream_abort,
        clock,
        absolute_deadline: _,
    } = upgrade;
    drop(on_upgrade);
    cleanup_unpublished_driver(
        driver,
        cancellation,
        terminal,
        downstream_abort,
        clock,
        outcome,
    )
    .await;
    complete_unpublished_observation(observation.as_ref(), outcome);
}

fn complete_unpublished_observation(
    observation: Option<&SharedForwardingObservation>,
    outcome: ForwardingTerminalOutcome,
) {
    let Some(observation) = observation else {
        return;
    };
    let (source, delivery) = match outcome {
        ForwardingTerminalOutcome::Completed => (
            crate::ForwardingSourceOutcome::Complete,
            crate::ForwardingDeliveryOutcome::Delivered,
        ),
        ForwardingTerminalOutcome::Cancelled => (
            crate::ForwardingSourceOutcome::PolicyCancelled,
            crate::ForwardingDeliveryOutcome::DownstreamCancelled,
        ),
        ForwardingTerminalOutcome::Failed => (
            crate::ForwardingSourceOutcome::TransportFailure,
            crate::ForwardingDeliveryOutcome::DeliveryFailed,
        ),
    };
    observation.response_source_complete(source);
    observation.delivery_complete(delivery);
}

async fn cleanup_unpublished_driver(
    driver: ForwardingResponseDriver,
    cancellation: ForwardingCancellation,
    terminal: crate::ForwardingTerminalOwner,
    downstream_abort: Option<Box<dyn crate::ForwardingDownstreamAbort>>,
    clock: Arc<dyn crate::Clock>,
    outcome: ForwardingTerminalOutcome,
) {
    let deadline = clock
        .monotonic_millis()
        .saturating_add(UPGRADE_CLEANUP_MILLIS);
    if let Some(abort) = downstream_abort {
        abort.abort();
    }
    let _ = driver
        .abort_and_join_until(Arc::clone(&clock), deadline)
        .await;
    finish_unpublished_terminal(terminal, clock, deadline, outcome).await;
    drop(cancellation);
}

async fn cleanup_unpublished_resources(
    cancellation: ForwardingCancellation,
    terminal: crate::ForwardingTerminalOwner,
    downstream_abort: Option<Box<dyn crate::ForwardingDownstreamAbort>>,
    clock: Arc<dyn crate::Clock>,
    outcome: ForwardingTerminalOutcome,
) {
    let deadline = clock
        .monotonic_millis()
        .saturating_add(UPGRADE_CLEANUP_MILLIS);
    if let Some(abort) = downstream_abort {
        abort.abort();
    }
    finish_unpublished_terminal(terminal, clock, deadline, outcome).await;
    drop(cancellation);
}

#[derive(Clone, Copy)]
enum UnexecutedUpgradeOutcome {
    Cancelled,
    Failed,
}

async fn cleanup_unexecuted_resources(
    resources: crate::ForwardingResources,
    clock: Arc<dyn crate::Clock>,
    outcome: UnexecutedUpgradeOutcome,
) {
    let parts = resources.into_parts();
    let (terminal_outcome, delivery_outcome) = match outcome {
        UnexecutedUpgradeOutcome::Cancelled => (
            ForwardingTerminalOutcome::Cancelled,
            crate::ForwardingDeliveryOutcome::DownstreamCancelled,
        ),
        UnexecutedUpgradeOutcome::Failed => (
            ForwardingTerminalOutcome::Failed,
            crate::ForwardingDeliveryOutcome::DeliveryFailed,
        ),
    };
    if let Some(observation) = parts.observation.as_ref() {
        observation.note_listener_failure(delivery_outcome);
    }
    parts.cancellation.cancel();
    cleanup_unpublished_resources(
        parts.cancellation,
        parts.terminal,
        parts.downstream_abort,
        clock,
        terminal_outcome,
    )
    .await;
    drop(parts.observation);
    drop(parts.admission);
    drop(parts.retention);
    drop(parts.loop_marker);
    drop(parts.credentials);
    drop(parts.upgrade_handshake);
}

async fn finish_unpublished_terminal(
    mut terminal: crate::ForwardingTerminalOwner,
    clock: Arc<dyn crate::Clock>,
    deadline: u64,
    outcome: ForwardingTerminalOutcome,
) {
    if let Ok(mut finish) = terminal.begin_finish(outcome) {
        let mut timeout = clock.sleep_until(deadline);
        tokio::select! {
            biased;
            result = &mut finish => {
                if result.is_ok() {
                    terminal.complete();
                }
            }
            () = &mut timeout => {
                terminal.complete();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::time::Duration;

    use http::Request;
    use http_access_redaction::RedactionProfile;
    use http_access_types::{
        BodyLimits, HeaderField, HeaderName, HeaderValue, PlanBinding, RedirectPolicy,
        ResponsePolicy,
    };
    use hyper::body::Incoming;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;
    use crate::forwarding_request::RequestBodyErrorState;
    use crate::forwarding_resources::{
        ForwardingAdmission, ForwardingResponseHead, ForwardingRetention,
    };
    use crate::forwarding_response::ForwardingResponseBody;
    use crate::test_body::TestBody;
    use crate::upgrade_runtime::{UpgradeAdmissionPlan, UpgradeRuntimeLimits};
    use crate::{BoxFuture, Clock, ForwardingTerminal, ForwardingTerminalOwner};

    struct DropCount(Arc<AtomicUsize>);

    impl Drop for DropCount {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct RecordingTerminal {
        finishes: Arc<AtomicUsize>,
        abandons: Arc<AtomicUsize>,
    }

    struct RecordingDownstreamAbort(Arc<AtomicUsize>);

    impl crate::ForwardingDownstreamAbort for RecordingDownstreamAbort {
        fn abort(self: Box<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl ForwardingTerminal for RecordingTerminal {
        fn finish(
            &mut self,
            _outcome: ForwardingTerminalOutcome,
        ) -> BoxFuture<'static, Result<(), RuntimeError>> {
            self.finishes.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(Ok(())))
        }

        fn abandon(&mut self) {
            self.abandons.fetch_add(1, Ordering::SeqCst);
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

        fn set(&self, now: u64) {
            self.now.store(now, Ordering::SeqCst);
            self.changed.send_replace(now);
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
                while *changed.borrow_and_update() < deadline_millis {
                    if changed.changed().await.is_err() {
                        return;
                    }
                }
            })
        }
    }

    fn field(name: &str, value: &str) -> HeaderField {
        HeaderField::new(
            HeaderName::new(name).unwrap(),
            HeaderValue::new(value.as_bytes().to_vec()).unwrap(),
        )
    }

    fn failed_on_upgrade() -> hyper::upgrade::OnUpgrade {
        let mut response = Response::new(TestBody::empty());
        hyper::upgrade::on(&mut response)
    }

    fn limits() -> UpgradeRuntimeLimits {
        UpgradeRuntimeLimits::new(2, 64 * 1024 * 1024, 4_096, Duration::from_secs(60))
    }

    fn admission_plan(profile: Option<RedactionProfile>) -> UpgradeAdmissionPlan {
        UpgradeAdmissionPlan::from_checked_parts(
            PlanBinding::from_bytes([7; 32]),
            UpgradePolicy::WebSocket,
            profile,
            Duration::from_secs(30),
        )
        .unwrap()
    }

    fn websocket_head(extra: Option<HeaderField>) -> ForwardingResponseHead {
        let mut headers = vec![field("connection", "upgrade")];
        if let Some(extra) = extra {
            headers.push(extra);
        }
        headers.push(field("upgrade", "websocket"));
        ForwardingResponseHead::switching_protocols(
            HttpVersion::Http11,
            101,
            headers,
            &UpgradeProtocol::new("websocket").unwrap(),
        )
        .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn upgrade_response(
        handshake: crate::upgrade_runtime::UpgradeHandshake,
        on_upgrade: hyper::upgrade::OnUpgrade,
        driver: ForwardingResponseDriver,
        admission_drops: Arc<AtomicUsize>,
        retention_drops: Arc<AtomicUsize>,
        terminal_finishes: Arc<AtomicUsize>,
        terminal_abandons: Arc<AtomicUsize>,
        cancellation: ForwardingCancellation,
        downstream_abort: Option<Box<dyn crate::ForwardingDownstreamAbort>>,
        clock: Arc<dyn Clock>,
        deadline: u64,
        head: ForwardingResponseHead,
    ) -> ForwardingResponse {
        let response_extension_headers = head
            .headers()
            .iter()
            .filter(|field| field.name().as_str() == "sec-websocket-extensions")
            .cloned()
            .collect();
        ForwardingResponse::from_state(
            head,
            ForwardingResponseState::Upgrade(Box::new(PrivateUpstreamUpgrade {
                on_upgrade,
                driver,
                admission: ForwardingAdmission::for_test(DropCount(admission_drops)),
                retention: ForwardingRetention::for_test(DropCount(retention_drops)),
                cancellation,
                terminal: ForwardingTerminalOwner::new(RecordingTerminal {
                    finishes: terminal_finishes,
                    abandons: terminal_abandons,
                }),
                body_errors: RequestBodyErrorState::default(),
                observation: None,
                handshake,
                downstream_extension_headers: Vec::new(),
                request_extension_headers: Vec::new(),
                response_extension_headers,
                downstream_abort,
                clock,
                absolute_deadline: deadline,
            })),
        )
    }

    async fn successful_upstream_upgrade(
        driver_probe: DropCount,
    ) -> (
        hyper::upgrade::OnUpgrade,
        ForwardingResponseDriver,
        DuplexStream,
    ) {
        let (client, mut server) = tokio::io::duplex(4_096);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        let driver = ForwardingResponseDriver::spawn(async move {
            let _probe = driver_probe;
            connection.with_upgrades().await
        });
        let request = Request::builder()
            .method("GET")
            .uri("http://example.test/socket")
            .header("host", "example.test")
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .body(TestBody::empty())
            .unwrap();
        let response = sender.send_request(request);
        tokio::pin!(response);
        let mut request_head = vec![0_u8; 1_024];
        let read = server.read(&mut request_head).await.unwrap();
        assert!(
            request_head[..read]
                .windows(4)
                .any(|bytes| bytes == b"\r\n\r\n")
        );
        server
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        let mut response = response.await.unwrap();
        let on_upgrade = hyper::upgrade::on(&mut response);
        (on_upgrade, driver, server)
    }

    async fn pending_server_on_upgrade() -> (
        hyper::upgrade::OnUpgrade,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let (client, server) = tokio::io::duplex(4_096);
        let (upgrade_tx, upgrade_rx) = tokio::sync::oneshot::channel();
        let upgrade_tx = Arc::new(Mutex::new(Some(upgrade_tx)));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let release_rx = Arc::new(Mutex::new(Some(release_rx)));
        let server_task = tokio::spawn(async move {
            let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
                let on_upgrade = hyper::upgrade::on(&mut request);
                upgrade_tx
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .expect("test server receives one request")
                    .send(on_upgrade)
                    .expect("test retains the pending upgrade");
                let release = release_rx
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .expect("test server releases one response");
                async move {
                    let _ = release.await;
                    Ok::<_, Infallible>(Response::new(TestBody::empty()))
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .with_upgrades()
                .await;
        });
        let client_task = tokio::spawn(async move {
            let Ok((mut sender, connection)) =
                hyper::client::conn::http1::handshake(TokioIo::new(client)).await
            else {
                return;
            };
            let connection = tokio::spawn(connection.with_upgrades());
            let request = Request::builder()
                .method("GET")
                .uri("http://example.test/socket")
                .header("host", "example.test")
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .body(TestBody::empty())
                .unwrap();
            let _ = sender.send_request(request).await;
            let _ = connection.await;
        });
        let on_upgrade = upgrade_rx.await.unwrap();
        (on_upgrade, release_tx, client_task, server_task)
    }

    async fn successful_downstream_upgrade() -> (
        hyper::upgrade::OnUpgrade,
        tokio::sync::oneshot::Sender<Response<DownstreamResponseBody>>,
        tokio::task::JoinHandle<TokioIo<hyper::upgrade::Upgraded>>,
        tokio::task::JoinHandle<()>,
    ) {
        let (client, server) = tokio::io::duplex(4_096);
        let (upgrade_tx, upgrade_rx) = tokio::sync::oneshot::channel();
        let upgrade_tx = Arc::new(Mutex::new(Some(upgrade_tx)));
        let (response_tx, response_rx) = tokio::sync::oneshot::channel();
        let response_rx = Arc::new(Mutex::new(Some(response_rx)));
        let server_task = tokio::spawn(async move {
            let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
                let on_upgrade = hyper::upgrade::on(&mut request);
                upgrade_tx
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .expect("test server receives one request")
                    .send(on_upgrade)
                    .expect("test retains the downstream upgrade");
                let response = response_rx
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .expect("test server publishes one response");
                async move { Ok::<_, Infallible>(response.await.unwrap()) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .with_upgrades()
                .await;
        });
        let client_task = tokio::spawn(async move {
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(client))
                    .await
                    .unwrap();
            let connection = tokio::spawn(connection.with_upgrades());
            let request = Request::builder()
                .method("GET")
                .uri("http://example.test/socket")
                .header("host", "example.test")
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .body(TestBody::empty())
                .unwrap();
            let mut response = sender.send_request(request).await.unwrap();
            let upgraded = hyper::upgrade::on(&mut response).await.unwrap();
            connection.await.unwrap().unwrap();
            TokioIo::new(upgraded)
        });
        let on_upgrade = upgrade_rx.await.unwrap();
        (on_upgrade, response_tx, client_task, server_task)
    }

    async fn raw_downstream_upgrade() -> (
        hyper::upgrade::OnUpgrade,
        tokio::sync::oneshot::Sender<Response<DownstreamResponseBody>>,
        tokio::task::JoinHandle<Vec<u8>>,
        tokio::task::JoinHandle<()>,
    ) {
        let (mut client, server) = tokio::io::duplex(4_096);
        let (upgrade_tx, upgrade_rx) = tokio::sync::oneshot::channel();
        let upgrade_tx = Arc::new(Mutex::new(Some(upgrade_tx)));
        let (response_tx, response_rx) = tokio::sync::oneshot::channel();
        let response_rx = Arc::new(Mutex::new(Some(response_rx)));
        let server_task = tokio::spawn(async move {
            let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
                let on_upgrade = hyper::upgrade::on(&mut request);
                upgrade_tx
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .expect("test server receives one request")
                    .send(on_upgrade)
                    .expect("test retains the downstream upgrade");
                let response = response_rx
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .expect("test server publishes one response");
                async move { Ok::<_, Infallible>(response.await.unwrap()) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .with_upgrades()
                .await;
        });
        let client_task = tokio::spawn(async move {
            client
                .write_all(
                    b"GET /socket HTTP/1.1\r\nHost: example.test\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
                )
                .await
                .unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            response
        });
        let on_upgrade = upgrade_rx.await.unwrap();
        (on_upgrade, response_tx, client_task, server_task)
    }

    async fn wait_for_counts(runtime: &UpgradeRuntime, predicate: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !predicate() {
                runtime.counts();
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("upgrade ownership counts did not settle");
    }

    #[tokio::test]
    async fn ordinary_non_switching_response_preserves_sidecar_owner() {
        let clock: Arc<dyn Clock> = Arc::new(ControlledClock::new());
        let body = TestBody::empty();
        let policy = ResponsePolicy::new(
            BodyLimits::new(16, 16, 1, 1, 16, 0, 0).unwrap(),
            1_000,
            RedirectPolicy::ReturnToCaller,
        )
        .unwrap();
        let preparation =
            ForwardingResponseBody::prepare(&body, policy, Arc::clone(&clock), 10_000).unwrap();
        let response_body = ForwardingResponseBody::spawn(
            body,
            ForwardingResponseDriver::spawn(async { Ok(()) }),
            preparation,
            None,
            ForwardingAdmission::for_test(()),
            ForwardingRetention::for_test(()),
            ForwardingCancellation::new(),
            ForwardingTerminalOwner::new(RecordingTerminal {
                finishes: Arc::new(AtomicUsize::new(0)),
                abandons: Arc::new(AtomicUsize::new(0)),
            }),
            None,
            None,
        );
        let response = ForwardingResponse::from_state(
            ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, Vec::new()).unwrap(),
            ForwardingResponseState::Ordinary(response_body),
        );
        let sidecar_drops = Arc::new(AtomicUsize::new(0));
        let dispatch = prepare_dispatch(UpgradePreparation {
            response,
            sidecar: Box::new(DropCount(Arc::clone(&sidecar_drops))),
            downstream_upgrade: PendingDownstreamUpgrade::new(failed_on_upgrade()),
            protocol: UpgradeProtocol::new("websocket").unwrap(),
            wire_redaction: None,
            message_processing_limits: None,
            upgrade_capture: None,
            validation_ticket: PendingIngressValidationTicket::new(None),
            response_processing: None,
            setup_gate: None,
        })
        .await
        .unwrap();

        assert!(matches!(dispatch, HttpUpgradeDispatch::Ordinary { .. }));
        assert_eq!(sidecar_drops.load(Ordering::SeqCst), 0);
        drop(dispatch);
        assert_eq!(sidecar_drops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn h2_and_intent_policy_mismatch_fail_before_admission() {
        let runtime = UpgradeRuntime::try_new(limits()).unwrap();
        assert_eq!(
            validate_upgrade_preflight(
                HttpVersion::Http2,
                0,
                10,
                Some(&UpgradeIntent::WebSocket),
                &UpgradePolicy::WebSocket,
            ),
            Err(HttpUpgradeError::Invalid)
        );
        assert_eq!(
            validate_upgrade_preflight(
                HttpVersion::Http11,
                0,
                10,
                Some(&UpgradeIntent::WebSocket),
                &UpgradePolicy::Deny,
            ),
            Err(HttpUpgradeError::Invalid)
        );
        let counts = runtime.counts();
        assert_eq!(counts.reserved_slots, 0);
        assert_eq!(counts.tracked_tasks, 0);
        runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn handshake_task_failure_is_reported_as_internal_failure() {
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        drop(result_tx);
        assert!(matches!(
            await_dispatch_result(result_rx).await,
            Err(HttpUpgradeError::Internal)
        ));
    }

    #[tokio::test]
    async fn panic_after_upgrade_extraction_aborts_transport_and_reports_internal_failure() {
        let runtime = UpgradeRuntime::try_new(limits()).unwrap();
        let cancellation = ForwardingCancellation::new();
        let driver_drops = Arc::new(AtomicUsize::new(0));
        let admission_drops = Arc::new(AtomicUsize::new(0));
        let retention_drops = Arc::new(AtomicUsize::new(0));
        let terminal_finishes = Arc::new(AtomicUsize::new(0));
        let terminal_abandons = Arc::new(AtomicUsize::new(0));
        let downstream_aborts = Arc::new(AtomicUsize::new(0));
        let sidecar_drops = Arc::new(AtomicUsize::new(0));
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(None), cancellation.clone(), {
                let cancellation = cancellation.clone();
                let driver_drops = Arc::clone(&driver_drops);
                let admission_drops = Arc::clone(&admission_drops);
                let retention_drops = Arc::clone(&retention_drops);
                let terminal_finishes = Arc::clone(&terminal_finishes);
                let terminal_abandons = Arc::clone(&terminal_abandons);
                let downstream_aborts = Arc::clone(&downstream_aborts);
                let sidecar_drops = Arc::clone(&sidecar_drops);
                move |handshake| async move {
                    let driver_probe = DropCount(driver_drops);
                    let driver = ForwardingResponseDriver::spawn(async move {
                        let _probe = driver_probe;
                        std::future::pending::<Result<(), hyper::Error>>().await
                    });
                    let response = upgrade_response(
                        handshake,
                        failed_on_upgrade(),
                        driver,
                        admission_drops,
                        retention_drops,
                        terminal_finishes,
                        terminal_abandons,
                        cancellation,
                        Some(Box::new(RecordingDownstreamAbort(downstream_aborts))),
                        Arc::new(ControlledClock::new()),
                        10_000,
                        websocket_head(None),
                    );
                    let result = prepare_dispatch_with_hook(
                        UpgradePreparation {
                            response,
                            sidecar: Box::new(DropCount(sidecar_drops)),
                            downstream_upgrade: PendingDownstreamUpgrade::new(failed_on_upgrade()),
                            protocol: UpgradeProtocol::new("websocket").unwrap(),
                            wire_redaction: None,
                            message_processing_limits: None,
                            upgrade_capture: None,
                            validation_ticket: PendingIngressValidationTicket::new(None),
                            response_processing: None,
                            setup_gate: None,
                        },
                        || panic!("injected panic after private upgrade extraction"),
                    )
                    .await;
                    let _ = result_tx.send(result);
                }
            })
            .unwrap();

        assert!(matches!(
            await_dispatch_result(result_rx).await,
            Err(HttpUpgradeError::Internal)
        ));
        wait_for_counts(&runtime, || {
            let counts = runtime.counts();
            counts.uncommitted == 0 && counts.committed == 0 && counts.tracked_tasks == 0
        })
        .await;
        assert!(cancellation.is_cancelled());
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
        assert_eq!(admission_drops.load(Ordering::SeqCst), 1);
        assert_eq!(retention_drops.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_finishes.load(Ordering::SeqCst), 0);
        assert_eq!(terminal_abandons.load(Ordering::SeqCst), 1);
        assert_eq!(downstream_aborts.load(Ordering::SeqCst), 1);
        assert_eq!(sidecar_drops.load(Ordering::SeqCst), 1);
        runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn request_wait_drop_cancels_and_releases_precommit_handshake() {
        let runtime = UpgradeRuntime::try_new(limits()).unwrap();
        let cancellation = ForwardingCancellation::new();
        let guard = RequestWaitGuard::new(cancellation.clone());
        let driver_drops = Arc::new(AtomicUsize::new(0));
        let admission_drops = Arc::new(AtomicUsize::new(0));
        let retention_drops = Arc::new(AtomicUsize::new(0));
        let terminal_finishes = Arc::new(AtomicUsize::new(0));
        let terminal_abandons = Arc::new(AtomicUsize::new(0));
        let (released_tx, released_rx) = tokio::sync::oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(None), ForwardingCancellation::new(), {
                let driver_drops = Arc::clone(&driver_drops);
                let admission_drops = Arc::clone(&admission_drops);
                let retention_drops = Arc::clone(&retention_drops);
                let terminal_finishes = Arc::clone(&terminal_finishes);
                let terminal_abandons = Arc::clone(&terminal_abandons);
                move |handshake| async move {
                    cancellation.cancelled().await;
                    let driver_probe = DropCount(driver_drops);
                    let driver = ForwardingResponseDriver::spawn(async move {
                        let _probe = driver_probe;
                        std::future::pending::<Result<(), hyper::Error>>().await
                    });
                    let response = upgrade_response(
                        handshake,
                        failed_on_upgrade(),
                        driver,
                        admission_drops,
                        retention_drops,
                        terminal_finishes,
                        terminal_abandons,
                        ForwardingCancellation::new(),
                        None,
                        Arc::new(ControlledClock::new()),
                        10_000,
                        websocket_head(None),
                    );
                    discard_unpublished_response(response).await;
                    let _ = released_tx.send(());
                }
            })
            .unwrap();
        wait_for_counts(&runtime, || runtime.counts().uncommitted == 1).await;

        drop(guard);
        tokio::time::timeout(Duration::from_secs(2), released_rx)
            .await
            .unwrap()
            .unwrap();
        wait_for_counts(&runtime, || {
            let counts = runtime.counts();
            counts.reserved_slots == 0 && counts.tracked_tasks == 0
        })
        .await;
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
        assert_eq!(admission_drops.load(Ordering::SeqCst), 1);
        assert_eq!(retention_drops.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_finishes.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_abandons.load(Ordering::SeqCst), 0);
        runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn precommit_upstream_upgrade_wait_obeys_absolute_deadline() {
        let (on_upgrade, release_tx, client_task, server_task) = pending_server_on_upgrade().await;
        let clock = Arc::new(ControlledClock::new());
        let cancellation = ForwardingCancellation::new();
        let mut wait = Box::pin(await_upstream_upgrade(
            on_upgrade,
            &cancellation,
            clock.clone(),
            50,
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut wait)
                .await
                .is_err(),
            "pending upstream upgrade completed before its absolute deadline"
        );

        clock.set(50);
        assert!(matches!(wait.await, Err(ForwardingError::Timeout { .. })));
        let _ = release_tx.send(());
        client_task.abort();
        server_task.abort();
        let _ = client_task.await;
        let _ = server_task.await;
    }

    #[test]
    fn precommit_stop_distinguishes_cancellation_from_deadline_expiry() {
        assert_eq!(
            precommit_stop(true, true, 50),
            Some((
                crate::HttpTerminalCause::Cancelled,
                ForwardingTerminalOutcome::Cancelled,
                ForwardingError::Cancelled,
            ))
        );
        assert_eq!(
            precommit_stop(false, true, 50),
            Some((
                crate::HttpTerminalCause::RequestTimeout,
                ForwardingTerminalOutcome::Failed,
                ForwardingError::Timeout {
                    cause: crate::HttpTerminalCause::RequestTimeout,
                    deadline_millis: Some(50),
                },
            ))
        );
        assert_eq!(precommit_stop(false, false, 50), None);
    }

    #[tokio::test]
    async fn invalid_switching_headers_join_driver_and_release_every_owner() {
        let runtime = UpgradeRuntime::try_new(limits()).unwrap();
        let driver_drops = Arc::new(AtomicUsize::new(0));
        let admission_drops = Arc::new(AtomicUsize::new(0));
        let retention_drops = Arc::new(AtomicUsize::new(0));
        let terminal_finishes = Arc::new(AtomicUsize::new(0));
        let terminal_abandons = Arc::new(AtomicUsize::new(0));
        let sidecar_drops = Arc::new(AtomicUsize::new(0));
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        runtime
            .try_spawn_handshake(
                admission_plan(None),
                ForwardingCancellation::new(),
                {
                    let clock: Arc<dyn Clock> = Arc::new(ControlledClock::new());
                    let driver_drops = Arc::clone(&driver_drops);
                    let admission_drops = Arc::clone(&admission_drops);
                    let retention_drops = Arc::clone(&retention_drops);
                    let terminal_finishes = Arc::clone(&terminal_finishes);
                    let terminal_abandons = Arc::clone(&terminal_abandons);
                    let sidecar_drops = Arc::clone(&sidecar_drops);
                    move |handshake| async move {
                        let driver_probe = DropCount(driver_drops);
                        let driver = ForwardingResponseDriver::spawn(async move {
                            let _probe = driver_probe;
                            std::future::pending::<Result<(), hyper::Error>>().await
                        });
                        let response = upgrade_response(
                            handshake,
                            failed_on_upgrade(),
                            driver,
                            admission_drops,
                            retention_drops,
                            terminal_finishes,
                            terminal_abandons,
                            ForwardingCancellation::new(),
                            None,
                            clock,
                            10_000,
                            websocket_head(None),
                        );
                        let (head, state) = response.into_state();
                        let ForwardingResponseState::Upgrade(mut upstream) = state else {
                            unreachable!("test response is an upgrade")
                        };
                        let safe_extension = field(
                            "sec-websocket-extensions",
                            "permessage-deflate; client_no_context_takeover; server_no_context_takeover",
                        );
                        upstream.downstream_extension_headers = vec![safe_extension.clone()];
                        upstream.request_extension_headers = vec![safe_extension.clone()];
                        upstream.response_extension_headers = vec![safe_extension];
                        let response = ForwardingResponse::from_state(
                            head,
                            ForwardingResponseState::Upgrade(upstream),
                        );
                        let result = prepare_dispatch(UpgradePreparation {
                            response,
                            sidecar: Box::new(DropCount(sidecar_drops)),
                            downstream_upgrade: PendingDownstreamUpgrade::new(failed_on_upgrade()),
                            protocol: UpgradeProtocol::new("websocket").unwrap(),
                            wire_redaction: None,
                            message_processing_limits: Some(
                                crate::UpgradeMessageLimits::new(
                                    128, 256, 8, 128, 256, false,
                                )
                                .unwrap(),
                            ),
                            upgrade_capture: None,
                            validation_ticket: PendingIngressValidationTicket::new(None),
                            response_processing: None,
                            setup_gate: None,
                        })
                        .await;
                        let _ = result_tx.send(result);
                    }
                },
            )
            .unwrap();

        assert!(matches!(
            result_rx.await.unwrap(),
            Err(HttpUpgradeError::Invalid)
        ));
        wait_for_counts(&runtime, || runtime.counts().tracked_tasks == 0).await;
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
        assert_eq!(admission_drops.load(Ordering::SeqCst), 1);
        assert_eq!(retention_drops.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_finishes.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_abandons.load(Ordering::SeqCst), 0);
        assert_eq!(sidecar_drops.load(Ordering::SeqCst), 1);
        runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn failed_upstream_upgrade_aborts_and_releases_every_owner_before_commit() {
        let runtime = UpgradeRuntime::try_new(limits()).unwrap();
        let driver_drops = Arc::new(AtomicUsize::new(0));
        let admission_drops = Arc::new(AtomicUsize::new(0));
        let retention_drops = Arc::new(AtomicUsize::new(0));
        let terminal_finishes = Arc::new(AtomicUsize::new(0));
        let terminal_abandons = Arc::new(AtomicUsize::new(0));
        let downstream_aborts = Arc::new(AtomicUsize::new(0));
        let sidecar_drops = Arc::new(AtomicUsize::new(0));
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(None), ForwardingCancellation::new(), {
                let driver_drops = Arc::clone(&driver_drops);
                let admission_drops = Arc::clone(&admission_drops);
                let retention_drops = Arc::clone(&retention_drops);
                let terminal_finishes = Arc::clone(&terminal_finishes);
                let terminal_abandons = Arc::clone(&terminal_abandons);
                let downstream_aborts = Arc::clone(&downstream_aborts);
                let sidecar_drops = Arc::clone(&sidecar_drops);
                move |handshake| async move {
                    let driver_probe = DropCount(driver_drops);
                    let driver = ForwardingResponseDriver::spawn(async move {
                        let _probe = driver_probe;
                        std::future::pending::<Result<(), hyper::Error>>().await
                    });
                    let response = upgrade_response(
                        handshake,
                        failed_on_upgrade(),
                        driver,
                        admission_drops,
                        retention_drops,
                        terminal_finishes,
                        terminal_abandons,
                        ForwardingCancellation::new(),
                        Some(Box::new(RecordingDownstreamAbort(downstream_aborts))),
                        Arc::new(ControlledClock::new()),
                        10_000,
                        websocket_head(None),
                    );
                    let result = prepare_dispatch(UpgradePreparation {
                        response,
                        sidecar: Box::new(DropCount(sidecar_drops)),
                        downstream_upgrade: PendingDownstreamUpgrade::new(failed_on_upgrade()),
                        protocol: UpgradeProtocol::new("websocket").unwrap(),
                        wire_redaction: None,
                        message_processing_limits: None,
                        upgrade_capture: None,
                        validation_ticket: PendingIngressValidationTicket::new(None),
                        response_processing: None,
                        setup_gate: None,
                    })
                    .await;
                    let _ = result_tx.send(result);
                }
            })
            .unwrap();

        assert!(matches!(
            result_rx.await.unwrap(),
            Err(HttpUpgradeError::Forwarding(ForwardingError::Upgrade))
        ));
        wait_for_counts(&runtime, || {
            let counts = runtime.counts();
            counts.uncommitted == 0 && counts.committed == 0 && counts.tracked_tasks == 0
        })
        .await;
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
        assert_eq!(admission_drops.load(Ordering::SeqCst), 1);
        assert_eq!(retention_drops.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_finishes.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_abandons.load(Ordering::SeqCst), 0);
        assert_eq!(downstream_aborts.load(Ordering::SeqCst), 1);
        assert_eq!(sidecar_drops.load(Ordering::SeqCst), 1);
        runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn finite_shutdown_cancels_pending_http_upgrade_without_abandonment() {
        let runtime = UpgradeRuntime::try_new(limits()).unwrap();
        let cancellation = ForwardingCancellation::new();
        let (upstream_on_upgrade, server_release, client_task, server_task) =
            pending_server_on_upgrade().await;
        let driver_drops = Arc::new(AtomicUsize::new(0));
        let admission_drops = Arc::new(AtomicUsize::new(0));
        let retention_drops = Arc::new(AtomicUsize::new(0));
        let terminal_finishes = Arc::new(AtomicUsize::new(0));
        let terminal_abandons = Arc::new(AtomicUsize::new(0));
        let downstream_aborts = Arc::new(AtomicUsize::new(0));
        let sidecar_drops = Arc::new(AtomicUsize::new(0));
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(None), cancellation.clone(), {
                let driver_drops = Arc::clone(&driver_drops);
                let admission_drops = Arc::clone(&admission_drops);
                let retention_drops = Arc::clone(&retention_drops);
                let terminal_finishes = Arc::clone(&terminal_finishes);
                let terminal_abandons = Arc::clone(&terminal_abandons);
                let downstream_aborts = Arc::clone(&downstream_aborts);
                let sidecar_drops = Arc::clone(&sidecar_drops);
                move |handshake| async move {
                    let driver_probe = DropCount(driver_drops);
                    let driver = ForwardingResponseDriver::spawn(async move {
                        let _probe = driver_probe;
                        std::future::pending::<Result<(), hyper::Error>>().await
                    });
                    let response = upgrade_response(
                        handshake,
                        upstream_on_upgrade,
                        driver,
                        admission_drops,
                        retention_drops,
                        terminal_finishes,
                        terminal_abandons,
                        cancellation,
                        Some(Box::new(RecordingDownstreamAbort(downstream_aborts))),
                        Arc::new(ControlledClock::new()),
                        10_000,
                        websocket_head(None),
                    );
                    let result = prepare_dispatch(UpgradePreparation {
                        response,
                        sidecar: Box::new(DropCount(sidecar_drops)),
                        downstream_upgrade: PendingDownstreamUpgrade::new(failed_on_upgrade()),
                        protocol: UpgradeProtocol::new("websocket").unwrap(),
                        wire_redaction: None,
                        message_processing_limits: None,
                        upgrade_capture: None,
                        validation_ticket: PendingIngressValidationTicket::new(None),
                        response_processing: None,
                        setup_gate: None,
                    })
                    .await;
                    let _ = result_tx.send(result);
                }
            })
            .unwrap();
        wait_for_counts(&runtime, || runtime.counts().uncommitted == 1).await;

        tokio::time::timeout(
            Duration::from_secs(2),
            runtime.shutdown_and_wait(Some(
                (tokio::time::Instant::now() + Duration::from_secs(1)).into_std(),
            )),
        )
        .await
        .expect("cooperative HTTP upgrade shutdown exceeded its deadline");
        assert!(matches!(
            result_rx.await.unwrap(),
            Err(HttpUpgradeError::Forwarding(ForwardingError::Cancelled))
        ));
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
        assert_eq!(admission_drops.load(Ordering::SeqCst), 1);
        assert_eq!(retention_drops.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_finishes.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_abandons.load(Ordering::SeqCst), 0);
        assert_eq!(downstream_aborts.load(Ordering::SeqCst), 1);
        assert_eq!(sidecar_drops.load(Ordering::SeqCst), 1);
        let counts = runtime.counts();
        assert_eq!(counts.reserved_slots, 0);
        assert_eq!(counts.reserved_bytes, 0);
        assert_eq!(counts.tracked_tasks, 0);

        let _ = server_release.send(());
        client_task.abort();
        server_task.abort();
        let _ = client_task.await;
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn shutdown_winning_before_commit_cleans_the_returned_entry_plan_exactly_once() {
        let runtime = UpgradeRuntime::try_new(limits()).unwrap();
        let driver_drops = Arc::new(AtomicUsize::new(0));
        let admission_drops = Arc::new(AtomicUsize::new(0));
        let retention_drops = Arc::new(AtomicUsize::new(0));
        let terminal_finishes = Arc::new(AtomicUsize::new(0));
        let terminal_abandons = Arc::new(AtomicUsize::new(0));
        let downstream_aborts = Arc::new(AtomicUsize::new(0));
        let sidecar_drops = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(None), ForwardingCancellation::new(), {
                let driver_drops = Arc::clone(&driver_drops);
                let admission_drops = Arc::clone(&admission_drops);
                let retention_drops = Arc::clone(&retention_drops);
                let terminal_finishes = Arc::clone(&terminal_finishes);
                let terminal_abandons = Arc::clone(&terminal_abandons);
                let downstream_aborts = Arc::clone(&downstream_aborts);
                let sidecar_drops = Arc::clone(&sidecar_drops);
                move |handshake| async move {
                    let _ = entered_tx.send(());
                    let _ = release_rx.await;
                    let driver_probe = DropCount(driver_drops);
                    let (upstream_on_upgrade, driver, _server) =
                        successful_upstream_upgrade(driver_probe).await;
                    let response = upgrade_response(
                        handshake,
                        upstream_on_upgrade,
                        driver,
                        admission_drops,
                        retention_drops,
                        terminal_finishes,
                        terminal_abandons,
                        ForwardingCancellation::new(),
                        Some(Box::new(RecordingDownstreamAbort(downstream_aborts))),
                        Arc::new(ControlledClock::new()),
                        10_000,
                        websocket_head(None),
                    );
                    let result = prepare_dispatch(UpgradePreparation {
                        response,
                        sidecar: Box::new(DropCount(sidecar_drops)),
                        downstream_upgrade: PendingDownstreamUpgrade::new(failed_on_upgrade()),
                        protocol: UpgradeProtocol::new("websocket").unwrap(),
                        wire_redaction: None,
                        message_processing_limits: None,
                        upgrade_capture: None,
                        validation_ticket: PendingIngressValidationTicket::new(None),
                        response_processing: None,
                        setup_gate: None,
                    })
                    .await;
                    let _ = result_tx.send(result);
                }
            })
            .unwrap();
        entered_rx.await.unwrap();
        runtime.begin_shutdown(None);
        release_tx.send(()).unwrap();

        assert!(matches!(
            result_rx.await.unwrap(),
            Err(HttpUpgradeError::Admission)
        ));
        runtime.shutdown_and_wait(None).await;
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
        assert_eq!(admission_drops.load(Ordering::SeqCst), 1);
        assert_eq!(retention_drops.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_finishes.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_abandons.load(Ordering::SeqCst), 0);
        assert_eq!(downstream_aborts.load(Ordering::SeqCst), 1);
        assert_eq!(sidecar_drops.load(Ordering::SeqCst), 1);
        let counts = runtime.counts();
        assert_eq!(counts.reserved_slots, 0);
        assert_eq!(counts.reserved_bytes, 0);
        assert_eq!(counts.tracked_tasks, 0);
    }

    #[tokio::test]
    async fn committed_downstream_failure_ignores_expired_request_deadline_and_releases_owners() {
        let runtime = UpgradeRuntime::try_new(limits()).unwrap();
        let clock = Arc::new(ControlledClock::new());
        let runtime_clock: Arc<dyn Clock> = clock.clone();
        let driver_drops = Arc::new(AtomicUsize::new(0));
        let admission_drops = Arc::new(AtomicUsize::new(0));
        let retention_drops = Arc::new(AtomicUsize::new(0));
        let terminal_finishes = Arc::new(AtomicUsize::new(0));
        let terminal_abandons = Arc::new(AtomicUsize::new(0));
        let sidecar_drops = Arc::new(AtomicUsize::new(0));
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        let (setup_release_tx, setup_release_rx) = tokio::sync::oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(None), ForwardingCancellation::new(), {
                let driver_drops = Arc::clone(&driver_drops);
                let admission_drops = Arc::clone(&admission_drops);
                let retention_drops = Arc::clone(&retention_drops);
                let terminal_finishes = Arc::clone(&terminal_finishes);
                let terminal_abandons = Arc::clone(&terminal_abandons);
                let sidecar_drops = Arc::clone(&sidecar_drops);
                move |handshake| async move {
                    let driver_probe = DropCount(driver_drops);
                    let (upstream_on_upgrade, driver, _server) =
                        successful_upstream_upgrade(driver_probe).await;
                    let response = upgrade_response(
                        handshake,
                        upstream_on_upgrade,
                        driver,
                        admission_drops,
                        retention_drops,
                        terminal_finishes,
                        terminal_abandons,
                        ForwardingCancellation::new(),
                        None,
                        runtime_clock,
                        10,
                        websocket_head(None),
                    );
                    let result = prepare_dispatch(UpgradePreparation {
                        response,
                        sidecar: Box::new(DropCount(sidecar_drops)),
                        downstream_upgrade: PendingDownstreamUpgrade::new(failed_on_upgrade()),
                        protocol: UpgradeProtocol::new("websocket").unwrap(),
                        wire_redaction: None,
                        message_processing_limits: None,
                        upgrade_capture: None,
                        validation_ticket: PendingIngressValidationTicket::new(None),
                        response_processing: None,
                        setup_gate: Some(setup_release_rx),
                    })
                    .await;
                    let _ = result_tx.send(result);
                }
            })
            .unwrap();
        let dispatch = result_rx.await.unwrap().unwrap();
        let HttpUpgradeDispatch::Switching {
            response,
            committed,
            publication,
            ..
        } = dispatch
        else {
            panic!("expected a committed switching response");
        };
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(sidecar_drops.load(Ordering::SeqCst), 1);
        assert_eq!(retention_drops.load(Ordering::SeqCst), 1);
        assert_eq!(admission_drops.load(Ordering::SeqCst), 1);

        clock.set(10);
        drop(publication);
        setup_release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), committed.wait_closed())
            .await
            .expect("committed upgrade did not close after downstream publication failed")
            .unwrap();
        assert_eq!(driver_drops.load(Ordering::SeqCst), 1);
        assert_eq!(admission_drops.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_finishes.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_abandons.load(Ordering::SeqCst), 0);
        wait_for_counts(&runtime, || {
            let counts = runtime.counts();
            counts.committed == 0 && counts.tracked_tasks == 0
        })
        .await;
        runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn shutdown_before_body_drop_still_publishes_switching_head_before_eof() {
        let runtime = UpgradeRuntime::try_new(limits()).unwrap();
        let (downstream_on_upgrade, response_tx, downstream_task, server_task) =
            raw_downstream_upgrade().await;
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(None), ForwardingCancellation::new(), {
                move |handshake| async move {
                    let (upstream_on_upgrade, driver, _upstream) =
                        successful_upstream_upgrade(DropCount(Arc::new(AtomicUsize::new(0)))).await;
                    let response = upgrade_response(
                        handshake,
                        upstream_on_upgrade,
                        driver,
                        Arc::new(AtomicUsize::new(0)),
                        Arc::new(AtomicUsize::new(0)),
                        Arc::new(AtomicUsize::new(0)),
                        Arc::new(AtomicUsize::new(0)),
                        ForwardingCancellation::new(),
                        None,
                        Arc::new(ControlledClock::new()),
                        10_000,
                        websocket_head(None),
                    );
                    let result = prepare_dispatch(UpgradePreparation {
                        response,
                        sidecar: Box::new(()),
                        downstream_upgrade: PendingDownstreamUpgrade::new(downstream_on_upgrade),
                        protocol: UpgradeProtocol::new("websocket").unwrap(),
                        wire_redaction: None,
                        message_processing_limits: None,
                        upgrade_capture: None,
                        validation_ticket: PendingIngressValidationTicket::new(None),
                        response_processing: None,
                        setup_gate: None,
                    })
                    .await;
                    let _ = result_tx.send(result);
                }
            })
            .unwrap();

        let HttpUpgradeDispatch::Switching {
            mut response,
            committed,
            publication,
            ..
        } = result_rx.await.unwrap().unwrap()
        else {
            panic!("expected a committed switching response");
        };
        response.body_mut().retain_body_owner(Box::new(publication));

        runtime.begin_shutdown(Some(std::time::Instant::now()));
        tokio::time::timeout(Duration::from_secs(2), committed.wait_closed())
            .await
            .expect("shutdown did not close the unpublished upgrade")
            .unwrap();
        runtime.shutdown_and_wait(None).await;

        assert!(response_tx.send(*response).is_ok());
        let wire = tokio::time::timeout(Duration::from_secs(2), downstream_task)
            .await
            .expect("downstream did not observe switching publication")
            .unwrap();
        assert!(
            wire.starts_with(b"HTTP/1.1 101 ") && wire.windows(4).any(|bytes| bytes == b"\r\n\r\n"),
            "switching head was lost before EOF: {}",
            String::from_utf8_lossy(&wire)
        );
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn production_upgrade_relay_is_root_supervised_and_bidirectional() {
        let runtime = UpgradeRuntime::try_new(limits()).unwrap();
        let (downstream_on_upgrade, response_tx, downstream_task, server_task) =
            successful_downstream_upgrade().await;
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        let (upstream_tx, upstream_rx) = tokio::sync::oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(None), ForwardingCancellation::new(), {
                move |handshake| async move {
                    let (upstream_on_upgrade, driver, upstream) =
                        successful_upstream_upgrade(DropCount(Arc::new(AtomicUsize::new(0)))).await;
                    upstream_tx.send(upstream).unwrap();
                    let response = upgrade_response(
                        handshake,
                        upstream_on_upgrade,
                        driver,
                        Arc::new(AtomicUsize::new(0)),
                        Arc::new(AtomicUsize::new(0)),
                        Arc::new(AtomicUsize::new(0)),
                        Arc::new(AtomicUsize::new(0)),
                        ForwardingCancellation::new(),
                        None,
                        Arc::new(ControlledClock::new()),
                        10_000,
                        websocket_head(None),
                    );
                    let result = prepare_dispatch(UpgradePreparation {
                        response,
                        sidecar: Box::new(()),
                        downstream_upgrade: PendingDownstreamUpgrade::new(downstream_on_upgrade),
                        protocol: UpgradeProtocol::new("websocket").unwrap(),
                        wire_redaction: None,
                        message_processing_limits: None,
                        upgrade_capture: None,
                        validation_ticket: PendingIngressValidationTicket::new(None),
                        response_processing: None,
                        setup_gate: None,
                    })
                    .await;
                    let _ = result_tx.send(result);
                }
            })
            .unwrap();

        let HttpUpgradeDispatch::Switching {
            response,
            committed,
            publication,
            ..
        } = result_rx.await.unwrap().unwrap()
        else {
            panic!("expected a committed switching response");
        };
        assert!(response_tx.send(*response).is_ok());
        drop(publication);
        let mut downstream = downstream_task.await.unwrap();
        let mut upstream = upstream_rx.await.unwrap();

        let masked_client_frame = [0x81, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2];
        downstream.write_all(&masked_client_frame).await.unwrap();
        let mut relayed_client_frame = [0; 8];
        upstream
            .read_exact(&mut relayed_client_frame)
            .await
            .unwrap();
        assert_eq!(relayed_client_frame, masked_client_frame);

        let server_frame = [0x81, 0x02, b'o', b'k'];
        upstream.write_all(&server_frame).await.unwrap();
        let mut relayed_server_frame = [0; 4];
        downstream
            .read_exact(&mut relayed_server_frame)
            .await
            .unwrap();
        assert_eq!(relayed_server_frame, server_frame);

        wait_for_counts(&runtime, || runtime.counts().tracked_tasks == 2).await;
        committed.submit_terminal(UpgradeTerminalCause::Shutdown);
        committed.wait_closed().await.unwrap();
        wait_for_counts(&runtime, || runtime.counts().tracked_tasks == 0).await;
        runtime.shutdown_and_wait(None).await;
        server_task.await.unwrap();
    }
}
