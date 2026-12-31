//! Deterministic, offline tests over `tokio::io::duplex` with paused time.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use access_processor_protocol::{
    Binding, CoverageStatus, Finalize, FinalizeAction, FinalizeState, Flow, Hello, HelloAck,
    Invocation, Message, ResultMessage, SensitiveAttachments, SessionLimits, bounds, decode,
    encode,
};
use access_rpc_session::{
    CorrelationId, Frame, FrameKind, Lane, SessionLimits as FrameLimits, UnchargedAdmission,
    read_frame, read_hello_frame, write_frame,
};
use serde_json::Value;
use tokio::io::{DuplexStream, duplex};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::sleep;

use crate::control::CancellationState;
use crate::{
    ActiveOutput, CallerConfig, CallerSession, FinalizeDisposition, HandlerFailure,
    InvocationContext, ObservationOutcome, ProcessorHandler, ReceiverConfig, SdkError,
    SessionAdmission, SessionEnd, SessionRejection, connect, frame_limits, serve,
};

mod admission;
mod caller;
mod negotiation;
mod receiver;
mod scoped;

const MAX: usize = bounds::MAX_METADATA_BYTES;
const MAX_U32: u32 = 64 * 1024;

fn fixture(path: &str) -> Value {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/access-processor-protocol/vectors");
    let text = std::fs::read_to_string(root.join(path)).expect("fixture");
    serde_json::from_str(&text).expect("fixture json")
}

fn decode_value<T: Message>(value: &Value) -> T {
    decode(&serde_json::to_vec(value).expect("serialize"), MAX).expect("valid fixture")
}

fn active_hello() -> Hello {
    let mut hello: Hello = decode_value(
        &fixture("invoke/active-http-request-unit-finalization.json")["context"]["hello"],
    );
    let (profile, headers) = hello
        .binding("usage-policy")
        .and_then(Binding::active)
        .map(|binding| {
            (
                binding.profile_selection.clone(),
                binding.selected_headers.clone(),
            )
        })
        .unwrap();
    let screen = hello
        .bindings
        .iter_mut()
        .find(|binding| binding.id() == "http-screen")
        .unwrap();
    let Binding::ContentProcess(screen) = screen else {
        unreachable!();
    };
    screen.profile_selection = profile;
    screen.selected_headers = headers;
    hello
}

fn observe_hello() -> Hello {
    decode_value(&fixture("invoke/observe-http-request-head.json")["context"]["hello"])
}

fn invocation_json(name: &str) -> Value {
    fixture(&format!("invoke/{name}.json"))["metadata"].clone()
}

fn build(value: &Value) -> Invocation {
    decode_value(value)
}

fn active_invocation(operation_id: &str, budget_ms: u64) -> Invocation {
    let mut value = invocation_json("active-http-request-unit-finalization");
    value["operation_id"] = Value::from(operation_id);
    value["event_id"] = Value::from(format!("ev_{operation_id}"));
    value["remaining_budget_ms"] = Value::from(budget_ms);
    build(&value)
}

fn screen_invocation(operation_id: &str, budget_ms: u64) -> Invocation {
    let mut value = invocation_json("active-http-request-unit");
    value["operation_id"] = Value::from(operation_id);
    value["event_id"] = Value::from(format!("ev_{operation_id}"));
    value["remaining_budget_ms"] = Value::from(budget_ms);
    build(&value)
}

fn attachments_for(invocation: &Invocation) -> Vec<u8> {
    let total: u64 = invocation
        .attachments
        .iter()
        .map(|descriptor| descriptor.length)
        .sum();
    vec![b'a'; usize::try_from(total).expect("length")]
}

#[derive(Clone)]
enum Behavior {
    Continue,
    OutsideScope,
    Hang,
    Sleep(Duration),
    Durable { work: Duration, prepared: bool },
    Fail(&'static str, bool),
    Elevate,
    Gate(Arc<Notify>),
    RejectRetryable,
    RejectPermanent,
}

#[derive(Default)]
struct AdmissionPlan {
    accept: Option<Vec<String>>,
    limits: Option<SessionLimits>,
    reject: bool,
    scope_contracts: Vec<access_processor_protocol::AcceptedScopeContract>,
}

#[derive(Default)]
struct TestHandler {
    behaviors: Mutex<HashMap<String, Behavior>>,
    enforcement_modes: Mutex<Vec<access_processor_protocol::Enforcement>>,
    log: Mutex<Vec<String>>,
    cancelled: Mutex<Vec<String>>,
    durable_entered: Mutex<Vec<(String, bool)>>,
    finalized: Mutex<HashMap<String, FinalizeState>>,
    finalize_log: Mutex<Vec<(String, FinalizeAction)>>,
    retryable_finalizations: Mutex<HashSet<String>>,
    admission: Mutex<AdmissionPlan>,
    finalize_delay: Mutex<Duration>,
}

impl TestHandler {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn behave(&self, operation_id: &str, behavior: Behavior) {
        self.behaviors
            .lock()
            .unwrap()
            .insert(operation_id.to_owned(), behavior);
    }

    fn behavior(&self, operation_id: &str) -> Behavior {
        self.behaviors
            .lock()
            .unwrap()
            .get(operation_id)
            .cloned()
            .unwrap_or(Behavior::Continue)
    }

    fn record(&self, entry: impl Into<String>) {
        self.log.lock().unwrap().push(entry.into());
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    fn cancelled(&self) -> Vec<String> {
        self.cancelled.lock().unwrap().clone()
    }

    fn plan_admission(&self, plan: AdmissionPlan) {
        *self.admission.lock().unwrap() = plan;
    }

    fn set_finalize_delay(&self, delay: Duration) {
        *self.finalize_delay.lock().unwrap() = delay;
    }

    fn retry_finalize_once(&self, operation_id: &str) {
        self.retryable_finalizations
            .lock()
            .unwrap()
            .insert(operation_id.to_owned());
    }

    fn continue_output(invocation: &Invocation, prepared: bool) -> ActiveOutput {
        let mut result = crate::effects(invocation, Flow::Continue);
        if let ResultMessage::Effects {
            prepared: slot,
            coverage,
            ..
        } = &mut result
        {
            if invocation
                .allowed
                .as_ref()
                .is_some_and(|allowed| allowed.finalization().is_required())
            {
                *slot = Some(prepared);
            }
            if invocation.current_revision.is_some() {
                *coverage = Some(access_processor_protocol::Coverage {
                    status: CoverageStatus::Complete,
                    profile: None,
                });
            }
        }
        ActiveOutput::new(result)
    }
}

impl ProcessorHandler for TestHandler {
    fn admit_session(&self, _hello: &Hello) -> Result<SessionAdmission, SessionRejection> {
        let plan = self.admission.lock().unwrap();
        if plan.reject {
            return Err(SessionRejection);
        }
        let mut admission = match &plan.accept {
            Some(accept) => SessionAdmission::accept(accept.clone()),
            None => SessionAdmission::accept_all(),
        };
        if let Some(limits) = plan.limits {
            admission = admission.with_limits(limits);
        }
        admission
            .with_scope_contracts(plan.scope_contracts.clone())
            .map(|admission| admission.with_guard(()))
            .map_err(|_| SessionRejection)
    }

    fn process<'a>(
        &'a self,
        context: InvocationContext,
        invocation: &'a Invocation,
        _attachments: &'a SensitiveAttachments,
    ) -> BoxAccessFuture<'a, Result<ActiveOutput, HandlerFailure>> {
        Box::pin(async move {
            self.enforcement_modes
                .lock()
                .unwrap()
                .push(context.enforcement());
            let operation = invocation.operation_id.clone();
            self.record(format!("{operation}:start"));
            match self.behavior(&operation) {
                Behavior::Continue => Ok(Self::continue_output(invocation, false)),
                Behavior::OutsideScope => {
                    crate::outside_scope(&context, invocation, "known_exclusion")
                        .map(ActiveOutput::new)
                        .map_err(|_| HandlerFailure::new("internal_error", false))
                }
                Behavior::Hang => {
                    context.cancelled().await;
                    self.cancelled.lock().unwrap().push(operation.clone());
                    self.record(format!("{operation}:cancelled"));
                    Err(HandlerFailure::new("internal_error", false))
                }
                Behavior::Sleep(duration) => {
                    sleep(duration).await;
                    self.record(format!("{operation}:done"));
                    Ok(Self::continue_output(invocation, false))
                }
                Behavior::Durable { work, prepared } => {
                    let entered = context.enter_durable_section().is_ok();
                    self.durable_entered
                        .lock()
                        .unwrap()
                        .push((operation.clone(), entered));
                    sleep(work).await;
                    self.record(format!("{operation}:done"));
                    Ok(Self::continue_output(invocation, prepared))
                }
                Behavior::Fail(code, retryable) => Err(HandlerFailure::new(code, retryable)),
                Behavior::Elevate => Ok(ActiveOutput::new(crate::effects(
                    invocation,
                    Flow::AllowTerminal,
                ))),
                Behavior::Gate(gate) => {
                    gate.notified().await;
                    self.record(format!("{operation}:done"));
                    Ok(Self::continue_output(invocation, false))
                }
                Behavior::RejectRetryable | Behavior::RejectPermanent => {
                    Err(HandlerFailure::new("adapter_unsupported", false))
                }
            }
        })
    }

    fn observe<'a>(
        &'a self,
        context: InvocationContext,
        invocation: &'a Invocation,
        _attachments: &'a SensitiveAttachments,
    ) -> BoxAccessFuture<'a, ObservationOutcome> {
        Box::pin(async move {
            let operation = invocation.operation_id.clone();
            self.record(format!("{operation}:start"));
            let outcome = match self.behavior(&operation) {
                Behavior::Gate(gate) => {
                    gate.notified().await;
                    ObservationOutcome::Processed { reason_code: None }
                }
                Behavior::Hang => {
                    context.cancelled().await;
                    self.cancelled.lock().unwrap().push(operation.clone());
                    ObservationOutcome::Processed { reason_code: None }
                }
                Behavior::Sleep(duration) => {
                    sleep(duration).await;
                    ObservationOutcome::Processed { reason_code: None }
                }
                Behavior::RejectRetryable => ObservationOutcome::RejectedRetryable {
                    code: "store_unavailable".to_owned(),
                    retry_after_ms: Some(50),
                },
                Behavior::RejectPermanent => ObservationOutcome::RejectedPermanent {
                    code: "malformed_content".to_owned(),
                },
                _ => ObservationOutcome::Processed {
                    reason_code: Some("accounted".to_owned()),
                },
            };
            self.record(format!("{operation}:done"));
            outcome
        })
    }

    fn on_finalize<'a>(
        &'a self,
        _session_family_id: &'a str,
        finalize: &'a Finalize,
    ) -> BoxAccessFuture<'a, FinalizeDisposition> {
        Box::pin(async move {
            let delay = *self.finalize_delay.lock().unwrap();
            if !delay.is_zero() {
                sleep(delay).await;
            }
            let operation = finalize.operation_id().to_owned();
            self.finalize_log
                .lock()
                .unwrap()
                .push((operation.clone(), finalize.action()));
            if self
                .retryable_finalizations
                .lock()
                .unwrap()
                .remove(&operation)
            {
                return FinalizeDisposition::Retryable;
            }
            let fixed_state = match operation.as_str() {
                "op_not_prepared" => Some(FinalizeState::NotPrepared),
                "op_expired" => Some(FinalizeState::Expired),
                "op_unknown" => Some(FinalizeState::UnknownOperation),
                _ => None,
            };
            if let Some(state) = fixed_state {
                return FinalizeDisposition::Acknowledge(state);
            }
            let mut finalized = self.finalized.lock().unwrap();
            let stored = finalized.get(&operation).copied();
            let state = match (finalize.action(), stored) {
                (FinalizeAction::Commit, None) => {
                    finalized.insert(operation, FinalizeState::Committed);
                    FinalizeState::Committed
                }
                (FinalizeAction::Commit, Some(FinalizeState::Committed)) => {
                    FinalizeState::AlreadyCommitted
                }
                (FinalizeAction::Abort, None) => {
                    finalized.insert(operation, FinalizeState::Aborted);
                    FinalizeState::Aborted
                }
                (FinalizeAction::Abort, Some(FinalizeState::Aborted)) => {
                    FinalizeState::AlreadyAborted
                }
                _ => FinalizeState::Conflict,
            };
            FinalizeDisposition::Acknowledge(state)
        })
    }
}

#[derive(Default)]
struct Signal(Arc<CancellationState>);

impl Signal {
    fn cancel(&self) {
        self.0.cancel();
    }
}

impl AccessCancellation for Signal {
    fn is_cancelled(&self) -> bool {
        self.0.is_cancelled()
    }

    fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
        Box::pin(self.0.wait())
    }
}

struct Harness {
    caller: CallerSession,
    receiver: JoinHandle<Result<SessionEnd, SdkError>>,
    signal: Arc<Signal>,
}

fn receiver_config(hello: &Hello) -> ReceiverConfig {
    ReceiverConfig::new("receiver-a", hello.limits, Duration::from_secs(1)).unwrap()
}

fn spawn_receiver(
    stream: DuplexStream,
    handler: Arc<TestHandler>,
    config: ReceiverConfig,
) -> (JoinHandle<Result<SessionEnd, SdkError>>, Arc<Signal>) {
    let signal = Arc::new(Signal::default());
    let task_signal = Arc::clone(&signal);
    let task = tokio::spawn(async move {
        let handler: Arc<dyn ProcessorHandler> = handler;
        serve(stream, handler, task_signal.as_ref(), config).await
    });
    (task, signal)
}

async fn harness_with(
    hello: Hello,
    handler: Arc<TestHandler>,
    config: ReceiverConfig,
    configure: impl FnOnce(CallerConfig) -> CallerConfig,
) -> Result<Harness, (SdkError, JoinHandle<Result<SessionEnd, SdkError>>)> {
    let (caller_end, receiver_end) = duplex(1 << 20);
    let (receiver, signal) = spawn_receiver(receiver_end, handler, config);
    let caller_config = configure(CallerConfig::new(hello).expect("hello"));
    match connect(caller_end, caller_config).await {
        Ok(caller) => Ok(Harness {
            caller,
            receiver,
            signal,
        }),
        Err(error) => Err((error, receiver)),
    }
}

async fn harness(hello: Hello, handler: Arc<TestHandler>) -> Harness {
    let config = receiver_config(&hello);
    harness_with(hello, handler, config, |config| config)
        .await
        .map_err(|(error, _)| error)
        .expect("session")
}

/// A scripted raw peer speaking framing v2 directly.
struct RawPeer {
    stream: DuplexStream,
    lane: Lane,
    limits: FrameLimits,
}

impl RawPeer {
    /// Accepts a caller hello and answers with `ack`.
    async fn accept(stream: DuplexStream, ack: impl FnOnce(&Hello) -> HelloAck) -> (Self, Hello) {
        let mut stream = stream;
        let generous = FrameLimits::new(MAX_U32, 1 << 24, (1 << 24) + MAX_U32, MAX_U32).unwrap();
        let frame = read_hello_frame(&mut stream, generous, &mut UnchargedAdmission)
            .await
            .unwrap()
            .expect("hello");
        let lane = frame.header().lane();
        let hello: Hello = frame
            .expose_metadata(|metadata| decode(metadata, MAX))
            .unwrap();
        let ack = ack(&hello);
        let limits = frame_limits(&ack.limits).unwrap();
        let mut peer = Self {
            stream,
            lane,
            limits,
        };
        let metadata = encode(&ack, MAX).unwrap();
        peer.write(FrameKind::HelloAck, None, metadata, Vec::new())
            .await;
        (peer, hello)
    }

    /// Connects to a receiver with a raw hello on `lane`.
    async fn connect(stream: DuplexStream, hello: &Hello, lane: Lane) -> (Self, Option<Frame>) {
        let limits = frame_limits(&hello.limits).unwrap();
        let mut peer = Self {
            stream,
            lane,
            limits,
        };
        let metadata = encode(hello, MAX).unwrap();
        peer.write(FrameKind::Hello, None, metadata, Vec::new())
            .await;
        let reply = peer.read().await;
        (peer, reply)
    }

    async fn read(&mut self) -> Option<Frame> {
        read_frame(
            &mut self.stream,
            self.lane,
            self.limits,
            &mut UnchargedAdmission,
        )
        .await
        .ok()
        .flatten()
    }

    async fn write(
        &mut self,
        kind: FrameKind,
        correlation: Option<CorrelationId>,
        metadata: Vec<u8>,
        attachments: Vec<u8>,
    ) {
        let frame = Frame::new(
            kind,
            self.lane,
            correlation,
            metadata,
            attachments,
            self.limits,
        )
        .expect("frame");
        write_frame(&mut self.stream, &frame, self.limits)
            .await
            .expect("write");
    }
}

fn decode_metadata<T: Message>(frame: &Frame) -> T {
    frame
        .expose_metadata(|metadata| decode(metadata, MAX))
        .expect("metadata")
}

fn accept_all(hello: &Hello) -> HelloAck {
    HelloAck::accept_all(hello, "raw-receiver")
}
