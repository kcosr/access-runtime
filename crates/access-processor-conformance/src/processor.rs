//! The scripted processor: a [`ProcessorHandler`] driven by a [`Scenario`].

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use access_processor_protocol::{
    AttachmentKind, CallerIdentity, Completeness, Coverage, CoverageStatus, Finalize,
    FinalizeAction, FinalizeState, Flow, Hello, Invocation, OutputValue, Replacement,
    ReplacementTarget, Representation, ResultMessage, SensitiveAttachments, Synthetic,
    SyntheticHttpResponse, SyntheticMessage, SyntheticServerMessages,
};
use access_processor_sdk::{
    ActiveOutput, FamilyRegistry, FinalizeDisposition, HandlerFailure, InvocationContext,
    ObservationOutcome, ProcessorHandler, ReceiverConfig, SdkError, SessionAdmission,
    SessionRejection, effects,
};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout};

use crate::diagnostics::{Diagnostics, Record};
use crate::faults::{ArmedMutation, FaultController};
use crate::scenario::{
    Action, ClassPolicy, Content, EffectOptions, FinalizeMode, MatchFacts, OutputSpec, Scenario,
    ScenarioError, decode_hex,
};

/// Failure code answered by the `overload` action.
pub const OVERLOAD_CODE: &str = "receiver_overloaded";
/// Coverage profile identifier the exerciser reports.
pub const COVERAGE_PROFILE: &str = "exerciser";

/// Counters exposed for embedded assertions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProcessorCounters {
    /// Provisional records converted to explicit expiry tombstones by
    /// receiver-owned expiry, with or without finalize traffic.
    pub provisional_expired: u64,
    /// Sessions admitted.
    pub sessions_admitted: u64,
    /// Sessions refused by the class policy, pairing, or scenario.
    pub sessions_rejected: u64,
    /// Active invocations started.
    pub invocations: u64,
    /// Observations started.
    pub observations: u64,
    /// Handlers that observed cancellation while waiting.
    pub cancelled: u64,
    /// Finalization attempts answered.
    pub finalizations: u64,
}

#[derive(Default)]
struct Counters {
    provisional_expired: AtomicU64,
    sessions_admitted: AtomicU64,
    sessions_rejected: AtomicU64,
    invocations: AtomicU64,
    observations: AtomicU64,
    cancelled: AtomicU64,
    finalizations: AtomicU64,
}

impl Counters {
    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::AcqRel);
    }

    fn snapshot(&self) -> ProcessorCounters {
        let load = |counter: &AtomicU64| counter.load(Ordering::Acquire);
        ProcessorCounters {
            provisional_expired: load(&self.provisional_expired),
            sessions_admitted: load(&self.sessions_admitted),
            sessions_rejected: load(&self.sessions_rejected),
            invocations: load(&self.invocations),
            observations: load(&self.observations),
            cancelled: load(&self.cancelled),
            finalizations: load(&self.finalizations),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct PreparedRecord {
    prepared: bool,
    at: Instant,
    /// Receiver-owned expiry fired: the provisional state is released and
    /// only this explicit expiry tombstone remains.
    expired: bool,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct OperationKey {
    family_id: String,
    operation_id: String,
}

impl OperationKey {
    fn new(family_id: &str, operation_id: &str) -> Self {
        Self {
            family_id: family_id.to_owned(),
            operation_id: operation_id.to_owned(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct FinalizedRecord {
    action: FinalizeAction,
    at: Instant,
}

#[derive(Clone, Copy, Debug, Default)]
struct OperationRecord {
    prepared: Option<PreparedRecord>,
    finalized: Option<FinalizedRecord>,
    in_flight: u64,
}

/// Bounded wait for an in-flight handler before a defensive
/// commit-before-prepare is answered.
const COMMIT_BEFORE_PREPARE_WAIT: Duration = Duration::from_secs(10);
/// Operation-keyed maps are swept and capped so provisional state never
/// outlives receiver-owned expiry or grows without bound.
const MAX_TRACKED_OPERATIONS: usize = 4096;
/// How long an expiry tombstone outlives the expiry it records, as a
/// multiple of `expiry_ms`: a late finalize inside the window learns
/// `expired`, a later one learns `unknown_operation`.
const EXPIRY_TOMBSTONE_RETENTION: u32 = 4;
/// Hard ceiling for records when a scenario does not configure a shorter
/// receiver-owned expiry.
const OPERATION_RECORD_RETENTION: Duration = Duration::from_mins(5);
/// Bounds of the proactive expiry sweep interval.
const MIN_SWEEP_INTERVAL: Duration = Duration::from_millis(10);
const MAX_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// A deterministic processor driven by a scenario.
pub struct ScriptedProcessor {
    scenario: Scenario,
    faults: FaultController,
    diagnostics: Arc<Diagnostics>,
    classes: ClassPolicy,
    families: Arc<FamilyRegistry>,
    pairing: Mutex<HashMap<String, CallerIdentity>>,
    /// Family-scoped operation state is kept under one lock so prepare,
    /// finalize, abort-before-prepare, expiry, and capacity admission are
    /// atomic with respect to one another.
    operations: Mutex<HashMap<OperationKey, OperationRecord>>,
    settled: Notify,
    markers: AtomicU64,
    counters: Counters,
}

impl std::fmt::Debug for ScriptedProcessor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScriptedProcessor")
            .field("classes", &self.classes)
            .field("rules", &self.scenario.rules.len())
            .finish_non_exhaustive()
    }
}

impl ScriptedProcessor {
    /// Creates a processor for `scenario`.
    ///
    /// # Errors
    ///
    /// Returns the scenario's first validation failure.
    pub fn new(
        scenario: Scenario,
        classes: ClassPolicy,
        diagnostics: Arc<Diagnostics>,
    ) -> Result<Arc<Self>, ScenarioError> {
        scenario.validate()?;
        let faults = FaultController::new(scenario.wire_faults.clone());
        Ok(Arc::new(Self {
            scenario,
            faults,
            diagnostics,
            classes,
            families: Arc::new(FamilyRegistry::new()),
            pairing: Mutex::new(HashMap::new()),
            operations: Mutex::new(HashMap::new()),
            settled: Notify::new(),
            markers: AtomicU64::new(0),
            counters: Counters::default(),
        }))
    }

    /// Returns the scenario.
    #[must_use]
    pub const fn scenario(&self) -> &Scenario {
        &self.scenario
    }

    /// Returns the fault controller shared by every stream of this
    /// processor.
    #[must_use]
    pub const fn faults(&self) -> &FaultController {
        &self.faults
    }

    /// Returns the family registry shared by every session.
    #[must_use]
    pub fn families(&self) -> Arc<FamilyRegistry> {
        Arc::clone(&self.families)
    }

    /// Returns the diagnostics sink.
    #[must_use]
    pub fn diagnostics(&self) -> Arc<Diagnostics> {
        Arc::clone(&self.diagnostics)
    }

    /// Returns a counter snapshot.
    #[must_use]
    pub fn counters(&self) -> ProcessorCounters {
        self.counters.snapshot()
    }

    /// Builds the receiver configuration for one physical session.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::InvalidConfig`] when the scenario ceilings are
    /// not representable as frame limits.
    pub fn receiver_config(&self) -> Result<ReceiverConfig, SdkError> {
        Ok(ReceiverConfig::new(
            self.scenario.receiver_instance_id.clone(),
            self.scenario.limits,
            Duration::from_millis(self.scenario.shutdown_grace_ms),
        )?
        .with_audit_enforcement_support(true)
        .with_family_registry(Arc::clone(&self.families)))
    }

    fn marker(&self) -> String {
        format!("fault_{}", self.markers.fetch_add(1, Ordering::AcqRel))
    }

    fn select(
        &self,
        invocation: &Invocation,
        attachments: &SensitiveAttachments,
    ) -> Option<Action> {
        let select = |content: Option<&[u8]>| {
            let facts = MatchFacts {
                operation_id: &invocation.operation_id,
                event_id: &invocation.event_id,
                rule_id: &invocation.rule_id,
                binding_id: &invocation.binding_id,
                event: invocation.event,
                operation: invocation.operation,
                revision_number: invocation
                    .current_revision
                    .as_ref()
                    .map(|revision| revision.number),
                content,
            };
            self.scenario.select(&facts).map(|rule| rule.action.clone())
        };
        let Some(descriptor) = invocation.payload.content() else {
            return select(None);
        };
        if descriptor.completeness != Completeness::Complete {
            return select(None);
        }
        match descriptor.attachment.as_deref() {
            Some(id) => attachments
                .expose(id, |content| select(Some(content)))
                .flatten(),
            None => select(Some(&[])),
        }
    }

    fn base_effects(invocation: &Invocation, flow: Flow, options: &EffectOptions) -> ResultMessage {
        let mut result = effects(invocation, flow);
        if let ResultMessage::Effects {
            prepared,
            coverage,
            reason_code,
            ..
        } = &mut result
        {
            let allowed = invocation.allowed.as_ref();
            if allowed.is_some_and(|allowed| allowed.finalization().is_required()) {
                *prepared = Some(options.prepared.unwrap_or(false));
            }
            let coverage_allowed = allowed.is_some_and(|allowed| {
                allowed.coverage != access_processor_protocol::CoverageRequirement::Forbidden
            });
            if coverage_allowed && invocation.current_revision.is_some() {
                *coverage = Some(Coverage {
                    status: options.coverage.unwrap_or(CoverageStatus::Complete),
                    profile: Some(COVERAGE_PROFILE.to_owned()),
                });
            }
            reason_code.clone_from(&options.reason_code);
        }
        result
    }

    fn begin_operation(&self, key: &OperationKey) -> bool {
        let Ok(mut operations) = self.operations.lock() else {
            return false;
        };
        let _ = self.sweep_operations(&mut operations);
        if !operations.contains_key(key) && operations.len() >= MAX_TRACKED_OPERATIONS {
            self.emit("finalize", "operation_records_capped");
            return false;
        }
        let record = operations.entry(key.clone()).or_default();
        record.in_flight = record.in_flight.saturating_add(1);
        true
    }

    fn end_operation(&self, key: &OperationKey) {
        if let Ok(mut operations) = self.operations.lock()
            && let Some(record) = operations.get_mut(key)
        {
            record.in_flight = record.in_flight.saturating_sub(1);
            if record.in_flight == 0 && record.prepared.is_none() && record.finalized.is_none() {
                operations.remove(key);
            }
        }
        self.settled.notify_waiters();
        // Every handler settlement is also a sweep point.
        self.sweep_expired();
    }

    fn operation_in_flight(&self, key: &OperationKey) -> bool {
        self.operations.lock().is_ok_and(|operations| {
            operations
                .get(key)
                .is_some_and(|record| record.in_flight > 0)
        })
    }

    /// Records the handler's `prepared` declaration.
    ///
    /// An abort that arrived while the handler was still inside its durable
    /// section left a durable abort tombstone; that tombstone
    /// subsumes the later prepare, so no provisional record is created for
    /// it and a later commit reports `conflict`.
    fn record_prepared(&self, result: &ResultMessage, key: &OperationKey) {
        let ResultMessage::Effects {
            prepared: Some(prepared),
            ..
        } = result
        else {
            return;
        };
        if let Ok(mut operations) = self.operations.lock() {
            let _ = self.sweep_operations(&mut operations);
            let Some(record) = operations.get_mut(key) else {
                self.emit("finalize", "operation_record_missing");
                return;
            };
            if record.finalized.is_some() {
                self.emit("finalize", "prepare_subsumed_by_tombstone");
            } else {
                record.prepared = Some(PreparedRecord {
                    prepared: *prepared,
                    at: Instant::now(),
                    expired: false,
                });
            }
        }
    }

    /// Converts every prepared record past receiver-owned expiry into an
    /// explicit expiry tombstone and drops tombstones past their retention,
    /// so no provisional record survives expiry regardless of finalize
    /// traffic while a late finalize still learns `expired` rather than
    /// `unknown_operation` inside the retention window.
    ///
    /// Returns the number of records converted by this call.
    fn sweep_operations(&self, records: &mut HashMap<OperationKey, OperationRecord>) -> u64 {
        let expiry = self.scenario.finalize.expiry_ms.map(Duration::from_millis);
        let retention = expiry
            .map_or(OPERATION_RECORD_RETENTION, |duration| {
                duration.saturating_mul(EXPIRY_TOMBSTONE_RETENTION)
            })
            .min(OPERATION_RECORD_RETENTION);
        let now = Instant::now();
        let mut converted = 0;
        records.retain(|_, record| {
            if let (Some(expiry), Some(prepared)) = (expiry, record.prepared.as_mut()) {
                let age = now.saturating_duration_since(prepared.at);
                if prepared.prepared && !prepared.expired && age >= expiry {
                    prepared.expired = true;
                    converted += 1;
                }
            }
            if record.in_flight > 0 {
                return true;
            }
            let prepared_retained = record
                .prepared
                .is_some_and(|prepared| now.saturating_duration_since(prepared.at) < retention);
            let finalized_retained = record
                .finalized
                .is_some_and(|finalized| now.saturating_duration_since(finalized.at) < retention);
            prepared_retained || finalized_retained
        });
        for _ in 0..converted {
            Counters::bump(&self.counters.provisional_expired);
            self.emit("finalize", "provisional_expired");
        }
        converted
    }

    /// Runs the receiver-owned expiry sweep now, independent of any finalize
    /// traffic, and returns the number of provisional records it released.
    pub fn sweep_expired(&self) -> u64 {
        self.operations
            .lock()
            .map_or(0, |mut records| self.sweep_operations(&mut records))
    }

    /// Returns the number of live provisional records: prepared operations
    /// whose expiry has not fired and that have not been finalized.
    #[must_use]
    pub fn provisional_records(&self) -> usize {
        self.operations.lock().map_or(0, |records| {
            records
                .values()
                .filter(|record| {
                    record
                        .prepared
                        .is_some_and(|prepared| prepared.prepared && !prepared.expired)
                })
                .count()
        })
    }

    /// Interval of the proactive expiry sweep: half the configured expiry,
    /// bounded to a sane range; `None` when the scenario has no expiry.
    #[must_use]
    pub fn sweep_interval(&self) -> Option<Duration> {
        self.scenario.finalize.expiry_ms.map(|expiry| {
            Duration::from_millis(expiry / 2).clamp(MIN_SWEEP_INTERVAL, MAX_SWEEP_INTERVAL)
        })
    }

    /// Sweeps expired provisional records on a bounded timer until
    /// `shutdown` fires, so an idle receiver still releases prepared state
    /// at expiry (32 criterion 5). Resolves immediately without an expiry.
    pub async fn sweep_until_shutdown(&self, shutdown: &dyn AccessCancellation) {
        let Some(interval) = self.sweep_interval() else {
            return;
        };
        let cancelled = shutdown.cancelled();
        tokio::pin!(cancelled);
        loop {
            tokio::select! {
                biased;
                () = &mut cancelled => return,
                () = sleep(interval) => {
                    self.sweep_expired();
                }
            }
        }
    }

    fn add_replacement(
        invocation: &Invocation,
        result: &mut ResultMessage,
        attachments: &mut Vec<(String, AttachmentKind, Vec<u8>)>,
        content: &Content,
    ) -> Result<(), HandlerFailure> {
        let bytes = content
            .bytes()
            .map_err(|_| HandlerFailure::new("internal_error", false))?;
        let representation = invocation
            .allowed
            .as_ref()
            .and_then(|allowed| allowed.replacement)
            .map_or(Representation::CanonicalIdentity, |grant| {
                grant.representation
            });
        if let ResultMessage::Effects { replacement, .. } = result {
            *replacement = Some(Replacement {
                target: ReplacementTarget::Content,
                attachment: "replacement".to_owned(),
                representation,
            });
        }
        attachments.push(("replacement".to_owned(), AttachmentKind::Content, bytes));
        Ok(())
    }

    fn add_outputs(
        result: &mut ResultMessage,
        attachments: &mut Vec<(String, AttachmentKind, Vec<u8>)>,
        specs: &[OutputSpec],
    ) -> Result<(), HandlerFailure> {
        let mut values = Vec::with_capacity(specs.len());
        for spec in specs {
            let bytes = spec
                .value
                .bytes()
                .map_err(|_| HandlerFailure::new("internal_error", false))?;
            let attachment = format!("out_{}", spec.slot);
            values.push(OutputValue {
                slot: spec.slot.clone(),
                attachment: attachment.clone(),
            });
            attachments.push((attachment, AttachmentKind::SensitiveOutput, bytes));
        }
        if let ResultMessage::Effects { outputs, .. } = result {
            *outputs = Some(values);
        }
        Ok(())
    }

    fn assemble(
        result: ResultMessage,
        attachments: Vec<(String, AttachmentKind, Vec<u8>)>,
    ) -> ActiveOutput {
        let mut output = ActiveOutput::new(result);
        for (id, kind, bytes) in attachments {
            output = output.with_attachment(id, kind, bytes);
        }
        output
    }

    fn placeholder(invocation: &Invocation, marker: &str) -> ActiveOutput {
        let options = EffectOptions {
            reason_code: Some(marker.to_owned()),
            ..EffectOptions::default()
        };
        ActiveOutput::new(Self::base_effects(invocation, Flow::Continue, &options))
    }

    async fn pace(context: &InvocationContext, options: &EffectOptions) {
        if options.delay_ms > 0 {
            sleep(Duration::from_millis(options.delay_ms)).await;
        }
        if let Some(durable_ms) = options.durable_ms {
            let _ = context.enter_durable_section();
            if durable_ms > 0 {
                sleep(Duration::from_millis(durable_ms)).await;
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn run_active(
        &self,
        context: InvocationContext,
        invocation: &Invocation,
        action: Action,
    ) -> Result<ActiveOutput, HandlerFailure> {
        let output = match action {
            Action::Continue(options) => {
                Self::pace(&context, &options).await;
                self.emit("invocation", "continue");
                Ok(ActiveOutput::new(Self::base_effects(
                    invocation,
                    Flow::Continue,
                    &options,
                )))
            }
            Action::Replace { content, options } => {
                Self::pace(&context, &options).await;
                self.emit("invocation", "replace");
                let mut result = Self::base_effects(invocation, Flow::Continue, &options);
                let mut attachments = Vec::new();
                Self::add_replacement(invocation, &mut result, &mut attachments, &content)?;
                Ok(Self::assemble(result, attachments))
            }
            Action::Outputs { outputs, options } => {
                Self::pace(&context, &options).await;
                self.emit("invocation", "outputs");
                let mut result = Self::base_effects(invocation, Flow::Continue, &options);
                let mut attachments = Vec::new();
                Self::add_outputs(&mut result, &mut attachments, &outputs)?;
                Ok(Self::assemble(result, attachments))
            }
            Action::ReplaceAndOutputs {
                content,
                outputs,
                options,
            } => {
                Self::pace(&context, &options).await;
                self.emit("invocation", "replace_and_outputs");
                let mut result = Self::base_effects(invocation, Flow::Continue, &options);
                let mut attachments = Vec::new();
                Self::add_replacement(invocation, &mut result, &mut attachments, &content)?;
                Self::add_outputs(&mut result, &mut attachments, &outputs)?;
                Ok(Self::assemble(result, attachments))
            }
            Action::Deny(options) => {
                Self::pace(&context, &options).await;
                self.emit("invocation", "deny");
                Ok(ActiveOutput::new(Self::base_effects(
                    invocation,
                    Flow::Deny,
                    &options,
                )))
            }
            Action::AllowTerminal(options) => {
                Self::pace(&context, &options).await;
                self.emit("invocation", "allow_terminal");
                Ok(ActiveOutput::new(Self::base_effects(
                    invocation,
                    Flow::AllowTerminal,
                    &options,
                )))
            }
            Action::SynthesizeHttpResponse {
                status,
                headers,
                body,
                connection,
                options,
            } => {
                Self::pace(&context, &options).await;
                self.emit("invocation", "synthesize_http_response");
                let body_bytes = body
                    .as_ref()
                    .map(Content::bytes)
                    .transpose()
                    .map_err(|_| HandlerFailure::new("internal_error", false))?;
                let mut result = Self::base_effects(invocation, Flow::Synthesize, &options);
                if let ResultMessage::Effects { synthetic, .. } = &mut result {
                    *synthetic = Some(Synthetic::HttpResponse(SyntheticHttpResponse {
                        status,
                        headers,
                        body: body_bytes.as_ref().map(|_| "synthetic_body".to_owned()),
                        connection,
                    }));
                }
                let mut output = ActiveOutput::new(result);
                if let Some(bytes) = body_bytes {
                    output =
                        output.with_attachment("synthetic_body", AttachmentKind::Synthetic, bytes);
                }
                Ok(output)
            }
            Action::SynthesizeServerMessages {
                profile,
                messages,
                after,
                options,
            } => {
                Self::pace(&context, &options).await;
                self.emit("invocation", "synthesize_server_messages");
                let mut result = Self::base_effects(invocation, Flow::Synthesize, &options);
                let mut descriptors = Vec::with_capacity(messages.len());
                let mut regions = Vec::with_capacity(messages.len());
                for (index, message) in messages.iter().enumerate() {
                    let attachment = format!("m{index}");
                    descriptors.push(SyntheticMessage {
                        attachment: attachment.clone(),
                        message_type: message.message_type,
                    });
                    regions.push((
                        attachment,
                        message
                            .content
                            .bytes()
                            .map_err(|_| HandlerFailure::new("internal_error", false))?,
                    ));
                }
                if let ResultMessage::Effects { synthetic, .. } = &mut result {
                    *synthetic = Some(Synthetic::StreamServerMessages(SyntheticServerMessages {
                        profile,
                        messages: descriptors,
                        after,
                    }));
                }
                let mut output = ActiveOutput::new(result);
                for (attachment, bytes) in regions {
                    output = output.with_attachment(attachment, AttachmentKind::Synthetic, bytes);
                }
                Ok(output)
            }
            Action::Fail {
                code,
                retryable,
                delay_ms,
            } => {
                if delay_ms > 0 {
                    sleep(Duration::from_millis(delay_ms)).await;
                }
                self.emit("invocation", "failure");
                Err(HandlerFailure::new(&code, retryable))
            }
            Action::Overload => {
                self.emit("invocation", "overload");
                Err(HandlerFailure::new(OVERLOAD_CODE, true))
            }
            Action::NeverRespond => {
                self.emit("invocation", "never_respond");
                context.cancelled().await;
                Counters::bump(&self.counters.cancelled);
                self.emit("invocation", "cancelled");
                Err(HandlerFailure::new("internal_error", false))
            }
            Action::LateResult { hold_ms } => {
                self.emit("invocation", "late_result");
                let marker = self.marker();
                self.faults.arm(
                    marker.clone(),
                    ArmedMutation::Hold(Duration::from_millis(hold_ms)),
                );
                Ok(Self::placeholder(invocation, &marker))
            }
            Action::Disconnect => {
                self.emit("invocation", "disconnect");
                let marker = self.marker();
                self.faults.arm(marker.clone(), ArmedMutation::Sever);
                Ok(Self::placeholder(invocation, &marker))
            }
            Action::MalformedFrame => {
                self.emit("invocation", "malformed_frame");
                let marker = self.marker();
                self.faults
                    .arm(marker.clone(), ArmedMutation::CorruptHeader);
                Ok(Self::placeholder(invocation, &marker))
            }
            Action::MalformedResult => {
                self.emit("invocation", "malformed_result");
                let marker = self.marker();
                self.faults
                    .arm(marker.clone(), ArmedMutation::MalformedMetadata);
                Ok(Self::placeholder(invocation, &marker))
            }
            Action::StaleRevision => {
                self.emit("invocation", "stale_revision");
                let marker = self.marker();
                self.faults
                    .arm(marker.clone(), ArmedMutation::StaleRevision);
                Ok(Self::placeholder(invocation, &marker))
            }
            Action::Elevate => {
                self.emit("invocation", "elevate");
                let marker = self.marker();
                self.faults.arm(marker.clone(), ArmedMutation::ElevateFlow);
                Ok(Self::placeholder(invocation, &marker))
            }
            Action::LiteralResult {
                metadata,
                attachments_hex,
            } => {
                self.emit("invocation", "literal_result");
                let marker = self.marker();
                let attachments = attachments_hex
                    .as_deref()
                    .map(decode_hex)
                    .transpose()
                    .map_err(|_| HandlerFailure::new("internal_error", false))?
                    .unwrap_or_default();
                self.faults.arm(
                    marker.clone(),
                    ArmedMutation::Replace {
                        metadata: metadata.bytes(),
                        attachments,
                    },
                );
                Ok(Self::placeholder(invocation, &marker))
            }
            Action::Processed { .. }
            | Action::RejectedRetryable { .. }
            | Action::RejectedPermanent { .. } => {
                self.emit("invocation", "observation_action_on_active");
                Err(HandlerFailure::new("adapter_unsupported", false))
            }
        }?;
        Ok(output)
    }

    /// Arms a one-shot wire mutation and returns the marker the placeholder
    /// acknowledgement must carry.
    fn arm_observation(&self, mutation: ArmedMutation) -> ObservationOutcome {
        let marker = self.marker();
        self.faults.arm(marker.clone(), mutation);
        ObservationOutcome::Processed {
            reason_code: Some(marker),
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn run_observation(
        &self,
        context: InvocationContext,
        action: Action,
    ) -> ObservationOutcome {
        match action {
            Action::Processed {
                reason_code,
                delay_ms,
            } => {
                if delay_ms > 0 {
                    sleep(Duration::from_millis(delay_ms)).await;
                }
                self.emit("observation", "processed");
                ObservationOutcome::Processed { reason_code }
            }
            Action::RejectedRetryable {
                code,
                retry_after_ms,
                delay_ms,
            } => {
                if delay_ms > 0 {
                    sleep(Duration::from_millis(delay_ms)).await;
                }
                self.emit("observation", "rejected_retryable");
                ObservationOutcome::RejectedRetryable {
                    code,
                    retry_after_ms,
                }
            }
            Action::RejectedPermanent { code, delay_ms } => {
                if delay_ms > 0 {
                    sleep(Duration::from_millis(delay_ms)).await;
                }
                self.emit("observation", "rejected_permanent");
                ObservationOutcome::RejectedPermanent { code }
            }
            Action::NeverRespond => {
                self.emit("observation", "never_respond");
                context.cancelled().await;
                Counters::bump(&self.counters.cancelled);
                ObservationOutcome::RejectedPermanent {
                    code: "internal_error".to_owned(),
                }
            }
            Action::Continue(options) => {
                if options.delay_ms > 0 {
                    sleep(Duration::from_millis(options.delay_ms)).await;
                }
                self.emit("observation", "processed");
                ObservationOutcome::Processed {
                    reason_code: options.reason_code,
                }
            }
            Action::LiteralResult {
                metadata,
                attachments_hex,
            } => {
                self.emit("observation", "literal_result");
                let attachments = attachments_hex
                    .as_deref()
                    .map(decode_hex)
                    .transpose()
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                self.arm_observation(ArmedMutation::Replace {
                    metadata: metadata.bytes(),
                    attachments,
                })
            }
            Action::Disconnect => {
                self.emit("observation", "disconnect");
                self.arm_observation(ArmedMutation::Sever)
            }
            Action::MalformedFrame => {
                self.emit("observation", "malformed_frame");
                self.arm_observation(ArmedMutation::CorruptHeader)
            }
            Action::MalformedResult => {
                self.emit("observation", "malformed_result");
                self.arm_observation(ArmedMutation::MalformedMetadata)
            }
            Action::Overload => {
                self.emit("observation", "overload");
                ObservationOutcome::RejectedRetryable {
                    code: OVERLOAD_CODE.to_owned(),
                    retry_after_ms: Some(1),
                }
            }
            Action::Fail {
                code,
                retryable,
                delay_ms,
            } => {
                if delay_ms > 0 {
                    sleep(Duration::from_millis(delay_ms)).await;
                }
                self.emit("observation", "failure");
                if retryable {
                    ObservationOutcome::RejectedRetryable {
                        code,
                        retry_after_ms: None,
                    }
                } else {
                    ObservationOutcome::RejectedPermanent { code }
                }
            }
            Action::Replace { .. }
            | Action::Outputs { .. }
            | Action::ReplaceAndOutputs { .. }
            | Action::Deny(_)
            | Action::AllowTerminal(_)
            | Action::SynthesizeHttpResponse { .. }
            | Action::SynthesizeServerMessages { .. }
            | Action::LateResult { .. }
            | Action::StaleRevision
            | Action::Elevate => {
                self.emit("observation", "active_action_on_observation");
                ObservationOutcome::RejectedPermanent {
                    code: "adapter_unsupported".to_owned(),
                }
            }
        }
    }

    fn finalize_state(&self, session_family_id: &str, finalize: &Finalize) -> FinalizeState {
        let operation = finalize.operation_id();
        if let Some(forced) = self
            .scenario
            .finalize
            .overrides
            .iter()
            .find(|forced| forced.operation_id == operation)
        {
            return forced.state;
        }
        let key = OperationKey::new(session_family_id, operation);
        let Ok(mut operations) = self.operations.lock() else {
            return FinalizeState::Conflict;
        };
        let _ = self.sweep_operations(&mut operations);
        if let Some(stored) = operations.get(&key).and_then(|record| record.finalized) {
            return match (finalize.action(), stored.action) {
                (FinalizeAction::Commit, FinalizeAction::Commit) => FinalizeState::AlreadyCommitted,
                (FinalizeAction::Abort, FinalizeAction::Abort) => FinalizeState::AlreadyAborted,
                _ => FinalizeState::Conflict,
            };
        }
        if self.scenario.finalize.mode == FinalizeMode::Strict {
            let record = operations.get(&key).copied();
            match (record.and_then(|record| record.prepared), finalize.action()) {
                // Abort before prepare: a durable abort tombstone prevents
                // and subsumes a later prepare.
                (None, FinalizeAction::Abort)
                    if record.is_some_and(|record| record.in_flight > 0) =>
                {
                    self.emit("finalize", "abort_tombstone_before_prepare");
                }
                (None, _) => return FinalizeState::UnknownOperation,
                (Some(record), _) if !record.prepared => return FinalizeState::NotPrepared,
                (Some(record), _) if record.expired => {
                    if let Some(operation) = operations.get_mut(&key) {
                        operation.prepared = None;
                        if operation.in_flight == 0 && operation.finalized.is_none() {
                            operations.remove(&key);
                        }
                    }
                    return FinalizeState::Expired;
                }
                (Some(_), _) => {}
            }
        }
        if !operations.contains_key(&key) && operations.len() >= MAX_TRACKED_OPERATIONS {
            self.emit("finalize", "operation_records_capped");
            return FinalizeState::Conflict;
        }
        let record = operations.entry(key).or_default();
        record.prepared = None;
        record.finalized = Some(FinalizedRecord {
            action: finalize.action(),
            at: Instant::now(),
        });
        match finalize.action() {
            FinalizeAction::Commit => FinalizeState::Committed,
            FinalizeAction::Abort => FinalizeState::Aborted,
        }
    }

    /// Withholds a defensive commit-before-prepare until the in-flight
    /// handler resolves (bounded), reporting the receiver-bug health signal.
    async fn settle_commit_before_prepare(&self, session_family_id: &str, finalize: &Finalize) {
        if self.scenario.finalize.mode != FinalizeMode::Strict
            || finalize.action() != FinalizeAction::Commit
        {
            return;
        }
        let key = OperationKey::new(session_family_id, finalize.operation_id());
        let recorded = || {
            self.operations.lock().is_ok_and(|records| {
                records
                    .get(&key)
                    .is_some_and(|record| record.prepared.is_some() || record.finalized.is_some())
            })
        };
        if !self.operation_in_flight(&key) || recorded() {
            return;
        }
        self.emit("finalize", "commit_before_prepare_receiver_bug");
        let wait = async {
            loop {
                let settled = self.settled.notified();
                if !self.operation_in_flight(&key) || recorded() {
                    return;
                }
                settled.await;
            }
        };
        let _ = timeout(COMMIT_BEFORE_PREPARE_WAIT, wait).await;
    }

    fn emit(&self, category: &'static str, detail: &'static str) {
        self.diagnostics.emit(Record::new(category, detail));
    }
}

impl ProcessorHandler for ScriptedProcessor {
    fn admit_session(&self, hello: &Hello) -> Result<SessionAdmission, SessionRejection> {
        let class = hello.session.class;
        if !self.classes.admits(class) {
            Counters::bump(&self.counters.sessions_rejected);
            self.emit("session", "class_rejected");
            return Err(SessionRejection);
        }
        if self.scenario.admission.reject {
            Counters::bump(&self.counters.sessions_rejected);
            self.emit("session", "scenario_rejected");
            return Err(SessionRejection);
        }
        if let Ok(mut pairing) = self.pairing.lock() {
            match pairing.get(&hello.session.family_id) {
                Some(existing) if existing != &hello.caller => {
                    Counters::bump(&self.counters.sessions_rejected);
                    self.emit("session", "pairing_rejected");
                    return Err(SessionRejection);
                }
                Some(_) => {}
                None if pairing.len() >= MAX_TRACKED_OPERATIONS => {
                    Counters::bump(&self.counters.sessions_rejected);
                    self.emit("session", "families_capped");
                    return Err(SessionRejection);
                }
                None => {
                    pairing.insert(hello.session.family_id.clone(), hello.caller.clone());
                }
            }
        }
        let mut admission = match &self.scenario.admission.accept {
            Some(accept) => SessionAdmission::accept(accept.clone()),
            None => SessionAdmission::accept_all(),
        };
        if let Some(limits) = self.scenario.admission.limits {
            admission = admission.with_limits(limits);
        }
        Counters::bump(&self.counters.sessions_admitted);
        self.emit(
            "session",
            match class {
                access_processor_protocol::SessionClass::Active => "active_admitted",
                access_processor_protocol::SessionClass::Observe => "observe_admitted",
            },
        );
        Ok(admission)
    }

    fn process<'a>(
        &'a self,
        context: InvocationContext,
        invocation: &'a Invocation,
        attachments: &'a SensitiveAttachments,
    ) -> BoxAccessFuture<'a, Result<ActiveOutput, HandlerFailure>> {
        Box::pin(async move {
            Counters::bump(&self.counters.invocations);
            let action = self
                .select(invocation, attachments)
                .unwrap_or(Action::Continue(EffectOptions::default()));
            let key = OperationKey::new(context.session_family_id(), &invocation.operation_id);
            if !self.begin_operation(&key) {
                return Err(HandlerFailure::new("receiver_overloaded", true));
            }
            let output = self.run_active(context, invocation, action).await;
            if let Ok(output) = &output {
                self.record_prepared(output.result(), &key);
            }
            self.end_operation(&key);
            output
        })
    }

    fn observe<'a>(
        &'a self,
        context: InvocationContext,
        invocation: &'a Invocation,
        attachments: &'a SensitiveAttachments,
    ) -> BoxAccessFuture<'a, ObservationOutcome> {
        Box::pin(async move {
            Counters::bump(&self.counters.observations);
            let action = self
                .select(invocation, attachments)
                .unwrap_or(Action::Processed {
                    reason_code: None,
                    delay_ms: 0,
                });
            self.run_observation(context, action).await
        })
    }

    fn on_finalize<'a>(
        &'a self,
        session_family_id: &'a str,
        finalize: &'a Finalize,
    ) -> BoxAccessFuture<'a, FinalizeDisposition> {
        Box::pin(async move {
            if self.scenario.finalize.delay_ms > 0 {
                sleep(Duration::from_millis(self.scenario.finalize.delay_ms)).await;
            }
            self.settle_commit_before_prepare(session_family_id, finalize)
                .await;
            Counters::bump(&self.counters.finalizations);
            let state = self.finalize_state(session_family_id, finalize);
            self.emit(
                "finalize",
                match state {
                    FinalizeState::Committed => "committed",
                    FinalizeState::Aborted => "aborted",
                    FinalizeState::AlreadyCommitted => "already_committed",
                    FinalizeState::AlreadyAborted => "already_aborted",
                    FinalizeState::NotPrepared => "not_prepared",
                    FinalizeState::Expired => "expired",
                    FinalizeState::UnknownOperation => "unknown_operation",
                    FinalizeState::Conflict => "conflict",
                },
            );
            FinalizeDisposition::Acknowledge(state)
        })
    }
}
