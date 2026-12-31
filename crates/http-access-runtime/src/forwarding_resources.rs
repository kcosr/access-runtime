//! Transport-neutral ownership contracts for one forwarding exchange.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use http_access_types::{
    CredentialMutationKind, ForwardingPlan, HeaderField, HttpMethod, HttpVersion, PlanBinding,
    RequestBinding, SnapshotIdentity, UpgradeProtocol,
};

use crate::{
    BodyStorageAccounting, BoxFuture, Clock, ForwardingCancellation, ForwardingCredentials,
    RuntimeError, prepare_upgrade_response_headers, validate_header_projection,
};

/// A mandatory response/body admission retained by the final exchange owner.
///
/// This wrapper deliberately exposes no downcast or extraction operation and
/// is not cloneable. Dropping it releases the product-owned admission.
pub struct ForwardingAdmission {
    binding: ForwardingResourceBinding,
    response_body_accounting: Arc<dyn BodyStorageAccounting>,
    _value: Box<dyn Send>,
}

impl ForwardingAdmission {
    /// Binds exact response-body accounting and erases one product-owned admission.
    ///
    /// The accounting authority must be pinned to this request's process and
    /// quota subject. It is retained through downstream response consumption.
    pub fn new<T>(
        plan: &ForwardingPlan,
        response_body_accounting: Arc<dyn BodyStorageAccounting>,
        value: T,
    ) -> Self
    where
        T: Send + 'static,
    {
        Self {
            binding: ForwardingResourceBinding::new(plan),
            response_body_accounting,
            _value: Box::new(value),
        }
    }

    pub(crate) fn response_body_accounting(&self) -> Arc<dyn BodyStorageAccounting> {
        Arc::clone(&self.response_body_accounting)
    }

    #[cfg(test)]
    pub(crate) fn for_test<T>(value: T) -> Self
    where
        T: Send + 'static,
    {
        Self::for_test_with_body_accounting(value, Arc::new(crate::TestBodyStorageAccounting))
    }

    #[cfg(test)]
    pub(crate) fn for_test_with_body_accounting<T>(
        value: T,
        response_body_accounting: Arc<dyn BodyStorageAccounting>,
    ) -> Self
    where
        T: Send + 'static,
    {
        Self {
            binding: ForwardingResourceBinding::for_test(),
            response_body_accounting,
            _value: Box::new(value),
        }
    }
}

/// Exact snapshot and product resources retained through exchange completion.
///
/// This wrapper deliberately exposes no downcast or extraction operation and
/// is not cloneable. Dropping it releases all retained resources together.
pub struct ForwardingRetention {
    binding: ForwardingResourceBinding,
    _value: Box<dyn Send>,
}

impl ForwardingRetention {
    /// Binds and erases product-owned retention state without weakening its drop lifetime.
    pub fn new<T>(plan: &ForwardingPlan, value: T) -> Self
    where
        T: Send + 'static,
    {
        Self {
            binding: ForwardingResourceBinding::new(plan),
            _value: Box::new(value),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test<T>(value: T) -> Self
    where
        T: Send + 'static,
    {
        Self {
            binding: ForwardingResourceBinding::for_test(),
            _value: Box::new(value),
        }
    }
}

#[derive(Clone)]
struct ForwardingResourceBinding {
    snapshot_identity: SnapshotIdentity,
    request_binding: RequestBinding,
    plan_binding: PlanBinding,
}

impl ForwardingResourceBinding {
    fn new(plan: &ForwardingPlan) -> Self {
        Self {
            snapshot_identity: plan.snapshot_identity().clone(),
            request_binding: plan.request_binding(),
            plan_binding: plan.binding(),
        }
    }

    fn validate(&self, plan: &ForwardingPlan) -> Result<(), RuntimeError> {
        self.validate_expected(
            plan.snapshot_identity(),
            plan.request_binding(),
            plan.binding(),
        )
    }

    fn validate_expected(
        &self,
        snapshot_identity: &SnapshotIdentity,
        request_binding: RequestBinding,
        plan_binding: PlanBinding,
    ) -> Result<(), RuntimeError> {
        if !self.snapshot_identity.same_snapshot(snapshot_identity) {
            return Err(RuntimeError::ForeignSnapshot);
        }
        if self.request_binding != request_binding || self.plan_binding != plan_binding {
            return Err(RuntimeError::BindingMismatch);
        }
        Ok(())
    }

    #[cfg(test)]
    fn for_test() -> Self {
        Self {
            snapshot_identity: SnapshotIdentity::new(),
            request_binding: RequestBinding::from_bytes([1; 32]),
            plan_binding: PlanBinding::from_bytes([2; 32]),
        }
    }
}

/// Maximum locally dropped records counted for one source attempt.
///
/// The counter saturates at the JSON safe-integer ceiling so terminal records
/// stay wire-representable.
pub const MAX_OBSERVATION_DROPPED_COUNT: u64 = (1 << 53) - 1;

/// Identifier of one source attempt within an exchange.
///
/// The downstream request stream is attempt zero; every upstream response
/// attempt receives the next identifier when its head is observed.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SourceAttemptId(u64);

impl SourceAttemptId {
    /// The downstream request source.
    pub const DOWNSTREAM_REQUEST: Self = Self(0);

    /// Creates an upstream response-attempt identifier.
    ///
    /// # Errors
    ///
    /// Attempt zero is reserved for the downstream request source.
    pub const fn upstream(attempt: u64) -> Result<Self, RuntimeError> {
        if attempt == 0 {
            Err(RuntimeError::InvalidInput)
        } else {
            Ok(Self(attempt))
        }
    }

    /// Returns the numeric attempt identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Position of one observation record within its source attempt.
///
/// Head, every body chunk, trailers, and source completion share one
/// zero-based contiguous sequence per source attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservationRecord {
    source_attempt_id: SourceAttemptId,
    sequence: u64,
}

impl ObservationRecord {
    /// Returns the source attempt this record belongs to.
    #[must_use]
    pub const fn source_attempt_id(self) -> SourceAttemptId {
        self.source_attempt_id
    }

    /// Returns the zero-based sequence within the source attempt.
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }
}

/// Whether a best-effort observer accepted one record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationDelivery {
    /// The record was admitted by the observer's bounded queue.
    Accepted,
    /// The observer dropped the record locally; the source attempt's
    /// observation integrity becomes [`ObservationIntegrity::Gap`].
    Dropped,
}

/// Whether every record of one source attempt reached the observer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationIntegrity {
    /// Every record was accepted.
    Complete,
    /// At least one record was dropped locally.
    Gap,
}

/// How the upstream or downstream source of one attempt ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForwardingSourceOutcome {
    /// The source was consumed completely, including trailer handling.
    Complete,
    /// The source was cut at a configured byte or count bound.
    Truncated,
    /// The source transport, framing, or deadline failed.
    TransportFailure,
    /// The runtime stopped consuming the source because the exchange was
    /// cancelled or abandoned by policy or the downstream.
    PolicyCancelled,
}

/// Exactly-once terminal record for one source attempt.
///
/// Source completion reflects consumption of the source independently of
/// downstream delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForwardingSourceCompletion {
    record: ObservationRecord,
    outcome: ForwardingSourceOutcome,
    integrity: ObservationIntegrity,
    last_sequence: Option<u64>,
    dropped_count: u64,
}

impl ForwardingSourceCompletion {
    /// Returns this terminal record's own position.
    #[must_use]
    pub const fn record(&self) -> ObservationRecord {
        self.record
    }

    /// Returns how the source ended.
    #[must_use]
    pub const fn outcome(&self) -> ForwardingSourceOutcome {
        self.outcome
    }

    /// Returns whether every preceding record was accepted.
    #[must_use]
    pub const fn integrity(&self) -> ObservationIntegrity {
        self.integrity
    }

    /// Returns the sequence of the last preceding record, if any was emitted.
    #[must_use]
    pub const fn last_sequence(&self) -> Option<u64> {
        self.last_sequence
    }

    /// Returns the bounded count of locally dropped preceding records.
    #[must_use]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped_count
    }
}

/// Fate of the final selected client-visible response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForwardingDeliveryOutcome {
    /// The selected response was delivered downstream completely.
    Delivered,
    /// The downstream cancelled before delivery completed.
    DownstreamCancelled,
    /// Delivery failed after the response was selected.
    DeliveryFailed,
}

/// Provenance of the final selected response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForwardingResponseProvenance {
    /// The response came from the named upstream source attempt.
    Upstream(SourceAttemptId),
    /// The response was selected locally: a runtime failure response, a
    /// denial, or a synthesized response; no upstream attempt produced it.
    Local,
}

/// Exactly-once exchange delivery terminal record.
///
/// The shared listener owns delivery for upstream and locally selected
/// responses, including failure responses, denials, and replacements of an
/// accepted upstream response. It reports the actual downstream outcome and
/// reports cancellation or failure when observed preparation is abandoned.
///
/// For direct and managed executors, Runtime still emits upstream delivery
/// completions and a local [`ForwardingDeliveryOutcome::DownstreamCancelled`]
/// completion when execution returns [`crate::ForwardingError::Cancelled`].
/// Embedders report [`ForwardingDeliveryCompletion::local`] through their own
/// observation sink only for local responses they actually deliver; they must
/// not report a second terminal for the executor's cancellation result.
/// Those executors do not enable the listener's abandoned-preparation fallback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForwardingDeliveryCompletion {
    outcome: ForwardingDeliveryOutcome,
    provenance: ForwardingResponseProvenance,
}

impl ForwardingDeliveryCompletion {
    pub(crate) const fn selected(
        outcome: ForwardingDeliveryOutcome,
        provenance: ForwardingResponseProvenance,
    ) -> Self {
        Self {
            outcome,
            provenance,
        }
    }

    /// Builds the delivery terminal of a locally selected response.
    #[must_use]
    pub const fn local(outcome: ForwardingDeliveryOutcome) -> Self {
        Self {
            outcome,
            provenance: ForwardingResponseProvenance::Local,
        }
    }

    /// Returns the delivery outcome.
    #[must_use]
    pub const fn outcome(&self) -> ForwardingDeliveryOutcome {
        self.outcome
    }

    /// Returns the provenance of the final selected response.
    #[must_use]
    pub const fn provenance(&self) -> ForwardingResponseProvenance {
        self.provenance
    }
}

/// Best-effort observation of neutral forwarding events.
///
/// Except for [`ForwardingObservation::request_head_preparation_failed`], request
/// events occur only after request sanitation and before credential publication.
/// Response events occur only after response sanitation. The observer never
/// receives the private transport head or credential material.
///
/// Record callbacks return [`ObservationDelivery`]. A dropped record never
/// changes authorization or forwarding and never disables the observer; the
/// runtime records the gap and still makes exactly one bounded attempt to
/// deliver the terminal source-completion record with
/// [`ObservationIntegrity::Gap`] and the dropped count. Implementations must
/// return without blocking because callbacks run inline with forwarding.
/// Observer-owned asynchronous work must use bounded nonblocking admission.
pub trait ForwardingObservation: Send {
    /// Reports that the neutral request head could not be prepared for observation.
    ///
    /// This event occurs only when request-header mutation or sanitation fails,
    /// before [`Self::request_head`] can be emitted.
    fn request_head_preparation_failed(&mut self) -> ObservationDelivery;

    /// Begins observation with the final sanitized pre-credential request head.
    fn request_head(
        &mut self,
        record: ObservationRecord,
        head: &ForwardingRequestHead,
    ) -> ObservationDelivery;

    /// Observes one nonempty neutral request-body chunk.
    fn request_body(&mut self, record: ObservationRecord, bytes: &[u8]) -> ObservationDelivery;

    /// Observes the number of final neutral request trailer fields.
    ///
    /// Trailer names and values are deliberately not copied out of bounded
    /// runtime storage for best-effort observation.
    fn request_trailers(
        &mut self,
        record: ObservationRecord,
        field_count: usize,
    ) -> ObservationDelivery;

    /// Reports the exactly-once terminal request-source record.
    ///
    /// Bodies without framing complete immediately, content-length bodies
    /// complete at exact declared-byte exhaustion, and streamed bodies
    /// complete only after source EOF and trailer-policy enforcement.
    fn request_source_complete(&mut self, completion: ForwardingSourceCompletion);

    /// Observes a sanitized local response selected for forwarding failure,
    /// denial, or replacement of an accepted upstream response.
    ///
    /// The shared listener observes its actual local response before delivery.
    /// Early executor failures also expose their selected local failure here.
    /// For direct and managed executors, Runtime emits upstream delivery
    /// completions and already closes a cancelled execution with a local
    /// [`ForwardingDeliveryOutcome::DownstreamCancelled`] completion. Embedders
    /// report local completion only for a response they actually deliver;
    /// this callback does not require a second terminal after cancellation.
    /// Abandoned preparation does not fabricate a local response callback.
    /// The status and body describe the selected local response, independently
    /// of whether it is subsequently delivered or replaced by the listener.
    fn local_response(&mut self, response: &ForwardingLocalResponse) -> ObservationDelivery;

    /// Begins observation of one sanitized upstream response source attempt.
    fn response_head(
        &mut self,
        record: ObservationRecord,
        head: &ForwardingResponseHead,
    ) -> ObservationDelivery;

    /// Reports which response path owns the attempt's source records.
    ///
    /// The runtime emits this exactly once per response attempt after
    /// [`Self::response_head`] and before any [`Self::response_body`],
    /// [`Self::response_trailers`], or [`Self::response_source_complete`] of
    /// that attempt, even when the upstream body already arrived: records are
    /// held until the finite gate, logical relay, or plain forwarding path is
    /// chosen. Observers that project logical records from a selected gate
    /// or relay use it to keep one provider-source stream per attempt.
    fn response_selected(&mut self, _selection: ForwardingResponseSelection) {}

    /// Observes one nonempty sanitized response-body chunk.
    fn response_body(&mut self, record: ObservationRecord, bytes: &[u8]) -> ObservationDelivery;

    /// Observes the final sanitized response trailers.
    fn response_trailers(
        &mut self,
        record: ObservationRecord,
        trailers: &[HeaderField],
    ) -> ObservationDelivery;

    /// Reports the exactly-once terminal record of one upstream response
    /// source attempt, independent of downstream delivery.
    fn response_source_complete(&mut self, completion: ForwardingSourceCompletion);

    /// Reports the exactly-once fate of the final selected response.
    ///
    /// The shared listener reports upstream or local provenance with the
    /// actual delivered, cancelled, or failed outcome. Delivery follows final
    /// response selection; source completion remains independent. After any
    /// observation attempt, abandoned listener preparation receives one
    /// cancellation or failure completion without inventing a response.
    ///
    /// Direct and managed executors still emit upstream delivery completions
    /// and a local [`ForwardingDeliveryOutcome::DownstreamCancelled`] completion
    /// on [`crate::ForwardingError::Cancelled`]. Embedders report
    /// [`ForwardingDeliveryCompletion::local`] through their own observation
    /// sink only for local responses they actually deliver, never as a second
    /// terminal for that cancellation. They do not enable listener-owned fallback.
    fn delivery_complete(&mut self, completion: ForwardingDeliveryCompletion);
}

/// The response path the runtime selected for one upstream response attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForwardingResponseSelection {
    /// The unpublished finite response gate holds the whole response.
    Finite,
    /// The Connect/gRPC logical-message relay owns the body.
    Stream,
    /// The bounded SSE event relay owns the body.
    Sse,
    /// The switching response continues as an upgraded connection.
    Upgrade,
    /// The response forwards without active response processing.
    Forwarded,
}

/// Exact transport-neutral response generated for an early forwarding failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForwardingLocalResponse {
    status: u16,
    body: &'static str,
}

impl ForwardingLocalResponse {
    pub(crate) const fn new(status: u16, body: &'static str) -> Self {
        Self { status, body }
    }

    pub(crate) const fn selected(status: u16) -> Self {
        Self { status, body: "" }
    }

    /// Returns the local HTTP status code.
    #[must_use]
    pub const fn status(self) -> u16 {
        self.status
    }

    /// Returns the sanitized local response body projection.
    ///
    /// Runtime-selected processor responses expose an empty projection rather
    /// than copying arbitrary response content into best-effort observation.
    #[must_use]
    pub const fn body(self) -> &'static str {
        self.body
    }
}

/// Runtime-owned sequence, gap, and terminal state for one source attempt.
#[derive(Clone, Copy, Debug)]
struct SourceAttemptState {
    id: SourceAttemptId,
    next_sequence: u64,
    dropped_count: u64,
    terminal_emitted: bool,
}

impl SourceAttemptState {
    const fn new(id: SourceAttemptId) -> Self {
        Self {
            id,
            next_sequence: 0,
            dropped_count: 0,
            terminal_emitted: false,
        }
    }

    fn next_record(&mut self) -> ObservationRecord {
        let record = ObservationRecord {
            source_attempt_id: self.id,
            sequence: self.next_sequence,
        };
        self.next_sequence = self.next_sequence.saturating_add(1);
        record
    }

    fn note(&mut self, delivery: ObservationDelivery) {
        if delivery == ObservationDelivery::Dropped {
            self.dropped_count = self
                .dropped_count
                .saturating_add(1)
                .min(MAX_OBSERVATION_DROPPED_COUNT);
        }
    }

    fn completion(
        &mut self,
        outcome: ForwardingSourceOutcome,
    ) -> Option<ForwardingSourceCompletion> {
        if self.terminal_emitted {
            return None;
        }
        self.terminal_emitted = true;
        let last_sequence = self.next_sequence.checked_sub(1);
        let record = self.next_record();
        Some(ForwardingSourceCompletion {
            record,
            outcome,
            integrity: if self.dropped_count == 0 {
                ObservationIntegrity::Complete
            } else {
                ObservationIntegrity::Gap
            },
            last_sequence,
            dropped_count: self.dropped_count,
        })
    }
}

enum HeldResponseEvent {
    Body(Vec<u8>),
    Trailers(Vec<HeaderField>),
    SourceComplete(ForwardingSourceOutcome),
}

struct ForwardingObservationState {
    observation: Box<dyn ForwardingObservation>,
    observation_attempted: bool,
    local_response_observed: bool,
    request: SourceAttemptState,
    response: Option<SourceAttemptState>,
    next_response_attempt: u64,
    delivery_emitted: bool,
    /// Response records held until the response path is selected; the
    /// published body buffer bounds how many records can queue here.
    held_response: Option<Vec<HeldResponseEvent>>,
    listener: Option<ListenerDeliveryState>,
}

struct ListenerDeliveryState {
    preparing: bool,
    candidate: Option<ForwardingDeliveryCompletion>,
    local_owner: u64,
    fallback: ForwardingDeliveryOutcome,
}

impl ForwardingObservationState {
    fn emit_body(&mut self, bytes: &[u8]) {
        if let Some(attempt) = self.response.as_mut() {
            let record = attempt.next_record();
            let delivery = self.observation.response_body(record, bytes);
            attempt.note(delivery);
        }
    }

    fn emit_trailers(&mut self, trailers: &[HeaderField]) {
        if let Some(attempt) = self.response.as_mut() {
            let record = attempt.next_record();
            let delivery = self.observation.response_trailers(record, trailers);
            attempt.note(delivery);
        }
    }

    fn emit_source_complete(&mut self, outcome: ForwardingSourceOutcome) {
        if let Some(completion) = self
            .response
            .as_mut()
            .and_then(|attempt| attempt.completion(outcome))
        {
            self.observation.response_source_complete(completion);
        }
    }

    /// Resolves the pending selection once, replaying held records in order.
    fn select_response(&mut self, selection: ForwardingResponseSelection) {
        let Some(held) = self.held_response.take() else {
            return;
        };
        self.observation.response_selected(selection);
        for event in held {
            match event {
                HeldResponseEvent::Body(bytes) => self.emit_body(&bytes),
                HeldResponseEvent::Trailers(trailers) => self.emit_trailers(&trailers),
                HeldResponseEvent::SourceComplete(outcome) => self.emit_source_complete(outcome),
            }
        }
    }

    fn emit_delivery(&mut self, completion: ForwardingDeliveryCompletion) {
        if !self.delivery_emitted {
            self.delivery_emitted = true;
            self.observation.delivery_complete(completion);
        }
    }
}

impl Drop for ForwardingObservationState {
    fn drop(&mut self) {
        let Some(listener) = self.listener.as_mut() else {
            return;
        };
        if self.delivery_emitted || !self.observation_attempted {
            return;
        }
        let completion = listener
            .candidate
            .take()
            .unwrap_or_else(|| ForwardingDeliveryCompletion::local(listener.fallback));
        // A preparation callback alone did not begin a request source. Never
        // manufacture its first sequence merely to report cancellation.
        if self.request.next_sequence != 0
            && let Some(completion) = self
                .request
                .completion(ForwardingSourceOutcome::PolicyCancelled)
        {
            self.observation.request_source_complete(completion);
        }
        self.select_response(ForwardingResponseSelection::Forwarded);
        self.emit_delivery(completion);
    }
}

/// Shared, runtime-owned observation lifecycle for one exchange.
///
/// The runtime assigns source attempts and sequences, counts dropped records,
/// and guarantees exactly one bounded terminal attempt per source attempt and
/// one delivery completion per exchange.
pub(crate) struct SharedForwardingObservation(Arc<Mutex<ForwardingObservationState>>);

impl Clone for SharedForwardingObservation {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl SharedForwardingObservation {
    pub(crate) fn new(observation: Box<dyn ForwardingObservation>) -> Self {
        Self(Arc::new(Mutex::new(ForwardingObservationState {
            observation,
            observation_attempted: false,
            local_response_observed: false,
            request: SourceAttemptState::new(SourceAttemptId::DOWNSTREAM_REQUEST),
            response: None,
            next_response_attempt: 1,
            delivery_emitted: false,
            held_response: None,
            listener: None,
        })))
    }

    fn with_state<T>(&self, update: impl FnOnce(&mut ForwardingObservationState) -> T) -> T {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        update(&mut state)
    }

    pub(crate) fn request_head_preparation_failed(&self) {
        self.with_state(|state| {
            state.observation_attempted = true;
            let delivery = state.observation.request_head_preparation_failed();
            state.request.note(delivery);
        });
    }

    pub(crate) fn request_head(&self, head: &ForwardingRequestHead) {
        self.with_state(|state| {
            state.observation_attempted = true;
            let record = state.request.next_record();
            let delivery = state.observation.request_head(record, head);
            state.request.note(delivery);
        });
    }

    pub(crate) fn request_body(&self, bytes: &[u8]) {
        self.with_state(|state| {
            state.observation_attempted = true;
            let record = state.request.next_record();
            let delivery = state.observation.request_body(record, bytes);
            state.request.note(delivery);
        });
    }

    pub(crate) fn request_trailers(&self, field_count: usize) {
        self.with_state(|state| {
            state.observation_attempted = true;
            let record = state.request.next_record();
            let delivery = state.observation.request_trailers(record, field_count);
            state.request.note(delivery);
        });
    }

    /// Emits the request source terminal exactly once.
    pub(crate) fn request_source_complete(&self, outcome: ForwardingSourceOutcome) {
        self.with_state(|state| {
            if let Some(completion) = state.request.completion(outcome) {
                state.observation_attempted = true;
                state.observation.request_source_complete(completion);
            }
        });
    }

    pub(crate) fn observe_local_response_once(&self, response: &ForwardingLocalResponse) {
        self.with_state(|state| {
            if state.local_response_observed {
                return;
            }
            state.local_response_observed = true;
            state.observation_attempted = true;
            let _ = state.observation.local_response(response);
        });
    }

    /// Begins a new upstream response source attempt with its head record.
    pub(crate) fn response_head(&self, head: &ForwardingResponseHead) -> SourceAttemptId {
        self.with_state(|state| {
            state.observation_attempted = true;
            // An attempt abandoned before its path was chosen forwards.
            state.select_response(ForwardingResponseSelection::Forwarded);
            let id = SourceAttemptId(state.next_response_attempt);
            state.next_response_attempt = state.next_response_attempt.saturating_add(1);
            let mut attempt = SourceAttemptState::new(id);
            let record = attempt.next_record();
            let delivery = state.observation.response_head(record, head);
            attempt.note(delivery);
            state.response = Some(attempt);
            state.held_response = Some(Vec::new());
            id
        })
    }

    /// Reports the selected response path for the current attempt exactly
    /// once and releases any records held behind the selection.
    pub(crate) fn response_selected(&self, selection: ForwardingResponseSelection) {
        self.with_state(|state| state.select_response(selection));
    }

    pub(crate) fn response_body(&self, bytes: &[u8]) {
        self.with_state(|state| {
            if let Some(held) = state.held_response.as_mut() {
                held.push(HeldResponseEvent::Body(bytes.to_vec()));
                return;
            }
            state.emit_body(bytes);
        });
    }

    pub(crate) fn response_trailers(&self, trailers: &[HeaderField]) {
        self.with_state(|state| {
            if let Some(held) = state.held_response.as_mut() {
                held.push(HeldResponseEvent::Trailers(trailers.to_vec()));
                return;
            }
            state.emit_trailers(trailers);
        });
    }

    /// Emits the current response attempt's source terminal exactly once.
    pub(crate) fn response_source_complete(&self, outcome: ForwardingSourceOutcome) {
        self.with_state(|state| {
            if let Some(held) = state.held_response.as_mut() {
                held.push(HeldResponseEvent::SourceComplete(outcome));
                return;
            }
            state.emit_source_complete(outcome);
        });
    }

    /// Emits the exchange delivery terminal exactly once for the selected
    /// response: the current upstream response attempt, or the local
    /// response observed for an early failure when no attempt exists.
    pub(crate) fn delivery_complete(&self, outcome: ForwardingDeliveryOutcome) {
        self.delivery_complete_selected(None, outcome, None);
    }

    /// Emits the exchange delivery terminal with an explicitly selected
    /// response provenance.
    pub(crate) fn delivery_complete_with_provenance(
        &self,
        completion: ForwardingDeliveryCompletion,
    ) {
        self.delivery_complete_selected(Some(completion.provenance), completion.outcome, None);
    }

    /// Only the shared listener owns automatic cleanup and may defer delivery
    /// while it can still replace a response. Public executor users keep their
    /// existing responsibility for locally generated responses.
    pub(crate) fn begin_listener_response(&self) {
        self.with_state(|state| {
            debug_assert!(state.listener.is_none());
            state.listener = Some(ListenerDeliveryState {
                preparing: true,
                candidate: None,
                local_owner: 0,
                fallback: ForwardingDeliveryOutcome::DownstreamCancelled,
            });
        });
    }

    pub(crate) fn note_listener_failure(&self, outcome: ForwardingDeliveryOutcome) {
        self.with_state(|state| {
            if let Some(listener) = state.listener.as_mut() {
                listener.fallback = outcome;
            }
        });
    }

    /// Reserves completion for one actual local body. A later replacement gets
    /// another token, so delayed cleanup of the discarded body cannot win.
    pub(crate) fn reserve_listener_local_delivery(&self) -> Option<u64> {
        self.with_state(|state| {
            let listener = state.listener.as_mut()?;
            listener.local_owner += 1;
            listener.candidate = None;
            Some(listener.local_owner)
        })
    }

    pub(crate) fn local_delivery_complete(
        &self,
        outcome: ForwardingDeliveryOutcome,
        owner: Option<u64>,
    ) {
        self.delivery_complete_selected(Some(ForwardingResponseProvenance::Local), outcome, owner);
    }

    pub(crate) fn publish_listener_response(&self) {
        self.with_state(|state| {
            let Some(listener) = state.listener.as_mut() else {
                return;
            };
            listener.preparing = false;
            if let Some(completion) = listener.candidate.take() {
                state.emit_delivery(completion);
            }
        });
    }

    fn delivery_complete_selected(
        &self,
        selected: Option<ForwardingResponseProvenance>,
        outcome: ForwardingDeliveryOutcome,
        local_owner: Option<u64>,
    ) {
        self.with_state(|state| {
            // Deferring exchange delivery must never defer source records.
            state.select_response(ForwardingResponseSelection::Forwarded);
            if state.delivery_emitted {
                return;
            }
            if state.listener.as_ref().is_some_and(|listener| {
                listener.local_owner != 0 && local_owner != Some(listener.local_owner)
            }) {
                return;
            }
            let provenance = match selected {
                Some(provenance) => provenance,
                // A locally selected response supersedes any upstream attempt
                // it replaced.
                None if state.local_response_observed => ForwardingResponseProvenance::Local,
                None => match state.response.as_ref() {
                    Some(attempt) => ForwardingResponseProvenance::Upstream(attempt.id),
                    None => return,
                },
            };
            let completion = ForwardingDeliveryCompletion {
                outcome,
                provenance,
            };
            if let Some(listener) = state
                .listener
                .as_mut()
                .filter(|listener| listener.preparing)
            {
                listener.candidate.get_or_insert(completion);
            } else {
                state.emit_delivery(completion);
            }
        });
    }
}

/// Final sanitized request facts visible to best-effort observation.
#[derive(Debug)]
pub struct ForwardingRequestHead {
    method: HttpMethod,
    version: HttpVersion,
    headers: Vec<HeaderField>,
}

impl ForwardingRequestHead {
    pub(crate) fn new(method: HttpMethod, version: HttpVersion, headers: Vec<HeaderField>) -> Self {
        Self {
            method,
            version,
            headers,
        }
    }

    /// Returns the checked request method.
    #[must_use]
    pub const fn method(&self) -> &HttpMethod {
        &self.method
    }

    /// Returns the checked ingress request version.
    #[must_use]
    pub const fn version(&self) -> HttpVersion {
        self.version
    }

    /// Returns ordered sanitized fields without credential material.
    #[must_use]
    pub fn headers(&self) -> &[HeaderField] {
        &self.headers
    }
}

/// Exact plan-bound loop marker installed after ordinary request mutations.
pub struct ForwardingLoopMarker {
    plan_binding: PlanBinding,
    field: HeaderField,
}

impl ForwardingLoopMarker {
    /// Checks one configured loop marker against the exact forwarding plan.
    ///
    /// # Errors
    ///
    /// Rejects authority, framing, credential, sensitive, hop-by-hop, or
    /// ordinary-mutation destinations and shared header-limit violations.
    pub fn new(plan: &ForwardingPlan, field: HeaderField) -> Result<Self, RuntimeError> {
        let name = field.name().as_str();
        let projected_bytes = name
            .len()
            .checked_add(field.value().as_bytes().len())
            .ok_or(RuntimeError::LimitExceeded)?;
        validate_header_projection(1, projected_bytes).map_err(|_| RuntimeError::LimitExceeded)?;
        if is_forbidden_loop_marker(name)
            || plan
                .request_mutation_batches()
                .iter()
                .flat_map(http_access_types::HeaderMutationBatch::mutations)
                .any(|mutation| mutation.name().as_str() == name)
            || plan.credential_mutations().iter().any(|mutation| {
                matches!(
                    mutation.kind(),
                    CredentialMutationKind::Bearer(_) | CredentialMutationKind::Basic { .. }
                ) && name == "authorization"
                    || matches!(
                        mutation.kind(),
                        CredentialMutationKind::CustomHeader { name: destination, .. }
                            if destination.as_str() == name
                    )
            })
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            plan_binding: plan.binding(),
            field,
        })
    }

    pub(crate) fn into_field_for(self, plan: &ForwardingPlan) -> Result<HeaderField, RuntimeError> {
        if self.plan_binding != plan.binding() {
            return Err(RuntimeError::BindingMismatch);
        }
        Ok(self.field)
    }
}

fn is_forbidden_loop_marker(name: &str) -> bool {
    is_hop_by_hop(name)
        || matches!(
            name,
            "authorization"
                | "cookie"
                | "content-length"
                | "content-type"
                | "expect"
                | "host"
                | "proxy-authorization"
                | "range"
                | "transfer-encoding"
        )
}

/// Sanitized terminal result for one consumed forwarding exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ForwardingTerminalOutcome {
    /// The response body or upgraded session completed successfully.
    Completed,
    /// Execution failed before successful completion.
    Failed,
    /// Execution was cancelled by its owner.
    Cancelled,
}

/// Sanitized terminal cause for one ordinary HTTP exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HttpTerminalCause {
    /// The response completed successfully.
    Completed,
    /// The absolute request lifetime expired.
    RequestTimeout,
    /// The inbound request body stopped making progress.
    RequestBodyIdleTimeout,
    /// Upstream transport establishment reached its stage deadline.
    ConnectTimeout,
    /// Request publication or response-head wait reached its stage deadline.
    ResponseHeadTimeout,
    /// Upstream response delivery stopped making progress.
    ResponseBodyIdleTimeout,
    /// Request-scoped cancellation won the terminal race.
    Cancelled,
    /// A sanitized upstream transport or protocol failure occurred.
    UpstreamError,
    /// Authentication to the immediate parent proxy failed, with a sanitized reason.
    ParentAuthentication(crate::ParentAuthenticationFailure),
    /// Untrusted request input was rejected.
    RequestRejected,
    /// A bounded resource could not be admitted.
    ResourceRejected,
    /// A local binding, preparation, credential, or invariant failed.
    LocalError,
}

/// Sanitized terminal cause for one committed HTTP upgrade.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum UpgradeTerminalCause {
    /// A peer closed the upgraded stream normally.
    PeerClosed,
    /// A relay direction failed.
    RelayError,
    /// Bidirectional activity did not reset the idle deadline.
    IdleTimeout,
    /// The maximum committed-upgrade lifetime expired.
    LifetimeExpired,
    /// Runtime shutdown initiated termination.
    Shutdown,
    /// Request-scoped cancellation initiated termination.
    Cancelled,
    /// Post-commit stream setup failed.
    SetupFailed,
    /// The committed downstream upgrade could not be published.
    DownstreamWriteFailed,
}

/// Product-neutral terminal lifecycle observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TerminalLifecycleReport {
    /// One ordinary HTTP exchange reached a terminal state.
    Http {
        /// Exact sanitized terminal cause.
        cause: HttpTerminalCause,
        /// Monotonic age from request admission to the winning transition.
        age: Duration,
    },
    /// One committed HTTP upgrade reached a terminal state.
    Upgrade {
        /// Exact sanitized terminal cause.
        cause: UpgradeTerminalCause,
        /// Monotonic age from upgrade commitment to the winning transition.
        age: Duration,
    },
}

/// Bounded, nonblocking observer for a winning terminal lifecycle transition.
pub trait TerminalLifecycleObserver: Send + Sync {
    /// Observes one sanitized terminal report.
    fn terminal(&self, report: TerminalLifecycleReport);
}

/// Move-only authority for the terminal state of one admitted HTTP exchange.
pub struct HttpTerminalLifecycle {
    clock: Arc<dyn Clock>,
    started_at_millis: u64,
    observer: Arc<dyn TerminalLifecycleObserver>,
}

impl HttpTerminalLifecycle {
    /// Starts one lifecycle at the clock's current monotonic instant.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, observer: Arc<dyn TerminalLifecycleObserver>) -> Self {
        let started_at_millis = clock.monotonic_millis();
        Self {
            clock,
            started_at_millis,
            observer,
        }
    }

    /// Consumes the authority and reports a terminal cause at the current instant.
    pub fn close(self, cause: HttpTerminalCause) {
        let terminal_at_millis = self.clock.monotonic_millis();
        self.close_at(cause, terminal_at_millis);
    }

    /// Consumes the authority and reports a terminal cause at an exact deadline.
    pub fn close_at(self, cause: HttpTerminalCause, terminal_at_millis: u64) {
        let age = Duration::from_millis(terminal_at_millis.saturating_sub(self.started_at_millis));
        self.observer
            .terminal(TerminalLifecycleReport::Http { cause, age });
    }

    /// Consumes the authority without producing a terminal observation.
    pub fn dismiss(self) {}

    pub(crate) fn commit_upgrade(self, committed_at: Instant) -> UpgradeTerminalLifecycle {
        UpgradeTerminalLifecycle {
            committed_at,
            observer: self.observer,
        }
    }
}

pub(crate) struct UpgradeTerminalLifecycle {
    committed_at: Instant,
    observer: Arc<dyn TerminalLifecycleObserver>,
}

impl UpgradeTerminalLifecycle {
    pub(crate) fn close_at(self, cause: UpgradeTerminalCause, terminal_at: Instant) {
        let age = terminal_at.saturating_duration_since(self.committed_at);
        self.observer
            .terminal(TerminalLifecycleReport::Upgrade { cause, age });
    }
}

/// Product terminal authority retained by the final shared owner.
pub trait ForwardingTerminal: Send {
    /// Begins recording one terminal result while the owner remains retained.
    fn finish(
        &mut self,
        outcome: ForwardingTerminalOutcome,
    ) -> BoxFuture<'static, Result<(), RuntimeError>>;

    /// Handles abandonment when the final owner is dropped without completion.
    fn abandon(&mut self);
}

/// One nonblocking capability for aborting only the affected downstream response.
///
/// Products may use this temporary listener boundary to cancel one multiplexed
/// stream. Implementations must not close a shared downstream connection.
pub trait ForwardingDownstreamAbort: Send {
    /// Consumes and invokes the exact response-scoped abort capability.
    fn abort(self: Box<Self>);
}

/// Shared only by one listener request and its forwarding terminal. A
/// generic cancellation or a dropped future is not evidence of a read error.
#[derive(Clone, Default)]
pub(crate) struct DownstreamReadFailure(Arc<AtomicBool>);

impl DownstreamReadFailure {
    pub(crate) fn confirm(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub(crate) fn confirmed(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Non-cloneable terminal owner that abandons unfinished exchanges on drop.
pub struct ForwardingTerminalOwner {
    terminal: Option<Box<dyn ForwardingTerminal>>,
    lifecycle: Option<HttpTerminalLifecycle>,
    read_failure: Option<DownstreamReadFailure>,
}

impl ForwardingTerminalOwner {
    /// Erases one product terminal implementation without weakening ownership.
    pub fn new<T>(terminal: T) -> Self
    where
        T: ForwardingTerminal + 'static,
    {
        Self {
            terminal: Some(Box::new(terminal)),
            lifecycle: None,
            read_failure: None,
        }
    }

    /// Attaches the separate diagnostic lifecycle authority to this finalizer owner.
    #[must_use]
    pub fn with_lifecycle(mut self, lifecycle: HttpTerminalLifecycle) -> Self {
        self.lifecycle = Some(lifecycle);
        self
    }

    pub(crate) fn take_lifecycle(&mut self) -> Option<HttpTerminalLifecycle> {
        self.read_failure = None;
        self.lifecycle.take()
    }

    pub(crate) fn begin_finish(
        &mut self,
        outcome: ForwardingTerminalOutcome,
    ) -> Result<BoxFuture<'static, Result<(), RuntimeError>>, RuntimeError> {
        let terminal = self
            .terminal
            .as_deref_mut()
            .ok_or(RuntimeError::InvalidInput)?;
        Ok(terminal.finish(outcome))
    }

    pub(crate) fn complete(&mut self) {
        self.terminal.take();
    }
}

impl Drop for ForwardingTerminalOwner {
    fn drop(&mut self) {
        // A read failure can drop the service future before a response exists.
        // Report the cause without selecting a synthetic HTTP response.
        if self
            .read_failure
            .as_ref()
            .is_some_and(DownstreamReadFailure::confirmed)
            && let Some(lifecycle) = self.lifecycle.take()
        {
            lifecycle.close(HttpTerminalCause::Cancelled);
        }
        if let Some(terminal) = self.terminal.as_deref_mut() {
            terminal.abandon();
        }
    }
}

/// Consuming lifetime resources supplied to one shared forwarding execution.
pub struct ForwardingResources {
    observation: Option<SharedForwardingObservation>,
    admission: ForwardingAdmission,
    retention: ForwardingRetention,
    cancellation: ForwardingCancellation,
    terminal: ForwardingTerminalOwner,
    downstream_abort: Option<Box<dyn ForwardingDownstreamAbort>>,
    loop_marker: Option<ForwardingLoopMarker>,
    credentials: Option<ForwardingCredentials>,
    upgrade_handshake: Option<crate::upgrade_runtime::UpgradeHandshake>,
    request_publication_owner: Option<Box<dyn Send>>,
}

impl ForwardingResources {
    /// Creates the mandatory resource bundle for one exchange.
    #[must_use]
    pub fn new(
        admission: ForwardingAdmission,
        retention: ForwardingRetention,
        cancellation: ForwardingCancellation,
        terminal: ForwardingTerminalOwner,
    ) -> Self {
        Self {
            observation: None,
            admission,
            retention,
            cancellation,
            terminal,
            downstream_abort: None,
            loop_marker: None,
            credentials: None,
            upgrade_handshake: None,
            request_publication_owner: None,
        }
    }

    /// Installs one best-effort neutral observer.
    #[must_use]
    pub fn with_observation<T>(mut self, observation: T) -> Self
    where
        T: ForwardingObservation + 'static,
    {
        self.observation = Some(SharedForwardingObservation::new(Box::new(observation)));
        self
    }

    pub(crate) fn observation(&self) -> Option<SharedForwardingObservation> {
        self.observation.clone()
    }

    /// Installs the exact checked loop marker for this exchange.
    #[must_use]
    pub fn with_loop_marker(mut self, marker: ForwardingLoopMarker) -> Self {
        self.loop_marker = Some(marker);
        self
    }

    /// Transfers an admitted credential program to the shared publisher.
    #[must_use]
    pub fn with_credentials(mut self, credentials: ForwardingCredentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// Retains one opaque product owner through request-body publication.
    ///
    /// The owner is released only after the request body and every request
    /// frame published to the upstream transport have been dropped. It is not
    /// retained for downstream response consumption.
    #[must_use]
    pub fn with_request_publication_owner<T>(mut self, owner: T) -> Self
    where
        T: Send + 'static,
    {
        self.request_publication_owner = Some(Box::new(owner));
        self
    }

    pub(crate) fn with_upgrade_handshake(
        mut self,
        handshake: crate::upgrade_runtime::UpgradeHandshake,
    ) -> Self {
        self.upgrade_handshake = Some(handshake);
        self
    }

    pub(crate) fn cancellation(&self) -> ForwardingCancellation {
        self.cancellation.clone()
    }

    pub(crate) fn track_downstream_read_failure(&mut self, failure: DownstreamReadFailure) {
        self.terminal.read_failure = Some(failure);
    }

    pub(crate) fn close_terminal_lifecycle(&mut self, cause: HttpTerminalCause) {
        if let Some(lifecycle) = self.terminal.take_lifecycle() {
            lifecycle.close(cause);
        }
    }

    pub(crate) fn link_identity_lifetime(
        &self,
        lifetime: crate::HttpIdentityLifetime,
    ) -> Result<(), RuntimeError> {
        self.cancellation
            .link_identity_lifetime(lifetime)
            .map_err(|()| RuntimeError::BindingMismatch)
    }

    /// Installs a response-scoped downstream abort capability.
    #[must_use]
    pub fn with_downstream_abort<T>(mut self, abort: T) -> Self
    where
        T: ForwardingDownstreamAbort + 'static,
    {
        self.downstream_abort = Some(Box::new(abort));
        self
    }

    pub(crate) fn into_parts(self) -> ForwardingResourceParts {
        ForwardingResourceParts {
            observation: self.observation,
            admission: self.admission,
            retention: self.retention,
            cancellation: self.cancellation,
            terminal: self.terminal,
            downstream_abort: self.downstream_abort,
            loop_marker: self.loop_marker,
            credentials: self.credentials,
            upgrade_handshake: self.upgrade_handshake,
            request_publication_owner: self.request_publication_owner,
        }
    }

    #[cfg(test)]
    fn into_parts_for_binding(
        self,
        snapshot_identity: &SnapshotIdentity,
        request_binding: RequestBinding,
        plan_binding: PlanBinding,
    ) -> Result<ForwardingResourceParts, RuntimeError> {
        self.admission.binding.validate_expected(
            snapshot_identity,
            request_binding,
            plan_binding,
        )?;
        self.retention.binding.validate_expected(
            snapshot_identity,
            request_binding,
            plan_binding,
        )?;
        Ok(ForwardingResourceParts {
            observation: self.observation,
            admission: self.admission,
            retention: self.retention,
            cancellation: self.cancellation,
            terminal: self.terminal,
            downstream_abort: self.downstream_abort,
            loop_marker: self.loop_marker,
            credentials: self.credentials,
            upgrade_handshake: self.upgrade_handshake,
            request_publication_owner: self.request_publication_owner,
        })
    }
}

pub(crate) struct ForwardingResourceParts {
    pub(crate) observation: Option<SharedForwardingObservation>,
    pub(crate) admission: ForwardingAdmission,
    pub(crate) retention: ForwardingRetention,
    pub(crate) cancellation: ForwardingCancellation,
    pub(crate) terminal: ForwardingTerminalOwner,
    pub(crate) downstream_abort: Option<Box<dyn ForwardingDownstreamAbort>>,
    pub(crate) loop_marker: Option<ForwardingLoopMarker>,
    pub(crate) credentials: Option<ForwardingCredentials>,
    pub(crate) upgrade_handshake: Option<crate::upgrade_runtime::UpgradeHandshake>,
    pub(crate) request_publication_owner: Option<Box<dyn Send>>,
}

impl ForwardingResourceParts {
    pub(crate) fn validate_bindings(
        admission: &ForwardingAdmission,
        retention: &ForwardingRetention,
        plan: &ForwardingPlan,
    ) -> Result<(), RuntimeError> {
        admission.binding.validate(plan)?;
        retention.binding.validate(plan)
    }
}

/// A checked transport-neutral upstream response head.
#[derive(Clone, Debug)]
pub struct ForwardingResponseHead {
    version: HttpVersion,
    status: u16,
    headers: Vec<HeaderField>,
}

impl ForwardingResponseHead {
    pub(crate) fn ordinary(
        version: HttpVersion,
        status: u16,
        headers: Vec<HeaderField>,
    ) -> Result<Self, RuntimeError> {
        if !(200..=599).contains(&status) {
            return Err(RuntimeError::InvalidInput);
        }
        validate_response_fields(&headers)?;
        if headers
            .iter()
            .any(|field| is_hop_by_hop(field.name().as_str()))
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            version,
            status,
            headers,
        })
    }

    pub(crate) fn switching_protocols(
        version: HttpVersion,
        status: u16,
        headers: Vec<HeaderField>,
        expected: &UpgradeProtocol,
    ) -> Result<Self, RuntimeError> {
        if version != HttpVersion::Http11 || status != 101 {
            return Err(RuntimeError::InvalidInput);
        }
        validate_response_fields(&headers)?;
        let prepared = prepare_upgrade_response_headers(status, headers, expected)
            .map_err(|_| RuntimeError::InvalidInput)?;
        Ok(Self {
            version,
            status,
            headers: prepared,
        })
    }

    /// Returns the checked upstream HTTP protocol version.
    #[must_use]
    pub const fn version(&self) -> HttpVersion {
        self.version
    }

    /// Returns the checked HTTP status code.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// Returns the ordered response fields without coalescing duplicates.
    #[must_use]
    pub fn headers(&self) -> &[HeaderField] {
        &self.headers
    }
}

fn validate_response_fields(headers: &[HeaderField]) -> Result<(), RuntimeError> {
    let projected_bytes = headers.iter().try_fold(0_usize, |total, field| {
        total
            .checked_add(field.name().as_str().len())?
            .checked_add(field.value().as_bytes().len())
    });
    validate_header_projection(
        headers.len(),
        projected_bytes.ok_or(RuntimeError::LimitExceeded)?,
    )
    .map_err(|_| RuntimeError::LimitExceeded)?;
    Ok(())
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use http_access_types::{HeaderName, HeaderValue};

    use super::*;

    struct SelectionRecorder(Arc<Mutex<Vec<String>>>);

    impl ForwardingObservation for SelectionRecorder {
        fn request_head_preparation_failed(&mut self) -> ObservationDelivery {
            self.0.lock().unwrap().push("preparation_failed".to_owned());
            ObservationDelivery::Accepted
        }

        fn request_head(
            &mut self,
            record: ObservationRecord,
            _head: &ForwardingRequestHead,
        ) -> ObservationDelivery {
            self.0
                .lock()
                .unwrap()
                .push(format!("request_head:{}", record.sequence()));
            ObservationDelivery::Accepted
        }

        fn request_body(
            &mut self,
            _record: ObservationRecord,
            _bytes: &[u8],
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn request_trailers(
            &mut self,
            _record: ObservationRecord,
            _field_count: usize,
        ) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn request_source_complete(&mut self, completion: ForwardingSourceCompletion) {
            self.0.lock().unwrap().push(format!(
                "request_complete:{}:{:?}",
                completion.record().sequence(),
                completion.outcome()
            ));
        }

        fn local_response(&mut self, _response: &ForwardingLocalResponse) -> ObservationDelivery {
            ObservationDelivery::Accepted
        }

        fn response_head(
            &mut self,
            record: ObservationRecord,
            _head: &ForwardingResponseHead,
        ) -> ObservationDelivery {
            self.0
                .lock()
                .unwrap()
                .push(format!("head:{}", record.sequence()));
            ObservationDelivery::Accepted
        }

        fn response_selected(&mut self, selection: ForwardingResponseSelection) {
            self.0
                .lock()
                .unwrap()
                .push(format!("selected:{selection:?}"));
        }

        fn response_body(
            &mut self,
            record: ObservationRecord,
            bytes: &[u8],
        ) -> ObservationDelivery {
            self.0
                .lock()
                .unwrap()
                .push(format!("body:{}:{}", record.sequence(), bytes.len()));
            ObservationDelivery::Accepted
        }

        fn response_trailers(
            &mut self,
            record: ObservationRecord,
            _trailers: &[HeaderField],
        ) -> ObservationDelivery {
            self.0
                .lock()
                .unwrap()
                .push(format!("trailers:{}", record.sequence()));
            ObservationDelivery::Accepted
        }

        fn response_source_complete(&mut self, completion: ForwardingSourceCompletion) {
            self.0.lock().unwrap().push(format!(
                "source_complete:{}:{:?}",
                completion.record().sequence(),
                completion.outcome()
            ));
        }

        fn delivery_complete(&mut self, completion: ForwardingDeliveryCompletion) {
            self.0.lock().unwrap().push(format!(
                "delivery:{:?}:{:?}",
                completion.outcome(),
                completion.provenance()
            ));
        }
    }

    #[test]
    fn response_records_wait_for_the_selected_path_and_replay_in_order() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observation =
            SharedForwardingObservation::new(Box::new(SelectionRecorder(Arc::clone(&events))));
        let head = ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, Vec::new()).unwrap();
        observation.response_head(&head);
        observation.response_body(b"early");
        observation.response_trailers(&[]);
        observation.response_source_complete(ForwardingSourceOutcome::Complete);
        assert_eq!(*events.lock().unwrap(), ["head:0"]);

        observation.response_selected(ForwardingResponseSelection::Finite);
        observation.response_selected(ForwardingResponseSelection::Forwarded);
        assert_eq!(
            *events.lock().unwrap(),
            [
                "head:0",
                "selected:Finite",
                "body:1:5",
                "trailers:2",
                "source_complete:3:Complete",
            ]
        );
    }

    #[test]
    fn delivery_and_retry_resolve_an_unselected_attempt_as_forwarded() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observation =
            SharedForwardingObservation::new(Box::new(SelectionRecorder(Arc::clone(&events))));
        let head = ForwardingResponseHead::ordinary(HttpVersion::Http11, 503, Vec::new()).unwrap();
        observation.response_head(&head);
        observation.response_body(b"x");
        observation.response_head(&head);
        observation.response_body(b"yz");
        observation.delivery_complete(ForwardingDeliveryOutcome::Delivered);
        assert_eq!(
            *events.lock().unwrap(),
            [
                "head:0",
                "selected:Forwarded",
                "body:1:1",
                "head:0",
                "selected:Forwarded",
                "body:1:2",
                "delivery:Delivered:Upstream(SourceAttemptId(2))",
            ]
        );
    }

    #[test]
    fn listener_drop_closes_started_request_only_after_the_last_owner() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observation =
            SharedForwardingObservation::new(Box::new(SelectionRecorder(Arc::clone(&events))));
        observation.begin_listener_response();
        observation.request_head(&ForwardingRequestHead::new(
            HttpMethod::new("POST").unwrap(),
            HttpVersion::Http11,
            Vec::new(),
        ));
        let retained = observation.clone();
        drop(observation);
        assert_eq!(*events.lock().unwrap(), ["request_head:0"]);
        drop(retained);
        assert_eq!(
            *events.lock().unwrap(),
            [
                "request_head:0",
                "request_complete:1:PolicyCancelled",
                "delivery:DownstreamCancelled:Local"
            ]
        );
    }

    #[test]
    fn listener_drop_requires_an_attempt_and_keeps_public_executor_ownership() {
        for listener_owned in [false, true] {
            let events = Arc::new(Mutex::new(Vec::new()));
            let observation =
                SharedForwardingObservation::new(Box::new(SelectionRecorder(Arc::clone(&events))));
            if listener_owned {
                observation.begin_listener_response();
            } else {
                observation.request_head_preparation_failed();
            }
            drop(observation);
            assert_eq!(
                events
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|event| event.starts_with("delivery:"))
                    .count(),
                0
            );
        }
    }

    #[test]
    fn failed_preparation_drop_does_not_invent_a_request_source() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observation =
            SharedForwardingObservation::new(Box::new(SelectionRecorder(Arc::clone(&events))));
        observation.begin_listener_response();
        observation.request_head_preparation_failed();
        observation.note_listener_failure(ForwardingDeliveryOutcome::DeliveryFailed);
        drop(observation);
        assert_eq!(
            *events.lock().unwrap(),
            ["preparation_failed", "delivery:DeliveryFailed:Local"]
        );
    }

    #[test]
    fn listener_defers_delivery_but_releases_source_records_before_publication() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observation =
            SharedForwardingObservation::new(Box::new(SelectionRecorder(Arc::clone(&events))));
        observation.begin_listener_response();
        observation.response_head(
            &ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, Vec::new()).unwrap(),
        );
        observation.response_body(b"x");
        observation.response_source_complete(ForwardingSourceOutcome::Complete);
        observation.delivery_complete(ForwardingDeliveryOutcome::Delivered);
        assert_eq!(
            *events.lock().unwrap(),
            [
                "head:0",
                "selected:Forwarded",
                "body:1:1",
                "source_complete:2:Complete"
            ]
        );
        observation.publish_listener_response();
        observation.delivery_complete(ForwardingDeliveryOutcome::DownstreamCancelled);
        drop(observation);
        assert_eq!(
            events.lock().unwrap().last().unwrap(),
            "delivery:Delivered:Upstream(SourceAttemptId(1))"
        );
        assert_eq!(
            events
                .lock()
                .unwrap()
                .iter()
                .filter(|event| event.starts_with("delivery:"))
                .count(),
            1
        );
    }

    #[test]
    fn local_replacement_owns_delivery_despite_late_discarded_body_cleanup() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observation =
            SharedForwardingObservation::new(Box::new(SelectionRecorder(Arc::clone(&events))));
        observation.begin_listener_response();
        observation.response_head(
            &ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, Vec::new()).unwrap(),
        );
        observation.delivery_complete(ForwardingDeliveryOutcome::DownstreamCancelled);
        let discarded_local = observation.reserve_listener_local_delivery();
        let selected_local = observation.reserve_listener_local_delivery();
        observation.local_delivery_complete(
            ForwardingDeliveryOutcome::DownstreamCancelled,
            discarded_local,
        );
        observation.delivery_complete(ForwardingDeliveryOutcome::DeliveryFailed);
        observation.publish_listener_response();
        assert_eq!(*events.lock().unwrap(), ["head:0", "selected:Forwarded"]);
        observation.local_delivery_complete(ForwardingDeliveryOutcome::Delivered, selected_local);
        drop(observation);
        assert_eq!(
            events.lock().unwrap().last().unwrap(),
            "delivery:Delivered:Local"
        );
    }

    #[test]
    fn unpublished_listener_drop_preserves_existing_response_terminal_candidate() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let observation =
            SharedForwardingObservation::new(Box::new(SelectionRecorder(Arc::clone(&events))));
        observation.begin_listener_response();
        observation.response_head(
            &ForwardingResponseHead::ordinary(HttpVersion::Http11, 200, Vec::new()).unwrap(),
        );
        observation.response_source_complete(ForwardingSourceOutcome::PolicyCancelled);
        observation.delivery_complete(ForwardingDeliveryOutcome::DownstreamCancelled);
        drop(observation);
        assert_eq!(
            *events.lock().unwrap(),
            [
                "head:0",
                "selected:Forwarded",
                "source_complete:1:PolicyCancelled",
                "delivery:DownstreamCancelled:Upstream(SourceAttemptId(1))"
            ]
        );
    }

    fn field(name: &str, value: &[u8]) -> HeaderField {
        HeaderField::new(
            HeaderName::new(name.to_owned()).unwrap(),
            HeaderValue::new(value.to_vec()).unwrap(),
        )
    }

    struct DropCount(Arc<AtomicUsize>);

    struct LifecycleClock(AtomicU64);

    impl Clock for LifecycleClock {
        fn monotonic_millis(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }

        fn unix_millis(&self) -> u64 {
            self.monotonic_millis()
        }

        fn sleep_until(&self, _deadline_millis: u64) -> BoxFuture<'static, ()> {
            Box::pin(std::future::pending())
        }
    }

    #[derive(Default)]
    struct RecordingLifecycleObserver(Mutex<Vec<TerminalLifecycleReport>>);

    impl TerminalLifecycleObserver for RecordingLifecycleObserver {
        fn terminal(&self, report: TerminalLifecycleReport) {
            self.0.lock().unwrap().push(report);
        }
    }

    impl Drop for DropCount {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn lifecycle_authorities_report_exact_monotonic_ages() {
        let clock = Arc::new(LifecycleClock(AtomicU64::new(40)));
        let observer = Arc::new(RecordingLifecycleObserver::default());
        let http = HttpTerminalLifecycle::new(clock.clone(), observer.clone());
        clock.0.store(67, Ordering::SeqCst);
        http.close(HttpTerminalCause::ResponseHeadTimeout);

        let committed_at = Instant::now();
        let upgrade =
            HttpTerminalLifecycle::new(clock, observer.clone()).commit_upgrade(committed_at);
        upgrade.close_at(
            UpgradeTerminalCause::IdleTimeout,
            committed_at + Duration::from_millis(91),
        );

        assert_eq!(
            *observer.0.lock().unwrap(),
            [
                TerminalLifecycleReport::Http {
                    cause: HttpTerminalCause::ResponseHeadTimeout,
                    age: Duration::from_millis(27),
                },
                TerminalLifecycleReport::Upgrade {
                    cause: UpgradeTerminalCause::IdleTimeout,
                    age: Duration::from_millis(91),
                },
            ]
        );
    }

    #[test]
    fn dropped_terminal_owner_abandons_without_inventing_a_lifecycle_cause() {
        let clock = Arc::new(LifecycleClock(AtomicU64::new(10)));
        let observer = Arc::new(RecordingLifecycleObserver::default());
        let abandons = Arc::new(AtomicUsize::new(0));
        let terminal = ForwardingTerminalOwner::new(PendingTerminal {
            abandons: Arc::clone(&abandons),
        })
        .with_lifecycle(HttpTerminalLifecycle::new(clock.clone(), observer.clone()));

        clock.0.store(15, Ordering::SeqCst);
        drop(terminal);

        assert_eq!(abandons.load(Ordering::SeqCst), 1);
        assert!(observer.0.lock().unwrap().is_empty());
    }

    #[test]
    fn only_confirmed_failure_closes_the_pending_forwarding_lifecycle() {
        for (confirmed, transferred) in [(false, false), (true, false), (true, true)] {
            let clock = Arc::new(LifecycleClock(AtomicU64::new(10)));
            let observer = Arc::new(RecordingLifecycleObserver::default());
            let abandons = Arc::new(AtomicUsize::new(0));
            let mut terminal = ForwardingTerminalOwner::new(PendingTerminal {
                abandons: Arc::clone(&abandons),
            })
            .with_lifecycle(HttpTerminalLifecycle::new(clock.clone(), observer.clone()));
            let failure = DownstreamReadFailure::default();
            terminal.read_failure = Some(failure.clone());
            if transferred {
                terminal
                    .take_lifecycle()
                    .unwrap()
                    .close(HttpTerminalCause::Completed);
            }
            if confirmed {
                failure.confirm();
            }
            clock.0.store(15, Ordering::SeqCst);
            drop(terminal);
            assert_eq!(abandons.load(Ordering::SeqCst), 1);
            let records = observer.0.lock().unwrap();
            if transferred {
                assert_eq!(
                    *records,
                    [TerminalLifecycleReport::Http {
                        cause: HttpTerminalCause::Completed,
                        age: Duration::ZERO,
                    }]
                );
            } else if confirmed {
                assert_eq!(
                    *records,
                    [TerminalLifecycleReport::Http {
                        cause: HttpTerminalCause::Cancelled,
                        age: Duration::from_millis(5),
                    }]
                );
            } else {
                assert!(records.is_empty());
            }
        }
    }

    struct PendingTerminal {
        abandons: Arc<AtomicUsize>,
    }

    impl ForwardingTerminal for PendingTerminal {
        fn finish(
            &mut self,
            _outcome: ForwardingTerminalOutcome,
        ) -> BoxFuture<'static, Result<(), RuntimeError>> {
            Box::pin(std::future::pending())
        }

        fn abandon(&mut self) {
            self.abandons.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn foreign_resource_binding_fails_before_parts_transfer() {
        let expected_identity = SnapshotIdentity::new();
        let foreign_identity = SnapshotIdentity::new();
        let request_binding = RequestBinding::from_bytes([3; 32]);
        let plan_binding = PlanBinding::from_bytes([4; 32]);
        let foreign = ForwardingResourceBinding {
            snapshot_identity: foreign_identity,
            request_binding,
            plan_binding,
        };
        let expected = ForwardingResourceBinding {
            snapshot_identity: expected_identity.clone(),
            request_binding,
            plan_binding,
        };
        let drops = Arc::new(AtomicUsize::new(0));
        let abandons = Arc::new(AtomicUsize::new(0));
        let resources = ForwardingResources {
            observation: None,
            admission: ForwardingAdmission {
                binding: foreign,
                response_body_accounting: Arc::new(crate::TestBodyStorageAccounting),
                _value: Box::new(DropCount(Arc::clone(&drops))),
            },
            retention: ForwardingRetention {
                binding: expected,
                _value: Box::new(DropCount(Arc::clone(&drops))),
            },
            cancellation: ForwardingCancellation::new(),
            terminal: ForwardingTerminalOwner::new(PendingTerminal {
                abandons: Arc::clone(&abandons),
            }),
            downstream_abort: None,
            loop_marker: None,
            credentials: None,
            upgrade_handshake: None,
            request_publication_owner: None,
        };
        assert!(matches!(
            resources.into_parts_for_binding(&expected_identity, request_binding, plan_binding),
            Err(RuntimeError::ForeignSnapshot)
        ));
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        assert_eq!(abandons.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn response_head_enforces_neutral_sanitized_shape() {
        let head = ForwardingResponseHead::ordinary(
            HttpVersion::Http11,
            200,
            vec![
                field("content-type", b"text/plain"),
                field("x-result", b"ok"),
            ],
        )
        .unwrap();
        assert_eq!(head.version(), HttpVersion::Http11);
        assert_eq!(head.status(), 200);
        assert_eq!(head.headers().len(), 2);

        assert!(matches!(
            ForwardingResponseHead::ordinary(HttpVersion::Http11, 199, Vec::new()),
            Err(RuntimeError::InvalidInput)
        ));
        assert!(matches!(
            ForwardingResponseHead::ordinary(
                HttpVersion::Http11,
                200,
                vec![field("connection", b"close")]
            ),
            Err(RuntimeError::InvalidInput)
        ));
        assert!(
            ForwardingResponseHead::switching_protocols(
                HttpVersion::Http11,
                101,
                vec![
                    field("connection", b"upgrade"),
                    field("upgrade", b"websocket")
                ],
                &UpgradeProtocol::new("websocket").unwrap(),
            )
            .is_ok()
        );
        assert!(matches!(
            ForwardingResponseHead::switching_protocols(
                HttpVersion::Http11,
                101,
                vec![field("connection", b"upgrade"), field("upgrade", b"h2c")],
                &UpgradeProtocol::new("websocket").unwrap(),
            ),
            Err(RuntimeError::InvalidInput)
        ));
    }
}
