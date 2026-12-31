//! Per-invocation cancellation tokens, deadlines, and the durable-section
//! marker exposed to receiver handlers.

use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use access_processor_protocol::{
    AcceptedScopeContract, ApplicabilityContext, ApplicabilityScopeBinding, Event, Invocation,
    NegotiatedSession, ProtocolError, Revision, Stage,
};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep_until};

/// Sticky cancellation flag with lost-wake-free waiting.
#[derive(Debug, Default)]
pub(crate) struct CancellationState {
    cancelled: AtomicBool,
    notify: Notify,
}

impl CancellationState {
    pub(crate) fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
        }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(crate) async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// Durable-section state of one active invocation.
#[derive(Debug)]
pub(crate) struct DurableState {
    ceiling: Option<Duration>,
    entered: AtomicBool,
    notify: Notify,
}

impl DurableState {
    pub(crate) fn new(ceiling: Option<Duration>) -> Self {
        Self {
            ceiling,
            entered: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    pub(crate) const fn ceiling(&self) -> Option<Duration> {
        self.ceiling
    }

    pub(crate) fn entered(&self) -> bool {
        self.entered.load(Ordering::Acquire)
    }

    fn enter(&self) -> bool {
        if self.ceiling.is_none() {
            return false;
        }
        if !self.entered.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
        }
        true
    }

    pub(crate) async fn wait_entered(&self) {
        loop {
            let notified = self.notify.notified();
            if self.entered() {
                return;
            }
            notified.await;
        }
    }
}

/// The invocation's binding grants no finalization, so it has no protected
/// durable section.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurableSectionRefused;

impl Display for DurableSectionRefused {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("invocation grants no durable section")
    }
}

impl Error for DurableSectionRefused {}

/// Per-invocation local deadline, sticky cancellation, and durable-section
/// marker handed to receiver handlers.
#[derive(Clone)]
pub struct InvocationContext {
    session: Arc<NegotiatedSession>,
    pending: Arc<PendingIdentity>,
    deadline: Option<Instant>,
    cancellation: Arc<CancellationState>,
    durable: Arc<DurableState>,
}

struct PendingIdentity {
    binding_id: String,
    event_id: String,
    operation_id: String,
    exchange_id: String,
    chain_execution_id: Option<String>,
    step_id: Option<String>,
    event: Event,
    stage: Stage,
    sequence: Option<u64>,
    policy_generation: u64,
    current_revision: Option<Revision>,
    applicability: Option<ApplicabilityContext>,
}

impl PendingIdentity {
    fn new(invocation: &Invocation) -> Self {
        Self {
            binding_id: invocation.binding_id.clone(),
            event_id: invocation.event_id.clone(),
            operation_id: invocation.operation_id.clone(),
            exchange_id: invocation.exchange_id.clone(),
            chain_execution_id: invocation.chain_execution_id.clone(),
            step_id: invocation.step_id.clone(),
            event: invocation.event,
            stage: invocation.stage,
            sequence: invocation.sequence,
            policy_generation: invocation.policy_generation,
            current_revision: invocation.current_revision.clone(),
            applicability: invocation.applicability.clone(),
        }
    }

    fn matches(&self, invocation: &Invocation) -> bool {
        self.binding_id == invocation.binding_id
            && self.event_id == invocation.event_id
            && self.operation_id == invocation.operation_id
            && self.exchange_id == invocation.exchange_id
            && self.chain_execution_id == invocation.chain_execution_id
            && self.step_id == invocation.step_id
            && self.event == invocation.event
            && self.stage == invocation.stage
            && self.sequence == invocation.sequence
            && self.policy_generation == invocation.policy_generation
            && self.current_revision == invocation.current_revision
            && self.applicability == invocation.applicability
    }
}

impl fmt::Debug for InvocationContext {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InvocationContext")
            .field("binding_id", &self.binding_id())
            .field("has_payload_profile", &self.payload_profile().is_some())
            .field("has_scope_contract", &self.scope_contract().is_some())
            .field("selected_header_count", &self.selected_headers().len())
            .field("has_deadline", &self.deadline.is_some())
            .field("cancelled", &self.cancellation.is_cancelled())
            .field("durable", &self.durable.entered())
            .finish_non_exhaustive()
    }
}

impl InvocationContext {
    pub(crate) fn new(
        session: Arc<NegotiatedSession>,
        invocation: &Invocation,
        deadline: Option<Instant>,
        cancellation: Arc<CancellationState>,
        durable: Arc<DurableState>,
    ) -> Self {
        Self {
            session,
            pending: Arc::new(PendingIdentity::new(invocation)),
            deadline,
            cancellation,
            durable,
        }
    }

    /// Returns the stable logical session-family identifier.
    ///
    /// Unlike the physical session identifier, this value is preserved across
    /// reconnects and can therefore safely scope prepared operation state.
    #[must_use]
    pub fn session_family_id(&self) -> &str {
        &self.session.session.family_id
    }

    /// Returns the exact negotiated binding identifier.
    #[must_use]
    pub fn binding_id(&self) -> &str {
        &self.pending.binding_id
    }

    /// Returns the caller-owned enforcement of the negotiated active binding.
    /// Passive observation bindings have no enforcement and return `Enforce`.
    /// Receivers must still return their normal checked decisions in audit mode.
    #[must_use]
    pub fn enforcement(&self) -> access_processor_protocol::Enforcement {
        self.session
            .binding(self.binding_id())
            .and_then(access_processor_protocol::Binding::active)
            .map_or(access_processor_protocol::Enforcement::Enforce, |binding| {
                binding.enforcement
            })
    }

    /// Returns the exact configured payload profile admitted for this
    /// binding, if it carries profiled content.
    #[must_use]
    pub fn payload_profile(&self) -> Option<&str> {
        self.session
            .binding(self.binding_id())
            .and_then(access_processor_protocol::Binding::payload_profile)
    }

    /// Returns the canonical selected-header names admitted for this binding.
    #[must_use]
    pub fn selected_headers(&self) -> &[String] {
        self.session
            .binding(self.binding_id())
            .map_or(&[], access_processor_protocol::Binding::selected_headers)
    }

    /// Returns the receiver-owned applicability contract pinned to this call.
    ///
    /// Scoped metadata classifiers and content targets share the same immutable
    /// contract. Exact active bindings and observers return `None`.
    #[must_use]
    pub fn scope_contract(&self) -> Option<&AcceptedScopeContract> {
        self.applicability_scope().map(|(_, contract)| contract)
    }

    /// Returns only the applicability scope and receiver contract pinned to this invocation.
    #[must_use]
    pub fn applicability_scope(
        &self,
    ) -> Option<(&ApplicabilityScopeBinding, &AcceptedScopeContract)> {
        let context = self.pending.applicability.as_ref()?;
        let scope = self.session.scope_for_binding(&self.pending.binding_id)?;
        let contract = self.session.scope_contract(&context.scope_binding_id)?;
        (scope.id == context.scope_binding_id
            && contract.receiver_policy_generation == context.receiver_policy_generation)
            .then_some((scope, contract))
    }

    pub(crate) fn validate_pending(&self, invocation: &Invocation) -> Result<(), crate::SdkError> {
        if !self.pending.matches(invocation) {
            return Err(ProtocolError::IdentityMismatch.into());
        }
        if self.is_cancelled()
            || self
                .deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(crate::SdkError::Closed);
        }
        Ok(())
    }

    pub(crate) fn session(&self) -> &NegotiatedSession {
        &self.session
    }

    /// Returns the local monotonic deadline derived from the invocation's
    /// remaining budget, if it carried one.
    #[must_use]
    pub const fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Reports whether peer or shutdown cancellation has become sticky.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    /// Marks the start of the handler's irreversible durable work.
    ///
    /// From this call until the handler returns, cancellation and the
    /// invocation deadline no longer drop the handler future; the SDK answers
    /// the peer on its behalf if the deadline expires, and detaches the
    /// future while retaining its admission permits when the binding's
    /// `max_durable_section_ms` ceiling is exceeded. Cancellation remains
    /// observable through [`AccessCancellation`].
    ///
    /// # Errors
    ///
    /// Returns [`DurableSectionRefused`] when the invocation's allowed set
    /// grants no finalization; the handler then stays cancellable.
    pub fn enter_durable_section(&self) -> Result<(), DurableSectionRefused> {
        if self.durable.enter() {
            Ok(())
        } else {
            Err(DurableSectionRefused)
        }
    }

    /// Reports whether the handler has entered its durable section.
    #[must_use]
    pub fn in_durable_section(&self) -> bool {
        self.durable.entered()
    }
}

impl AccessCancellation for InvocationContext {
    fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
        Box::pin(self.cancellation.wait())
    }
}

/// Sleeps until `deadline`, or forever when there is none.
pub(crate) async fn sleep_opt(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => std::future::pending::<()>().await,
    }
}
