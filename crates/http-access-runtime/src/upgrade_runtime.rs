use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot};
use tokio::task::{AbortHandle, Id as TaskId, JoinHandle, JoinSet};
use tokio::time::Instant;

use flate2::Decompress;
use http_access_redaction::{RedactionLimits, RedactionProfile, RedactionProjection};
use http_access_types::{ForwardingPlan, PlanBinding, UpgradePolicy};
use zeroize::Zeroizing;

pub(crate) use crate::UpgradeTerminalCause;
use crate::forwarding_resources::SharedForwardingObservation;
use crate::{
    ForwardingAdmission, ForwardingCancellation, ForwardingDeliveryOutcome, ForwardingRetention,
    ForwardingSourceOutcome, ForwardingTerminalOutcome, ForwardingTerminalOwner, HttpTerminalCause,
    UpgradeMessageLimits, UpgradeMessageObservations, UpgradeMessageProcessing,
};

// flate2 1.1.9 with rust_backend uses miniz_oxide 0.8.9. Its Decompress owns
// one boxed InflateState whose complete payload is 43,296 bytes on every
// supported 64-bit target. The dependency-shape gate pins and verifies both
// packages before this reservation authority can be changed.
pub(crate) const WEBSOCKET_INFLATE_STATE_BYTES: usize = 43_296;
const WEBSOCKET_CONTROL_PAYLOAD_BYTES: usize = 125;

const ENTRY_OPEN: u8 = 0;
const ENTRY_CLOSING: u8 = 1;
const ENTRY_CLOSED: u8 = 2;
const ENTRY_CLOSE_REQUESTED: u8 = 3;
const ENTRY_CLOSE_WAITING_SETUP: u8 = 4;
const SETUP_IDLE: u8 = 0;
const SETUP_POLLING: u8 = 1;
const SETUP_SUCCEEDED: u8 = 2;
const DEFAULT_ENTRY_CLEANUP_GRACE: Duration = Duration::from_secs(1);

type UpgradeSetupTask =
    Pin<Box<dyn Future<Output = Result<UpgradeRelayPair, UpgradeTerminalCause>> + Send + 'static>>;
type UpgradeSetupBuilder =
    Box<dyn FnOnce(UpgradedStreamSnapshot) -> UpgradeSetupTask + Send + 'static>;
type UpgradeRelayTask = Pin<Box<dyn Future<Output = UpgradeTerminalCause> + Send + 'static>>;
type UpgradeTerminalSignalTask = Pin<Box<dyn Future<Output = UpgradeRelaySignal> + Send + 'static>>;

enum UpgradeRelaySignal {
    HalfClosed,
    Terminal(UpgradeTerminalCause),
}
type UpgradeRawTeardownTask = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
type UpgradeRawTeardownBuilder =
    Box<dyn FnOnce(UpgradeRawTeardownSignal) -> UpgradeRawTeardownTask + Send + 'static>;
type UpgradeTerminalTask = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
type UpgradeTerminalBuilder =
    Box<dyn FnOnce(UpgradeTerminalCause) -> UpgradeTerminalTask + Send + 'static>;

/// Static limits for the one process-owned upgrade runtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UpgradeRuntimeLimits {
    max_active_upgrades: usize,
    max_fixed_upgrade_buffer_bytes: usize,
    relay_buffer_bytes: usize,
    max_upgrade_lifetime: Duration,
    cleanup_grace: Duration,
}

impl UpgradeRuntimeLimits {
    /// Creates immutable process limits. Validation occurs at activation.
    #[must_use]
    pub fn new(
        max_active_upgrades: usize,
        max_fixed_upgrade_buffer_bytes: usize,
        relay_buffer_bytes: usize,
        max_upgrade_lifetime: Duration,
    ) -> Self {
        Self {
            max_active_upgrades,
            max_fixed_upgrade_buffer_bytes,
            relay_buffer_bytes,
            max_upgrade_lifetime,
            cleanup_grace: DEFAULT_ENTRY_CLEANUP_GRACE,
        }
    }

    /// Returns the maximum number of admitted upgrades.
    #[must_use]
    pub fn max_active_upgrades(self) -> usize {
        self.max_active_upgrades
    }

    /// Returns the aggregate fixed upgrade-buffer capacity.
    #[must_use]
    pub fn max_fixed_upgrade_buffer_bytes(self) -> usize {
        self.max_fixed_upgrade_buffer_bytes
    }

    /// Returns the exact size of each directional relay buffer.
    #[must_use]
    pub fn relay_buffer_bytes(self) -> usize {
        self.relay_buffer_bytes
    }

    /// Returns the absolute post-commit stream lifetime.
    #[must_use]
    pub fn max_upgrade_lifetime(self) -> Duration {
        self.max_upgrade_lifetime
    }

    #[cfg(test)]
    fn with_cleanup_grace(mut self, cleanup_grace: Duration) -> Self {
        self.cleanup_grace = cleanup_grace;
        self
    }
}

/// Stage at which a shared upgrade resource admission failed.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum UpgradeAdmissionStage {
    /// Upgrade ownership was being acquired before the switching-protocols response.
    Upgrade,
    /// A protected client-to-upstream WebSocket message was beginning after upgrade.
    ProtectedWebSocketMessage,
}

/// Resource that limited one shared upgrade admission.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum UpgradeLimitingResource {
    /// Active upgrade slots.
    ActiveUpgrades,
    /// Fixed relay, control-frame, matcher, and codec memory.
    FixedUpgradeBufferBytes,
    /// Active protected-message slots.
    ProtectedWebSocketMessages,
    /// Actual protected-message allocation capacity.
    ProtectedWebSocketMessageBytes,
    /// The process allocator rejected an otherwise admitted allocation.
    Allocator,
}

/// Scope of one shared upgrade resource limit.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum UpgradeResourceScope {
    /// Process-wide capacity.
    Global,
    /// Capacity isolated to the request's opaque quota subject.
    QuotaSubject,
}

/// Unit used by one shared upgrade denial snapshot.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum UpgradeResourceUnit {
    /// Counted upgrades.
    Upgrades,
    /// Counted protected messages.
    Messages,
    /// Allocation bytes.
    Bytes,
}

/// Atomic numeric snapshot from a failed shared upgrade admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UpgradeAdmissionDenial {
    stage: UpgradeAdmissionStage,
    resource: UpgradeLimitingResource,
    scope: UpgradeResourceScope,
    current_usage: Option<usize>,
    configured_limit: Option<usize>,
    requested: usize,
    unit: UpgradeResourceUnit,
}

impl UpgradeAdmissionDenial {
    /// Constructs one sanitized denial fact. Product identity and policy context stay outside it.
    #[must_use]
    pub const fn new(
        stage: UpgradeAdmissionStage,
        resource: UpgradeLimitingResource,
        scope: UpgradeResourceScope,
        current_usage: usize,
        configured_limit: usize,
        requested: usize,
        unit: UpgradeResourceUnit,
    ) -> Self {
        Self {
            stage,
            resource,
            scope,
            current_usage: Some(current_usage),
            configured_limit: Some(configured_limit),
            requested,
            unit,
        }
    }

    /// Constructs a denial for allocator unavailability, which has no live
    /// configured-capacity snapshot.
    #[must_use]
    pub const fn allocator_unavailable(stage: UpgradeAdmissionStage, requested: usize) -> Self {
        Self {
            stage,
            resource: UpgradeLimitingResource::Allocator,
            scope: UpgradeResourceScope::Global,
            current_usage: None,
            configured_limit: None,
            requested,
            unit: UpgradeResourceUnit::Bytes,
        }
    }

    /// Returns the admission lifecycle stage.
    #[must_use]
    pub const fn stage(self) -> UpgradeAdmissionStage {
        self.stage
    }
    /// Returns the limiting resource.
    #[must_use]
    pub const fn resource(self) -> UpgradeLimitingResource {
        self.resource
    }
    /// Returns the limiting scope.
    #[must_use]
    pub const fn scope(self) -> UpgradeResourceScope {
        self.scope
    }
    /// Returns usage observed by the failed atomic operation, or `None` when
    /// the process allocator has no configured-capacity snapshot.
    #[must_use]
    pub const fn current_usage(self) -> Option<usize> {
        self.current_usage
    }
    /// Returns the configured limit, or `None` for process allocator
    /// unavailability.
    #[must_use]
    pub const fn configured_limit(self) -> Option<usize> {
        self.configured_limit
    }
    /// Returns the requested increment.
    #[must_use]
    pub const fn requested(self) -> usize {
        self.requested
    }
    /// Returns the unit for usage, limit, and request.
    #[must_use]
    pub const fn unit(self) -> UpgradeResourceUnit {
        self.unit
    }
}

/// Exact byte authority retained for one admitted protected WebSocket message.
///
/// Implementations are pinned to both the process pool and the request's opaque
/// quota subject. They must charge before allocation and release without
/// blocking or panicking.
pub trait UpgradeMessageAccounting: Send + Sync {
    /// Charges exact allocation capacity and shared accounting overhead.
    ///
    /// # Errors
    ///
    /// Returns the exact limiting snapshot when the charge cannot commit.
    fn try_charge(&self, bytes: usize) -> Result<(), UpgradeAdmissionDenial>;
    /// Releases one previously successful charge exactly once.
    fn release(&self, bytes: usize);
}

/// Product-supplied admission authority pinned to one opaque quota subject.
pub trait UpgradeResourceAdmission: Send + Sync {
    /// Acquires the per-subject upgrade slot retained through upgrade completion.
    ///
    /// # Errors
    ///
    /// Returns the exact limiting snapshot when the slot cannot be acquired.
    fn try_acquire_upgrade(&self) -> Result<Box<dyn Send>, UpgradeAdmissionDenial>;
    /// Acquires the global and per-subject protected-message slots.
    ///
    /// # Errors
    ///
    /// Returns the exact limiting snapshot when either slot cannot be acquired.
    fn try_begin_protected_message(
        &self,
    ) -> Result<Box<dyn UpgradeMessageAccounting>, UpgradeAdmissionDenial>;
}

/// Product hook for sanitized denials, carrying any private diagnostic context internally.
pub trait UpgradeAdmissionObserver: Send + Sync {
    /// Observes one exact, closed denial snapshot. Implementations must not block or panic.
    fn admission_denied(&self, denial: UpgradeAdmissionDenial);
}

/// Exact fixed working-set projection for one admitted upgrade.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::struct_field_names,
    reason = "public getters use explicit byte units"
)]
pub struct UpgradeFixedBufferProjection {
    relay_buffer_bytes: usize,
    control_buffer_bytes: usize,
    matcher_scratch_bytes: usize,
    codec_workspace_bytes: usize,
    total_bytes: usize,
}

impl UpgradeFixedBufferProjection {
    /// Derives the runtime's fixed projection from one directional relay size
    /// and the optional protected WebSocket redaction, active-processing, and
    /// passive-observation features.
    ///
    /// # Errors
    ///
    /// Returns an overflow error when the fixed components cannot be summed.
    pub fn new(
        directional_relay_buffer_bytes: usize,
        wire_redaction: Option<&RedactionProfile>,
        message_processing: Option<UpgradeMessageLimits>,
        message_observation: Option<UpgradeMessageLimits>,
    ) -> Result<Self, UpgradeFixedBufferProjectionError> {
        let relay_buffer_bytes = directional_relay_buffer_bytes
            .checked_mul(2)
            .ok_or(UpgradeFixedBufferProjectionError::Overflow)?;
        let fixed = UpgradeFixedProjection::from_features(
            wire_redaction,
            message_processing,
            message_observation,
        )
        .map_err(|_| UpgradeFixedBufferProjectionError::Overflow)?;
        let total_bytes = relay_buffer_bytes
            .checked_add(fixed.total_bytes)
            .ok_or(UpgradeFixedBufferProjectionError::Overflow)?;
        Ok(Self {
            relay_buffer_bytes,
            control_buffer_bytes: fixed.client_control + fixed.server_control,
            matcher_scratch_bytes: fixed.matcher_scratch,
            codec_workspace_bytes: fixed.codec_workspace,
            total_bytes,
        })
    }

    /// Derives the activation-time upper bound from compiler-checked redaction
    /// and logical-message processing or observation features before external
    /// literals resolve.
    ///
    /// # Errors
    ///
    /// Returns an overflow error when the fixed components cannot be summed.
    pub fn new_projected(
        directional_relay_buffer_bytes: usize,
        wire_redaction: Option<(RedactionLimits, RedactionProjection)>,
        message_processing: Option<UpgradeMessageLimits>,
        message_observation: Option<UpgradeMessageLimits>,
    ) -> Result<Self, UpgradeFixedBufferProjectionError> {
        let websocket_processing = wire_redaction.is_some()
            || message_processing.is_some()
            || message_observation.is_some();
        Self::from_components(
            directional_relay_buffer_bytes,
            if websocket_processing {
                WEBSOCKET_CONTROL_PAYLOAD_BYTES
                    .checked_mul(2)
                    .ok_or(UpgradeFixedBufferProjectionError::Overflow)?
            } else {
                0
            },
            wire_redaction.map_or(0, |(_, projection)| projection.matcher_scratch_bytes()),
            if wire_redaction.is_some_and(|(limits, _)| limits.allow_permessage_deflate())
                || message_processing.is_some_and(UpgradeMessageLimits::allow_permessage_deflate)
                || message_observation.is_some_and(UpgradeMessageLimits::allow_permessage_deflate)
            {
                WEBSOCKET_INFLATE_STATE_BYTES * if message_processing.is_some() { 3 } else { 1 }
            } else {
                0
            },
        )
    }

    fn from_components(
        directional_relay_buffer_bytes: usize,
        control_buffer_bytes: usize,
        matcher_scratch_bytes: usize,
        codec_workspace_bytes: usize,
    ) -> Result<Self, UpgradeFixedBufferProjectionError> {
        let relay_buffer_bytes = directional_relay_buffer_bytes
            .checked_mul(2)
            .ok_or(UpgradeFixedBufferProjectionError::Overflow)?;
        let total_bytes = [
            relay_buffer_bytes,
            control_buffer_bytes,
            matcher_scratch_bytes,
            codec_workspace_bytes,
        ]
        .into_iter()
        .try_fold(0usize, usize::checked_add)
        .ok_or(UpgradeFixedBufferProjectionError::Overflow)?;
        Ok(Self {
            relay_buffer_bytes,
            control_buffer_bytes,
            matcher_scratch_bytes,
            codec_workspace_bytes,
            total_bytes,
        })
    }

    /// Returns fixed bytes for both directional relay buffers.
    #[must_use]
    pub const fn relay_buffer_bytes(self) -> usize {
        self.relay_buffer_bytes
    }
    /// Returns fixed client and server control-frame bytes.
    #[must_use]
    pub const fn control_buffer_bytes(self) -> usize {
        self.control_buffer_bytes
    }
    /// Returns fixed matcher scratch bytes.
    #[must_use]
    pub const fn matcher_scratch_bytes(self) -> usize {
        self.matcher_scratch_bytes
    }
    /// Returns fixed compression codec workspace bytes.
    #[must_use]
    pub const fn codec_workspace_bytes(self) -> usize {
        self.codec_workspace_bytes
    }
    /// Returns the complete fixed per-upgrade working set.
    #[must_use]
    pub const fn total_bytes(self) -> usize {
        self.total_bytes
    }
}

/// Failure to derive an addressable fixed upgrade working set.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum UpgradeFixedBufferProjectionError {
    /// Fixed component arithmetic overflowed addressable capacity.
    #[error("the fixed upgrade working-set projection overflowed")]
    Overflow,
}

/// Checked immutable upgrade intent for one exact forwarding plan.
///
/// The fixed projection is derived from the bound shared profile. Variable
/// protected-message allocations are admitted separately when they occur.
pub struct UpgradeAdmissionPlan {
    plan_binding: PlanBinding,
    protocol: UpgradePolicy,
    wire_redaction: Option<RedactionProfile>,
    message_processing: Option<UpgradeMessageProcessing>,
    message_observations: Option<UpgradeMessageObservations>,
    fixed_projection: UpgradeFixedProjection,
    resources: Arc<dyn UpgradeResourceAdmission>,
    observer: Arc<dyn UpgradeAdmissionObserver>,
    idle_timeout: Duration,
}

impl fmt::Debug for UpgradeAdmissionPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UpgradeAdmissionPlan")
            .field("plan_binding", &self.plan_binding)
            .field("protocol", &self.protocol)
            .field("wire_redaction", &self.wire_redaction.is_some())
            .field("message_processing", &self.message_processing.is_some())
            .field("message_observations", &self.message_observations.is_some())
            .field("fixed_bytes", &self.fixed_projection.total_bytes)
            .field("idle_timeout", &self.idle_timeout)
            .finish_non_exhaustive()
    }
}

impl UpgradeAdmissionPlan {
    /// Derives the complete upgrade admission capability from one checked plan.
    ///
    /// The resolved profile must exactly match the plan's redaction reference;
    /// callers cannot combine a plan binding with foreign wire policy.
    ///
    /// # Errors
    ///
    /// Returns a closed error when upgrade policy, redaction identity, timeout,
    /// or mandatory working-set projection is invalid.
    pub fn new(
        plan: &ForwardingPlan,
        wire_redaction: Option<RedactionProfile>,
        message_processing: Option<UpgradeMessageProcessing>,
        message_observations: Option<UpgradeMessageObservations>,
        resources: Arc<dyn UpgradeResourceAdmission>,
        observer: Arc<dyn UpgradeAdmissionObserver>,
    ) -> Result<Self, UpgradeAdmissionPlanError> {
        let resolved_reference = wire_redaction.as_ref().map(RedactionProfile::reference);
        if plan.redaction() != resolved_reference {
            return Err(UpgradeAdmissionPlanError::RedactionMismatch);
        }
        if message_processing.as_ref().is_some_and(|processing| {
            !processing.belongs_to(plan.snapshot_identity())
                || processing.generation() != plan.provenance().generation()
                || !matches!(plan.upgrade(), UpgradePolicy::WebSocket)
        }) {
            return Err(UpgradeAdmissionPlanError::MessageProcessingMismatch);
        }
        if message_observations.as_ref().is_some_and(|observations| {
            observations.iter().any(|observation| {
                !observation.belongs_to(plan.snapshot_identity())
                    || observation.generation() != plan.provenance().generation()
            }) || !matches!(plan.upgrade(), UpgradePolicy::WebSocket)
        }) {
            return Err(UpgradeAdmissionPlanError::MessageObservationMismatch);
        }
        Self::build(
            plan.binding(),
            plan.upgrade().clone(),
            wire_redaction,
            message_processing,
            message_observations,
            resources,
            observer,
            Duration::from_millis(plan.timeouts().upgrade_idle_ms()),
        )
    }

    pub(crate) fn wire_redaction(&self) -> Option<&RedactionProfile> {
        self.wire_redaction.as_ref()
    }

    pub(crate) fn message_processing_limits(&self) -> Option<UpgradeMessageLimits> {
        self.message_processing
            .as_ref()
            .map(UpgradeMessageProcessing::limits)
    }

    #[cfg(test)]
    pub(crate) fn from_checked_parts(
        plan_binding: PlanBinding,
        protocol: UpgradePolicy,
        wire_redaction: Option<RedactionProfile>,
        idle_timeout: Duration,
    ) -> Result<Self, UpgradeAdmissionPlanError> {
        Self::build(
            plan_binding,
            protocol,
            wire_redaction,
            None,
            None,
            Arc::new(UnmeteredUpgradeResources),
            Arc::new(IgnoreUpgradeDenials),
            idle_timeout,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        plan_binding: PlanBinding,
        protocol: UpgradePolicy,
        wire_redaction: Option<RedactionProfile>,
        message_processing: Option<UpgradeMessageProcessing>,
        message_observations: Option<UpgradeMessageObservations>,
        resources: Arc<dyn UpgradeResourceAdmission>,
        observer: Arc<dyn UpgradeAdmissionObserver>,
        idle_timeout: Duration,
    ) -> Result<Self, UpgradeAdmissionPlanError> {
        if matches!(protocol, UpgradePolicy::Deny) {
            return Err(UpgradeAdmissionPlanError::UpgradeDenied);
        }
        if matches!(protocol, UpgradePolicy::Opaque(_))
            && (wire_redaction.is_some()
                || message_processing.is_some()
                || message_observations.is_some())
        {
            return Err(UpgradeAdmissionPlanError::OpaqueWireRedaction);
        }
        if idle_timeout.is_zero() {
            return Err(UpgradeAdmissionPlanError::ZeroIdleTimeout);
        }
        let fixed_projection = UpgradeFixedProjection::from_features(
            wire_redaction.as_ref(),
            message_processing
                .as_ref()
                .map(UpgradeMessageProcessing::limits),
            message_observations
                .as_ref()
                .map(UpgradeMessageObservations::projection_limits),
        )?;
        Ok(Self {
            plan_binding,
            protocol,
            wire_redaction,
            message_processing,
            message_observations,
            fixed_projection,
            resources,
            observer,
            idle_timeout,
        })
    }

    pub(crate) fn plan_binding(&self) -> PlanBinding {
        self.plan_binding
    }

    pub(crate) fn protocol(&self) -> &UpgradePolicy {
        &self.protocol
    }

    #[cfg(test)]
    fn fixed_bytes(&self) -> usize {
        self.fixed_projection.total_bytes
    }
}

#[derive(Clone, Copy, Debug)]
struct UpgradeFixedProjection {
    matcher_scratch: usize,
    client_control: usize,
    server_control: usize,
    codec_workspace: usize,
    total_bytes: usize,
}

impl UpgradeFixedProjection {
    fn from_features(
        profile: Option<&RedactionProfile>,
        message_processing: Option<UpgradeMessageLimits>,
        message_observation: Option<UpgradeMessageLimits>,
    ) -> Result<Self, UpgradeAdmissionPlanError> {
        let websocket_processing =
            profile.is_some() || message_processing.is_some() || message_observation.is_some();
        let codec_workspace = if profile
            .is_some_and(|profile| profile.limits().allow_permessage_deflate())
            || message_processing.is_some_and(UpgradeMessageLimits::allow_permessage_deflate)
            || message_observation.is_some_and(UpgradeMessageLimits::allow_permessage_deflate)
        {
            WEBSOCKET_INFLATE_STATE_BYTES * if message_processing.is_some() { 3 } else { 1 }
        } else {
            0
        };
        let matcher_scratch =
            profile.map_or(0, |profile| profile.metrics().matcher_scratch_bytes());
        let control_bytes = if websocket_processing {
            WEBSOCKET_CONTROL_PAYLOAD_BYTES
        } else {
            0
        };
        let total_bytes = [
            matcher_scratch,
            control_bytes,
            control_bytes,
            codec_workspace,
        ]
        .into_iter()
        .try_fold(0usize, usize::checked_add)
        .ok_or(UpgradeAdmissionPlanError::FixedProjectionOverflow)?;
        Ok(Self {
            matcher_scratch,
            client_control: control_bytes,
            server_control: control_bytes,
            codec_workspace,
            total_bytes,
        })
    }
}

#[cfg(test)]
struct UnmeteredUpgradeResources;

#[cfg(test)]
struct UnmeteredMessageAccounting;

#[cfg(test)]
impl UpgradeResourceAdmission for UnmeteredUpgradeResources {
    fn try_acquire_upgrade(&self) -> Result<Box<dyn Send>, UpgradeAdmissionDenial> {
        Ok(Box::new(()))
    }

    fn try_begin_protected_message(
        &self,
    ) -> Result<Box<dyn UpgradeMessageAccounting>, UpgradeAdmissionDenial> {
        Ok(Box::new(UnmeteredMessageAccounting))
    }
}

#[cfg(test)]
impl UpgradeMessageAccounting for UnmeteredMessageAccounting {
    fn try_charge(&self, _bytes: usize) -> Result<(), UpgradeAdmissionDenial> {
        Ok(())
    }
    fn release(&self, _bytes: usize) {}
}

#[cfg(test)]
struct IgnoreUpgradeDenials;

#[cfg(test)]
impl UpgradeAdmissionObserver for IgnoreUpgradeDenials {
    fn admission_denied(&self, _denial: UpgradeAdmissionDenial) {}
}

/// Closed reasons an upgrade admission plan could not be derived.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum UpgradeAdmissionPlanError {
    /// The resolved profile does not match the checked forwarding plan.
    #[error("the resolved redaction profile does not match the forwarding plan")]
    RedactionMismatch,
    /// The processing epoch does not match the checked WebSocket plan.
    #[error("the receiver processing epoch does not match the forwarding plan")]
    MessageProcessingMismatch,
    /// The passive observation epoch or direction conflicts with the checked
    /// WebSocket plan.
    #[error("the passive message observation does not match the forwarding plan")]
    MessageObservationMismatch,
    /// The checked forwarding plan denies upgrades.
    #[error("the forwarding plan denies upgrades")]
    UpgradeDenied,
    /// The checked upgrade-idle timeout is zero.
    #[error("the upgrade idle timeout must be positive")]
    ZeroIdleTimeout,
    /// Opaque upgrades cannot apply WebSocket wire redaction.
    #[error("wire redaction is supported only for WebSocket upgrades")]
    OpaqueWireRedaction,
    /// The mandatory fixed working-set projection overflowed.
    #[error("the fixed upgrade working-set projection overflowed")]
    FixedProjectionOverflow,
}

struct UpgradeWorkingSet {
    client_to_upstream: Zeroizing<Vec<u8>>,
    upstream_to_client: Zeroizing<Vec<u8>>,
    wire: UpgradeWireArena,
    upgrade_lease: Box<dyn Send>,
}

pub(crate) struct UpgradeWireArena {
    client_control: Zeroizing<Vec<u8>>,
    server_control: Zeroizing<Vec<u8>>,
    matcher_scratch: UpgradeMatcherScratchAuthority,
    codec: UpgradeCodecAuthority,
    resources: Arc<dyn UpgradeResourceAdmission>,
    observer: Arc<dyn UpgradeAdmissionObserver>,
}

impl UpgradeWireArena {
    pub(crate) fn into_parts(self) -> UpgradeWireArenaParts {
        UpgradeWireArenaParts {
            client_control: self.client_control,
            server_control: self.server_control,
            matcher_scratch: self.matcher_scratch,
            codec: self.codec,
            resources: self.resources,
            observer: self.observer,
        }
    }
}

pub(crate) struct UpgradeWireArenaParts {
    pub(crate) client_control: Zeroizing<Vec<u8>>,
    pub(crate) server_control: Zeroizing<Vec<u8>>,
    pub(crate) matcher_scratch: UpgradeMatcherScratchAuthority,
    pub(crate) codec: UpgradeCodecAuthority,
    pub(crate) resources: Arc<dyn UpgradeResourceAdmission>,
    pub(crate) observer: Arc<dyn UpgradeAdmissionObserver>,
}

/// Exact reservation authority retained with redaction-library scratch.
///
/// The library owns the allocation; this non-cloneable token proves that its
/// maximum live bytes were included in the stream reservation.
pub(crate) struct UpgradeMatcherScratchAuthority {
    bytes: usize,
    storage: UpgradeMatcherScratchStorage,
}

impl UpgradeMatcherScratchAuthority {
    pub(crate) const fn bytes(&self) -> usize {
        self.bytes
    }

    pub(crate) fn into_storage(self) -> UpgradeMatcherScratchStorage {
        self.storage
    }
}

pub(crate) struct UpgradeMatcherScratchStorage {
    pub(crate) starts: Zeroizing<Vec<usize>>,
    pub(crate) ends: Zeroizing<Vec<usize>>,
}

/// Exact reservation authority retained with compression-library state.
///
/// No duplicate arena buffer is allocated for memory owned by the codec.
pub(crate) struct UpgradeCodecAuthority {
    bytes: usize,
    decoders: [Option<Decompress>; 3],
}

impl UpgradeCodecAuthority {
    pub(crate) const fn bytes(&self) -> usize {
        self.bytes
    }

    pub(crate) fn into_decoders(self) -> [Option<Decompress>; 3] {
        self.decoders
    }
}

pub(crate) struct UpgradedStreamParts {
    pub(crate) wire_profile: Option<UpgradeWireProfile>,
    pub(crate) message_processing: Option<UpgradeMessageProcessing>,
    pub(crate) message_observations: Option<UpgradeMessageObservations>,
    pub(crate) activity: Arc<UpgradeActivity>,
    pub(crate) client_to_upstream: Zeroizing<Vec<u8>>,
    pub(crate) upstream_to_client: Zeroizing<Vec<u8>>,
    pub(crate) wire: UpgradeWireArena,
    pub(crate) upgrade_lease: Box<dyn Send>,
}

/// Non-cloneable proof that a protected wire profile came from the exact
/// admitted reservation.
pub(crate) struct UpgradeWireProfile {
    profile: RedactionProfile,
    _seal: UpgradeWireSeal,
}

struct UpgradeWireSeal;

impl UpgradeWireProfile {
    pub(crate) fn into_profile(self) -> RedactionProfile {
        self.profile
    }
}

/// Immutable state retained by an established stream.
///
/// Message processing, when configured, owns the exact receiver-processing
/// generation lease committed with this stream. No live registry is consulted
/// after upgrade establishment.
pub(crate) struct UpgradedStreamSnapshot {
    wire_profile: Option<UpgradeWireProfile>,
    message_processing: Option<UpgradeMessageProcessing>,
    message_observations: Option<UpgradeMessageObservations>,
    working_set: UpgradeWorkingSet,
    activity: Arc<UpgradeActivity>,
}

impl UpgradedStreamSnapshot {
    #[cfg(test)]
    pub(crate) fn wire_redaction(&self) -> Option<&RedactionProfile> {
        self.wire_profile.as_ref().map(|wire| &wire.profile)
    }

    pub(crate) fn into_parts(self) -> UpgradedStreamParts {
        UpgradedStreamParts {
            wire_profile: self.wire_profile,
            message_processing: self.message_processing,
            message_observations: self.message_observations,
            activity: self.activity,
            client_to_upstream: self.working_set.client_to_upstream,
            upstream_to_client: self.working_set.upstream_to_client,
            wire: self.working_set.wire,
            upgrade_lease: self.working_set.upgrade_lease,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(wire_redaction: Option<RedactionProfile>) -> Self {
        Self::for_test_full(
            wire_redaction,
            None,
            None,
            Arc::new(UnmeteredUpgradeResources),
            Arc::new(IgnoreUpgradeDenials),
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test_with_processing(
        wire_redaction: Option<RedactionProfile>,
        message_processing: UpgradeMessageProcessing,
    ) -> Self {
        Self::for_test_full(
            wire_redaction,
            Some(message_processing),
            None,
            Arc::new(UnmeteredUpgradeResources),
            Arc::new(IgnoreUpgradeDenials),
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test_with_processing_resources(
        wire_redaction: Option<RedactionProfile>,
        message_processing: UpgradeMessageProcessing,
        resources: Arc<dyn UpgradeResourceAdmission>,
        observer: Arc<dyn UpgradeAdmissionObserver>,
    ) -> Self {
        Self::for_test_full(
            wire_redaction,
            Some(message_processing),
            None,
            resources,
            observer,
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test_with_resources(
        wire_redaction: Option<RedactionProfile>,
        resources: Arc<dyn UpgradeResourceAdmission>,
        observer: Arc<dyn UpgradeAdmissionObserver>,
    ) -> Self {
        Self::for_test_full(wire_redaction, None, None, resources, observer)
    }

    #[cfg(test)]
    pub(crate) fn for_test_with_processing_and_observation(
        wire_redaction: Option<RedactionProfile>,
        message_processing: UpgradeMessageProcessing,
        message_observation: crate::UpgradeMessageObservation,
    ) -> Self {
        let mut input = crate::UpgradeMessageObservationsInput {
            client_source: None,
            client_effective: None,
            server_source: None,
            server_effective: None,
        };
        match (message_observation.direction(), message_observation.view()) {
            (
                crate::UpgradeMessageDirection::ClientToUpstream,
                crate::UpgradeMessageObservationView::Source,
            ) => input.client_source = Some(message_observation),
            (
                crate::UpgradeMessageDirection::ClientToUpstream,
                crate::UpgradeMessageObservationView::Effective,
            ) => input.client_effective = Some(message_observation),
            (
                crate::UpgradeMessageDirection::UpstreamToClient,
                crate::UpgradeMessageObservationView::Source,
            ) => input.server_source = Some(message_observation),
            (
                crate::UpgradeMessageDirection::UpstreamToClient,
                crate::UpgradeMessageObservationView::Effective,
            ) => input.server_effective = Some(message_observation),
        }
        let message_observations =
            UpgradeMessageObservations::new(input).expect("test observation matches its slot");
        Self::for_test_full(
            wire_redaction,
            Some(message_processing),
            Some(message_observations),
            Arc::new(UnmeteredUpgradeResources),
            Arc::new(IgnoreUpgradeDenials),
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test_with_observations(
        wire_redaction: Option<RedactionProfile>,
        message_observations: UpgradeMessageObservations,
    ) -> Self {
        Self::for_test_full(
            wire_redaction,
            None,
            Some(message_observations),
            Arc::new(UnmeteredUpgradeResources),
            Arc::new(IgnoreUpgradeDenials),
        )
    }

    #[cfg(test)]
    fn for_test_full(
        wire_redaction: Option<RedactionProfile>,
        message_processing: Option<UpgradeMessageProcessing>,
        message_observations: Option<UpgradeMessageObservations>,
        resources: Arc<dyn UpgradeResourceAdmission>,
        observer: Arc<dyn UpgradeAdmissionObserver>,
    ) -> Self {
        let plan = UpgradeAdmissionPlan::from_checked_parts(
            PlanBinding::from_bytes([0; 32]),
            UpgradePolicy::WebSocket,
            wire_redaction.clone(),
            Duration::from_secs(30),
        )
        .expect("test upgrade admission plan is valid");
        let plan = UpgradeAdmissionPlan::build(
            plan.plan_binding,
            plan.protocol,
            wire_redaction,
            message_processing,
            message_observations,
            resources,
            observer,
            plan.idle_timeout,
        )
        .expect("test upgrade resources are valid");
        let metadata = Reservation {
            bytes: 8 + plan.fixed_projection.total_bytes,
        };
        let upgrade_lease = plan
            .resources
            .try_acquire_upgrade()
            .expect("test upgrade admission succeeds");
        let reservation = allocate_reservation(
            UpgradeRuntimeLimits::new(1, usize::MAX, 4, Duration::from_secs(60)),
            metadata,
            plan,
            upgrade_lease,
        )
        .expect("test upgrade allocation succeeds");
        Self {
            wire_profile: reservation
                .plan
                .wire_redaction
                .map(|profile| UpgradeWireProfile {
                    profile,
                    _seal: UpgradeWireSeal,
                }),
            message_processing: reservation.plan.message_processing,
            message_observations: reservation.plan.message_observations,
            working_set: reservation.working_set,
            activity: Arc::new(UpgradeActivity::new()),
        }
    }
}

pub(crate) struct UpgradeActivity {
    sequence: std::sync::atomic::AtomicU64,
    idle: Mutex<UpgradeActivityIdle>,
    changed: Notify,
}

#[derive(Clone, Copy)]
struct UpgradeActivityIdle {
    idle_stop: Instant,
    idle_timeout: Duration,
    expired: bool,
}

impl UpgradeActivity {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_idle_deadline(
            Instant::now() + Duration::from_secs(60),
            Duration::from_secs(60),
        )
    }

    fn with_idle_deadline(idle_stop: Instant, idle_timeout: Duration) -> Self {
        Self {
            sequence: std::sync::atomic::AtomicU64::new(0),
            idle: Mutex::new(UpgradeActivityIdle {
                idle_stop,
                idle_timeout,
                expired: false,
            }),
            changed: Notify::new(),
        }
    }

    pub(crate) fn record(&self) {
        let now = Instant::now();
        let mut idle = lock(&self.idle);
        if idle.expired || now >= idle.idle_stop {
            idle.expired = true;
        } else if let Some(idle_stop) = now.checked_add(idle.idle_timeout) {
            idle.idle_stop = idle_stop;
        } else {
            idle.expired = true;
        }
        drop(idle);
        self.sequence.fetch_add(1, Ordering::Release);
        self.changed.notify_waiters();
    }

    pub(crate) fn sequence(&self) -> u64 {
        self.sequence.load(Ordering::Acquire)
    }

    fn idle_state(&self) -> UpgradeActivityIdle {
        *lock(&self.idle)
    }
}

impl fmt::Debug for UpgradedStreamSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UpgradedStreamSnapshot")
            .field("wire_redaction", &self.wire_profile.is_some())
            .field(
                "relay_buffer_bytes",
                &self.working_set.client_to_upstream.len(),
            )
            .finish_non_exhaustive()
    }
}

/// Cause-aware ownership adapter for downstream close, socket teardown, and
/// in-progress capture cancellation. Every established relay pair must provide
/// one, and only the entry coordinator invokes it.
pub(crate) struct UpgradeTerminalControl {
    raw_teardown_probe: Option<UpgradeRawTeardownBuilder>,
    established_close: UpgradeTerminalBuilder,
}

/// Single-use coordinator stop signal for one joinable raw transport owner.
pub(crate) struct UpgradeRawTeardownSignal(oneshot::Receiver<()>);

impl UpgradeRawTeardownSignal {
    pub(crate) async fn requested(self) {
        let _ = self.0.await;
    }
}

struct ActiveUpgradeTerminalControl {
    raw_teardown: RawTeardownOwner,
    relay_handoff: Option<oneshot::Sender<UpgradeRelayTask>>,
    relay_completion: Option<oneshot::Receiver<UpgradeTerminalCause>>,
    established_close: UpgradeTerminalBuilder,
}

struct RawTeardownOwner {
    stop: Option<oneshot::Sender<()>>,
    joined: Option<oneshot::Receiver<Result<(), tokio::task::JoinError>>>,
    abort: AbortHandle,
}

impl RawTeardownOwner {
    fn request_stop(&mut self) {
        let _ = self
            .stop
            .take()
            .expect("raw teardown task is stopped once")
            .send(());
    }

    async fn join_until(mut self, cutoff: Instant) -> Result<(), crate::RuntimeError> {
        if self.stop.is_some() {
            self.request_stop();
        }
        let mut joined = self
            .joined
            .take()
            .expect("raw teardown task is joined once");
        let joined = tokio::select! {
            biased;
            joined = &mut joined => joined,
            () = tokio::time::sleep_until(cutoff) => {
                self.abort.abort();
                joined.await
            }
        };
        match joined {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) if error.is_cancelled() => Ok(()),
            Ok(Err(_)) | Err(_) => Err(crate::RuntimeError::ServiceFailure),
        }
    }
}

impl Drop for RawTeardownOwner {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

impl UpgradeTerminalControl {
    pub(crate) fn new<Build, Task>(established_close: Build) -> Self
    where
        Build: FnOnce(UpgradeTerminalCause) -> Task + Send + 'static,
        Task: Future<Output = ()> + Send + 'static,
    {
        Self {
            raw_teardown_probe: None,
            established_close: Box::new(move |cause| Box::pin(established_close(cause))),
        }
    }

    #[cfg(test)]
    pub(crate) fn new_for_test<BuildRaw, Raw, Build, Task>(
        build_raw_teardown: BuildRaw,
        established_close: Build,
    ) -> Self
    where
        BuildRaw: FnOnce(UpgradeRawTeardownSignal) -> Raw + Send + 'static,
        Raw: Future<Output = ()> + Send + 'static,
        Build: FnOnce(UpgradeTerminalCause) -> Task + Send + 'static,
        Task: Future<Output = ()> + Send + 'static,
    {
        Self {
            raw_teardown_probe: Some(Box::new(move |signal| Box::pin(build_raw_teardown(signal)))),
            established_close: Box::new(move |cause| Box::pin(established_close(cause))),
        }
    }

    async fn activate_with_hook<Hook>(
        self,
        inner: &Arc<RuntimeInner>,
        before_raw_start: Hook,
    ) -> Result<ActiveUpgradeTerminalControl, ()>
    where
        Hook: FnOnce() + Send + 'static,
    {
        let (relay_handoff, relay_receiver) = oneshot::channel();
        let (relay_result, relay_completion) = oneshot::channel();
        let raw_teardown_probe = self.raw_teardown_probe;
        let raw_teardown = Box::new(move |signal| {
            Box::pin(run_supervised_raw_relay(
                signal,
                relay_receiver,
                relay_result,
                raw_teardown_probe,
            )) as UpgradeRawTeardownTask
        });
        Ok(ActiveUpgradeTerminalControl {
            raw_teardown: inner
                .spawn_raw_teardown(raw_teardown, before_raw_start)
                .await?,
            relay_handoff: Some(relay_handoff),
            relay_completion: Some(relay_completion),
            established_close: self.established_close,
        })
    }
}

impl ActiveUpgradeTerminalControl {
    fn start_relay(
        &mut self,
        pair: UpgradeRelayPair,
    ) -> Result<(UpgradeTerminalSignalTask, UpgradeRelayTask), UpgradeTerminalCause> {
        let UpgradeRelayPair {
            relay,
            terminal_signal,
            upgrade_lease,
        } = pair;
        let relay: UpgradeRelayTask = Box::pin(async move {
            let _upgrade_lease_guard = upgrade_lease;
            relay.await
        });
        self.relay_handoff
            .take()
            .expect("established relay is handed off once")
            .send(relay)
            .map_err(|_| UpgradeTerminalCause::RelayError)?;
        let completion = self
            .relay_completion
            .take()
            .expect("established relay completion is observed once");
        Ok((
            terminal_signal,
            Box::pin(async move { completion.await.unwrap_or(UpgradeTerminalCause::RelayError) }),
        ))
    }

    fn into_parts(self) -> (RawTeardownOwner, UpgradeTerminalBuilder) {
        (self.raw_teardown, self.established_close)
    }
}

async fn run_supervised_raw_relay(
    signal: UpgradeRawTeardownSignal,
    relay_receiver: oneshot::Receiver<UpgradeRelayTask>,
    relay_result: oneshot::Sender<UpgradeTerminalCause>,
    raw_teardown_probe: Option<UpgradeRawTeardownBuilder>,
) {
    let mut stop = Box::pin(signal.requested());
    let mut relay_receiver = Some(relay_receiver);
    let mut relay = None;
    let mut relay_result = Some(relay_result);
    let (probe_stop, probe_stopped) = oneshot::channel();
    let mut probe_stop = Some(probe_stop);
    let mut probe = raw_teardown_probe.map(|build| build(UpgradeRawTeardownSignal(probe_stopped)));

    loop {
        tokio::select! {
            biased;
            () = &mut stop => break,
            received = poll_raw_relay_receiver(&mut relay_receiver) => {
                relay_receiver = None;
                match received {
                    Ok(task) => relay = Some(task),
                    Err(()) => break,
                }
            }
            cause = poll_raw_relay(&mut relay) => {
                let _ = relay_result
                    .take()
                    .expect("raw relay reports one terminal result")
                    .send(cause);
                relay = None;
                break;
            }
            () = poll_raw_teardown_probe(&mut probe) => {
                probe = None;
            }
        }
    }

    drop(relay);
    drop(relay_receiver);
    if let Some(probe) = probe {
        let _ = probe_stop
            .take()
            .expect("raw teardown probe is stopped once")
            .send(());
        probe.await;
    }
}

async fn poll_raw_relay_receiver(
    receiver: &mut Option<oneshot::Receiver<UpgradeRelayTask>>,
) -> Result<UpgradeRelayTask, ()> {
    match receiver {
        Some(receiver) => receiver.await.map_err(|_| ()),
        None => std::future::pending().await,
    }
}

async fn poll_raw_relay(relay: &mut Option<UpgradeRelayTask>) -> UpgradeTerminalCause {
    match relay {
        Some(relay) => relay.await,
        None => std::future::pending().await,
    }
}

async fn poll_raw_teardown_probe(probe: &mut Option<UpgradeRawTeardownTask>) {
    match probe {
        Some(probe) => probe.await,
        None => std::future::pending().await,
    }
}

pub(crate) struct UpgradeEntryPlan {
    setup: UpgradeSetupBuilder,
    terminal_control: UpgradeTerminalControl,
    admission: Option<ForwardingAdmission>,
    retention: Option<ForwardingRetention>,
    cancellation: ForwardingCancellation,
    forwarding_terminal: ForwardingTerminalOwner,
    observation: Option<SharedForwardingObservation>,
}

impl UpgradeEntryPlan {
    pub(crate) fn new<Build, Setup>(
        admission: ForwardingAdmission,
        retention: ForwardingRetention,
        cancellation: ForwardingCancellation,
        forwarding_terminal: ForwardingTerminalOwner,
        terminal_control: UpgradeTerminalControl,
        build: Build,
    ) -> Self
    where
        Build: FnOnce(UpgradedStreamSnapshot) -> Setup + Send + 'static,
        Setup: Future<Output = Result<UpgradeRelayPair, UpgradeTerminalCause>> + Send + 'static,
    {
        Self {
            setup: Box::new(move |snapshot| Box::pin(build(snapshot))),
            terminal_control,
            admission: Some(admission),
            retention: Some(retention),
            cancellation,
            forwarding_terminal,
            observation: None,
        }
    }

    pub(crate) fn with_observation(
        mut self,
        observation: Option<SharedForwardingObservation>,
    ) -> Self {
        self.observation = observation;
        self
    }

    pub(crate) async fn fail_before_commit(
        self,
        outcome: ForwardingTerminalOutcome,
        cause: HttpTerminalCause,
        clock: Arc<dyn crate::Clock>,
        cleanup_millis: u64,
    ) {
        let Self {
            setup,
            terminal_control,
            admission,
            retention,
            cancellation,
            mut forwarding_terminal,
            observation,
        } = self;
        if let Some(lifecycle) = forwarding_terminal.take_lifecycle() {
            lifecycle.close(cause);
        }
        cancellation.cancel();
        drop(setup);
        drop(admission);
        drop(retention);
        let UpgradeTerminalControl {
            established_close, ..
        } = terminal_control;
        let deadline = clock.monotonic_millis().saturating_add(cleanup_millis);
        let mut close = established_close(UpgradeTerminalCause::Cancelled);
        let mut timeout = clock.sleep_until(deadline);
        tokio::select! {
            biased;
            () = &mut close => {}
            () = &mut timeout => {}
        }
        if let Ok(mut finish) = forwarding_terminal.begin_finish(outcome) {
            let mut timeout = clock.sleep_until(deadline);
            tokio::select! {
                biased;
                result = &mut finish => {
                    if result.is_ok() {
                        forwarding_terminal.complete();
                    }
                }
                () = &mut timeout => {
                    forwarding_terminal.complete();
                }
            }
        }
        complete_unpublished_upgrade_observation(observation.as_ref(), outcome);
        drop(cancellation);
    }

    #[cfg(test)]
    pub(crate) fn new_for_test<Build, Setup>(
        terminal_control: UpgradeTerminalControl,
        build: Build,
    ) -> Self
    where
        Build: FnOnce(UpgradedStreamSnapshot) -> Setup + Send + 'static,
        Setup: Future<Output = Result<UpgradeRelayPair, UpgradeTerminalCause>> + Send + 'static,
    {
        Self::new(
            ForwardingAdmission::for_test(()),
            ForwardingRetention::for_test(()),
            ForwardingCancellation::new(),
            ForwardingTerminalOwner::new(NoopForwardingTerminal),
            terminal_control,
            build,
        )
    }
}

#[cfg(test)]
struct NoopForwardingTerminal;

#[cfg(test)]
impl crate::ForwardingTerminal for NoopForwardingTerminal {
    fn finish(
        &mut self,
        _outcome: ForwardingTerminalOutcome,
    ) -> crate::BoxFuture<'static, Result<(), crate::RuntimeError>> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn abandon(&mut self) {}
}

pub(crate) struct UpgradeRelayPair {
    relay: UpgradeRelayTask,
    terminal_signal: UpgradeTerminalSignalTask,
    upgrade_lease: Box<dyn Send>,
}

impl UpgradeRelayPair {
    pub(crate) fn new<First, Second>(first: First, second: Second) -> Self
    where
        First: Future<Output = UpgradeTerminalCause> + Send + 'static,
        Second: Future<Output = UpgradeTerminalCause> + Send + 'static,
    {
        let mut first: UpgradeRelayTask = Box::pin(first);
        let mut second: UpgradeRelayTask = Box::pin(second);
        let (terminal_tx, terminal_rx) = oneshot::channel();
        Self {
            relay: Box::pin(async move {
                let mut terminal_tx = Some(terminal_tx);
                tokio::select! {
                    cause = first.as_mut() => {
                        let signal = if cause == UpgradeTerminalCause::PeerClosed {
                            UpgradeRelaySignal::HalfClosed
                        } else {
                            UpgradeRelaySignal::Terminal(cause)
                        };
                        let _ = terminal_tx.take().expect("first relay result signals once").send(signal);
                        if cause == UpgradeTerminalCause::PeerClosed {
                            second.await
                        } else {
                            cause
                        }
                    }
                    cause = second.as_mut() => {
                        let signal = if cause == UpgradeTerminalCause::PeerClosed {
                            UpgradeRelaySignal::HalfClosed
                        } else {
                            UpgradeRelaySignal::Terminal(cause)
                        };
                        let _ = terminal_tx.take().expect("first relay result signals once").send(signal);
                        if cause == UpgradeTerminalCause::PeerClosed {
                            first.await
                        } else {
                            cause
                        }
                    }
                }
            }),
            terminal_signal: Box::pin(async move {
                terminal_rx.await.unwrap_or(UpgradeRelaySignal::Terminal(
                    UpgradeTerminalCause::RelayError,
                ))
            }),
            upgrade_lease: Box::new(()),
        }
    }

    pub(crate) fn with_upgrade_lease(mut self, lease: Box<dyn Send>) -> Self {
        self.upgrade_lease = lease;
        self
    }
}

/// Process-owned upgrade admission registry and lifecycle coordinator.
pub struct UpgradeRuntime {
    inner: Arc<RuntimeInner>,
    supervisor: AsyncMutex<Option<JoinHandle<()>>>,
}

struct RuntimeInner {
    limits: UpgradeRuntimeLimits,
    handle: Handle,
    state: Mutex<RuntimeState>,
    changed: Notify,
    supervisor_tasks: mpsc::UnboundedSender<SupervisorCommand>,
    #[cfg(test)]
    allocation_attempts: AtomicUsize,
    #[cfg(test)]
    allocation_failure: AllocationFailureInjector,
}

#[cfg(test)]
struct AllocationFailureInjector {
    fail_at: AtomicUsize,
    section_attempts: AtomicUsize,
}

struct RuntimeState {
    accepting: bool,
    next_id: u64,
    reserved_slots: usize,
    reserved_bytes: usize,
    tracked_tasks: usize,
    uncommitted: HashMap<u64, UncommittedRecord>,
    entries: HashMap<u64, EntryRecord>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Reservation {
    bytes: usize,
}

struct UpgradeReservation {
    metadata: Reservation,
    plan: UpgradeAdmissionPlan,
    working_set: UpgradeWorkingSet,
}

struct UncommittedRecord {
    reservation: Reservation,
    abort: AbortHandle,
    cancellation: ForwardingCancellation,
}

struct EntryRecord {
    reservation: Reservation,
    shared: Arc<EntryShared>,
    origin_abort: AbortHandle,
    origin_done: bool,
    coordinator_done: bool,
}

struct EntryShared {
    timing: Mutex<EntryTiming>,
    cleanup_grace: Duration,
    winning_cause: Mutex<Option<UpgradeTerminalCause>>,
    lifecycle: Mutex<Option<crate::forwarding_resources::UpgradeTerminalLifecycle>>,
    // These two atomics form one handshake. SeqCst prevents the setup poll and
    // closer from each missing the other's publication via store buffering.
    setup_state: AtomicU8,
    changed: Notify,
    terminal_state: AtomicU8,
    graceful_drain: AtomicBool,
    closed: Notify,
    activity: Arc<UpgradeActivity>,
    task_failed: AtomicBool,
}

#[derive(Clone, Copy, Debug)]
struct EntryTiming {
    application_stop: Instant,
    idle_stop: Instant,
    cleanup_cutoff: Instant,
    cleanup_limit: Instant,
    stop_cause: UpgradeTerminalCause,
}

enum SupervisorCommand {
    Track(OwnedTask),
    SpawnJoinable {
        task: UpgradeRawTeardownTask,
        joined: oneshot::Sender<Result<(), tokio::task::JoinError>>,
        registered: oneshot::Sender<AbortHandle>,
        before_start: Box<dyn FnOnce() + Send + 'static>,
    },
    Stop,
}

enum SupervisorTaskCompletion {
    Tracked {
        task_id: TaskId,
        kind: OwnedTaskKind,
        panicked: bool,
    },
    Joinable,
}

struct OwnedTask {
    task: Option<JoinHandle<()>>,
    kind: OwnedTaskKind,
}

#[derive(Clone, Copy)]
enum OwnedTaskKind {
    Origin(u64),
    Coordinator(u64),
}

struct TrackedTaskCompletion {
    inner: Arc<RuntimeInner>,
    counted: Arc<AtomicBool>,
}

impl OwnedTask {
    fn new(task: JoinHandle<()>, kind: OwnedTaskKind) -> Self {
        Self {
            task: Some(task),
            kind,
        }
    }

    fn id(&self) -> TaskId {
        self.task.as_ref().expect("owned task is pending").id()
    }

    fn abort_handle(&self) -> AbortHandle {
        self.task
            .as_ref()
            .expect("owned task is pending")
            .abort_handle()
    }

    fn kind(&self) -> OwnedTaskKind {
        self.kind
    }
}

impl Future for OwnedTask {
    type Output = Result<(), tokio::task::JoinError>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let task = self.task.as_mut().expect("owned task is polled until join");
        match Pin::new(task).poll(context) {
            Poll::Ready(result) => {
                self.task.take();
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for OwnedTask {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for TrackedTaskCompletion {
    fn drop(&mut self) {
        if self.counted.swap(false, Ordering::AcqRel) {
            let mut state = lock(&self.inner.state);
            state.tracked_tasks = state
                .tracked_tasks
                .checked_sub(1)
                .expect("tracked task count cannot underflow");
            drop(state);
            self.inner.changed.notify_waiters();
        }
    }
}

enum EntryTaskResult {
    Setup(Result<UpgradeRelayPair, UpgradeTerminalCause>),
    Relay(UpgradeTerminalCause),
    RelaySignal(UpgradeRelaySignal),
    TerminalControl,
}

struct LinearizedSetupTask {
    shared: Arc<EntryShared>,
    build: Option<UpgradeSetupBuilder>,
    snapshot: Option<UpgradedStreamSnapshot>,
    setup: Option<UpgradeSetupTask>,
}

struct SetupPollGuard {
    shared: Arc<EntryShared>,
    succeeded: bool,
}

impl Drop for SetupPollGuard {
    fn drop(&mut self) {
        self.shared.setup_state.store(
            if self.succeeded {
                SETUP_SUCCEEDED
            } else {
                SETUP_IDLE
            },
            Ordering::SeqCst,
        );
        self.shared.finish_close_request();
    }
}

impl Future for LinearizedSetupTask {
    type Output = Result<UpgradeRelayPair, UpgradeTerminalCause>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let shared = self.shared.clone();
        if shared.terminal_state.load(Ordering::SeqCst) != ENTRY_OPEN {
            return Poll::Ready(Err(lock(&shared.timing).stop_cause));
        }
        if shared
            .setup_state
            .compare_exchange(
                SETUP_IDLE,
                SETUP_POLLING,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_err()
        {
            context.waker().wake_by_ref();
            return Poll::Pending;
        }
        let mut guard = SetupPollGuard {
            shared: shared.clone(),
            succeeded: false,
        };
        let timing = *lock(&shared.timing);
        if shared.terminal_state.load(Ordering::SeqCst) != ENTRY_OPEN
            || Instant::now() >= timing.application_stop
        {
            return Poll::Ready(Err(timing.stop_cause));
        }
        if self.setup.is_none() {
            let build = self.build.take().expect("setup builder is invoked once");
            let snapshot = self
                .snapshot
                .take()
                .expect("setup snapshot is consumed once");
            self.setup = Some(build(snapshot));
        }
        let result = self
            .setup
            .as_mut()
            .expect("setup future is cached after builder invocation")
            .as_mut()
            .poll(context);
        if matches!(result, Poll::Ready(Ok(_))) {
            guard.succeeded = true;
        }
        result
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EntryPhase {
    Establishing,
    Established,
}

impl UpgradeRuntime {
    /// Validates limits and activates one runtime on the current executor.
    ///
    /// # Errors
    ///
    /// Returns a limit validation error or
    /// [`UpgradeRuntimeError::RuntimeUnavailable`] outside a Tokio runtime.
    pub fn activate(limits: UpgradeRuntimeLimits) -> Result<Arc<Self>, UpgradeRuntimeError> {
        validate_limits(limits)?;
        let handle = Handle::try_current().map_err(|_| UpgradeRuntimeError::RuntimeUnavailable)?;
        let (supervisor_tasks, receiver) = mpsc::unbounded_channel();
        let inner = Arc::new(RuntimeInner {
            limits,
            handle: handle.clone(),
            state: Mutex::new(RuntimeState {
                accepting: true,
                next_id: 0,
                reserved_slots: 0,
                reserved_bytes: 0,
                tracked_tasks: 0,
                uncommitted: HashMap::new(),
                entries: HashMap::new(),
            }),
            changed: Notify::new(),
            supervisor_tasks,
            #[cfg(test)]
            allocation_attempts: AtomicUsize::new(0),
            #[cfg(test)]
            allocation_failure: AllocationFailureInjector {
                fail_at: AtomicUsize::new(0),
                section_attempts: AtomicUsize::new(0),
            },
        });
        let supervisor_inner = Arc::downgrade(&inner);
        let supervisor = handle.spawn(async move {
            run_task_supervisor(receiver, supervisor_inner).await;
        });
        Ok(Arc::new(Self {
            inner,
            supervisor: AsyncMutex::new(Some(supervisor)),
        }))
    }

    #[cfg(test)]
    pub(crate) fn try_new(limits: UpgradeRuntimeLimits) -> Result<Arc<Self>, UpgradeRuntimeError> {
        Self::activate(limits)
    }

    /// Returns the immutable limits bound at activation.
    #[must_use]
    pub fn limits(&self) -> UpgradeRuntimeLimits {
        self.inner.limits
    }

    /// Atomically reserves admission and installs the runtime-owned handshake
    /// task. No unregistered guard is ever returned to the caller.
    ///
    /// The private build callback must stop when `cancellation` fires. A finite
    /// shutdown gives it until the absolute drain deadline, then aborts it as
    /// an emergency response to an internal contract violation.
    pub(crate) fn try_spawn_handshake<Build, Task>(
        self: &Arc<Self>,
        plan: UpgradeAdmissionPlan,
        cancellation: ForwardingCancellation,
        build: Build,
    ) -> Result<(), UpgradeHandshakeSpawnFailure<Build>>
    where
        Build: FnOnce(UpgradeHandshake) -> Task + Send + 'static,
        Task: Future<Output = ()> + Send + 'static,
    {
        self.try_spawn_handshake_with_hook(plan, cancellation, build, || {})
    }

    #[allow(
        clippy::too_many_lines,
        reason = "atomic registration owns complete rollback"
    )]
    fn try_spawn_handshake_with_hook<Build, Task, Hook>(
        self: &Arc<Self>,
        plan: UpgradeAdmissionPlan,
        cancellation: ForwardingCancellation,
        build: Build,
        after_spawn_before_registration: Hook,
    ) -> Result<(), UpgradeHandshakeSpawnFailure<Build>>
    where
        Build: FnOnce(UpgradeHandshake) -> Task + Send + 'static,
        Task: Future<Output = ()> + Send + 'static,
        Hook: FnOnce(),
    {
        let mut state = lock(&self.inner.state);
        let metadata = match validate_admission(&self.inner.limits, &state, &plan) {
            Ok(metadata) => metadata,
            Err(error) => {
                observe_runtime_admission_error(&plan, &state, &self.inner.limits, error);
                return Err(UpgradeHandshakeSpawnFailure::new(error.into(), build));
            }
        };
        let upgrade_lease = match plan.resources.try_acquire_upgrade() {
            Ok(lease) => lease,
            Err(denial) => {
                plan.observer.admission_denied(denial);
                return Err(UpgradeHandshakeSpawnFailure::new(
                    UpgradeAdmissionError::ResourceDenied(denial).into(),
                    build,
                ));
            }
        };
        let (id, following_id) = match validate_next_id(&state) {
            Ok(ids) => ids,
            Err(error) => {
                return Err(UpgradeHandshakeSpawnFailure::new(error.into(), build));
            }
        };
        #[cfg(test)]
        self.inner
            .allocation_attempts
            .fetch_add(1, Ordering::SeqCst);
        #[cfg(test)]
        let allocation_observer = Arc::clone(&plan.observer);
        #[cfg(not(test))]
        let allocation_observer = Arc::clone(&plan.observer);
        #[cfg(test)]
        let reservation = match allocate_reservation_injected(
            self.inner.limits,
            metadata,
            plan,
            upgrade_lease,
            &self.inner.allocation_failure,
        ) {
            Ok(reservation) => reservation,
            Err(error) => {
                observe_allocation_error(allocation_observer.as_ref(), error, metadata.bytes);
                return Err(UpgradeHandshakeSpawnFailure::new(error.into(), build));
            }
        };
        #[cfg(not(test))]
        let reservation =
            match allocate_reservation(self.inner.limits, metadata, plan, upgrade_lease) {
                Ok(reservation) => reservation,
                Err(error) => {
                    observe_allocation_error(allocation_observer.as_ref(), error, metadata.bytes);
                    return Err(UpgradeHandshakeSpawnFailure::new(error.into(), build));
                }
            };
        let (start, started) = tokio::sync::oneshot::channel::<(UpgradeHandshake, Build)>();
        let handshake = UpgradeHandshake {
            inner: self.inner.clone(),
            id,
            reservation: Some(reservation),
        };
        let counted = Arc::new(AtomicBool::new(true));
        let tracked = TrackedTaskCompletion {
            inner: self.inner.clone(),
            counted: counted.clone(),
        };
        let task = self.inner.handle.spawn(async move {
            async move {
                let _tracked = tracked;
                let Ok((handshake, build)) = started.await else {
                    return;
                };
                build(handshake).await;
            }
            .await;
        });
        let abort = task.abort_handle();
        after_spawn_before_registration();
        apply_reservation(&mut state, metadata);
        state.next_id = following_id;
        state.uncommitted.insert(
            id,
            UncommittedRecord {
                reservation: metadata,
                abort,
                cancellation,
            },
        );
        state.tracked_tasks = state
            .tracked_tasks
            .checked_add(1)
            .expect("tracked task count cannot overflow bounded upgrade metadata");
        if let Err(error) =
            self.inner
                .supervisor_tasks
                .send(SupervisorCommand::Track(OwnedTask::new(
                    task,
                    OwnedTaskKind::Origin(id),
                )))
        {
            let task = rollback_unregistered_handshake(&mut state, id, counted.as_ref(), error);
            drop(state);
            drop(task);
            drop(start);
            return Err(UpgradeHandshakeSpawnFailure::new(
                UpgradeHandshakeSpawnError::SupervisorStopped,
                build,
            ));
        }
        let _ = start.send((handshake, build));
        drop(state);
        self.inner.changed.notify_waiters();
        Ok(())
    }

    /// Closes admission. A finite drain lowers both entry deadlines to the
    /// supplied instant; an unbounded drain leaves each finite lifetime intact.
    pub fn begin_shutdown(&self, drain_deadline: Option<std::time::Instant>) {
        self.begin_shutdown_deadline(drain_deadline.map(Instant::from_std));
    }

    fn begin_shutdown_deadline(&self, drain_deadline: Option<Instant>) {
        let (handshakes, entries) = {
            let mut state = lock(&self.inner.state);
            state.accepting = false;
            let handshakes = state
                .uncommitted
                .values()
                .map(|record| record.cancellation.clone())
                .collect::<Vec<_>>();
            let entries = state
                .entries
                .values()
                .map(|record| record.shared.clone())
                .collect::<Vec<_>>();
            (handshakes, entries)
        };

        for cancellation in handshakes {
            cancellation.cancel();
        }
        if let Some(deadline) = drain_deadline {
            for entry in entries {
                entry.lower_for_shutdown(deadline);
            }
        }
        self.inner.changed.notify_waiters();
    }

    pub(crate) async fn wait_until_drained(&self) {
        loop {
            let notified = self.inner.changed.notified();
            let drained = {
                let state = lock(&self.inner.state);
                !state.accepting
                    && state.uncommitted.is_empty()
                    && state.entries.is_empty()
                    && state.tracked_tasks == 0
            };
            if drained {
                return;
            }
            notified.await;
        }
    }

    async fn wait_until_registry_drained(&self) {
        loop {
            let notified = self.inner.changed.notified();
            let drained = {
                let state = lock(&self.inner.state);
                !state.accepting
                    && state.uncommitted.is_empty()
                    && state.entries.values().all(|entry| entry.coordinator_done)
            };
            if drained {
                return;
            }
            notified.await;
        }
    }

    /// Closes admission, applies an optional absolute drain deadline, and joins
    /// every runtime-owned task.
    pub async fn shutdown_and_wait(&self, drain_deadline: Option<std::time::Instant>) {
        self.shutdown_and_wait_with_hook(
            drain_deadline.map(Instant::from_std),
            std::future::ready(()),
        )
        .await;
    }

    async fn shutdown_and_wait_with_hook<Hook>(
        &self,
        drain_deadline: Option<Instant>,
        after_supervisor_lock: Hook,
    ) where
        Hook: Future<Output = ()>,
    {
        self.begin_shutdown_deadline(drain_deadline);
        if let Some(deadline) = drain_deadline {
            tokio::select! {
                biased;
                () = self.wait_until_registry_drained() => {}
                () = tokio::time::sleep_until(deadline) => {
                    let aborts = {
                        let state = lock(&self.inner.state);
                        state
                            .uncommitted
                            .values()
                            .map(|record| record.abort.clone())
                            .collect::<Vec<_>>()
                    };
                    for abort in aborts {
                        abort.abort();
                    }
                    self.wait_until_registry_drained().await;
                }
            }
        } else {
            self.wait_until_registry_drained().await;
        }
        let mut owned = self.supervisor.lock().await;
        if let Some(supervisor) = owned.as_mut() {
            let _ = self.inner.supervisor_tasks.send(SupervisorCommand::Stop);
            after_supervisor_lock.await;
            let _ = supervisor.await;
            owned.take();
        }
        drop(owned);
        self.wait_until_drained().await;
    }

    #[cfg(test)]
    pub(crate) fn counts(&self) -> UpgradeRuntimeCounts {
        let state = lock(&self.inner.state);
        UpgradeRuntimeCounts {
            maximum_slots: self.inner.limits.max_active_upgrades,
            maximum_bytes: self.inner.limits.max_fixed_upgrade_buffer_bytes,
            reserved_slots: state.reserved_slots,
            reserved_bytes: state.reserved_bytes,
            uncommitted: state.uncommitted.len(),
            committed: state.entries.len(),
            tracked_tasks: state.tracked_tasks,
            accepting: state.accepting,
        }
    }

    #[cfg(test)]
    pub(crate) fn fail_allocation_at(&self, one_based_section: Option<usize>) {
        self.inner
            .allocation_failure
            .fail_at
            .store(one_based_section.unwrap_or(0), Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) fn allocation_section_attempts(&self) -> usize {
        self.inner
            .allocation_failure
            .section_attempts
            .load(Ordering::SeqCst)
    }
}

fn rollback_unregistered_handshake(
    state: &mut RuntimeState,
    id: u64,
    counted: &AtomicBool,
    error: mpsc::error::SendError<SupervisorCommand>,
) -> OwnedTask {
    let SupervisorCommand::Track(task) = error.0 else {
        unreachable!("only a tracked task was sent")
    };
    let record = state
        .uncommitted
        .remove(&id)
        .expect("new uncommitted admission is present");
    release_reservation(state, record.reservation);
    if counted.swap(false, Ordering::AcqRel) {
        state.tracked_tasks -= 1;
    }
    state.next_id = id;
    task
}

impl Drop for UpgradeRuntime {
    fn drop(&mut self) {
        // Emergency abandonment only. Managed shutdown uses shutdown_and_wait
        // so every coordinator explicitly shuts down and joins its children.
        // Close the admission gate before Stop so every commit that won the
        // same state lock has already enqueued its coordinator for draining.
        self.begin_shutdown_deadline(Some(Instant::now()));
        let _ = self.inner.supervisor_tasks.send(SupervisorCommand::Stop);
    }
}

fn validate_limits(limits: UpgradeRuntimeLimits) -> Result<(), UpgradeRuntimeError> {
    if limits.max_active_upgrades == 0 {
        return Err(UpgradeRuntimeError::ZeroActiveUpgrades);
    }
    if limits.max_fixed_upgrade_buffer_bytes == 0 {
        return Err(UpgradeRuntimeError::ZeroBufferBytes);
    }
    if limits.relay_buffer_bytes == 0 {
        return Err(UpgradeRuntimeError::ZeroRelayBufferBytes);
    }
    if limits.max_upgrade_lifetime.is_zero() {
        return Err(UpgradeRuntimeError::ZeroLifetime);
    }
    let relay_bytes = limits
        .relay_buffer_bytes
        .checked_mul(2)
        .ok_or(UpgradeRuntimeError::RelayCapacityOverflow)?;
    let baseline = relay_bytes
        .checked_mul(limits.max_active_upgrades)
        .ok_or(UpgradeRuntimeError::BaselineCapacityOverflow)?;
    if baseline > limits.max_fixed_upgrade_buffer_bytes {
        return Err(UpgradeRuntimeError::InsufficientBaselineCapacity);
    }
    let now = Instant::now();
    now.checked_add(limits.max_upgrade_lifetime)
        .and_then(|deadline| deadline.checked_add(limits.cleanup_grace))
        .ok_or(UpgradeRuntimeError::LifetimeOverflow)?;
    Ok(())
}

fn validate_admission(
    limits: &UpgradeRuntimeLimits,
    state: &RuntimeState,
    plan: &UpgradeAdmissionPlan,
) -> Result<Reservation, UpgradeAdmissionError> {
    if !state.accepting {
        return Err(UpgradeAdmissionError::Closed);
    }
    if state.reserved_slots >= limits.max_active_upgrades {
        return Err(UpgradeAdmissionError::SlotCapacity);
    }
    let bytes = UpgradeFixedBufferProjection::new(
        limits.relay_buffer_bytes,
        plan.wire_redaction.as_ref(),
        plan.message_processing
            .as_ref()
            .map(UpgradeMessageProcessing::limits),
        plan.message_observations
            .as_ref()
            .map(UpgradeMessageObservations::projection_limits),
    )
    .map_err(|_| UpgradeAdmissionError::BufferCapacity)?
    .total_bytes();
    let next_bytes = state
        .reserved_bytes
        .checked_add(bytes)
        .ok_or(UpgradeAdmissionError::BufferCapacity)?;
    if next_bytes > limits.max_fixed_upgrade_buffer_bytes {
        return Err(UpgradeAdmissionError::BufferCapacity);
    }
    Ok(Reservation { bytes })
}

fn observe_runtime_admission_error(
    plan: &UpgradeAdmissionPlan,
    state: &RuntimeState,
    limits: &UpgradeRuntimeLimits,
    error: UpgradeAdmissionError,
) {
    let denial = match error {
        UpgradeAdmissionError::SlotCapacity => Some(UpgradeAdmissionDenial::new(
            UpgradeAdmissionStage::Upgrade,
            UpgradeLimitingResource::ActiveUpgrades,
            UpgradeResourceScope::Global,
            state.reserved_slots,
            limits.max_active_upgrades,
            1,
            UpgradeResourceUnit::Upgrades,
        )),
        UpgradeAdmissionError::BufferCapacity => Some(UpgradeAdmissionDenial::new(
            UpgradeAdmissionStage::Upgrade,
            UpgradeLimitingResource::FixedUpgradeBufferBytes,
            UpgradeResourceScope::Global,
            state.reserved_bytes,
            limits.max_fixed_upgrade_buffer_bytes,
            UpgradeFixedBufferProjection::new(
                limits.relay_buffer_bytes,
                plan.wire_redaction.as_ref(),
                plan.message_processing
                    .as_ref()
                    .map(UpgradeMessageProcessing::limits),
                plan.message_observations
                    .as_ref()
                    .map(UpgradeMessageObservations::projection_limits),
            )
            .map_or(usize::MAX, UpgradeFixedBufferProjection::total_bytes),
            UpgradeResourceUnit::Bytes,
        )),
        UpgradeAdmissionError::AllocationFailed => {
            Some(UpgradeAdmissionDenial::allocator_unavailable(
                UpgradeAdmissionStage::Upgrade,
                UpgradeFixedBufferProjection::new(
                    limits.relay_buffer_bytes,
                    plan.wire_redaction.as_ref(),
                    plan.message_processing
                        .as_ref()
                        .map(UpgradeMessageProcessing::limits),
                    plan.message_observations
                        .as_ref()
                        .map(UpgradeMessageObservations::projection_limits),
                )
                .map_or(usize::MAX, UpgradeFixedBufferProjection::total_bytes),
            ))
        }
        UpgradeAdmissionError::Closed
        | UpgradeAdmissionError::IdentifierExhausted
        | UpgradeAdmissionError::ResourceDenied(_) => None,
    };
    if let Some(denial) = denial {
        plan.observer.admission_denied(denial);
    }
}

fn observe_allocation_error(
    observer: &dyn UpgradeAdmissionObserver,
    error: UpgradeAdmissionError,
    requested: usize,
) {
    if error == UpgradeAdmissionError::AllocationFailed {
        observer.admission_denied(UpgradeAdmissionDenial::allocator_unavailable(
            UpgradeAdmissionStage::Upgrade,
            requested,
        ));
    }
}

fn allocate_reservation(
    limits: UpgradeRuntimeLimits,
    metadata: Reservation,
    plan: UpgradeAdmissionPlan,
    upgrade_lease: Box<dyn Send>,
) -> Result<UpgradeReservation, UpgradeAdmissionError> {
    allocate_reservation_with_checkpoints(limits, metadata, plan, upgrade_lease, || Ok(()))
}

#[cfg(test)]
fn allocate_reservation_injected(
    limits: UpgradeRuntimeLimits,
    metadata: Reservation,
    plan: UpgradeAdmissionPlan,
    upgrade_lease: Box<dyn Send>,
    injector: &AllocationFailureInjector,
) -> Result<UpgradeReservation, UpgradeAdmissionError> {
    let mut section = 0usize;
    allocate_reservation_with_checkpoints(limits, metadata, plan, upgrade_lease, || {
        section += 1;
        injector.section_attempts.fetch_add(1, Ordering::SeqCst);
        if injector.fail_at.load(Ordering::SeqCst) == section {
            Err(UpgradeAdmissionError::AllocationFailed)
        } else {
            Ok(())
        }
    })
}

fn allocate_reservation_with_checkpoints(
    limits: UpgradeRuntimeLimits,
    metadata: Reservation,
    plan: UpgradeAdmissionPlan,
    upgrade_lease: Box<dyn Send>,
    mut checkpoint: impl FnMut() -> Result<(), UpgradeAdmissionError>,
) -> Result<UpgradeReservation, UpgradeAdmissionError> {
    checkpoint()?;
    let client_to_upstream = allocate_initialized(limits.relay_buffer_bytes)?;
    checkpoint()?;
    let upstream_to_client = allocate_initialized(limits.relay_buffer_bytes)?;
    let projection = plan.fixed_projection;
    checkpoint()?;
    let client_control = allocate_capacity(projection.client_control)?;
    checkpoint()?;
    let server_control = allocate_capacity(projection.server_control)?;
    checkpoint()?;
    let matcher_capacity = projection
        .matcher_scratch
        .checked_div(
            std::mem::size_of::<usize>()
                .checked_mul(2)
                .ok_or(UpgradeAdmissionError::AllocationFailed)?,
        )
        .ok_or(UpgradeAdmissionError::AllocationFailed)?;
    if matcher_capacity.checked_mul(std::mem::size_of::<usize>() * 2)
        != Some(projection.matcher_scratch)
    {
        return Err(UpgradeAdmissionError::AllocationFailed);
    }
    let matcher_starts = allocate_initialized_elements(matcher_capacity)?;
    let matcher_ends = allocate_initialized_elements(matcher_capacity)?;
    checkpoint()?;
    // One synchronous screening codec plus one fixed forwarding codec per
    // direction. A slow compressed capacity bypass cannot occupy the codec
    // needed by another direction or by ordinary screening.
    let codec_count = projection.codec_workspace / WEBSOCKET_INFLATE_STATE_BYTES;
    let decoders =
        std::array::from_fn(|index| (index < codec_count).then(|| Decompress::new(false)));
    let wire = UpgradeWireArena {
        client_control,
        server_control,
        matcher_scratch: UpgradeMatcherScratchAuthority {
            bytes: projection.matcher_scratch,
            storage: UpgradeMatcherScratchStorage {
                starts: matcher_starts,
                ends: matcher_ends,
            },
        },
        codec: UpgradeCodecAuthority {
            bytes: projection.codec_workspace,
            decoders,
        },
        resources: Arc::clone(&plan.resources),
        observer: Arc::clone(&plan.observer),
    };
    Ok(UpgradeReservation {
        metadata,
        plan,
        working_set: UpgradeWorkingSet {
            client_to_upstream,
            upstream_to_client,
            wire,
            upgrade_lease,
        },
    })
}

fn allocate_initialized_elements<T>(
    elements: usize,
) -> Result<Zeroizing<Vec<T>>, UpgradeAdmissionError>
where
    T: Default + Clone + zeroize::Zeroize,
{
    let mut allocation = Vec::new();
    allocation
        .try_reserve_exact(elements)
        .map_err(|_| UpgradeAdmissionError::AllocationFailed)?;
    if allocation.capacity() != elements {
        return Err(UpgradeAdmissionError::AllocationFailed);
    }
    allocation.resize(elements, T::default());
    Ok(Zeroizing::new(allocation))
}

pub(super) fn allocate_initialized(
    bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, UpgradeAdmissionError> {
    let mut allocation = Vec::new();
    allocation
        .try_reserve_exact(bytes)
        .map_err(|_| UpgradeAdmissionError::AllocationFailed)?;
    if allocation.capacity() != bytes {
        return Err(UpgradeAdmissionError::AllocationFailed);
    }
    allocation.resize(bytes, 0);
    Ok(Zeroizing::new(allocation))
}

pub(super) fn allocate_capacity(bytes: usize) -> Result<Zeroizing<Vec<u8>>, UpgradeAdmissionError> {
    let mut allocation = Vec::new();
    allocation
        .try_reserve_exact(bytes)
        .map_err(|_| UpgradeAdmissionError::AllocationFailed)?;
    if allocation.capacity() != bytes {
        return Err(UpgradeAdmissionError::AllocationFailed);
    }
    Ok(Zeroizing::new(allocation))
}

fn validate_next_id(state: &RuntimeState) -> Result<(u64, u64), UpgradeAdmissionError> {
    let id = state.next_id;
    let following = state
        .next_id
        .checked_add(1)
        .ok_or(UpgradeAdmissionError::IdentifierExhausted)?;
    Ok((id, following))
}

fn apply_reservation(state: &mut RuntimeState, reservation: Reservation) {
    state.reserved_slots += 1;
    state.reserved_bytes = state
        .reserved_bytes
        .checked_add(reservation.bytes)
        .expect("validated upgrade reservation remains addressable");
}

impl RuntimeInner {
    fn track_owned_task(&self, task: OwnedTask) -> Result<(), OwnedTask> {
        self.supervisor_tasks
            .send(SupervisorCommand::Track(task))
            .map_err(|error| {
                let SupervisorCommand::Track(task) = error.0 else {
                    unreachable!("only a tracked task was sent")
                };
                task
            })
    }

    async fn spawn_raw_teardown<Hook>(
        self: &Arc<Self>,
        build: UpgradeRawTeardownBuilder,
        before_start: Hook,
    ) -> Result<RawTeardownOwner, ()>
    where
        Hook: FnOnce() + Send + 'static,
    {
        let counted = Arc::new(AtomicBool::new(true));
        let completion = TrackedTaskCompletion {
            inner: self.clone(),
            counted,
        };
        let (stop, stopped) = oneshot::channel();
        let (joined, join_result) = oneshot::channel();
        let (registered_tx, registered) = oneshot::channel();
        let raw = build(UpgradeRawTeardownSignal(stopped));
        let task = Box::pin(async move {
            let _completion = completion;
            raw.await;
        });
        {
            let mut state = lock(&self.state);
            state.tracked_tasks = state
                .tracked_tasks
                .checked_add(1)
                .expect("tracked task count cannot overflow bounded upgrade metadata");
        }
        if let Err(error) = self
            .supervisor_tasks
            .send(SupervisorCommand::SpawnJoinable {
                task,
                joined,
                registered: registered_tx,
                before_start: Box::new(before_start),
            })
        {
            let SupervisorCommand::SpawnJoinable { task, joined, .. } = error.0 else {
                unreachable!("only a joinable task was sent")
            };
            let _ = stop.send(());
            task.await;
            drop(joined);
            self.changed.notify_waiters();
            return Err(());
        }
        self.changed.notify_waiters();
        let abort = registered.await.map_err(|_| ())?;
        let owner = RawTeardownOwner {
            stop: Some(stop),
            joined: Some(join_result),
            abort,
        };
        Ok(owner)
    }

    fn complete_handshake(&self, id: u64) {
        let released = {
            let mut state = lock(&self.state);
            if let Some(record) = state.uncommitted.remove(&id) {
                release_reservation(&mut state, record.reservation);
                true
            } else {
                let release_entry = match state.entries.get_mut(&id) {
                    Some(entry) => {
                        entry.origin_done = true;
                        entry.coordinator_done
                    }
                    None => false,
                };
                if release_entry {
                    let record = state
                        .entries
                        .remove(&id)
                        .expect("completed entry remains registered");
                    release_reservation(&mut state, record.reservation);
                }
                release_entry
            }
        };
        if released {
            self.changed.notify_waiters();
        }
    }

    fn close_entry(&self, id: u64) {
        let (shared, abort_origin) = {
            let mut state = lock(&self.state);
            let Some(record) = state.entries.get_mut(&id) else {
                return;
            };
            record.coordinator_done = true;
            let shared = record.shared.clone();
            let abort_origin = (!record.origin_done).then(|| record.origin_abort.clone());
            if record.origin_done {
                let record = state
                    .entries
                    .remove(&id)
                    .expect("completed entry remains registered");
                release_reservation(&mut state, record.reservation);
            }
            (shared, abort_origin)
        };
        if let Some(abort) = abort_origin {
            abort.abort();
        }
        shared.terminal_state.store(ENTRY_CLOSED, Ordering::SeqCst);
        shared.closed.notify_waiters();
        self.changed.notify_waiters();
    }

    fn spawn_entry_coordinator<Register>(
        self: &Arc<Self>,
        state: &mut RuntimeState,
        id: u64,
        register: Register,
    ) -> Result<tokio::sync::oneshot::Sender<EntryCoordinatorStart>, OwnedTask>
    where
        Register: FnOnce(&RuntimeInner, OwnedTask) -> Result<(), OwnedTask>,
    {
        let completion = EntryCompletionGuard {
            inner: self.clone(),
            id,
            shared: state
                .entries
                .get(&id)
                .expect("new coordinator entry is registered")
                .shared
                .clone(),
            completed: false,
        };
        let coordinator_inner = self.clone();
        let counted = Arc::new(AtomicBool::new(true));
        let task_completion = TrackedTaskCompletion {
            inner: self.clone(),
            counted: counted.clone(),
        };
        let (start, started) = tokio::sync::oneshot::channel::<EntryCoordinatorStart>();
        let task = self.handle.spawn(async move {
            async move {
                let _task_completion = task_completion;
                let mut completion = completion;
                let Ok(start) = started.await else {
                    return;
                };
                run_entry_coordinator(coordinator_inner, start.shared, start.snapshot, start.plan)
                    .await;
                completion.completed = true;
            }
            .await;
        });
        state.tracked_tasks = state
            .tracked_tasks
            .checked_add(1)
            .expect("tracked task count cannot overflow bounded upgrade metadata");
        if let Err(task) = register(self, OwnedTask::new(task, OwnedTaskKind::Coordinator(id))) {
            if counted.swap(false, Ordering::AcqRel) {
                state.tracked_tasks -= 1;
            }
            return Err(task);
        }
        Ok(start)
    }
}

fn release_reservation(state: &mut RuntimeState, reservation: Reservation) {
    state.reserved_slots = state
        .reserved_slots
        .checked_sub(1)
        .expect("upgrade slot accounting cannot underflow");
    state.reserved_bytes = state
        .reserved_bytes
        .checked_sub(reservation.bytes)
        .expect("upgrade byte accounting cannot underflow");
}

pub(crate) struct UpgradeHandshake {
    inner: Arc<RuntimeInner>,
    id: u64,
    reservation: Option<UpgradeReservation>,
}

impl fmt::Debug for UpgradeHandshake {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UpgradeHandshake")
            .field("id", &self.id)
            .field(
                "reservation",
                &self.reservation.as_ref().map(|value| value.metadata),
            )
            .finish_non_exhaustive()
    }
}

impl UpgradeHandshake {
    pub(crate) fn plan_binding(&self) -> PlanBinding {
        self.reservation
            .as_ref()
            .expect("uncommitted handshake owns its reservation")
            .plan
            .plan_binding()
    }

    pub(crate) fn protocol(&self) -> &UpgradePolicy {
        &self
            .reservation
            .as_ref()
            .expect("uncommitted handshake owns its reservation")
            .plan
            .protocol
    }

    pub(crate) fn wire_redaction(&self) -> Option<&RedactionProfile> {
        self.reservation
            .as_ref()
            .expect("uncommitted handshake owns its reservation")
            .plan
            .wire_redaction()
    }

    pub(crate) fn message_processing_limits(&self) -> Option<UpgradeMessageLimits> {
        self.reservation
            .as_ref()
            .expect("uncommitted handshake owns its reservation")
            .plan
            .message_processing_limits()
    }

    #[cfg(test)]
    pub(crate) fn reserved_bytes(&self) -> usize {
        self.reservation
            .as_ref()
            .expect("uncommitted handshake owns its reservation")
            .metadata
            .bytes
    }

    /// Commits only while admission remains open. Snapshot construction and
    /// deadline derivation both happen inside the same winning gate.
    pub(crate) fn commit(
        mut self,
        plan: UpgradeEntryPlan,
    ) -> Result<CommittedUpgrade, UpgradeCommitFailure> {
        self.commit_inner(plan, || {}, RuntimeInner::track_owned_task)
    }

    #[cfg(test)]
    fn commit_with_start_hook<Hook>(
        &mut self,
        plan: UpgradeEntryPlan,
        after_registration_before_start: Hook,
    ) -> Result<CommittedUpgrade, UpgradeCommitFailure>
    where
        Hook: FnOnce(),
    {
        self.commit_inner(
            plan,
            after_registration_before_start,
            RuntimeInner::track_owned_task,
        )
    }

    #[allow(
        clippy::too_many_lines,
        reason = "atomic commit owns the complete handoff"
    )]
    fn commit_inner<Hook, Register>(
        &mut self,
        mut plan: UpgradeEntryPlan,
        after_registration_before_start: Hook,
        register: Register,
    ) -> Result<CommittedUpgrade, UpgradeCommitFailure>
    where
        Hook: FnOnce(),
        Register: FnOnce(&RuntimeInner, OwnedTask) -> Result<(), OwnedTask>,
    {
        let mut state = lock(&self.inner.state);
        if !state.accepting {
            return Err(UpgradeCommitFailure::new(
                UpgradeCommitError::AdmissionClosed,
                plan,
            ));
        }
        let Some(record) = state.uncommitted.get(&self.id) else {
            return Err(UpgradeCommitFailure::new(
                UpgradeCommitError::HandshakeReleased,
                plan,
            ));
        };
        let Some(reservation) = self.reservation.as_ref() else {
            return Err(UpgradeCommitFailure::new(
                UpgradeCommitError::HandshakeReleased,
                plan,
            ));
        };
        debug_assert_eq!(record.reservation, reservation.metadata);
        let now = Instant::now();
        let Some(application_stop) = now.checked_add(self.inner.limits.max_upgrade_lifetime) else {
            return Err(UpgradeCommitFailure::new(
                UpgradeCommitError::LifetimeOverflow,
                plan,
            ));
        };
        let Some(cleanup_cutoff) = application_stop.checked_add(self.inner.limits.cleanup_grace)
        else {
            return Err(UpgradeCommitFailure::new(
                UpgradeCommitError::LifetimeOverflow,
                plan,
            ));
        };
        let Some(idle_stop) = now.checked_add(reservation.plan.idle_timeout) else {
            return Err(UpgradeCommitFailure::new(
                UpgradeCommitError::IdleTimeoutOverflow,
                plan,
            ));
        };
        let reservation = self
            .reservation
            .take()
            .expect("checked handshake retains its reservation");
        let UpgradeAdmissionPlan {
            plan_binding: _,
            protocol: _,
            wire_redaction,
            message_processing,
            message_observations,
            fixed_projection: _,
            resources: _,
            observer: _,
            idle_timeout,
        } = reservation.plan;
        let activity = Arc::new(UpgradeActivity::with_idle_deadline(idle_stop, idle_timeout));
        let lifecycle = plan
            .forwarding_terminal
            .take_lifecycle()
            .map(|lifecycle| lifecycle.commit_upgrade(now));
        let snapshot = UpgradedStreamSnapshot {
            wire_profile: wire_redaction.map(|profile| UpgradeWireProfile {
                profile,
                _seal: UpgradeWireSeal,
            }),
            message_processing,
            message_observations,
            working_set: reservation.working_set,
            activity: activity.clone(),
        };
        let shared = Arc::new(EntryShared {
            timing: Mutex::new(EntryTiming {
                application_stop,
                idle_stop,
                cleanup_cutoff,
                cleanup_limit: cleanup_cutoff,
                stop_cause: UpgradeTerminalCause::LifetimeExpired,
            }),
            cleanup_grace: self.inner.limits.cleanup_grace,
            winning_cause: Mutex::new(None),
            lifecycle: Mutex::new(lifecycle),
            setup_state: AtomicU8::new(SETUP_IDLE),
            changed: Notify::new(),
            terminal_state: AtomicU8::new(ENTRY_OPEN),
            graceful_drain: AtomicBool::new(false),
            closed: Notify::new(),
            activity,
            task_failed: AtomicBool::new(false),
        });

        let record = state
            .uncommitted
            .remove(&self.id)
            .expect("checked uncommitted handshake remains present");
        state.entries.insert(
            self.id,
            EntryRecord {
                reservation: record.reservation,
                shared: shared.clone(),
                origin_abort: record.abort,
                origin_done: false,
                coordinator_done: false,
            },
        );
        let start = match self
            .inner
            .spawn_entry_coordinator(&mut state, self.id, register)
        {
            Ok(start) => start,
            Err(task) => {
                let record = state
                    .entries
                    .remove(&self.id)
                    .expect("new committed entry remains present");
                release_reservation(&mut state, record.reservation);
                drop(state);
                drop(task);
                return Err(UpgradeCommitFailure::new(
                    UpgradeCommitError::SupervisorStopped,
                    plan,
                ));
            }
        };
        let retention = plan
            .retention
            .take()
            .expect("uncommitted entry plan retains its generation resources");
        let request_admission = plan
            .admission
            .take()
            .expect("uncommitted entry plan retains request admission");
        drop(state);
        self.inner.changed.notify_waiters();
        // Successful coordinator registration is the ownership boundary: the
        // exact plan snapshot is now self-contained, so generation retention
        // must not survive into the upgraded stream lifetime.
        drop(retention);
        // The upgrade slot and every fixed buffer are already registered. Only
        // now may the ordinary request admission be released before 101 publication.
        drop(request_admission);
        after_registration_before_start();
        let _ = start.send(EntryCoordinatorStart {
            shared: shared.clone(),
            snapshot,
            plan,
        });
        Ok(CommittedUpgrade {
            _inner: self.inner.clone(),
            id: self.id,
            shared,
        })
    }
}

#[derive(Clone)]
pub(crate) struct CommittedUpgrade {
    _inner: Arc<RuntimeInner>,
    id: u64,
    shared: Arc<EntryShared>,
}

impl fmt::Debug for CommittedUpgrade {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CommittedUpgrade")
            .field("id", &self.id)
            .field(
                "terminal_state",
                &self.shared.terminal_state.load(Ordering::SeqCst),
            )
            .field("terminal_cause", &self.terminal_cause())
            .finish_non_exhaustive()
    }
}

impl CommittedUpgrade {
    pub(crate) fn submit_terminal(&self, cause: UpgradeTerminalCause) {
        self.shared
            .begin_closing(cause, Instant::now(), self.shared.cleanup_grace);
    }

    pub(crate) async fn wait_closed(&self) -> Result<(), crate::RuntimeError> {
        loop {
            let notified = self.shared.closed.notified();
            if self.shared.terminal_state.load(Ordering::SeqCst) == ENTRY_CLOSED {
                return if self.shared.task_failed.load(Ordering::SeqCst) {
                    Err(crate::RuntimeError::ServiceFailure)
                } else {
                    Ok(())
                };
            }
            notified.await;
        }
    }

    pub(crate) fn terminal_cause(&self) -> Option<UpgradeTerminalCause> {
        *lock(&self.shared.winning_cause)
    }

    #[cfg(test)]
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    #[cfg(test)]
    fn timing(&self) -> EntryTiming {
        *lock(&self.shared.timing)
    }
}

impl EntryShared {
    fn begin_graceful_drain(&self, now: Instant) {
        if self.terminal_state.load(Ordering::SeqCst) != ENTRY_OPEN {
            return;
        }
        self.graceful_drain.store(true, Ordering::SeqCst);
        let cutoff = now.checked_add(self.cleanup_grace).unwrap_or(now);
        let mut timing = lock(&self.timing);
        timing.cleanup_cutoff = timing.cleanup_cutoff.min(cutoff);
        drop(timing);
        self.changed.notify_waiters();
    }

    fn apply_activity_deadline(&self) {
        let idle = self.activity.idle_state();
        if idle.expired {
            self.begin_closing(
                UpgradeTerminalCause::IdleTimeout,
                idle.idle_stop,
                self.cleanup_grace,
            );
            return;
        }
        let mut timing = lock(&self.timing);
        timing.idle_stop = idle.idle_stop;
        if self.graceful_drain.load(Ordering::SeqCst) {
            let activity_cutoff = Instant::now()
                .checked_add(self.cleanup_grace)
                .unwrap_or(timing.cleanup_limit)
                .min(idle.idle_stop)
                .min(timing.application_stop)
                .min(timing.cleanup_limit);
            timing.cleanup_cutoff = timing.cleanup_cutoff.max(activity_cutoff);
        }
        drop(timing);
        self.changed.notify_waiters();
    }

    fn lower_for_shutdown(&self, deadline: Instant) {
        {
            let mut timing = lock(&self.timing);
            if deadline <= timing.application_stop {
                timing.application_stop = deadline;
                timing.stop_cause = UpgradeTerminalCause::Shutdown;
            }
            timing.cleanup_cutoff = timing.cleanup_cutoff.min(deadline);
            timing.cleanup_limit = timing.cleanup_limit.min(deadline);
        }
        self.changed.notify_waiters();
    }

    fn begin_closing(&self, cause: UpgradeTerminalCause, now: Instant, cleanup_grace: Duration) {
        if self
            .terminal_state
            .compare_exchange(
                ENTRY_OPEN,
                ENTRY_CLOSE_REQUESTED,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_err()
        {
            return;
        }
        *lock(&self.winning_cause) = Some(cause);
        let cause_cutoff = now.checked_add(cleanup_grace).unwrap_or(now);
        let mut timing = lock(&self.timing);
        timing.application_stop = timing.application_stop.min(now);
        // A provisional half-close drain has its own moving cutoff. Terminal
        // close and audit receive a fresh grace window, still capped by the
        // entry's absolute cleanup limit or a lowered shutdown deadline.
        timing.cleanup_cutoff = cause_cutoff.min(timing.cleanup_limit);
        drop(timing);
        let lifecycle = lock(&self.lifecycle).take();
        if let Some(lifecycle) = lifecycle {
            lifecycle.close_at(cause, now);
        }
        if self
            .terminal_state
            .compare_exchange(
                ENTRY_CLOSE_REQUESTED,
                ENTRY_CLOSE_WAITING_SETUP,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
        {
            self.finish_close_request();
        }
    }

    fn finish_close_request(&self) {
        if self.setup_state.load(Ordering::SeqCst) == SETUP_POLLING {
            return;
        }
        if self
            .terminal_state
            .compare_exchange(
                ENTRY_CLOSE_WAITING_SETUP,
                ENTRY_CLOSING,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
        {
            self.changed.notify_waiters();
        }
    }
}

struct EntryCompletionGuard {
    inner: Arc<RuntimeInner>,
    id: u64,
    shared: Arc<EntryShared>,
    completed: bool,
}

struct EntryCoordinatorStart {
    shared: Arc<EntryShared>,
    snapshot: UpgradedStreamSnapshot,
    plan: UpgradeEntryPlan,
}

impl Drop for EntryCompletionGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.shared.task_failed.store(true, Ordering::SeqCst);
        }
        self.inner.close_entry(self.id);
    }
}

async fn run_task_supervisor(
    mut receiver: mpsc::UnboundedReceiver<SupervisorCommand>,
    inner: std::sync::Weak<RuntimeInner>,
) {
    let mut tasks = JoinSet::new();
    let mut aborts = HashMap::<TaskId, AbortHandle>::new();
    let mut join_waiters =
        HashMap::<TaskId, oneshot::Sender<Result<(), tokio::task::JoinError>>>::new();
    let mut stopping = false;
    loop {
        if stopping && tasks.is_empty() {
            return;
        }
        tokio::select! {
            biased;
            joined = tasks.join_next_with_id(), if !tasks.is_empty() => {
                let joined = joined.expect("non-empty supervisor task set yields a task");
                handle_supervisor_join(joined, &inner, &mut aborts, &mut join_waiters);
            }
            command = receiver.recv(), if !stopping => {
                match command {
                    Some(SupervisorCommand::Track(task)) => {
                        let task_id = task.id();
                        let kind = task.kind();
                        let replaced = aborts.insert(task_id, task.abort_handle());
                        debug_assert!(replaced.is_none(), "Tokio task identifiers are unique");
                        tasks.spawn(async move {
                            let panicked = task.await.is_err_and(|error| error.is_panic());
                            SupervisorTaskCompletion::Tracked {
                                task_id,
                                kind,
                                panicked,
                            }
                        });
                    }
                    Some(SupervisorCommand::SpawnJoinable {
                        task,
                        joined,
                        registered,
                        before_start,
                    }) => {
                        before_start();
                        let abort = tasks.spawn(async move {
                            task.await;
                            SupervisorTaskCompletion::Joinable
                        });
                        let id = abort.id();
                        let owner_abort = abort.clone();
                        let replaced = aborts.insert(id, abort);
                        debug_assert!(replaced.is_none(), "Tokio task identifiers are unique");
                        let replaced = join_waiters.insert(id, joined);
                        debug_assert!(replaced.is_none(), "joinable task identifiers are unique");
                        let _ = registered.send(owner_abort);
                    }
                    Some(SupervisorCommand::Stop) | None => {
                        for abort in aborts.values() {
                            abort.abort();
                        }
                        stopping = true;
                    }
                }
            }
        }
    }
}

fn handle_supervisor_join(
    joined: Result<(TaskId, SupervisorTaskCompletion), tokio::task::JoinError>,
    inner: &std::sync::Weak<RuntimeInner>,
    aborts: &mut HashMap<TaskId, AbortHandle>,
    join_waiters: &mut HashMap<TaskId, oneshot::Sender<Result<(), tokio::task::JoinError>>>,
) {
    let (id, completion, result) = match joined {
        Ok((id, completion)) => (id, Some(completion), Ok(())),
        Err(error) => (error.id(), None, Err(error)),
    };
    let tracked_id = match completion {
        Some(SupervisorTaskCompletion::Tracked {
            task_id,
            kind,
            panicked,
        }) => {
            if let Some(inner) = inner.upgrade() {
                let entry_id = match kind {
                    OwnedTaskKind::Origin(id) | OwnedTaskKind::Coordinator(id) => id,
                };
                if panicked {
                    let shared = {
                        let state = lock(&inner.state);
                        state
                            .entries
                            .get(&entry_id)
                            .map(|entry| entry.shared.clone())
                    };
                    if let Some(shared) = shared {
                        shared.task_failed.store(true, Ordering::SeqCst);
                        shared.begin_closing(
                            UpgradeTerminalCause::RelayError,
                            Instant::now(),
                            shared.cleanup_grace,
                        );
                    }
                }
                if matches!(kind, OwnedTaskKind::Origin(_)) {
                    inner.complete_handshake(entry_id);
                }
            }
            Some(task_id)
        }
        Some(SupervisorTaskCompletion::Joinable) | None => None,
    };
    aborts.remove(&tracked_id.unwrap_or(id));
    if let Some(waiter) = join_waiters.remove(&id) {
        if let Err(Err(error)) = waiter.send(result)
            && !error.is_cancelled()
        {
            let _ = error;
        }
    } else if let Err(error) = result
        && !error.is_cancelled()
    {
        let _ = error;
    }
}

fn handle_entry_task_completion(
    shared: &EntryShared,
    cleanup_grace: Duration,
    tasks: &mut JoinSet<EntryTaskResult>,
    phase: &mut EntryPhase,
    terminal_control: &mut ActiveUpgradeTerminalControl,
    joined: Result<EntryTaskResult, tokio::task::JoinError>,
) {
    if joined.as_ref().is_err_and(tokio::task::JoinError::is_panic) {
        shared.task_failed.store(true, Ordering::SeqCst);
    }
    match (*phase, joined) {
        (EntryPhase::Establishing, Ok(EntryTaskResult::Setup(Ok(pair)))) => {
            *phase = EntryPhase::Established;
            let mut pair = Some(pair);
            let rejected = {
                let timing = lock(&shared.timing);
                let now = Instant::now();
                if shared.terminal_state.load(Ordering::SeqCst) == ENTRY_OPEN
                    && now < timing.application_stop
                {
                    let pair = pair.take().expect("relay pair is promoted once");
                    match terminal_control.start_relay(pair) {
                        Ok((terminal_signal, relay_completion)) => {
                            tasks.spawn(
                                async move { EntryTaskResult::Relay(relay_completion.await) },
                            );
                            tasks.spawn(async move {
                                EntryTaskResult::RelaySignal(terminal_signal.await)
                            });
                            None
                        }
                        Err(cause) => Some((cause, now)),
                    }
                } else if shared.terminal_state.load(Ordering::SeqCst) == ENTRY_OPEN
                    && now >= timing.application_stop
                {
                    Some((timing.stop_cause, timing.application_stop))
                } else {
                    None
                }
            };
            drop(pair);
            if let Some((cause, at)) = rejected {
                shared.begin_closing(cause, at, cleanup_grace);
            }
        }
        (EntryPhase::Establishing, Ok(EntryTaskResult::Setup(Err(cause))))
        | (EntryPhase::Established, Ok(EntryTaskResult::Relay(cause))) => {
            shared.begin_closing(cause, Instant::now(), cleanup_grace);
        }
        (EntryPhase::Establishing, Err(_)) => {
            shared.begin_closing(
                UpgradeTerminalCause::SetupFailed,
                Instant::now(),
                cleanup_grace,
            );
        }
        (EntryPhase::Established, Ok(EntryTaskResult::RelaySignal(signal))) => match signal {
            UpgradeRelaySignal::HalfClosed => shared.begin_graceful_drain(Instant::now()),
            UpgradeRelaySignal::Terminal(cause) => {
                shared.begin_closing(cause, Instant::now(), cleanup_grace);
            }
        },
        (EntryPhase::Established, Err(_)) => {
            shared.begin_closing(
                UpgradeTerminalCause::RelayError,
                Instant::now(),
                cleanup_grace,
            );
        }
        (
            _,
            Ok(
                EntryTaskResult::TerminalControl
                | EntryTaskResult::Setup(_)
                | EntryTaskResult::Relay(_)
                | EntryTaskResult::RelaySignal(_),
            ),
        ) => {}
    }
}

struct EntryCleanupAuthority {
    established: bool,
    terminal_control: ActiveUpgradeTerminalControl,
    forwarding_terminal: ForwardingTerminalOwner,
    observation: Option<SharedForwardingObservation>,
    cause: UpgradeTerminalCause,
}

async fn finish_entry_cleanup_with_hook<Hook>(
    shared: &EntryShared,
    tasks: &mut JoinSet<EntryTaskResult>,
    authority: EntryCleanupAuthority,
    before_close_authorization: Hook,
) where
    Hook: FnOnce(),
{
    let cause = authority.cause;
    let mut forwarding_terminal = authority.forwarding_terminal;
    let (mut raw_teardown, established_close) = authority.terminal_control.into_parts();
    raw_teardown.request_stop();
    let provisional_half_close =
        cause == UpgradeTerminalCause::PeerClosed && shared.graceful_drain.load(Ordering::SeqCst);
    if !provisional_half_close {
        abort_entry_tasks(shared, tasks).await;
    }
    'cleanup: {
        // A first graceful EOF is provisional. Let the reverse relay drain
        // inside the coordinator's existing cleanup window before terminal
        // close/audit can abort the transport or report completion.
        while provisional_half_close && !tasks.is_empty() {
            let changed = shared.changed.notified();
            let cutoff = lock(&shared.timing).cleanup_cutoff;
            if Instant::now() >= cutoff {
                abort_entry_tasks(shared, tasks).await;
                break;
            }
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(cutoff) => {
                    abort_entry_tasks(shared, tasks).await;
                    break;
                }
                joined = tasks.join_next() => {
                    record_entry_join_failure(shared, joined);
                }
                () = changed => {}
            }
        }
        if Instant::now() >= lock(&shared.timing).cleanup_cutoff {
            abort_entry_tasks(shared, tasks).await;
        }
        let cutoff = lock(&shared.timing).cleanup_cutoff;
        if raw_teardown.join_until(cutoff).await.is_err() {
            shared.task_failed.store(true, Ordering::SeqCst);
        }
        if Instant::now() >= lock(&shared.timing).cleanup_cutoff {
            abort_entry_tasks(shared, tasks).await;
            break 'cleanup;
        }
        before_close_authorization();
        let mut established_close = authority.established.then_some(established_close);
        let admitted = {
            let timing = lock(&shared.timing);
            if Instant::now() >= timing.cleanup_cutoff {
                false
            } else {
                if let Some(established_close) = established_close.take() {
                    tasks.spawn(async move {
                        established_close(cause).await;
                        EntryTaskResult::TerminalControl
                    });
                }
                tasks.spawn(async move {
                    let outcome = match cause {
                        UpgradeTerminalCause::PeerClosed => ForwardingTerminalOutcome::Completed,
                        UpgradeTerminalCause::Shutdown | UpgradeTerminalCause::Cancelled => {
                            ForwardingTerminalOutcome::Cancelled
                        }
                        _ => ForwardingTerminalOutcome::Failed,
                    };
                    if let Ok(finish) = forwarding_terminal.begin_finish(outcome)
                        && finish.await.is_ok()
                    {
                        forwarding_terminal.complete();
                    }
                    EntryTaskResult::TerminalControl
                });
                true
            }
        };
        if !admitted {
            drop(established_close);
            abort_entry_tasks(shared, tasks).await;
            break 'cleanup;
        }
        while !tasks.is_empty() {
            let changed = shared.changed.notified();
            let cutoff = lock(&shared.timing).cleanup_cutoff;
            if Instant::now() >= cutoff {
                abort_entry_tasks(shared, tasks).await;
                break 'cleanup;
            }
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(cutoff) => {
                    abort_entry_tasks(shared, tasks).await;
                    break 'cleanup;
                }
                joined = tasks.join_next() => {
                    record_entry_join_failure(shared, joined);
                }
                () = changed => {}
            }
        }
    }
    complete_committed_upgrade_observation(authority.observation.as_ref(), cause);
}

fn complete_committed_upgrade_observation(
    observation: Option<&SharedForwardingObservation>,
    cause: UpgradeTerminalCause,
) {
    let Some(observation) = observation else {
        return;
    };
    let source = match cause {
        UpgradeTerminalCause::PeerClosed => ForwardingSourceOutcome::Complete,
        UpgradeTerminalCause::Shutdown | UpgradeTerminalCause::Cancelled => {
            ForwardingSourceOutcome::PolicyCancelled
        }
        UpgradeTerminalCause::RelayError
        | UpgradeTerminalCause::IdleTimeout
        | UpgradeTerminalCause::LifetimeExpired
        | UpgradeTerminalCause::SetupFailed
        | UpgradeTerminalCause::DownstreamWriteFailed => ForwardingSourceOutcome::TransportFailure,
    };
    let delivery = match cause {
        UpgradeTerminalCause::PeerClosed => ForwardingDeliveryOutcome::Delivered,
        UpgradeTerminalCause::Cancelled => ForwardingDeliveryOutcome::DownstreamCancelled,
        UpgradeTerminalCause::RelayError
        | UpgradeTerminalCause::IdleTimeout
        | UpgradeTerminalCause::LifetimeExpired
        | UpgradeTerminalCause::Shutdown
        | UpgradeTerminalCause::SetupFailed
        | UpgradeTerminalCause::DownstreamWriteFailed => ForwardingDeliveryOutcome::DeliveryFailed,
    };
    observation.response_source_complete(source);
    observation.delivery_complete(delivery);
}

fn complete_unpublished_upgrade_observation(
    observation: Option<&SharedForwardingObservation>,
    outcome: ForwardingTerminalOutcome,
) {
    let Some(observation) = observation else {
        return;
    };
    let (source, delivery) = match outcome {
        ForwardingTerminalOutcome::Completed => (
            ForwardingSourceOutcome::Complete,
            ForwardingDeliveryOutcome::Delivered,
        ),
        ForwardingTerminalOutcome::Cancelled => (
            ForwardingSourceOutcome::PolicyCancelled,
            ForwardingDeliveryOutcome::DownstreamCancelled,
        ),
        ForwardingTerminalOutcome::Failed => (
            ForwardingSourceOutcome::TransportFailure,
            ForwardingDeliveryOutcome::DeliveryFailed,
        ),
    };
    observation.response_source_complete(source);
    observation.delivery_complete(delivery);
}

async fn abort_entry_tasks(shared: &EntryShared, tasks: &mut JoinSet<EntryTaskResult>) {
    tasks.abort_all();
    while let Some(joined) = tasks.join_next().await {
        record_entry_join_failure(shared, Some(joined));
    }
}

fn record_entry_join_failure(
    shared: &EntryShared,
    joined: Option<Result<EntryTaskResult, tokio::task::JoinError>>,
) {
    if joined.is_some_and(|result| result.is_err_and(|error| error.is_panic())) {
        shared.task_failed.store(true, Ordering::SeqCst);
    }
}

async fn run_entry_coordinator(
    inner: Arc<RuntimeInner>,
    shared: Arc<EntryShared>,
    snapshot: UpgradedStreamSnapshot,
    plan: UpgradeEntryPlan,
) {
    run_entry_coordinator_with_hooks(inner, shared, snapshot, plan, || {}, || {}, || {}).await;
}

#[allow(
    clippy::too_many_lines,
    reason = "one coordinator intentionally owns every terminal source"
)]
async fn run_entry_coordinator_with_hooks<RawHook, SetupHook, CloseHook>(
    inner: Arc<RuntimeInner>,
    shared: Arc<EntryShared>,
    snapshot: UpgradedStreamSnapshot,
    plan: UpgradeEntryPlan,
    before_raw_start: RawHook,
    before_setup_authorization: SetupHook,
    before_close_authorization: CloseHook,
) where
    RawHook: FnOnce() + Send + 'static,
    SetupHook: FnOnce(),
    CloseHook: FnOnce(),
{
    run_entry_coordinator_with_timer_hook(
        inner,
        shared,
        snapshot,
        plan,
        before_raw_start,
        before_setup_authorization,
        before_close_authorization,
        |_| {},
    )
    .await;
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "test hook observes the coordinator's sole timer snapshot boundary"
)]
async fn run_entry_coordinator_with_timer_hook<RawHook, SetupHook, CloseHook, TimerHook>(
    inner: Arc<RuntimeInner>,
    shared: Arc<EntryShared>,
    snapshot: UpgradedStreamSnapshot,
    plan: UpgradeEntryPlan,
    before_raw_start: RawHook,
    before_setup_authorization: SetupHook,
    before_close_authorization: CloseHook,
    mut after_timer_snapshot: TimerHook,
) where
    RawHook: FnOnce() + Send + 'static,
    SetupHook: FnOnce(),
    CloseHook: FnOnce(),
    TimerHook: FnMut(EntryTiming),
{
    let UpgradeEntryPlan {
        setup,
        terminal_control,
        admission,
        retention,
        cancellation,
        forwarding_terminal,
        observation,
    } = plan;
    // Production commit has already taken and dropped this value. Direct
    // coordinator tests use the checked test constructor and release it here.
    drop(admission);
    drop(retention);
    let cleanup_grace = shared.cleanup_grace;
    let mut tasks = JoinSet::new();
    let mut cancellation = cancellation.cancelled_owned();
    let mut phase = EntryPhase::Establishing;
    let Ok(terminal_control) = terminal_control
        .activate_with_hook(&inner, before_raw_start)
        .await
    else {
        let cause = match lock(&shared.timing).stop_cause {
            UpgradeTerminalCause::Shutdown => UpgradeTerminalCause::Shutdown,
            _ => UpgradeTerminalCause::SetupFailed,
        };
        shared.begin_closing(cause, Instant::now(), cleanup_grace);
        complete_committed_upgrade_observation(observation.as_ref(), cause);
        return;
    };
    let mut terminal_control = Some(terminal_control);
    let mut pending_setup = Some((setup, snapshot));
    let mut before_setup_authorization = Some(before_setup_authorization);
    let mut before_close_authorization = Some(before_close_authorization);
    let mut activity_sequence = shared.activity.sequence();

    loop {
        while let Some(joined) = tasks.try_join_next() {
            handle_entry_task_completion(
                &shared,
                cleanup_grace,
                &mut tasks,
                &mut phase,
                terminal_control
                    .as_mut()
                    .expect("open entry retains terminal control"),
                joined,
            );
        }
        let changed = shared.changed.notified();
        let activity_changed = shared.activity.changed.notified();
        let current_activity_sequence = shared.activity.sequence();
        if current_activity_sequence != activity_sequence {
            activity_sequence = current_activity_sequence;
            shared.apply_activity_deadline();
        }
        if shared.terminal_state.load(Ordering::SeqCst) == ENTRY_OPEN {
            let timing = *lock(&shared.timing);
            let now = Instant::now();
            if now >= timing.application_stop {
                shared.begin_closing(timing.stop_cause, timing.application_stop, cleanup_grace);
            } else if now >= timing.idle_stop {
                shared.begin_closing(
                    UpgradeTerminalCause::IdleTimeout,
                    timing.idle_stop,
                    cleanup_grace,
                );
            } else if shared.graceful_drain.load(Ordering::SeqCst) && now >= timing.cleanup_cutoff {
                shared.begin_closing(
                    UpgradeTerminalCause::PeerClosed,
                    timing.cleanup_cutoff,
                    cleanup_grace,
                );
            }
        }

        if shared.terminal_state.load(Ordering::SeqCst) == ENTRY_CLOSING {
            let cause =
                lock(&shared.winning_cause).expect("closing entry has a winning terminal cause");
            let established = phase == EntryPhase::Established
                || shared.setup_state.load(Ordering::SeqCst) == SETUP_SUCCEEDED;
            let control = terminal_control
                .take()
                .expect("entry cleanup owns terminal control");
            finish_entry_cleanup_with_hook(
                &shared,
                &mut tasks,
                EntryCleanupAuthority {
                    established,
                    terminal_control: control,
                    forwarding_terminal,
                    observation,
                    cause,
                },
                before_close_authorization
                    .take()
                    .expect("entry cleanup is entered once"),
            )
            .await;
            return;
        }

        match shared.terminal_state.load(Ordering::SeqCst) {
            ENTRY_CLOSE_REQUESTED | ENTRY_CLOSE_WAITING_SETUP => {
                changed.await;
                continue;
            }
            ENTRY_CLOSED => return,
            _ => {}
        }

        if let Some((build, snapshot)) = pending_setup.take() {
            before_setup_authorization
                .take()
                .expect("setup authorization is attempted once")();
            let mut pending = Some((build, snapshot));
            let (admitted, stop) = {
                let timing = lock(&shared.timing);
                if shared.terminal_state.load(Ordering::SeqCst) == ENTRY_OPEN
                    && Instant::now() < timing.application_stop
                {
                    let (build, snapshot) = pending.take().expect("setup is admitted once");
                    let setup_shared = shared.clone();
                    tasks.spawn(async move {
                        let setup = LinearizedSetupTask {
                            shared: setup_shared,
                            build: Some(build),
                            snapshot: Some(snapshot),
                            setup: None,
                        };
                        EntryTaskResult::Setup(setup.await)
                    });
                    (true, None)
                } else {
                    (false, Some(*timing))
                }
            };
            drop(pending);
            if !admitted {
                if shared.terminal_state.load(Ordering::SeqCst) == ENTRY_OPEN {
                    let timing = stop.expect("rejected setup has terminal timing");
                    shared.begin_closing(timing.stop_cause, timing.application_stop, cleanup_grace);
                }
                continue;
            }
        }

        let timing = *lock(&shared.timing);
        after_timer_snapshot(timing);
        tokio::select! {
            biased;
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(joined) = joined {
                    handle_entry_task_completion(
                        &shared,
                        cleanup_grace,
                        &mut tasks,
                        &mut phase,
                        terminal_control
                            .as_mut()
                            .expect("open entry retains terminal control"),
                        joined,
                    );
                }
            }
            () = tokio::time::sleep_until(timing.cleanup_cutoff) => {}
            () = tokio::time::sleep_until(timing.application_stop) => {}
            () = tokio::time::sleep_until(timing.idle_stop) => {}
            () = activity_changed => {}
            () = cancellation.as_mut() => {
                shared.begin_closing(
                    UpgradeTerminalCause::Cancelled,
                    Instant::now(),
                    cleanup_grace,
                );
            }
            () = changed => {}
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct UpgradeRuntimeCounts {
    pub(crate) maximum_slots: usize,
    pub(crate) maximum_bytes: usize,
    pub(crate) reserved_slots: usize,
    pub(crate) reserved_bytes: usize,
    pub(crate) uncommitted: usize,
    pub(crate) committed: usize,
    pub(crate) tracked_tasks: usize,
    pub(crate) accepting: bool,
}

/// Closed activation and limit-validation failures for [`UpgradeRuntime`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum UpgradeRuntimeError {
    /// The active-upgrade limit was zero.
    #[error("upgrade runtime requires at least one active slot")]
    ZeroActiveUpgrades,
    /// The aggregate fixed-buffer limit was zero.
    #[error("upgrade runtime requires a positive aggregate buffer limit")]
    ZeroBufferBytes,
    /// The directional relay-buffer size was zero.
    #[error("upgrade runtime requires a positive relay buffer size")]
    ZeroRelayBufferBytes,
    /// The maximum post-commit lifetime was zero.
    #[error("upgrade runtime requires a positive maximum lifetime")]
    ZeroLifetime,
    /// Two directional relay buffers overflowed addressable capacity.
    #[error("two relay buffers overflow addressable capacity")]
    RelayCapacityOverflow,
    /// Baseline process capacity multiplication overflowed.
    #[error("baseline relay capacity multiplication overflowed")]
    BaselineCapacityOverflow,
    /// Aggregate capacity cannot hold the configured baseline relay buffers.
    #[error("aggregate buffer capacity cannot hold every admitted stream's relay buffers")]
    InsufficientBaselineCapacity,
    /// Lifetime plus the fixed cleanup cutoff overflowed the executor clock.
    #[error("upgrade lifetime arithmetic overflowed")]
    LifetimeOverflow,
    /// Activation was attempted outside a Tokio runtime.
    #[error("upgrade runtime construction requires an active Tokio runtime")]
    RuntimeUnavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum UpgradeAdmissionError {
    #[error("upgrade admission is closed")]
    Closed,
    #[error("active upgrade capacity is exhausted")]
    SlotCapacity,
    #[error("upgrade buffer capacity is exhausted")]
    BufferCapacity,
    #[error("upgrade admission identifier space is exhausted")]
    IdentifierExhausted,
    #[error("upgrade mandatory working-set allocation failed")]
    AllocationFailed,
    #[error("upgrade resource admission denied")]
    ResourceDenied(UpgradeAdmissionDenial),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum UpgradeHandshakeSpawnError {
    #[error(transparent)]
    Admission(#[from] UpgradeAdmissionError),
    #[error("the upgrade task supervisor stopped")]
    SupervisorStopped,
}

pub(crate) struct UpgradeHandshakeSpawnFailure<Build> {
    error: UpgradeHandshakeSpawnError,
    build: Build,
}

impl<Build> UpgradeHandshakeSpawnFailure<Build> {
    fn new(error: UpgradeHandshakeSpawnError, build: Build) -> Self {
        Self { error, build }
    }

    pub(crate) fn into_parts(self) -> (UpgradeHandshakeSpawnError, Build) {
        (self.error, self.build)
    }
}

impl<Build> fmt::Debug for UpgradeHandshakeSpawnFailure<Build> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UpgradeHandshakeSpawnFailure")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl<Build> PartialEq<UpgradeHandshakeSpawnError> for UpgradeHandshakeSpawnFailure<Build> {
    fn eq(&self, other: &UpgradeHandshakeSpawnError) -> bool {
        self.error == *other
    }
}

impl<Build> PartialEq for UpgradeHandshakeSpawnFailure<Build> {
    fn eq(&self, other: &Self) -> bool {
        self.error == other.error
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum UpgradeCommitError {
    #[error("upgrade admission closed before commit")]
    AdmissionClosed,
    #[error("the runtime-owned upgrade handshake was already released")]
    HandshakeReleased,
    #[error("upgrade lifetime arithmetic overflowed")]
    LifetimeOverflow,
    #[error("upgrade idle-timeout arithmetic overflowed")]
    IdleTimeoutOverflow,
    #[error("the upgrade task supervisor stopped")]
    SupervisorStopped,
}

pub(crate) struct UpgradeCommitFailure {
    error: UpgradeCommitError,
    plan: Box<UpgradeEntryPlan>,
}

impl UpgradeCommitFailure {
    fn new(error: UpgradeCommitError, plan: UpgradeEntryPlan) -> Self {
        Self {
            error,
            plan: Box::new(plan),
        }
    }

    pub(crate) fn into_parts(self) -> (UpgradeCommitError, UpgradeEntryPlan) {
        (self.error, *self.plan)
    }
}

impl fmt::Debug for UpgradeCommitFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UpgradeCommitFailure")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl PartialEq<UpgradeCommitError> for UpgradeCommitFailure {
    fn eq(&self, other: &UpgradeCommitError) -> bool {
        self.error == *other
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc as std_mpsc;
    use std::thread;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;

    use super::*;
    use crate::upgrade_relay::EstablishedUpgradeKind;
    use credential_core::{
        BoxCredentialFuture, CredentialError, ManagedLeaseAuthority, ManagedLeaseRenewal,
        ManagedStreamLeaseGrant,
    };
    use http_access_redaction::{
        PreparedRedactionSnapshot, ProfileRepresentation, RedactionLimits, RedactionProfileSpec,
        RedactionRuleSpec, RedactionSnapshot, RedactionSnapshotSpec, RulePayloads,
    };
    use http_access_types::{
        BodyLimits, BodyRepresentation, CanonicalAuthority, CanonicalHost, CanonicalUrl,
        DecisionProvenance, DecisionReason, DecisionReasonCategory, EffectivePolicy,
        ForwardingPlanInput, HttpProtocol, HttpScheme, PolicyGeneration, RedactionRef,
        RedirectPolicy, RequestBinding, RequestBodyPolicy, ResponsePolicy, Route, SnapshotIdentity,
        StableId, StageTimeouts, TrailerPolicy, TransportSecurity, UpgradeProtocol,
    };

    fn limits(slots: usize, bytes: usize) -> UpgradeRuntimeLimits {
        UpgradeRuntimeLimits::new(slots, bytes, 2, Duration::from_secs(60))
    }

    fn short_limits(lifetime: Duration, cleanup: Duration) -> UpgradeRuntimeLimits {
        UpgradeRuntimeLimits::new(2, 64 * 1024, 2, lifetime).with_cleanup_grace(cleanup)
    }

    fn admission_plan(rule: u8, profile: Option<RedactionProfile>) -> UpgradeAdmissionPlan {
        UpgradeAdmissionPlan::from_checked_parts(
            PlanBinding::from_bytes([rule; 32]),
            UpgradePolicy::WebSocket,
            profile,
            Duration::from_secs(30),
        )
        .unwrap()
    }

    fn stream_snapshot(profile: Option<RedactionProfile>) -> UpgradedStreamSnapshot {
        let plan = admission_plan(0, profile);
        let reservation = allocate_reservation(
            limits(1, usize::MAX),
            Reservation {
                bytes: 4 + plan.fixed_bytes(),
            },
            plan,
            Box::new(()),
        )
        .unwrap();
        UpgradedStreamSnapshot {
            wire_profile: reservation
                .plan
                .wire_redaction
                .map(|profile| UpgradeWireProfile {
                    profile,
                    _seal: UpgradeWireSeal,
                }),
            working_set: reservation.working_set,
            activity: Arc::new(UpgradeActivity::new()),
            message_processing: None,
            message_observations: None,
        }
    }

    fn inert_raw_teardown()
    -> impl FnOnce(UpgradeRawTeardownSignal) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + 'static
    {
        |signal| Box::pin(signal.requested())
    }

    fn inert_control() -> UpgradeTerminalControl {
        UpgradeTerminalControl::new_for_test(inert_raw_teardown(), |_| async {})
    }

    fn plan<Build, Setup>(build: Build) -> UpgradeEntryPlan
    where
        Build: FnOnce(UpgradedStreamSnapshot) -> Setup + Send + 'static,
        Setup: Future<Output = Result<UpgradeRelayPair, UpgradeTerminalCause>> + Send + 'static,
    {
        UpgradeEntryPlan::new_for_test(inert_control(), build)
    }

    fn parked_plan() -> UpgradeEntryPlan {
        plan(|_| async {
            std::future::pending::<Result<UpgradeRelayPair, UpgradeTerminalCause>>().await
        })
    }

    struct LifecycleClock;

    impl crate::Clock for LifecycleClock {
        fn monotonic_millis(&self) -> u64 {
            0
        }

        fn unix_millis(&self) -> u64 {
            0
        }

        fn sleep_until(&self, _deadline_millis: u64) -> crate::BoxFuture<'static, ()> {
            Box::pin(std::future::pending())
        }
    }

    #[derive(Default)]
    struct RecordingLifecycleObserver(Mutex<Vec<crate::TerminalLifecycleReport>>);

    impl crate::TerminalLifecycleObserver for RecordingLifecycleObserver {
        fn terminal(&self, report: crate::TerminalLifecycleReport) {
            lock(&self.0).push(report);
        }
    }

    fn timer_shared(
        application_stop: Instant,
        idle_stop: Instant,
        cleanup_cutoff: Instant,
        cleanup_grace: Duration,
        activity: Arc<UpgradeActivity>,
    ) -> Arc<EntryShared> {
        Arc::new(EntryShared {
            timing: Mutex::new(EntryTiming {
                application_stop,
                idle_stop,
                cleanup_cutoff,
                cleanup_limit: cleanup_cutoff,
                stop_cause: UpgradeTerminalCause::LifetimeExpired,
            }),
            cleanup_grace,
            winning_cause: Mutex::new(None),
            lifecycle: Mutex::new(None),
            setup_state: AtomicU8::new(SETUP_IDLE),
            changed: Notify::new(),
            terminal_state: AtomicU8::new(ENTRY_OPEN),
            graceful_drain: AtomicBool::new(false),
            closed: Notify::new(),
            activity,
            task_failed: AtomicBool::new(false),
        })
    }

    fn wire_profile(replacement: &[u8], literal: &[u8]) -> RedactionProfile {
        wire_profile_with_identity(replacement, literal).1
    }

    fn wire_profile_with_identity(
        replacement: &[u8],
        literal: &[u8],
    ) -> (SnapshotIdentity, RedactionProfile) {
        let id = StableId::new("wire").unwrap();
        let limits = RedactionLimits::new(1024, 1024, 1024, 1024, false, 1, 64, 64).unwrap();
        let prepared = PreparedRedactionSnapshot::prepare(
            RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
                id.clone(),
                ProfileRepresentation::Text,
                replacement.to_vec(),
                limits,
                vec![RedactionRuleSpec::new(
                    vec![literal.to_vec()],
                    Vec::new(),
                    Vec::new(),
                    RulePayloads::Both,
                )],
            )]),
            || false,
        )
        .unwrap();
        let identity = SnapshotIdentity::new();
        let snapshot =
            RedactionSnapshot::activate(identity.clone(), 1, prepared, Vec::new(), || false)
                .unwrap();
        let profile = snapshot
            .profile(&RedactionRef::new(identity.clone(), id, 1).unwrap())
            .unwrap();
        (identity, profile)
    }

    fn forwarding_plan(
        identity: SnapshotIdentity,
        redaction: Option<RedactionRef>,
        upgrade: UpgradePolicy,
    ) -> ForwardingPlan {
        let scheme = HttpScheme::Http;
        let origin = CanonicalUrl::new(
            scheme,
            CanonicalAuthority::new(scheme, CanonicalHost::new("example.test").unwrap(), 80)
                .unwrap(),
            "/",
            None,
        )
        .unwrap();
        let body_limits = BodyLimits::new(1024, 1024, 1, 1, 1024, 0, 0).unwrap();
        ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity,
            request_binding: RequestBinding::from_bytes([1; 32]),
            origin,
            origin_protocol: HttpProtocol::Http1,
            route: Route::direct_origin(),
            origin_security: TransportSecurity::Cleartext,
            managed_network_policy: None,
            timeouts: StageTimeouts::new(1000, 1000, 1000, 1000).unwrap(),
            request_body: RequestBodyPolicy::new(
                BodyRepresentation::PreservedContentCoded,
                body_limits,
                TrailerPolicy::Deny,
            )
            .unwrap(),
            response: ResponsePolicy::new(body_limits, 1000, RedirectPolicy::ReturnToCaller)
                .unwrap(),
            request_mutation_batches: Vec::new(),
            response_mutation_batches: Vec::new(),
            redaction,
            capture: None,
            upgrade,
            provenance: DecisionProvenance::new(
                PolicyGeneration::new(1).unwrap(),
                EffectivePolicy::Default,
                DecisionReason::new(DecisionReasonCategory::Policy, 0),
                None,
            ),
            credential_mutations: Vec::new(),
        })
        .unwrap()
    }

    async fn wait_for_counts(
        runtime: &UpgradeRuntime,
        predicate: impl Fn(UpgradeRuntimeCounts) -> bool,
    ) -> UpgradeRuntimeCounts {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let notified = runtime.inner.changed.notified();
                let counts = runtime.counts();
                if predicate(counts) {
                    return counts;
                }
                notified.await;
            }
        })
        .await
        .expect("upgrade runtime counts did not converge")
    }

    #[test]
    fn constructor_binds_baseline_relay_capacity() {
        assert_eq!(
            validate_limits(UpgradeRuntimeLimits::new(
                1,
                usize::MAX,
                usize::MAX,
                Duration::from_secs(1),
            )),
            Err(UpgradeRuntimeError::RelayCapacityOverflow)
        );
        assert_eq!(
            validate_limits(UpgradeRuntimeLimits::new(
                usize::MAX,
                usize::MAX,
                1,
                Duration::from_secs(1),
            )),
            Err(UpgradeRuntimeError::BaselineCapacityOverflow)
        );
        assert_eq!(
            validate_limits(UpgradeRuntimeLimits::new(2, 11, 3, Duration::from_secs(1),)),
            Err(UpgradeRuntimeError::InsufficientBaselineCapacity)
        );
    }

    #[tokio::test]
    async fn upgrade_admission_and_relay_bounds() {
        let profile = assert_upgrade_plan_contracts();
        assert_upgrade_allocation_contracts(profile.clone()).await;

        let slot_runtime = UpgradeRuntime::try_new(limits(1, 64)).unwrap();
        let (release_tx, release_rx) = oneshot::channel();
        slot_runtime
            .try_spawn_handshake(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                move |handshake| async move {
                    assert_eq!(handshake.reserved_bytes(), 4);
                    let _ = release_rx.await;
                },
            )
            .unwrap();
        assert_eq!(slot_runtime.counts().reserved_bytes, 4);
        assert_eq!(
            slot_runtime
                .try_spawn_handshake(
                    admission_plan(1, None),
                    ForwardingCancellation::new(),
                    |_| async {}
                )
                .unwrap_err(),
            UpgradeHandshakeSpawnError::Admission(UpgradeAdmissionError::SlotCapacity)
        );
        let _ = release_tx.send(());
        wait_for_counts(&slot_runtime, |counts| counts.reserved_slots == 0).await;
        slot_runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;

        let wire_plan = admission_plan(0, Some(profile));
        let wire_reservation_bytes = 4 + wire_plan.fixed_bytes();
        let byte_runtime = UpgradeRuntime::try_new(limits(2, wire_reservation_bytes)).unwrap();
        let (release_tx, release_rx) = oneshot::channel();
        byte_runtime
            .try_spawn_handshake(
                wire_plan,
                ForwardingCancellation::new(),
                move |_| async move {
                    let _ = release_rx.await;
                },
            )
            .unwrap();
        assert_eq!(byte_runtime.counts().reserved_bytes, wire_reservation_bytes);
        assert_eq!(
            byte_runtime
                .try_spawn_handshake(
                    admission_plan(1, None),
                    ForwardingCancellation::new(),
                    |_| async {}
                )
                .unwrap_err(),
            UpgradeHandshakeSpawnError::Admission(UpgradeAdmissionError::BufferCapacity)
        );
        let _ = release_tx.send(());
        wait_for_counts(&byte_runtime, |counts| counts.reserved_slots == 0).await;
        byte_runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    fn assert_upgrade_plan_contracts() -> RedactionProfile {
        assert_eq!(
            UpgradeAdmissionPlan::from_checked_parts(
                PlanBinding::from_bytes([0; 32]),
                UpgradePolicy::Deny,
                None,
                Duration::from_secs(1),
            )
            .unwrap_err(),
            UpgradeAdmissionPlanError::UpgradeDenied
        );
        assert_eq!(admission_plan(0, None).fixed_bytes(), 0);
        let (profile_identity, profile) = wire_profile_with_identity(b"[X]", b"secret");
        let checked_plan = forwarding_plan(
            profile_identity,
            Some(profile.reference().clone()),
            UpgradePolicy::WebSocket,
        );
        let checked_admission = UpgradeAdmissionPlan::new(
            &checked_plan,
            Some(profile.clone()),
            None,
            None,
            Arc::new(UnmeteredUpgradeResources),
            Arc::new(IgnoreUpgradeDenials),
        )
        .expect("the exact checked plan/profile pair is admitted");
        assert_eq!(checked_admission.plan_binding(), checked_plan.binding());
        assert_eq!(
            UpgradeAdmissionPlan::new(
                &checked_plan,
                None,
                None,
                None,
                Arc::new(UnmeteredUpgradeResources),
                Arc::new(IgnoreUpgradeDenials),
            )
            .unwrap_err(),
            UpgradeAdmissionPlanError::RedactionMismatch
        );
        assert_eq!(
            UpgradeAdmissionPlan::from_checked_parts(
                PlanBinding::from_bytes([0; 32]),
                UpgradePolicy::Opaque(UpgradeProtocol::new("example").unwrap()),
                Some(profile.clone()),
                Duration::from_secs(1),
            )
            .unwrap_err(),
            UpgradeAdmissionPlanError::OpaqueWireRedaction
        );
        let initialized = allocate_initialized(17).unwrap();
        assert_eq!((initialized.len(), initialized.capacity()), (17, 17));
        let capacity = allocate_capacity(17).unwrap();
        assert_eq!((capacity.len(), capacity.capacity()), (0, 17));

        profile
    }

    async fn assert_upgrade_allocation_contracts(profile: RedactionProfile) {
        let failure_runtime = UpgradeRuntime::try_new(limits(1, 64)).unwrap();
        failure_runtime.fail_allocation_at(Some(4));
        let before = failure_runtime.counts();
        let attempted_before = failure_runtime.allocation_section_attempts();
        assert_eq!(
            failure_runtime
                .try_spawn_handshake(
                    admission_plan(7, None),
                    ForwardingCancellation::new(),
                    |_| async {}
                )
                .unwrap_err(),
            UpgradeHandshakeSpawnError::Admission(UpgradeAdmissionError::AllocationFailed)
        );
        assert_eq!(failure_runtime.counts(), before);
        assert_eq!(
            failure_runtime.allocation_section_attempts() - attempted_before,
            4
        );
        failure_runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;

        let allocation_plan = admission_plan(9, Some(profile.clone()));
        let projected_fixed_bytes = allocation_plan.fixed_bytes();
        let allocation = allocate_reservation(
            limits(1, usize::MAX),
            Reservation {
                bytes: 4 + projected_fixed_bytes,
            },
            allocation_plan,
            Box::new(()),
        )
        .unwrap();
        let parts = allocation.working_set.wire.into_parts();
        let matcher_bytes = parts.matcher_scratch.bytes();
        let matcher_storage = parts.matcher_scratch.into_storage();
        assert_eq!(
            (matcher_storage.starts.len() + matcher_storage.ends.len())
                * std::mem::size_of::<usize>(),
            matcher_bytes
        );
        let codec_bytes = parts.codec.bytes();
        let decoders = parts.codec.into_decoders();
        assert_eq!(
            decoders.iter().filter(|decoder| decoder.is_some()).count()
                * WEBSOCKET_INFLATE_STATE_BYTES,
            codec_bytes
        );
        assert_eq!(
            parts.client_control.capacity()
                + parts.server_control.capacity()
                + matcher_bytes
                + codec_bytes,
            projected_fixed_bytes
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn handshake_cannot_poll_before_atomic_registration() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let polled = Arc::new(AtomicUsize::new(0));
        runtime
            .try_spawn_handshake_with_hook(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                {
                    let polled = polled.clone();
                    move |_| async move {
                        polled.fetch_add(1, Ordering::SeqCst);
                    }
                },
                || {
                    thread::sleep(Duration::from_millis(20));
                    assert_eq!(polled.load(Ordering::SeqCst), 0);
                },
            )
            .unwrap();
        wait_for_counts(&runtime, |counts| {
            counts.reserved_slots == 0 && counts.tracked_tasks == 0
        })
        .await;
        assert_eq!(polled.load(Ordering::SeqCst), 1);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn identifier_exhaustion_is_mutation_free() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        lock(&runtime.inner.state).next_id = u64::MAX;
        let before = runtime.counts();
        let allocation_attempts = runtime.inner.allocation_attempts.load(Ordering::SeqCst);
        assert_eq!(
            runtime
                .try_spawn_handshake(
                    admission_plan(0, None),
                    ForwardingCancellation::new(),
                    |_| async {}
                )
                .unwrap_err(),
            UpgradeHandshakeSpawnError::Admission(UpgradeAdmissionError::IdentifierExhausted)
        );
        assert_eq!(runtime.counts(), before);
        assert_eq!(
            runtime.inner.allocation_attempts.load(Ordering::SeqCst),
            allocation_attempts,
            "identifier exhaustion must be checked before allocation"
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    struct DropCount(Arc<AtomicUsize>);

    impl Drop for DropCount {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct CountedForwardingTerminal {
        finishes: Arc<AtomicUsize>,
        abandons: Arc<AtomicUsize>,
        outcomes: Option<Arc<Mutex<Vec<ForwardingTerminalOutcome>>>>,
        _retained: DropCount,
    }

    struct DelayedForwardingTerminal {
        completed: Arc<AtomicUsize>,
        abandons: Arc<AtomicUsize>,
        delay: Duration,
    }

    struct UpgradeCompletionObservation {
        sources: Arc<Mutex<Vec<ForwardingSourceOutcome>>>,
        deliveries: Arc<Mutex<Vec<ForwardingDeliveryOutcome>>>,
    }

    impl crate::ForwardingObservation for UpgradeCompletionObservation {
        fn request_head_preparation_failed(&mut self) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn request_head(
            &mut self,
            _record: crate::ObservationRecord,
            _head: &crate::ForwardingRequestHead,
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn request_body(
            &mut self,
            _record: crate::ObservationRecord,
            _bytes: &[u8],
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn request_trailers(
            &mut self,
            _record: crate::ObservationRecord,
            _field_count: usize,
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn request_source_complete(&mut self, _completion: crate::ForwardingSourceCompletion) {}

        fn local_response(
            &mut self,
            _response: &crate::ForwardingLocalResponse,
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn response_head(
            &mut self,
            _record: crate::ObservationRecord,
            _head: &crate::ForwardingResponseHead,
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn response_body(
            &mut self,
            _record: crate::ObservationRecord,
            _bytes: &[u8],
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn response_trailers(
            &mut self,
            _record: crate::ObservationRecord,
            _trailers: &[http_access_types::HeaderField],
        ) -> crate::ObservationDelivery {
            crate::ObservationDelivery::Accepted
        }

        fn response_source_complete(&mut self, completion: crate::ForwardingSourceCompletion) {
            lock(&self.sources).push(completion.outcome());
        }

        fn delivery_complete(&mut self, completion: crate::ForwardingDeliveryCompletion) {
            lock(&self.deliveries).push(completion.outcome());
        }
    }

    type RecordedSourceOutcomes = Arc<Mutex<Vec<ForwardingSourceOutcome>>>;
    type RecordedDeliveryOutcomes = Arc<Mutex<Vec<ForwardingDeliveryOutcome>>>;

    fn upgrade_completion_observation() -> (
        SharedForwardingObservation,
        RecordedSourceOutcomes,
        RecordedDeliveryOutcomes,
    ) {
        let sources = Arc::new(Mutex::new(Vec::new()));
        let deliveries = Arc::new(Mutex::new(Vec::new()));
        let observation =
            SharedForwardingObservation::new(Box::new(UpgradeCompletionObservation {
                sources: Arc::clone(&sources),
                deliveries: Arc::clone(&deliveries),
            }));
        let head = crate::ForwardingResponseHead::ordinary(
            http_access_types::HttpVersion::Http11,
            200,
            Vec::new(),
        )
        .unwrap();
        observation.response_head(&head);
        (observation, sources, deliveries)
    }

    struct RejectingLeaseAuthority {
        claims: Arc<AtomicUsize>,
    }

    impl ManagedLeaseAuthority for RejectingLeaseAuthority {
        fn claim<'a>(
            &'a self,
            _initial: &'a ManagedStreamLeaseGrant,
        ) -> BoxCredentialFuture<'a, Result<ManagedStreamLeaseGrant, CredentialError>> {
            self.claims.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(Err(CredentialError::AuthorityRejected)))
        }

        fn renew<'a>(
            &'a self,
            _current: &'a ManagedStreamLeaseGrant,
        ) -> BoxCredentialFuture<'a, Result<ManagedLeaseRenewal, CredentialError>> {
            Box::pin(std::future::ready(Err(CredentialError::AuthorityRejected)))
        }
    }

    struct FixedClock;

    impl crate::Clock for FixedClock {
        fn monotonic_millis(&self) -> u64 {
            0
        }

        fn unix_millis(&self) -> u64 {
            1_000_000
        }

        fn sleep_until(&self, _deadline_millis: u64) -> crate::BoxFuture<'static, ()> {
            Box::pin(std::future::pending())
        }
    }

    struct CountedManagedAbort(Arc<AtomicUsize>);

    impl crate::managed_session::ManagedSessionAbort for CountedManagedAbort {
        fn abort(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl crate::ForwardingTerminal for CountedForwardingTerminal {
        fn finish(
            &mut self,
            outcome: ForwardingTerminalOutcome,
        ) -> crate::BoxFuture<'static, Result<(), crate::RuntimeError>> {
            self.finishes.fetch_add(1, Ordering::SeqCst);
            if let Some(outcomes) = self.outcomes.as_ref() {
                lock(outcomes).push(outcome);
            }
            Box::pin(std::future::ready(Ok(())))
        }

        fn abandon(&mut self) {
            self.abandons.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl crate::ForwardingTerminal for DelayedForwardingTerminal {
        fn finish(
            &mut self,
            outcome: ForwardingTerminalOutcome,
        ) -> crate::BoxFuture<'static, Result<(), crate::RuntimeError>> {
            assert_eq!(outcome, ForwardingTerminalOutcome::Completed);
            let completed = Arc::clone(&self.completed);
            let delay = self.delay;
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                completed.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }

        fn abandon(&mut self) {
            self.abandons.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn managed_lease_failure_before_101_publishes_nothing_and_closes_once() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let authority_claims = Arc::new(AtomicUsize::new(0));
        let upstream_closes = Arc::new(AtomicUsize::new(0));
        let downstream_aborts = Arc::new(AtomicUsize::new(0));
        let setup_or_101 = Arc::new(AtomicUsize::new(0));
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let authority_claims = Arc::clone(&authority_claims);
                let upstream_closes = Arc::clone(&upstream_closes);
                let downstream_aborts = Arc::clone(&downstream_aborts);
                let setup_or_101 = Arc::clone(&setup_or_101);
                move |_handshake| async move {
                    let upstream = DropCount(upstream_closes);
                    let initial = ManagedStreamLeaseGrant::new(
                        StableId::new("upgrade-lease").unwrap(),
                        1,
                        0,
                        1_010_000,
                        10_000,
                        1_000,
                        1_000,
                    )
                    .unwrap();
                    let authority: Arc<dyn ManagedLeaseAuthority> =
                        Arc::new(RejectingLeaseAuthority {
                            claims: authority_claims,
                        });
                    let result = crate::managed_session::ManagedLeaseMonitor::claim_and_start(
                        initial,
                        authority,
                        Arc::new(FixedClock),
                        Box::new(CountedManagedAbort(downstream_aborts)),
                    )
                    .await;
                    if result.is_ok() {
                        setup_or_101.fetch_add(1, Ordering::SeqCst);
                    }
                    assert!(matches!(
                        result,
                        Err(crate::managed_session::ManagedLeaseFailure::AuthorityFailure)
                    ));
                    drop(upstream);
                }
            })
            .unwrap();

        let counts = wait_for_counts(&runtime, |counts| {
            counts.uncommitted == 0 && counts.committed == 0 && counts.tracked_tasks == 0
        })
        .await;
        assert_eq!(counts.reserved_slots, 0);
        assert_eq!(counts.reserved_bytes, 0);
        assert_eq!(authority_claims.load(Ordering::SeqCst), 1);
        assert_eq!(setup_or_101.load(Ordering::SeqCst), 0);
        assert_eq!(upstream_closes.load(Ordering::SeqCst), 1);
        assert_eq!(downstream_aborts.load(Ordering::SeqCst), 1);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
        assert_eq!(upstream_closes.load(Ordering::SeqCst), 1);
        assert_eq!(downstream_aborts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn successful_commit_transfers_request_admission_and_keeps_terminal_resources() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let generation_drops = Arc::new(AtomicUsize::new(0));
        let admission_drops = Arc::new(AtomicUsize::new(0));
        let terminal_drops = Arc::new(AtomicUsize::new(0));
        let terminal_finishes = Arc::new(AtomicUsize::new(0));
        let terminal_abandons = Arc::new(AtomicUsize::new(0));
        let (setup_release_tx, setup_release_rx) = oneshot::channel();
        let (entry_tx, entry_rx) = oneshot::channel();

        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let generation_drops = Arc::clone(&generation_drops);
                let admission_drops = Arc::clone(&admission_drops);
                let terminal_drops = Arc::clone(&terminal_drops);
                let terminal_finishes = Arc::clone(&terminal_finishes);
                let terminal_abandons = Arc::clone(&terminal_abandons);
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new(
                            ForwardingAdmission::for_test(DropCount(admission_drops)),
                            ForwardingRetention::for_test(DropCount(generation_drops)),
                            ForwardingCancellation::new(),
                            ForwardingTerminalOwner::new(CountedForwardingTerminal {
                                finishes: terminal_finishes,
                                abandons: terminal_abandons,
                                outcomes: None,
                                _retained: DropCount(terminal_drops),
                            }),
                            inert_control(),
                            |_| async move {
                                let _ = setup_release_rx.await;
                                Ok(UpgradeRelayPair::new(
                                    async { UpgradeTerminalCause::PeerClosed },
                                    async { UpgradeTerminalCause::PeerClosed },
                                ))
                            },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                }
            })
            .unwrap();

        let entry = entry_rx.await.unwrap();
        assert_eq!(generation_drops.load(Ordering::SeqCst), 1);
        assert_eq!(admission_drops.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_drops.load(Ordering::SeqCst), 0);
        setup_release_tx.send(()).unwrap();
        entry.wait_closed().await.unwrap();
        assert_eq!(admission_drops.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_drops.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_finishes.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_abandons.load(Ordering::SeqCst), 0);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn post_commit_uses_one_upgrade_lifetime_clock() {
        let base = Instant::now();
        let activity = UpgradeActivity::with_idle_deadline(
            base + Duration::from_millis(10),
            Duration::from_millis(10),
        );
        tokio::time::advance(Duration::from_millis(9)).await;
        activity.record();
        let extended = activity.idle_state();
        assert!(!extended.expired);
        assert_eq!(extended.idle_stop, base + Duration::from_millis(19));
        tokio::time::advance(Duration::from_millis(10)).await;
        activity.record();
        assert!(activity.idle_state().expired);
        tokio::time::advance(Duration::from_millis(1)).await;
        activity.record();
        assert!(activity.idle_state().expired, "late activity is sticky");

        let lifetime = Duration::from_millis(80);
        let runtime =
            UpgradeRuntime::try_new(short_limits(lifetime, Duration::from_millis(20))).unwrap();
        let (entry_tx, entry_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                move |handshake| async move {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    let entry = handshake
                        .commit(plan(|_| async {
                            Ok(UpgradeRelayPair::new(
                                async {
                                    std::future::pending::<()>().await;
                                    UpgradeTerminalCause::PeerClosed
                                },
                                async {
                                    std::future::pending::<()>().await;
                                    UpgradeTerminalCause::PeerClosed
                                },
                            ))
                        }))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                    std::future::pending::<()>().await;
                },
            )
            .unwrap();

        let entry = entry_rx.await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(40), entry.wait_closed())
                .await
                .is_err(),
            "pre-commit request time must not consume upgrade lifetime"
        );
        tokio::time::timeout(Duration::from_secs(1), entry.wait_closed())
            .await
            .expect("the single post-commit lifetime clock did not expire")
            .unwrap();
        assert_eq!(
            entry.terminal_cause(),
            Some(UpgradeTerminalCause::LifetimeExpired)
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;

        assert_activity_snapshot_race().await;
    }

    async fn assert_activity_snapshot_race() {
        tokio::time::resume();
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let now = Instant::now();
        let old_idle = now + Duration::from_millis(20);
        let activity = Arc::new(UpgradeActivity::with_idle_deadline(
            old_idle,
            Duration::from_secs(1),
        ));
        let shared = timer_shared(
            now + Duration::from_secs(5),
            old_idle,
            now + Duration::from_secs(6),
            Duration::from_millis(100),
            Arc::clone(&activity),
        );
        let coordinator_shared = Arc::clone(&shared);
        let mut first_snapshot = true;
        let coordinator = tokio::spawn(run_entry_coordinator_with_timer_hook(
            runtime.inner.clone(),
            coordinator_shared,
            stream_snapshot(None),
            parked_plan(),
            || {},
            || {},
            || {},
            move |_| {
                if first_snapshot {
                    first_snapshot = false;
                    activity.record();
                    std::thread::sleep(Duration::from_millis(30));
                }
            },
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(*lock(&shared.winning_cause), None);
        shared.begin_closing(
            UpgradeTerminalCause::Cancelled,
            Instant::now(),
            shared.cleanup_grace,
        );
        coordinator.await.unwrap();
        assert_eq!(
            *lock(&shared.winning_cause),
            Some(UpgradeTerminalCause::Cancelled)
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    struct DropSignal(Option<oneshot::Sender<()>>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            if let Some(signal) = self.0.take() {
                let _ = signal.send(());
            }
        }
    }

    struct BlockingDrop {
        started: Option<std_mpsc::Sender<()>>,
        release: std_mpsc::Receiver<()>,
        completed: Arc<AtomicUsize>,
    }

    impl Drop for BlockingDrop {
        fn drop(&mut self) {
            if let Some(started) = self.started.take() {
                let _ = started.send(());
            }
            let _ = self.release.recv();
            self.completed.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn raw_teardown_with_guard(
        guard: impl Send + 'static,
    ) -> impl FnOnce(UpgradeRawTeardownSignal) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>>
    + Send
    + 'static {
        move |signal| {
            Box::pin(async move {
                let _guard = guard;
                signal.requested().await;
            })
        }
    }

    fn counted_raw_teardown_with_guard(
        guard: impl Send + 'static,
        polls: Arc<AtomicUsize>,
    ) -> impl FnOnce(UpgradeRawTeardownSignal) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>>
    + Send
    + 'static {
        move |signal| {
            Box::pin(async move {
                let _guard = guard;
                polls.fetch_add(1, Ordering::SeqCst);
                signal.requested().await;
            })
        }
    }

    #[tokio::test]
    async fn handshake_task_releases_admission_on_pre101_failure() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        runtime
            .try_spawn_handshake(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                |handshake| async move {
                    assert_eq!(handshake.plan_binding(), PlanBinding::from_bytes([0; 32]));
                },
            )
            .unwrap();
        wait_for_counts(&runtime, |counts| {
            counts.reserved_slots == 0 && counts.tracked_tasks == 0
        })
        .await;
        tokio::time::timeout(
            Duration::from_secs(2),
            runtime.shutdown_and_wait(Some(Instant::now().into_std())),
        )
        .await
        .unwrap_or_else(|_| panic!("shutdown did not drain: {:?}", runtime.counts()));
    }

    #[tokio::test]
    async fn registered_handshake_panic_before_resource_extraction_releases_accounting() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        runtime
            .try_spawn_handshake(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                |_| async move { panic!("registered handshake panic") },
            )
            .unwrap();

        wait_for_counts(&runtime, |counts| {
            counts.uncommitted == 0
                && counts.reserved_slots == 0
                && counts.reserved_bytes == 0
                && counts.tracked_tasks == 0
        })
        .await;
        runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn committed_origin_panic_is_reported_and_terminalized() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let (entry_tx, entry_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                move |handshake| async move {
                    let entry = handshake
                        .commit(plan(|_| async {
                            Ok(UpgradeRelayPair::new(
                                std::future::pending::<UpgradeTerminalCause>(),
                                std::future::pending::<UpgradeTerminalCause>(),
                            ))
                        }))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                    panic!("committed origin panic");
                },
            )
            .unwrap();

        let entry = entry_rx.await.unwrap();
        assert_eq!(
            entry.wait_closed().await,
            Err(crate::RuntimeError::ServiceFailure)
        );
        assert_eq!(
            entry.terminal_cause(),
            Some(UpgradeTerminalCause::RelayError)
        );
        runtime.shutdown_and_wait(None).await;
        assert_eq!(runtime.counts().reserved_slots, 0);
        assert_eq!(runtime.counts().tracked_tasks, 0);
    }

    #[tokio::test]
    async fn shutdown_cancels_and_joins_parked_uncommitted_handshake() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let dropped = Arc::new(AtomicUsize::new(0));
        let drop_count = DropCount(dropped.clone());
        let (started_tx, started_rx) = oneshot::channel();
        let cancellation = ForwardingCancellation::new();
        let task_cancellation = cancellation.clone();
        runtime
            .try_spawn_handshake(admission_plan(0, None), cancellation, move |_| async move {
                let _drop = drop_count;
                let _ = started_tx.send(());
                task_cancellation.cancelled().await;
            })
            .unwrap();
        started_rx.await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            runtime.shutdown_and_wait(Some(Instant::now().into_std())),
        )
        .await
        .unwrap_or_else(|_| panic!("shutdown did not drain: {:?}", runtime.counts()));
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.counts().reserved_bytes, 0);
        assert_eq!(runtime.counts().tracked_tasks, 0);
    }

    #[tokio::test]
    async fn finite_shutdown_aborts_stubborn_uncommitted_handshake_at_deadline() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let dropped = Arc::new(AtomicUsize::new(0));
        let drop_count = DropCount(dropped.clone());
        let (started_tx, started_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                move |_| async move {
                    let _drop = drop_count;
                    let _ = started_tx.send(());
                    std::future::pending::<()>().await;
                },
            )
            .unwrap();
        started_rx.await.unwrap();

        tokio::time::timeout(
            Duration::from_secs(2),
            runtime.shutdown_and_wait(Some(Instant::now().into_std())),
        )
        .await
        .unwrap_or_else(|_| panic!("finite shutdown did not abort: {:?}", runtime.counts()));
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.counts().reserved_slots, 0);
        assert_eq!(runtime.counts().reserved_bytes, 0);
        assert_eq!(runtime.counts().tracked_tasks, 0);
    }

    #[tokio::test]
    async fn shutdown_waiter_cancellation_retry_joins_same_supervisor() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let (locked_tx, locked_rx) = oneshot::channel();
        let first_runtime = runtime.clone();
        let first = tokio::spawn(async move {
            first_runtime
                .shutdown_and_wait_with_hook(Some(Instant::now()), async move {
                    let _ = locked_tx.send(());
                    std::future::pending::<()>().await;
                })
                .await;
        });

        locked_rx.await.unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert!(runtime.supervisor.lock().await.is_some());

        tokio::time::timeout(
            Duration::from_secs(2),
            runtime.shutdown_and_wait(Some(Instant::now().into_std())),
        )
        .await
        .expect("shutdown retry did not rejoin the durable supervisor");
        assert!(runtime.supervisor.lock().await.is_none());
        assert_eq!(runtime.counts().tracked_tasks, 0);
    }

    #[tokio::test]
    async fn runtime_drop_aborts_every_owned_task() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let (started_tx, started_rx) = oneshot::channel();
        let (dropped_tx, dropped_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                move |_| async move {
                    let _drop = DropSignal(Some(dropped_tx));
                    let _ = started_tx.send(());
                    std::future::pending::<()>().await;
                },
            )
            .unwrap();
        started_rx.await.unwrap();
        drop(runtime);
        tokio::time::timeout(Duration::from_secs(2), dropped_rx)
            .await
            .expect("runtime drop detached a tracked task")
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn runtime_drop_drains_supervised_raw_teardown() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let raw_drops = Arc::new(AtomicUsize::new(0));
        let (raw_dropped_tx, raw_dropped_rx) = oneshot::channel();
        let (setup_started_tx, setup_started_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let raw_drops = raw_drops.clone();
                move |handshake| async move {
                    handshake
                        .commit(UpgradeEntryPlan::new_for_test(
                            UpgradeTerminalControl::new_for_test(
                                raw_teardown_with_guard((
                                    DropCount(raw_drops),
                                    DropSignal(Some(raw_dropped_tx)),
                                )),
                                |_| async {},
                            ),
                            move |_| async move {
                                let _ = setup_started_tx.send(());
                                std::future::pending::<
                                        Result<UpgradeRelayPair, UpgradeTerminalCause>,
                                    >()
                                    .await
                            },
                        ))
                        .unwrap();
                }
            })
            .unwrap();
        setup_started_rx.await.unwrap();

        drop(runtime);

        tokio::time::timeout(Duration::from_secs(2), raw_dropped_rx)
            .await
            .expect("runtime drop abandoned a supervised raw teardown")
            .unwrap();
        assert_eq!(raw_drops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn runtime_drop_wins_against_inflight_commit_before_coordinator_registration() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let setup_polls = Arc::new(AtomicUsize::new(0));
        let raw_polls = Arc::new(AtomicUsize::new(0));
        let raw_drops = Arc::new(AtomicUsize::new(0));
        let (commit_entered_tx, commit_entered_rx) = std_mpsc::channel();
        let (commit_release_tx, commit_release_rx) = std_mpsc::channel();
        let (result_tx, result_rx) = std_mpsc::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let setup_polls = setup_polls.clone();
                let raw_polls = raw_polls.clone();
                let raw_drops = raw_drops.clone();
                move |handshake| async move {
                    commit_entered_tx.send(()).unwrap();
                    commit_release_rx.recv().unwrap();
                    let result = handshake.commit(UpgradeEntryPlan::new_for_test(
                        UpgradeTerminalControl::new_for_test(
                            counted_raw_teardown_with_guard(DropCount(raw_drops), raw_polls),
                            |_| async {},
                        ),
                        move |_| async move {
                            setup_polls.fetch_add(1, Ordering::SeqCst);
                            Err(UpgradeTerminalCause::SetupFailed)
                        },
                    ));
                    result_tx
                        .send(result.map(|_| ()).map_err(|failure| failure.into_parts().0))
                        .unwrap();
                }
            })
            .unwrap();
        commit_entered_rx.recv().unwrap();

        drop(runtime);
        commit_release_tx.send(()).unwrap();

        assert_eq!(
            result_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            Err(UpgradeCommitError::AdmissionClosed)
        );
        assert_eq!(setup_polls.load(Ordering::SeqCst), 0);
        assert_eq!(raw_polls.load(Ordering::SeqCst), 0);
        assert_eq!(raw_drops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn inflight_commit_registration_precedes_runtime_drop_stop_and_drains() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let setup_polls = Arc::new(AtomicUsize::new(0));
        let raw_polls = Arc::new(AtomicUsize::new(0));
        let raw_drops = Arc::new(AtomicUsize::new(0));
        let (raw_dropped_tx, raw_dropped_rx) = oneshot::channel();
        let (registered_tx, registered_rx) = std_mpsc::channel();
        let (commit_release_tx, commit_release_rx) = std_mpsc::channel();
        let (result_tx, result_rx) = std_mpsc::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let setup_polls = setup_polls.clone();
                let raw_polls = raw_polls.clone();
                let raw_drops = raw_drops.clone();
                move |mut handshake| async move {
                    let result = handshake.commit_with_start_hook(
                        UpgradeEntryPlan::new_for_test(
                            UpgradeTerminalControl::new_for_test(
                                counted_raw_teardown_with_guard(
                                    (DropCount(raw_drops), DropSignal(Some(raw_dropped_tx))),
                                    raw_polls,
                                ),
                                |_| async {},
                            ),
                            move |_| async move {
                                setup_polls.fetch_add(1, Ordering::SeqCst);
                                Err(UpgradeTerminalCause::SetupFailed)
                            },
                        ),
                        || {
                            registered_tx.send(()).unwrap();
                            commit_release_rx.recv().unwrap();
                        },
                    );
                    result_tx.send(result).unwrap();
                }
            })
            .unwrap();
        registered_rx.recv().unwrap();

        drop(runtime);
        commit_release_tx.send(()).unwrap();

        let entry = result_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .expect("commit that registered before Drop remains committed");
        tokio::time::timeout(Duration::from_secs(1), entry.wait_closed())
            .await
            .expect("runtime Drop detached the registered coordinator")
            .expect_err("runtime Drop must surface forced coordinator completion");
        tokio::time::timeout(Duration::from_secs(1), raw_dropped_rx)
            .await
            .expect("runtime Drop detached the registered terminal plan")
            .unwrap();
        assert_eq!(setup_polls.load(Ordering::SeqCst), 0);
        assert_eq!(raw_polls.load(Ordering::SeqCst), 0);
        assert_eq!(raw_drops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn coordinator_panic_leaves_raw_teardown_joinable_by_supervisor() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let raw_drops = Arc::new(AtomicUsize::new(0));
        let now = Instant::now();
        let shared = Arc::new(EntryShared {
            timing: Mutex::new(EntryTiming {
                application_stop: now + Duration::from_secs(1),
                idle_stop: now + Duration::from_secs(60),
                cleanup_cutoff: now + Duration::from_secs(2),
                cleanup_limit: now + Duration::from_secs(2),
                stop_cause: UpgradeTerminalCause::LifetimeExpired,
            }),
            cleanup_grace: Duration::from_millis(100),
            winning_cause: Mutex::new(None),
            lifecycle: Mutex::new(None),
            setup_state: AtomicU8::new(SETUP_IDLE),
            changed: Notify::new(),
            terminal_state: AtomicU8::new(ENTRY_OPEN),
            graceful_drain: AtomicBool::new(false),
            closed: Notify::new(),
            activity: Arc::new(UpgradeActivity::new()),
            task_failed: AtomicBool::new(false),
        });
        let coordinator = tokio::spawn(run_entry_coordinator_with_hooks(
            runtime.inner.clone(),
            shared,
            stream_snapshot(None),
            UpgradeEntryPlan::new_for_test(
                UpgradeTerminalControl::new_for_test(
                    raw_teardown_with_guard(DropCount(raw_drops.clone())),
                    |_| async {},
                ),
                |_| async {
                    std::future::pending::<Result<UpgradeRelayPair, UpgradeTerminalCause>>().await
                },
            ),
            || {},
            || panic!("coordinator authorization panic"),
            || {},
        ));

        let error = coordinator.await.unwrap_err();
        assert!(error.is_panic());
        wait_for_counts(&runtime, |counts| counts.tracked_tasks == 0).await;
        assert_eq!(raw_drops.load(Ordering::SeqCst), 1);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn coordinator_abort_leaves_raw_teardown_joinable_by_supervisor() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let raw_drops = Arc::new(AtomicUsize::new(0));
        let (setup_started_tx, setup_started_rx) = oneshot::channel();
        let now = Instant::now();
        let shared = Arc::new(EntryShared {
            timing: Mutex::new(EntryTiming {
                application_stop: now + Duration::from_secs(1),
                idle_stop: now + Duration::from_secs(60),
                cleanup_cutoff: now + Duration::from_secs(2),
                cleanup_limit: now + Duration::from_secs(2),
                stop_cause: UpgradeTerminalCause::LifetimeExpired,
            }),
            cleanup_grace: Duration::from_millis(100),
            winning_cause: Mutex::new(None),
            lifecycle: Mutex::new(None),
            setup_state: AtomicU8::new(SETUP_IDLE),
            changed: Notify::new(),
            terminal_state: AtomicU8::new(ENTRY_OPEN),
            graceful_drain: AtomicBool::new(false),
            closed: Notify::new(),
            activity: Arc::new(UpgradeActivity::new()),
            task_failed: AtomicBool::new(false),
        });
        let coordinator = tokio::spawn(run_entry_coordinator(
            runtime.inner.clone(),
            shared,
            stream_snapshot(None),
            UpgradeEntryPlan::new_for_test(
                UpgradeTerminalControl::new_for_test(
                    raw_teardown_with_guard(DropCount(raw_drops.clone())),
                    |_| async {},
                ),
                move |_| async move {
                    let _ = setup_started_tx.send(());
                    std::future::pending::<Result<UpgradeRelayPair, UpgradeTerminalCause>>().await
                },
            ),
        ));
        setup_started_rx.await.unwrap();

        coordinator.abort();
        assert!(coordinator.await.unwrap_err().is_cancelled());
        wait_for_counts(&runtime, |counts| counts.tracked_tasks == 0).await;
        assert_eq!(raw_drops.load(Ordering::SeqCst), 1);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn setup_waits_for_supervisor_raw_registration_acknowledgment() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let setup_polls = Arc::new(AtomicUsize::new(0));
        let raw_polls = Arc::new(AtomicUsize::new(0));
        let raw_drops = Arc::new(AtomicUsize::new(0));
        let now = Instant::now();
        let shared = Arc::new(EntryShared {
            timing: Mutex::new(EntryTiming {
                application_stop: now + Duration::from_secs(1),
                idle_stop: now + Duration::from_secs(60),
                cleanup_cutoff: now + Duration::from_secs(2),
                cleanup_limit: now + Duration::from_secs(2),
                stop_cause: UpgradeTerminalCause::LifetimeExpired,
            }),
            cleanup_grace: Duration::from_millis(100),
            winning_cause: Mutex::new(None),
            lifecycle: Mutex::new(None),
            setup_state: AtomicU8::new(SETUP_IDLE),
            changed: Notify::new(),
            terminal_state: AtomicU8::new(ENTRY_OPEN),
            graceful_drain: AtomicBool::new(false),
            closed: Notify::new(),
            activity: Arc::new(UpgradeActivity::new()),
            task_failed: AtomicBool::new(false),
        });
        let (registration_tx, registration_rx) = std_mpsc::channel();
        let (registration_release_tx, registration_release_rx) = std_mpsc::channel();
        let coordinator = tokio::spawn(run_entry_coordinator_with_hooks(
            runtime.inner.clone(),
            shared,
            stream_snapshot(None),
            UpgradeEntryPlan::new_for_test(
                UpgradeTerminalControl::new_for_test(
                    counted_raw_teardown_with_guard(
                        DropCount(raw_drops.clone()),
                        raw_polls.clone(),
                    ),
                    |_| async {},
                ),
                {
                    let setup_polls = setup_polls.clone();
                    move |_| async move {
                        setup_polls.fetch_add(1, Ordering::SeqCst);
                        Err(UpgradeTerminalCause::SetupFailed)
                    }
                },
            ),
            move || {
                registration_tx.send(()).unwrap();
                registration_release_rx.recv().unwrap();
            },
            || {},
            || {},
        ));

        registration_rx.recv().unwrap();
        tokio::task::yield_now().await;
        assert_eq!(setup_polls.load(Ordering::SeqCst), 0);
        assert_eq!(raw_polls.load(Ordering::SeqCst), 0);
        registration_release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), coordinator)
            .await
            .expect("coordinator did not continue after raw registration")
            .unwrap();
        assert_eq!(setup_polls.load(Ordering::SeqCst), 1);
        assert_eq!(raw_drops.load(Ordering::SeqCst), 1);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn stopped_supervisor_preserves_shutdown_stamp_or_uses_setup_failure_fallback() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
        for (shutdown_stamped, expected) in [
            (true, UpgradeTerminalCause::Shutdown),
            (false, UpgradeTerminalCause::SetupFailed),
        ] {
            let (observation, sources, deliveries) = upgrade_completion_observation();
            let setup_polls = Arc::new(AtomicUsize::new(0));
            let raw_polls = Arc::new(AtomicUsize::new(0));
            let raw_drops = Arc::new(AtomicUsize::new(0));
            let now = Instant::now();
            let shared = Arc::new(EntryShared {
                timing: Mutex::new(EntryTiming {
                    application_stop: now + Duration::from_secs(1),
                    idle_stop: now + Duration::from_secs(60),
                    cleanup_cutoff: now + Duration::from_secs(2),
                    cleanup_limit: now + Duration::from_secs(2),
                    stop_cause: UpgradeTerminalCause::LifetimeExpired,
                }),
                cleanup_grace: Duration::from_millis(100),
                winning_cause: Mutex::new(None),
                lifecycle: Mutex::new(None),
                setup_state: AtomicU8::new(SETUP_IDLE),
                changed: Notify::new(),
                terminal_state: AtomicU8::new(ENTRY_OPEN),
                graceful_drain: AtomicBool::new(false),
                closed: Notify::new(),
                activity: Arc::new(UpgradeActivity::new()),
                task_failed: AtomicBool::new(false),
            });
            if shutdown_stamped {
                shared.lower_for_shutdown(now);
            }

            run_entry_coordinator(
                runtime.inner.clone(),
                shared.clone(),
                stream_snapshot(None),
                UpgradeEntryPlan::new_for_test(
                    UpgradeTerminalControl::new_for_test(
                        counted_raw_teardown_with_guard(
                            DropCount(raw_drops.clone()),
                            raw_polls.clone(),
                        ),
                        |_| async {},
                    ),
                    {
                        let setup_polls = setup_polls.clone();
                        move |_| async move {
                            setup_polls.fetch_add(1, Ordering::SeqCst);
                            Err(UpgradeTerminalCause::SetupFailed)
                        }
                    },
                )
                .with_observation(Some(observation)),
            )
            .await;

            assert_eq!(setup_polls.load(Ordering::SeqCst), 0);
            assert_eq!(raw_polls.load(Ordering::SeqCst), 1);
            assert_eq!(raw_drops.load(Ordering::SeqCst), 1);
            assert_eq!(*lock(&shared.winning_cause), Some(expected));
            let expected_source = match expected {
                UpgradeTerminalCause::Shutdown => ForwardingSourceOutcome::PolicyCancelled,
                _ => ForwardingSourceOutcome::TransportFailure,
            };
            assert_eq!(*lock(&sources), [expected_source]);
            assert_eq!(
                *lock(&deliveries),
                [ForwardingDeliveryOutcome::DeliveryFailed]
            );
        }
        assert_eq!(runtime.counts().tracked_tasks, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn upgrade_commit_shutdown_race_linearizes_registration() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let setup_effects = Arc::new(AtomicUsize::new(0));
        let (registered_tx, registered_rx) = std_mpsc::channel();
        let (start_tx, start_rx) = std_mpsc::channel();
        let (result_tx, result_rx) = std_mpsc::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let setup_effects = setup_effects.clone();
                move |mut handshake| async move {
                    let entry_plan = plan({
                        let setup_effects = setup_effects.clone();
                        move |_| async move {
                            setup_effects.fetch_add(1, Ordering::SeqCst);
                            Err(UpgradeTerminalCause::DownstreamWriteFailed)
                        }
                    });
                    let result = handshake.commit_with_start_hook(entry_plan, || {
                        registered_tx.send(()).unwrap();
                        start_rx.recv().unwrap();
                    });
                    result_tx.send(result).unwrap();
                }
            })
            .unwrap();
        registered_rx.recv().unwrap();
        runtime.begin_shutdown(Some(Instant::now().into_std()));
        start_tx.send(()).unwrap();
        let entry = result_rx.recv().unwrap().expect("commit won the gate");
        entry.wait_closed().await.unwrap();
        assert_eq!(setup_effects.load(Ordering::SeqCst), 0);
        runtime.wait_until_drained().await;

        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let setup_effects = Arc::new(AtomicUsize::new(0));
        let raw_drops = Arc::new(AtomicUsize::new(0));
        let raw_polls = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = std_mpsc::channel();
        let (release_tx, release_rx) = std_mpsc::channel();
        let (result_tx, result_rx) = std_mpsc::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let setup_effects = setup_effects.clone();
                let raw_drops = raw_drops.clone();
                let raw_polls = raw_polls.clone();
                move |handshake| async move {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    let result = handshake.commit(UpgradeEntryPlan::new_for_test(
                        UpgradeTerminalControl::new_for_test(
                            counted_raw_teardown_with_guard(DropCount(raw_drops), raw_polls),
                            |_| async {},
                        ),
                        move |_| async move {
                            setup_effects.fetch_add(1, Ordering::SeqCst);
                            Err(UpgradeTerminalCause::DownstreamWriteFailed)
                        },
                    ));
                    result_tx
                        .send(result.map(|_| ()).map_err(|failure| failure.into_parts().0))
                        .unwrap();
                }
            })
            .unwrap();
        entered_rx.recv().unwrap();
        runtime.begin_shutdown(Some(Instant::now().into_std()));
        release_tx.send(()).unwrap();
        assert_eq!(
            result_rx.recv().unwrap(),
            Err(UpgradeCommitError::AdmissionClosed)
        );
        assert_eq!(raw_drops.load(Ordering::SeqCst), 1);
        assert_eq!(raw_polls.load(Ordering::SeqCst), 0);
        runtime.wait_until_drained().await;
        assert_eq!(setup_effects.load(Ordering::SeqCst), 0);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn upgrade_admission_shutdown_race_linearizes_registry_snapshot() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let (admission_entered_tx, admission_entered_rx) = std_mpsc::channel();
        let (release_admission_tx, release_admission_rx) = std_mpsc::channel();
        let admission_runtime = runtime.clone();
        let cancellation = ForwardingCancellation::new();
        let admission = thread::spawn(move || {
            let task_cancellation = cancellation.clone();
            admission_runtime.try_spawn_handshake_with_hook(
                admission_plan(0, None),
                cancellation,
                move |_| async move { task_cancellation.cancelled().await },
                || {
                    admission_entered_tx.send(()).unwrap();
                    release_admission_rx.recv().unwrap();
                },
            )
        });

        admission_entered_rx.recv().unwrap();
        let (shutdown_done_tx, mut shutdown_done_rx) = oneshot::channel();
        let shutdown_runtime = runtime.clone();
        tokio::spawn(async move {
            shutdown_runtime.begin_shutdown(Some(Instant::now().into_std()));
            let _ = shutdown_done_tx.send(());
        });

        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut shutdown_done_rx)
                .await
                .is_err(),
            "shutdown must serialize behind the admission registry lock"
        );
        release_admission_tx.send(()).unwrap();
        assert_eq!(admission.join().unwrap(), Ok(()));
        shutdown_done_rx.await.unwrap();
        runtime.wait_until_drained().await;

        assert_eq!(
            runtime.counts(),
            UpgradeRuntimeCounts {
                maximum_slots: 1,
                maximum_bytes: 8,
                reserved_slots: 0,
                reserved_bytes: 0,
                uncommitted: 0,
                committed: 0,
                tracked_tasks: 0,
                accepting: false,
            }
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn upgraded_stream_wire_rotation_is_lifetime_bounded() {
        let lifetime = Duration::from_millis(40);
        let cleanup = Duration::from_millis(30);
        let runtime = UpgradeRuntime::try_new(short_limits(lifetime, cleanup)).unwrap();
        let old_profile = wire_profile(b"[OLD]", b"secret");
        let new_profile = wire_profile(b"[NEW]", b"secret");
        let (observed_tx, observed_rx) = oneshot::channel();
        let (committed_tx, committed_rx) = oneshot::channel();

        runtime
            .try_spawn_handshake(
                admission_plan(0, Some(old_profile.clone())),
                ForwardingCancellation::new(),
                {
                    let retained_profile = old_profile.clone();
                    move |handshake| async move {
                        let entry = handshake
                            .commit(plan(move |snapshot| async move {
                                let profile = snapshot
                                    .wire_redaction()
                                    .cloned()
                                    .expect("wire profile remains in the stream snapshot");
                                observed_tx
                                    .send(profile.same_profile(&retained_profile))
                                    .unwrap();
                                Ok(UpgradeRelayPair::new(
                                    async move {
                                        let _profile = profile;
                                        std::future::pending::<UpgradeTerminalCause>().await
                                    },
                                    std::future::pending::<UpgradeTerminalCause>(),
                                ))
                            }))
                            .unwrap();
                        committed_tx.send(entry).unwrap();
                    }
                },
            )
            .unwrap();

        let entry = committed_rx.await.unwrap();
        assert!(observed_rx.await.unwrap());
        assert!(!old_profile.same_profile(&new_profile));
        wait_for_counts(&runtime, |counts| counts.committed == 1).await;

        tokio::time::timeout(
            lifetime + cleanup + Duration::from_millis(250),
            entry.wait_closed(),
        )
        .await
        .expect("wire-profile lifetime is bounded by stream cleanup")
        .unwrap();
        wait_for_counts(&runtime, |counts| {
            counts.committed == 0 && counts.tracked_tasks == 0
        })
        .await;
        assert_eq!(
            entry.terminal_cause(),
            Some(UpgradeTerminalCause::LifetimeExpired)
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn coordinator_registration_failure_does_not_poll_setup() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let setup_effects = Arc::new(AtomicUsize::new(0));
        let raw_aborts = Arc::new(AtomicUsize::new(0));
        let raw_polls = Arc::new(AtomicUsize::new(0));
        let (result_tx, result_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let setup_effects = setup_effects.clone();
                let raw_aborts = raw_aborts.clone();
                let raw_polls = raw_polls.clone();
                move |mut handshake| async move {
                    let result = handshake.commit_inner(
                        UpgradeEntryPlan::new_for_test(
                            UpgradeTerminalControl::new_for_test(
                                counted_raw_teardown_with_guard(
                                    DropCount(raw_aborts.clone()),
                                    raw_polls,
                                ),
                                |_| async {},
                            ),
                            move |_| async move {
                                setup_effects.fetch_add(1, Ordering::SeqCst);
                                Err(UpgradeTerminalCause::SetupFailed)
                            },
                        ),
                        || {},
                        |_, task| Err(task),
                    );
                    let _ = result_tx
                        .send(result.map(|_| ()).map_err(|failure| failure.into_parts().0));
                }
            })
            .unwrap();

        assert_eq!(
            result_rx.await.unwrap(),
            Err(UpgradeCommitError::SupervisorStopped)
        );
        assert_eq!(raw_aborts.load(Ordering::SeqCst), 1);
        assert_eq!(raw_polls.load(Ordering::SeqCst), 0);
        wait_for_counts(&runtime, |counts| {
            counts.reserved_slots == 0
                && counts.reserved_bytes == 0
                && counts.committed == 0
                && counts.tracked_tasks == 0
        })
        .await;
        assert_eq!(setup_effects.load(Ordering::SeqCst), 0);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn committed_origin_park_is_aborted_after_coordinator_close() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let (entry_tx, entry_rx) = oneshot::channel();
        let (setup_release_tx, setup_release_rx) = oneshot::channel();
        let (parked_tx, parked_rx) = oneshot::channel();
        let (dropped_tx, dropped_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                move |handshake| async move {
                    let entry = handshake
                        .commit(plan(|_| async move {
                            let _ = setup_release_rx.await;
                            Ok(UpgradeRelayPair::new(
                                async { UpgradeTerminalCause::RelayError },
                                async { UpgradeTerminalCause::PeerClosed },
                            ))
                        }))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                    let _drop = DropSignal(Some(dropped_tx));
                    let _ = parked_tx.send(());
                    std::future::pending::<()>().await;
                },
            )
            .unwrap();
        let entry = entry_rx.await.unwrap();
        parked_rx.await.unwrap();
        assert_eq!(runtime.counts().reserved_slots, 1);
        assert_eq!(
            runtime
                .try_spawn_handshake(
                    admission_plan(1, None),
                    ForwardingCancellation::new(),
                    |_| async {}
                )
                .unwrap_err(),
            UpgradeHandshakeSpawnError::Admission(UpgradeAdmissionError::SlotCapacity)
        );
        let _ = setup_release_tx.send(());
        entry.wait_closed().await.unwrap();
        dropped_rx.await.unwrap();
        wait_for_counts(&runtime, |counts| {
            counts.reserved_slots == 0
                && counts.reserved_bytes == 0
                && counts.committed == 0
                && counts.tracked_tasks == 0
        })
        .await;
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn repeated_quick_close_restores_one_slot_exactly() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        for _ in 0..64 {
            let (entry_tx, entry_rx) = oneshot::channel();
            runtime
                .try_spawn_handshake(
                    admission_plan(0, None),
                    ForwardingCancellation::new(),
                    move |handshake| async move {
                        let entry = handshake
                            .commit(plan(|_| async {
                                Ok(UpgradeRelayPair::new(
                                    async { UpgradeTerminalCause::PeerClosed },
                                    async { UpgradeTerminalCause::PeerClosed },
                                ))
                            }))
                            .unwrap();
                        entry_tx.send(entry).unwrap();
                        std::future::pending::<()>().await;
                    },
                )
                .unwrap();
            let entry = entry_rx.await.unwrap();
            entry.wait_closed().await.unwrap();
            let counts = wait_for_counts(&runtime, |counts| {
                counts.reserved_slots == 0
                    && counts.reserved_bytes == 0
                    && counts.committed == 0
                    && counts.tracked_tasks == 0
            })
            .await;
            assert!(counts.accepting);
        }
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn graceful_relay_half_close_waits_for_the_peer_direction() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let (entry_tx, entry_rx) = oneshot::channel();
        let (reverse_release_tx, reverse_release_rx) = oneshot::channel();
        let reverse_drained = Arc::new(AtomicUsize::new(0));
        let close_started = Arc::new(AtomicUsize::new(0));
        let finish_started = Arc::new(AtomicUsize::new(0));
        let terminal_outcomes = Arc::new(Mutex::new(Vec::new()));
        let drained = Arc::clone(&reverse_drained);
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let close_counter = Arc::clone(&close_started);
                let finish_counter = Arc::clone(&finish_started);
                let outcomes = Arc::clone(&terminal_outcomes);
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new(
                            ForwardingAdmission::for_test(()),
                            ForwardingRetention::for_test(()),
                            ForwardingCancellation::new(),
                            ForwardingTerminalOwner::new(CountedForwardingTerminal {
                                finishes: finish_counter,
                                abandons: Arc::new(AtomicUsize::new(0)),
                                outcomes: Some(outcomes),
                                _retained: DropCount(Arc::new(AtomicUsize::new(0))),
                            }),
                            UpgradeTerminalControl::new_for_test(
                                inert_raw_teardown(),
                                move |_| async move {
                                    close_counter.fetch_add(1, Ordering::SeqCst);
                                },
                            ),
                            |_| async move {
                                Ok(UpgradeRelayPair::new(
                                    async { UpgradeTerminalCause::PeerClosed },
                                    async move {
                                        let _ = reverse_release_rx.await;
                                        drained.fetch_add(1, Ordering::SeqCst);
                                        UpgradeTerminalCause::RelayError
                                    },
                                ))
                            },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                }
            })
            .unwrap();
        let entry = entry_rx.await.unwrap();

        assert!(
            tokio::time::timeout(Duration::from_millis(20), entry.wait_closed())
                .await
                .is_err(),
            "one graceful relay EOF must not abort the reverse direction"
        );
        assert_eq!(close_started.load(Ordering::SeqCst), 0);
        assert_eq!(finish_started.load(Ordering::SeqCst), 0);
        reverse_release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), entry.wait_closed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            entry.terminal_cause(),
            Some(UpgradeTerminalCause::RelayError)
        );
        assert_eq!(reverse_drained.load(Ordering::SeqCst), 1);
        assert_eq!(close_started.load(Ordering::SeqCst), 1);
        assert_eq!(finish_started.load(Ordering::SeqCst), 1);
        assert_eq!(
            *lock(&terminal_outcomes),
            vec![ForwardingTerminalOutcome::Failed]
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn graceful_relay_half_close_extends_drain_while_reverse_traffic_is_active() {
        let runtime = UpgradeRuntime::try_new(short_limits(
            Duration::from_secs(1),
            Duration::from_millis(80),
        ))
        .unwrap();
        let (entry_tx, entry_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                move |handshake| async move {
                    let (downstream_peer, downstream_relay) = tokio::io::duplex(64);
                    let (upstream_peer, upstream_relay) = tokio::io::duplex(64);
                    let entry = handshake
                        .commit(plan(move |snapshot| async move {
                            EstablishedUpgradeKind::Opaque
                                .prepare(None)
                                .establish(downstream_relay, upstream_relay, snapshot)
                                .map_err(|_| UpgradeTerminalCause::SetupFailed)
                        }))
                        .unwrap();
                    entry_tx
                        .send((entry, downstream_peer, upstream_peer))
                        .unwrap();
                },
            )
            .unwrap();
        let (entry, mut downstream_peer, mut upstream_peer) = entry_rx.await.unwrap();
        downstream_peer
            .shutdown()
            .await
            .expect("downstream write half closes");

        let reverse = tokio::spawn(async move {
            for byte in 0_u8..12 {
                upstream_peer
                    .write_all(&[byte])
                    .await
                    .expect("upstream reverse byte is written");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            upstream_peer
                .shutdown()
                .await
                .expect("upstream reverse direction closes");
        });
        let mut received = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(1),
            downstream_peer.read_to_end(&mut received),
        )
        .await
        .expect("active reverse traffic did not complete inside the absolute lifetime")
        .expect("downstream reverse direction remains readable");
        reverse.await.unwrap();

        tokio::time::timeout(Duration::from_secs(1), entry.wait_closed())
            .await
            .expect("active reverse traffic did not terminalize")
            .unwrap();
        assert_eq!(received, (0_u8..12).collect::<Vec<_>>());
        assert_eq!(
            entry.terminal_cause(),
            Some(UpgradeTerminalCause::PeerClosed)
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn graceful_half_close_gets_a_fresh_terminal_cleanup_deadline() {
        let runtime = UpgradeRuntime::try_new(short_limits(
            Duration::from_secs(1),
            Duration::from_millis(100),
        ))
        .unwrap();
        let close_completed = Arc::new(AtomicUsize::new(0));
        let finish_completed = Arc::new(AtomicUsize::new(0));
        let terminal_abandons = Arc::new(AtomicUsize::new(0));
        let (entry_tx, entry_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let close_completed = Arc::clone(&close_completed);
                let finish_completed = Arc::clone(&finish_completed);
                let terminal_abandons = Arc::clone(&terminal_abandons);
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new(
                            ForwardingAdmission::for_test(()),
                            ForwardingRetention::for_test(()),
                            ForwardingCancellation::new(),
                            ForwardingTerminalOwner::new(DelayedForwardingTerminal {
                                completed: finish_completed,
                                abandons: terminal_abandons,
                                delay: Duration::from_millis(60),
                            }),
                            UpgradeTerminalControl::new_for_test(
                                inert_raw_teardown(),
                                move |_| async move {
                                    tokio::time::sleep(Duration::from_millis(60)).await;
                                    close_completed.fetch_add(1, Ordering::SeqCst);
                                },
                            ),
                            |_| async move {
                                Ok(UpgradeRelayPair::new(
                                    async { UpgradeTerminalCause::PeerClosed },
                                    async {
                                        tokio::time::sleep(Duration::from_millis(80)).await;
                                        UpgradeTerminalCause::PeerClosed
                                    },
                                ))
                            },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                }
            })
            .unwrap();
        let entry = entry_rx.await.unwrap();

        tokio::time::timeout(Duration::from_secs(1), entry.wait_closed())
            .await
            .expect("fresh terminal cleanup exceeded its bounded deadline")
            .unwrap();
        assert_eq!(close_completed.load(Ordering::SeqCst), 1);
        assert_eq!(finish_completed.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_abandons.load(Ordering::SeqCst), 0);
        assert_eq!(
            entry.terminal_cause(),
            Some(UpgradeTerminalCause::PeerClosed)
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn graceful_relay_drain_timeout_bounds_an_unresponsive_peer() {
        let runtime = UpgradeRuntime::try_new(short_limits(
            Duration::from_secs(1),
            Duration::from_millis(20),
        ))
        .unwrap();
        let peer_aborts = Arc::new(AtomicUsize::new(0));
        let (entry_tx, entry_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let peer_aborts = Arc::clone(&peer_aborts);
                move |handshake| async move {
                    let entry = handshake
                        .commit(plan(move |_| async move {
                            Ok(UpgradeRelayPair::new(
                                async { UpgradeTerminalCause::PeerClosed },
                                async move {
                                    let _drop = DropCount(peer_aborts);
                                    std::future::pending::<()>().await;
                                    UpgradeTerminalCause::PeerClosed
                                },
                            ))
                        }))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                    std::future::pending::<()>().await;
                }
            })
            .unwrap();
        let entry = entry_rx.await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), entry.wait_closed())
            .await
            .expect("coordinator lifetime did not bound graceful relay drain")
            .unwrap();
        assert_eq!(
            entry.terminal_cause(),
            Some(UpgradeTerminalCause::PeerClosed)
        );
        assert_eq!(peer_aborts.load(Ordering::SeqCst), 1);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;

        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let now = Instant::now();
        let activity = Arc::new(UpgradeActivity::with_idle_deadline(
            now + Duration::from_secs(5),
            Duration::from_secs(5),
        ));
        let shared = timer_shared(
            now + Duration::from_secs(5),
            now + Duration::from_secs(5),
            now + Duration::from_secs(6),
            Duration::from_millis(100),
            activity,
        );
        let peer_drops = Arc::new(AtomicUsize::new(0));
        let plan = plan({
            let peer_drops = Arc::clone(&peer_drops);
            move |_| async move {
                Ok(UpgradeRelayPair::new(
                    async { UpgradeTerminalCause::PeerClosed },
                    async move {
                        let _drop = DropCount(peer_drops);
                        std::future::pending::<()>().await;
                        UpgradeTerminalCause::PeerClosed
                    },
                ))
            }
        });
        let hook_shared = Arc::clone(&shared);
        let mut lowered = false;
        run_entry_coordinator_with_timer_hook(
            runtime.inner.clone(),
            Arc::clone(&shared),
            stream_snapshot(None),
            plan,
            || {},
            || {},
            || {},
            move |_| {
                if !lowered && hook_shared.graceful_drain.load(Ordering::SeqCst) {
                    lowered = true;
                    hook_shared.lower_for_shutdown(Instant::now());
                    std::thread::sleep(Duration::from_millis(110));
                }
            },
        )
        .await;
        assert_eq!(
            *lock(&shared.winning_cause),
            Some(UpgradeTerminalCause::Shutdown)
        );
        assert_eq!(peer_drops.load(Ordering::SeqCst), 1);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn exact_relay_cause_reaches_terminal_control() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let (cause_tx, cause_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new_for_test(
                            UpgradeTerminalControl::new_for_test(
                                inert_raw_teardown(),
                                move |cause| async move {
                                    let _ = cause_tx.send(cause);
                                    let _ = release_tx.send(());
                                },
                            ),
                            |_| async move {
                                Ok(UpgradeRelayPair::new(
                                    async { UpgradeTerminalCause::RelayError },
                                    async move {
                                        let _ = release_rx.await;
                                        UpgradeTerminalCause::PeerClosed
                                    },
                                ))
                            },
                        ))
                        .unwrap();
                    entry.wait_closed().await.unwrap();
                },
            )
            .unwrap();
        assert_eq!(cause_rx.await.unwrap(), UpgradeTerminalCause::RelayError);
        runtime.begin_shutdown(Some(Instant::now().into_std()));
        runtime.wait_until_drained().await;
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn lifetime_and_shutdown_closing_stop_relays_before_close_grace() {
        for cause in [
            UpgradeTerminalCause::LifetimeExpired,
            UpgradeTerminalCause::Shutdown,
        ] {
            let lifetime = if cause == UpgradeTerminalCause::LifetimeExpired {
                Duration::from_millis(30)
            } else {
                Duration::from_secs(60)
            };
            let runtime =
                UpgradeRuntime::try_new(short_limits(lifetime, Duration::from_millis(200)))
                    .unwrap();
            let frames = Arc::new(AtomicUsize::new(0));
            let pulse = Arc::new(Notify::new());
            let (relay_started_tx, relay_started_rx) = oneshot::channel();
            let (close_started_tx, close_started_rx) = oneshot::channel();
            let (close_release_tx, close_release_rx) = oneshot::channel();
            let (entry_tx, entry_rx) = oneshot::channel();
            runtime
                .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                    let frames = frames.clone();
                    let pulse = pulse.clone();
                    move |handshake| async move {
                        let entry = handshake
                            .commit(UpgradeEntryPlan::new_for_test(
                                UpgradeTerminalControl::new_for_test(
                                    inert_raw_teardown(),
                                    move |_| async move {
                                        let _ = close_started_tx.send(());
                                        let _ = close_release_rx.await;
                                    },
                                ),
                                move |_| async move {
                                    Ok(UpgradeRelayPair::new(
                                        async move {
                                            let _ = relay_started_tx.send(());
                                            loop {
                                                pulse.notified().await;
                                                frames.fetch_add(1, Ordering::SeqCst);
                                            }
                                        },
                                        async {
                                            std::future::pending::<()>().await;
                                            UpgradeTerminalCause::PeerClosed
                                        },
                                    ))
                                },
                            ))
                            .unwrap();
                        entry_tx.send(entry).unwrap();
                    }
                })
                .unwrap();
            let entry = entry_rx.await.unwrap();
            relay_started_rx.await.unwrap();
            pulse.notify_one();
            tokio::time::timeout(Duration::from_secs(1), async {
                while frames.load(Ordering::SeqCst) != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("relay did not process the pre-stop frame");

            if cause == UpgradeTerminalCause::Shutdown {
                entry.submit_terminal(UpgradeTerminalCause::Shutdown);
            }
            close_started_rx.await.unwrap();
            pulse.notify_one();
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(
                frames.load(Ordering::SeqCst),
                1,
                "relay processed a frame after {cause:?} application stop"
            );

            close_release_tx.send(()).unwrap();
            entry.wait_closed().await.unwrap();
            assert_eq!(entry.terminal_cause(), Some(cause));
            runtime
                .shutdown_and_wait(Some(Instant::now().into_std()))
                .await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn physical_relay_join_precedes_established_close_and_terminal_finish() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let established_closes = Arc::new(AtomicUsize::new(0));
        let terminal_finishes = Arc::new(AtomicUsize::new(0));
        let terminal_abandons = Arc::new(AtomicUsize::new(0));
        let relay_drops = Arc::new(AtomicUsize::new(0));
        let (relay_started_tx, relay_started_rx) = oneshot::channel();
        let (relay_drop_started_tx, relay_drop_started_rx) = std_mpsc::channel();
        let (relay_drop_release_tx, relay_drop_release_rx) = std_mpsc::channel();
        let (entry_tx, entry_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let established_closes = established_closes.clone();
                let terminal_finishes = terminal_finishes.clone();
                let terminal_abandons = terminal_abandons.clone();
                let relay_drops = relay_drops.clone();
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new(
                            ForwardingAdmission::for_test(()),
                            ForwardingRetention::for_test(()),
                            ForwardingCancellation::new(),
                            ForwardingTerminalOwner::new(CountedForwardingTerminal {
                                finishes: terminal_finishes,
                                abandons: terminal_abandons,
                                outcomes: None,
                                _retained: DropCount(Arc::new(AtomicUsize::new(0))),
                            }),
                            UpgradeTerminalControl::new(move |_| async move {
                                established_closes.fetch_add(1, Ordering::SeqCst);
                            }),
                            move |_| async move {
                                let blocking_drop = BlockingDrop {
                                    started: Some(relay_drop_started_tx),
                                    release: relay_drop_release_rx,
                                    completed: relay_drops,
                                };
                                Ok(UpgradeRelayPair::new(
                                    async move {
                                        let _blocking_drop = blocking_drop;
                                        let _ = relay_started_tx.send(());
                                        std::future::pending::<()>().await;
                                        UpgradeTerminalCause::PeerClosed
                                    },
                                    async {
                                        std::future::pending::<()>().await;
                                        UpgradeTerminalCause::PeerClosed
                                    },
                                ))
                            },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                }
            })
            .unwrap();
        let entry = entry_rx.await.unwrap();
        relay_started_rx.await.unwrap();

        entry.submit_terminal(UpgradeTerminalCause::Shutdown);
        relay_drop_started_rx.recv().unwrap();
        assert_eq!(established_closes.load(Ordering::SeqCst), 0);
        assert_eq!(terminal_finishes.load(Ordering::SeqCst), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), entry.wait_closed())
                .await
                .is_err(),
            "entry closed before the supervisor-owned physical relay joined"
        );

        relay_drop_release_tx.send(()).unwrap();
        entry.wait_closed().await.unwrap();
        assert_eq!(relay_drops.load(Ordering::SeqCst), 1);
        assert_eq!(established_closes.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_finishes.load(Ordering::SeqCst), 1);
        assert_eq!(terminal_abandons.load(Ordering::SeqCst), 0);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn terminal_cleanup_uses_grace_then_cutoff_aborts_and_joins() {
        let runtime =
            UpgradeRuntime::try_new(limits(1, 8).with_cleanup_grace(Duration::from_millis(100)))
                .unwrap();
        let (entry_tx, entry_rx) = oneshot::channel();
        let (cleanup_started_tx, cleanup_started_rx) = oneshot::channel();
        let (cleanup_release_tx, cleanup_release_rx) = oneshot::channel();
        let (relay_release_tx, relay_release_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new_for_test(
                            UpgradeTerminalControl::new_for_test(
                                inert_raw_teardown(),
                                move |_| async move {
                                    let _ = cleanup_started_tx.send(());
                                    let _ = cleanup_release_rx.await;
                                },
                            ),
                            |_| async move {
                                Ok(UpgradeRelayPair::new(
                                    async { UpgradeTerminalCause::PeerClosed },
                                    async move {
                                        let _ = relay_release_rx.await;
                                        UpgradeTerminalCause::PeerClosed
                                    },
                                ))
                            },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                },
            )
            .unwrap();
        let entry = entry_rx.await.unwrap();
        let _ = relay_release_tx.send(());
        cleanup_started_rx.await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), entry.wait_closed())
                .await
                .is_err()
        );
        let _ = cleanup_release_tx.send(());
        entry.wait_closed().await.unwrap();
        assert_eq!(
            entry.terminal_cause(),
            Some(UpgradeTerminalCause::PeerClosed)
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;

        let runtime =
            UpgradeRuntime::try_new(limits(1, 8).with_cleanup_grace(Duration::from_millis(30)))
                .unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let relay_drop = DropCount(drops.clone());
        let cleanup_drop = DropCount(drops.clone());
        let (entry_tx, entry_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new_for_test(
                            UpgradeTerminalControl::new_for_test(
                                raw_teardown_with_guard(cleanup_drop),
                                |_| async move {
                                    std::future::pending::<()>().await;
                                },
                            ),
                            |_| async move {
                                Ok(UpgradeRelayPair::new(
                                    async { UpgradeTerminalCause::PeerClosed },
                                    async move {
                                        let _drop = relay_drop;
                                        std::future::pending::<()>().await;
                                        UpgradeTerminalCause::PeerClosed
                                    },
                                ))
                            },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                },
            )
            .unwrap();
        let entry = entry_rx.await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), entry.wait_closed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn lifetime_natural_close_and_shutdown_choose_one_cause() {
        async fn run_case(
            lifetime: Duration,
            shutdown: Option<Duration>,
            relay: UpgradeTerminalCause,
        ) -> UpgradeTerminalCause {
            let runtime =
                UpgradeRuntime::try_new(short_limits(lifetime, Duration::from_millis(30))).unwrap();
            let (entry_tx, entry_rx) = oneshot::channel();
            runtime
                .try_spawn_handshake(
                    admission_plan(0, None),
                    ForwardingCancellation::new(),
                    move |handshake| async move {
                        let entry = handshake
                            .commit(plan(move |_| async move {
                                Ok(UpgradeRelayPair::new(
                                    async move {
                                        if relay == UpgradeTerminalCause::PeerClosed {
                                            return relay;
                                        }
                                        std::future::pending::<()>().await;
                                        relay
                                    },
                                    async {
                                        std::future::pending::<()>().await;
                                        UpgradeTerminalCause::PeerClosed
                                    },
                                ))
                            }))
                            .unwrap();
                        entry_tx.send(entry).unwrap();
                    },
                )
                .unwrap();
            let entry = entry_rx.await.unwrap();
            if let Some(delay) = shutdown {
                runtime.begin_shutdown(Some((Instant::now() + delay).into_std()));
            }
            tokio::time::timeout(Duration::from_secs(1), entry.wait_closed())
                .await
                .unwrap()
                .unwrap();
            let cause = entry.terminal_cause().unwrap();
            runtime.begin_shutdown(Some(Instant::now().into_std()));
            runtime.wait_until_drained().await;
            runtime
                .shutdown_and_wait(Some(Instant::now().into_std()))
                .await;
            cause
        }

        assert_eq!(
            run_case(
                Duration::from_secs(1),
                None,
                UpgradeTerminalCause::PeerClosed,
            )
            .await,
            UpgradeTerminalCause::PeerClosed
        );
        assert_eq!(
            run_case(
                Duration::from_millis(20),
                None,
                UpgradeTerminalCause::Cancelled,
            )
            .await,
            UpgradeTerminalCause::LifetimeExpired
        );
        assert_eq!(
            run_case(
                Duration::from_secs(1),
                Some(Duration::from_millis(20)),
                UpgradeTerminalCause::Cancelled,
            )
            .await,
            UpgradeTerminalCause::Shutdown
        );
    }

    #[tokio::test]
    async fn finite_equal_stop_and_cutoff_aborts_without_downstream_cleanup_grace() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let control_calls = Arc::new(AtomicUsize::new(0));
        let relay_drops = Arc::new(AtomicUsize::new(0));
        let (entry_tx, entry_rx) = oneshot::channel();
        let (relays_started_tx, relays_started_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let control_calls = control_calls.clone();
                let relay_drops = relay_drops.clone();
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new_for_test(
                            UpgradeTerminalControl::new_for_test(
                                inert_raw_teardown(),
                                move |_| async move {
                                    control_calls.fetch_add(1, Ordering::SeqCst);
                                },
                            ),
                            move |_| async move {
                                let first_drop = DropCount(relay_drops.clone());
                                let second_drop = DropCount(relay_drops.clone());
                                let _ = relays_started_tx.send(());
                                Ok(UpgradeRelayPair::new(
                                    async move {
                                        let _drop = first_drop;
                                        std::future::pending::<()>().await;
                                        UpgradeTerminalCause::PeerClosed
                                    },
                                    async move {
                                        let _drop = second_drop;
                                        std::future::pending::<()>().await;
                                        UpgradeTerminalCause::PeerClosed
                                    },
                                ))
                            },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                }
            })
            .unwrap();
        let entry = entry_rx.await.unwrap();
        relays_started_rx.await.unwrap();
        runtime.begin_shutdown(Some(Instant::now().into_std()));
        entry.wait_closed().await.unwrap();
        assert_eq!(entry.terminal_cause(), Some(UpgradeTerminalCause::Shutdown));
        assert_eq!(control_calls.load(Ordering::SeqCst), 0);
        assert_eq!(relay_drops.load(Ordering::SeqCst), 2);
        runtime.wait_until_drained().await;
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn setup_failure_and_panic_are_pre_relay_terminal_paths() {
        for panic_setup in [false, true] {
            let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
            let raw_aborts = Arc::new(AtomicUsize::new(0));
            let established_closes = Arc::new(AtomicUsize::new(0));
            let (entry_tx, entry_rx) = oneshot::channel();
            runtime
                .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                    let raw_aborts = raw_aborts.clone();
                    let established_closes = established_closes.clone();
                    move |handshake| async move {
                        let entry = handshake
                            .commit(UpgradeEntryPlan::new_for_test(
                                UpgradeTerminalControl::new_for_test(
                                    raw_teardown_with_guard(DropCount(raw_aborts.clone())),
                                    move |_| async move {
                                        established_closes.fetch_add(1, Ordering::SeqCst);
                                    },
                                ),
                                move |_| async move {
                                    assert!(!panic_setup, "setup panic");
                                    Err(UpgradeTerminalCause::DownstreamWriteFailed)
                                },
                            ))
                            .unwrap();
                        entry_tx.send(entry).unwrap();
                    }
                })
                .unwrap();
            let entry = entry_rx.await.unwrap();
            let result = entry.wait_closed().await;
            if panic_setup {
                assert_eq!(result, Err(crate::RuntimeError::ServiceFailure));
            } else {
                result.unwrap();
            }
            assert_eq!(
                entry.terminal_cause(),
                Some(if panic_setup {
                    UpgradeTerminalCause::SetupFailed
                } else {
                    UpgradeTerminalCause::DownstreamWriteFailed
                })
            );
            assert_eq!(raw_aborts.load(Ordering::SeqCst), 1);
            assert_eq!(established_closes.load(Ordering::SeqCst), 0);
            assert_eq!(entry.shared.setup_state.load(Ordering::SeqCst), SETUP_IDLE);
            runtime
                .shutdown_and_wait(Some(Instant::now().into_std()))
                .await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn raw_teardown_is_joined_before_entry_closes() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let raw_teardowns = Arc::new(AtomicUsize::new(0));
        let established_closes = Arc::new(AtomicUsize::new(0));
        let setup_drops = Arc::new(AtomicUsize::new(0));
        let (raw_started_tx, raw_started_rx) = std_mpsc::channel();
        let (raw_release_tx, raw_release_rx) = std_mpsc::channel();
        let (entry_tx, entry_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let raw_teardowns = raw_teardowns.clone();
                let established_closes = established_closes.clone();
                let setup_drops = setup_drops.clone();
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new_for_test(
                            UpgradeTerminalControl::new_for_test(
                                raw_teardown_with_guard(BlockingDrop {
                                    started: Some(raw_started_tx),
                                    release: raw_release_rx,
                                    completed: raw_teardowns,
                                }),
                                move |_| async move {
                                    established_closes.fetch_add(1, Ordering::SeqCst);
                                },
                            ),
                            move |_| async move {
                                let _drop = DropCount(setup_drops);
                                Err(UpgradeTerminalCause::DownstreamWriteFailed)
                            },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                }
            })
            .unwrap();
        let entry = entry_rx.await.unwrap();
        raw_started_rx.recv().unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), entry.wait_closed())
                .await
                .is_err(),
            "entry closed before its raw teardown task joined"
        );
        raw_release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), entry.wait_closed())
            .await
            .expect("entry did not close after raw teardown joined")
            .unwrap();
        assert_eq!(
            entry.terminal_cause(),
            Some(UpgradeTerminalCause::DownstreamWriteFailed)
        );
        assert_eq!(raw_teardowns.load(Ordering::SeqCst), 1);
        assert_eq!(established_closes.load(Ordering::SeqCst), 0);
        assert_eq!(setup_drops.load(Ordering::SeqCst), 1);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
        assert_eq!(runtime.counts().tracked_tasks, 0);
    }

    #[tokio::test]
    async fn raw_teardown_panic_is_reported_by_the_committed_owner() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let (entry_tx, entry_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new_for_test(
                            UpgradeTerminalControl::new_for_test(
                                |signal| async move {
                                    signal.requested().await;
                                    panic!("raw teardown panic");
                                },
                                |_| async {},
                            ),
                            |_| async {
                                Ok(UpgradeRelayPair::new(
                                    async { UpgradeTerminalCause::PeerClosed },
                                    async { UpgradeTerminalCause::PeerClosed },
                                ))
                            },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                },
            )
            .unwrap();

        let entry = entry_rx.await.unwrap();
        assert_eq!(
            entry.wait_closed().await,
            Err(crate::RuntimeError::ServiceFailure)
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
        assert_eq!(runtime.counts().reserved_slots, 0);
        assert_eq!(runtime.counts().tracked_tasks, 0);
    }

    #[tokio::test]
    async fn lowered_cleanup_cutoff_interrupts_established_cleanup() {
        let runtime =
            UpgradeRuntime::try_new(limits(1, 8).with_cleanup_grace(Duration::from_secs(5)))
                .unwrap();
        let raw_aborts = Arc::new(AtomicUsize::new(0));
        let cleanup_drops = Arc::new(AtomicUsize::new(0));
        let relay_drops = Arc::new(AtomicUsize::new(0));
        let (entry_tx, entry_rx) = oneshot::channel();
        let (cleanup_started_tx, cleanup_started_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let raw_aborts = raw_aborts.clone();
                let cleanup_drops = cleanup_drops.clone();
                let relay_drops = relay_drops.clone();
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new_for_test(
                            UpgradeTerminalControl::new_for_test(
                                raw_teardown_with_guard(DropCount(raw_aborts.clone())),
                                move |_| async move {
                                    let _drop = DropCount(cleanup_drops);
                                    let _ = cleanup_started_tx.send(());
                                    std::future::pending::<()>().await;
                                },
                            ),
                            move |_| async move {
                                let relay_drop = DropCount(relay_drops);
                                Ok(UpgradeRelayPair::new(
                                    async { UpgradeTerminalCause::RelayError },
                                    async move {
                                        let _drop = relay_drop;
                                        std::future::pending::<()>().await;
                                        UpgradeTerminalCause::PeerClosed
                                    },
                                ))
                            },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                }
            })
            .unwrap();
        let entry = entry_rx.await.unwrap();
        cleanup_started_rx.await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(1),
            runtime.shutdown_and_wait(Some(Instant::now().into_std())),
        )
        .await
        .expect("lowered cleanup cutoff was not observed by active cleanup");
        entry.wait_closed().await.unwrap();
        assert_eq!(
            entry.terminal_cause(),
            Some(UpgradeTerminalCause::RelayError)
        );
        assert_eq!(raw_aborts.load(Ordering::SeqCst), 1);
        assert_eq!(cleanup_drops.load(Ordering::SeqCst), 1);
        assert_eq!(relay_drops.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.counts().tracked_tasks, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn shutdown_between_setup_check_and_authorization_prevents_setup_poll() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let setup_effects = Arc::new(AtomicUsize::new(0));
        let raw_cancellations = Arc::new(AtomicUsize::new(0));
        let established_closes = Arc::new(AtomicUsize::new(0));
        let now = Instant::now();
        let shared = Arc::new(EntryShared {
            timing: Mutex::new(EntryTiming {
                application_stop: now + Duration::from_secs(1),
                idle_stop: now + Duration::from_secs(60),
                cleanup_cutoff: now + Duration::from_secs(2),
                cleanup_limit: now + Duration::from_secs(2),
                stop_cause: UpgradeTerminalCause::LifetimeExpired,
            }),
            cleanup_grace: Duration::from_millis(100),
            winning_cause: Mutex::new(None),
            lifecycle: Mutex::new(None),
            setup_state: AtomicU8::new(SETUP_IDLE),
            changed: Notify::new(),
            terminal_state: AtomicU8::new(ENTRY_OPEN),
            graceful_drain: AtomicBool::new(false),
            closed: Notify::new(),
            activity: Arc::new(UpgradeActivity::new()),
            task_failed: AtomicBool::new(false),
        });
        let (authorization_tx, authorization_rx) = std_mpsc::channel();
        let (resume_tx, resume_rx) = std_mpsc::channel();
        let coordinator = tokio::spawn(run_entry_coordinator_with_hooks(
            runtime.inner.clone(),
            shared.clone(),
            stream_snapshot(None),
            UpgradeEntryPlan::new_for_test(
                UpgradeTerminalControl::new_for_test(
                    raw_teardown_with_guard(DropCount(raw_cancellations.clone())),
                    {
                        let established_closes = established_closes.clone();
                        move |_| async move {
                            established_closes.fetch_add(1, Ordering::SeqCst);
                        }
                    },
                ),
                {
                    let setup_effects = setup_effects.clone();
                    move |_| async move {
                        setup_effects.fetch_add(1, Ordering::SeqCst);
                        Err(UpgradeTerminalCause::SetupFailed)
                    }
                },
            ),
            || {},
            move || {
                authorization_tx.send(()).unwrap();
                resume_rx.recv().unwrap();
            },
            || {},
        ));

        authorization_rx.recv().unwrap();
        shared.lower_for_shutdown(Instant::now());
        resume_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), coordinator)
            .await
            .expect("coordinator did not reject setup after shutdown")
            .unwrap();
        assert_eq!(setup_effects.load(Ordering::SeqCst), 0);
        assert_eq!(established_closes.load(Ordering::SeqCst), 0);
        assert_eq!(
            *lock(&shared.winning_cause),
            Some(UpgradeTerminalCause::Shutdown)
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn lowered_cutoff_before_close_authorization_prevents_close_poll() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let close_effects = Arc::new(AtomicUsize::new(0));
        let raw_cancellations = Arc::new(AtomicUsize::new(0));
        let relay_drops = Arc::new(AtomicUsize::new(0));
        let now = Instant::now();
        let shared = Arc::new(EntryShared {
            timing: Mutex::new(EntryTiming {
                application_stop: now + Duration::from_secs(1),
                idle_stop: now + Duration::from_secs(60),
                cleanup_cutoff: now + Duration::from_secs(2),
                cleanup_limit: now + Duration::from_secs(2),
                stop_cause: UpgradeTerminalCause::LifetimeExpired,
            }),
            cleanup_grace: Duration::from_millis(100),
            winning_cause: Mutex::new(None),
            lifecycle: Mutex::new(None),
            setup_state: AtomicU8::new(SETUP_IDLE),
            changed: Notify::new(),
            terminal_state: AtomicU8::new(ENTRY_OPEN),
            graceful_drain: AtomicBool::new(false),
            closed: Notify::new(),
            activity: Arc::new(UpgradeActivity::new()),
            task_failed: AtomicBool::new(false),
        });
        let (authorization_tx, authorization_rx) = std_mpsc::channel();
        let (resume_tx, resume_rx) = std_mpsc::channel();
        let coordinator = tokio::spawn(run_entry_coordinator_with_hooks(
            runtime.inner.clone(),
            shared.clone(),
            stream_snapshot(None),
            UpgradeEntryPlan::new_for_test(
                UpgradeTerminalControl::new_for_test(
                    raw_teardown_with_guard(DropCount(raw_cancellations.clone())),
                    {
                        let close_effects = close_effects.clone();
                        move |_| async move {
                            close_effects.fetch_add(1, Ordering::SeqCst);
                        }
                    },
                ),
                {
                    let relay_drops = relay_drops.clone();
                    move |_| async move {
                        let relay_drop = DropCount(relay_drops);
                        Ok(UpgradeRelayPair::new(
                            async { UpgradeTerminalCause::RelayError },
                            async move {
                                let _drop = relay_drop;
                                std::future::pending::<()>().await;
                                UpgradeTerminalCause::PeerClosed
                            },
                        ))
                    }
                },
            ),
            || {},
            || {},
            move || {
                authorization_tx.send(()).unwrap();
                resume_rx.recv().unwrap();
            },
        ));

        authorization_rx.recv().unwrap();
        shared.lower_for_shutdown(Instant::now());
        resume_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), coordinator)
            .await
            .expect("coordinator did not reject close after cutoff lowering")
            .unwrap();
        assert_eq!(close_effects.load(Ordering::SeqCst), 0);
        assert_eq!(relay_drops.load(Ordering::SeqCst), 1);
        assert_eq!(
            *lock(&shared.winning_cause),
            Some(UpgradeTerminalCause::RelayError)
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn terminal_or_deadline_pending_setup_completion_drops_relays_unpolled() {
        for (winning_cause, deadline) in [
            (UpgradeTerminalCause::Cancelled, false),
            (UpgradeTerminalCause::LifetimeExpired, true),
        ] {
            assert_pending_setup_completion_race(winning_cause, deadline).await;
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one scripted setup/terminal interleaving and its observations"
    )]
    async fn assert_pending_setup_completion_race(
        winning_cause: UpgradeTerminalCause,
        deadline: bool,
    ) {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let raw_aborts = Arc::new(AtomicUsize::new(0));
        let established_closes = Arc::new(AtomicUsize::new(0));
        let setup_completed = Arc::new(AtomicUsize::new(0));
        let relay_polls = Arc::new(AtomicUsize::new(0));
        let relay_drops = Arc::new(Mutex::new(Vec::new()));
        let now = Instant::now();
        let shared = timer_shared(
            now + Duration::from_secs(1),
            now + Duration::from_secs(60),
            now + Duration::from_secs(2),
            Duration::from_millis(100),
            Arc::new(UpgradeActivity::new()),
        );
        let (setup_started_tx, setup_started_rx) = oneshot::channel();
        let (setup_release_tx, setup_release_rx) = oneshot::channel();
        let (final_poll_blocked_tx, final_poll_blocked_rx) = std_mpsc::channel();
        let (final_poll_release_tx, final_poll_release_rx) = std_mpsc::channel();
        let setup_shared = shared.clone();
        let setup_completed_for_task = setup_completed.clone();
        let setup_relay_polls = relay_polls.clone();
        let setup_relay_drops = relay_drops.clone();
        let coordinator = tokio::spawn(run_entry_coordinator(
            runtime.inner.clone(),
            shared.clone(),
            stream_snapshot(None),
            UpgradeEntryPlan::new_for_test(
                UpgradeTerminalControl::new_for_test(
                    raw_teardown_with_guard(DropCount(raw_aborts.clone())),
                    {
                        let established_closes = established_closes.clone();
                        move |_| async move {
                            established_closes.fetch_add(1, Ordering::SeqCst);
                        }
                    },
                ),
                move |_| async move {
                    let _ = setup_started_tx.send(());
                    let _ = setup_release_rx.await;
                    if deadline {
                        let mut timing = lock(&setup_shared.timing);
                        timing.application_stop = Instant::now();
                        timing.stop_cause = winning_cause;
                        drop(timing);
                        setup_shared.changed.notify_waiters();
                    }
                    let _ = final_poll_blocked_tx.send(());
                    final_poll_release_rx.recv().unwrap();
                    let first_polls = setup_relay_polls.clone();
                    let second_polls = setup_relay_polls;
                    let first_drop = RelayDropTask(setup_relay_drops.clone());
                    let second_drop = RelayDropTask(setup_relay_drops);
                    setup_completed_for_task.fetch_add(1, Ordering::SeqCst);
                    Ok(UpgradeRelayPair::new(
                        async move {
                            let _drop = first_drop;
                            first_polls.fetch_add(1, Ordering::SeqCst);
                            std::future::pending::<()>().await;
                            UpgradeTerminalCause::PeerClosed
                        },
                        async move {
                            let _drop = second_drop;
                            second_polls.fetch_add(1, Ordering::SeqCst);
                            std::future::pending::<()>().await;
                            UpgradeTerminalCause::PeerClosed
                        },
                    ))
                },
            ),
        ));
        let coordinator_task = coordinator.id();

        setup_started_rx.await.unwrap();
        // The blocked final setup poll holds the only runtime thread, and paused
        // time cannot advance while this blocking closer runs. The coordinator and
        // its timers therefore stay idle until the closer releases the poll.
        let terminal_shared = shared.clone();
        let terminal = tokio::task::spawn_blocking(move || {
            final_poll_blocked_rx.recv().unwrap();
            let before = terminal_shared.terminal_state.load(Ordering::SeqCst);
            terminal_shared.begin_closing(
                winning_cause,
                Instant::now(),
                terminal_shared.cleanup_grace,
            );
            let after = terminal_shared.terminal_state.load(Ordering::SeqCst);
            final_poll_release_tx.send(()).unwrap();
            (before, after)
        });
        setup_release_tx.send(()).unwrap();
        let (before, after) = terminal.await.unwrap();
        assert_eq!(before, ENTRY_OPEN);
        assert_eq!(after, ENTRY_CLOSE_WAITING_SETUP);
        tokio::time::timeout(Duration::from_secs(1), coordinator)
            .await
            .expect("coordinator did not resolve the setup/terminal race")
            .unwrap();
        assert_eq!(setup_completed.load(Ordering::SeqCst), 1);
        assert_eq!(shared.setup_state.load(Ordering::SeqCst), SETUP_SUCCEEDED);
        assert_eq!(established_closes.load(Ordering::SeqCst), 1);
        assert_eq!(relay_polls.load(Ordering::SeqCst), 0);
        // Promotion hands the relay to its raw owner, whose stop then wins
        // before any poll; only an unpromoted pair is dropped by the coordinator.
        assert_eq!(*lock(&relay_drops), [Some(coordinator_task); 2]);
        assert_eq!(raw_aborts.load(Ordering::SeqCst), 1);
        assert_eq!(*lock(&shared.winning_cause), Some(winning_cause));
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    /// Records the task that drops one relay direction.
    struct RelayDropTask(Arc<Mutex<Vec<Option<TaskId>>>>);

    impl Drop for RelayDropTask {
        fn drop(&mut self) {
            lock(&self.0).push(tokio::task::try_id());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn terminal_transition_before_next_setup_poll_prevents_setup_success() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let raw_aborts = Arc::new(AtomicUsize::new(0));
        let established_closes = Arc::new(AtomicUsize::new(0));
        let setup_effects = Arc::new(AtomicUsize::new(0));
        let now = Instant::now();
        let shared = Arc::new(EntryShared {
            timing: Mutex::new(EntryTiming {
                application_stop: now + Duration::from_secs(1),
                idle_stop: now + Duration::from_secs(60),
                cleanup_cutoff: now + Duration::from_secs(2),
                cleanup_limit: now + Duration::from_secs(2),
                stop_cause: UpgradeTerminalCause::LifetimeExpired,
            }),
            cleanup_grace: Duration::from_millis(100),
            winning_cause: Mutex::new(None),
            lifecycle: Mutex::new(None),
            setup_state: AtomicU8::new(SETUP_IDLE),
            changed: Notify::new(),
            terminal_state: AtomicU8::new(ENTRY_OPEN),
            graceful_drain: AtomicBool::new(false),
            closed: Notify::new(),
            activity: Arc::new(UpgradeActivity::new()),
            task_failed: AtomicBool::new(false),
        });
        let (setup_started_tx, setup_started_rx) = oneshot::channel();
        let (setup_release_tx, setup_release_rx) = oneshot::channel();
        let coordinator = tokio::spawn(run_entry_coordinator(
            runtime.inner.clone(),
            shared.clone(),
            stream_snapshot(None),
            UpgradeEntryPlan::new_for_test(
                UpgradeTerminalControl::new_for_test(
                    raw_teardown_with_guard(DropCount(raw_aborts.clone())),
                    {
                        let established_closes = established_closes.clone();
                        move |_| async move {
                            established_closes.fetch_add(1, Ordering::SeqCst);
                        }
                    },
                ),
                {
                    let setup_effects = setup_effects.clone();
                    move |_| async move {
                        let _ = setup_started_tx.send(());
                        let _ = setup_release_rx.await;
                        setup_effects.fetch_add(1, Ordering::SeqCst);
                        Err(UpgradeTerminalCause::SetupFailed)
                    }
                },
            ),
        ));

        setup_started_rx.await.unwrap();
        // The signal is sent inside poll. Wait for SetupPollGuard to return
        // the task to idle before requesting a close between polls. The
        // release sender below keeps the setup future pending until then.
        tokio::time::timeout(Duration::from_secs(1), async {
            while shared.setup_state.load(Ordering::SeqCst) == SETUP_POLLING {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("initial setup poll did not finish");
        assert_eq!(shared.setup_state.load(Ordering::SeqCst), SETUP_IDLE);
        let terminal_shared = shared.clone();
        tokio::task::spawn_blocking(move || {
            terminal_shared.begin_closing(
                UpgradeTerminalCause::Cancelled,
                Instant::now(),
                terminal_shared.cleanup_grace,
            );
        })
        .await
        .unwrap();
        assert_eq!(shared.terminal_state.load(Ordering::SeqCst), ENTRY_CLOSING);
        let _ = setup_release_tx.send(());
        tokio::time::timeout(Duration::from_secs(1), coordinator)
            .await
            .expect("coordinator did not cancel setup after terminal won transition")
            .unwrap();
        assert_eq!(setup_effects.load(Ordering::SeqCst), 0);
        assert_eq!(established_closes.load(Ordering::SeqCst), 0);
        assert_eq!(raw_aborts.load(Ordering::SeqCst), 1);
        assert_eq!(
            *lock(&shared.winning_cause),
            Some(UpgradeTerminalCause::Cancelled)
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn setup_poll_can_reentrantly_submit_terminal_without_deadlock() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let established_closes = Arc::new(AtomicUsize::new(0));
        let relay_polls = Arc::new(AtomicUsize::new(0));
        let (entry_for_setup_tx, entry_for_setup_rx) = oneshot::channel();
        let (entry_tx, entry_rx) = oneshot::channel();
        let (terminal_returned_tx, terminal_returned_rx) = oneshot::channel();
        let (setup_release_tx, setup_release_rx) = std_mpsc::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let established_closes = established_closes.clone();
                let relay_polls = relay_polls.clone();
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new_for_test(
                            UpgradeTerminalControl::new_for_test(
                                inert_raw_teardown(),
                                move |_| async move {
                                    established_closes.fetch_add(1, Ordering::SeqCst);
                                },
                            ),
                            move |_| async move {
                                let entry: CommittedUpgrade = entry_for_setup_rx.await.unwrap();
                                entry.submit_terminal(UpgradeTerminalCause::Cancelled);
                                let _ = terminal_returned_tx.send(());
                                setup_release_rx.recv().unwrap();
                                let first_polls = relay_polls.clone();
                                let second_polls = relay_polls;
                                Ok(UpgradeRelayPair::new(
                                    async move {
                                        first_polls.fetch_add(1, Ordering::SeqCst);
                                        UpgradeTerminalCause::PeerClosed
                                    },
                                    async move {
                                        second_polls.fetch_add(1, Ordering::SeqCst);
                                        UpgradeTerminalCause::PeerClosed
                                    },
                                ))
                            },
                        ))
                        .unwrap();
                    entry_for_setup_tx.send(entry.clone()).unwrap();
                    entry_tx.send(entry).unwrap();
                }
            })
            .unwrap();
        let entry = entry_rx.await.unwrap();
        terminal_returned_rx
            .await
            .expect("reentrant terminal submission did not return");
        assert_eq!(
            entry.shared.terminal_state.load(Ordering::SeqCst),
            ENTRY_CLOSE_WAITING_SETUP
        );
        assert_eq!(
            entry.shared.setup_state.load(Ordering::SeqCst),
            SETUP_POLLING
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            entry.shared.terminal_state.load(Ordering::SeqCst),
            ENTRY_CLOSE_WAITING_SETUP
        );
        setup_release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), entry.wait_closed())
            .await
            .expect("entry did not close after reentrant terminal setup poll returned")
            .unwrap();
        assert_eq!(
            entry.terminal_cause(),
            Some(UpgradeTerminalCause::Cancelled)
        );
        assert_eq!(
            entry.shared.setup_state.load(Ordering::SeqCst),
            SETUP_SUCCEEDED
        );
        assert_eq!(established_closes.load(Ordering::SeqCst), 1);
        assert_eq!(relay_polls.load(Ordering::SeqCst), 0);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn synchronous_setup_builder_is_guarded_by_terminal_transition() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let established_closes = Arc::new(AtomicUsize::new(0));
        let relay_polls = Arc::new(AtomicUsize::new(0));
        let (builder_entered_tx, builder_entered_rx) = std_mpsc::channel();
        let (builder_release_tx, builder_release_rx) = std_mpsc::channel();
        let (entry_tx, entry_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let established_closes = established_closes.clone();
                let relay_polls = relay_polls.clone();
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new_for_test(
                            UpgradeTerminalControl::new_for_test(
                                inert_raw_teardown(),
                                move |_| async move {
                                    established_closes.fetch_add(1, Ordering::SeqCst);
                                },
                            ),
                            move |_| {
                                builder_entered_tx.send(()).unwrap();
                                builder_release_rx.recv().unwrap();
                                let first_polls = relay_polls.clone();
                                let second_polls = relay_polls;
                                async move {
                                    Ok(UpgradeRelayPair::new(
                                        async move {
                                            first_polls.fetch_add(1, Ordering::SeqCst);
                                            UpgradeTerminalCause::PeerClosed
                                        },
                                        async move {
                                            second_polls.fetch_add(1, Ordering::SeqCst);
                                            UpgradeTerminalCause::PeerClosed
                                        },
                                    ))
                                }
                            },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                }
            })
            .unwrap();
        let entry = entry_rx.await.unwrap();
        builder_entered_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("setup builder did not execute inside its guarded poll");
        assert_eq!(
            entry.shared.setup_state.load(Ordering::SeqCst),
            SETUP_POLLING
        );
        entry.submit_terminal(UpgradeTerminalCause::Cancelled);
        assert_eq!(
            entry.shared.terminal_state.load(Ordering::SeqCst),
            ENTRY_CLOSE_WAITING_SETUP
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            entry.shared.terminal_state.load(Ordering::SeqCst),
            ENTRY_CLOSE_WAITING_SETUP
        );
        builder_release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), entry.wait_closed())
            .await
            .expect("entry did not close after guarded setup builder returned")
            .unwrap();
        assert_eq!(
            entry.shared.setup_state.load(Ordering::SeqCst),
            SETUP_SUCCEEDED
        );
        assert_eq!(established_closes.load(Ordering::SeqCst), 1);
        assert_eq!(relay_polls.load(Ordering::SeqCst), 0);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn terminal_before_guarded_setup_poll_skips_builder() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let builds = Arc::new(AtomicUsize::new(0));
        let now = Instant::now();
        let shared = Arc::new(EntryShared {
            timing: Mutex::new(EntryTiming {
                application_stop: now + Duration::from_secs(1),
                idle_stop: now + Duration::from_secs(60),
                cleanup_cutoff: now + Duration::from_secs(2),
                cleanup_limit: now + Duration::from_secs(2),
                stop_cause: UpgradeTerminalCause::LifetimeExpired,
            }),
            cleanup_grace: Duration::from_millis(100),
            winning_cause: Mutex::new(None),
            lifecycle: Mutex::new(None),
            setup_state: AtomicU8::new(SETUP_IDLE),
            changed: Notify::new(),
            terminal_state: AtomicU8::new(ENTRY_OPEN),
            graceful_drain: AtomicBool::new(false),
            closed: Notify::new(),
            activity: Arc::new(UpgradeActivity::new()),
            task_failed: AtomicBool::new(false),
        });
        shared.begin_closing(
            UpgradeTerminalCause::Cancelled,
            Instant::now(),
            shared.cleanup_grace,
        );
        let setup = LinearizedSetupTask {
            shared: shared.clone(),
            build: Some(Box::new({
                let builds = builds.clone();
                move |_| {
                    builds.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async { Err(UpgradeTerminalCause::SetupFailed) })
                }
            })),
            snapshot: Some(stream_snapshot(None)),
            setup: None,
        };

        let result = setup.await;
        assert!(result.is_err());
        assert_eq!(builds.load(Ordering::SeqCst), 0);
        assert_eq!(shared.setup_state.load(Ordering::SeqCst), SETUP_IDLE);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn setup_poll_can_reentrantly_begin_shutdown_without_deadlock() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let relay_polls = Arc::new(AtomicUsize::new(0));
        let shutdown_returns = Arc::new(AtomicUsize::new(0));
        let (entry_tx, entry_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let setup_runtime = runtime.clone();
                let relay_polls = relay_polls.clone();
                let shutdown_returns = shutdown_returns.clone();
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new_for_test(
                            inert_control(),
                            move |_| async move {
                                setup_runtime.begin_shutdown(Some(Instant::now().into_std()));
                                shutdown_returns.fetch_add(1, Ordering::SeqCst);
                                let first_polls = relay_polls.clone();
                                let second_polls = relay_polls;
                                Ok(UpgradeRelayPair::new(
                                    async move {
                                        first_polls.fetch_add(1, Ordering::SeqCst);
                                        UpgradeTerminalCause::PeerClosed
                                    },
                                    async move {
                                        second_polls.fetch_add(1, Ordering::SeqCst);
                                        UpgradeTerminalCause::PeerClosed
                                    },
                                ))
                            },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                }
            })
            .unwrap();
        let entry = entry_rx.await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), entry.wait_closed())
            .await
            .expect("entry did not close after reentrant shutdown setup poll returned")
            .unwrap();
        assert_eq!(shutdown_returns.load(Ordering::SeqCst), 1);
        assert_eq!(entry.terminal_cause(), Some(UpgradeTerminalCause::Shutdown));
        assert_eq!(
            entry.shared.setup_state.load(Ordering::SeqCst),
            SETUP_SUCCEEDED
        );
        assert_eq!(relay_polls.load(Ordering::SeqCst), 0);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn setup_poll_panic_clears_polling_and_finishes_reentrant_terminal() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let now = Instant::now();
        let shared = Arc::new(EntryShared {
            timing: Mutex::new(EntryTiming {
                application_stop: now + Duration::from_secs(1),
                idle_stop: now + Duration::from_secs(60),
                cleanup_cutoff: now + Duration::from_secs(2),
                cleanup_limit: now + Duration::from_secs(2),
                stop_cause: UpgradeTerminalCause::LifetimeExpired,
            }),
            cleanup_grace: Duration::from_millis(100),
            winning_cause: Mutex::new(None),
            lifecycle: Mutex::new(None),
            setup_state: AtomicU8::new(SETUP_IDLE),
            changed: Notify::new(),
            terminal_state: AtomicU8::new(ENTRY_OPEN),
            graceful_drain: AtomicBool::new(false),
            closed: Notify::new(),
            activity: Arc::new(UpgradeActivity::new()),
            task_failed: AtomicBool::new(false),
        });
        let entry = CommittedUpgrade {
            _inner: runtime.inner.clone(),
            id: 0,
            shared: shared.clone(),
        };
        let setup = LinearizedSetupTask {
            shared: shared.clone(),
            build: Some(Box::new(move |_| {
                entry.submit_terminal(UpgradeTerminalCause::Cancelled);
                panic!("setup builder panic after reentrant terminal submission");
            })),
            snapshot: Some(stream_snapshot(None)),
            setup: None,
        };

        let Err(error) = tokio::spawn(setup).await else {
            panic!("setup task did not panic");
        };
        assert!(error.is_panic());
        assert_eq!(shared.setup_state.load(Ordering::SeqCst), SETUP_IDLE);
        assert_eq!(shared.terminal_state.load(Ordering::SeqCst), ENTRY_CLOSING);
        assert_eq!(
            *lock(&shared.winning_cause),
            Some(UpgradeTerminalCause::Cancelled)
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn waiting_terminal_submission_cannot_reopen_closed_entry() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let (entry_tx, entry_rx) = oneshot::channel();
        let (setup_entered_tx, setup_entered_rx) = std_mpsc::channel();
        let (setup_release_tx, setup_release_rx) = std_mpsc::channel();
        runtime
            .try_spawn_handshake(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new_for_test(
                            inert_control(),
                            move |_| async move {
                                setup_entered_tx.send(()).unwrap();
                                setup_release_rx.recv().unwrap();
                                Err(UpgradeTerminalCause::SetupFailed)
                            },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                },
            )
            .unwrap();
        let entry = entry_rx.await.unwrap();
        setup_entered_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("setup did not enter its gated poll");

        entry.submit_terminal(UpgradeTerminalCause::Cancelled);
        tokio::time::timeout(Duration::from_secs(1), async {
            while entry.shared.terminal_state.load(Ordering::SeqCst) != ENTRY_CLOSE_WAITING_SETUP {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("terminal submission did not wait for the active setup poll");

        runtime.inner.close_entry(entry.id());
        tokio::time::timeout(Duration::from_secs(1), entry.wait_closed())
            .await
            .expect("forced coordinator completion did not close the entry")
            .unwrap();
        assert_eq!(
            entry.shared.terminal_state.load(Ordering::SeqCst),
            ENTRY_CLOSED
        );

        setup_release_tx.send(()).unwrap();
        tokio::task::yield_now().await;
        assert_eq!(
            entry.shared.terminal_state.load(Ordering::SeqCst),
            ENTRY_CLOSED
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
        assert_eq!(runtime.counts().tracked_tasks, 0);
    }

    #[tokio::test]
    async fn coordinator_preserves_cleanup_grace_when_deadlines_lowered_before_first_poll() {
        let runtime =
            UpgradeRuntime::try_new(limits(1, 8).with_cleanup_grace(Duration::from_millis(100)))
                .unwrap();
        let raw_aborts = Arc::new(AtomicUsize::new(0));
        let established_closes = Arc::new(AtomicUsize::new(0));
        let (entry_tx, entry_rx) = oneshot::channel();
        let origin_runtime = runtime.clone();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let raw_aborts = raw_aborts.clone();
                let established_closes = established_closes.clone();
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new_for_test(
                            UpgradeTerminalControl::new_for_test(
                                raw_teardown_with_guard(DropCount(raw_aborts.clone())),
                                move |_| async move {
                                    established_closes.fetch_add(1, Ordering::SeqCst);
                                },
                            ),
                            |_| async {
                                Ok(UpgradeRelayPair::new(
                                    async { UpgradeTerminalCause::PeerClosed },
                                    async { UpgradeTerminalCause::PeerClosed },
                                ))
                            },
                        ))
                        .unwrap();
                    origin_runtime.begin_shutdown(Some(
                        (Instant::now() + Duration::from_millis(500)).into_std(),
                    ));
                    entry_tx.send(entry).unwrap();
                }
            })
            .unwrap();
        let entry = entry_rx.await.unwrap();
        entry.wait_closed().await.unwrap();
        assert_eq!(
            entry.terminal_cause(),
            Some(UpgradeTerminalCause::PeerClosed)
        );
        assert_eq!(established_closes.load(Ordering::SeqCst), 1);
        assert_eq!(raw_aborts.load(Ordering::SeqCst), 1);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn committed_upgrade_retains_response_observation_through_terminal_completion() {
        let cases = [
            (
                UpgradeTerminalCause::PeerClosed,
                ForwardingSourceOutcome::Complete,
                ForwardingDeliveryOutcome::Delivered,
            ),
            (
                UpgradeTerminalCause::Cancelled,
                ForwardingSourceOutcome::PolicyCancelled,
                ForwardingDeliveryOutcome::DownstreamCancelled,
            ),
            (
                UpgradeTerminalCause::Shutdown,
                ForwardingSourceOutcome::PolicyCancelled,
                ForwardingDeliveryOutcome::DeliveryFailed,
            ),
            (
                UpgradeTerminalCause::RelayError,
                ForwardingSourceOutcome::TransportFailure,
                ForwardingDeliveryOutcome::DeliveryFailed,
            ),
            (
                UpgradeTerminalCause::IdleTimeout,
                ForwardingSourceOutcome::TransportFailure,
                ForwardingDeliveryOutcome::DeliveryFailed,
            ),
            (
                UpgradeTerminalCause::LifetimeExpired,
                ForwardingSourceOutcome::TransportFailure,
                ForwardingDeliveryOutcome::DeliveryFailed,
            ),
            (
                UpgradeTerminalCause::SetupFailed,
                ForwardingSourceOutcome::TransportFailure,
                ForwardingDeliveryOutcome::DeliveryFailed,
            ),
            (
                UpgradeTerminalCause::DownstreamWriteFailed,
                ForwardingSourceOutcome::TransportFailure,
                ForwardingDeliveryOutcome::DeliveryFailed,
            ),
        ];

        for (cause, expected_source, expected_delivery) in cases {
            let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
            let (observation, sources, deliveries) = upgrade_completion_observation();
            let (entry_tx, entry_rx) = oneshot::channel();
            let (setup_tx, setup_rx) = oneshot::channel();
            runtime
                .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                    move |handshake| async move {
                        let entry = handshake
                            .commit(
                                plan(move |_| async move {
                                    let _ = setup_tx.send(());
                                    Ok(UpgradeRelayPair::new(
                                        std::future::pending::<UpgradeTerminalCause>(),
                                        std::future::pending::<UpgradeTerminalCause>(),
                                    ))
                                })
                                .with_observation(Some(observation)),
                            )
                            .unwrap();
                        entry_tx.send(entry).unwrap();
                    }
                })
                .unwrap();
            let entry = entry_rx.await.unwrap();
            setup_rx.await.unwrap();
            entry.submit_terminal(cause);
            entry.wait_closed().await.unwrap();

            assert_eq!(*lock(&sources), [expected_source], "source for {cause:?}");
            assert_eq!(
                *lock(&deliveries),
                [expected_delivery],
                "delivery for {cause:?}"
            );
            runtime
                .shutdown_and_wait(Some(Instant::now().into_std()))
                .await;
        }
    }

    #[tokio::test]
    async fn raw_teardown_that_ignores_stop_is_aborted_at_shared_cleanup_cutoff() {
        let runtime =
            UpgradeRuntime::try_new(limits(1, 8).with_cleanup_grace(Duration::from_millis(30)))
                .unwrap();
        let raw_drops = Arc::new(AtomicUsize::new(0));
        let (entry_tx, entry_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let raw_drops = raw_drops.clone();
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new_for_test(
                            UpgradeTerminalControl::new_for_test(
                                move |_| async move {
                                    let _guard = DropCount(raw_drops);
                                    std::future::pending::<()>().await;
                                },
                                |_| async {},
                            ),
                            |_| async { Err(UpgradeTerminalCause::SetupFailed) },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                }
            })
            .unwrap();
        let entry = entry_rx.await.unwrap();

        tokio::time::timeout(Duration::from_secs(1), entry.wait_closed())
            .await
            .expect("raw teardown exceeded the coordinator cleanup cutoff")
            .unwrap();
        assert_eq!(raw_drops.load(Ordering::SeqCst), 1);
        assert_eq!(
            entry.terminal_cause(),
            Some(UpgradeTerminalCause::SetupFailed)
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn upgrade_terminal_races_release_resources_once() {
        let runtime =
            UpgradeRuntime::try_new(limits(1, 8).with_cleanup_grace(Duration::from_millis(30)))
                .unwrap();
        let drops = Arc::new(AtomicUsize::new(0));
        let terminal_calls = Arc::new(AtomicUsize::new(0));
        let lifecycle_reports = Arc::new(RecordingLifecycleObserver::default());
        let (entry_tx, entry_rx) = oneshot::channel();
        let (started_tx, started_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(admission_plan(0, None), ForwardingCancellation::new(), {
                let drops = drops.clone();
                let terminal_calls = terminal_calls.clone();
                let lifecycle_reports = lifecycle_reports.clone();
                move |handshake| async move {
                    let terminal = DropCount(drops.clone());
                    let forwarding_terminal = ForwardingTerminalOwner::new(NoopForwardingTerminal)
                        .with_lifecycle(crate::HttpTerminalLifecycle::new(
                            Arc::new(LifecycleClock),
                            lifecycle_reports,
                        ));
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new(
                            ForwardingAdmission::for_test(()),
                            ForwardingRetention::for_test(()),
                            ForwardingCancellation::new(),
                            forwarding_terminal,
                            UpgradeTerminalControl::new_for_test(
                                raw_teardown_with_guard(terminal),
                                move |_| async move {
                                    terminal_calls.fetch_add(1, Ordering::SeqCst);
                                    std::future::pending::<()>().await;
                                },
                            ),
                            move |_| async move {
                                let first = DropCount(drops.clone());
                                let second = DropCount(drops.clone());
                                Ok(UpgradeRelayPair::new(
                                    async move {
                                        let _drop = first;
                                        let _ = started_tx.send(());
                                        std::future::pending::<()>().await;
                                        UpgradeTerminalCause::PeerClosed
                                    },
                                    async move {
                                        let _drop = second;
                                        std::future::pending::<()>().await;
                                        UpgradeTerminalCause::RelayError
                                    },
                                ))
                            },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                }
            })
            .unwrap();
        let entry = entry_rx.await.unwrap();
        started_rx.await.unwrap();
        let first = entry.clone();
        let second = entry.clone();
        let third = entry.clone();
        tokio::join!(
            async move { first.submit_terminal(UpgradeTerminalCause::PeerClosed) },
            async move { second.submit_terminal(UpgradeTerminalCause::RelayError) },
            async move { third.submit_terminal(UpgradeTerminalCause::Cancelled) },
        );
        entry.wait_closed().await.unwrap();
        let winning_cause = entry.terminal_cause().unwrap();
        assert_eq!(terminal_calls.load(Ordering::SeqCst), 1);
        assert!(matches!(
            lock(&lifecycle_reports.0).as_slice(),
            [crate::TerminalLifecycleReport::Upgrade { cause, .. }] if *cause == winning_cause
        ));
        assert_eq!(drops.load(Ordering::SeqCst), 3);
        assert_eq!(runtime.counts().reserved_slots, 0);
        assert_eq!(runtime.counts().reserved_bytes, 0);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[tokio::test]
    async fn finite_shutdown_only_lowers_committed_deadlines() {
        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let (entry_tx, entry_rx) = oneshot::channel();
        runtime
            .try_spawn_handshake(
                admission_plan(0, None),
                ForwardingCancellation::new(),
                move |handshake| async move {
                    let entry = handshake.commit(parked_plan()).unwrap();
                    entry_tx.send(entry).unwrap();
                },
            )
            .unwrap();
        let entry = entry_rx.await.unwrap();
        let before = entry.timing();
        let drain = Instant::now() + Duration::from_secs(10);
        runtime.begin_shutdown(Some(drain.into_std()));
        let after = entry.timing();
        assert!(after.application_stop <= before.application_stop);
        assert_eq!(after.application_stop, drain);
        assert_eq!(after.cleanup_cutoff, drain);
        assert_eq!(after.stop_cause, UpgradeTerminalCause::Shutdown);

        runtime.begin_shutdown(Some((drain + Duration::from_secs(10)).into_std()));
        assert_eq!(entry.timing().application_stop, drain);
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;

        let runtime = UpgradeRuntime::try_new(limits(1, 8)).unwrap();
        let now = Instant::now();
        let old_idle = now + Duration::from_millis(20);
        let activity = Arc::new(UpgradeActivity::with_idle_deadline(
            old_idle,
            Duration::from_secs(1),
        ));
        let shared = timer_shared(
            now + Duration::from_secs(5),
            old_idle,
            now + Duration::from_secs(6),
            Duration::from_millis(100),
            activity,
        );
        let hook_shared = Arc::clone(&shared);
        let mut first_snapshot = true;
        run_entry_coordinator_with_timer_hook(
            runtime.inner.clone(),
            Arc::clone(&shared),
            stream_snapshot(None),
            parked_plan(),
            || {},
            || {},
            || {},
            move |_| {
                if first_snapshot {
                    first_snapshot = false;
                    hook_shared.lower_for_shutdown(Instant::now());
                    std::thread::sleep(Duration::from_millis(30));
                }
            },
        )
        .await;
        assert_eq!(
            *lock(&shared.winning_cause),
            Some(UpgradeTerminalCause::Shutdown)
        );
        runtime
            .shutdown_and_wait(Some(Instant::now().into_std()))
            .await;
    }

    #[test]
    fn half_close_activity_cannot_advance_past_the_refreshed_idle_stop() {
        let now = Instant::now();
        let activity = Arc::new(UpgradeActivity::with_idle_deadline(
            now + Duration::from_secs(30),
            Duration::from_secs(2),
        ));
        let shared = timer_shared(
            now + Duration::from_secs(10),
            now + Duration::from_secs(30),
            now + Duration::from_millis(500),
            Duration::from_secs(20),
            Arc::clone(&activity),
        );
        lock(&shared.timing).cleanup_limit = now + Duration::from_secs(12);
        shared.graceful_drain.store(true, Ordering::SeqCst);

        activity.record();
        let refreshed_idle_stop = activity.idle_state().idle_stop;
        shared.apply_activity_deadline();

        let timing = *lock(&shared.timing);
        assert_eq!(timing.idle_stop, refreshed_idle_stop);
        assert_eq!(timing.cleanup_cutoff, refreshed_idle_stop);
    }

    #[test]
    fn half_close_activity_cannot_advance_past_the_application_stop() {
        let now = Instant::now();
        let application_stop = now + Duration::from_secs(3);
        let activity = Arc::new(UpgradeActivity::with_idle_deadline(
            now + Duration::from_secs(30),
            Duration::from_secs(20),
        ));
        let shared = timer_shared(
            application_stop,
            now + Duration::from_secs(30),
            now + Duration::from_millis(500),
            Duration::from_secs(20),
            Arc::clone(&activity),
        );
        lock(&shared.timing).cleanup_limit = now + Duration::from_secs(10);
        shared.graceful_drain.store(true, Ordering::SeqCst);

        activity.record();
        shared.apply_activity_deadline();

        assert_eq!(lock(&shared.timing).cleanup_cutoff, application_stop);
    }

    #[test]
    fn half_close_activity_cannot_advance_past_the_cleanup_limit() {
        let now = Instant::now();
        let cleanup_limit = now + Duration::from_secs(4);
        let activity = Arc::new(UpgradeActivity::with_idle_deadline(
            now + Duration::from_secs(30),
            Duration::from_secs(20),
        ));
        let shared = timer_shared(
            now + Duration::from_secs(15),
            now + Duration::from_secs(30),
            now + Duration::from_millis(500),
            Duration::from_secs(20),
            Arc::clone(&activity),
        );
        lock(&shared.timing).cleanup_limit = cleanup_limit;
        shared.graceful_drain.store(true, Ordering::SeqCst);

        activity.record();
        shared.apply_activity_deadline();

        assert_eq!(lock(&shared.timing).cleanup_cutoff, cleanup_limit);
    }

    #[test]
    fn shutdown_lowering_survives_activity_and_terminal_close() {
        let now = Instant::now();
        let shutdown_deadline = now + Duration::from_secs(3);
        let activity = Arc::new(UpgradeActivity::with_idle_deadline(
            now + Duration::from_secs(20),
            Duration::from_secs(20),
        ));
        let shared = timer_shared(
            now + Duration::from_secs(15),
            now + Duration::from_secs(20),
            now + Duration::from_secs(16),
            Duration::from_secs(30),
            Arc::clone(&activity),
        );
        shared.graceful_drain.store(true, Ordering::SeqCst);

        shared.lower_for_shutdown(shutdown_deadline);
        activity.record();
        shared.apply_activity_deadline();
        let lowered = *lock(&shared.timing);
        assert_eq!(lowered.application_stop, shutdown_deadline);
        assert_eq!(lowered.cleanup_cutoff, shutdown_deadline);
        assert_eq!(lowered.cleanup_limit, shutdown_deadline);
        assert_eq!(lowered.stop_cause, UpgradeTerminalCause::Shutdown);

        shared.begin_closing(
            UpgradeTerminalCause::Cancelled,
            Instant::now(),
            shared.cleanup_grace,
        );
        let closing = *lock(&shared.timing);
        assert_eq!(closing.cleanup_cutoff, shutdown_deadline);
        assert_eq!(closing.cleanup_limit, shutdown_deadline);
        assert_eq!(
            *lock(&shared.winning_cause),
            Some(UpgradeTerminalCause::Cancelled)
        );
    }
}
