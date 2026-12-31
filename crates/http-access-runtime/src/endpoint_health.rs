//! Bounded health state per endpoint, physical path and upstream protocol.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use http_access_types::{
    DirectEndpointId, HttpProtocol, MAX_DIRECT_CONNECT_ENDPOINTS, NamedDirectConnectEndpoint,
    TransportMemberId, TransportPoolId,
};

use crate::Clock;

mod admission;
mod observation;
mod registry;

use observation::ProbeHistory;
pub use observation::{
    ActiveHealthObservation, ActiveProbeAttemptObservation, ActiveProbeAttemptOutcome,
    ActiveProbeIgnoredOutcome, EndpointHealthAdmission, EndpointHealthBlockedReason,
    EndpointHealthObservation, EndpointHealthSummary, HealthEvidenceObservation,
    PassiveHealthObservation,
};
pub use registry::EndpointHealthVerifier;
use registry::RegistryGraph;

const MAX_HEALTH_RECORDS: usize = MAX_DIRECT_CONNECT_ENDPOINTS * 2;
/// Maximum exact upstream response statuses that one passive policy may classify as failures.
pub const MAX_PASSIVE_FAILURE_STATUSES: usize = 16;

/// Initial request eligibility while an actively monitored record is warming.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitialEligibility {
    /// Requests may use the endpoint before the first successful probe threshold.
    Optimistic,
    /// Requests must wait until active probes establish health.
    RequireHealthyProbe,
}

/// Optional request-outcome monitoring for one endpoint/protocol record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PassiveEndpointHealthPolicy {
    failure_threshold: u8,
    success_threshold: u8,
    failure_statuses: Box<[u16]>,
}

impl PassiveEndpointHealthPolicy {
    /// Creates one checked passive policy.
    ///
    /// An empty status set counts only endpoint-owned failures that occur
    /// before a valid response head. Configured statuses additionally count
    /// those exact valid upstream responses as passive failures.
    ///
    /// # Errors
    ///
    /// Returns [`HealthError::InvalidPolicy`] for thresholds outside 1..=10,
    /// more than [`MAX_PASSIVE_FAILURE_STATUSES`] statuses, duplicate statuses,
    /// or statuses outside 400..=599.
    pub fn new(
        failure_threshold: u8,
        success_threshold: u8,
        mut failure_statuses: Vec<u16>,
    ) -> Result<Self, HealthError> {
        if !(1..=10).contains(&failure_threshold)
            || !(1..=10).contains(&success_threshold)
            || failure_statuses.len() > MAX_PASSIVE_FAILURE_STATUSES
            || failure_statuses
                .iter()
                .any(|status| !(400..=599).contains(status))
        {
            return Err(HealthError::InvalidPolicy);
        }
        failure_statuses.sort_unstable();
        if failure_statuses.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(HealthError::InvalidPolicy);
        }
        Ok(Self {
            failure_threshold,
            success_threshold,
            failure_statuses: failure_statuses.into_boxed_slice(),
        })
    }

    /// Returns the consecutive failure threshold.
    #[must_use]
    pub const fn failure_threshold(&self) -> u8 {
        self.failure_threshold
    }

    /// Returns the consecutive success threshold.
    #[must_use]
    pub const fn success_threshold(&self) -> u8 {
        self.success_threshold
    }

    /// Returns the bounded exact upstream failure-status set.
    #[must_use]
    pub fn failure_statuses(&self) -> &[u16] {
        &self.failure_statuses
    }

    fn is_failure_status(&self, status: PassiveResponseStatus) -> bool {
        self.failure_statuses.contains(&status.get())
    }
}

/// Checked status from one syntactically valid upstream response head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PassiveResponseStatus(u16);

impl PassiveResponseStatus {
    /// Creates a status in the transport-neutral HTTP range 100..=999.
    ///
    /// # Errors
    ///
    /// Returns [`HealthError::InvalidResponseStatus`] outside that range.
    pub const fn new(status: u16) -> Result<Self, HealthError> {
        if status >= 100 && status <= 999 {
            Ok(Self(status))
        } else {
            Err(HealthError::InvalidResponseStatus)
        }
    }

    /// Returns the exact upstream status code.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Checked thresholds and cooldowns for one endpoint/protocol health record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointHealthPolicy {
    /// Whether the protocol has a dedicated active monitor.
    pub active_monitoring: bool,
    /// Initial request eligibility for an actively monitored record.
    pub initial_eligibility: InitialEligibility,
    /// Optional request-outcome monitoring. `None` makes probes the only
    /// health authority for this record.
    pub passive: Option<PassiveEndpointHealthPolicy>,
    /// Consecutive active failures required to eject.
    pub active_failure_threshold: u8,
    /// Consecutive ordinary active successes required to leave warming.
    pub active_success_threshold: u8,
    /// Consecutive cause-specific half-open successes required to recover.
    pub half_open_success_threshold: u8,
    /// Initial cause-specific cooldown in monotonic milliseconds.
    pub base_ejection_millis: u64,
    /// Maximum cause-specific cooldown in monotonic milliseconds.
    pub max_ejection_millis: u64,
}

impl EndpointHealthPolicy {
    /// Validates the frozen health bounds.
    ///
    /// # Errors
    ///
    /// Returns [`HealthError::InvalidPolicy`] when a threshold or cooldown is
    /// outside the product-neutral contract.
    pub fn validate(self) -> Result<Self, HealthError> {
        let thresholds = [
            self.active_failure_threshold,
            self.active_success_threshold,
            self.half_open_success_threshold,
        ];
        if thresholds.iter().any(|value| !(1..=10).contains(value))
            || (!self.active_monitoring && self.passive.is_none())
            || (self.initial_eligibility == InitialEligibility::RequireHealthyProbe
                && !self.active_monitoring)
            || !(1_000..=3_600_000).contains(&self.base_ejection_millis)
            || !(1_000..=3_600_000).contains(&self.max_ejection_millis)
            || self.max_ejection_millis < self.base_ejection_millis
        {
            return Err(HealthError::InvalidPolicy);
        }
        Ok(self)
    }
}

/// Sanitized health-state operation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum HealthError {
    /// An operation did not match the generation, endpoint graph or registration phase.
    #[error("endpoint health binding mismatch")]
    Binding,
    /// A policy violated a checked bound.
    #[error("invalid endpoint health policy")]
    InvalidPolicy,
    /// A reported response status was outside the checked HTTP range.
    #[error("invalid passive response status")]
    InvalidResponseStatus,
    /// The endpoint/protocol record already exists.
    #[error("duplicate endpoint health record")]
    DuplicateRecord,
    /// The generation record bound is already full.
    #[error("endpoint health record limit exceeded")]
    RecordLimit,
    /// A result did not belong to the current record or permit.
    #[error("stale endpoint health result")]
    StaleResult,
    /// The carry operation would overwrite live state or transfer incompatible history.
    #[error("incompatible endpoint health carry")]
    IncompatibleCarry,
}

/// Safe composite state for one endpoint/protocol record.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum EndpointHealthState {
    /// Active monitoring has not established initial health.
    Warming,
    /// Both configured health causes currently permit traffic.
    Healthy,
    /// A passive failure streak remains below its ejection threshold.
    Suspect,
    /// At least one cause is cooling down and rejects traffic.
    Ejected,
    /// At least one cause is admitting a bounded recovery trial.
    HalfOpen,
}

/// Independently tracked source of an endpoint health phase transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointHealthCause {
    /// Outcomes observed on selected forwarding attempts.
    Passive,
    /// Outcomes observed by the dedicated health monitor.
    Active,
}

/// Safe cause-specific phase exposed to product-owned observability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointHealthPhase {
    /// The cause currently permits ordinary traffic.
    Healthy,
    /// A failure streak remains below the ejection threshold.
    Suspect,
    /// The cause is cooling down and rejects traffic.
    Ejected,
    /// The cause is admitting a bounded recovery trial.
    HalfOpen,
}

/// Sanitized state change emitted after Runtime releases its registry lock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EndpointHealthEvent {
    /// A passive or active cause changed phase.
    PhaseChanged {
        /// Stable configured endpoint identity; never a host or URL.
        endpoint_id: DirectEndpointId,
        /// Stable transport pool, present for a path-bearing endpoint.
        transport_pool_id: Option<TransportPoolId>,
        /// Stable member within the transport pool.
        transport_member_id: Option<TransportMemberId>,
        /// Independently monitored origin protocol.
        protocol: HttpProtocol,
        /// Source of the state change.
        cause: EndpointHealthCause,
        /// Cause phase before the change.
        previous: EndpointHealthPhase,
        /// Cause phase after the change.
        current: EndpointHealthPhase,
    },
    /// The configured active-success threshold completed initial warming.
    WarmingCompleted {
        /// Stable configured endpoint identity; never a host or URL.
        endpoint_id: DirectEndpointId,
        /// Stable transport pool, present for a path-bearing endpoint.
        transport_pool_id: Option<TransportPoolId>,
        /// Stable member within the transport pool.
        transport_member_id: Option<TransportMemberId>,
        /// Independently monitored origin protocol.
        protocol: HttpProtocol,
    },
}

/// Product-owned, synchronous sink for sanitized endpoint health changes.
///
/// Runtime invokes the sink only after releasing its registry mutex. The
/// synchronous contract has no internal queue and therefore cannot accumulate
/// an unbounded event backlog.
pub trait EndpointHealthObserver: Send + Sync {
    /// Observes one sanitized health transition.
    fn observe(&self, event: EndpointHealthEvent);
}

/// Explicit no-op observer for products that intentionally discard events.
#[derive(Debug, Default)]
pub struct NoopEndpointHealthObserver;

impl EndpointHealthObserver for NoopEndpointHealthObserver {
    fn observe(&self, _event: EndpointHealthEvent) {}
}

/// A typed passive outcome reported by the exact selected attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PassiveAttemptOutcome {
    /// A syntactically valid upstream response head. Its exact status is
    /// classified by the configured passive policy.
    ValidResponseHead(PassiveResponseStatus),
    /// Endpoint-owned work failed before a valid response head.
    EndpointFailure(PassiveEndpointFailure),
    /// A local/client lifecycle outcome must not affect endpoint health.
    Ignored(PassiveIgnoredOutcome),
}

/// Endpoint-owned failures that count against passive health.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PassiveEndpointFailure {
    /// DNS failed or exhausted the bounded address set.
    Resolution,
    /// Connection establishment failed.
    Connect,
    /// Live destination validation rejected the resolved peer.
    DestinationValidation,
    /// TLS authentication or negotiation failed.
    Tls,
    /// HTTP handshake/framing failed before a valid response head.
    HttpHandshake,
    /// The peer closed or reset before a valid response head.
    PeerClosed,
    /// The proxy-owned response-head deadline elapsed while the client remained active.
    ResponseHeadTimeout,
}

/// Outcomes intentionally excluded from passive health.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PassiveIgnoredOutcome {
    /// Policy, identity, provider, header, or plan work failed locally.
    LocalAdmission,
    /// Credential preparation or redemption failed locally.
    Credential,
    /// Request-body processing failed.
    RequestBody,
    /// The downstream client canceled or applied backpressure.
    Client,
    /// The proxy or owning generation is shutting down.
    Shutdown,
    /// A local resource capacity rejected the request.
    Capacity,
    /// A failure occurred after a valid response head.
    AfterResponseHead,
}

/// Typed outcome of one dedicated active probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveProbeOutcome {
    /// The response status was in the configured exact success set.
    Success,
    /// Transport, protocol, deadline, or status validation failed.
    Failure,
}

/// One safe, bounded endpoint/protocol snapshot row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointHealthSnapshot {
    endpoint_id: DirectEndpointId,
    transport_pool_id: Option<TransportPoolId>,
    transport_member_id: Option<TransportMemberId>,
    protocol: HttpProtocol,
    state: EndpointHealthState,
    passive_failures: u8,
    active_failures: u8,
    passive_trial_occupied: bool,
    active_probe_occupied: bool,
}

impl EndpointHealthSnapshot {
    /// Returns the path's transport pool, absent for a fixed destination.
    #[must_use]
    pub const fn transport_pool_id(&self) -> Option<&TransportPoolId> {
        self.transport_pool_id.as_ref()
    }

    /// Returns the path's member within its transport pool.
    #[must_use]
    pub const fn transport_member_id(&self) -> Option<&TransportMemberId> {
        self.transport_member_id.as_ref()
    }

    /// Returns the stable endpoint ID.
    #[must_use]
    pub const fn endpoint_id(&self) -> &DirectEndpointId {
        &self.endpoint_id
    }

    /// Returns the independently monitored origin protocol.
    #[must_use]
    pub const fn protocol(&self) -> HttpProtocol {
        self.protocol
    }

    /// Returns the composite safe state.
    #[must_use]
    pub const fn state(&self) -> EndpointHealthState {
        self.state
    }

    /// Returns the bounded passive failure streak.
    #[must_use]
    pub const fn passive_failures(&self) -> u8 {
        self.passive_failures
    }

    /// Returns the bounded active failure streak.
    #[must_use]
    pub const fn active_failures(&self) -> u8 {
        self.active_failures
    }

    /// Reports whether a passive half-open request owns the trial.
    #[must_use]
    pub const fn passive_trial_occupied(&self) -> bool {
        self.passive_trial_occupied
    }

    /// Reports whether a dedicated active probe is in flight.
    #[must_use]
    pub const fn active_probe_occupied(&self) -> bool {
        self.active_probe_occupied
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct HealthKey {
    endpoint_id: DirectEndpointId,
    protocol: HttpProtocol,
    path: Option<(TransportPoolId, TransportMemberId)>,
}

impl HealthKey {
    fn for_endpoint(endpoint: &NamedDirectConnectEndpoint, protocol: HttpProtocol) -> Self {
        Self {
            endpoint_id: endpoint.id().clone(),
            protocol,
            path: endpoint
                .transport_pool_id()
                .cloned()
                .zip(endpoint.transport_member_id().cloned()),
        }
    }

    fn pool(&self) -> Option<TransportPoolId> {
        self.path.as_ref().map(|(pool, _)| pool.clone())
    }

    fn member(&self) -> Option<TransportMemberId> {
        self.path.as_ref().map(|(_, member)| member.clone())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CausePhase {
    Healthy,
    Suspect,
    Ejected { until: u64 },
    HalfOpen,
}

impl CausePhase {
    const fn public(self) -> EndpointHealthPhase {
        match self {
            Self::Healthy => EndpointHealthPhase::Healthy,
            Self::Suspect => EndpointHealthPhase::Suspect,
            Self::Ejected { .. } => EndpointHealthPhase::Ejected,
            Self::HalfOpen => EndpointHealthPhase::HalfOpen,
        }
    }
}

fn phase_event(
    key: &HealthKey,
    cause: EndpointHealthCause,
    previous: CausePhase,
    current: CausePhase,
) -> EndpointHealthEvent {
    EndpointHealthEvent::PhaseChanged {
        endpoint_id: key.endpoint_id.clone(),
        transport_pool_id: key.pool(),
        transport_member_id: key.member(),
        protocol: key.protocol,
        cause,
        previous: previous.public(),
        current: current.public(),
    }
}

#[derive(Clone, Copy, Debug)]
struct CauseState {
    phase: CausePhase,
    failures: u8,
    successes: u8,
    cooldown: u64,
    occupied: bool,
}

impl CauseState {
    const fn healthy(base_cooldown: u64) -> Self {
        Self {
            phase: CausePhase::Healthy,
            failures: 0,
            successes: 0,
            cooldown: base_cooldown,
            occupied: false,
        }
    }

    fn enter_ejected(&mut self, now: u64, policy: &EndpointHealthPolicy) {
        self.phase = CausePhase::Ejected {
            until: now.saturating_add(self.cooldown),
        };
        self.failures = 0;
        self.successes = 0;
        self.occupied = false;
        self.cooldown = self
            .cooldown
            .saturating_mul(2)
            .min(policy.max_ejection_millis);
    }

    fn recover(&mut self, policy: &EndpointHealthPolicy) {
        *self = Self::healthy(policy.base_ejection_millis);
    }

    fn advance_cooldown(&mut self, now: u64) -> bool {
        if matches!(self.phase, CausePhase::Ejected { until } if now >= until) {
            self.phase = CausePhase::HalfOpen;
            self.successes = 0;
            self.occupied = false;
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Debug)]
struct HealthRecord {
    // Immutable metadata is shared so observations only copy handles while
    // holding the routing mutex; owned policy arrays are copied after release.
    policy: Arc<EndpointHealthPolicy>,
    // Numbers index the shared physical holds in this generation only.
    exclusion: Option<usize>,
    endpoint: Arc<NamedDirectConnectEndpoint>,
    warming: bool,
    warming_successes: u8,
    passive: CauseState,
    // A passive ejection retires outstanding requests without invalidating active probes.
    // Permits retain the old allocation, so its identity cannot be reused while they live.
    passive_cycle: Arc<()>,
    active: CauseState,
    revision: u64,
    probe_history: ProbeHistory,
}

impl HealthRecord {
    fn new(
        policy: EndpointHealthPolicy,
        endpoint: Arc<NamedDirectConnectEndpoint>,
        exclusion: Option<usize>,
    ) -> Self {
        let active_monitoring = policy.active_monitoring;
        let base_ejection_millis = policy.base_ejection_millis;
        Self {
            exclusion,
            endpoint,
            warming: active_monitoring,
            warming_successes: 0,
            passive: CauseState::healthy(base_ejection_millis),
            passive_cycle: Arc::new(()),
            active: CauseState::healthy(base_ejection_millis),
            policy: Arc::new(policy),
            revision: 1,
            probe_history: ProbeHistory::default(),
        }
    }

    fn advance(&mut self, key: &HealthKey, now: u64, events: &mut Vec<EndpointHealthEvent>) {
        if self.policy.passive.is_some() && self.passive.advance_cooldown(now) {
            events.push(phase_event(
                key,
                EndpointHealthCause::Passive,
                CausePhase::Ejected { until: now },
                CausePhase::HalfOpen,
            ));
        }
        if self.active.advance_cooldown(now) {
            events.push(phase_event(
                key,
                EndpointHealthCause::Active,
                CausePhase::Ejected { until: now },
                CausePhase::HalfOpen,
            ));
        }
    }

    fn composite(&self) -> EndpointHealthState {
        let passive_ejected = self.policy.passive.is_some()
            && matches!(self.passive.phase, CausePhase::Ejected { .. });
        let passive_half_open =
            self.policy.passive.is_some() && self.passive.phase == CausePhase::HalfOpen;
        let passive_suspect =
            self.policy.passive.is_some() && self.passive.phase == CausePhase::Suspect;
        if passive_ejected || matches!(self.active.phase, CausePhase::Ejected { .. }) {
            EndpointHealthState::Ejected
        } else if passive_half_open || self.active.phase == CausePhase::HalfOpen {
            EndpointHealthState::HalfOpen
        } else if self.warming {
            EndpointHealthState::Warming
        } else if passive_suspect || self.active.phase == CausePhase::Suspect {
            EndpointHealthState::Suspect
        } else {
            EndpointHealthState::Healthy
        }
    }
}

#[derive(Default)]
struct HealthRegistryState {
    graph: RegistryGraph,
    next_request: u64,
    records: BTreeMap<Arc<HealthKey>, HealthRecord>,
}

/// Generation-owned endpoint/protocol health registry.
pub struct EndpointHealthRegistry {
    verifier: EndpointHealthVerifier,
    clock: Arc<dyn Clock>,
    state: Arc<Mutex<HealthRegistryState>>,
    observer: Arc<dyn EndpointHealthObserver>,
}

impl EndpointHealthRegistry {
    /// Returns sorted secret-free health rows, advancing expired cooldowns and
    /// delivering the resulting events. Unsealed or inconsistent registries
    /// return no rows and leave all phases unchanged. For nonblocking status
    /// without state changes, use [`Self::try_observe`].
    #[must_use]
    pub fn snapshot(&self) -> Vec<EndpointHealthSnapshot> {
        let now = self.clock.monotonic_millis();
        let mut state = self.lock();
        if !state.ready() {
            return Vec::new();
        }
        let mut events = Vec::new();
        let rows = state
            .records
            .iter_mut()
            .map(|(key, record)| {
                record.advance(key, now, &mut events);
                EndpointHealthSnapshot {
                    endpoint_id: key.endpoint_id.clone(),
                    transport_pool_id: key.pool(),
                    transport_member_id: key.member(),
                    protocol: key.protocol,
                    state: record.composite(),
                    passive_failures: record.passive.failures,
                    active_failures: record.active.failures,
                    passive_trial_occupied: record.passive.occupied,
                    active_probe_occupied: record.active.occupied,
                }
            })
            .collect();
        drop(state);
        self.emit(events);
        rows
    }

    /// Tries to observe sorted, bounded health rows without changing health.
    ///
    /// Never waits to acquire the registry mutex. Returns `None` if it is busy
    /// or poisoned, or the record count exceeds `max_records`. Capped row
    /// storage is allocated before acquisition. Holding the mutex briefly
    /// excludes updates while copying shared metadata handles and bounded
    /// health state; IDs, policy arrays and public rows are built after release.
    /// Expired cooldowns are
    /// projected as half-open without advancing stored phases, emitting events,
    /// acquiring trials, or scheduling probes. Intentionally unmonitored
    /// fixed endpoints are omitted. An incomplete snapshot returns `None`.
    /// An observation does not reserve a subsequent request.
    #[must_use]
    pub fn try_observe(&self, max_records: usize) -> Option<Vec<EndpointHealthObservation>> {
        let mut records = Vec::with_capacity(max_records.min(MAX_HEALTH_RECORDS));
        let now;
        {
            let state = self.state.try_lock().ok()?;
            now = self.clock.monotonic_millis();
            if state.records.len() > max_records || !state.ready() {
                return None;
            }
            for (key, record) in &state.records {
                // HealthRecord owns only scalar state, fixed-size probe history
                // and shared handles. Neither clone allocates while locked.
                let excluded = if let Some(index) = record.exclusion {
                    state.graph.excluded.get(index).copied()?
                } else {
                    false
                };
                records.push((Arc::clone(key), record.clone(), excluded));
            }
        }
        Some(
            records
                .into_iter()
                .map(|(key, record, excluded)| {
                    EndpointHealthObservation::project(&key, record, now, excluded)
                })
                .collect(),
        )
    }

    fn emit(&self, events: Vec<EndpointHealthEvent>) {
        for event in events {
            self.observer.observe(event);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HealthRegistryState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl std::fmt::Debug for EndpointHealthRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EndpointHealthRegistry")
            .field("record_count", &self.lock().records.len())
            .finish_non_exhaustive()
    }
}

/// Request-owned passive health reporting permit.
pub struct RequestHealthPermit {
    verifier: EndpointHealthVerifier,
    endpoint: Arc<NamedDirectConnectEndpoint>,
    request_identity: u64,
    state: Option<Arc<Mutex<HealthRegistryState>>>,
    observer: Option<Arc<dyn EndpointHealthObserver>>,
    key: Arc<HealthKey>,
    revision: u64,
    passive_cycle: Option<Arc<()>>,
    half_open_trial: bool,
    clock: Option<Arc<dyn Clock>>,
    completed: bool,
}

impl RequestHealthPermit {
    fn new(
        registry: &EndpointHealthRegistry,
        key: Arc<HealthKey>,
        endpoint: Arc<NamedDirectConnectEndpoint>,
        passive: Option<&HealthRecord>,
        half_open_trial: bool,
        request_identity: u64,
    ) -> Self {
        Self {
            verifier: registry.verifier(),
            endpoint,
            request_identity,
            state: passive.map(|_| Arc::clone(&registry.state)),
            observer: passive.map(|_| Arc::clone(&registry.observer)),
            key,
            revision: passive.map_or(0, |record| record.revision),
            passive_cycle: passive.map(|record| Arc::clone(&record.passive_cycle)),
            half_open_trial,
            clock: passive.map(|_| Arc::clone(&registry.clock)),
            completed: false,
        }
    }

    /// Returns the exact concrete destination reserved by this snapshot.
    #[must_use]
    pub fn endpoint(&self) -> &NamedDirectConnectEndpoint {
        &self.endpoint
    }

    pub(crate) const fn request_identity(&self) -> u64 {
        self.request_identity
    }

    /// Tests the checked address, authority, transport, path and protocol.
    #[must_use]
    pub fn matches_endpoint(
        &self,
        endpoint: &NamedDirectConnectEndpoint,
        protocol: HttpProtocol,
    ) -> bool {
        self.key.protocol == protocol && self.endpoint() == endpoint
    }

    /// Reports the exact typed passive result and consumes the permit.
    /// Results from before a passive ejection are accepted without changing health.
    ///
    /// # Errors
    ///
    /// Returns [`HealthError::StaleResult`] when record lineage changed.
    pub fn complete(mut self, outcome: PassiveAttemptOutcome) -> Result<(), HealthError> {
        self.apply(outcome)?;
        self.completed = true;
        Ok(())
    }

    fn apply(&mut self, outcome: PassiveAttemptOutcome) -> Result<(), HealthError> {
        let (Some(state), Some(clock), Some(cycle)) =
            (&self.state, &self.clock, &self.passive_cycle)
        else {
            return Ok(());
        };
        let now = clock.monotonic_millis();
        let mut state = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let record = state
            .records
            .get_mut(&self.key)
            .ok_or(HealthError::StaleResult)?;
        if record.revision != self.revision {
            return Err(HealthError::StaleResult);
        }
        if !Arc::ptr_eq(cycle, &record.passive_cycle) {
            return Ok(());
        }
        let Some(passive_policy) = &record.policy.passive else {
            return Ok(());
        };
        if self.half_open_trial {
            record.passive.occupied = false;
        }
        let previous = record.passive.phase;
        match outcome {
            PassiveAttemptOutcome::Ignored(_) => {}
            PassiveAttemptOutcome::ValidResponseHead(status)
                if !passive_policy.is_failure_status(status) =>
            {
                record.passive.failures = 0;
                record.passive.successes = record.passive.successes.saturating_add(1);
                if record.passive.phase == CausePhase::HalfOpen {
                    if record.passive.successes >= record.policy.half_open_success_threshold {
                        record.passive.recover(&record.policy);
                    }
                } else if record.passive.phase == CausePhase::Suspect
                    && record.passive.successes >= passive_policy.success_threshold()
                {
                    record.passive.recover(&record.policy);
                }
            }
            PassiveAttemptOutcome::ValidResponseHead(_)
            | PassiveAttemptOutcome::EndpointFailure(_) => {
                record.passive.successes = 0;
                record.passive.failures = record.passive.failures.saturating_add(1);
                if record.passive.phase == CausePhase::HalfOpen
                    || record.passive.failures >= passive_policy.failure_threshold()
                {
                    record.passive.enter_ejected(now, &record.policy);
                    record.passive_cycle = Arc::new(());
                } else {
                    record.passive.phase = CausePhase::Suspect;
                }
            }
        }
        let current = record.passive.phase;
        let event = (previous.public() != current.public())
            .then(|| phase_event(&self.key, EndpointHealthCause::Passive, previous, current));
        drop(state);
        if let (Some(observer), Some(event)) = (&self.observer, event) {
            observer.observe(event);
        }
        Ok(())
    }
}

impl Drop for RequestHealthPermit {
    fn drop(&mut self) {
        if self.completed || !self.half_open_trial {
            return;
        }
        if let (Some(state), Some(cycle)) = (&self.state, &self.passive_cycle) {
            let mut state = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(record) = state.records.get_mut(&self.key)
                && record.revision == self.revision
                && Arc::ptr_eq(cycle, &record.passive_cycle)
            {
                record.passive.occupied = false;
            }
        }
    }
}

impl std::fmt::Debug for RequestHealthPermit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RequestHealthPermit")
            .field("monitored", &self.state.is_some())
            .field("half_open_trial", &self.half_open_trial)
            .finish_non_exhaustive()
    }
}

/// Single-flight dedicated active-probe permit.
pub struct ActiveProbePermit {
    verifier: EndpointHealthVerifier,
    endpoint: Arc<NamedDirectConnectEndpoint>,
    claimed: AtomicBool,
    state: Option<Arc<Mutex<HealthRegistryState>>>,
    observer: Arc<dyn EndpointHealthObserver>,
    key: Arc<HealthKey>,
    revision: u64,
    clock: Arc<dyn Clock>,
    completed: bool,
}

impl ActiveProbePermit {
    /// Only one network operation may present this active permit.
    pub(crate) fn claim_execution(&self) -> bool {
        !self.claimed.swap(true, Ordering::AcqRel)
    }

    /// Reports the exact active-probe outcome and consumes the permit.
    ///
    /// # Errors
    ///
    /// Returns [`HealthError::StaleResult`] when record lineage changed.
    pub fn complete(mut self, outcome: ActiveProbeOutcome) -> Result<(), HealthError> {
        let state = self.state.as_ref().ok_or(HealthError::StaleResult)?;
        let now = self.clock.monotonic_millis();
        let unix_millis = self.clock.unix_millis();
        let mut state = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let record = state
            .records
            .get_mut(&self.key)
            .ok_or(HealthError::StaleResult)?;
        if record.revision != self.revision {
            return Err(HealthError::StaleResult);
        }
        record.active.occupied = false;
        record.probe_history.complete(outcome, now, unix_millis);
        let previous = record.active.phase;
        let was_warming = record.warming;
        match outcome {
            ActiveProbeOutcome::Success => {
                record.active.failures = 0;
                if record.warming {
                    record.warming_successes = record.warming_successes.saturating_add(1);
                    if record.warming_successes >= record.policy.active_success_threshold {
                        record.warming = false;
                        record.warming_successes = 0;
                    }
                }
                if record.active.phase == CausePhase::HalfOpen {
                    record.active.successes = record.active.successes.saturating_add(1);
                    if record.active.successes >= record.policy.half_open_success_threshold {
                        record.active.recover(&record.policy);
                    }
                } else {
                    record.active.successes = record.active.successes.saturating_add(1);
                    if record.active.phase == CausePhase::Suspect
                        && record.active.successes >= record.policy.active_success_threshold
                    {
                        record.active.recover(&record.policy);
                    }
                }
            }
            ActiveProbeOutcome::Failure => {
                record.warming_successes = 0;
                record.active.successes = 0;
                if record.active.phase == CausePhase::HalfOpen {
                    record.active.enter_ejected(now, &record.policy);
                } else {
                    record.active.failures = record.active.failures.saturating_add(1);
                    if record.active.failures >= record.policy.active_failure_threshold {
                        record.active.enter_ejected(now, &record.policy);
                    } else {
                        record.active.phase = CausePhase::Suspect;
                    }
                }
            }
        }
        let current = record.active.phase;
        let phase_event = (previous.public() != current.public())
            .then(|| phase_event(&self.key, EndpointHealthCause::Active, previous, current));
        let warming_event =
            (was_warming && !record.warming).then(|| EndpointHealthEvent::WarmingCompleted {
                endpoint_id: self.key.endpoint_id.clone(),
                transport_pool_id: self.key.pool(),
                transport_member_id: self.key.member(),
                protocol: self.key.protocol,
            });
        self.completed = true;
        drop(state);
        if let Some(event) = phase_event {
            self.observer.observe(event);
        }
        if let Some(event) = warming_event {
            self.observer.observe(event);
        }
        Ok(())
    }

    /// Completes an attempt that provides no evidence about backend health.
    ///
    /// Releases probe occupancy and records only the attempt result. The most
    /// recent health evidence and success remain unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`HealthError::StaleResult`] when record lineage changed.
    pub fn ignore(mut self, reason: ActiveProbeIgnoredOutcome) -> Result<(), HealthError> {
        let state = self.state.as_ref().ok_or(HealthError::StaleResult)?;
        let now = self.clock.monotonic_millis();
        let unix_millis = self.clock.unix_millis();
        let mut state = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let record = state
            .records
            .get_mut(&self.key)
            .ok_or(HealthError::StaleResult)?;
        if record.revision != self.revision {
            return Err(HealthError::StaleResult);
        }
        record.active.occupied = false;
        record.probe_history.ignore(reason, now, unix_millis);
        self.completed = true;
        Ok(())
    }
}

impl Drop for ActiveProbePermit {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        if let Some(state) = &self.state {
            let now = self.clock.monotonic_millis();
            let unix_millis = self.clock.unix_millis();
            let mut state = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(record) = state.records.get_mut(&self.key)
                && record.revision == self.revision
            {
                record.active.occupied = false;
                record
                    .probe_history
                    .ignore(ActiveProbeIgnoredOutcome::Abandoned, now, unix_millis);
            }
        }
    }
}

impl std::fmt::Debug for ActiveProbePermit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ActiveProbePermit")
            .field("completed", &self.completed)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    mod transport;
    use std::future;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::BoxFuture;
    use http_access_types::{
        CanonicalHost, DirectConnectEndpoint, DirectEndpointDefinition, DirectEndpointTransport,
        SnapshotIdentity,
    };

    struct FakeClock(AtomicU64, AtomicU64);

    impl FakeClock {
        fn new(now: u64) -> Self {
            Self(AtomicU64::new(now), AtomicU64::new(now))
        }

        fn advance(&self, millis: u64) {
            self.0.fetch_add(millis, Ordering::SeqCst);
            self.1.fetch_add(millis, Ordering::SeqCst);
        }
    }

    impl Clock for FakeClock {
        fn monotonic_millis(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }

        fn unix_millis(&self) -> u64 {
            self.1.load(Ordering::SeqCst)
        }

        fn sleep_until(&self, _deadline_millis: u64) -> BoxFuture<'static, ()> {
            Box::pin(future::ready(()))
        }
    }

    #[derive(Default)]
    struct RecordingObserver(Mutex<Vec<EndpointHealthEvent>>);

    impl EndpointHealthObserver for RecordingObserver {
        fn observe(&self, event: EndpointHealthEvent) {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(event);
        }
    }

    impl RecordingObserver {
        fn events(&self) -> Vec<EndpointHealthEvent> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    fn policy(active_monitoring: bool) -> EndpointHealthPolicy {
        EndpointHealthPolicy {
            active_monitoring,
            initial_eligibility: InitialEligibility::Optimistic,
            passive: Some(PassiveEndpointHealthPolicy::new(2, 1, Vec::new()).unwrap()),
            active_failure_threshold: 2,
            active_success_threshold: 2,
            half_open_success_threshold: 1,
            base_ejection_millis: 1_000,
            max_ejection_millis: 4_000,
        }
    }

    fn test_registry(
        clock: Arc<dyn Clock>,
        observer: Arc<dyn EndpointHealthObserver>,
    ) -> EndpointHealthRegistry {
        EndpointHealthRegistry::for_snapshot(clock, observer, SnapshotIdentity::new(), [0; 16])
    }

    fn fixed_definition(id: &DirectEndpointId) -> DirectEndpointDefinition {
        DirectEndpointDefinition::fixed(
            id.clone(),
            DirectConnectEndpoint::new(
                CanonicalHost::new("fixed.example").unwrap(),
                std::num::NonZeroU16::new(443).unwrap(),
            )
            .unwrap(),
            DirectEndpointTransport::Https,
            None,
        )
    }

    fn fixed_path(id: &DirectEndpointId) -> NamedDirectConnectEndpoint {
        fixed_definition(id).fixed_endpoint().unwrap().clone()
    }

    fn register_fixed(
        registry: &EndpointHealthRegistry,
        id: &DirectEndpointId,
        protocol: HttpProtocol,
        policy: Option<EndpointHealthPolicy>,
    ) -> Result<(), HealthError> {
        let definition = fixed_definition(id);
        registry.expect_endpoint(&definition, protocol)?;
        registry.register_endpoint(
            definition.fixed_endpoint().unwrap().clone(),
            protocol,
            policy,
        )
    }

    #[test]
    fn observation_projects_expired_passive_cooldown_without_mutating_or_reserving() {
        let clock = Arc::new(FakeClock::new(100));
        let observer = Arc::new(RecordingObserver::default());
        let registry = test_registry(clock.clone(), observer.clone());
        let endpoint = DirectEndpointId::new("passive").unwrap();
        register_fixed(
            &registry,
            &endpoint,
            HttpProtocol::Http1,
            Some(policy(false)),
        )
        .unwrap();
        registry.seal().unwrap();
        for _ in 0..2 {
            registry
                .reserve_endpoint(&endpoint, HttpProtocol::Http1)
                .unwrap()
                .complete(PassiveAttemptOutcome::EndpointFailure(
                    PassiveEndpointFailure::Connect,
                ))
                .unwrap();
        }
        let before = observer.events();
        clock.advance(999);
        let row = registry.try_observe(1).unwrap().remove(0);
        assert_eq!(
            row.admission,
            EndpointHealthAdmission::Blocked(EndpointHealthBlockedReason::PassiveCooldown)
        );
        assert_eq!(row.passive.unwrap().cooldown_remaining_millis, 1);
        clock.advance(1);
        let first = registry.try_observe(1).unwrap();
        assert_eq!(first[0].state, EndpointHealthState::HalfOpen);
        assert_eq!(first[0].admission, EndpointHealthAdmission::TrialAvailable);
        assert_eq!(first, registry.try_observe(1).unwrap());
        assert_eq!(observer.events(), before);
        assert!(matches!(
            registry
                .lock()
                .records
                .values()
                .next()
                .unwrap()
                .passive
                .phase,
            CausePhase::Ejected { .. }
        ));
        let trial = registry
            .reserve_endpoint(&endpoint, HttpProtocol::Http1)
            .unwrap();
        assert_eq!(
            registry.try_observe(1).unwrap()[0].admission,
            EndpointHealthAdmission::TrialOccupied
        );
        assert!(
            registry
                .reserve_endpoint(&endpoint, HttpProtocol::Http1)
                .is_err()
        );
        drop(trial);
        assert_eq!(
            registry.try_observe(1).unwrap()[0].admission,
            EndpointHealthAdmission::TrialAvailable
        );
    }

    #[test]
    fn observation_distinguishes_warming_policy_and_active_recovery() {
        let clock = Arc::new(FakeClock::new(0));
        let registry = test_registry(clock.clone(), Arc::new(NoopEndpointHealthObserver));
        let endpoint = DirectEndpointId::new("active").unwrap();
        let mut optimistic = policy(true);
        optimistic.passive = None;
        let mut required = optimistic.clone();
        required.initial_eligibility = InitialEligibility::RequireHealthyProbe;
        register_fixed(&registry, &endpoint, HttpProtocol::Http1, Some(optimistic)).unwrap();
        register_fixed(&registry, &endpoint, HttpProtocol::Http2, Some(required)).unwrap();
        registry.seal().unwrap();
        let rows = registry.try_observe(2).unwrap();
        assert!(
            rows.iter()
                .all(|row| row.state == EndpointHealthState::Warming && row.passive.is_none())
        );
        assert_eq!(rows[0].admission, EndpointHealthAdmission::Ordinary);
        assert_eq!(
            rows[1].admission,
            EndpointHealthAdmission::Blocked(EndpointHealthBlockedReason::Warming)
        );
        for _ in 0..2 {
            registry
                .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http1)
                .unwrap()
                .complete(ActiveProbeOutcome::Failure)
                .unwrap();
        }
        assert_eq!(
            registry.try_observe(2).unwrap()[0].admission,
            EndpointHealthAdmission::Blocked(EndpointHealthBlockedReason::ActiveCooldown)
        );
        clock.advance(1_000);
        let row = registry.try_observe(2).unwrap().remove(0);
        assert_eq!(row.state, EndpointHealthState::HalfOpen);
        assert_eq!(
            row.admission,
            EndpointHealthAdmission::Blocked(EndpointHealthBlockedReason::ActiveRecovery)
        );
        assert!(!row.active.unwrap().probe_in_flight);
        assert!(
            registry
                .reserve_endpoint(&endpoint, HttpProtocol::Http1)
                .is_err()
        );
        let probe = registry
            .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http1)
            .unwrap();
        assert!(
            registry.try_observe(2).unwrap()[0]
                .active
                .as_ref()
                .unwrap()
                .probe_in_flight
        );
        drop(probe);
    }

    #[test]
    fn observation_is_bounded_and_does_not_wait_for_registry_lock() {
        let registry = test_registry(
            Arc::new(FakeClock::new(0)),
            Arc::new(NoopEndpointHealthObserver),
        );
        assert!(registry.try_observe(0).is_none());
        registry.seal().unwrap();
        assert_eq!(registry.try_observe(0), Some(Vec::new()));
        let registry = test_registry(
            Arc::new(FakeClock::new(0)),
            Arc::new(NoopEndpointHealthObserver),
        );
        register_fixed(
            &registry,
            &DirectEndpointId::new("a").unwrap(),
            HttpProtocol::Http1,
            Some(policy(false)),
        )
        .unwrap();
        registry.seal().unwrap();
        assert!(registry.try_observe(0).is_none());
        let guard = registry.lock();
        assert!(registry.try_observe(1).is_none());
        drop(guard);
        assert_eq!(registry.try_observe(1).unwrap().len(), 1);
    }

    #[test]
    fn observation_separates_probe_attempt_evidence_and_success_and_carries_history() {
        let clock = Arc::new(FakeClock::new(100));
        let registry = test_registry(clock.clone(), Arc::new(NoopEndpointHealthObserver));
        let endpoint = DirectEndpointId::new("evidence").unwrap();
        register_fixed(
            &registry,
            &endpoint,
            HttpProtocol::Http1,
            Some(policy(true)),
        )
        .unwrap();
        registry.seal().unwrap();
        assert!(
            registry.try_observe(1).unwrap()[0]
                .active
                .as_ref()
                .unwrap()
                .last_attempt
                .is_none()
        );
        registry
            .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http1)
            .unwrap()
            .complete(ActiveProbeOutcome::Success)
            .unwrap();
        clock.advance(20);
        registry
            .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http1)
            .unwrap()
            .complete(ActiveProbeOutcome::Failure)
            .unwrap();
        for reason in [
            ActiveProbeIgnoredOutcome::Cancelled,
            ActiveProbeIgnoredOutcome::Binding,
            ActiveProbeIgnoredOutcome::Limit,
        ] {
            clock.advance(10);
            registry
                .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http1)
                .unwrap()
                .ignore(reason)
                .unwrap();
            let active = registry.try_observe(1).unwrap().remove(0).active.unwrap();
            assert_eq!(
                active.last_attempt.unwrap().outcome,
                ActiveProbeAttemptOutcome::Ignored(reason)
            );
            assert_eq!(active.last_evidence.unwrap().unix_millis, 120);
            assert_eq!(
                active.last_evidence.unwrap().outcome,
                ActiveProbeOutcome::Failure
            );
            assert_eq!(active.last_success.unwrap().unix_millis, 100);
            assert_eq!(active.failure_streak, 1);
        }
        let permit = registry
            .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http1)
            .unwrap();
        clock.advance(10);
        let candidate = test_registry(clock.clone(), Arc::new(NoopEndpointHealthObserver));
        register_fixed(
            &candidate,
            &endpoint,
            HttpProtocol::Http1,
            Some(policy(true)),
        )
        .unwrap();
        candidate.seal().unwrap();
        assert!(
            candidate
                .carry_endpoint_record_from(&registry, &fixed_path(&endpoint), HttpProtocol::Http1)
                .unwrap()
        );
        drop(permit);
        let active = registry.try_observe(1).unwrap().remove(0).active.unwrap();
        assert_eq!(
            active.last_attempt.unwrap().outcome,
            ActiveProbeAttemptOutcome::Ignored(ActiveProbeIgnoredOutcome::Abandoned)
        );
        assert_eq!(active.last_evidence.unwrap().age_millis, 40);
        assert_eq!(active.last_success.unwrap().age_millis, 60);
        let carried = candidate.try_observe(1).unwrap().remove(0).active.unwrap();
        assert!(!carried.probe_in_flight);
        assert_eq!(
            carried.last_attempt.unwrap().outcome,
            ActiveProbeAttemptOutcome::Ignored(ActiveProbeIgnoredOutcome::Limit)
        );
        assert_eq!(carried.last_evidence, active.last_evidence);
    }

    fn valid_response(status: u16) -> PassiveAttemptOutcome {
        PassiveAttemptOutcome::ValidResponseHead(PassiveResponseStatus::new(status).unwrap())
    }

    #[test]
    fn probe_evidence_ages_use_monotonic_time_despite_wall_clock_rollback() {
        let clock = Arc::new(FakeClock::new(100));
        let registry = test_registry(clock.clone(), Arc::new(NoopEndpointHealthObserver));
        let endpoint = DirectEndpointId::new("clock").unwrap();
        register_fixed(
            &registry,
            &endpoint,
            HttpProtocol::Http1,
            Some(policy(true)),
        )
        .unwrap();
        registry.seal().unwrap();
        registry
            .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http1)
            .unwrap()
            .complete(ActiveProbeOutcome::Success)
            .unwrap();
        clock.advance(20);
        clock.1.store(10, Ordering::SeqCst);
        registry
            .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http1)
            .unwrap()
            .complete(ActiveProbeOutcome::Failure)
            .unwrap();
        clock.advance(30);
        let active = registry.try_observe(1).unwrap().remove(0).active.unwrap();
        assert_eq!(active.last_evidence.unwrap().unix_millis, 10);
        assert_eq!(active.last_evidence.unwrap().age_millis, 30);
        assert_eq!(active.last_success.unwrap().unix_millis, 100);
        assert_eq!(active.last_success.unwrap().age_millis, 50);
    }

    #[test]
    fn passive_ejection_half_open_is_single_flight_and_recovers() {
        let clock = Arc::new(FakeClock::new(10));
        let registry = test_registry(clock.clone(), Arc::new(NoopEndpointHealthObserver));
        let endpoint = DirectEndpointId::new("a").unwrap();
        register_fixed(
            &registry,
            &endpoint,
            HttpProtocol::Http1,
            Some(policy(false)),
        )
        .unwrap();
        registry.seal().unwrap();

        for _ in 0..2 {
            registry
                .reserve_endpoint(&endpoint, HttpProtocol::Http1)
                .unwrap()
                .complete(PassiveAttemptOutcome::EndpointFailure(
                    PassiveEndpointFailure::Connect,
                ))
                .unwrap();
        }
        assert_eq!(registry.snapshot()[0].state(), EndpointHealthState::Ejected);
        assert!(
            registry
                .reserve_endpoint(&endpoint, HttpProtocol::Http1)
                .is_err()
        );

        clock.advance(1_000);
        let trial = registry
            .reserve_endpoint(&endpoint, HttpProtocol::Http1)
            .unwrap();
        assert!(
            registry
                .reserve_endpoint(&endpoint, HttpProtocol::Http1)
                .is_err()
        );
        trial.complete(valid_response(200)).unwrap();
        assert_eq!(registry.snapshot()[0].state(), EndpointHealthState::Healthy);
    }

    const CONNECT_FAILURE: PassiveAttemptOutcome =
        PassiveAttemptOutcome::EndpointFailure(PassiveEndpointFailure::Connect);

    struct PassiveFixture {
        clock: Arc<FakeClock>,
        observer: Arc<RecordingObserver>,
        registry: EndpointHealthRegistry,
        endpoint: DirectEndpointId,
    }

    impl PassiveFixture {
        fn new(config: EndpointHealthPolicy) -> Self {
            let clock = Arc::new(FakeClock::new(0));
            let observer = Arc::new(RecordingObserver::default());
            let registry = test_registry(clock.clone(), observer.clone());
            let endpoint = DirectEndpointId::new("a").unwrap();
            register_fixed(&registry, &endpoint, HttpProtocol::Http1, Some(config)).unwrap();
            registry.seal().unwrap();
            Self {
                clock,
                observer,
                registry,
                endpoint,
            }
        }

        fn acquire(&self) -> Option<RequestHealthPermit> {
            self.registry
                .reserve_endpoint(&self.endpoint, HttpProtocol::Http1)
                .ok()
        }

        fn eject(&self) {
            let first = self.acquire().unwrap();
            let second = self.acquire().unwrap();
            first.complete(CONNECT_FAILURE).unwrap();
            second.complete(CONNECT_FAILURE).unwrap();
            assert!(self.acquire().is_none());
        }
    }

    #[test]
    fn late_failure_cannot_end_passive_cooldown_or_invalidate_active_probe() {
        let f = PassiveFixture::new(policy(true));
        let probe = f
            .registry
            .acquire_endpoint_probe(&fixed_path(&f.endpoint), HttpProtocol::Http1)
            .unwrap();
        let late = f.acquire().unwrap();
        f.eject();
        f.clock.advance(999);
        let events = f.observer.events();
        late.complete(CONNECT_FAILURE).unwrap();
        assert!(f.acquire().is_none());
        assert_eq!(f.observer.events(), events);
        probe.complete(ActiveProbeOutcome::Success).unwrap();
        let row = f.registry.try_observe(1).unwrap().remove(0);
        assert_eq!(row.passive.unwrap().cooldown_remaining_millis, 1);
        assert!(row.active.unwrap().last_success.is_some());
        f.clock.advance(1);
        assert!(f.acquire().is_some());
    }

    #[test]
    fn late_success_cannot_recover_an_occupied_passive_trial() {
        let f = PassiveFixture::new(policy(false));
        let late = f.acquire().unwrap();
        f.eject();
        f.clock.advance(1_000);
        let trial = f.acquire().unwrap();
        let events = f.observer.events();
        late.complete(valid_response(200)).unwrap();
        assert!(f.acquire().is_none());
        assert_eq!(f.observer.events(), events);
        trial.complete(CONNECT_FAILURE).unwrap();
        f.clock.advance(1_999);
        assert!(f.acquire().is_none());
        f.clock.advance(1);
        drop(f.acquire().unwrap());
        f.acquire().unwrap().complete(valid_response(200)).unwrap();
        assert_eq!(
            f.registry.snapshot()[0].state(),
            EndpointHealthState::Healthy
        );
    }

    #[test]
    fn late_failure_cannot_eject_a_trial_and_admit_a_second_one() {
        let f = PassiveFixture::new(policy(false));
        let late = f.acquire().unwrap();
        f.eject();
        f.clock.advance(1_000);
        let trial = f.acquire().unwrap();
        let events = f.observer.events();
        late.complete(CONNECT_FAILURE).unwrap();
        // Even after a second, doubled cooldown the original trial is still running.
        f.clock.advance(2_000);
        assert!(f.acquire().is_none());
        assert_eq!(f.observer.events(), events);
        trial.complete(valid_response(200)).unwrap();
        assert_eq!(
            f.registry.snapshot()[0].state(),
            EndpointHealthState::Healthy
        );
    }

    #[test]
    fn late_success_between_passive_trials_cannot_count_toward_recovery() {
        let f = PassiveFixture::new(EndpointHealthPolicy {
            half_open_success_threshold: 2,
            ..policy(false)
        });
        let late = f.acquire().unwrap();
        f.eject();
        f.clock.advance(1_000);
        f.acquire().unwrap().complete(valid_response(200)).unwrap();
        let before = f.registry.try_observe(1).unwrap();
        assert_eq!(before[0].admission, EndpointHealthAdmission::TrialAvailable);
        assert_eq!(before[0].passive.as_ref().unwrap().success_streak, 1);
        late.complete(valid_response(200)).unwrap();
        assert_eq!(f.registry.try_observe(1).unwrap(), before);
        f.acquire().unwrap().complete(valid_response(200)).unwrap();
        assert_eq!(
            f.registry.snapshot()[0].state(),
            EndpointHealthState::Healthy
        );
    }

    #[test]
    fn late_results_cannot_change_a_new_passive_streak_after_recovery() {
        let f = PassiveFixture::new(policy(false));
        let late_failure = f.acquire().unwrap();
        let late_success = f.acquire().unwrap();
        f.eject();
        f.clock.advance(1_000);
        f.acquire().unwrap().complete(valid_response(200)).unwrap();
        late_failure.complete(CONNECT_FAILURE).unwrap();
        assert_eq!(
            f.registry.snapshot()[0].state(),
            EndpointHealthState::Healthy
        );
        f.acquire().unwrap().complete(CONNECT_FAILURE).unwrap();
        late_success.complete(valid_response(200)).unwrap();
        f.acquire().unwrap().complete(CONNECT_FAILURE).unwrap();
        assert_eq!(
            f.registry.snapshot()[0].state(),
            EndpointHealthState::Ejected
        );
    }

    #[test]
    fn replaced_passive_trial_cannot_release_its_successor_on_drop_or_completion() {
        for complete in [false, true] {
            let predecessor = PassiveFixture::new(policy(false));
            let candidate = PassiveFixture::new(policy(false));
            predecessor.eject();
            predecessor.clock.advance(1_000);
            candidate.clock.advance(1_000);
            let old = predecessor.acquire().unwrap();
            assert!(
                candidate
                    .registry
                    .carry_endpoint_record_from(
                        &predecessor.registry,
                        &fixed_path(&candidate.endpoint),
                        HttpProtocol::Http1
                    )
                    .unwrap()
            );
            let current = candidate.acquire().unwrap();
            assert_eq!(
                candidate.registry.carry_endpoint_record_from(
                    &predecessor.registry,
                    &fixed_path(&candidate.endpoint),
                    HttpProtocol::Http1
                ),
                Err(HealthError::IncompatibleCarry)
            );
            if complete {
                old.complete(valid_response(200)).unwrap();
            } else {
                drop(old);
            }
            assert!(candidate.acquire().is_none());
            current.complete(valid_response(200)).unwrap();
            assert_eq!(
                candidate.registry.snapshot()[0].state(),
                EndpointHealthState::Healthy
            );
        }
    }

    #[test]
    fn configured_passive_response_statuses_count_as_failures() {
        let clock = Arc::new(FakeClock::new(0));
        let registry = test_registry(clock, Arc::new(NoopEndpointHealthObserver));
        let endpoint = DirectEndpointId::new("status-aware").unwrap();
        let mut configured = policy(false);
        configured.passive =
            Some(PassiveEndpointHealthPolicy::new(2, 1, vec![502, 503, 504]).unwrap());
        register_fixed(&registry, &endpoint, HttpProtocol::Http1, Some(configured)).unwrap();
        registry.seal().unwrap();

        registry
            .reserve_endpoint(&endpoint, HttpProtocol::Http1)
            .unwrap()
            .complete(valid_response(503))
            .unwrap();
        assert_eq!(registry.snapshot()[0].state(), EndpointHealthState::Suspect);
        registry
            .reserve_endpoint(&endpoint, HttpProtocol::Http1)
            .unwrap()
            .complete(valid_response(200))
            .unwrap();
        assert_eq!(registry.snapshot()[0].state(), EndpointHealthState::Healthy);
        for _ in 0..2 {
            registry
                .reserve_endpoint(&endpoint, HttpProtocol::Http1)
                .unwrap()
                .complete(valid_response(503))
                .unwrap();
        }
        assert_eq!(registry.snapshot()[0].state(), EndpointHealthState::Ejected);
    }

    #[test]
    fn active_only_policy_ignores_every_request_outcome() {
        let clock = Arc::new(FakeClock::new(0));
        let registry = test_registry(clock, Arc::new(NoopEndpointHealthObserver));
        let endpoint = DirectEndpointId::new("active-only").unwrap();
        let mut configured = policy(true);
        configured.passive = None;
        register_fixed(&registry, &endpoint, HttpProtocol::Http2, Some(configured)).unwrap();
        registry.seal().unwrap();
        for _ in 0..2 {
            registry
                .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http2)
                .unwrap()
                .complete(ActiveProbeOutcome::Success)
                .unwrap();
        }
        for outcome in [
            PassiveAttemptOutcome::EndpointFailure(PassiveEndpointFailure::Connect),
            valid_response(503),
        ] {
            registry
                .reserve_endpoint(&endpoint, HttpProtocol::Http2)
                .unwrap()
                .complete(outcome)
                .unwrap();
        }
        let snapshot = registry.snapshot();
        assert_eq!(snapshot[0].state(), EndpointHealthState::Healthy);
        assert_eq!(snapshot[0].passive_failures(), 0);
        assert!(!snapshot[0].passive_trial_occupied());
    }

    #[test]
    fn passive_policy_bounds_and_empty_health_authority_are_rejected() {
        assert_eq!(
            PassiveEndpointHealthPolicy::new(1, 1, vec![504, 502])
                .unwrap()
                .failure_statuses(),
            [502, 504]
        );
        assert_eq!(
            PassiveEndpointHealthPolicy::new(0, 1, Vec::new()),
            Err(HealthError::InvalidPolicy)
        );
        assert_eq!(
            PassiveEndpointHealthPolicy::new(1, 1, vec![399]),
            Err(HealthError::InvalidPolicy)
        );
        assert_eq!(
            PassiveEndpointHealthPolicy::new(1, 1, vec![503, 503]),
            Err(HealthError::InvalidPolicy)
        );
        let mut configured = policy(false);
        configured.passive = None;
        assert_eq!(configured.validate(), Err(HealthError::InvalidPolicy));
        assert_eq!(
            PassiveResponseStatus::new(99),
            Err(HealthError::InvalidResponseStatus)
        );
    }

    #[test]
    fn observer_receives_sanitized_passive_lifecycle_after_state_changes() {
        let clock = Arc::new(FakeClock::new(10));
        let observer = Arc::new(RecordingObserver::default());
        let registry = test_registry(
            clock.clone(),
            Arc::clone(&observer) as Arc<dyn EndpointHealthObserver>,
        );
        let endpoint = DirectEndpointId::new("observed").unwrap();
        register_fixed(
            &registry,
            &endpoint,
            HttpProtocol::Http1,
            Some(policy(false)),
        )
        .unwrap();
        registry.seal().unwrap();

        for _ in 0..2 {
            registry
                .reserve_endpoint(&endpoint, HttpProtocol::Http1)
                .unwrap()
                .complete(PassiveAttemptOutcome::EndpointFailure(
                    PassiveEndpointFailure::Connect,
                ))
                .unwrap();
        }
        clock.advance(1_000);
        registry
            .reserve_endpoint(&endpoint, HttpProtocol::Http1)
            .unwrap()
            .complete(valid_response(200))
            .unwrap();

        assert_eq!(
            observer.events(),
            vec![
                EndpointHealthEvent::PhaseChanged {
                    endpoint_id: endpoint.clone(),
                    transport_pool_id: None,
                    transport_member_id: None,
                    protocol: HttpProtocol::Http1,
                    cause: EndpointHealthCause::Passive,
                    previous: EndpointHealthPhase::Healthy,
                    current: EndpointHealthPhase::Suspect,
                },
                EndpointHealthEvent::PhaseChanged {
                    endpoint_id: endpoint.clone(),
                    transport_pool_id: None,
                    transport_member_id: None,
                    protocol: HttpProtocol::Http1,
                    cause: EndpointHealthCause::Passive,
                    previous: EndpointHealthPhase::Suspect,
                    current: EndpointHealthPhase::Ejected,
                },
                EndpointHealthEvent::PhaseChanged {
                    endpoint_id: endpoint.clone(),
                    transport_pool_id: None,
                    transport_member_id: None,
                    protocol: HttpProtocol::Http1,
                    cause: EndpointHealthCause::Passive,
                    previous: EndpointHealthPhase::Ejected,
                    current: EndpointHealthPhase::HalfOpen,
                },
                EndpointHealthEvent::PhaseChanged {
                    endpoint_id: endpoint,
                    transport_pool_id: None,
                    transport_member_id: None,
                    protocol: HttpProtocol::Http1,
                    cause: EndpointHealthCause::Passive,
                    previous: EndpointHealthPhase::HalfOpen,
                    current: EndpointHealthPhase::Healthy,
                },
            ]
        );
    }

    #[test]
    fn observer_receives_active_ejection_recovery_and_warming_completion() {
        let clock = Arc::new(FakeClock::new(0));
        let observer = Arc::new(RecordingObserver::default());
        let registry = test_registry(
            clock.clone(),
            Arc::clone(&observer) as Arc<dyn EndpointHealthObserver>,
        );
        let endpoint = DirectEndpointId::new("active-observed").unwrap();
        register_fixed(
            &registry,
            &endpoint,
            HttpProtocol::Http2,
            Some(policy(true)),
        )
        .unwrap();
        registry.seal().unwrap();

        for _ in 0..2 {
            registry
                .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http2)
                .unwrap()
                .complete(ActiveProbeOutcome::Failure)
                .unwrap();
        }
        clock.advance(1_000);
        for _ in 0..2 {
            registry
                .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http2)
                .unwrap()
                .complete(ActiveProbeOutcome::Success)
                .unwrap();
        }

        assert_eq!(
            observer.events(),
            vec![
                EndpointHealthEvent::PhaseChanged {
                    endpoint_id: endpoint.clone(),
                    transport_pool_id: None,
                    transport_member_id: None,
                    protocol: HttpProtocol::Http2,
                    cause: EndpointHealthCause::Active,
                    previous: EndpointHealthPhase::Healthy,
                    current: EndpointHealthPhase::Suspect,
                },
                EndpointHealthEvent::PhaseChanged {
                    endpoint_id: endpoint.clone(),
                    transport_pool_id: None,
                    transport_member_id: None,
                    protocol: HttpProtocol::Http2,
                    cause: EndpointHealthCause::Active,
                    previous: EndpointHealthPhase::Suspect,
                    current: EndpointHealthPhase::Ejected,
                },
                EndpointHealthEvent::PhaseChanged {
                    endpoint_id: endpoint.clone(),
                    transport_pool_id: None,
                    transport_member_id: None,
                    protocol: HttpProtocol::Http2,
                    cause: EndpointHealthCause::Active,
                    previous: EndpointHealthPhase::Ejected,
                    current: EndpointHealthPhase::HalfOpen,
                },
                EndpointHealthEvent::PhaseChanged {
                    endpoint_id: endpoint.clone(),
                    transport_pool_id: None,
                    transport_member_id: None,
                    protocol: HttpProtocol::Http2,
                    cause: EndpointHealthCause::Active,
                    previous: EndpointHealthPhase::HalfOpen,
                    current: EndpointHealthPhase::Healthy,
                },
                EndpointHealthEvent::WarmingCompleted {
                    endpoint_id: endpoint,
                    transport_pool_id: None,
                    transport_member_id: None,
                    protocol: HttpProtocol::Http2,
                },
            ]
        );
    }

    #[test]
    fn active_gate_blocks_passive_trial_until_active_recovers() {
        let clock = Arc::new(FakeClock::new(0));
        let registry = test_registry(clock.clone(), Arc::new(NoopEndpointHealthObserver));
        let endpoint = DirectEndpointId::new("a").unwrap();
        register_fixed(
            &registry,
            &endpoint,
            HttpProtocol::Http2,
            Some(policy(true)),
        )
        .unwrap();
        registry.seal().unwrap();

        for _ in 0..2 {
            registry
                .reserve_endpoint(&endpoint, HttpProtocol::Http2)
                .unwrap()
                .complete(PassiveAttemptOutcome::EndpointFailure(
                    PassiveEndpointFailure::Tls,
                ))
                .unwrap();
            registry
                .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http2)
                .unwrap()
                .complete(ActiveProbeOutcome::Failure)
                .unwrap();
        }
        clock.advance(1_000);
        assert!(
            registry
                .reserve_endpoint(&endpoint, HttpProtocol::Http2)
                .is_err()
        );
        registry
            .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http2)
            .unwrap()
            .complete(ActiveProbeOutcome::Success)
            .unwrap();
        let passive = registry
            .reserve_endpoint(&endpoint, HttpProtocol::Http2)
            .unwrap();
        passive.complete(valid_response(200)).unwrap();
        assert_eq!(registry.snapshot()[0].state(), EndpointHealthState::Warming);
    }

    #[test]
    fn require_probe_warming_rejects_requests_and_ignored_outcomes_do_not_poison() {
        let clock = Arc::new(FakeClock::new(0));
        let registry = test_registry(clock, Arc::new(NoopEndpointHealthObserver));
        let endpoint = DirectEndpointId::new("a").unwrap();
        let mut configured = policy(true);
        configured.initial_eligibility = InitialEligibility::RequireHealthyProbe;
        register_fixed(&registry, &endpoint, HttpProtocol::Http1, Some(configured)).unwrap();
        registry.seal().unwrap();
        assert!(
            registry
                .reserve_endpoint(&endpoint, HttpProtocol::Http1)
                .is_err()
        );
        for _ in 0..2 {
            registry
                .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http1)
                .unwrap()
                .complete(ActiveProbeOutcome::Success)
                .unwrap();
        }
        registry
            .reserve_endpoint(&endpoint, HttpProtocol::Http1)
            .unwrap()
            .complete(PassiveAttemptOutcome::Ignored(
                PassiveIgnoredOutcome::Client,
            ))
            .unwrap();
        assert_eq!(registry.snapshot()[0].state(), EndpointHealthState::Healthy);
    }

    #[test]
    fn permit_drop_releases_both_single_flight_gates() {
        let clock = Arc::new(FakeClock::new(0));
        let registry = test_registry(clock.clone(), Arc::new(NoopEndpointHealthObserver));
        let endpoint = DirectEndpointId::new("a").unwrap();
        register_fixed(
            &registry,
            &endpoint,
            HttpProtocol::Http1,
            Some(policy(true)),
        )
        .unwrap();
        registry.seal().unwrap();
        let probe = registry
            .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http1)
            .unwrap();
        assert!(
            registry
                .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http1)
                .is_none()
        );
        drop(probe);
        assert!(
            registry
                .acquire_endpoint_probe(&fixed_path(&endpoint), HttpProtocol::Http1)
                .is_some()
        );
    }

    #[test]
    fn monitored_and_unmonitored_permits_bind_exact_endpoint_protocol() {
        let clock = Arc::new(FakeClock::new(0));
        let registry = test_registry(clock, Arc::new(NoopEndpointHealthObserver));
        let monitored = DirectEndpointId::new("monitored").unwrap();
        let other = DirectEndpointId::new("other").unwrap();
        register_fixed(
            &registry,
            &monitored,
            HttpProtocol::Http1,
            Some(policy(false)),
        )
        .unwrap();
        register_fixed(&registry, &other, HttpProtocol::Http2, None).unwrap();
        registry.seal().unwrap();
        let permit = registry
            .reserve_endpoint(&monitored, HttpProtocol::Http1)
            .unwrap();
        assert!(permit.matches_endpoint(&fixed_path(&monitored), HttpProtocol::Http1));
        assert!(!permit.matches_endpoint(&fixed_path(&other), HttpProtocol::Http1));
        assert!(!permit.matches_endpoint(&fixed_path(&monitored), HttpProtocol::Http2));

        let unmonitored = registry
            .reserve_endpoint(&other, HttpProtocol::Http2)
            .unwrap();
        assert!(unmonitored.matches_endpoint(&fixed_path(&other), HttpProtocol::Http2));
        assert!(!unmonitored.matches_endpoint(&fixed_path(&monitored), HttpProtocol::Http2));
    }

    #[test]
    fn policy_rejects_require_probe_without_active_monitoring() {
        let mut configured = policy(false);
        configured.initial_eligibility = InitialEligibility::RequireHealthyProbe;
        assert_eq!(configured.validate(), Err(HealthError::InvalidPolicy));
    }

    #[test]
    fn registry_enforces_exact_endpoint_protocol_record_bound() {
        let clock = Arc::new(FakeClock::new(0));
        let registry = test_registry(clock, Arc::new(NoopEndpointHealthObserver));
        for index in 0..MAX_DIRECT_CONNECT_ENDPOINTS {
            let id = DirectEndpointId::new(format!("endpoint-{index}")).unwrap();
            for protocol in [HttpProtocol::Http1, HttpProtocol::Http2] {
                register_fixed(&registry, &id, protocol, Some(policy(false))).unwrap();
            }
        }
        assert_eq!(
            register_fixed(
                &registry,
                &DirectEndpointId::new("one-too-many").unwrap(),
                HttpProtocol::Http2,
                Some(policy(false))
            ),
            Err(HealthError::RecordLimit)
        );
        registry.seal().unwrap();
        assert_eq!(registry.snapshot().len(), MAX_HEALTH_RECORDS);
    }

    #[test]
    fn carry_preserves_deadlines_but_not_permits_or_old_result_authority() {
        let clock = Arc::new(FakeClock::new(100));
        let predecessor = test_registry(clock.clone(), Arc::new(NoopEndpointHealthObserver));
        let candidate = test_registry(clock.clone(), Arc::new(NoopEndpointHealthObserver));
        let endpoint = DirectEndpointId::new("carried").unwrap();
        let configured = policy(false);
        register_fixed(
            &predecessor,
            &endpoint,
            HttpProtocol::Http1,
            Some(configured.clone()),
        )
        .unwrap();
        predecessor.seal().unwrap();
        register_fixed(&candidate, &endpoint, HttpProtocol::Http1, Some(configured)).unwrap();
        candidate.seal().unwrap();

        for _ in 0..2 {
            predecessor
                .reserve_endpoint(&endpoint, HttpProtocol::Http1)
                .unwrap()
                .complete(PassiveAttemptOutcome::EndpointFailure(
                    PassiveEndpointFailure::Connect,
                ))
                .unwrap();
        }
        clock.advance(1_000);
        let old_trial = predecessor
            .reserve_endpoint(&endpoint, HttpProtocol::Http1)
            .unwrap();
        assert!(
            candidate
                .carry_endpoint_record_from(
                    &predecessor,
                    &fixed_path(&endpoint),
                    HttpProtocol::Http1
                )
                .unwrap()
        );

        let candidate_trial = candidate
            .reserve_endpoint(&endpoint, HttpProtocol::Http1)
            .expect("predecessor occupancy is not carried");
        old_trial
            .complete(PassiveAttemptOutcome::EndpointFailure(
                PassiveEndpointFailure::Connect,
            ))
            .unwrap();
        assert_eq!(
            candidate.snapshot()[0].state(),
            EndpointHealthState::HalfOpen
        );
        candidate_trial.complete(valid_response(200)).unwrap();
        assert_eq!(
            candidate.snapshot()[0].state(),
            EndpointHealthState::Healthy
        );
        assert_eq!(
            predecessor.snapshot()[0].state(),
            EndpointHealthState::Ejected
        );
    }

    #[test]
    fn carry_requires_exact_policy_and_exact_record() {
        let clock = Arc::new(FakeClock::new(0));
        let predecessor = test_registry(clock.clone(), Arc::new(NoopEndpointHealthObserver));
        let candidate = test_registry(clock, Arc::new(NoopEndpointHealthObserver));
        let endpoint = DirectEndpointId::new("carried").unwrap();
        register_fixed(
            &predecessor,
            &endpoint,
            HttpProtocol::Http2,
            Some(policy(true)),
        )
        .unwrap();
        predecessor.seal().unwrap();
        let mut incompatible = policy(true);
        incompatible.passive = Some(PassiveEndpointHealthPolicy::new(3, 1, Vec::new()).unwrap());
        register_fixed(
            &candidate,
            &endpoint,
            HttpProtocol::Http2,
            Some(incompatible),
        )
        .unwrap();
        candidate.seal().unwrap();
        assert_eq!(
            candidate.carry_endpoint_record_from(
                &predecessor,
                &fixed_path(&endpoint),
                HttpProtocol::Http2
            ),
            Err(HealthError::IncompatibleCarry)
        );
        assert!(
            !candidate
                .carry_endpoint_record_from(
                    &predecessor,
                    &fixed_path(&endpoint),
                    HttpProtocol::Http1
                )
                .unwrap()
        );
    }
}
