//! Pure, bounded observations of health evidence and request admission.

use super::{
    ActiveProbeOutcome, CausePhase, EndpointHealthPhase, EndpointHealthPolicy, EndpointHealthState,
    HealthKey, HealthRecord, InitialEligibility,
};
use http_access_types::{DirectEndpointId, HttpProtocol, TransportMemberId, TransportPoolId};

/// Current path admission, independent of logical pool membership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointHealthAdmission {
    /// Ordinary requests may acquire a health permit.
    Ordinary,
    /// One passive recovery trial is available.
    TrialAvailable,
    /// The passive recovery trial is already occupied.
    TrialOccupied,
    /// A configured health gate prevents request admission.
    Blocked(EndpointHealthBlockedReason),
}

/// Health gate currently preventing new request admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointHealthBlockedReason {
    /// Operator exclusion blocks data traffic through this transport member.
    Excluded,
    /// No observed path currently accepts new requests.
    NoEligiblePath,
    /// Initial active health evidence is required by policy.
    Warming,
    /// Active failures are cooling down.
    ActiveCooldown,
    /// Active probes must establish recovery before requests may resume.
    ActiveRecovery,
    /// Passive failures are cooling down.
    PassiveCooldown,
}

/// Probe completion that is deliberately excluded from backend evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveProbeIgnoredOutcome {
    /// The generation or caller cancelled the attempt.
    Cancelled,
    /// The attempt did not belong to an activated endpoint/protocol binding.
    Binding,
    /// A local resource limit prevented the attempt.
    Limit,
    /// A permit was dropped without an explicit completion result.
    Abandoned,
}

/// Sanitized result of the latest completed probe attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveProbeAttemptOutcome {
    /// The attempt produced actual backend health evidence.
    Evidence(ActiveProbeOutcome),
    /// The attempt completed without backend health evidence.
    Ignored(ActiveProbeIgnoredOutcome),
}

/// Timestamped completion of an active probe attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveProbeAttemptObservation {
    /// Sanitized attempt result, distinct from actual backend evidence.
    pub outcome: ActiveProbeAttemptOutcome,
    /// Elapsed monotonic time since completion.
    pub age_millis: u64,
    /// Diagnostic wall-clock completion time since the Unix epoch.
    pub unix_millis: u64,
}

/// Timestamped actual backend evidence from an active probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HealthEvidenceObservation {
    /// Whether the configured probe succeeded or failed.
    pub outcome: ActiveProbeOutcome,
    /// Elapsed monotonic time since evidence was recorded.
    pub age_millis: u64,
    /// Diagnostic wall-clock evidence time since the Unix epoch.
    pub unix_millis: u64,
}

/// Observation of the independently configured active cause.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveHealthObservation {
    /// Effective cause phase at observation time.
    pub phase: EndpointHealthPhase,
    /// Consecutive active failures in the current phase.
    pub failure_streak: u8,
    /// Consecutive active successes in the current phase.
    pub success_streak: u8,
    /// Completed initial-warming successes toward the configured threshold.
    pub warming_successes: u8,
    /// Whether a dedicated probe permit is currently held.
    pub probe_in_flight: bool,
    /// Remaining ejection cooldown; zero outside cooldown.
    pub cooldown_remaining_millis: u64,
    /// Latest completed attempt, including attempts excluded from evidence.
    pub last_attempt: Option<ActiveProbeAttemptObservation>,
    /// Latest actual health evidence; ignored attempts do not replace it.
    pub last_evidence: Option<HealthEvidenceObservation>,
    /// Latest successful probe; failure or ignored attempts do not replace it.
    pub last_success: Option<HealthEvidenceObservation>,
}

/// Observation of the independently configured passive cause.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PassiveHealthObservation {
    /// Effective cause phase at observation time.
    pub phase: EndpointHealthPhase,
    /// Consecutive passive failures in the current phase.
    pub failure_streak: u8,
    /// Consecutive passive successes in the current phase.
    pub success_streak: u8,
    /// Whether the single passive recovery trial is occupied.
    pub trial_occupied: bool,
    /// Remaining ejection cooldown; zero outside cooldown.
    pub cooldown_remaining_millis: u64,
}

/// Secret-free health facts for one registered endpoint and protocol.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointHealthObservation {
    /// Stable configured endpoint identity.
    pub endpoint_id: DirectEndpointId,
    /// Physical transport pool, absent on a fixed endpoint.
    pub transport_pool_id: Option<TransportPoolId>,
    /// Member of the physical transport pool, absent on a fixed endpoint.
    pub transport_member_id: Option<TransportMemberId>,
    /// Generation-wide operator exclusion for the physical member.
    pub excluded: bool,
    /// Independently monitored origin protocol.
    pub protocol: HttpProtocol,
    /// Checked health thresholds, cooldowns and initial eligibility.
    pub policy: EndpointHealthPolicy,
    /// Composite health state at observation time.
    pub state: EndpointHealthState,
    /// Path admission. Logical pool policy may further restrict it.
    pub admission: EndpointHealthAdmission,
    /// Active monitoring facts, absent when active monitoring is disabled.
    pub active: Option<ActiveHealthObservation>,
    /// Passive monitoring facts, absent when passive monitoring is disabled.
    pub passive: Option<PassiveHealthObservation>,
}

impl HealthRecord {
    // Both observation (on an advanced copy) and reservation use this gate.
    pub(super) fn admission(&self, excluded: bool) -> EndpointHealthAdmission {
        if excluded {
            EndpointHealthAdmission::Blocked(EndpointHealthBlockedReason::Excluded)
        } else if self.policy.active_monitoring
            && matches!(self.active.phase, CausePhase::Ejected { .. })
        {
            EndpointHealthAdmission::Blocked(EndpointHealthBlockedReason::ActiveCooldown)
        } else if self.policy.active_monitoring && self.active.phase == CausePhase::HalfOpen {
            EndpointHealthAdmission::Blocked(EndpointHealthBlockedReason::ActiveRecovery)
        } else if self.warming
            && self.policy.initial_eligibility == InitialEligibility::RequireHealthyProbe
        {
            EndpointHealthAdmission::Blocked(EndpointHealthBlockedReason::Warming)
        } else if self.policy.passive.is_some() {
            match self.passive.phase {
                CausePhase::Ejected { .. } => {
                    EndpointHealthAdmission::Blocked(EndpointHealthBlockedReason::PassiveCooldown)
                }
                CausePhase::HalfOpen if self.passive.occupied => {
                    EndpointHealthAdmission::TrialOccupied
                }
                CausePhase::HalfOpen => EndpointHealthAdmission::TrialAvailable,
                CausePhase::Healthy | CausePhase::Suspect => EndpointHealthAdmission::Ordinary,
            }
        } else {
            EndpointHealthAdmission::Ordinary
        }
    }
}

/// Non-reserving capabilities of the paths for one endpoint and protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EndpointHealthSummary {
    /// Count of observed paths.
    pub total_paths: usize,
    /// Paths accepting ordinary requests.
    pub ordinary_paths: usize,
    /// Paths with a free passive trial.
    pub trial_paths: usize,
    /// All remaining paths, including occupied trials.
    pub blocked_paths: usize,
    /// Strongest currently available capability, independent of rotation order.
    pub admission: EndpointHealthAdmission,
}

impl EndpointHealthSummary {
    /// Aggregates one endpoint and protocol from the same observation sample.
    /// The caller supplies all declared paths and handles missing observations.
    #[must_use]
    pub fn from_paths<'a>(paths: impl IntoIterator<Item = &'a EndpointHealthObservation>) -> Self {
        let mut ordinary_paths = 0;
        let mut trial_paths = 0;
        let mut blocked_paths = 0;
        for row in paths {
            match row.admission {
                EndpointHealthAdmission::Ordinary => ordinary_paths += 1,
                EndpointHealthAdmission::TrialAvailable => trial_paths += 1,
                EndpointHealthAdmission::TrialOccupied | EndpointHealthAdmission::Blocked(_) => {
                    blocked_paths += 1;
                }
            }
        }
        let admission = if ordinary_paths > 0 {
            EndpointHealthAdmission::Ordinary
        } else if trial_paths > 0 {
            EndpointHealthAdmission::TrialAvailable
        } else {
            EndpointHealthAdmission::Blocked(EndpointHealthBlockedReason::NoEligiblePath)
        };
        Self {
            total_paths: ordinary_paths + trial_paths + blocked_paths,
            ordinary_paths,
            trial_paths,
            blocked_paths,
            admission,
        }
    }
}

impl EndpointHealthObservation {
    pub(super) fn project(
        key: &HealthKey,
        mut record: HealthRecord,
        now: u64,
        excluded: bool,
    ) -> Self {
        // Advance only this owned copy. No registry mutation or transition events.
        record.active.advance_cooldown(now);
        record.passive.advance_cooldown(now);
        let admission = record.admission(excluded);
        let active = record
            .policy
            .active_monitoring
            .then(|| ActiveHealthObservation {
                phase: record.active.phase.public(),
                failure_streak: record.active.failures,
                success_streak: record.active.successes,
                warming_successes: record.warming_successes,
                probe_in_flight: record.active.occupied,
                cooldown_remaining_millis: remaining(record.active.phase, now),
                last_attempt: record.probe_history.attempt.map(|(outcome, stamp)| {
                    ActiveProbeAttemptObservation {
                        outcome,
                        age_millis: now.saturating_sub(stamp.monotonic_millis),
                        unix_millis: stamp.unix_millis,
                    }
                }),
                last_evidence: record
                    .probe_history
                    .evidence
                    .map(|(outcome, stamp)| evidence(outcome, stamp, now)),
                last_success: record
                    .probe_history
                    .success
                    .map(|stamp| evidence(ActiveProbeOutcome::Success, stamp, now)),
            });
        let passive = record
            .policy
            .passive
            .as_ref()
            .map(|_| PassiveHealthObservation {
                phase: record.passive.phase.public(),
                failure_streak: record.passive.failures,
                success_streak: record.passive.successes,
                trial_occupied: record.passive.occupied,
                cooldown_remaining_millis: remaining(record.passive.phase, now),
            });
        Self {
            endpoint_id: key.endpoint_id.clone(),
            transport_pool_id: key.pool(),
            transport_member_id: key.member(),
            excluded,
            protocol: key.protocol,
            state: record.composite(),
            policy: (*record.policy).clone(),
            admission,
            active,
            passive,
        }
    }
}

const fn remaining(phase: CausePhase, now: u64) -> u64 {
    match phase {
        CausePhase::Ejected { until } => until.saturating_sub(now),
        _ => 0,
    }
}

fn evidence(outcome: ActiveProbeOutcome, stamp: Stamp, now: u64) -> HealthEvidenceObservation {
    HealthEvidenceObservation {
        outcome,
        age_millis: now.saturating_sub(stamp.monotonic_millis),
        unix_millis: stamp.unix_millis,
    }
}

#[derive(Clone, Copy, Debug)]
struct Stamp {
    monotonic_millis: u64,
    unix_millis: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ProbeHistory {
    attempt: Option<(ActiveProbeAttemptOutcome, Stamp)>,
    evidence: Option<(ActiveProbeOutcome, Stamp)>,
    success: Option<Stamp>,
}

impl ProbeHistory {
    pub(super) fn complete(&mut self, outcome: ActiveProbeOutcome, now: u64, unix_millis: u64) {
        let stamp = Stamp {
            monotonic_millis: now,
            unix_millis,
        };
        self.attempt = Some((ActiveProbeAttemptOutcome::Evidence(outcome), stamp));
        self.evidence = Some((outcome, stamp));
        if outcome == ActiveProbeOutcome::Success {
            self.success = Some(stamp);
        }
    }

    pub(super) fn ignore(&mut self, reason: ActiveProbeIgnoredOutcome, now: u64, unix_millis: u64) {
        self.attempt = Some((
            ActiveProbeAttemptOutcome::Ignored(reason),
            Stamp {
                monotonic_millis: now,
                unix_millis,
            },
        ));
    }
}
