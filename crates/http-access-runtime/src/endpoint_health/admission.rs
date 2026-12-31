//! Atomic path selection with observer delivery outside the activity and health locks.

use std::sync::Arc;

use http_access_types::{DirectEndpointId, HttpProtocol};

use crate::endpoint_distribution::EndpointDistributionError as Failure;

use super::{
    EndpointHealthAdmission as Admission, EndpointHealthEvent, EndpointHealthRegistry, HealthKey,
    HealthRecord, HealthRegistryState, RequestHealthPermit,
};

/// Lives outside the coordinator guard. One search visits at most 64 logical
/// members, each with at most 32 paths and two cause transitions per path.
pub(crate) struct Reservations<'a> {
    registry: &'a EndpointHealthRegistry,
    events: Vec<EndpointHealthEvent>,
    pending: Option<RequestHealthPermit>,
    rejection: Failure,
}

impl EndpointHealthRegistry {
    /// Reserves a request against one logical endpoint.
    ///
    /// # Errors
    ///
    /// Distinguishes unavailable paths, occupied trials, missing bindings and
    /// exhaustion of the generation's request identifiers.
    pub fn reserve_endpoint(
        &self,
        endpoint_id: &DirectEndpointId,
        protocol: HttpProtocol,
    ) -> Result<RequestHealthPermit, Failure> {
        self.with_reservations(|batch| {
            if batch.reserve(endpoint_id, protocol)? {
                batch.take()
            } else {
                Err(batch.rejection())
            }
        })
    }

    pub(crate) fn with_reservations<T>(
        &self,
        select: impl FnOnce(&mut Reservations<'_>) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let mut batch = Reservations {
            registry: self,
            events: Vec::new(),
            pending: None,
            rejection: Failure::Unavailable,
        };
        let result = select(&mut batch);
        // Every coordinator guard is local to select(). Cancellation here can
        // release a provisional half-open lease before a callback reenters.
        drop(batch.pending);
        self.emit(batch.events);
        result
    }
}

impl Reservations<'_> {
    pub(crate) const fn rejection(&self) -> Failure {
        self.rejection
    }

    // Multiple failed logical candidates do not share a single path reason.
    pub(crate) const fn exhausted(&self, candidates: usize) -> Failure {
        if candidates == 1 {
            self.rejection
        } else {
            Failure::Unavailable
        }
    }

    pub(crate) fn take(&mut self) -> Result<RequestHealthPermit, Failure> {
        self.pending.take().ok_or(Failure::Binding)
    }

    pub(crate) fn reserve(
        &mut self,
        endpoint_id: &DirectEndpointId,
        protocol: HttpProtocol,
    ) -> Result<bool, Failure> {
        let mut state = self.registry.lock();
        if self.pending.is_some() || !state.ready() {
            return Err(Failure::Binding);
        }
        let now = self.registry.clock.monotonic_millis();
        let HealthRegistryState {
            records,
            graph,
            next_request,
        } = &mut *state;
        self.rejection = Failure::Unavailable;
        let rotation = graph
            .rotations
            .get_mut(endpoint_id)
            .and_then(|rotations| rotations.get_mut(&protocol))
            .ok_or(Failure::Binding)?;
        let count = rotation.slots.len();
        let sequence = next_request
            .checked_add(1)
            .ok_or(Failure::CounterExhausted)?;
        for offset in 0..count {
            let index = (rotation.cursor + offset) % count;
            let slot = &rotation.slots[index];
            let excluded = match slot.exclusion {
                Some(member) => *graph.excluded.get(member).ok_or(Failure::Binding)?,
                None => false,
            };
            let endpoint = slot.endpoint.as_ref().ok_or(Failure::Binding)?;
            let mut record = records.get_mut(&slot.key);
            if slot.monitored != record.is_some() {
                return Err(Failure::Binding);
            }
            let Some(trial) = self.gate(&slot.key, record.as_deref_mut(), now, excluded) else {
                continue;
            };
            self.pending = Some(RequestHealthPermit::new(
                self.registry,
                Arc::clone(&slot.key),
                Arc::clone(endpoint),
                record.as_deref().filter(|r| r.policy.passive.is_some()),
                trial,
                sequence,
            ));
            *next_request = sequence;
            rotation.cursor = (index + 1) % count;
            return Ok(true);
        }
        if rotation.slots[0].key.path.is_some() && self.rejection != Failure::TrialOccupied {
            self.rejection = Failure::NoUsablePath;
        }
        Ok(false)
    }

    // Some(true) leases a trial. Some(false) is ordinary admission.
    fn gate(
        &mut self,
        key: &HealthKey,
        record: Option<&mut HealthRecord>,
        now: u64,
        excluded: bool,
    ) -> Option<bool> {
        let Some(record) = record else {
            return (!excluded).then_some(false);
        };
        record.advance(key, now, &mut self.events);
        match record.admission(excluded) {
            Admission::Ordinary => Some(false),
            Admission::TrialAvailable => {
                record.passive.occupied = true;
                Some(true)
            }
            Admission::TrialOccupied => {
                self.rejection = Failure::TrialOccupied;
                None
            }
            Admission::Blocked(_) => None,
        }
    }
}
