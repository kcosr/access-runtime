//! Checked physical bindings, activation and dedicated probe authority.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, atomic::AtomicBool};

use http_access_types::{
    DirectEndpointDefinition, DirectEndpointId, HttpProtocol, MAX_DIRECT_CONNECT_ENDPOINTS,
    MAX_TRANSPORT_MEMBERS, MAX_TRANSPORT_POOL_MEMBERS, MAX_TRANSPORT_POOLS,
    NamedDirectConnectEndpoint, SnapshotIdentity, TransportMemberId, TransportPool,
    TransportPoolId,
};
use sha2::{Digest, Sha256};

use super::{
    ActiveProbePermit, CausePhase, Clock, EndpointHealthObserver, EndpointHealthPolicy,
    EndpointHealthRegistry, HealthError, HealthKey, HealthRecord, HealthRegistryState,
    InitialEligibility, RequestHealthPermit,
};

/// Opaque verifier for one registry and snapshot, without access to health mutation.
#[derive(Clone, Debug)]
pub struct EndpointHealthVerifier {
    snapshot: SnapshotIdentity,
    identity: Arc<()>,
}

impl EndpointHealthVerifier {
    pub(super) fn new(snapshot: SnapshotIdentity) -> Self {
        Self {
            snapshot,
            identity: Arc::new(()),
        }
    }

    /// Returns the exact snapshot owning this registry.
    #[must_use]
    pub const fn snapshot_identity(&self) -> &SnapshotIdentity {
        &self.snapshot
    }

    fn owns(&self, other: &Self) -> bool {
        self.snapshot.same_snapshot(&other.snapshot) && Arc::ptr_eq(&self.identity, &other.identity)
    }

    /// Checks a concrete reservation, including generation, registry and protocol.
    #[must_use]
    pub fn matches(
        &self,
        permit: &RequestHealthPermit,
        endpoint: &NamedDirectConnectEndpoint,
        protocol: HttpProtocol,
    ) -> bool {
        self.owns(&permit.verifier) && permit.matches_endpoint(endpoint, protocol)
    }

    /// Checks a dedicated active permit for the exact activated path and protocol.
    #[must_use]
    pub fn matches_probe(
        &self,
        permit: &ActiveProbePermit,
        endpoint: &NamedDirectConnectEndpoint,
        protocol: HttpProtocol,
    ) -> bool {
        self.owns(&permit.verifier)
            && permit.endpoint.as_ref() == endpoint
            && permit.key.protocol == protocol
    }
}

pub(super) struct Slot {
    pub key: Arc<HealthKey>,
    // None until the exact declared destination is registered.
    pub endpoint: Option<Arc<NamedDirectConnectEndpoint>>,
    pub exclusion: Option<usize>,
    pub monitored: bool,
}

pub(super) struct Rotation {
    definition: DirectEndpointDefinition,
    pub slots: Box<[Slot]>,
    pub cursor: usize,
}

#[derive(Default)]
pub(super) struct RegistryGraph {
    pub sealed: bool,
    pub monitored: usize,
    pub excluded: Vec<bool>,
    pub rotations: BTreeMap<DirectEndpointId, BTreeMap<HttpProtocol, Rotation>>,
    seed: [u8; 16],
    expanded: usize,
    members: BTreeMap<TransportPoolId, BTreeMap<TransportMemberId, usize>>,
    pools: BTreeMap<TransportPoolId, TransportPool>,
}

impl RegistryGraph {
    fn index(
        &self,
        pool: &TransportPoolId,
        member: &TransportMemberId,
    ) -> Result<usize, HealthError> {
        self.members
            .get(pool)
            .and_then(|rows| rows.get(member))
            .copied()
            .ok_or(HealthError::Binding)
    }

    fn rotation(
        &self,
        definition: &DirectEndpointDefinition,
        protocol: HttpProtocol,
    ) -> Result<Rotation, HealthError> {
        let cursor = if let Some(pool) = definition.transport_pool() {
            if self
                .pools
                .get(pool.id())
                .is_some_and(|checked| checked != pool)
            {
                return Err(HealthError::Binding);
            }
            let mut hash = Sha256::new();
            hash.update(b"transport-rotation:v1\0");
            hash.update(self.seed);
            hash.update(definition.id().as_str().as_bytes());
            hash.update([0]);
            hash.update(pool.id().as_str().as_bytes());
            hash.update([match protocol {
                HttpProtocol::Http1 => 1,
                HttpProtocol::Http2 => 2,
            }]);
            let digest = hash.finalize();
            usize::from(u16::from_be_bytes([digest[0], digest[1]])) % definition.paths().len()
        } else {
            0
        };
        let slots = definition
            .paths()
            .iter()
            .map(|endpoint| {
                let key = HealthKey::for_endpoint(endpoint, protocol);
                let exclusion = key
                    .path
                    .as_ref()
                    .map(|(pool, member)| self.index(pool, member))
                    .transpose()?;
                Ok(Slot {
                    key: Arc::new(key),
                    endpoint: None,
                    exclusion,
                    monitored: false,
                })
            })
            .collect::<Result<_, HealthError>>()?;
        Ok(Rotation {
            definition: definition.clone(),
            slots,
            cursor,
        })
    }
}

impl HealthRegistryState {
    fn building(&mut self) -> Result<&mut RegistryGraph, HealthError> {
        if self.graph.sealed {
            Err(HealthError::Binding)
        } else {
            Ok(&mut self.graph)
        }
    }

    pub(super) fn ready(&self) -> bool {
        self.graph.sealed && self.graph.monitored == self.records.len()
    }
}

impl EndpointHealthRegistry {
    /// Creates a generation registry requiring explicit declarations and sealing.
    /// The instance seed distributes initial cursors across the configured paths.
    ///
    /// 1. Bind the executor to [`Self::verifier`] for this snapshot.
    /// 2. Declare every physical member with [`Self::register_transport_member`].
    ///    Call [`Self::expect_endpoint`] for each reachable endpoint and protocol,
    ///    then [`Self::register_endpoint`] for every declared destination.
    /// 3. Call [`Self::seal`] to verify complete coverage. Before publishing the
    ///    generation or starting probes, copy compatible history from a distinct
    ///    predecessor with [`Self::carry_endpoint_record_from`]. The first
    ///    successful request reservation closes carry for the entire registry.
    /// 4. Publish the generation. Use [`Self::try_observe`] for nonblocking
    ///    status. [`Self::snapshot`] advances cooldowns and may emit events.
    ///    Rare [`Self::set_transport_member_excluded`] writes wait for the same
    ///    short registry lock as reservations. Keep lifecycle and control locks
    ///    outside that write. Request selection takes neither.
    #[must_use]
    pub fn for_snapshot(
        clock: Arc<dyn Clock>,
        observer: Arc<dyn EndpointHealthObserver>,
        snapshot: SnapshotIdentity,
        seed: [u8; 16],
    ) -> Self {
        Self {
            verifier: EndpointHealthVerifier::new(snapshot),
            clock,
            observer,
            state: Arc::new(Mutex::new(HealthRegistryState {
                graph: RegistryGraph {
                    seed,
                    ..RegistryGraph::default()
                },
                ..HealthRegistryState::default()
            })),
        }
    }

    /// Gives the executor a read-only handle to verify admission and probe permits.
    #[must_use]
    pub fn verifier(&self) -> EndpointHealthVerifier {
        self.verifier.clone()
    }

    /// Declares one generation-wide exclusion bit, including for unused members.
    ///
    /// # Errors
    ///
    /// Rejects duplicates, excessive declarations and changes outside activation.
    pub fn register_transport_member(
        &self,
        pool: &TransportPoolId,
        member: &TransportMemberId,
        excluded: bool,
    ) -> Result<(), HealthError> {
        let mut state = self.lock();
        let graph = state.building()?;
        if graph.excluded.len() >= MAX_TRANSPORT_MEMBERS
            || (graph.members.len() >= MAX_TRANSPORT_POOLS && !graph.members.contains_key(pool))
        {
            return Err(HealthError::RecordLimit);
        }
        let members = graph.members.entry(pool.clone()).or_default();
        if members.contains_key(member) {
            return Err(HealthError::DuplicateRecord);
        }
        if members.len() >= MAX_TRANSPORT_POOL_MEMBERS {
            return Err(HealthError::RecordLimit);
        }
        members.insert(member.clone(), graph.excluded.len());
        graph.excluded.push(excluded);
        Ok(())
    }

    /// Declares all destinations for a reachable logical endpoint and protocol.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent definitions, missing member declarations, duplicates,
    /// excessive expansion or changes outside activation.
    pub fn expect_endpoint(
        &self,
        definition: &DirectEndpointDefinition,
        protocol: HttpProtocol,
    ) -> Result<(), HealthError> {
        let mut state = self.lock();
        let graph = state.building()?;
        let existing = graph.rotations.get(definition.id());
        let additional = if let Some(rotations) = existing {
            if rotations.contains_key(&protocol) {
                return Err(HealthError::DuplicateRecord);
            }
            if rotations
                .values()
                .any(|rotation| &rotation.definition != definition)
            {
                return Err(HealthError::Binding);
            }
            0
        } else {
            definition.paths().len()
        };
        if graph.expanded + additional > MAX_DIRECT_CONNECT_ENDPOINTS {
            return Err(HealthError::RecordLimit);
        }
        let rotation = graph.rotation(definition, protocol)?;
        if let Some(pool) = definition.transport_pool() {
            graph
                .pools
                .entry(pool.id().clone())
                .or_insert_with(|| pool.clone());
        }
        graph.expanded += additional;
        graph
            .rotations
            .entry(definition.id().clone())
            .or_default()
            .insert(protocol, rotation);
        Ok(())
    }

    /// Registers a declared destination. Only fixed routes may opt out of monitoring.
    ///
    /// # Errors
    ///
    /// Rejects missing, inconsistent, duplicate or late registrations, invalid
    /// policies and any transport path without mandatory active proof.
    pub fn register_endpoint(
        &self,
        endpoint: NamedDirectConnectEndpoint,
        protocol: HttpProtocol,
        policy: Option<EndpointHealthPolicy>,
    ) -> Result<(), HealthError> {
        let policy = policy.map(EndpointHealthPolicy::validate).transpose()?;
        if endpoint.transport_pool_id().is_some()
            && !policy.as_ref().is_some_and(|p| {
                p.active_monitoring
                    && p.initial_eligibility == InitialEligibility::RequireHealthyProbe
            })
        {
            return Err(HealthError::InvalidPolicy);
        }
        let mut state = self.lock();
        let graph = state.building()?;
        let rotation = graph
            .rotations
            .get_mut(endpoint.id())
            .and_then(|rotations| rotations.get_mut(&protocol))
            .ok_or(HealthError::Binding)?;
        let index = rotation
            .definition
            .paths()
            .iter()
            .position(|declared| declared == &endpoint)
            .ok_or(HealthError::Binding)?;
        let slot = &mut rotation.slots[index];
        if slot.endpoint.is_some() {
            return Err(HealthError::DuplicateRecord);
        }
        let endpoint = Arc::new(endpoint);
        slot.endpoint = Some(Arc::clone(&endpoint));
        slot.monitored = policy.is_some();
        if let Some(policy) = policy {
            let record = HealthRecord::new(policy, endpoint, slot.exclusion);
            let key = Arc::clone(&slot.key);
            graph.monitored += 1;
            state.records.insert(key, record);
        }
        Ok(())
    }

    /// Closes registration, enabling request and probe reservations.
    ///
    /// # Errors
    ///
    /// Rejects an incomplete registry or a registry outside activation.
    pub fn seal(&self) -> Result<(), HealthError> {
        let mut state = self.lock();
        let graph = &state.graph;
        if graph.sealed || graph.monitored != state.records.len() {
            return Err(HealthError::Binding);
        }
        for rotation in graph.rotations.values().flat_map(BTreeMap::values) {
            for slot in &rotation.slots {
                if slot.endpoint.is_none()
                    || slot.monitored != state.records.contains_key(&slot.key)
                {
                    return Err(HealthError::Binding);
                }
            }
        }
        state.graph.sealed = true;
        Ok(())
    }

    /// Atomically changes one member's data admission across all logical endpoints.
    /// Already reserved requests and dedicated probes are unaffected.
    ///
    /// # Errors
    ///
    /// Returns a binding error for an unknown member or inactive registry.
    /// A concurrent reservation may delay the write until it releases the lock.
    pub fn set_transport_member_excluded(
        &self,
        pool: &TransportPoolId,
        member: &TransportMemberId,
        excluded: bool,
    ) -> Result<(), HealthError> {
        let mut state = self.lock();
        if !state.ready() {
            return Err(HealthError::Binding);
        }
        let graph = &mut state.graph;
        let index = graph.index(pool, member)?;
        *graph.excluded.get_mut(index).ok_or(HealthError::Binding)? = excluded;
        Ok(())
    }
}

impl EndpointHealthRegistry {
    /// Reports the active gate's absolute monotonic cooldown deadline, if any.
    /// This does not consume a probe permit or advance either health phase.
    ///
    /// # Errors
    ///
    /// Rejects an inactive registry or unknown or unmonitored probe destination.
    pub fn active_cooldown_until(
        &self,
        endpoint: &NamedDirectConnectEndpoint,
        protocol: HttpProtocol,
    ) -> Result<Option<u64>, HealthError> {
        let key = HealthKey::for_endpoint(endpoint, protocol);
        let state = self.lock();
        if !state.ready() {
            return Err(HealthError::Binding);
        }
        let record = state
            .records
            .get(&key)
            .filter(|record| {
                record.policy.active_monitoring && record.endpoint.as_ref() == endpoint
            })
            .ok_or(HealthError::Binding)?;
        Ok(match record.active.phase {
            CausePhase::Ejected { until } => Some(until),
            _ => None,
        })
    }

    /// Acquires a single active probe permit even if new data traffic is excluded.
    #[must_use]
    pub fn acquire_endpoint_probe(
        &self,
        endpoint: &NamedDirectConnectEndpoint,
        protocol: HttpProtocol,
    ) -> Option<ActiveProbePermit> {
        let key = HealthKey::for_endpoint(endpoint, protocol);
        let mut events = Vec::new();
        let mut state = self.lock();
        if !state.ready() {
            return None;
        }
        let record = state.records.get_mut(&key)?;
        if !record.policy.active_monitoring || record.endpoint.as_ref() != endpoint {
            return None;
        }
        record.advance(&key, self.clock.monotonic_millis(), &mut events);
        let result = if record.active.occupied
            || matches!(record.active.phase, CausePhase::Ejected { .. })
        {
            None
        } else {
            record.active.occupied = true;
            Some(ActiveProbePermit {
                verifier: self.verifier(),
                endpoint: Arc::clone(&record.endpoint),
                claimed: AtomicBool::new(false),
                state: Some(Arc::clone(&self.state)),
                observer: Arc::clone(&self.observer),
                key: Arc::new(key),
                revision: record.revision,
                clock: Arc::clone(&self.clock),
                completed: false,
            })
        };
        drop(state);
        self.emit(events);
        result
    }

    /// Copies compatible health history into a candidate generation before publication.
    /// The caller must separately check equivalence of external trust and probe inputs.
    /// Retain phases, streaks, probe evidence and absolute deadlines. The new
    /// generation owns independent permits, passive cycles and exclusion bits.
    /// A predecessor's in-flight work never occupies or mutates a candidate slot.
    /// Missing records or replaced destinations return `Ok(false)`.
    ///
    /// # Errors
    ///
    /// Rejects self-carry, any snapshot candidate that has admitted a request,
    /// incompatible policies or an active probe in the candidate.
    pub fn carry_endpoint_record_from(
        &self,
        predecessor: &Self,
        endpoint: &NamedDirectConnectEndpoint,
        protocol: HttpProtocol,
    ) -> Result<bool, HealthError> {
        let key = HealthKey::for_endpoint(endpoint, protocol);
        if Arc::ptr_eq(&self.state, &predecessor.state) {
            return Err(HealthError::IncompatibleCarry);
        }
        // Release the predecessor lock before entering the candidate. The
        // candidate's first reservation and this guard are mutually exclusive.
        let history = predecessor.lock().records.get(&key).cloned();
        let mut state = self.lock();
        if state.next_request > 0 {
            return Err(HealthError::IncompatibleCarry);
        }
        let (Some(mut history), Some(candidate)) = (history, state.records.get_mut(&key)) else {
            return Ok(false);
        };
        if history.endpoint.as_ref() != endpoint || candidate.endpoint.as_ref() != endpoint {
            return Ok(false);
        }
        if candidate.policy != history.policy || candidate.active.occupied {
            return Err(HealthError::IncompatibleCarry);
        }
        // The new graph may use a different member order or exclusion index.
        history.endpoint.clone_from(&candidate.endpoint);
        history.exclusion = candidate.exclusion;
        history.revision = candidate.revision;
        history.passive_cycle = Arc::new(());
        history.passive.occupied = false;
        history.active.occupied = false;
        *candidate = history;
        Ok(true)
    }
}
