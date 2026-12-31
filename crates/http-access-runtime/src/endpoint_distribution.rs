//! Deterministic endpoint-pool distribution and bounded soft affinity.

mod round_robin;

use round_robin::{Candidate, Schedule};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};

use hmac::{Hmac, KeyInit, Mac};
use http_access_types::{
    DirectEndpointId, EndpointPool, EndpointPoolId, HttpProtocol, MAX_DIRECT_CONNECT_ENDPOINTS,
    MAX_ENDPOINT_POOL_MEMBER_REFERENCES, MAX_ENDPOINT_POOLS, NamedDirectConnectEndpoint, StableId,
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::Clock;
use crate::endpoint_health::{EndpointHealthRegistry, RequestHealthPermit};

type HmacSha256 = Hmac<Sha256>;

const AFFINITY_DOMAIN_SUFFIX: &[u8] = b":endpoint-affinity:v1\0";
const ORDINARY_DOMAIN_SUFFIX: &[u8] = b":endpoint-ordinary:v1\0";
const RENDEZVOUS_DOMAIN_SUFFIX: &[u8] = b":endpoint-rendezvous:v1\0";
const MAX_AFFINITY_BYTES: usize = 128;
const MAX_POOL_WEIGHT: usize = 4_096;

/// Sanitized distribution failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum EndpointDistributionError {
    /// A checked input violated the frozen algorithm contract.
    #[error("invalid endpoint distribution input")]
    InvalidInput,
    /// No eligible pool member was available.
    #[error("endpoint pool unavailable")]
    Unavailable,
    /// An expected health binding was missing or inconsistent.
    #[error("endpoint health binding mismatch")]
    Binding,
    /// Every checked transport path was blocked.
    #[error("no usable transport path")]
    NoUsablePath,
    /// An otherwise usable passive recovery trial was already occupied.
    #[error("endpoint trial occupied")]
    TrialOccupied,
    /// The exact affinity cache bound contained only active entries.
    #[error("endpoint pool affinity capacity exhausted")]
    Capacity,
    /// The generation ordinary-request counter was exhausted.
    #[error("endpoint distribution counter exhausted")]
    CounterExhausted,
}

/// Fixed private affinity value accepted after product-private header parsing.
pub struct PrivateAffinityValue(Zeroizing<Box<[u8]>>);

impl PrivateAffinityValue {
    /// Checks the exact private affinity grammar.
    ///
    /// # Errors
    ///
    /// Rejects empty, overlength, non-ASCII, or non-token input.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, EndpointDistributionError> {
        let bytes = bytes.into();
        if bytes.is_empty()
            || bytes.len() > MAX_AFFINITY_BYTES
            || bytes.iter().any(|byte| {
                !byte.is_ascii_alphanumeric() && !matches!(byte, b'.' | b'_' | b'~' | b'-')
            })
        {
            return Err(EndpointDistributionError::InvalidInput);
        }
        Ok(Self(Zeroizing::new(bytes.into_boxed_slice())))
    }

    fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for PrivateAffinityValue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PrivateAffinityValue")
            .field("byte_length", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// Exact principal partition used by endpoint affinity.
pub enum AffinityPrincipal {
    /// Disabled or anonymous identity shares the explicit anonymous marker.
    Anonymous,
    /// Authenticated authority, canonical principal kind, and principal ID.
    Authenticated {
        /// Canonical authority bytes.
        authority: String,
        /// Existing `PrincipalKind::as_str()` spelling.
        kind: String,
        /// Authority-local principal ID.
        id: String,
    },
}

impl std::fmt::Debug for AffinityPrincipal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Anonymous => formatter.write_str("AffinityPrincipal::Anonymous"),
            Self::Authenticated { .. } => formatter.write_str("AffinityPrincipal::Authenticated"),
        }
    }
}

/// Checked product namespace used for hash protocol-domain separation.
pub struct EndpointDistributionNamespace(StableId);

impl EndpointDistributionNamespace {
    /// Checks and owns one stable protocol namespace.
    ///
    /// # Errors
    ///
    /// Rejects an invalid stable identifier.
    pub fn new(value: impl Into<String>) -> Result<Self, EndpointDistributionError> {
        StableId::new(value)
            .map(Self)
            .map_err(|_| EndpointDistributionError::InvalidInput)
    }

    fn as_bytes(&self) -> &[u8] {
        self.0.as_str().as_bytes()
    }
}

impl std::fmt::Debug for EndpointDistributionNamespace {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EndpointDistributionNamespace")
            .field("byte_length", &self.as_bytes().len())
            .finish_non_exhaustive()
    }
}

/// Generation hashing mode and checked protocol namespace.
///
/// Unkeyed SHA-256 provides deterministic routing without shared secret custody.
/// HMAC-SHA-256 additionally makes routing unpredictable without the key. All
/// cooperating instances must use the same mode, namespace, and key (if keyed).
/// Changing the mode or key remaps affinity assignments.
pub struct EndpointDistributionHasher {
    namespace: EndpointDistributionNamespace,
    key: Option<Zeroizing<[u8; 32]>>,
}

impl EndpointDistributionHasher {
    /// Owns one already-custody-checked 32-byte activation key.
    #[must_use]
    pub fn keyed(namespace: EndpointDistributionNamespace, bytes: [u8; 32]) -> Self {
        Self {
            namespace,
            key: Some(Zeroizing::new(bytes)),
        }
    }

    /// Selects deterministic SHA-256 with no secret material.
    #[must_use]
    pub const fn unkeyed(namespace: EndpointDistributionNamespace) -> Self {
        Self {
            namespace,
            key: None,
        }
    }

    fn start(&self, domain: &[u8]) -> Result<DistributionHash, EndpointDistributionError> {
        let mut hash = match &self.key {
            Some(key) => DistributionHash::Keyed(
                <HmacSha256 as KeyInit>::new_from_slice(key.as_ref())
                    .map_err(|_| EndpointDistributionError::InvalidInput)?,
            ),
            None => DistributionHash::Unkeyed(Sha256::new()),
        };
        hash.update(self.namespace.as_bytes());
        hash.update(domain);
        Ok(hash)
    }
}

impl std::fmt::Debug for EndpointDistributionHasher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EndpointDistributionHasher(<redacted>)")
    }
}

enum DistributionHash {
    Keyed(HmacSha256),
    Unkeyed(Sha256),
}

impl DistributionHash {
    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Keyed(hash) => Mac::update(hash, bytes),
            Self::Unkeyed(hash) => Digest::update(hash, bytes),
        }
    }

    fn finalize(self) -> [u8; 32] {
        match self {
            Self::Keyed(hash) => hash.finalize().into_bytes().into(),
            Self::Unkeyed(hash) => hash.finalize().into(),
        }
    }
}

/// Opaque affinity digest retained by the soft cache.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct AffinityDigest([u8; 32]);

impl std::fmt::Debug for AffinityDigest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AffinityDigest(<redacted>)")
    }
}

/// Computes the frozen canonical present-affinity digest.
///
/// # Errors
///
/// Rejects a pool or authenticated principal component that is not representable
/// by the `lp16` encoding.
pub fn canonical_affinity_digest(
    hasher: &EndpointDistributionHasher,
    pool_id: &EndpointPoolId,
    principal: &AffinityPrincipal,
    affinity: &PrivateAffinityValue,
) -> Result<AffinityDigest, EndpointDistributionError> {
    let mut subject = Vec::new();
    match principal {
        AffinityPrincipal::Anonymous => subject.push(0),
        AffinityPrincipal::Authenticated {
            authority,
            kind,
            id,
        } => {
            subject.push(1);
            push_lp16(&mut subject, authority.as_bytes())?;
            push_lp16(&mut subject, kind.as_bytes())?;
            push_lp16(&mut subject, id.as_bytes())?;
        }
    }
    let mut hash = hasher.start(AFFINITY_DOMAIN_SUFFIX)?;
    update_lp16(&mut hash, pool_id.as_str().as_bytes())?;
    update_lp16(&mut hash, &subject)?;
    hash.update(&[1]);
    update_lp16(&mut hash, affinity.bytes())?;
    let digest = hash.finalize();
    subject.zeroize();
    Ok(AffinityDigest(digest))
}

/// Generation-seeded, record-free ordinary request source.
pub struct OrdinaryRequestSource {
    seed: [u8; 16],
    counter: AtomicU64,
}

impl OrdinaryRequestSource {
    /// Creates a source with an activation-random seed and counter zero.
    #[must_use]
    pub const fn new(seed: [u8; 16]) -> Self {
        Self {
            seed,
            counter: AtomicU64::new(0),
        }
    }

    /// Produces one unique generation-local ordinary source.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointDistributionError::CounterExhausted`] instead of wrapping.
    pub fn next(
        &self,
        hasher: &EndpointDistributionHasher,
        pool_id: &EndpointPoolId,
    ) -> Result<[u8; 32], EndpointDistributionError> {
        let counter = self
            .counter
            .try_update(AtomicOrdering::Relaxed, AtomicOrdering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| EndpointDistributionError::CounterExhausted)?;
        let mut hash = hasher.start(ORDINARY_DOMAIN_SUFFIX)?;
        update_lp16(&mut hash, pool_id.as_str().as_bytes())?;
        hash.update(&self.seed);
        hash.update(&counter.to_be_bytes());
        Ok(hash.finalize())
    }
}

impl Drop for OrdinaryRequestSource {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl std::fmt::Debug for OrdinaryRequestSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OrdinaryRequestSource")
            .field("counter", &self.counter.load(AtomicOrdering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// Borrowed member facts consumed by the pure selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DistributionMember<'a> {
    /// Stable configured endpoint ID.
    pub endpoint_id: &'a DirectEndpointId,
    /// Explicit relative integer weight in `1..=100`.
    pub weight: u8,
    /// Monotonic drain start, when the member is draining.
    pub draining_since: Option<u64>,
}

impl DistributionMember<'_> {
    /// Observes remaining grace for existing affinity assignments without mutation.
    ///
    /// Returns `None` for a member that is not draining, and `Some(0)` once
    /// grace has expired. This is relevant only to cached hits;
    /// draining always excludes new assignments.
    #[must_use]
    pub fn drain_remaining_millis(self, now: u64, grace_millis: u64) -> Option<u64> {
        self.draining_since
            .map(|started| grace_millis.saturating_sub(now.saturating_sub(started)))
    }
}

/// Exact behavior when a preferred affinity assignment is unavailable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnavailablePolicy {
    /// Walk the stable ranking or rebind a soft assignment.
    NextEligible,
    /// Reject rather than move an established affinity assignment.
    Reject,
}

/// Safe selection provenance mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DistributionSelectionMode {
    /// Present-affinity weighted rendezvous.
    Affinity,
    /// Missing-affinity ordinary distribution.
    Ordinary,
    /// Existing unexpired cache assignment.
    CacheHit,
    /// New cache assignment, including one replacing an expired
    /// assignment.
    CacheMiss,
    /// Existing unexpired assignment moved after it became unavailable.
    Rebind,
}

/// One ranked endpoint and its winning ticket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RankedEndpoint {
    endpoint_id: DirectEndpointId,
    score: [u8; 32],
    ticket: u16,
}

impl RankedEndpoint {
    /// Returns the stable endpoint ID.
    #[must_use]
    pub const fn endpoint_id(&self) -> &DirectEndpointId {
        &self.endpoint_id
    }

    #[cfg(test)]
    fn score(&self) -> &[u8; 32] {
        &self.score
    }

    #[cfg(test)]
    const fn ticket(&self) -> u16 {
        self.ticket
    }
}

/// Computes the complete frozen weighted-rendezvous ranking.
///
/// # Errors
///
/// Rejects empty/duplicate members, invalid weights, or a total ticket bound
/// above 4096.
pub fn weighted_rendezvous_rank(
    hasher: &EndpointDistributionHasher,
    pool_id: &EndpointPoolId,
    source: &[u8; 32],
    members: &[DistributionMember<'_>],
) -> Result<Vec<RankedEndpoint>, EndpointDistributionError> {
    validate_members(members)?;
    let mut ranked = Vec::with_capacity(members.len());
    for member in members {
        let mut best_score = [0_u8; 32];
        let mut best_ticket = 0_u16;
        for ticket in 0..u16::from(member.weight) {
            let mut hash = hasher.start(RENDEZVOUS_DOMAIN_SUFFIX)?;
            hash.update(source);
            update_lp16(&mut hash, pool_id.as_str().as_bytes())?;
            update_lp16(&mut hash, member.endpoint_id.as_str().as_bytes())?;
            hash.update(&ticket.to_be_bytes());
            let score: [u8; 32] = hash.finalize();
            if ticket == 0 || score > best_score {
                best_score = score;
                best_ticket = ticket;
            }
        }
        ranked.push(RankedEndpoint {
            endpoint_id: member.endpoint_id.clone(),
            score: best_score,
            ticket: best_ticket,
        });
    }
    ranked.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then_with(|| left.endpoint_id.cmp(&right.endpoint_id))
            .then_with(|| left.ticket.cmp(&right.ticket))
    });
    Ok(ranked)
}

/// Shared settings for both stateful affinity selectors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AffinityCachePolicy {
    /// Exact entry capacity.
    pub capacity: usize,
    /// Idle expiration in monotonic milliseconds. An entry without active
    /// requests expires once it has been idle for at least this long.
    pub idle_ttl_millis: u64,
    /// Existing-assignment drain grace in monotonic milliseconds.
    pub drain_grace_millis: u64,
    /// Preferred-assignment unavailable behavior.
    pub unavailable: UnavailablePolicy,
}

impl AffinityCachePolicy {
    fn validate(self) -> Result<Self, EndpointDistributionError> {
        if !(1..=1_048_576).contains(&self.capacity)
            || !(1_000..=86_400_000).contains(&self.idle_ttl_millis)
            || self.drain_grace_millis > 86_400_000
        {
            return Err(EndpointDistributionError::InvalidInput);
        }
        Ok(self)
    }
}

#[derive(Debug)]
struct CacheEntry {
    endpoint_id: DirectEndpointId,
    active_count: u64,
    last_idle_at: u64,
    lineage: u64,
}

impl CacheEntry {
    fn is_expired(&self, now: u64, idle_ttl_millis: u64) -> bool {
        self.active_count == 0 && now.saturating_sub(self.last_idle_at) >= idle_ttl_millis
    }
}

#[derive(Debug)]
struct PoolCache {
    // Only round-robin assignments set these. Copy both positions under
    // the same lock as the digest mappings during compatible publication.
    cursors: Option<[usize; 2]>,
    policy: AffinityCachePolicy,
    entries: BTreeMap<AffinityDigest, CacheEntry>,
    // Exactly one key per idle pin. The digest breaks ties within a millisecond.
    idle: BTreeSet<(u64, AffinityDigest)>,
    entries_by_endpoint: BTreeMap<DirectEndpointId, usize>,
}

impl PoolCache {
    fn insert_entry(&mut self, digest: AffinityDigest, entry: CacheEntry) {
        self.remove_entry(&digest);
        if entry.active_count == 0 {
            self.idle.insert((entry.last_idle_at, digest.clone()));
        }
        *self
            .entries_by_endpoint
            .entry(entry.endpoint_id.clone())
            .or_default() += 1;
        self.entries.insert(digest, entry);
    }

    fn remove_entry(&mut self, digest: &AffinityDigest) {
        if let Some(entry) = self.entries.remove(digest) {
            if entry.active_count == 0 {
                self.idle.remove(&(entry.last_idle_at, digest.clone()));
            }
            decrement_retained_entries(&mut self.entries_by_endpoint, &entry.endpoint_id);
        }
    }

    fn remove_expired_entry(&mut self, digest: &AffinityDigest, now: u64) {
        if self
            .entries
            .get(digest)
            .is_some_and(|entry| entry.is_expired(now, self.policy.idle_ttl_millis))
        {
            self.remove_entry(digest);
        }
    }

    fn prune_idle(&mut self, now: u64) {
        while let Some((since, digest)) = self.idle.first()
            && now.saturating_sub(*since) >= self.policy.idle_ttl_millis
        {
            let digest = digest.clone();
            self.remove_entry(&digest);
        }
    }
}

fn decrement_retained_entries(
    entries_by_endpoint: &mut BTreeMap<DirectEndpointId, usize>,
    endpoint_id: &DirectEndpointId,
) {
    let count = entries_by_endpoint
        .get_mut(endpoint_id)
        .expect("retained cache entry has an endpoint count");
    *count -= 1;
    if *count == 0 {
        entries_by_endpoint.remove(endpoint_id);
    }
}

#[derive(Debug, Default)]
struct CoordinatorState {
    endpoint_activity: BTreeMap<DirectEndpointId, u64>,
    caches: BTreeMap<EndpointPoolId, PoolCache>,
    next_cache_lineage: u64,
}

/// Bounded generation-wide activity and retained affinity-cache occupancy.
///
/// Contains no affinity digests or principal information. Missing endpoints
/// and pools have zero activity and zero retained entries, respectively.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointActivityObservation {
    /// Active requests across all direct routes, pools and protocols in this
    /// generation; absent endpoint IDs have zero active requests.
    pub active_requests: BTreeMap<DirectEndpointId, u64>,
    /// Retained entries by initialized stateful pool and endpoint, including
    /// idle entries not yet pruned by selection. Missing endpoints have zero
    /// entries; empty pools have empty maps. These are neither users nor requests.
    pub cache_entries: BTreeMap<EndpointPoolId, BTreeMap<DirectEndpointId, usize>>,
}

/// Generation-global endpoint activity and soft-affinity coordinator.
pub struct EndpointActivityCoordinator {
    schedules: BTreeMap<EndpointPoolId, Schedule>,
    clock: Arc<dyn Clock>,
    state: Arc<Mutex<CoordinatorState>>,
}

impl EndpointActivityCoordinator {
    /// Creates an empty generation coordinator.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            schedules: BTreeMap::new(),
            state: Arc::new(Mutex::new(CoordinatorState::default())),
        }
    }

    /// Precomputes one pool's smooth weighted schedule before activation.
    /// Provide a fresh generation seed. Compatible reloads retain each
    /// protocol's position together with the cached assignments.
    ///
    /// # Errors
    ///
    /// Rejects other policy kinds, duplicate or already used pools and
    /// registrations beyond the pool or membership limits.
    pub fn register_round_robin(
        &mut self,
        pool: &EndpointPool,
        seed: [u8; 16],
    ) -> Result<(), EndpointDistributionError> {
        if self.schedules.contains_key(pool.id()) || self.lock().caches.contains_key(pool.id()) {
            return Err(EndpointDistributionError::InvalidInput);
        }
        if self.schedules.len() >= MAX_ENDPOINT_POOLS
            || self.schedules.values().map(Schedule::len).sum::<usize>() + pool.members().len()
                > MAX_ENDPOINT_POOL_MEMBER_REFERENCES
        {
            return Err(EndpointDistributionError::Capacity);
        }
        self.schedules
            .insert(pool.id().clone(), Schedule::new(pool, seed)?);
        Ok(())
    }

    /// Admits an exact direct endpoint into generation-global activity accounting.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointDistributionError::Capacity`] if an untrusted caller
    /// attempts to exceed the generation endpoint bound.
    pub fn admit_direct(
        &self,
        endpoint_id: &DirectEndpointId,
    ) -> Result<EndpointActivityPermit, EndpointDistributionError> {
        let mut state = self.lock();
        increment_activity(&mut state, endpoint_id)?;
        Ok(EndpointActivityPermit::new(
            Arc::clone(&self.state),
            Arc::clone(&self.clock),
            endpoint_id.clone(),
            None,
        ))
    }

    /// Selects one weighted-rendezvous endpoint and atomically acquires health
    /// plus generation-global activity permits.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, counter, or availability failure.
    #[allow(clippy::too_many_arguments)]
    pub fn select_weighted(
        &self,
        hasher: &EndpointDistributionHasher,
        ordinary: &OrdinaryRequestSource,
        health: &EndpointHealthRegistry,
        protocol: HttpProtocol,
        pool_id: &EndpointPoolId,
        members: &[DistributionMember<'_>],
        affinity: Option<&AffinityDigest>,
        unavailable: UnavailablePolicy,
    ) -> Result<EndpointSelection, EndpointDistributionError> {
        if self.schedules.contains_key(pool_id) {
            return Err(EndpointDistributionError::InvalidInput);
        }
        let source = match affinity {
            Some(digest) => digest.0,
            None => ordinary.next(hasher, pool_id)?,
        };
        let ranking = weighted_rendezvous_rank(hasher, pool_id, &source, members)?;
        health.with_reservations(|batch| {
            let has_preferred = affinity.is_some();
            for (index, ranked) in ranking.iter().enumerate() {
                let member = member_by_id(members, ranked.endpoint_id())?;
                if member.draining_since.is_some() {
                    if has_preferred && index == 0 && unavailable == UnavailablePolicy::Reject {
                        return Err(batch.rejection());
                    }
                    continue;
                }
                if !batch.reserve(member.endpoint_id, protocol)? {
                    if has_preferred && index == 0 && unavailable == UnavailablePolicy::Reject {
                        return Err(batch.rejection());
                    }
                    continue;
                }
                let health = batch.take()?;
                let activity = self.admit_direct(member.endpoint_id)?;
                return Ok(EndpointSelection {
                    endpoint_id: member.endpoint_id.clone(),
                    fallback_rank: index,
                    fallback_due_to_health_or_drain: index > 0,
                    mode: if affinity.is_some() {
                        DistributionSelectionMode::Affinity
                    } else {
                        DistributionSelectionMode::Ordinary
                    },
                    activity,
                    health,
                });
            }
            Err(batch.exhausted(members.len()))
        })
    }

    /// Selects a load-aware endpoint, preserving or creating a bounded affinity
    /// assignment when a digest is present.
    ///
    /// An existing assignment remains a cache hit while it has active requests
    /// or has been idle for less than the policy's idle TTL. Selection removes
    /// an assignment idle for at least that TTL and makes a new
    /// [`DistributionSelectionMode::CacheMiss`] assignment. Expiry is not a
    /// fallback: the expired assignment neither sets
    /// [`EndpointSelection::fallback_due_to_health_or_drain`] nor triggers
    /// [`UnavailablePolicy::Reject`].
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, availability, or exact-capacity failure.
    #[allow(clippy::too_many_arguments)]
    pub fn select_load_aware(
        &self,
        hasher: &EndpointDistributionHasher,
        ordinary: &OrdinaryRequestSource,
        health: &EndpointHealthRegistry,
        protocol: HttpProtocol,
        pool_id: &EndpointPoolId,
        members: &[DistributionMember<'_>],
        affinity: Option<&AffinityDigest>,
        policy: AffinityCachePolicy,
    ) -> Result<EndpointSelection, EndpointDistributionError> {
        if self.schedules.contains_key(pool_id) {
            return Err(EndpointDistributionError::InvalidInput);
        }
        validate_members(members)?;
        self.select_cached(
            hasher, ordinary, health, protocol, pool_id, members, affinity, policy, None,
        )
    }

    /// Selects a member of a registered weighted round-robin affinity pool.
    ///
    /// Hits retain their endpoint. New or replacement pins advance one
    /// protocol's position on commitment. Requests without affinity use
    /// projected active load and leave both positions unchanged.
    ///
    /// # Errors
    ///
    /// Rejects missing registrations, mismatched members or settings,
    /// unavailable destinations and exhausted capacity.
    #[allow(clippy::too_many_arguments)]
    pub fn select_round_robin(
        &self,
        hasher: &EndpointDistributionHasher,
        ordinary: &OrdinaryRequestSource,
        health: &EndpointHealthRegistry,
        protocol: HttpProtocol,
        pool_id: &EndpointPoolId,
        members: &[DistributionMember<'_>],
        affinity: Option<&AffinityDigest>,
        policy: AffinityCachePolicy,
    ) -> Result<EndpointSelection, EndpointDistributionError> {
        let schedule = self
            .schedules
            .get(pool_id)
            .ok_or(EndpointDistributionError::InvalidInput)?;
        let members = schedule.bind(members, policy)?;
        self.select_cached(
            hasher,
            ordinary,
            health,
            protocol,
            pool_id,
            &members,
            affinity,
            policy,
            Some(schedule),
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn select_cached(
        &self,
        hasher: &EndpointDistributionHasher,
        ordinary: &OrdinaryRequestSource,
        health: &EndpointHealthRegistry,
        protocol: HttpProtocol,
        pool_id: &EndpointPoolId,
        members: &[DistributionMember<'_>],
        affinity: Option<&AffinityDigest>,
        policy: AffinityCachePolicy,
        schedule: Option<&Schedule>,
    ) -> Result<EndpointSelection, EndpointDistributionError> {
        let policy = policy.validate()?;
        health.with_reservations(|batch| {
            // Take the reservation before charging activity or installing a pin.
            // Declare it before the guard so an early error releases state
            // before dropping a provisional recovery trial.
            let health;
            let mut state = self.lock();
            let now = self.clock.monotonic_millis();
            ensure_cache(&mut state, pool_id, policy)?;

            let mut fallback_due_to_health_or_drain = false;
            let mut failed_hit = None;
            if let Some(digest) = affinity {
                let cache = state
                    .caches
                    .get_mut(pool_id)
                    .ok_or(EndpointDistributionError::InvalidInput)?;
                // An expired assignment is no longer established; the digest is
                // assigned below exactly as if it had no entry.
                cache.remove_expired_entry(digest, now);
                let hit_endpoint = cache
                    .entries
                    .get(digest)
                    .map(|entry| entry.endpoint_id.clone());
                if let Some(endpoint_id) = hit_endpoint {
                    let configured_member = members
                        .iter()
                        .find(|member| member.endpoint_id == &endpoint_id);
                    if let Some(member) = configured_member {
                        if drain_allows_hit(*member, now, policy.drain_grace_millis)
                            && batch.reserve(member.endpoint_id, protocol)?
                        {
                            health = batch.take()?;
                            let lineage =
                                admit_cached(&mut state, pool_id, digest, member.endpoint_id)?;
                            return Ok(EndpointSelection {
                                endpoint_id: member.endpoint_id.clone(),
                                fallback_rank: 0,
                                fallback_due_to_health_or_drain: false,
                                mode: DistributionSelectionMode::CacheHit,
                                activity: EndpointActivityPermit::new(
                                    Arc::clone(&self.state),
                                    Arc::clone(&self.clock),
                                    member.endpoint_id.clone(),
                                    Some((pool_id.clone(), digest.clone(), lineage)),
                                ),
                                health,
                            });
                        }
                        fallback_due_to_health_or_drain = true;
                        failed_hit = Some(member.endpoint_id);
                    }
                    if policy.unavailable == UnavailablePolicy::Reject {
                        return Err(batch.rejection());
                    }
                }
            }

            let reserve = |member: DistributionMember<'_>| {
                if member.draining_since.is_some() || failed_hit == Some(member.endpoint_id) {
                    Ok(false)
                } else {
                    batch.reserve(member.endpoint_id, protocol)
                }
            };
            let choice = if let (Some(rotation), Some(_)) = (schedule, affinity) {
                rotation.choose(
                    members,
                    state.caches[pool_id].cursors,
                    protocol,
                    failed_hit,
                    reserve,
                )?
            } else {
                let source = match affinity {
                    Some(digest) => digest.0,
                    None => ordinary.next(hasher, pool_id)?,
                };
                least_active(&state, hasher, pool_id, &source, members, reserve)?
            };
            let Some(Candidate {
                member,
                rank,
                cursors,
            }) = choice
            else {
                return Err(batch.exhausted(members.len()));
            };
            fallback_due_to_health_or_drain |= rank > 0;
            health = batch.take()?;
            ensure_activity_capacity(&state, member.endpoint_id)?;
            let (mode, cache_key) = if let Some(digest) = affinity {
                let had_entry = state
                    .caches
                    .get(pool_id)
                    .is_some_and(|cache| cache.entries.contains_key(digest));
                if state.next_cache_lineage == u64::MAX {
                    return Err(EndpointDistributionError::CounterExhausted);
                }
                prepare_cache_insert(&mut state, pool_id, digest, now)?;
                let lineage = next_cache_lineage(&mut state)?;
                let cache = state
                    .caches
                    .get_mut(pool_id)
                    .ok_or(EndpointDistributionError::InvalidInput)?;
                cache.insert_entry(
                    digest.clone(),
                    CacheEntry {
                        endpoint_id: member.endpoint_id.clone(),
                        active_count: 1,
                        last_idle_at: now,
                        lineage,
                    },
                );
                cache.cursors = cursors;
                let mode = if had_entry {
                    DistributionSelectionMode::Rebind
                } else {
                    DistributionSelectionMode::CacheMiss
                };
                (mode, Some((pool_id.clone(), digest.clone(), lineage)))
            } else {
                (DistributionSelectionMode::Ordinary, None)
            };
            increment_activity(&mut state, member.endpoint_id)?;
            Ok(EndpointSelection {
                endpoint_id: member.endpoint_id.clone(),
                fallback_rank: rank,
                fallback_due_to_health_or_drain,
                mode,
                activity: EndpointActivityPermit::new(
                    Arc::clone(&self.state),
                    Arc::clone(&self.clock),
                    member.endpoint_id.clone(),
                    cache_key,
                ),
                health,
            })
        })
    }

    /// Returns the current generation-global active count for one exact endpoint.
    #[must_use]
    pub fn active_requests(&self, endpoint_id: &DirectEndpointId) -> u64 {
        self.lock()
            .endpoint_activity
            .get(endpoint_id)
            .copied()
            .unwrap_or(0)
    }

    /// Returns the current retained entry count for one pool cache.
    #[must_use]
    pub fn cache_entries(&self, pool_id: &EndpointPoolId) -> usize {
        self.lock()
            .caches
            .get(pool_id)
            .map_or(0, |cache| cache.entries.len())
    }

    /// Tries to observe bounded activity without refreshing or pruning caches.
    ///
    /// Returns `None` immediately on mutex contention or poisoning, or when
    /// active endpoint, initialized pool, or total pool/endpoint summary counts
    /// exceed their respective caller-supplied bounds. All bounds are checked
    /// before cloning. Work is proportional to endpoints, pools and their cache
    /// summaries, never individual affinity entries.
    #[must_use]
    pub fn try_observe(
        &self,
        max_endpoints: usize,
        max_pools: usize,
        max_cache_members: usize,
    ) -> Option<EndpointActivityObservation> {
        let state = self.state.try_lock().ok()?;
        if state.endpoint_activity.len() > max_endpoints || state.caches.len() > max_pools {
            return None;
        }
        let cache_members = state.caches.values().try_fold(0_usize, |count, cache| {
            count.checked_add(cache.entries_by_endpoint.len())
        })?;
        if cache_members > max_cache_members {
            return None;
        }
        Some(EndpointActivityObservation {
            active_requests: state.endpoint_activity.clone(),
            cache_entries: state
                .caches
                .iter()
                .map(|(pool_id, cache)| (pool_id.clone(), cache.entries_by_endpoint.clone()))
                .collect(),
        })
    }

    /// Carries one predecessor pool's bounded soft-affinity cache into this
    /// fresh candidate coordinator.
    ///
    /// Copies unexpired assignments and idle ages. Matching round-robin
    /// schedules also carry their per-protocol positions. An algorithm-only
    /// change between stateful selectors starts a fresh schedule.
    /// Active counts, endpoint-global activity, permit ownership, and
    /// cache lineages are reset. An entry active in the predecessor becomes
    /// idle at `published_at`; an already-idle entry retains its absolute idle
    /// timestamp. Entries already expired at publication are omitted.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation or capacity error when the policy is
    /// invalid, differs from an existing predecessor cache policy, the
    /// candidate pool cache is not fresh, or an exact bound would be exceeded.
    pub fn carry_soft_cache_from(
        &self,
        predecessor: &Self,
        pool_id: &EndpointPoolId,
        policy: AffinityCachePolicy,
        published_at: u64,
    ) -> Result<usize, EndpointDistributionError> {
        let policy = policy.validate()?;
        if Arc::ptr_eq(&self.state, &predecessor.state) {
            return Err(EndpointDistributionError::InvalidInput);
        }
        let new = self.schedules.get(pool_id);
        let old = predecessor.schedules.get(pool_id);
        if new.is_some_and(|s| s.policy != policy)
            || old.is_some_and(|s| s.policy != policy)
            || new.zip(old).is_some_and(|(a, b)| !a.compatible(b))
        {
            return Err(EndpointDistributionError::InvalidInput);
        }
        let (carried, cursors) = {
            let predecessor_state = predecessor.lock();
            match predecessor_state.caches.get(pool_id) {
                Some(cache) if cache.policy != policy => {
                    return Err(EndpointDistributionError::InvalidInput);
                }
                Some(cache) => (
                    cache
                        .entries
                        .iter()
                        .filter_map(|(digest, entry)| {
                            let last_idle_at = if entry.active_count == 0 {
                                entry.last_idle_at
                            } else {
                                published_at
                            };
                            (published_at.saturating_sub(last_idle_at) < policy.idle_ttl_millis)
                                .then(|| (digest.clone(), entry.endpoint_id.clone(), last_idle_at))
                        })
                        .collect::<Vec<_>>(),
                    cache.cursors,
                ),
                None => (Vec::new(), None),
            }
        };
        if carried.len() > policy.capacity {
            return Err(EndpointDistributionError::Capacity);
        }
        if let Some(schedule) = new
            && old.is_none()
            && carried.iter().any(|(_, id, _)| !schedule.contains(id))
        {
            return Err(EndpointDistributionError::InvalidInput);
        }
        let carried_count = carried.len();
        let mut state = self.lock();
        // Fail before changing the candidate if any lineage would overflow.
        state
            .next_cache_lineage
            .checked_add(carried_count as u64)
            .ok_or(EndpointDistributionError::CounterExhausted)?;
        ensure_cache(&mut state, pool_id, policy)?;
        if state
            .caches
            .get(pool_id)
            .is_some_and(|cache| !cache.entries.is_empty() || cache.cursors.is_some())
        {
            return Err(EndpointDistributionError::InvalidInput);
        }
        if new.is_some() && old.is_some() {
            state
                .caches
                .get_mut(pool_id)
                .ok_or(EndpointDistributionError::InvalidInput)?
                .cursors = cursors;
        }
        for (digest, endpoint_id, last_idle_at) in carried {
            let lineage = next_cache_lineage(&mut state)?;
            let cache = state
                .caches
                .get_mut(pool_id)
                .ok_or(EndpointDistributionError::InvalidInput)?;
            cache.insert_entry(
                digest,
                CacheEntry {
                    endpoint_id,
                    active_count: 0,
                    last_idle_at,
                    lineage,
                },
            );
        }
        Ok(carried_count)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CoordinatorState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl std::fmt::Debug for EndpointActivityCoordinator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.lock();
        formatter
            .debug_struct("EndpointActivityCoordinator")
            .field("endpoint_count", &state.endpoint_activity.len())
            .field("pool_cache_count", &state.caches.len())
            .finish_non_exhaustive()
    }
}

/// Selected endpoint plus request-lifetime activity and health authorities.
pub struct EndpointSelection {
    endpoint_id: DirectEndpointId,
    fallback_rank: usize,
    fallback_due_to_health_or_drain: bool,
    mode: DistributionSelectionMode,
    activity: EndpointActivityPermit,
    health: RequestHealthPermit,
}

impl EndpointSelection {
    /// Returns the exact selected endpoint ID.
    #[must_use]
    pub const fn endpoint_id(&self) -> &DirectEndpointId {
        &self.endpoint_id
    }

    /// Returns the exact reserved destination in a snapshot registry.
    #[must_use]
    pub fn endpoint(&self) -> &NamedDirectConnectEndpoint {
        self.health.endpoint()
    }

    /// Returns the zero-based rank used by the selected policy.
    #[must_use]
    pub const fn fallback_rank(&self) -> usize {
        self.fallback_rank
    }

    /// Reports whether health or drain state caused the policy to skip a
    /// preferred endpoint or abandon an existing assignment.
    #[must_use]
    pub const fn fallback_due_to_health_or_drain(&self) -> bool {
        self.fallback_due_to_health_or_drain
    }

    /// Returns safe selection provenance.
    #[must_use]
    pub const fn mode(&self) -> DistributionSelectionMode {
        self.mode
    }

    /// Splits the exact request-lifetime activity and passive health permits.
    #[must_use]
    pub fn into_permits(self) -> (EndpointActivityPermit, RequestHealthPermit) {
        (self.activity, self.health)
    }
}

impl std::fmt::Debug for EndpointSelection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EndpointSelection")
            .field("endpoint_id", &self.endpoint_id)
            .field("fallback_rank", &self.fallback_rank)
            .field(
                "fallback_due_to_health_or_drain",
                &self.fallback_due_to_health_or_drain,
            )
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

/// RAII permit contributing to generation-global endpoint activity.
pub struct EndpointActivityPermit {
    state: Arc<Mutex<CoordinatorState>>,
    clock: Arc<dyn Clock>,
    endpoint_id: DirectEndpointId,
    cache_key: Option<(EndpointPoolId, AffinityDigest, u64)>,
}

impl EndpointActivityPermit {
    fn new(
        state: Arc<Mutex<CoordinatorState>>,
        clock: Arc<dyn Clock>,
        endpoint_id: DirectEndpointId,
        cache_key: Option<(EndpointPoolId, AffinityDigest, u64)>,
    ) -> Self {
        Self {
            state,
            clock,
            endpoint_id,
            cache_key,
        }
    }
}

impl Drop for EndpointActivityPermit {
    fn drop(&mut self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let remove_activity =
            if let Some(active) = state.endpoint_activity.get_mut(&self.endpoint_id) {
                *active = active.saturating_sub(1);
                *active == 0
            } else {
                false
            };
        if remove_activity {
            state.endpoint_activity.remove(&self.endpoint_id);
        }
        if let Some((pool_id, digest, lineage)) = &self.cache_key
            && let Some(cache) = state.caches.get_mut(pool_id)
            && let Some(entry) = cache.entries.get_mut(digest)
            && entry.lineage == *lineage
        {
            entry.active_count = entry.active_count.saturating_sub(1);
            if entry.active_count == 0 {
                entry.last_idle_at = self.clock.monotonic_millis();
                cache.idle.insert((entry.last_idle_at, digest.clone()));
            }
        }
    }
}

impl std::fmt::Debug for EndpointActivityPermit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EndpointActivityPermit")
            .field("endpoint_id", &self.endpoint_id)
            .field("cached", &self.cache_key.is_some())
            .finish_non_exhaustive()
    }
}

fn validate_members(members: &[DistributionMember<'_>]) -> Result<(), EndpointDistributionError> {
    if members.is_empty() || members.len() > 64 {
        return Err(EndpointDistributionError::InvalidInput);
    }
    let mut ids = BTreeSet::new();
    let mut weight_sum = 0_usize;
    for member in members {
        if !(1..=100).contains(&member.weight) {
            return Err(EndpointDistributionError::InvalidInput);
        }
        if !ids.insert(member.endpoint_id) {
            return Err(EndpointDistributionError::InvalidInput);
        }
        weight_sum = weight_sum
            .checked_add(usize::from(member.weight))
            .ok_or(EndpointDistributionError::InvalidInput)?;
    }
    if weight_sum > MAX_POOL_WEIGHT {
        return Err(EndpointDistributionError::InvalidInput);
    }
    Ok(())
}

fn member_by_id<'a>(
    members: &'a [DistributionMember<'a>],
    endpoint_id: &DirectEndpointId,
) -> Result<&'a DistributionMember<'a>, EndpointDistributionError> {
    members
        .iter()
        .find(|member| member.endpoint_id == endpoint_id)
        .ok_or(EndpointDistributionError::InvalidInput)
}

fn increment_activity(
    state: &mut CoordinatorState,
    endpoint_id: &DirectEndpointId,
) -> Result<(), EndpointDistributionError> {
    if !state.endpoint_activity.contains_key(endpoint_id)
        && state.endpoint_activity.len() >= MAX_DIRECT_CONNECT_ENDPOINTS
    {
        return Err(EndpointDistributionError::Capacity);
    }
    let active = state
        .endpoint_activity
        .entry(endpoint_id.clone())
        .or_default();
    *active = active.saturating_add(1);
    Ok(())
}

fn ensure_activity_capacity(
    state: &CoordinatorState,
    endpoint_id: &DirectEndpointId,
) -> Result<(), EndpointDistributionError> {
    if !state.endpoint_activity.contains_key(endpoint_id)
        && state.endpoint_activity.len() >= MAX_DIRECT_CONNECT_ENDPOINTS
    {
        return Err(EndpointDistributionError::Capacity);
    }
    Ok(())
}

fn ensure_cache(
    state: &mut CoordinatorState,
    pool_id: &EndpointPoolId,
    policy: AffinityCachePolicy,
) -> Result<(), EndpointDistributionError> {
    match state.caches.get(pool_id) {
        Some(cache) if cache.policy != policy => Err(EndpointDistributionError::InvalidInput),
        Some(_) => Ok(()),
        None => {
            if state.caches.len() >= MAX_ENDPOINT_POOLS {
                return Err(EndpointDistributionError::Capacity);
            }
            state.caches.insert(
                pool_id.clone(),
                PoolCache {
                    cursors: None,
                    policy,
                    entries: BTreeMap::new(),
                    idle: BTreeSet::new(),
                    entries_by_endpoint: BTreeMap::new(),
                },
            );
            Ok(())
        }
    }
}

fn admit_cached(
    state: &mut CoordinatorState,
    pool_id: &EndpointPoolId,
    digest: &AffinityDigest,
    endpoint_id: &DirectEndpointId,
) -> Result<u64, EndpointDistributionError> {
    let (matches_endpoint, lineage) = state
        .caches
        .get(pool_id)
        .and_then(|cache| cache.entries.get(digest))
        .map(|entry| (entry.endpoint_id == *endpoint_id, entry.lineage))
        .ok_or(EndpointDistributionError::InvalidInput)?;
    if !matches_endpoint {
        return Err(EndpointDistributionError::InvalidInput);
    }
    increment_activity(state, endpoint_id)?;
    let cache = state
        .caches
        .get_mut(pool_id)
        .expect("cache checked before activity admission");
    let entry = cache
        .entries
        .get_mut(digest)
        .expect("entry checked before activity admission");
    if entry.active_count == 0 {
        cache.idle.remove(&(entry.last_idle_at, digest.clone()));
    }
    entry.active_count = entry.active_count.saturating_add(1);
    Ok(lineage)
}

fn prepare_cache_insert(
    state: &mut CoordinatorState,
    pool_id: &EndpointPoolId,
    digest: &AffinityDigest,
    now: u64,
) -> Result<(), EndpointDistributionError> {
    let cache = state
        .caches
        .get_mut(pool_id)
        .ok_or(EndpointDistributionError::InvalidInput)?;
    if cache.entries.contains_key(digest) {
        return Ok(());
    }
    cache.prune_idle(now);
    if cache.entries.len() < cache.policy.capacity {
        return Ok(());
    }
    let victim = cache
        .idle
        .first()
        .map(|(_, digest)| digest.clone())
        .ok_or(EndpointDistributionError::Capacity)?;
    cache.remove_entry(&victim);
    Ok(())
}

fn drain_allows_hit(member: DistributionMember<'_>, now: u64, grace: u64) -> bool {
    member
        .draining_since
        .is_none_or(|started| now.saturating_sub(started) < grace)
}

fn least_active<'a>(
    state: &CoordinatorState,
    hasher: &EndpointDistributionHasher,
    pool_id: &EndpointPoolId,
    source: &[u8; 32],
    members: &[DistributionMember<'a>],
    mut reserve: impl FnMut(DistributionMember<'a>) -> Result<bool, EndpointDistributionError>,
) -> Result<Option<Candidate<'a>>, EndpointDistributionError> {
    let rendezvous = weighted_rendezvous_rank(hasher, pool_id, source, members)?;
    let rank_by_endpoint: BTreeMap<&DirectEndpointId, usize> = rendezvous
        .iter()
        .enumerate()
        .map(|(rank, endpoint)| (endpoint.endpoint_id(), rank))
        .collect();
    let mut candidates = members.to_vec();
    candidates.sort_by(|left, right| {
        compare_projected_load(state, left, right).then_with(|| {
            rank_by_endpoint[left.endpoint_id].cmp(&rank_by_endpoint[right.endpoint_id])
        })
    });
    for (rank, member) in candidates.into_iter().enumerate() {
        if reserve(member)? {
            return Ok(Some(Candidate {
                member,
                rank,
                cursors: None,
            }));
        }
    }
    Ok(None)
}

fn compare_projected_load(
    state: &CoordinatorState,
    left: &DistributionMember<'_>,
    right: &DistributionMember<'_>,
) -> Ordering {
    let left_active = state
        .endpoint_activity
        .get(left.endpoint_id)
        .copied()
        .unwrap_or(0);
    let right_active = state
        .endpoint_activity
        .get(right.endpoint_id)
        .copied()
        .unwrap_or(0);
    let left_cross = u128::from(left_active.saturating_add(1)) * u128::from(right.weight);
    let right_cross = u128::from(right_active.saturating_add(1)) * u128::from(left.weight);
    left_cross.cmp(&right_cross)
}

fn next_cache_lineage(state: &mut CoordinatorState) -> Result<u64, EndpointDistributionError> {
    state.next_cache_lineage = state
        .next_cache_lineage
        .checked_add(1)
        .ok_or(EndpointDistributionError::CounterExhausted)?;
    Ok(state.next_cache_lineage)
}

fn push_lp16(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), EndpointDistributionError> {
    let length = u16::try_from(bytes.len()).map_err(|_| EndpointDistributionError::InvalidInput)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

fn update_lp16(hash: &mut DistributionHash, bytes: &[u8]) -> Result<(), EndpointDistributionError> {
    let length = u16::try_from(bytes.len()).map_err(|_| EndpointDistributionError::InvalidInput)?;
    hash.update(&length.to_be_bytes());
    hash.update(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    mod round_robin;

    use std::future;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::BoxFuture;
    use crate::endpoint_health::NoopEndpointHealthObserver;

    struct FakeClock(AtomicU64);

    impl FakeClock {
        fn new(now: u64) -> Self {
            Self(AtomicU64::new(now))
        }

        fn advance(&self, millis: u64) {
            self.0.fetch_add(millis, Ordering::SeqCst);
        }
    }

    impl Clock for FakeClock {
        fn monotonic_millis(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }

        fn unix_millis(&self) -> u64 {
            self.monotonic_millis()
        }

        fn sleep_until(&self, _deadline_millis: u64) -> BoxFuture<'static, ()> {
            Box::pin(future::ready(()))
        }
    }

    struct MemberIds {
        alpha: DirectEndpointId,
        beta: DirectEndpointId,
        gamma: DirectEndpointId,
    }

    fn member_ids() -> MemberIds {
        MemberIds {
            alpha: DirectEndpointId::new("alpha").unwrap(),
            beta: DirectEndpointId::new("beta").unwrap(),
            gamma: DirectEndpointId::new("gamma").unwrap(),
        }
    }

    fn fixed_registry(clock: Arc<dyn Clock>) -> EndpointHealthRegistry {
        use http_access_types::{
            CanonicalHost, DirectConnectEndpoint, DirectEndpointDefinition,
            DirectEndpointTransport, SnapshotIdentity,
        };
        let registry = EndpointHealthRegistry::for_snapshot(
            clock,
            Arc::new(NoopEndpointHealthObserver),
            SnapshotIdentity::new(),
            [7; 16],
        );
        let ids = member_ids();
        for id in [ids.alpha, ids.beta, ids.gamma] {
            let address = DirectConnectEndpoint::new(
                CanonicalHost::new(format!("{}.example", id.as_str())).unwrap(),
                std::num::NonZeroU16::new(443).unwrap(),
            )
            .unwrap();
            let definition =
                DirectEndpointDefinition::fixed(id, address, DirectEndpointTransport::Https, None);
            for protocol in [HttpProtocol::Http1, HttpProtocol::Http2] {
                registry.expect_endpoint(&definition, protocol).unwrap();
                registry
                    .register_endpoint(definition.paths()[0].clone(), protocol, None)
                    .unwrap();
            }
        }
        registry.seal().unwrap();
        registry
    }

    fn members(ids: &MemberIds) -> [DistributionMember<'_>; 3] {
        [
            DistributionMember {
                endpoint_id: &ids.alpha,
                weight: 1,
                draining_since: None,
            },
            DistributionMember {
                endpoint_id: &ids.beta,
                weight: 2,
                draining_since: None,
            },
            DistributionMember {
                endpoint_id: &ids.gamma,
                weight: 3,
                draining_since: None,
            },
        ]
    }

    fn pool(value: &str) -> EndpointPoolId {
        EndpointPoolId::new(value).unwrap()
    }

    fn key(bytes: [u8; 32]) -> EndpointDistributionHasher {
        EndpointDistributionHasher::keyed(
            EndpointDistributionNamespace::new("access-runtime").unwrap(),
            bytes,
        )
    }

    fn decode_hex(value: &str) -> [u8; 32] {
        let mut output = [0_u8; 32];
        for (index, byte) in output.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap();
        }
        output
    }

    #[test]
    fn frozen_affinity_and_weighted_rendezvous_vector_is_exact() {
        let key = key(std::array::from_fn(|index| u8::try_from(index).unwrap()));
        let pool = pool("llm_pool");
        let ids = member_ids();
        let affinity = PrivateAffinityValue::new(b"session-123".to_vec()).unwrap();
        let principal = AffinityPrincipal::Authenticated {
            authority: "authority-a".to_owned(),
            kind: "service_account".to_owned(),
            id: "agent-7".to_owned(),
        };
        let digest = canonical_affinity_digest(&key, &pool, &principal, &affinity).unwrap();
        assert_eq!(
            digest.0,
            decode_hex("a3b69e44b29c3218403a4d3260808c37c93179108e7d6800dc2b88443eac4055")
        );
        let ranking = weighted_rendezvous_rank(&key, &pool, &digest.0, &members(&ids)).unwrap();
        assert_eq!(
            ranking
                .iter()
                .map(RankedEndpoint::endpoint_id)
                .collect::<Vec<_>>(),
            [&ids.gamma, &ids.beta, &ids.alpha]
        );
        assert_eq!(
            ranking[0].score(),
            &decode_hex("fa2a98e17297590bbcd93a5b7b4187f70687e7dbeb59ff412fdcd2b4a54588d6")
        );
        assert_eq!(ranking[0].ticket(), 0);
        assert_eq!(
            ranking[1].score(),
            &decode_hex("dfc9db0be0314f85f51914547e1bdb82feb4b9760b8d69cb1dcd43119ec761a7")
        );
        assert_eq!(ranking[1].ticket(), 1);
        assert_eq!(
            ranking[2].score(),
            &decode_hex("084d13ebe77588362dae4dad9524527b73818d3f32cd827f8dc28cb73b56e5c9")
        );
        assert_eq!(ranking[2].ticket(), 0);
    }

    fn unkeyed() -> EndpointDistributionHasher {
        EndpointDistributionHasher::unkeyed(
            EndpointDistributionNamespace::new("access-runtime").unwrap(),
        )
    }

    #[test]
    fn frozen_unkeyed_affinity_ranking_and_ordinary_vectors_are_exact() {
        // Independently derived with Python hashlib and big-endian lp16 fields.
        let hasher = unkeyed();
        let pool = pool("llm_pool");
        let ids = member_ids();
        let affinity = PrivateAffinityValue::new(b"session-123".to_vec()).unwrap();
        let principal = AffinityPrincipal::Authenticated {
            authority: "authority-a".to_owned(),
            kind: "service_account".to_owned(),
            id: "agent-7".to_owned(),
        };
        let digest = canonical_affinity_digest(&hasher, &pool, &principal, &affinity).unwrap();
        assert_eq!(
            digest.0,
            decode_hex("44f0cf7792765ea1eb2352fa2a85ecf20644b2c6bf154e71ed320f6107c6f996")
        );
        let ranking = weighted_rendezvous_rank(&hasher, &pool, &digest.0, &members(&ids)).unwrap();
        let expected = [
            (
                &ids.beta,
                "f2598156113f0fa4833fce84c87d84f72a5032a873c56cc9978ac83bbb87f758",
                1,
            ),
            (
                &ids.gamma,
                "b8aa7da6624a9a0172dfca4cc4938ea7ae4b4f05ccf9b3e1d8cf67357673c69d",
                2,
            ),
            (
                &ids.alpha,
                "24f238ac3ef7cdaae75d1b1c053a635139d5545a651789fca4f6df9ee9829df7",
                0,
            ),
        ];
        for (ranked, (id, score, ticket)) in ranking.iter().zip(expected) {
            assert_eq!(ranked.endpoint_id(), id);
            assert_eq!(ranked.score(), &decode_hex(score));
            assert_eq!(ranked.ticket(), ticket);
        }
        let ordinary =
            OrdinaryRequestSource::new(std::array::from_fn(|i| u8::try_from(i).unwrap()));
        assert_eq!(
            ordinary.next(&hasher, &pool).unwrap(),
            decode_hex("e276d8cb05d901f47a841dc79c9de398a0b7bfe6ab2a805f16a8b58147e23170")
        );
    }

    #[test]
    fn unkeyed_affinity_is_partitioned_and_independent_of_instance_seed_and_member_order() {
        let first = unkeyed();
        let second = unkeyed();
        let affinity = PrivateAffinityValue::new(b"session-123".to_vec()).unwrap();
        let pool_id = pool("pool");
        let anonymous = AffinityPrincipal::Anonymous;
        let digest = canonical_affinity_digest(&first, &pool_id, &anonymous, &affinity).unwrap();
        assert_eq!(
            digest,
            canonical_affinity_digest(&second, &pool_id, &anonymous, &affinity).unwrap()
        );
        assert_ne!(
            digest,
            canonical_affinity_digest(&second, &pool("other"), &anonymous, &affinity).unwrap()
        );
        let mut partitions = BTreeSet::from([digest.clone()]);
        for (authority, kind, id) in [
            ("a", "user", "1"),
            ("a", "user", "2"),
            ("b", "user", "1"),
            ("a", "service_account", "1"),
        ] {
            let principal = AffinityPrincipal::Authenticated {
                authority: authority.into(),
                kind: kind.into(),
                id: id.into(),
            };
            let authenticated =
                canonical_affinity_digest(&first, &pool_id, &principal, &affinity).unwrap();
            assert!(partitions.insert(authenticated));
        }
        assert_ne!(
            digest,
            canonical_affinity_digest(
                &first,
                &pool_id,
                &anonymous,
                &PrivateAffinityValue::new(b"other-session".to_vec()).unwrap()
            )
            .unwrap()
        );
        let other_namespace = EndpointDistributionHasher::unkeyed(
            EndpointDistributionNamespace::new("other-product").unwrap(),
        );
        assert_ne!(
            digest,
            canonical_affinity_digest(&other_namespace, &pool_id, &anonymous, &affinity).unwrap()
        );
        assert_ne!(
            digest,
            canonical_affinity_digest(&key([0; 32]), &pool_id, &anonymous, &affinity).unwrap()
        );
        let ids = member_ids();
        let mut reversed = members(&ids);
        reversed.reverse();
        assert_eq!(
            weighted_rendezvous_rank(&first, &pool_id, &digest.0, &members(&ids)).unwrap(),
            weighted_rendezvous_rank(&second, &pool_id, &digest.0, &reversed).unwrap()
        );
        let mut selections = Vec::new();
        for seed in [1, 2] {
            let clock = Arc::new(FakeClock::new(0));
            let coordinator = EndpointActivityCoordinator::new(clock.clone());
            let health = fixed_registry(clock);
            selections.push(
                coordinator
                    .select_weighted(
                        &unkeyed(),
                        &OrdinaryRequestSource::new([seed; 16]),
                        &health,
                        HttpProtocol::Http1,
                        &pool_id,
                        &members(&ids),
                        Some(&digest),
                        UnavailablePolicy::NextEligible,
                    )
                    .unwrap()
                    .endpoint_id()
                    .clone(),
            );
        }
        assert_eq!(selections[0], selections[1]);
        let ordinary = OrdinaryRequestSource::new([1; 16]);
        assert_ne!(
            ordinary.next(&first, &pool_id).unwrap(),
            ordinary.next(&first, &pool_id).unwrap()
        );
        assert_ne!(
            OrdinaryRequestSource::new([1; 16])
                .next(&first, &pool_id)
                .unwrap(),
            OrdinaryRequestSource::new([2; 16])
                .next(&first, &pool_id)
                .unwrap()
        );
    }

    #[test]
    fn unkeyed_weights_distribute_session_primaries() {
        let hasher = unkeyed();
        let pool = pool("pool");
        let ids = member_ids();
        let mut wins = [0_u32; 3];
        for session in 0..6000 {
            let affinity =
                PrivateAffinityValue::new(format!("session-{session}").into_bytes()).unwrap();
            let digest =
                canonical_affinity_digest(&hasher, &pool, &AffinityPrincipal::Anonymous, &affinity)
                    .unwrap();
            let ranking =
                weighted_rendezvous_rank(&hasher, &pool, &digest.0, &members(&ids)).unwrap();
            let index = [&ids.alpha, &ids.beta, &ids.gamma]
                .iter()
                .position(|id| *id == ranking[0].endpoint_id())
                .unwrap();
            wins[index] += 1;
        }
        // Broad bounds verify ticket weighting without asserting exact proportions.
        for (actual, expected) in wins.into_iter().zip([1000, 2000, 3000]) {
            assert!(
                actual.abs_diff(expected) < 200,
                "{actual} versus {expected}"
            );
        }
    }

    #[test]
    fn frozen_missing_affinity_ordinary_source_is_exact_and_record_free() {
        let key = key(std::array::from_fn(|index| u8::try_from(index).unwrap()));
        let pool = pool("llm_pool");
        let ordinary =
            OrdinaryRequestSource::new(std::array::from_fn(|index| u8::try_from(index).unwrap()));
        assert_eq!(
            ordinary.next(&key, &pool).unwrap(),
            decode_hex("73228d05ca22879c9ecb67e43ad9858f5cd57e1f407a01a22f14e1344c0b0295")
        );
        assert_ne!(
            ordinary.next(&key, &pool).unwrap(),
            decode_hex("73228d05ca22879c9ecb67e43ad9858f5cd57e1f407a01a22f14e1344c0b0295")
        );
    }

    #[test]
    fn member_order_does_not_change_ranking_and_private_debug_is_redacted() {
        let key = key([9; 32]);
        let pool = pool("pool");
        let ids = member_ids();
        let source = [7; 32];
        let first = weighted_rendezvous_rank(&key, &pool, &source, &members(&ids)).unwrap();
        let mut reversed = members(&ids);
        reversed.reverse();
        let second = weighted_rendezvous_rank(&key, &pool, &source, &reversed).unwrap();
        assert_eq!(first, second);
        let affinity = PrivateAffinityValue::new(b"do-not-print".to_vec()).unwrap();
        assert!(!format!("{affinity:?} {key:?}").contains("do-not-print"));
    }

    #[test]
    fn weighted_strict_rejects_preferred_drain_while_ordinary_uses_next() {
        let clock = Arc::new(FakeClock::new(100));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock);
        let key = key([4; 32]);
        let pool = pool("pool");
        let ids = member_ids();
        let ordinary = OrdinaryRequestSource::new([5; 16]);
        let affinity = AffinityDigest([7; 32]);
        let ranking = weighted_rendezvous_rank(&key, &pool, &affinity.0, &members(&ids)).unwrap();
        let preferred = ranking[0].endpoint_id().clone();
        let mut configured = members(&ids);
        configured
            .iter_mut()
            .find(|member| member.endpoint_id == &preferred)
            .unwrap()
            .draining_since = Some(0);
        assert_eq!(
            coordinator
                .select_weighted(
                    &key,
                    &ordinary,
                    &health,
                    HttpProtocol::Http1,
                    &pool,
                    &configured,
                    Some(&affinity),
                    UnavailablePolicy::Reject,
                )
                .unwrap_err(),
            EndpointDistributionError::Unavailable
        );
        let ordinary_selection = coordinator
            .select_weighted(
                &key,
                &ordinary,
                &health,
                HttpProtocol::Http1,
                &pool,
                &configured,
                None,
                UnavailablePolicy::Reject,
            )
            .unwrap();
        assert_ne!(ordinary_selection.endpoint_id(), &preferred);
        let fallback_selection = coordinator
            .select_weighted(
                &key,
                &ordinary,
                &health,
                HttpProtocol::Http1,
                &pool,
                &configured,
                Some(&affinity),
                UnavailablePolicy::NextEligible,
            )
            .unwrap();
        assert_ne!(fallback_selection.endpoint_id(), &preferred);
        assert!(fallback_selection.fallback_due_to_health_or_drain());
    }

    fn load_policy(capacity: usize) -> AffinityCachePolicy {
        AffinityCachePolicy {
            capacity,
            idle_ttl_millis: 1_000,
            drain_grace_millis: 500,
            unavailable: UnavailablePolicy::NextEligible,
        }
    }

    fn assert_cache_summaries(coordinator: &EndpointActivityCoordinator) {
        let state = coordinator.lock();
        for cache in state.caches.values() {
            let mut expected = BTreeMap::new();
            let mut idle = BTreeSet::new();
            for (digest, entry) in &cache.entries {
                *expected.entry(entry.endpoint_id.clone()).or_default() += 1_usize;
                if entry.active_count == 0 {
                    idle.insert((entry.last_idle_at, digest.clone()));
                }
            }
            assert_eq!(cache.idle, idle);
            assert_eq!(cache.entries_by_endpoint, expected);
            assert_eq!(expected.values().sum::<usize>(), cache.entries.len());
        }
    }

    fn cached_selection(
        coordinator: &EndpointActivityCoordinator,
        health: &EndpointHealthRegistry,
        pool: &EndpointPoolId,
        members: &[DistributionMember<'_>],
        digest: &AffinityDigest,
        capacity: usize,
    ) -> EndpointSelection {
        coordinator
            .select_load_aware(
                &key([1; 32]),
                &OrdinaryRequestSource::new([2; 16]),
                health,
                HttpProtocol::Http1,
                pool,
                members,
                Some(digest),
                load_policy(capacity),
            )
            .unwrap()
    }

    #[test]
    fn retained_counts_are_per_pool_and_endpoint_not_per_request() {
        let clock = Arc::new(FakeClock::new(0));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock);
        let first_pool = pool("first");
        let second_pool = pool("second");
        let ids = member_ids();
        let mut configured = members(&ids);
        for member in &mut configured {
            member.weight = 1;
        }
        let configured = &configured[..2];
        let first_digest = AffinityDigest([1; 32]);
        let first = cached_selection(
            &coordinator,
            &health,
            &first_pool,
            configured,
            &first_digest,
            4,
        );
        let second = cached_selection(
            &coordinator,
            &health,
            &first_pool,
            configured,
            &AffinityDigest([2; 32]),
            4,
        );
        assert_ne!(first.endpoint_id(), second.endpoint_id());
        let expected = BTreeMap::from([
            (first.endpoint_id().clone(), 1),
            (second.endpoint_id().clone(), 1),
        ]);
        for _ in 0..3 {
            let hit = cached_selection(
                &coordinator,
                &health,
                &first_pool,
                configured,
                &first_digest,
                4,
            );
            assert_eq!(hit.mode(), DistributionSelectionMode::CacheHit);
            assert_eq!(
                coordinator.try_observe(2, 1, 2).unwrap().cache_entries[&first_pool],
                expected
            );
            assert_cache_summaries(&coordinator);
        }
        let third = cached_selection(
            &coordinator,
            &health,
            &first_pool,
            configured,
            &AffinityDigest([3; 32]),
            4,
        );
        let mut expected = expected;
        *expected.get_mut(third.endpoint_id()).unwrap() += 1;
        drop(third);
        let other_pool = cached_selection(
            &coordinator,
            &health,
            &second_pool,
            configured,
            &first_digest,
            4,
        );
        let observed = coordinator.try_observe(2, 2, 3).unwrap();
        assert_eq!(observed.cache_entries[&first_pool], expected);
        assert_eq!(
            observed.cache_entries[&second_pool],
            BTreeMap::from([(other_pool.endpoint_id().clone(), 1)])
        );
        assert_eq!(observed.active_requests.values().sum::<u64>(), 3);
        // The summary bound covers all pools together, not each pool separately.
        assert!(coordinator.try_observe(2, 2, 2).is_none());
        drop((first, second, other_pool));
        assert_eq!(
            coordinator.try_observe(0, 2, 3).unwrap().cache_entries,
            observed.cache_entries
        );
        assert_cache_summaries(&coordinator);
    }

    #[test]
    fn stateless_affinity_and_ordinary_selection_do_not_create_cache_entries() {
        let clock = Arc::new(FakeClock::new(0));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock);
        let ids = member_ids();
        let pool = pool("stateless");
        let digest = AffinityDigest([1; 32]);
        for affinity in [None, Some(&digest)] {
            let selection = coordinator
                .select_weighted(
                    &key([1; 32]),
                    &OrdinaryRequestSource::new([2; 16]),
                    &health,
                    HttpProtocol::Http1,
                    &pool,
                    &members(&ids),
                    affinity,
                    UnavailablePolicy::NextEligible,
                )
                .unwrap();
            assert_eq!(coordinator.active_requests(selection.endpoint_id()), 1);
            assert!(
                coordinator
                    .try_observe(1, 0, 0)
                    .unwrap()
                    .cache_entries
                    .is_empty()
            );
            assert_cache_summaries(&coordinator);
        }
    }

    #[test]
    fn eviction_breaks_idle_ties_by_digest_and_waits_for_the_last_permit() {
        let clock = Arc::new(FakeClock::new(0));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock.clone());
        let pool = pool("pool");
        let ids = member_ids();
        let configured = members(&ids);
        let select = |id| {
            cached_selection(
                &coordinator,
                &health,
                &pool,
                &configured,
                &AffinityDigest([id; 32]),
                3,
            )
        };
        for id in [3, 2, 1] {
            drop(select(id));
        }
        let first = select(1);
        let second = select(1);
        drop(first);
        assert_cache_summaries(&coordinator);
        // Of the remaining idle pins at t=0, digest 2 sorts first.
        drop(select(4));
        assert!(
            !coordinator.lock().caches[&pool]
                .entries
                .contains_key(&AffinityDigest([2; 32]))
        );
        clock.advance(1);
        drop(second);
        assert_cache_summaries(&coordinator);
        clock.advance(999);
        // Expire the entire t=0 cohort. Digest 1 has been idle for only 999 ms.
        drop(select(5));
        assert_eq!(coordinator.cache_entries(&pool), 2);
        assert_eq!(select(1).mode(), DistributionSelectionMode::CacheHit);
        assert_cache_summaries(&coordinator);
    }

    #[test]
    fn retained_counts_follow_idle_eviction_and_pruning() {
        let clock = Arc::new(FakeClock::new(0));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock.clone());
        let ids = member_ids();
        let mut configured = members(&ids);
        for member in &mut configured {
            member.weight = 1;
        }
        let configured = &configured[..2];
        let pool = pool("bounded");
        let first = cached_selection(
            &coordinator,
            &health,
            &pool,
            configured,
            &AffinityDigest([1; 32]),
            2,
        );
        let second = cached_selection(
            &coordinator,
            &health,
            &pool,
            configured,
            &AffinityDigest([2; 32]),
            2,
        );
        assert_ne!(first.endpoint_id(), second.endpoint_id());
        let first_endpoint = first.endpoint_id().clone();
        let second_endpoint = second.endpoint_id().clone();
        drop(first);
        clock.advance(100);
        // Capacity is full, but the first idle entry is still within its TTL.
        let third = cached_selection(
            &coordinator,
            &health,
            &pool,
            configured,
            &AffinityDigest([3; 32]),
            2,
        );
        assert_eq!(third.endpoint_id(), &first_endpoint);
        assert!(
            !coordinator.lock().caches[&pool]
                .entries
                .contains_key(&AffinityDigest([1; 32]))
        );
        assert_eq!(
            coordinator.try_observe(2, 1, 2).unwrap().cache_entries[&pool],
            BTreeMap::from([(first_endpoint, 1), (second_endpoint.clone(), 1)])
        );
        assert_cache_summaries(&coordinator);
        drop(third);
        clock.advance(1_000);
        // Selection prunes the expired third binding while keeping the active second.
        let fourth = cached_selection(
            &coordinator,
            &health,
            &pool,
            configured,
            &AffinityDigest([4; 32]),
            2,
        );
        assert!(
            !coordinator.lock().caches[&pool]
                .entries
                .contains_key(&AffinityDigest([3; 32]))
        );
        assert_eq!(
            coordinator.try_observe(2, 1, 2).unwrap().cache_entries[&pool],
            BTreeMap::from([(fourth.endpoint_id().clone(), 1), (second_endpoint, 1)])
        );
        assert_cache_summaries(&coordinator);
        drop((second, fourth));
        clock.advance(1_000);
        let fifth = cached_selection(
            &coordinator,
            &health,
            &pool,
            configured,
            &AffinityDigest([5; 32]),
            2,
        );
        assert_eq!(
            coordinator.try_observe(1, 1, 1).unwrap().cache_entries[&pool],
            BTreeMap::from([(fifth.endpoint_id().clone(), 1)])
        );
        assert_cache_summaries(&coordinator);
    }

    #[test]
    fn load_is_endpoint_global_and_permits_decrement_on_drop() {
        let clock = Arc::new(FakeClock::new(0));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock);
        let key = key([1; 32]);
        let pool = pool("pool");
        let ids = member_ids();
        let ordinary = OrdinaryRequestSource::new([2; 16]);
        let direct = coordinator.admit_direct(&ids.alpha).unwrap();
        let selection = coordinator
            .select_load_aware(
                &key,
                &ordinary,
                &health,
                HttpProtocol::Http1,
                &pool,
                &members(&ids),
                None,
                load_policy(4),
            )
            .unwrap();
        assert_ne!(selection.endpoint_id(), &ids.alpha);
        assert!(!selection.fallback_due_to_health_or_drain());
        assert_eq!(coordinator.cache_entries(&pool), 0);
        assert_eq!(coordinator.active_requests(&ids.alpha), 1);
        assert!(coordinator.try_observe(2, 1, 0).unwrap().cache_entries[&pool].is_empty());
        assert_cache_summaries(&coordinator);
        drop(selection);
        drop(direct);
        assert_eq!(coordinator.active_requests(&ids.alpha), 0);
    }

    #[test]
    fn load_aware_reports_skipped_preferred_draining_member() {
        let clock = Arc::new(FakeClock::new(0));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock);
        let key = key([21; 32]);
        let pool = pool("pool");
        let ids = member_ids();
        let ordinary = OrdinaryRequestSource::new([22; 16]);
        let mut configured = members(&ids);
        configured
            .iter_mut()
            .find(|member| member.endpoint_id == &ids.gamma)
            .unwrap()
            .draining_since = Some(0);

        let selection = coordinator
            .select_load_aware(
                &key,
                &ordinary,
                &health,
                HttpProtocol::Http1,
                &pool,
                &configured,
                None,
                load_policy(4),
            )
            .unwrap();

        assert_ne!(selection.endpoint_id(), &ids.gamma);
        assert_eq!(selection.fallback_rank(), 1);
        assert!(selection.fallback_due_to_health_or_drain());
    }

    #[test]
    fn cache_is_atomic_bounded_and_active_entries_are_not_evicted() {
        let clock = Arc::new(FakeClock::new(0));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock.clone());
        let key = key([1; 32]);
        let pool = pool("pool");
        let ids = member_ids();
        let ordinary = OrdinaryRequestSource::new([2; 16]);
        let first = AffinityDigest([1; 32]);
        let second = AffinityDigest([2; 32]);
        let selected = coordinator
            .select_load_aware(
                &key,
                &ordinary,
                &health,
                HttpProtocol::Http1,
                &pool,
                &members(&ids),
                Some(&first),
                load_policy(1),
            )
            .unwrap();
        assert_eq!(coordinator.cache_entries(&pool), 1);
        assert_cache_summaries(&coordinator);
        assert_eq!(
            coordinator
                .select_load_aware(
                    &key,
                    &ordinary,
                    &health,
                    HttpProtocol::Http1,
                    &pool,
                    &members(&ids),
                    Some(&second),
                    load_policy(1),
                )
                .unwrap_err(),
            EndpointDistributionError::Capacity
        );
        assert_cache_summaries(&coordinator);
        drop(selected);
        clock.advance(1_000);
        let replacement = coordinator
            .select_load_aware(
                &key,
                &ordinary,
                &health,
                HttpProtocol::Http1,
                &pool,
                &members(&ids),
                Some(&second),
                load_policy(1),
            )
            .unwrap();
        assert_eq!(replacement.mode(), DistributionSelectionMode::CacheMiss);
        assert_eq!(
            coordinator.try_observe(1, 1, 1).unwrap().cache_entries[&pool],
            BTreeMap::from([(replacement.endpoint_id().clone(), 1)])
        );
        assert_cache_summaries(&coordinator);
    }

    #[test]
    fn observation_keeps_expired_cache_entries_and_counts_generation_activity() {
        let clock = Arc::new(FakeClock::new(0));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        assert_eq!(
            coordinator.try_observe(0, 0, 0),
            Some(EndpointActivityObservation {
                active_requests: BTreeMap::new(),
                cache_entries: BTreeMap::new(),
            })
        );
        let health = fixed_registry(clock.clone());
        let pool = pool("observed");
        let ids = member_ids();
        let digest = AffinityDigest([1; 32]);
        let selected = coordinator
            .select_load_aware(
                &key([1; 32]),
                &OrdinaryRequestSource::new([2; 16]),
                &health,
                HttpProtocol::Http1,
                &pool,
                &members(&ids),
                Some(&digest),
                load_policy(1),
            )
            .unwrap();
        let endpoint = selected.endpoint_id().clone();
        let direct = coordinator.admit_direct(&endpoint).unwrap();
        let observed = coordinator.try_observe(1, 1, 1).unwrap();
        assert_eq!(observed.active_requests[&endpoint], 2);
        assert_eq!(
            observed.cache_entries[&pool],
            BTreeMap::from([(endpoint.clone(), 1)])
        );
        assert!(coordinator.try_observe(0, 1, 1).is_none());
        assert!(coordinator.try_observe(1, 0, 1).is_none());
        assert!(coordinator.try_observe(1, 1, 0).is_none());
        drop(selected);
        drop(direct);
        clock.advance(86_400_000);
        let observed = coordinator.try_observe(1, 1, 1).unwrap();
        assert!(observed.active_requests.is_empty());
        assert_eq!(
            observed.cache_entries[&pool],
            BTreeMap::from([(endpoint.clone(), 1)])
        );
        assert_eq!(coordinator.try_observe(1, 1, 1).unwrap(), observed);
        assert_cache_summaries(&coordinator);
        let guard = coordinator.lock();
        assert!(coordinator.try_observe(1, 1, 1).is_none());
        assert_eq!(guard.caches[&pool].entries[&digest].last_idle_at, 0);
    }

    #[test]
    fn drain_observation_matches_grace_boundary_and_does_not_mutate_member() {
        let endpoint = DirectEndpointId::new("draining").unwrap();
        let mut member = DistributionMember {
            endpoint_id: &endpoint,
            weight: 1,
            draining_since: None,
        };
        assert_eq!(member.drain_remaining_millis(100, 500), None);
        member.draining_since = Some(100);
        for (now, remaining) in [(0, 500), (100, 500), (599, 1), (600, 0), (u64::MAX, 0)] {
            assert_eq!(member.drain_remaining_millis(now, 500), Some(remaining));
            assert_eq!(drain_allows_hit(member, now, 500), remaining > 0);
        }
        assert_eq!(member.draining_since, Some(100));
        assert_eq!(member.drain_remaining_millis(100, 0), Some(0));
    }

    #[test]
    fn soft_drain_retains_hit_until_grace_then_rebinds() {
        let clock = Arc::new(FakeClock::new(0));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock.clone());
        let key = key([3; 32]);
        let pool = pool("pool");
        let ids = member_ids();
        let ordinary = OrdinaryRequestSource::new([4; 16]);
        let affinity = AffinityDigest([8; 32]);
        let initial = coordinator
            .select_load_aware(
                &key,
                &ordinary,
                &health,
                HttpProtocol::Http1,
                &pool,
                &members(&ids),
                Some(&affinity),
                load_policy(4),
            )
            .unwrap();
        let bound = initial.endpoint_id().to_owned();
        drop(initial);
        let mut draining = members(&ids);
        draining
            .iter_mut()
            .find(|member| member.endpoint_id == &bound)
            .unwrap()
            .draining_since = Some(0);
        clock.advance(499);
        let hit = coordinator
            .select_load_aware(
                &key,
                &ordinary,
                &health,
                HttpProtocol::Http1,
                &pool,
                &draining,
                Some(&affinity),
                load_policy(4),
            )
            .unwrap();
        assert_eq!(hit.endpoint_id(), &bound);
        assert_eq!(hit.mode(), DistributionSelectionMode::CacheHit);
        assert!(!hit.fallback_due_to_health_or_drain());
        drop(hit);
        clock.advance(1);
        let rebound = coordinator
            .select_load_aware(
                &key,
                &ordinary,
                &health,
                HttpProtocol::Http1,
                &pool,
                &draining,
                Some(&affinity),
                load_policy(4),
            )
            .unwrap();
        assert_ne!(rebound.endpoint_id(), &bound);
        assert_eq!(rebound.mode(), DistributionSelectionMode::Rebind);
        assert!(rebound.fallback_due_to_health_or_drain());
    }

    #[test]
    fn removed_cached_member_rebind_is_not_health_or_drain_fallback() {
        let clock = Arc::new(FakeClock::new(0));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock);
        let key = key([11; 32]);
        let pool = pool("pool");
        let ids = member_ids();
        let ordinary = OrdinaryRequestSource::new([12; 16]);
        let affinity = AffinityDigest([13; 32]);
        let initial = coordinator
            .select_load_aware(
                &key,
                &ordinary,
                &health,
                HttpProtocol::Http1,
                &pool,
                &members(&ids),
                Some(&affinity),
                load_policy(4),
            )
            .unwrap();
        let removed = initial.endpoint_id().clone();
        drop(initial);
        let configured = members(&ids)
            .into_iter()
            .filter(|member| member.endpoint_id != &removed)
            .collect::<Vec<_>>();

        let rebound = coordinator
            .select_load_aware(
                &key,
                &ordinary,
                &health,
                HttpProtocol::Http1,
                &pool,
                &configured,
                Some(&affinity),
                load_policy(4),
            )
            .unwrap();

        assert_eq!(rebound.mode(), DistributionSelectionMode::Rebind);
        assert!(!rebound.fallback_due_to_health_or_drain());
    }

    #[test]
    fn stale_rebound_permit_cannot_decrement_the_new_cache_lineage() {
        let clock = Arc::new(FakeClock::new(0));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock.clone());
        let key = key([6; 32]);
        let pool = pool("pool");
        let ids = member_ids();
        let ordinary = OrdinaryRequestSource::new([7; 16]);
        let affinity = AffinityDigest([9; 32]);
        let old = coordinator
            .select_load_aware(
                &key,
                &ordinary,
                &health,
                HttpProtocol::Http1,
                &pool,
                &members(&ids),
                Some(&affinity),
                load_policy(1),
            )
            .unwrap();
        let old_endpoint = old.endpoint_id().clone();
        let mut draining = members(&ids);
        draining
            .iter_mut()
            .find(|member| member.endpoint_id == &old_endpoint)
            .unwrap()
            .draining_since = Some(0);
        clock.advance(500);
        let rebound = coordinator
            .select_load_aware(
                &key,
                &ordinary,
                &health,
                HttpProtocol::Http1,
                &pool,
                &draining,
                Some(&affinity),
                load_policy(1),
            )
            .unwrap();
        assert_ne!(rebound.endpoint_id(), &old_endpoint);
        let rebound_entries = BTreeMap::from([(rebound.endpoint_id().clone(), 1)]);
        assert_eq!(
            coordinator.try_observe(2, 1, 1).unwrap().cache_entries[&pool],
            rebound_entries
        );
        assert_cache_summaries(&coordinator);
        drop(old);
        assert_eq!(
            coordinator.try_observe(1, 1, 1).unwrap().cache_entries[&pool],
            rebound_entries
        );
        assert_cache_summaries(&coordinator);

        let competing = AffinityDigest([10; 32]);
        assert_eq!(
            coordinator
                .select_load_aware(
                    &key,
                    &ordinary,
                    &health,
                    HttpProtocol::Http1,
                    &pool,
                    &draining,
                    Some(&competing),
                    load_policy(1),
                )
                .unwrap_err(),
            EndpointDistributionError::Capacity
        );
        drop(rebound);
        assert_eq!(
            coordinator.try_observe(0, 1, 1).unwrap().cache_entries[&pool],
            rebound_entries
        );
        assert_cache_summaries(&coordinator);
    }

    #[test]
    fn idle_assignment_hits_before_ttl_and_is_a_new_miss_at_ttl() {
        let clock = Arc::new(FakeClock::new(0));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock.clone());
        let ids = member_ids();
        let mut configured = members(&ids);
        for member in &mut configured {
            member.weight = 1;
        }
        let configured = &configured[..2];
        let pool = pool("expiring");
        let digest = AffinityDigest([1; 32]);
        let initial = cached_selection(&coordinator, &health, &pool, configured, &digest, 4);
        assert_eq!(initial.mode(), DistributionSelectionMode::CacheMiss);
        let bound = initial.endpoint_id().clone();
        let expired_lineage = coordinator.lock().caches[&pool].entries[&digest].lineage;
        drop(initial);

        clock.advance(999);
        let hit = cached_selection(&coordinator, &health, &pool, configured, &digest, 4);
        assert_eq!(hit.mode(), DistributionSelectionMode::CacheHit);
        assert_eq!(hit.endpoint_id(), &bound);
        assert_eq!(
            coordinator.try_observe(1, 1, 1).unwrap().cache_entries[&pool],
            BTreeMap::from([(bound.clone(), 1)])
        );
        assert_cache_summaries(&coordinator);
        // Completing the hit restarts the idle period.
        drop(hit);
        assert_eq!(
            coordinator.lock().caches[&pool].entries[&digest].last_idle_at,
            999
        );

        clock.advance(1_000);
        // A live hit ignores load; this load only steers the new assignment
        // away from the expired endpoint.
        let load = coordinator.admit_direct(&bound).unwrap();
        let miss = cached_selection(&coordinator, &health, &pool, configured, &digest, 4);
        assert_eq!(miss.mode(), DistributionSelectionMode::CacheMiss);
        assert_ne!(miss.endpoint_id(), &bound);
        assert_eq!(miss.fallback_rank(), 0);
        assert!(!miss.fallback_due_to_health_or_drain());
        assert_eq!(coordinator.cache_entries(&pool), 1);
        assert_eq!(
            coordinator.try_observe(2, 1, 1).unwrap().cache_entries[&pool],
            BTreeMap::from([(miss.endpoint_id().clone(), 1)])
        );
        assert_cache_summaries(&coordinator);
        {
            let state = coordinator.lock();
            let entry = &state.caches[&pool].entries[&digest];
            assert_eq!(entry.active_count, 1);
            assert_eq!(entry.last_idle_at, 1_999);
            assert_ne!(entry.lineage, expired_lineage);
        }
        drop((miss, load));
    }

    #[test]
    fn active_assignment_never_expires_while_in_use() {
        let clock = Arc::new(FakeClock::new(0));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock.clone());
        let ids = member_ids();
        let pool = pool("active");
        let digest = AffinityDigest([2; 32]);
        let first = cached_selection(&coordinator, &health, &pool, &members(&ids), &digest, 4);
        let bound = first.endpoint_id().clone();

        clock.advance(86_400_000);
        let hit = cached_selection(&coordinator, &health, &pool, &members(&ids), &digest, 4);
        assert_eq!(hit.mode(), DistributionSelectionMode::CacheHit);
        assert_eq!(hit.endpoint_id(), &bound);
        assert_eq!(
            coordinator.lock().caches[&pool].entries[&digest].active_count,
            2
        );
        assert_eq!(
            coordinator.try_observe(1, 1, 1).unwrap().cache_entries[&pool],
            BTreeMap::from([(bound.clone(), 1)])
        );
        assert_cache_summaries(&coordinator);
        drop((first, hit));

        // The idle period starts when the last request completes.
        clock.advance(999);
        let later = cached_selection(&coordinator, &health, &pool, &members(&ids), &digest, 4);
        assert_eq!(later.mode(), DistributionSelectionMode::CacheHit);
        assert_eq!(later.endpoint_id(), &bound);
        assert_cache_summaries(&coordinator);
    }

    #[test]
    fn reject_protects_live_assignments_but_not_expired_ones() {
        let clock = Arc::new(FakeClock::new(0));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock.clone());
        let ids = member_ids();
        let mut configured = members(&ids);
        for member in &mut configured {
            member.weight = 1;
        }
        let configured = &mut configured[..2];
        let pool = pool("strict");
        let digest = AffinityDigest([3; 32]);
        let policy = AffinityCachePolicy {
            unavailable: UnavailablePolicy::Reject,
            ..load_policy(4)
        };
        let select = |members: &[DistributionMember<'_>]| {
            coordinator.select_load_aware(
                &key([1; 32]),
                &OrdinaryRequestSource::new([2; 16]),
                &health,
                HttpProtocol::Http1,
                &pool,
                members,
                Some(&digest),
                policy,
            )
        };
        let initial = select(configured).unwrap();
        assert_eq!(initial.mode(), DistributionSelectionMode::CacheMiss);
        let bound = initial.endpoint_id().clone();
        drop(initial);
        configured
            .iter_mut()
            .find(|member| member.endpoint_id == &bound)
            .unwrap()
            .draining_since = Some(0);

        // Drain grace has elapsed but the idle assignment is still live.
        clock.advance(999);
        assert_eq!(
            select(configured).unwrap_err(),
            EndpointDistributionError::Unavailable
        );
        assert_eq!(
            coordinator.try_observe(0, 1, 1).unwrap().cache_entries[&pool],
            BTreeMap::from([(bound.clone(), 1)])
        );
        assert_eq!(
            coordinator.lock().caches[&pool].entries[&digest].last_idle_at,
            0
        );

        clock.advance(1);
        // Load keeps the draining member out of the new assignment's walk, so
        // the fallback flag reflects only the expired assignment.
        let load = coordinator.admit_direct(&bound).unwrap();
        let reassigned = select(configured).unwrap();
        assert_eq!(reassigned.mode(), DistributionSelectionMode::CacheMiss);
        assert_ne!(reassigned.endpoint_id(), &bound);
        assert_eq!(reassigned.fallback_rank(), 0);
        assert!(!reassigned.fallback_due_to_health_or_drain());
        assert_eq!(
            coordinator.try_observe(2, 1, 1).unwrap().cache_entries[&pool],
            BTreeMap::from([(reassigned.endpoint_id().clone(), 1)])
        );
        assert_cache_summaries(&coordinator);
        drop((reassigned, load));
    }

    #[test]
    fn stale_permit_cannot_touch_the_assignment_replacing_an_expired_entry() {
        let clock = Arc::new(FakeClock::new(0));
        let coordinator = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock.clone());
        let ids = member_ids();
        let pool = pool("lineage");
        let digest = AffinityDigest([4; 32]);
        let pre_rebind = cached_selection(&coordinator, &health, &pool, &members(&ids), &digest, 1);
        let pre_rebind_endpoint = pre_rebind.endpoint_id().clone();
        let mut draining = members(&ids);
        draining
            .iter_mut()
            .find(|member| member.endpoint_id == &pre_rebind_endpoint)
            .unwrap()
            .draining_since = Some(0);
        clock.advance(500);
        let rebound = cached_selection(&coordinator, &health, &pool, &draining, &digest, 1);
        assert_eq!(rebound.mode(), DistributionSelectionMode::Rebind);
        drop(rebound);

        // The rebound lineage expires while the pre-rebind permit is still live.
        clock.advance(1_000);
        let replacement = cached_selection(&coordinator, &health, &pool, &draining, &digest, 1);
        assert_eq!(replacement.mode(), DistributionSelectionMode::CacheMiss);
        let replacement_endpoint = replacement.endpoint_id().clone();
        let replacement_lineage = coordinator.lock().caches[&pool].entries[&digest].lineage;
        clock.advance(100);
        drop(pre_rebind);
        {
            let state = coordinator.lock();
            let entry = &state.caches[&pool].entries[&digest];
            assert_eq!(entry.endpoint_id, replacement_endpoint);
            assert_eq!(entry.lineage, replacement_lineage);
            assert_eq!(entry.active_count, 1);
            assert_eq!(entry.last_idle_at, 1_500);
        }
        assert_eq!(coordinator.active_requests(&pre_rebind_endpoint), 0);
        assert_eq!(
            coordinator
                .select_load_aware(
                    &key([1; 32]),
                    &OrdinaryRequestSource::new([2; 16]),
                    &health,
                    HttpProtocol::Http1,
                    &pool,
                    &draining,
                    Some(&AffinityDigest([5; 32])),
                    load_policy(1),
                )
                .unwrap_err(),
            EndpointDistributionError::Capacity
        );
        drop(replacement);
        assert_eq!(
            coordinator.lock().caches[&pool].entries[&digest].last_idle_at,
            1_600
        );
        assert_eq!(
            coordinator.try_observe(0, 1, 1).unwrap().cache_entries[&pool],
            BTreeMap::from([(replacement_endpoint, 1)])
        );
        assert_cache_summaries(&coordinator);
    }

    #[test]
    fn reload_carry_is_bounded_soft_state_without_activity_or_permit_ownership() {
        let clock = Arc::new(FakeClock::new(0));
        let predecessor = EndpointActivityCoordinator::new(clock.clone());
        let candidate = EndpointActivityCoordinator::new(clock.clone());
        let health = fixed_registry(clock.clone());
        let key = key([31; 32]);
        let pool = pool("reload-pool");
        let ids = member_ids();
        let ordinary = OrdinaryRequestSource::new([32; 16]);
        let expired = AffinityDigest([1; 32]);
        let idle = AffinityDigest([2; 32]);
        let active = AffinityDigest([3; 32]);
        let configured = load_policy(3);

        drop(
            predecessor
                .select_load_aware(
                    &key,
                    &ordinary,
                    &health,
                    HttpProtocol::Http1,
                    &pool,
                    &members(&ids),
                    Some(&expired),
                    configured,
                )
                .unwrap(),
        );
        clock.advance(500);
        let idle_selection = predecessor
            .select_load_aware(
                &key,
                &ordinary,
                &health,
                HttpProtocol::Http1,
                &pool,
                &members(&ids),
                Some(&idle),
                configured,
            )
            .unwrap();
        let idle_endpoint = idle_selection.endpoint_id().clone();
        drop(idle_selection);
        clock.advance(300);
        let active_selection = predecessor
            .select_load_aware(
                &key,
                &ordinary,
                &health,
                HttpProtocol::Http1,
                &pool,
                &members(&ids),
                Some(&active),
                configured,
            )
            .unwrap();
        let active_endpoint = active_selection.endpoint_id().clone();
        clock.advance(300);
        assert!(
            predecessor.lock().caches[&pool]
                .entries
                .contains_key(&expired)
        );
        assert_cache_summaries(&predecessor);

        assert_eq!(
            candidate
                .carry_soft_cache_from(&predecessor, &pool, configured, 1_100)
                .unwrap(),
            2
        );
        assert_eq!(candidate.active_requests(&active_endpoint), 0);
        let mut expected = BTreeMap::from([(idle_endpoint.clone(), 1)]);
        *expected.entry(active_endpoint.clone()).or_default() += 1;
        assert_eq!(
            candidate.try_observe(0, 1, 2).unwrap().cache_entries[&pool],
            expected
        );
        assert_cache_summaries(&candidate);
        {
            let state = candidate.lock();
            let cache = state.caches.get(&pool).unwrap();
            assert!(!cache.entries.contains_key(&expired));
            let carried_idle = cache.entries.get(&idle).unwrap();
            assert_eq!(carried_idle.endpoint_id, idle_endpoint);
            assert_eq!(carried_idle.active_count, 0);
            assert_eq!(carried_idle.last_idle_at, 500);
            let carried_active = cache.entries.get(&active).unwrap();
            assert_eq!(carried_active.endpoint_id, active_endpoint);
            assert_eq!(carried_active.active_count, 0);
            assert_eq!(carried_active.last_idle_at, 1_100);
            assert!(state.endpoint_activity.is_empty());
        }

        drop(active_selection);
        assert_eq!(candidate.active_requests(&active_endpoint), 0);
        assert_eq!(
            candidate.try_observe(0, 1, 2).unwrap().cache_entries[&pool],
            expected
        );
        assert_cache_summaries(&candidate);
        let state = candidate.lock();
        assert_eq!(state.caches[&pool].entries[&active].active_count, 0);
    }

    #[test]
    fn reload_carry_requires_exact_policy_and_fresh_candidate_cache() {
        let clock = Arc::new(FakeClock::new(0));
        let predecessor = EndpointActivityCoordinator::new(clock.clone());
        let candidate = EndpointActivityCoordinator::new(clock);
        let pool = pool("reload-pool");
        let first = load_policy(2);
        assert_eq!(
            candidate
                .carry_soft_cache_from(&predecessor, &pool, first, 0)
                .unwrap(),
            0
        );
        assert!(candidate.try_observe(0, 1, 0).unwrap().cache_entries[&pool].is_empty());
        assert_cache_summaries(&candidate);
        let mut different = first;
        different.idle_ttl_millis += 1;
        assert_eq!(
            candidate.carry_soft_cache_from(&predecessor, &pool, different, 0),
            Err(EndpointDistributionError::InvalidInput)
        );
        assert_eq!(
            candidate.carry_soft_cache_from(&candidate, &pool, first, 0),
            Err(EndpointDistributionError::InvalidInput)
        );
    }
}
