//! Bounded in-memory management of managed MITM leaf identities.

use std::collections::HashMap;
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use http_access_types::CanonicalHost;
use lru::LruCache;
use p256::SecretKey;
use p256::elliptic_curve::Generate as _;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rand::TryRng as _;
use rand::rngs::SysRng;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, TryAcquireError};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::contracts::{
    CaIdentity, CaIdentityId, CaSignerHandle, ISSUANCE_BINDING_BYTES, LEAF_RENEWAL_WINDOW_SECONDS,
    LeafSigningRequest, MAX_ACTIVE_ISSUANCE_CALLS, MAX_CACHED_IDENTITIES, MAX_CONCURRENT_ISSUANCES,
    MAX_LEAF_BACKDATE_SECONDS, MAX_LEAF_VALIDITY_SECONDS, MAX_SIGNER_CALL_SECONDS,
    MIN_CACHED_IDENTITIES, MitmAdmissionDenial, MitmError, ValidatedLeafCertificate,
    validate_issued_leaf, validate_persisted_leaf,
};
#[cfg(unix)]
use crate::leaf_storage::{LeafStorageActivation, LeafStorageWriter, PublicationGate};

const WALL_CLOCK_ROLLBACK_TOLERANCE_SECONDS: i64 = 5 * 60;

static PROCESS_ADMISSION: LazyLock<Arc<ProcessAdmission>> = LazyLock::new(|| {
    Arc::new(ProcessAdmission::new(
        MAX_ACTIVE_ISSUANCE_CALLS,
        MAX_CONCURRENT_ISSUANCES,
    ))
});

/// Checked limits for an in-memory MITM identity manager.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MitmLimits {
    cached_identities: NonZeroUsize,
}

impl MitmLimits {
    /// Creates limits with an identity-cache capacity in the fixed accepted range.
    ///
    /// # Errors
    ///
    /// Returns [`MitmError::InvalidLimits`] unless `cached_identities` is in
    /// `1..=65_536`.
    pub fn new(cached_identities: usize) -> Result<Self, MitmError> {
        if !(MIN_CACHED_IDENTITIES..=MAX_CACHED_IDENTITIES).contains(&cached_identities) {
            return Err(MitmError::InvalidLimits);
        }
        let cached_identities =
            NonZeroUsize::new(cached_identities).ok_or(MitmError::InvalidLimits)?;
        Ok(Self { cached_identities })
    }

    /// Returns the maximum number of cached leaf identities.
    #[must_use]
    pub const fn cached_identities(self) -> usize {
        self.cached_identities.get()
    }
}

/// Supplies trusted Unix wall time to MITM validity checks.
pub trait MitmWallClock: Send + Sync {
    /// Returns whole seconds since the Unix epoch.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error if trusted wall time is unavailable.
    fn unix_seconds(&self) -> Result<i64, MitmError>;
}

/// A wall clock backed by [`SystemTime`].
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemMitmWallClock;

impl MitmWallClock for SystemMitmWallClock {
    fn unix_seconds(&self) -> Result<i64, MitmError> {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| MitmError::ClockUnavailable)?
            .as_secs();
        i64::try_from(seconds).map_err(|_| MitmError::ClockUnavailable)
    }
}

/// One validated managed leaf identity.
///
/// Certificate material is inspectable for TLS configuration. The leaf private
/// key remains crate-private and is zeroized when the final identity owner drops.
pub struct MitmServerIdentity {
    host: CanonicalHost,
    ca_identity_id: CaIdentityId,
    leaf_certificate_der: Vec<u8>,
    ca_certificate_chain_der: Vec<Vec<u8>>,
    private_key_der: Zeroizing<Box<[u8]>>,
    not_before_unix_seconds: i64,
    not_after_unix_seconds: i64,
}

impl MitmServerIdentity {
    fn from_validated(
        host: CanonicalHost,
        ca_identity_id: CaIdentityId,
        validated: &ValidatedLeafCertificate,
        private_key_der: Zeroizing<Box<[u8]>>,
    ) -> Self {
        Self {
            host,
            ca_identity_id,
            leaf_certificate_der: validated.leaf_certificate_der().to_vec(),
            ca_certificate_chain_der: validated.ca_certificate_chain_der().to_vec(),
            private_key_der,
            not_before_unix_seconds: validated.not_before_unix_seconds(),
            not_after_unix_seconds: validated.not_after_unix_seconds(),
        }
    }

    pub(crate) fn from_persisted(
        ca_identity: &CaIdentity,
        host: CanonicalHost,
        leaf_certificate_der: Vec<u8>,
        ca_certificate_chain_der: Vec<Vec<u8>>,
        private_key_der: Zeroizing<Box<[u8]>>,
    ) -> Result<Option<Self>, MitmError> {
        let key_pair = SecretKey::from_pkcs8_der(&private_key_der)
            .map_err(|_| MitmError::InvalidPrivateKey)?;
        let leaf_spki_der = key_pair
            .public_key()
            .to_public_key_der()
            .map_err(|_| MitmError::InvalidPrivateKey)?
            .as_bytes()
            .to_vec();
        let validated = validate_persisted_leaf(
            ca_identity,
            host.clone(),
            leaf_spki_der,
            leaf_certificate_der,
            ca_certificate_chain_der,
        )?;
        Ok(validated
            .map(|leaf| Self::from_validated(host, ca_identity.id(), &leaf, private_key_der)))
    }

    /// Returns the canonical host represented by this leaf.
    #[must_use]
    pub const fn host(&self) -> &CanonicalHost {
        &self.host
    }

    /// Returns the exact CA identity that issued this leaf.
    #[must_use]
    pub const fn ca_identity_id(&self) -> CaIdentityId {
        self.ca_identity_id
    }

    /// Returns the validated leaf certificate DER.
    #[must_use]
    pub fn leaf_certificate_der(&self) -> &[u8] {
        &self.leaf_certificate_der
    }

    /// Returns the validated issuing-CA-to-root chain DER.
    #[must_use]
    pub fn ca_certificate_chain_der(&self) -> &[Vec<u8>] {
        &self.ca_certificate_chain_der
    }

    /// Returns the leaf not-before Unix timestamp.
    #[must_use]
    pub const fn not_before_unix_seconds(&self) -> i64 {
        self.not_before_unix_seconds
    }

    /// Returns the leaf not-after Unix timestamp.
    #[must_use]
    pub const fn not_after_unix_seconds(&self) -> i64 {
        self.not_after_unix_seconds
    }

    pub(crate) fn private_key_der(&self) -> &[u8] {
        &self.private_key_der
    }
}

impl fmt::Debug for MitmServerIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MitmServerIdentity")
            .field("host", &self.host)
            .field("ca_identity_id", &self.ca_identity_id)
            .field(
                "leaf_certificate_der_bytes",
                &self.leaf_certificate_der.len(),
            )
            .field(
                "ca_chain_certificates",
                &self.ca_certificate_chain_der.len(),
            )
            .field("private_key_der", &"[REDACTED]")
            .field("private_key_der_bytes", &self.private_key_der().len())
            .field("not_before_unix_seconds", &self.not_before_unix_seconds)
            .field("not_after_unix_seconds", &self.not_after_unix_seconds)
            .finish()
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct CacheKey {
    host: CanonicalHost,
    ca_identity_id: CaIdentityId,
}

struct FlightState {
    waiters: usize,
    result: Option<Result<Arc<MitmServerIdentity>, MitmError>>,
}

struct IssuanceFlight {
    state: Mutex<FlightState>,
    notify: Notify,
    #[cfg(unix)]
    publication_gate: Arc<PublicationGate>,
}

impl IssuanceFlight {
    fn new() -> Self {
        Self {
            state: Mutex::new(FlightState {
                waiters: 0,
                result: None,
            }),
            notify: Notify::new(),
            #[cfg(unix)]
            publication_gate: Arc::new(PublicationGate::new()),
        }
    }

    fn add_waiter(&self) {
        let mut state = self.state.lock().expect("issuance flight lock poisoned");
        state.waiters = state.waiters.saturating_add(1);
    }

    async fn wait(&self) -> Result<Arc<MitmServerIdentity>, MitmError> {
        loop {
            let notified = self.notify.notified();
            if let Some(result) = self
                .state
                .lock()
                .expect("issuance flight lock poisoned")
                .result
                .clone()
            {
                return result;
            }
            notified.await;
        }
    }
}

struct WaiterGuard {
    flight: Arc<IssuanceFlight>,
}

impl WaiterGuard {
    fn new(flight: Arc<IssuanceFlight>) -> Self {
        flight.add_waiter();
        Self { flight }
    }
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        let mut state = self
            .flight
            .state
            .lock()
            .expect("issuance flight lock poisoned");
        state.waiters = state.waiters.saturating_sub(1);
        let abandoned = state.waiters == 0;
        drop(state);
        #[cfg(unix)]
        if abandoned {
            self.flight.publication_gate.cancel();
        }
        #[cfg(not(unix))]
        let _ = abandoned;
    }
}

struct ManagerState {
    accepting: bool,
    clock_high_water: Option<i64>,
    rollback_floor: Option<i64>,
    clock_epoch: u64,
    cache: LruCache<CacheKey, Arc<MitmServerIdentity>>,
    flights: HashMap<CacheKey, Arc<IssuanceFlight>>,
    workers: HashMap<u64, JoinHandle<()>>,
    next_worker_id: u64,
}

struct ManagerInner {
    ca_identity: CaIdentity,
    signer: CaSignerHandle,
    clock: Arc<dyn MitmWallClock>,
    admission: Arc<ProcessAdmission>,
    #[cfg(unix)]
    leaf_writer: Option<LeafStorageWriter>,
    state: Mutex<ManagerState>,
}

struct ProcessAdmission {
    call_slots: Arc<Semaphore>,
    issuance_slots: Arc<Semaphore>,
    call_capacity: usize,
    #[cfg(test)]
    issuance_capacity: usize,
}

impl ProcessAdmission {
    fn new(call_slots: usize, issuance_slots: usize) -> Self {
        Self {
            call_slots: Arc::new(Semaphore::new(call_slots)),
            issuance_slots: Arc::new(Semaphore::new(issuance_slots)),
            call_capacity: call_slots,
            #[cfg(test)]
            issuance_capacity: issuance_slots,
        }
    }
}

/// Bounded, single-flight managed MITM identity service.
pub struct MitmIdentityManager {
    inner: Arc<ManagerInner>,
}

impl MitmIdentityManager {
    /// Creates a managed identity service using system wall time.
    ///
    /// This constructor accepts no storage, path, persistence, or CA private-key
    /// input. Signing authority is available only through `signer`.
    #[must_use]
    pub fn new_managed(
        ca_identity: CaIdentity,
        signer: CaSignerHandle,
        limits: MitmLimits,
    ) -> Self {
        Self::new_managed_with_clock(ca_identity, signer, limits, Arc::new(SystemMitmWallClock))
    }

    /// Creates a managed identity service using an explicit trusted wall clock.
    ///
    /// This constructor accepts no storage, path, persistence, or CA private-key
    /// input. Signing authority is available only through `signer`.
    #[must_use]
    pub fn new_managed_with_clock(
        ca_identity: CaIdentity,
        signer: CaSignerHandle,
        limits: MitmLimits,
        clock: Arc<dyn MitmWallClock>,
    ) -> Self {
        Self::new_managed_with_clock_and_admission(
            ca_identity,
            signer,
            limits,
            clock,
            Arc::clone(&PROCESS_ADMISSION),
        )
    }

    fn new_managed_with_clock_and_admission(
        ca_identity: CaIdentity,
        signer: CaSignerHandle,
        limits: MitmLimits,
        clock: Arc<dyn MitmWallClock>,
        admission: Arc<ProcessAdmission>,
    ) -> Self {
        #[cfg(unix)]
        {
            Self::new_inner(ca_identity, signer, limits, clock, admission, None, None)
        }
        #[cfg(not(unix))]
        {
            Self::new_inner(ca_identity, signer, limits, clock, admission)
        }
    }

    /// Creates a persistent identity service from fully recovered leaf storage.
    #[cfg(unix)]
    pub(crate) fn new_with_storage(
        ca_identity: CaIdentity,
        signer: CaSignerHandle,
        limits: MitmLimits,
        clock: Arc<dyn MitmWallClock>,
        initial_time: i64,
        activation: LeafStorageActivation,
    ) -> Self {
        Self::new_inner(
            ca_identity,
            signer,
            limits,
            clock,
            Arc::clone(&PROCESS_ADMISSION),
            Some(activation),
            Some(initial_time),
        )
    }

    #[cfg(unix)]
    fn new_inner(
        ca_identity: CaIdentity,
        signer: CaSignerHandle,
        limits: MitmLimits,
        clock: Arc<dyn MitmWallClock>,
        admission: Arc<ProcessAdmission>,
        activation: Option<LeafStorageActivation>,
        initial_time: Option<i64>,
    ) -> Self {
        let (recovered, leaf_writer) = activation
            .map(|activation| (activation.identities, Some(activation.writer)))
            .unwrap_or_default();
        let mut cache = LruCache::new(limits.cached_identities);
        if let Some(now) = initial_time {
            for identity in recovered.into_iter().rev() {
                if identity_is_serviceable(&identity, &ca_identity, now) {
                    let key = CacheKey {
                        host: identity.host().clone(),
                        ca_identity_id: identity.ca_identity_id(),
                    };
                    cache.put(key, identity);
                }
            }
        }
        Self {
            inner: Arc::new(ManagerInner {
                ca_identity,
                signer,
                clock,
                admission,
                leaf_writer,
                state: Mutex::new(ManagerState {
                    accepting: true,
                    clock_high_water: initial_time,
                    rollback_floor: None,
                    clock_epoch: 0,
                    cache,
                    flights: HashMap::new(),
                    workers: HashMap::new(),
                    next_worker_id: 0,
                }),
            }),
        }
    }

    #[cfg(not(unix))]
    fn new_inner(
        ca_identity: CaIdentity,
        signer: CaSignerHandle,
        limits: MitmLimits,
        clock: Arc<dyn MitmWallClock>,
        admission: Arc<ProcessAdmission>,
    ) -> Self {
        Self {
            inner: Arc::new(ManagerInner {
                ca_identity,
                signer,
                clock,
                admission,
                state: Mutex::new(ManagerState {
                    accepting: true,
                    clock_high_water: None,
                    rollback_floor: None,
                    clock_epoch: 0,
                    cache: LruCache::new(limits.cached_identities),
                    flights: HashMap::new(),
                    workers: HashMap::new(),
                    next_worker_id: 0,
                }),
            }),
        }
    }

    /// Resolves or issues the leaf identity for one canonical host.
    ///
    /// The caller deadline covers admission, shared-flight waiting, and signing.
    ///
    /// # Errors
    ///
    /// Returns a sanitized capacity, time, shutdown, clock, key-generation,
    /// signer, or certificate-validation error.
    ///
    /// # Panics
    ///
    /// Panics if a manager synchronization lock was poisoned by an earlier
    /// panic while mutating manager state.
    pub async fn identity_for_host(
        &self,
        host: CanonicalHost,
        deadline: Instant,
    ) -> Result<Arc<MitmServerIdentity>, MitmError> {
        let mut call_permit = Some(
            self.inner
                .admission
                .call_slots
                .clone()
                .try_acquire_owned()
                .map_err(|error| match error {
                    TryAcquireError::Closed => MitmError::ShuttingDown,
                    TryAcquireError::NoPermits => {
                        MitmError::CapacityExceeded(MitmAdmissionDenial::identity_call_capacity(
                            self.inner.admission.call_capacity,
                        ))
                    }
                })?,
        );
        if deadline <= Instant::now() {
            return Err(MitmError::Timeout);
        }

        let checked_time = self.inner.checked_wall_time()?;
        let key = CacheKey {
            host,
            ca_identity_id: self.inner.ca_identity.id(),
        };

        let (flight, start_worker) = {
            let mut state = self.inner.state.lock().expect("manager lock poisoned");
            if !state.accepting {
                return Err(MitmError::ShuttingDown);
            }
            if state.rollback_floor.is_some() || state.clock_epoch != checked_time.epoch {
                return Err(MitmError::ClockRollback);
            }

            if let Some(identity) = state.cache.get(&key).cloned() {
                if identity_is_serviceable(
                    &identity,
                    &self.inner.ca_identity,
                    checked_time.unix_seconds,
                ) {
                    return Ok(identity);
                }
                state.cache.pop(&key);
            }

            if let Some(flight) = state.flights.get(&key).cloned() {
                (flight, false)
            } else {
                let flight = Arc::new(IssuanceFlight::new());
                state.flights.insert(key.clone(), Arc::clone(&flight));
                (flight, true)
            }
        };
        let waiter = WaiterGuard::new(Arc::clone(&flight));

        if start_worker {
            let worker_call_permit = call_permit
                .take()
                .expect("initiating call owns its admission permit");
            self.inner
                .start_worker(key, &flight, deadline, checked_time, worker_call_permit)?;
        }

        let result =
            tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), flight.wait())
                .await
                .map_err(|_| MitmError::Timeout)?;
        drop(waiter);
        let identity = result?;
        let final_time = self.inner.checked_wall_time()?;
        let state = self.inner.state.lock().expect("manager lock poisoned");
        if state.rollback_floor.is_some() || state.clock_epoch != final_time.epoch {
            return Err(MitmError::ClockRollback);
        }
        if !identity_is_serviceable(&identity, &self.inner.ca_identity, final_time.unix_seconds) {
            return Err(MitmError::InvalidValidity);
        }
        Ok(identity)
    }

    /// Stops accepting work, rejects waiters, and cancels issuance workers.
    pub fn begin_shutdown(&self) {
        self.inner.begin_shutdown();
    }

    /// Stops the manager and joins every issuance worker tracked at shutdown.
    ///
    /// # Panics
    ///
    /// Panics if a manager synchronization lock was poisoned by an earlier
    /// panic while mutating manager state.
    pub async fn shutdown_and_join(&self) {
        self.begin_shutdown();
        #[cfg(unix)]
        let leaf_writer = self.inner.leaf_writer.clone();
        let workers = loop {
            let finished = {
                let state = self.inner.state.lock().expect("manager lock poisoned");
                state.workers.values().all(JoinHandle::is_finished)
            };
            if finished {
                let mut state = self.inner.state.lock().expect("manager lock poisoned");
                if state.workers.values().all(JoinHandle::is_finished) {
                    break state
                        .workers
                        .drain()
                        .map(|(_, worker)| worker)
                        .collect::<Vec<_>>();
                }
            }
            tokio::task::yield_now().await;
        };
        for worker in workers {
            let _ = worker.await;
        }
        #[cfg(unix)]
        {
            if let Some(writer) = leaf_writer {
                let _ = writer.shutdown_and_join().await;
            }
        }
    }
}

impl ManagerInner {
    fn checked_wall_time(&self) -> Result<CheckedTime, MitmError> {
        let wall_time = self.clock.unix_seconds()?;
        let mut state = self.state.lock().expect("manager lock poisoned");

        if let Some(rollback_floor) = state.rollback_floor {
            if wall_time < rollback_floor {
                state.cache.clear();
                return Err(MitmError::ClockRollback);
            }
            state.rollback_floor = None;
        }

        match state.clock_high_water {
            None => {
                state.clock_high_water = Some(wall_time);
                Ok(CheckedTime {
                    unix_seconds: wall_time,
                    epoch: state.clock_epoch,
                })
            }
            Some(high_water) if wall_time >= high_water => {
                state.clock_high_water = Some(wall_time);
                Ok(CheckedTime {
                    unix_seconds: wall_time,
                    epoch: state.clock_epoch,
                })
            }
            Some(high_water)
                if high_water.saturating_sub(wall_time)
                    <= WALL_CLOCK_ROLLBACK_TOLERANCE_SECONDS =>
            {
                Ok(CheckedTime {
                    unix_seconds: high_water,
                    epoch: state.clock_epoch,
                })
            }
            Some(high_water) => {
                state.cache.clear();
                state.rollback_floor = Some(high_water);
                state.clock_epoch = state.clock_epoch.wrapping_add(1);
                Err(MitmError::ClockRollback)
            }
        }
    }

    fn start_worker(
        self: &Arc<Self>,
        key: CacheKey,
        flight: &Arc<IssuanceFlight>,
        deadline: Instant,
        checked_time: CheckedTime,
        call_permit: OwnedSemaphorePermit,
    ) -> Result<(), MitmError> {
        let mut state = self.state.lock().expect("manager lock poisoned");
        if !state.accepting {
            state.flights.remove(&key);
            set_flight_result(flight, Err(MitmError::ShuttingDown));
            return Err(MitmError::ShuttingDown);
        }
        state.workers.retain(|_, worker| !worker.is_finished());
        let worker_id = state.next_worker_id;
        state.next_worker_id = state.next_worker_id.wrapping_add(1);
        let inner = Arc::clone(self);
        let completion =
            WorkerCompletionGuard::new(Arc::clone(&inner), key.clone(), Arc::clone(flight));
        let worker = tokio::spawn(async move {
            let _call_permit = call_permit;
            let result = inner
                .issue_identity(
                    &key,
                    deadline,
                    checked_time,
                    #[cfg(unix)]
                    Arc::clone(&completion.flight.publication_gate),
                )
                .await;
            let completion_epoch = result.as_ref().ok().map(|issued| issued.clock_epoch);
            let identity_result = result.map(|issued| issued.identity);
            completion.finish(completion_epoch, identity_result);
        });
        state.workers.insert(worker_id, worker);
        Ok(())
    }

    async fn issue_identity(
        self: &Arc<Self>,
        key: &CacheKey,
        deadline: Instant,
        checked_time: CheckedTime,
        #[cfg(unix)] publication_gate: Arc<PublicationGate>,
    ) -> Result<IssuedIdentity, MitmError> {
        let _issuance_permit =
            acquire_before(Arc::clone(&self.admission.issuance_slots), deadline).await?;

        let now = checked_time.unix_seconds;
        if now < self.ca_identity.not_before_unix_seconds()
            || self
                .ca_identity
                .not_after_unix_seconds()
                .saturating_sub(now)
                <= LEAF_RENEWAL_WINDOW_SECONDS
        {
            return Err(MitmError::InvalidValidity);
        }

        let key_pair = SecretKey::try_generate_from_rng(&mut SysRng)
            .map_err(|_| MitmError::KeyGenerationFailed)?;
        let spki_der = key_pair
            .public_key()
            .to_public_key_der()
            .map_err(|_| MitmError::KeyGenerationFailed)?;
        let encoded_private_key = key_pair
            .to_pkcs8_der()
            .map_err(|_| MitmError::KeyGenerationFailed)?;
        let private_key_der =
            Zeroizing::new(encoded_private_key.as_bytes().to_vec().into_boxed_slice());
        let mut request_binding = [0_u8; ISSUANCE_BINDING_BYTES];
        SysRng
            .try_fill_bytes(&mut request_binding)
            .map_err(|_| MitmError::KeyGenerationFailed)?;

        let not_before = now
            .saturating_sub(MAX_LEAF_BACKDATE_SECONDS)
            .max(self.ca_identity.not_before_unix_seconds());
        let not_after = not_before
            .saturating_add(MAX_LEAF_VALIDITY_SECONDS)
            .min(self.ca_identity.not_after_unix_seconds());
        if not_after.saturating_sub(now) <= LEAF_RENEWAL_WINDOW_SECONDS {
            return Err(MitmError::InvalidValidity);
        }
        let request = LeafSigningRequest::new(
            &self.ca_identity,
            key.host.clone(),
            spki_der.as_bytes().to_vec(),
            not_before,
            not_after,
            request_binding,
        )?;

        let signer_deadline = deadline.min(
            Instant::now()
                .checked_add(Duration::from_secs(MAX_SIGNER_CALL_SECONDS))
                .ok_or(MitmError::Timeout)?,
        );
        let issued = tokio::time::timeout_at(
            tokio::time::Instant::from_std(signer_deadline),
            self.signer.sign(request.clone()),
        )
        .await
        .map_err(|_| MitmError::Timeout)??;
        let validated = validate_issued_leaf(&self.ca_identity, &request, &issued)?;
        let identity = Arc::new(MitmServerIdentity::from_validated(
            key.host.clone(),
            key.ca_identity_id,
            &validated,
            private_key_der,
        ));
        let completion_time = self.checked_wall_time()?;
        if completion_time.epoch != checked_time.epoch
            || !identity_is_serviceable(&identity, &self.ca_identity, completion_time.unix_seconds)
        {
            return Err(MitmError::InvalidValidity);
        }
        #[cfg(unix)]
        let identity = {
            if let Some(writer) = &self.leaf_writer {
                writer
                    .publish(identity, publication_gate)
                    .await
                    .map_err(MitmError::from)?
            } else {
                identity
            }
        };
        Ok(IssuedIdentity {
            identity,
            clock_epoch: completion_time.epoch,
        })
    }

    fn finish_worker(
        &self,
        key: &CacheKey,
        flight: &Arc<IssuanceFlight>,
        completion_epoch: Option<u64>,
        mut result: Result<Arc<MitmServerIdentity>, MitmError>,
    ) {
        let mut state = self.state.lock().expect("manager lock poisoned");
        state.flights.remove(key);
        let mut flight_state = flight.state.lock().expect("issuance flight lock poisoned");
        if !state.accepting {
            result = Err(MitmError::ShuttingDown);
        } else if state.rollback_floor.is_some()
            || completion_epoch.is_some_and(|epoch| epoch != state.clock_epoch)
        {
            result = Err(MitmError::ClockRollback);
        } else if flight_state.waiters == 0 {
            // An issuance abandoned by every caller is never cached.
        } else if let Ok(identity) = &result {
            state.cache.put(key.clone(), Arc::clone(identity));
        }
        flight_state.result = Some(result);
        drop(flight_state);
        drop(state);
        flight.notify.notify_waiters();
    }

    fn begin_shutdown(&self) {
        let flights = {
            let mut state = self.state.lock().expect("manager lock poisoned");
            if !state.accepting {
                return;
            }
            state.accepting = false;
            state.cache.clear();
            let flights = state.flights.values().cloned().collect::<Vec<_>>();
            #[cfg(unix)]
            for flight in &flights {
                flight.publication_gate.cancel();
            }
            state.flights.clear();
            flights
        };
        #[cfg(unix)]
        {
            if let Some(writer) = &self.leaf_writer {
                writer.begin_shutdown();
            }
        }
        for flight in flights {
            set_flight_result(&flight, Err(MitmError::ShuttingDown));
        }
        let state = self.state.lock().expect("manager lock poisoned");
        for worker in state.workers.values() {
            worker.abort();
        }
    }
}

#[derive(Clone, Copy)]
struct CheckedTime {
    unix_seconds: i64,
    epoch: u64,
}

struct IssuedIdentity {
    identity: Arc<MitmServerIdentity>,
    clock_epoch: u64,
}

struct WorkerCompletionGuard {
    inner: Arc<ManagerInner>,
    key: CacheKey,
    flight: Arc<IssuanceFlight>,
    finished: bool,
}

impl WorkerCompletionGuard {
    fn new(inner: Arc<ManagerInner>, key: CacheKey, flight: Arc<IssuanceFlight>) -> Self {
        Self {
            inner,
            key,
            flight,
            finished: false,
        }
    }

    fn finish(
        mut self,
        completion_epoch: Option<u64>,
        result: Result<Arc<MitmServerIdentity>, MitmError>,
    ) {
        self.finished = true;
        self.inner
            .finish_worker(&self.key, &self.flight, completion_epoch, result);
    }
}

impl Drop for WorkerCompletionGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.inner
                .finish_worker(&self.key, &self.flight, None, Err(MitmError::SignerFailed));
        }
    }
}

fn set_flight_result(flight: &IssuanceFlight, result: Result<Arc<MitmServerIdentity>, MitmError>) {
    flight
        .state
        .lock()
        .expect("issuance flight lock poisoned")
        .result = Some(result);
    flight.notify.notify_waiters();
}

async fn acquire_before(
    semaphore: Arc<Semaphore>,
    deadline: Instant,
) -> Result<OwnedSemaphorePermit, MitmError> {
    tokio::time::timeout_at(
        tokio::time::Instant::from_std(deadline),
        semaphore.acquire_owned(),
    )
    .await
    .map_err(|_| MitmError::Timeout)?
    .map_err(|_| MitmError::ShuttingDown)
}

fn identity_is_serviceable(
    identity: &MitmServerIdentity,
    ca_identity: &CaIdentity,
    now: i64,
) -> bool {
    identity.ca_identity_id == ca_identity.id()
        && identity.not_before_unix_seconds <= now
        && identity.not_after_unix_seconds.saturating_sub(now) > LEAF_RENEWAL_WINDOW_SECONDS
        && ca_identity.not_after_unix_seconds().saturating_sub(now) > LEAF_RENEWAL_WINDOW_SECONDS
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::fs::{self, OpenOptions};
    #[cfg(unix)]
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    #[cfg(unix)]
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

    use super::*;
    use crate::contracts::{CaSigner, CaSignerFuture};
    #[cfg(unix)]
    use crate::leaf_storage::LeafStorageActivation;
    #[cfg(unix)]
    use crate::standalone::generate_ca;
    #[cfg(unix)]
    use crate::storage::{PrivateStorageRoot, TrustedIdentityFiles};
    use crate::test_certificates::{TestCertificateAuthority, TestLeafProfile};
    #[cfg(unix)]
    use crate::{GeneratedCertificateAuthority, StandaloneCertificateAuthority};
    #[cfg(unix)]
    use base64::Engine as _;
    #[cfg(unix)]
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

    const NOW: i64 = 1_735_689_600;
    const CA_NOT_BEFORE: i64 = 1_577_836_800;
    const CA_NOT_AFTER: i64 = 2_208_988_800;

    #[cfg(unix)]
    static NEXT_STORAGE_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

    #[cfg(unix)]
    struct TestStorageDirectory {
        path: PathBuf,
    }

    #[cfg(unix)]
    impl TestStorageDirectory {
        fn new() -> Self {
            let sequence = NEXT_STORAGE_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .canonicalize()
                .expect("canonical test temp directory")
                .join(format!(
                    "http-access-mitm-manager-storage-{}-{sequence}",
                    std::process::id()
                ));
            fs::create_dir(&path).expect("create manager storage test directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("secure manager storage test directory");
            Self { path }
        }

        fn root(&self) -> PrivateStorageRoot {
            PrivateStorageRoot::open_or_create(&self.path).expect("open manager storage root")
        }

        fn snapshot(&self) -> Vec<(PathBuf, Vec<u8>)> {
            fn collect(root: &Path, directory: &Path, files: &mut Vec<(PathBuf, Vec<u8>)>) {
                let mut entries = fs::read_dir(directory)
                    .expect("read manager storage directory")
                    .map(|entry| entry.expect("read manager storage entry").path())
                    .collect::<Vec<_>>();
                entries.sort();
                for path in entries {
                    if path.is_dir() {
                        collect(root, &path, files);
                    } else {
                        files.push((
                            path.strip_prefix(root)
                                .expect("storage entry is below root")
                                .to_path_buf(),
                            fs::read(&path).expect("read manager storage file"),
                        ));
                    }
                }
            }

            let mut files = Vec::new();
            collect(&self.path, &self.path, &mut files);
            files
        }
    }

    #[cfg(unix)]
    impl Drop for TestStorageDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[cfg(unix)]
    fn write_private_material(path: &Path, bytes: &[u8], mode: u32) {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(mode);
        let mut file = options.open(path).expect("create private test material");
        file.write_all(bytes).expect("write private test material");
    }

    #[cfg(unix)]
    fn pem(label: &str, der: &[u8]) -> Vec<u8> {
        let encoded = BASE64_STANDARD.encode(der);
        let mut output = format!("-----BEGIN {label}-----\n");
        for line in encoded.as_bytes().chunks(64) {
            output.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
            output.push('\n');
        }
        output.push_str("-----END ");
        output.push_str(label);
        output.push_str("-----\n");
        output.into_bytes()
    }

    #[cfg(unix)]
    fn open_file_authority(
        certificate_path: &Path,
        private_key_path: &Path,
    ) -> StandaloneCertificateAuthority {
        let files = TrustedIdentityFiles::open(certificate_path, private_key_path)
            .expect("open standalone authority material");
        StandaloneCertificateAuthority::from_files(files)
            .expect("load standalone authority material")
    }

    struct ManualClock(AtomicI64);

    impl ManualClock {
        fn new(now: i64) -> Self {
            Self(AtomicI64::new(now))
        }

        fn set(&self, now: i64) {
            self.0.store(now, Ordering::Release);
        }
    }

    impl MitmWallClock for ManualClock {
        fn unix_seconds(&self) -> Result<i64, MitmError> {
            Ok(self.0.load(Ordering::Acquire))
        }
    }

    struct ActiveCall<'a> {
        active: &'a AtomicUsize,
        drop_delay_millis: &'a AtomicUsize,
    }

    impl Drop for ActiveCall<'_> {
        fn drop(&mut self) {
            let delay = self.drop_delay_millis.load(Ordering::Acquire);
            if delay != 0 {
                std::thread::sleep(Duration::from_millis(
                    u64::try_from(delay).expect("test delay fits u64"),
                ));
            }
            self.active.fetch_sub(1, Ordering::AcqRel);
        }
    }

    struct TestSigner {
        authority: TestCertificateAuthority,
        calls: AtomicUsize,
        active: AtomicUsize,
        maximum_active: AtomicUsize,
        failures: AtomicUsize,
        panics: AtomicUsize,
        drop_delay_millis: AtomicUsize,
        gate: Mutex<Option<Arc<Semaphore>>>,
    }

    impl TestSigner {
        fn block(&self) -> Arc<Semaphore> {
            let gate = Arc::new(Semaphore::new(0));
            *self.gate.lock().expect("signer gate lock poisoned") = Some(Arc::clone(&gate));
            gate
        }

        fn unblock(&self) {
            *self.gate.lock().expect("signer gate lock poisoned") = None;
        }

        fn fail_next(&self) {
            self.failures.fetch_add(1, Ordering::AcqRel);
        }

        fn panic_next(&self) {
            self.panics.fetch_add(1, Ordering::AcqRel);
        }

        fn delay_active_drop(&self, milliseconds: usize) {
            self.drop_delay_millis
                .store(milliseconds, Ordering::Release);
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::Acquire)
        }

        fn maximum_active(&self) -> usize {
            self.maximum_active.load(Ordering::Acquire)
        }
    }

    impl CaSigner for TestSigner {
        fn sign(&self, request: LeafSigningRequest) -> CaSignerFuture<'_> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::AcqRel);
                let active = self.active.fetch_add(1, Ordering::AcqRel) + 1;
                self.maximum_active.fetch_max(active, Ordering::AcqRel);
                let _active_call = ActiveCall {
                    active: &self.active,
                    drop_delay_millis: &self.drop_delay_millis,
                };

                let should_panic = self
                    .panics
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                        remaining.checked_sub(1)
                    })
                    .is_ok();
                assert!(!should_panic, "test signer panic");

                let should_fail = self
                    .failures
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                        remaining.checked_sub(1)
                    })
                    .is_ok();
                if should_fail {
                    return Err(MitmError::SignerFailed);
                }

                let gate = self.gate.lock().expect("signer gate lock poisoned").clone();
                if let Some(gate) = gate {
                    gate.acquire()
                        .await
                        .map_err(|_| MitmError::SignerFailed)?
                        .forget();
                }

                Ok(self.authority.issue(&request, TestLeafProfile::Server))
            })
        }
    }

    fn test_authority(name: &str) -> (CaIdentity, Arc<TestSigner>) {
        let authority = TestCertificateAuthority::root(name, CA_NOT_BEFORE, CA_NOT_AFTER);
        let ca_identity = authority.identity().clone();
        let signer = Arc::new(TestSigner {
            authority,
            calls: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            maximum_active: AtomicUsize::new(0),
            failures: AtomicUsize::new(0),
            panics: AtomicUsize::new(0),
            drop_delay_millis: AtomicUsize::new(0),
            gate: Mutex::new(None),
        });
        (ca_identity, signer)
    }

    fn test_manager(
        cache_size: usize,
    ) -> (Arc<MitmIdentityManager>, Arc<TestSigner>, Arc<ManualClock>) {
        test_manager_with_admission(
            cache_size,
            Arc::new(ProcessAdmission::new(
                MAX_ACTIVE_ISSUANCE_CALLS,
                MAX_CONCURRENT_ISSUANCES,
            )),
        )
    }

    fn test_manager_with_admission(
        cache_size: usize,
        admission: Arc<ProcessAdmission>,
    ) -> (Arc<MitmIdentityManager>, Arc<TestSigner>, Arc<ManualClock>) {
        let (ca_identity, signer) = test_authority("manager test CA");
        let clock = Arc::new(ManualClock::new(NOW));
        let signer_handle = CaSignerHandle::new(signer.clone());
        let clock_handle: Arc<dyn MitmWallClock> = clock.clone();
        let manager = MitmIdentityManager::new_managed_with_clock_and_admission(
            ca_identity,
            signer_handle,
            MitmLimits::new(cache_size).expect("valid test limits"),
            clock_handle,
            admission,
        );
        (Arc::new(manager), signer, clock)
    }

    #[cfg(unix)]
    fn persistent_test_manager(
        directory: &TestStorageDirectory,
        cache_size: usize,
    ) -> (
        Arc<MitmIdentityManager>,
        Arc<TestSigner>,
        Arc<ManualClock>,
        Arc<CaIdentity>,
    ) {
        let (ca_identity, signer) = test_authority("persistent manager test CA");
        let ca_identity = Arc::new(ca_identity);
        let activation = LeafStorageActivation::activate(
            &directory.root(),
            Arc::clone(&ca_identity),
            cache_size,
        )
        .expect("activate persistent manager storage");
        let clock = Arc::new(ManualClock::new(NOW));
        let clock_handle: Arc<dyn MitmWallClock> = clock.clone();
        let manager = MitmIdentityManager::new_with_storage(
            ca_identity.as_ref().clone(),
            CaSignerHandle::new(signer.clone()),
            MitmLimits::new(cache_size).expect("valid persistent manager limits"),
            clock_handle,
            NOW,
            activation,
        );
        (Arc::new(manager), signer, clock, ca_identity)
    }

    fn production_test_manager(name: &str) -> MitmIdentityManager {
        let (ca_identity, signer) = test_authority(name);
        MitmIdentityManager::new_managed_with_clock(
            ca_identity,
            CaSignerHandle::new(signer),
            MitmLimits::new(8).expect("valid test limits"),
            Arc::new(ManualClock::new(NOW)),
        )
    }

    fn host(name: &str) -> CanonicalHost {
        CanonicalHost::new(name).expect("canonical test host")
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    async fn wait_for_calls(signer: &TestSigner, expected: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while signer.calls() < expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("signer reached expected call count");
    }

    #[tokio::test]
    async fn same_host_issuance_is_single_flight() {
        let (manager, signer, _) = test_manager(8);
        let gate = signer.block();
        let mut calls = Vec::new();
        for _ in 0..32 {
            let manager = Arc::clone(&manager);
            calls.push(tokio::spawn(async move {
                manager
                    .identity_for_host(host("same.test"), deadline())
                    .await
            }));
        }
        wait_for_calls(&signer, 1).await;
        assert_eq!(signer.calls(), 1);
        gate.add_permits(1);
        let first = calls
            .remove(0)
            .await
            .expect("join identity call")
            .expect("issue identity");
        for call in calls {
            let identity = call
                .await
                .expect("join identity call")
                .expect("issue identity");
            assert!(Arc::ptr_eq(&first, &identity));
        }
    }

    #[tokio::test]
    async fn different_host_issuance_obeys_exact_concurrency_bound() {
        let (manager, signer, _) = test_manager(32);
        let gate = signer.block();
        let mut calls = Vec::new();
        for index in 0..=MAX_CONCURRENT_ISSUANCES {
            let manager = Arc::clone(&manager);
            calls.push(tokio::spawn(async move {
                manager
                    .identity_for_host(host(&format!("host-{index}.test")), deadline())
                    .await
            }));
        }
        wait_for_calls(&signer, MAX_CONCURRENT_ISSUANCES).await;
        assert_eq!(signer.calls(), MAX_CONCURRENT_ISSUANCES);
        gate.add_permits(MAX_CONCURRENT_ISSUANCES);
        wait_for_calls(&signer, MAX_CONCURRENT_ISSUANCES + 1).await;
        gate.add_permits(1);
        for call in calls {
            call.await
                .expect("join identity call")
                .expect("issue identity");
        }
        assert_eq!(signer.maximum_active(), MAX_CONCURRENT_ISSUANCES);
    }

    #[test]
    fn production_managers_share_exact_process_admission() {
        let first = production_test_manager("first process admission CA");
        let second = production_test_manager("second process admission CA");
        assert!(Arc::ptr_eq(&first.inner.admission, &second.inner.admission));
        assert!(Arc::ptr_eq(&first.inner.admission, &PROCESS_ADMISSION));
        assert_eq!(
            first.inner.admission.call_capacity,
            MAX_ACTIVE_ISSUANCE_CALLS
        );
        assert_eq!(
            first.inner.admission.issuance_capacity,
            MAX_CONCURRENT_ISSUANCES
        );
    }

    #[tokio::test]
    async fn process_admission_bounds_calls_and_issuance_across_managers() {
        let admission = Arc::new(ProcessAdmission::new(2, 1));
        let (first, first_signer, _) = test_manager_with_admission(8, Arc::clone(&admission));
        let (second, second_signer, _) = test_manager_with_admission(8, Arc::clone(&admission));
        let first_gate = first_signer.block();
        let second_gate = second_signer.block();

        let first_call = tokio::spawn(async move {
            first
                .identity_for_host(host("first-process.test"), deadline())
                .await
        });
        wait_for_calls(&first_signer, 1).await;

        let second_for_call = Arc::clone(&second);
        let second_call = tokio::spawn(async move {
            second_for_call
                .identity_for_host(host("second-process.test"), deadline())
                .await
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while admission.call_slots.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("fill shared call capacity");
        assert_eq!(second_signer.calls(), 0);
        let Err(MitmError::CapacityExceeded(denial)) = second
            .identity_for_host(host("overflow-process.test"), deadline())
            .await
        else {
            panic!("shared call capacity did not return typed denial facts");
        };
        assert_eq!(
            denial.stage(),
            crate::MitmAdmissionStage::IdentityPreparation
        );
        assert_eq!(
            denial.resource(),
            crate::MitmLimitingResource::ActiveIdentityCalls
        );
        assert_eq!(denial.scope(), crate::MitmResourceScope::Global);
        assert_eq!(denial.current_usage(), 2);
        assert_eq!(denial.configured_limit(), 2);
        assert_eq!(denial.requested(), 1);
        assert_eq!(denial.unit(), crate::MitmResourceUnit::Operations);
        assert!(!format!("{denial:?}").contains("overflow-process.test"));

        first_gate.add_permits(1);
        first_call
            .await
            .expect("join first process call")
            .expect("finish first process call");
        wait_for_calls(&second_signer, 1).await;
        second_gate.add_permits(1);
        second_call
            .await
            .expect("join second process call")
            .expect("finish second process call");

        second
            .identity_for_host(host("second-process.test"), deadline())
            .await
            .expect("released call capacity admits the next preparation");
        assert_eq!(admission.call_slots.available_permits(), 2);
        assert_eq!(admission.issuance_slots.available_permits(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn strict_generated_mitm_uses_exact_cache_persistence_and_private_storage() {
        let directory = TestStorageDirectory::new();
        let limits = MitmLimits::new(4).expect("valid generated limits");
        let memory_only = GeneratedCertificateAuthority::open_or_generate(directory.root(), NOW)
            .expect("open generated authority")
            .into_identity_manager(limits)
            .expect("activate generated memory-only manager");
        memory_only
            .identity_for_host(host("generated-memory-only.test"), deadline())
            .await
            .expect("issue memory-only generated identity");
        assert!(!directory.path.join("leaves.current").exists());
        memory_only.shutdown_and_join().await;

        let manager = GeneratedCertificateAuthority::open_or_generate(directory.root(), NOW)
            .expect("reopen generated authority")
            .into_persisting_identity_manager(limits)
            .expect("activate generated persistent manager");
        let issued = manager
            .identity_for_host(host("generated-persisted.test"), deadline())
            .await
            .expect("return only durably persisted identity");
        assert!(directory.path.join("leaves.current").is_file());
        let private_key = fs::read_dir(&directory.path)
            .expect("read private root")
            .map(|entry| entry.expect("read private root entry").path())
            .find(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("leaf-"))
            })
            .expect("committed leaf generation")
            .join("private-key.der");
        assert_eq!(
            fs::metadata(private_key)
                .expect("private leaf key metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let persisted_snapshot = directory.snapshot();
        let cached = manager
            .identity_for_host(host("generated-persisted.test"), deadline())
            .await
            .expect("serve persistent cache hit without writer I/O");
        assert!(Arc::ptr_eq(&issued, &cached));
        assert_eq!(directory.snapshot(), persisted_snapshot);
        manager.shutdown_and_join().await;

        let recovered = GeneratedCertificateAuthority::open_or_generate(directory.root(), NOW)
            .expect("reopen generated authority for recovery")
            .into_persisting_identity_manager(limits)
            .expect("recover generated persistent manager");
        let recovered_snapshot = directory.snapshot();
        let recovered_identity = recovered
            .identity_for_host(host("generated-persisted.test"), deadline())
            .await
            .expect("serve recovered identity without signing or persistence");
        assert_eq!(
            recovered_identity.leaf_certificate_der(),
            issued.leaf_certificate_der()
        );
        assert_eq!(directory.snapshot(), recovered_snapshot);
        recovered.shutdown_and_join().await;

        let manifest_path = directory.path.join("leaves.current");
        fs::write(&manifest_path, b"malformed\n").expect("corrupt generated leaf manifest");
        let malformed_snapshot = directory.snapshot();
        let authority = GeneratedCertificateAuthority::open_or_generate(directory.root(), NOW)
            .expect("CA state remains independently valid");
        assert!(matches!(
            authority.into_identity_manager(limits),
            Err(MitmError::StorageFailed)
        ));
        assert_eq!(directory.snapshot(), malformed_snapshot);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn strict_files_mitm_uses_exact_material_without_leaf_persistence() {
        let directory = TestStorageDirectory::new();
        let material = TestStorageDirectory::new();
        let generated = generate_ca(NOW).expect("generate file-backed authority");
        let certificate_path = material.path.join("ca.pem");
        let private_key_path = material.path.join("ca-key.pem");
        write_private_material(
            &certificate_path,
            &pem("CERTIFICATE", &generated.certificate_chain_der[0]),
            0o644,
        );
        write_private_material(
            &private_key_path,
            &pem("PRIVATE KEY", &generated.private_key_pkcs8_der),
            0o600,
        );
        let manager = open_file_authority(&certificate_path, &private_key_path)
            .into_identity_manager(
                &directory.root(),
                MitmLimits::new(4).expect("valid file-backed limits"),
            )
            .expect("activate file-backed memory-only manager");
        let storage_before = directory.snapshot();
        let identity = manager
            .identity_for_host(host("file-backed.test"), deadline())
            .await
            .expect("issue from exact file-backed authority");
        assert_eq!(
            identity.ca_certificate_chain_der(),
            generated.certificate_chain_der
        );
        assert_eq!(directory.snapshot(), storage_before);
        assert!(!directory.path.join("leaves.current").exists());
        manager.shutdown_and_join().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn public_file_authority_persists_recovers_and_rejects_malformed_state() {
        let directory = TestStorageDirectory::new();
        let material = TestStorageDirectory::new();
        let generated = generate_ca(NOW).expect("generate persistent file authority");
        let certificate_path = material.path.join("persistent-ca.pem");
        let private_key_path = material.path.join("persistent-ca-key.pem");
        write_private_material(
            &certificate_path,
            &pem("CERTIFICATE", &generated.certificate_chain_der[0]),
            0o644,
        );
        write_private_material(
            &private_key_path,
            &pem("PRIVATE KEY", &generated.private_key_pkcs8_der),
            0o600,
        );
        let limits = MitmLimits::new(4).expect("valid persistent file limits");
        let manager = open_file_authority(&certificate_path, &private_key_path)
            .into_persisting_identity_manager(&directory.root(), limits)
            .expect("activate persistent file-backed manager");
        let issued = manager
            .identity_for_host(host("file-persisted.test"), deadline())
            .await
            .expect("persist file-backed identity");
        manager.shutdown_and_join().await;

        let recovered = open_file_authority(&certificate_path, &private_key_path)
            .into_persisting_identity_manager(&directory.root(), limits)
            .expect("recover persistent file-backed manager");
        let recovered_snapshot = directory.snapshot();
        let recovered_identity = recovered
            .identity_for_host(host("file-persisted.test"), deadline())
            .await
            .expect("serve recovered file-backed identity");
        assert_eq!(
            recovered_identity.leaf_certificate_der(),
            issued.leaf_certificate_der()
        );
        assert_eq!(directory.snapshot(), recovered_snapshot);
        recovered.shutdown_and_join().await;

        let manifest_path = directory.path.join("leaves.current");
        fs::write(&manifest_path, b"malformed\n").expect("corrupt file leaf manifest");
        let malformed_snapshot = directory.snapshot();
        assert!(matches!(
            open_file_authority(&certificate_path, &private_key_path)
                .into_persisting_identity_manager(&directory.root(), limits),
            Err(MitmError::StorageFailed)
        ));
        assert_eq!(directory.snapshot(), malformed_snapshot);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn last_persistent_waiter_cancels_publication_before_commit() {
        let directory = TestStorageDirectory::new();
        let (manager, signer, _, ca_identity) = persistent_test_manager(&directory, 4);
        let signer_gate = signer.block();
        let caller_manager = Arc::clone(&manager);
        let caller = tokio::spawn(async move {
            caller_manager
                .identity_for_host(host("abandoned-persistence.test"), deadline())
                .await
        });
        wait_for_calls(&signer, 1).await;
        caller.abort();
        let _ = caller.await;
        signer_gate.add_permits(1);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if manager
                    .inner
                    .state
                    .lock()
                    .expect("manager lock poisoned")
                    .flights
                    .is_empty()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled persistent flight completed");
        manager.shutdown_and_join().await;

        let recovered = LeafStorageActivation::activate(&directory.root(), ca_identity, 4)
            .expect("recover after cancelled publication");
        assert!(recovered.identities.is_empty());
        recovered
            .writer
            .shutdown_and_join()
            .await
            .expect("join recovery writer");
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_persistent_shutdown_callers_join_storage_thread() {
        let directory = TestStorageDirectory::new();
        let (manager, _, _, ca_identity) = persistent_test_manager(&directory, 4);
        let first_manager = Arc::clone(&manager);
        let first = tokio::spawn(async move { first_manager.shutdown_and_join().await });
        let second_manager = Arc::clone(&manager);
        let second = tokio::spawn(async move { second_manager.shutdown_and_join().await });
        first.await.expect("join first persistent shutdown caller");
        second
            .await
            .expect("join second persistent shutdown caller");

        let recovered = LeafStorageActivation::activate(&directory.root(), ca_identity, 4)
            .expect("reactivate after all shutdown callers joined storage");
        recovered
            .writer
            .shutdown_and_join()
            .await
            .expect("join reactivated writer");
    }

    #[tokio::test]
    async fn failed_or_cancelled_issuance_is_not_cached() {
        let (manager, signer, _) = test_manager(8);
        signer.fail_next();
        let failure = manager
            .identity_for_host(host("failure.test"), deadline())
            .await;
        assert!(
            matches!(failure, Err(MitmError::SignerFailed)),
            "{failure:?}"
        );
        manager
            .identity_for_host(host("failure.test"), deadline())
            .await
            .expect("retry failed issuance");
        assert_eq!(signer.calls(), 2);

        let gate = signer.block();
        let cancelled_manager = Arc::clone(&manager);
        let cancelled = tokio::spawn(async move {
            cancelled_manager
                .identity_for_host(host("cancelled.test"), deadline())
                .await
        });
        wait_for_calls(&signer, 3).await;
        cancelled.abort();
        let _ = cancelled.await;
        gate.add_permits(1);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let no_flight = manager
                    .inner
                    .state
                    .lock()
                    .expect("manager lock poisoned")
                    .flights
                    .is_empty();
                if no_flight {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled flight completed");
        signer.unblock();
        manager
            .identity_for_host(host("cancelled.test"), deadline())
            .await
            .expect("retry cancelled issuance");
        assert_eq!(signer.calls(), 4);
    }

    #[tokio::test]
    async fn panicking_signer_terminalizes_and_removes_each_flight() {
        let (manager, signer, _) = test_manager(8);
        for _ in 0..2 {
            signer.panic_next();
            assert!(matches!(
                manager
                    .identity_for_host(host("panic.test"), deadline())
                    .await,
                Err(MitmError::SignerFailed)
            ));
            assert!(
                manager
                    .inner
                    .state
                    .lock()
                    .expect("manager lock poisoned")
                    .flights
                    .is_empty()
            );
        }
        manager
            .identity_for_host(host("panic.test"), deadline())
            .await
            .expect("retry panicking signer flight");
        assert_eq!(signer.calls(), 3);
    }

    #[tokio::test]
    async fn shutdown_joins_issuance_and_rejects_late_completion() {
        let (manager, signer, _) = test_manager(8);
        let _gate = signer.block();
        let waiting_manager = Arc::clone(&manager);
        let waiting = tokio::spawn(async move {
            waiting_manager
                .identity_for_host(host("shutdown.test"), deadline())
                .await
        });
        wait_for_calls(&signer, 1).await;
        manager.begin_shutdown();
        assert!(!manager.inner.admission.call_slots.is_closed());
        assert!(!manager.inner.admission.issuance_slots.is_closed());
        assert!(matches!(
            waiting.await.expect("join waiting call"),
            Err(MitmError::ShuttingDown)
        ));
        manager.shutdown_and_join().await;
        assert!(matches!(
            manager
                .identity_for_host(host("shutdown.test"), deadline())
                .await,
            Err(MitmError::ShuttingDown)
        ));
        assert!(
            manager
                .inner
                .state
                .lock()
                .expect("manager lock poisoned")
                .workers
                .is_empty()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_shutdown_callers_wait_for_worker_drop() {
        let (manager, signer, _) = test_manager(8);
        let _gate = signer.block();
        signer.delay_active_drop(200);
        let waiting_manager = Arc::clone(&manager);
        let waiting = tokio::spawn(async move {
            waiting_manager
                .identity_for_host(host("concurrent-shutdown.test"), deadline())
                .await
        });
        wait_for_calls(&signer, 1).await;
        manager.begin_shutdown();

        let first_manager = Arc::clone(&manager);
        let mut first = tokio::spawn(async move { first_manager.shutdown_and_join().await });
        let second_manager = Arc::clone(&manager);
        let mut second = tokio::spawn(async move { second_manager.shutdown_and_join().await });
        tokio::select! {
            result = &mut first => {
                result.expect("join first shutdown caller");
                assert_eq!(signer.active.load(Ordering::Acquire), 0);
                second.await.expect("join second shutdown caller");
            }
            result = &mut second => {
                result.expect("join second shutdown caller");
                assert_eq!(signer.active.load(Ordering::Acquire), 0);
                first.await.expect("join first shutdown caller");
            }
        }
        assert!(matches!(
            waiting.await.expect("join waiting identity call"),
            Err(MitmError::ShuttingDown)
        ));
    }

    #[tokio::test]
    async fn leaf_cache_eviction_and_ca_rotation_are_exact() {
        let (manager, signer, _) = test_manager(1);
        manager
            .identity_for_host(host("one.test"), deadline())
            .await
            .expect("issue first host");
        manager
            .identity_for_host(host("two.test"), deadline())
            .await
            .expect("evict first host");
        manager
            .identity_for_host(host("one.test"), deadline())
            .await
            .expect("reissue evicted host");
        assert_eq!(signer.calls(), 3);

        let (rotated, rotated_signer, _) = test_manager(1);
        let rotated_identity = rotated
            .identity_for_host(host("one.test"), deadline())
            .await
            .expect("issue under rotated CA");
        assert_ne!(
            rotated_identity.ca_identity_id(),
            manager.inner.ca_identity.id()
        );
        assert_eq!(rotated_signer.calls(), 1);
    }

    #[tokio::test]
    async fn alpn_changes_reuse_leaf_identity() {
        let (manager, signer, _) = test_manager(8);
        let h1_identity = manager
            .identity_for_host(host("alpn.test"), deadline())
            .await
            .expect("issue identity for H1 configuration");
        let h2_identity = manager
            .identity_for_host(host("alpn.test"), deadline())
            .await
            .expect("reuse identity for H2 configuration");
        assert!(Arc::ptr_eq(&h1_identity, &h2_identity));
        assert_eq!(signer.calls(), 1);
    }

    #[tokio::test]
    async fn managed_identity_cache_never_invokes_storage() {
        let (manager, signer, _) = test_manager(2);
        let identity = manager
            .identity_for_host(host("memory-only.test"), deadline())
            .await
            .expect("issue in-memory identity");
        assert_ne!(identity.private_key_der(), b"");
        let cached = manager
            .identity_for_host(host("memory-only.test"), deadline())
            .await
            .expect("read in-memory cache");
        assert!(Arc::ptr_eq(&identity, &cached));
        assert_eq!(signer.calls(), 1);
    }

    #[tokio::test]
    async fn expired_or_near_expiry_leaf_is_reissued_before_service() {
        let (manager, signer, clock) = test_manager(2);
        let first = manager
            .identity_for_host(host("renew.test"), deadline())
            .await
            .expect("issue first identity");
        clock.set(first.not_after_unix_seconds() - LEAF_RENEWAL_WINDOW_SECONDS);
        let renewed = manager
            .identity_for_host(host("renew.test"), deadline())
            .await
            .expect("renew near-expiry identity");
        assert!(!Arc::ptr_eq(&first, &renewed));
        assert_eq!(signer.calls(), 2);
        assert!(renewed.not_after_unix_seconds() > first.not_after_unix_seconds());
    }

    #[tokio::test]
    async fn ca_expiry_prevents_leaf_issuance_and_service() {
        let (manager, signer, clock) = test_manager(2);
        clock.set(manager.inner.ca_identity.not_after_unix_seconds() - LEAF_RENEWAL_WINDOW_SECONDS);
        assert!(matches!(
            manager
                .identity_for_host(host("expired-ca.test"), deadline())
                .await,
            Err(MitmError::InvalidValidity)
        ));
        assert_eq!(signer.calls(), 0);
    }

    #[tokio::test]
    async fn wall_clock_rollback_clears_cache_and_fails_closed() {
        let (manager, signer, clock) = test_manager(2);
        let cached = manager
            .identity_for_host(host("cached.test"), deadline())
            .await
            .expect("prime identity cache");
        clock.set(NOW - WALL_CLOCK_ROLLBACK_TOLERANCE_SECONDS);
        let tolerated = manager
            .identity_for_host(host("cached.test"), deadline())
            .await
            .expect("serve at the wall-clock high-water mark");
        assert!(Arc::ptr_eq(&cached, &tolerated));
        assert_eq!(signer.calls(), 1);

        let gate = signer.block();
        let in_flight_manager = Arc::clone(&manager);
        let in_flight = tokio::spawn(async move {
            in_flight_manager
                .identity_for_host(host("flight.test"), deadline())
                .await
        });
        wait_for_calls(&signer, 2).await;

        clock.set(NOW - WALL_CLOCK_ROLLBACK_TOLERANCE_SECONDS - 1);
        assert!(matches!(
            manager
                .identity_for_host(host("cached.test"), deadline())
                .await,
            Err(MitmError::ClockRollback)
        ));
        gate.add_permits(1);
        assert!(matches!(
            in_flight.await.expect("join rollback flight"),
            Err(MitmError::ClockRollback)
        ));
        assert!(
            manager
                .inner
                .state
                .lock()
                .expect("manager lock poisoned")
                .cache
                .is_empty()
        );

        clock.set(NOW);
        signer.unblock();
        manager
            .identity_for_host(host("cached.test"), deadline())
            .await
            .expect("issue after wall time catches up");
        assert_eq!(signer.calls(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn signer_call_is_cut_off_at_exact_process_cap() {
        let (manager, signer, _) = test_manager(8);
        let _gate = signer.block();
        let call = tokio::spawn(async move {
            manager
                .identity_for_host(
                    host("signer-cap.test"),
                    Instant::now() + Duration::from_secs(MAX_SIGNER_CALL_SECONDS + 30),
                )
                .await
        });
        while signer.calls() == 0 {
            tokio::task::yield_now().await;
        }

        tokio::time::advance(Duration::from_secs(MAX_SIGNER_CALL_SECONDS - 1)).await;
        tokio::task::yield_now().await;
        assert!(!call.is_finished());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(
            call.await.expect("join capped signer call"),
            Err(MitmError::Timeout)
        ));
    }

    #[tokio::test]
    async fn signer_timeout_and_waiter_limit_fail_before_unbounded_work() {
        let (manager, signer, _) = test_manager(8);
        let _gate = signer.block();
        assert_eq!(MAX_SIGNER_CALL_SECONDS, 30);
        assert!(matches!(
            manager
                .identity_for_host(
                    host("timeout.test"),
                    Instant::now() + Duration::from_millis(10),
                )
                .await,
            Err(MitmError::Timeout)
        ));

        let mut cancelled_wave = Vec::with_capacity(MAX_ACTIVE_ISSUANCE_CALLS);
        for index in 0..MAX_ACTIVE_ISSUANCE_CALLS {
            let manager = Arc::clone(&manager);
            cancelled_wave.push(tokio::spawn(async move {
                manager
                    .identity_for_host(host(&format!("waiting-{index}.test")), deadline())
                    .await
            }));
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while manager.inner.admission.call_slots.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("fill exact call capacity");
        assert!(matches!(
            manager
                .identity_for_host(host("overflow.test"), deadline())
                .await,
            Err(MitmError::CapacityExceeded(_))
        ));

        for call in &cancelled_wave {
            call.abort();
        }
        tokio::task::yield_now().await;
        assert_eq!(manager.inner.admission.call_slots.available_permits(), 0);
        assert!(matches!(
            manager
                .identity_for_host(host("cancel-wave.test"), deadline())
                .await,
            Err(MitmError::CapacityExceeded(_))
        ));

        manager.shutdown_and_join().await;
        for call in cancelled_wave {
            let _ = call.await;
        }
        assert_eq!(
            manager.inner.admission.call_slots.available_permits(),
            MAX_ACTIVE_ISSUANCE_CALLS
        );
    }

    #[test]
    fn mitm_limits_reject_zero_and_over_max_values() {
        assert_eq!(MitmLimits::new(0), Err(MitmError::InvalidLimits));
        assert_eq!(
            MitmLimits::new(MAX_CACHED_IDENTITIES + 1),
            Err(MitmError::InvalidLimits)
        );
        assert_eq!(MitmLimits::new(1).unwrap().cached_identities(), 1);
        assert_eq!(
            MitmLimits::new(MAX_CACHED_IDENTITIES)
                .unwrap()
                .cached_identities(),
            MAX_CACHED_IDENTITIES
        );
    }
}
