use std::fmt;
use std::net::SocketAddr;

use http_access_types::{
    AuditEventBinding, CanonicalHost, CanonicalUrl, HttpProtocol, PlanBinding, PolicyGeneration,
    ReleaseHandleBinding, ReleaseHandleBindingInput, RequestBinding, Route, StableId,
    TransportSecurity,
};

use crate::{BoxCredentialFuture, CredentialError, CredentialProfile, RenderedCredentialBatch};

/// Maximum interval between managed renewal or revocation checks.
pub const MAX_MANAGED_LEASE_CHECK_MILLIS: u64 = 1_000;
/// Maximum grace after managed lease failure detection.
pub const MAX_MANAGED_LEASE_GRACE_MILLIS: u64 = 5_000;

/// One exact ordered managed redemption handle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedRedemptionHandle {
    credential_id: StableId,
    material_version: u64,
    handle_id: StableId,
    handle_version: u64,
    binding: ReleaseHandleBinding,
}

impl ManagedRedemptionHandle {
    /// Creates one exact handle record.
    ///
    /// The enclosing [`ManagedRedemptionRequest`] recomputes and validates its
    /// versions and binding against the complete redemption context.
    #[must_use]
    pub fn new(
        credential_id: StableId,
        material_version: u64,
        handle_id: StableId,
        handle_version: u64,
        binding: ReleaseHandleBinding,
    ) -> Self {
        Self {
            credential_id,
            material_version,
            handle_id,
            handle_version,
            binding,
        }
    }

    /// Returns the credential identifier.
    #[must_use]
    pub const fn credential_id(&self) -> &StableId {
        &self.credential_id
    }

    /// Returns the material version.
    #[must_use]
    pub const fn material_version(&self) -> u64 {
        self.material_version
    }

    /// Returns the one-use handle identifier.
    #[must_use]
    pub const fn handle_id(&self) -> &StableId {
        &self.handle_id
    }

    /// Returns the handle version.
    #[must_use]
    pub const fn handle_version(&self) -> u64 {
        self.handle_version
    }

    /// Returns the complete release binding.
    #[must_use]
    pub const fn binding(&self) -> ReleaseHandleBinding {
        self.binding
    }
}

/// Negotiated TLS protocol version for an authenticated managed origin connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedTlsVersion {
    /// TLS 1.2.
    Tls12,
    /// TLS 1.3.
    Tls13,
}

/// Exact authenticated connection evidence supplied to managed redemption.
///
/// Only [`ManagedRedemptionRequest::new`] constructs this DTO after validating
/// the complete managed origin context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedConnectionEvidence {
    selected_endpoint: SocketAddr,
    authenticated_name: CanonicalHost,
    tls_version: ManagedTlsVersion,
    negotiated_alpn: HttpProtocol,
    leaf_spki_sha256: [u8; 32],
}

impl ManagedConnectionEvidence {
    /// Returns the selected pinned peer endpoint.
    #[must_use]
    pub const fn selected_endpoint(&self) -> SocketAddr {
        self.selected_endpoint
    }

    /// Returns the canonical name authenticated by TLS.
    #[must_use]
    pub const fn authenticated_name(&self) -> &CanonicalHost {
        &self.authenticated_name
    }

    /// Returns the negotiated TLS protocol version.
    #[must_use]
    pub const fn tls_version(&self) -> ManagedTlsVersion {
        self.tls_version
    }

    /// Returns the HTTP protocol authenticated through TLS ALPN.
    #[must_use]
    pub const fn negotiated_alpn(&self) -> HttpProtocol {
        self.negotiated_alpn
    }

    /// Returns the SHA-256 digest of the authenticated leaf certificate SPKI.
    #[must_use]
    pub const fn leaf_spki_sha256(&self) -> &[u8; 32] {
        &self.leaf_spki_sha256
    }
}

/// Complete non-secret input to one authoritative atomic redemption.
///
/// This DTO is provider-transport-neutral but target-connection-specific: its
/// origin, route, TLS policy, and authenticated connection evidence bind
/// redemption to one already selected upstream. It does not itself authorize
/// redemption. The managed runtime must pair it with its one-use consuming
/// capability before invoking [`ManagedCredentialRedeemer`].
pub struct ManagedRedemptionRequest {
    event_binding: AuditEventBinding,
    request_binding: RequestBinding,
    plan_binding: PlanBinding,
    handles: Vec<ManagedRedemptionHandle>,
    deployment_id: StableId,
    workload_id: StableId,
    trusted_enforcer_id: StableId,
    generation: PolicyGeneration,
    nonce: [u8; 32],
    expires_at_unix_millis: u64,
    origin: CanonicalUrl,
    route: Route,
    origin_security: TransportSecurity,
    connection: ManagedConnectionEvidence,
}

impl ManagedRedemptionRequest {
    /// Creates one complete ordered redemption request.
    ///
    /// # Errors
    ///
    /// Rejects an empty or over-ceiling handle set, invalid or duplicate handle
    /// identities, any release binding that does not match the complete request
    /// context, or connection evidence inconsistent with the direct TLS origin.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        event_binding: AuditEventBinding,
        request_binding: RequestBinding,
        plan_binding: PlanBinding,
        handles: Vec<ManagedRedemptionHandle>,
        deployment_id: StableId,
        workload_id: StableId,
        trusted_enforcer_id: StableId,
        generation: PolicyGeneration,
        nonce: [u8; 32],
        expires_at_unix_millis: u64,
        origin: CanonicalUrl,
        route: Route,
        origin_security: TransportSecurity,
        selected_endpoint: SocketAddr,
        authenticated_name: CanonicalHost,
        tls_version: ManagedTlsVersion,
        negotiated_alpn: HttpProtocol,
        leaf_spki_sha256: [u8; 32],
    ) -> Result<Self, CredentialError> {
        let TransportSecurity::Tls(tls) = &origin_security else {
            return Err(CredentialError::InvalidContract);
        };
        if !matches!(
            route,
            Route::Direct {
                target: http_access_types::DirectConnectTarget::Origin
            }
        ) || selected_endpoint.port() == 0
            || selected_endpoint.ip().is_unspecified()
            || selected_endpoint.port() != origin.authority().effective_port()
            || tls.authenticated_name() != origin.authority().host()
            || tls.authenticated_name() != &authenticated_name
            || leaf_spki_sha256 == [0; 32]
        {
            return Err(CredentialError::InvalidContract);
        }
        if handles.is_empty() || handles.len() > crate::MAX_CREDENTIAL_BATCH_ENTRIES {
            return Err(CredentialError::InvalidContract);
        }
        for (index, handle) in handles.iter().enumerate() {
            let expected_binding = ReleaseHandleBinding::compute(ReleaseHandleBindingInput {
                request_binding,
                plan_binding,
                deployment_id: &deployment_id,
                workload_id: &workload_id,
                trusted_enforcer_id: &trusted_enforcer_id,
                policy_generation: generation,
                credential_id: handle.credential_id(),
                material_version: handle.material_version(),
                handle_id: handle.handle_id(),
                handle_version: handle.handle_version(),
                origin: &origin,
                route: &route,
                origin_security: &origin_security,
                nonce,
                expires_at_unix_ms: expires_at_unix_millis,
            })
            .map_err(|_| CredentialError::InvalidContract)?;
            if expected_binding != handle.binding()
                || handles[..index].iter().any(|previous| {
                    previous.credential_id() == handle.credential_id()
                        || previous.handle_id() == handle.handle_id()
                        || previous.binding() == handle.binding()
                })
            {
                return Err(CredentialError::InvalidContract);
            }
        }
        Ok(Self {
            event_binding,
            request_binding,
            plan_binding,
            handles,
            deployment_id,
            workload_id,
            trusted_enforcer_id,
            generation,
            nonce,
            expires_at_unix_millis,
            origin,
            route,
            origin_security,
            connection: ManagedConnectionEvidence {
                selected_endpoint,
                authenticated_name,
                tls_version,
                negotiated_alpn,
                leaf_spki_sha256,
            },
        })
    }

    /// Returns the durable started-event binding.
    #[must_use]
    pub const fn event_binding(&self) -> AuditEventBinding {
        self.event_binding
    }

    /// Returns exact request and plan bindings.
    #[must_use]
    pub const fn bindings(&self) -> (RequestBinding, PlanBinding) {
        (self.request_binding, self.plan_binding)
    }

    /// Returns ordered one-use handles.
    #[must_use]
    pub fn handles(&self) -> &[ManagedRedemptionHandle] {
        &self.handles
    }

    /// Returns deployment identity.
    #[must_use]
    pub const fn deployment_id(&self) -> &StableId {
        &self.deployment_id
    }

    /// Returns workload identity.
    #[must_use]
    pub const fn workload_id(&self) -> &StableId {
        &self.workload_id
    }

    /// Returns trusted-enforcer identity.
    #[must_use]
    pub const fn trusted_enforcer_id(&self) -> &StableId {
        &self.trusted_enforcer_id
    }

    /// Returns policy generation.
    #[must_use]
    pub const fn generation(&self) -> PolicyGeneration {
        self.generation
    }

    /// Returns the request nonce.
    #[must_use]
    pub const fn nonce(&self) -> [u8; 32] {
        self.nonce
    }

    /// Returns absolute authoritative expiry.
    #[must_use]
    pub const fn expires_at_unix_millis(&self) -> u64 {
        self.expires_at_unix_millis
    }

    /// Returns canonical origin.
    #[must_use]
    pub const fn origin(&self) -> &CanonicalUrl {
        &self.origin
    }

    /// Returns route intent.
    #[must_use]
    pub const fn route(&self) -> &Route {
        &self.route
    }

    /// Returns exact origin transport security.
    #[must_use]
    pub const fn origin_security(&self) -> &TransportSecurity {
        &self.origin_security
    }

    /// Returns authenticated connection evidence.
    #[must_use]
    pub const fn connection(&self) -> &ManagedConnectionEvidence {
        &self.connection
    }
}

impl fmt::Debug for ManagedRedemptionRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ManagedRedemptionRequest")
            .field("event_binding", &self.event_binding)
            .field("request_binding", &self.request_binding)
            .field("plan_binding", &self.plan_binding)
            .field("handle_count", &self.handles.len())
            .field("generation", &self.generation)
            .field("origin", &self.origin)
            .field("route", &self.route)
            .field("origin_security", &self.origin_security)
            .field("connection", &self.connection)
            .finish_non_exhaustive()
    }
}

/// One non-cloneable credential-bearing result of authoritative redemption.
pub struct RedeemedManagedCredential(RenderedCredentialBatch);

impl RedeemedManagedCredential {
    /// Wraps one rendered batch whose bindings match the redemption request.
    ///
    /// # Errors
    ///
    /// Rejects a batch rendered for another request or forwarding plan.
    pub fn new(
        request: &ManagedRedemptionRequest,
        batch: RenderedCredentialBatch,
    ) -> Result<Self, CredentialError> {
        let (request_binding, plan_binding) = request.bindings();
        if batch.request_binding() != request_binding
            || batch.plan_binding() != plan_binding
            || batch.profile() != CredentialProfile::HostEnforcer
        {
            return Err(CredentialError::InvalidContract);
        }
        Ok(Self(batch))
    }

    /// Consumes the redeemed credential into its transport-ownable batch.
    #[must_use]
    pub fn into_batch(self) -> RenderedCredentialBatch {
        self.0
    }
}

impl fmt::Debug for RedeemedManagedCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RedeemedManagedCredential(<redacted>)")
    }
}

/// Authoritative atomic managed credential redemption service.
pub trait ManagedCredentialRedeemer: Send + Sync {
    /// Consumes one complete request and returns one credential-bearing result.
    fn redeem(
        &self,
        request: ManagedRedemptionRequest,
    ) -> BoxCredentialFuture<'_, Result<RedeemedManagedCredential, CredentialError>>;
}

/// One authoritative initial or renewed stream-lease grant.
///
/// The grant is neutral state, not a lease-use capability. The managed runtime
/// supplies and consumes the connection-bound capability that gives it effect.
#[derive(Debug, Eq, PartialEq)]
pub struct ManagedStreamLeaseGrant {
    lease_id: StableId,
    lease_version: u64,
    renewal_revision: u64,
    expires_at_unix_millis: u64,
    remaining_lifetime_millis: u64,
    check_interval_millis: u64,
    termination_grace_millis: u64,
}

impl ManagedStreamLeaseGrant {
    /// Creates a checked rollback-safe grant.
    ///
    /// # Errors
    ///
    /// Rejects a zero lease version or absolute expiry, zero lifetime/interval,
    /// an over-one-second check interval, or an over-five-second termination
    /// grace.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        lease_id: StableId,
        lease_version: u64,
        renewal_revision: u64,
        expires_at_unix_millis: u64,
        remaining_lifetime_millis: u64,
        check_interval_millis: u64,
        termination_grace_millis: u64,
    ) -> Result<Self, CredentialError> {
        if lease_version == 0
            || expires_at_unix_millis == 0
            || remaining_lifetime_millis == 0
            || check_interval_millis == 0
            || check_interval_millis > MAX_MANAGED_LEASE_CHECK_MILLIS
            || termination_grace_millis > MAX_MANAGED_LEASE_GRACE_MILLIS
        {
            return Err(CredentialError::InvalidContract);
        }
        Ok(Self {
            lease_id,
            lease_version,
            renewal_revision,
            expires_at_unix_millis,
            remaining_lifetime_millis,
            check_interval_millis,
            termination_grace_millis,
        })
    }

    /// Returns the lease identifier.
    #[must_use]
    pub const fn lease_id(&self) -> &StableId {
        &self.lease_id
    }

    /// Returns the lease version.
    #[must_use]
    pub const fn lease_version(&self) -> u64 {
        self.lease_version
    }

    /// Returns the strictly increasing renewal revision.
    #[must_use]
    pub const fn renewal_revision(&self) -> u64 {
        self.renewal_revision
    }

    /// Returns authoritative absolute expiry for binding and audit.
    #[must_use]
    pub const fn expires_at_unix_millis(&self) -> u64 {
        self.expires_at_unix_millis
    }

    /// Returns rollback-safe remaining lifetime at grant creation.
    #[must_use]
    pub const fn remaining_lifetime_millis(&self) -> u64 {
        self.remaining_lifetime_millis
    }

    /// Returns the checked maximum authority-call interval.
    #[must_use]
    pub const fn check_interval_millis(&self) -> u64 {
        self.check_interval_millis
    }

    /// Returns checked termination grace.
    #[must_use]
    pub const fn termination_grace_millis(&self) -> u64 {
        self.termination_grace_millis
    }

    /// Validates the authoritative result of claiming this exact initial lease.
    ///
    /// # Errors
    ///
    /// Rejects a different lease identity, version, revision, absolute expiry,
    /// or an increased rollback-safe remaining lifetime.
    pub fn validate_claim(&self, claimed: &Self) -> Result<(), CredentialError> {
        if claimed.lease_id != self.lease_id
            || claimed.lease_version != self.lease_version
            || claimed.renewal_revision != self.renewal_revision
            || claimed.expires_at_unix_millis != self.expires_at_unix_millis
            || claimed.remaining_lifetime_millis > self.remaining_lifetime_millis
        {
            return Err(CredentialError::InvalidContract);
        }
        Ok(())
    }

    /// Validates a renewed grant as a monotonic update of this exact lease.
    ///
    /// # Errors
    ///
    /// Rejects a different lease or version, a stale revision, a changed
    /// absolute expiry cap, or an increased rollback-safe remaining lifetime.
    pub fn validate_renewal(&self, renewed: &Self) -> Result<(), CredentialError> {
        if renewed.lease_id != self.lease_id
            || renewed.lease_version != self.lease_version
            || renewed.renewal_revision <= self.renewal_revision
            || renewed.expires_at_unix_millis != self.expires_at_unix_millis
            || renewed.remaining_lifetime_millis > self.remaining_lifetime_millis
        {
            return Err(CredentialError::InvalidContract);
        }
        Ok(())
    }
}

/// One authoritative renewal result.
#[derive(Debug, Eq, PartialEq)]
pub enum ManagedLeaseRenewal {
    /// The lease authority returned a candidate newer grant.
    ///
    /// The managed runtime must call
    /// [`ManagedStreamLeaseGrant::validate_renewal`] before giving it effect.
    Renewed(ManagedStreamLeaseGrant),
    /// The exact lease was revoked.
    Revoked,
}

/// Authoritative managed stream-lease service.
pub trait ManagedLeaseAuthority: Send + Sync {
    /// Atomically claims one initial lease revision for a single runtime stream.
    ///
    /// A durable authority must reject a concurrently or previously claimed
    /// lease revision, including after authority process restart.
    fn claim<'a>(
        &'a self,
        initial: &'a ManagedStreamLeaseGrant,
    ) -> BoxCredentialFuture<'a, Result<ManagedStreamLeaseGrant, CredentialError>>;

    /// Atomically renews or checks one exact current grant.
    ///
    /// A renewed result is neutral data until the managed runtime validates it
    /// and applies it through its connection-bound consuming capability. A
    /// durable authority must consume the exact current revision with one CAS,
    /// advance or revoke it atomically, and reject concurrent or restarted
    /// replay of a previously consumed revision.
    fn renew<'a>(
        &'a self,
        current: &'a ManagedStreamLeaseGrant,
    ) -> BoxCredentialFuture<'a, Result<ManagedLeaseRenewal, CredentialError>>;
}
