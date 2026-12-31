//! Checked identities, policy subjects, bindings, and projections.

use std::any::Any;
use std::fmt;
use std::panic::RefUnwindSafe;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use access_async_contracts::AccessCancellation;

use crate::{AuthorityId, GroupId, IdentityError, PrincipalId};

const MAX_GROUPS_PER_PRINCIPAL: usize = 256;
const IDENTITY_BINDING_DOMAIN: &[u8] = b"aw.identity-binding";
const RESOLVER_IDENTITY_BINDING_TAG: u8 = 0x02;
const DYNAMIC_IDENTITY_BINDING_TAG: u8 = 0x03;

/// Frozen version-one disabled identity-binding fixture.
pub const DISABLED_IDENTITY_BINDING_FIXTURE: &[u8] = b"aw.identity-binding\x01\x00";
/// Frozen version-one anonymous identity-binding fixture.
pub const ANONYMOUS_IDENTITY_BINDING_FIXTURE: &[u8] = b"aw.identity-binding\x01\x01";

/// Exact principal kind.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PrincipalKind {
    /// A human user.
    User,
    /// A non-human application or workload account.
    ServiceAccount,
    /// A trusted system identity.
    System,
}

impl PrincipalKind {
    /// Returns the canonical schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::ServiceAccount => "service_account",
            Self::System => "system",
        }
    }

    pub(crate) const fn wire_tag(self) -> u8 {
        match self {
            Self::User => 0x01,
            Self::ServiceAccount => 0x02,
            Self::System => 0x03,
        }
    }

    const LONGEST_SPELLING_BYTES: usize = {
        let kinds = [Self::User, Self::ServiceAccount, Self::System];
        let mut longest = 0;
        let mut index = 0;
        while index < kinds.len() {
            let length = kinds[index].as_str().len();
            if length > longest {
                longest = length;
            }
            index += 1;
        }
        longest
    };
}

/// An authority-qualified principal.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PrincipalRef {
    authority: AuthorityId,
    id: PrincipalId,
    kind: PrincipalKind,
}

impl PrincipalRef {
    /// Creates an authority-qualified principal.
    #[must_use]
    pub const fn new(authority: AuthorityId, id: PrincipalId, kind: PrincipalKind) -> Self {
        Self {
            authority,
            id,
            kind,
        }
    }

    /// Returns the authority.
    #[must_use]
    pub const fn authority(&self) -> &AuthorityId {
        &self.authority
    }

    /// Returns the authority-local identifier.
    #[must_use]
    pub const fn id(&self) -> &PrincipalId {
        &self.id
    }

    /// Returns the principal kind.
    #[must_use]
    pub const fn kind(&self) -> PrincipalKind {
        self.kind
    }
}

/// An authority-qualified group.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct GroupRef {
    authority: AuthorityId,
    id: GroupId,
}

impl GroupRef {
    /// Creates an authority-qualified group.
    #[must_use]
    pub const fn new(authority: AuthorityId, id: GroupId) -> Self {
        Self { authority, id }
    }

    /// Returns the authority.
    #[must_use]
    pub const fn authority(&self) -> &AuthorityId {
        &self.authority
    }

    /// Returns the authority-local identifier.
    #[must_use]
    pub const fn id(&self) -> &GroupId {
        &self.id
    }
}

/// Opaque process-keyed resolver semantic generation.
#[derive(Clone, Eq, PartialEq)]
pub struct ResolverGeneration(pub(crate) [u8; 32]);

impl ResolverGeneration {
    /// Compares this opaque generation with another generation.
    #[must_use]
    pub fn same_generation(&self, other: &Self) -> bool {
        self == other
    }

    /// Builds explicit generation evidence for frozen conformance fixtures.
    ///
    /// This constructor is available only to the opt-in conformance fixture
    /// feature. Production resolvers must continue to mint generations from
    /// their complete checked configuration.
    #[must_use]
    #[cfg(feature = "conformance-fixtures")]
    pub fn from_conformance_fixture(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub(crate) const fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Opaque product-supplied stamp of one dynamic identity's security facts.
///
/// A dynamic resolver has no immutable catalog to fingerprint, so the product
/// supplies the value that a [`ResolverGeneration`] supplies for a static
/// catalog. The stamp takes part in identity equality and in the canonical
/// identity binding. The product must derive it, with a collision-resistant
/// function, from every fact that can change an authorization decision for the
/// identity, including facts it carries only in an [`IdentityAttachment`].
/// Two identities whose stamps differ are different identities even when
/// their principal, groups, and expiry agree.
///
/// A stamp describes facts that are frozen for the lifetime of the identity
/// it is bound to. When any authorization fact changes, the product retires
/// the admissions made under the old identity and mints a new identity with
/// a new stamp; it never revises the facts behind an existing stamp.
///
/// The stamp is opaque to shared code: it is never parsed, projected to
/// processors, or rendered by `Debug`.
#[derive(Clone, Eq, PartialEq)]
pub struct IdentityStamp([u8; 32]);

impl IdentityStamp {
    /// Wraps one product-derived stamp.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    const fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for IdentityStamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IdentityStamp([REDACTED])")
    }
}

/// One immutable, opaque, product-owned value carried by a dynamic identity.
///
/// The attachment holds facts that only the product understands. It is bound
/// to its identity at construction and is reachable wherever the checked
/// [`IdentityContext`] is, so it accompanies the identity through every
/// admission, request, tunnel, upgrade, and flow without separate plumbing.
/// Shared code never inspects it: it is absent from identity equality, the
/// canonical identity binding, [`IdentityAttribution`],
/// [`ProviderIdentityProjection`], serialization, and `Debug` output. Facts in
/// it that affect authorization must be covered by the identity's
/// [`IdentityStamp`].
///
/// The authorization facts in an attachment must stay frozen for the lifetime
/// of the identity that carries them. Shared code compares and binds only the
/// stamp, so a fact changed behind a live identity would leave its equality,
/// its binding, and every authorization already bound to it describing facts
/// that no longer hold. When any such fact changes, the product retires the
/// admissions made under the old identity and mints a new identity with a new
/// stamp and a new attachment.
///
/// The payload must be unwind-safe through shared references
/// ([`RefUnwindSafe`]), which is the only access this type grants. Plain
/// immutable data qualifies automatically. A payload with unsynchronized
/// interior mutability, or one that erases the property behind a trait
/// object, is rejected at compile time, so an identity that carries an
/// attachment remains unwind-safe without any assertion.
#[derive(Clone)]
pub struct IdentityAttachment(Arc<dyn Any + Send + Sync + RefUnwindSafe>);

impl IdentityAttachment {
    /// Wraps one shared product-owned value.
    #[must_use]
    pub fn new<T>(value: Arc<T>) -> Self
    where
        T: Any + Send + Sync + RefUnwindSafe,
    {
        Self(value)
    }

    /// Borrows the value when it has exactly the requested type.
    #[must_use]
    pub fn downcast_ref<T>(&self) -> Option<&T>
    where
        T: Any,
    {
        let value: &dyn Any = self.0.as_ref();
        value.downcast_ref()
    }
}

impl fmt::Debug for IdentityAttachment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IdentityAttachment([REDACTED])")
    }
}

/// Declared size ceilings for every identity minted by one dynamic resolver.
///
/// A product declares these once from trusted configuration, before it admits
/// any dynamic identity. [`AuthenticatedIdentity::dynamic`] rejects an identity
/// outside the declared authority or over a ceiling, and
/// [`ResourceProjection::with_dynamic_identities`] sizes the complete provider
/// identity projection from the same ceilings. Resource admission therefore
/// never depends on the largest identity a resolver happens to have returned.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DynamicIdentityLimits {
    authority: AuthorityId,
    max_principal_id_bytes: usize,
    max_groups: usize,
    max_group_id_bytes: usize,
    max_provider_projection_bytes: u64,
}

impl DynamicIdentityLimits {
    /// Declares the authority and ceilings of one dynamic resolver.
    ///
    /// `max_principal_id_bytes` is 1–256, `max_groups` is 0–256, and
    /// `max_group_id_bytes` is 1–128, or 0 only when `max_groups` is 0. These
    /// ranges are the hard identifier and membership bounds shared with static
    /// catalogs.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::LimitExceeded`] for a ceiling outside its
    /// range and [`IdentityError::ResourceOverflow`] when the projection
    /// arithmetic cannot be represented.
    pub fn new(
        authority: AuthorityId,
        max_principal_id_bytes: usize,
        max_groups: usize,
        max_group_id_bytes: usize,
    ) -> Result<Self, IdentityError> {
        if max_principal_id_bytes == 0
            || max_principal_id_bytes > PrincipalId::MAX_LEN
            || max_groups > MAX_GROUPS_PER_PRINCIPAL
            || max_group_id_bytes > GroupId::MAX_LEN
            || (max_groups != 0 && max_group_id_bytes == 0)
        {
            return Err(IdentityError::LimitExceeded);
        }
        let projection = provider_projection_bytes(
            authority.len(),
            max_principal_id_bytes,
            PrincipalKind::LONGEST_SPELLING_BYTES,
            std::iter::repeat_n(max_group_id_bytes, max_groups),
        )?
        .max(NON_AUTHENTICATED_PROVIDER_PROJECTION_BYTES);
        Ok(Self {
            authority,
            max_principal_id_bytes,
            max_groups,
            max_group_id_bytes,
            max_provider_projection_bytes: u64::try_from(projection)
                .map_err(|_| IdentityError::ResourceOverflow)?,
        })
    }

    /// Returns the maximum complete provider identity JSON bytes for one
    /// identity within these ceilings.
    ///
    /// This includes every group and never relies on truncation.
    #[must_use]
    pub const fn max_provider_projection_bytes(&self) -> u64 {
        self.max_provider_projection_bytes
    }

    fn check(&self, principal: &PrincipalRef, groups: &[GroupRef]) -> Result<(), IdentityError> {
        if principal.authority() != &self.authority {
            return Err(IdentityError::AuthorityMismatch);
        }
        if principal.id().len() > self.max_principal_id_bytes
            || groups.len() > self.max_groups
            || groups
                .iter()
                .any(|group| group.id().len() > self.max_group_id_bytes)
        {
            return Err(IdentityError::LimitExceeded);
        }
        Ok(())
    }
}

/// One checked wall and monotonic identity expiry.
#[derive(Clone, Debug)]
pub struct IdentityExpiry {
    unix_seconds: u64,
    nanoseconds: u32,
    monotonic_deadline: Instant,
}

impl IdentityExpiry {
    /// Converts an absolute wall expiry using one paired wall/monotonic sample.
    ///
    /// # Errors
    ///
    /// Rejects pre-epoch, elapsed, and wall or monotonic values that cannot be
    /// represented without overflow.
    pub fn checked_from_wall(
        expiry: SystemTime,
        wall_now: SystemTime,
        monotonic_now: Instant,
    ) -> Result<Self, IdentityError> {
        let since_epoch = expiry
            .duration_since(UNIX_EPOCH)
            .map_err(|_| IdentityError::InvalidExpiry)?;
        let remaining = expiry
            .duration_since(wall_now)
            .map_err(|_| IdentityError::InvalidExpiry)?;
        if remaining.is_zero() {
            return Err(IdentityError::InvalidExpiry);
        }
        let monotonic_deadline = monotonic_now
            .checked_add(remaining)
            .ok_or(IdentityError::InvalidExpiry)?;
        Ok(Self {
            unix_seconds: since_epoch.as_secs(),
            nanoseconds: since_epoch.subsec_nanos(),
            monotonic_deadline,
        })
    }

    /// Builds an expiry from its checked Unix representation and one current
    /// wall/monotonic sample.
    ///
    /// # Errors
    ///
    /// Rejects invalid nanoseconds and unrepresentable or elapsed expiries.
    pub fn checked_from_unix(
        unix_seconds: u64,
        nanoseconds: u32,
        wall_now: SystemTime,
        monotonic_now: Instant,
    ) -> Result<Self, IdentityError> {
        if nanoseconds >= 1_000_000_000 {
            return Err(IdentityError::InvalidExpiry);
        }
        let expiry = UNIX_EPOCH
            .checked_add(Duration::new(unix_seconds, nanoseconds))
            .ok_or(IdentityError::InvalidExpiry)?;
        Self::checked_from_wall(expiry, wall_now, monotonic_now)
    }

    /// Returns the encoded Unix seconds.
    #[must_use]
    pub const fn unix_seconds(&self) -> u64 {
        self.unix_seconds
    }

    /// Returns the encoded Unix nanoseconds.
    #[must_use]
    pub const fn nanoseconds(&self) -> u32 {
        self.nanoseconds
    }

    /// Returns the single computed monotonic deadline.
    #[must_use]
    pub const fn monotonic_deadline(&self) -> Instant {
        self.monotonic_deadline
    }

    /// Reports whether the checked monotonic deadline has elapsed.
    #[must_use]
    pub fn is_expired_at(&self, now: Instant) -> bool {
        now >= self.monotonic_deadline
    }
}

impl PartialEq for IdentityExpiry {
    fn eq(&self, other: &Self) -> bool {
        self.unix_seconds == other.unix_seconds
            && self.nanoseconds == other.nanoseconds
            && self.monotonic_deadline == other.monotonic_deadline
    }
}

impl Eq for IdentityExpiry {}

/// The resolver source under which identity facts were established.
///
/// The two sources are distinct in equality and in the canonical binding, so
/// a product-supplied stamp can never stand in for a resolver generation.
/// Only a dynamic source can carry a product attachment.
#[derive(Clone)]
enum IdentitySource {
    Resolver(ResolverGeneration),
    Dynamic {
        stamp: IdentityStamp,
        attachment: Option<IdentityAttachment>,
    },
}

impl PartialEq for IdentitySource {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Resolver(left), Self::Resolver(right)) => left == right,
            // The stamp is the product's commitment to every authorization
            // fact, so the opaque attachment is deliberately not compared.
            (Self::Dynamic { stamp: left, .. }, Self::Dynamic { stamp: right, .. }) => {
                left == right
            }
            (Self::Resolver(_), Self::Dynamic { .. })
            | (Self::Dynamic { .. }, Self::Resolver(_)) => false,
        }
    }
}

impl Eq for IdentitySource {}

/// A fully checked authenticated identity returned by a resolver.
///
/// Equality covers the principal, groups, expiry, and the opaque resolver
/// generation or dynamic stamp. An [`IdentityAttachment`] is not compared.
#[derive(Clone)]
pub struct AuthenticatedIdentity {
    principal: PrincipalRef,
    groups: Box<[GroupRef]>,
    valid_until: Option<IdentityExpiry>,
    source: IdentitySource,
}

impl AuthenticatedIdentity {
    /// Creates one immutable authenticated identity for a resolver generation.
    ///
    /// Groups are canonicalized by `(authority, id)`. Duplicate groups,
    /// cross-authority groups, and more than 256 groups are rejected.
    ///
    /// # Errors
    ///
    /// Returns a sanitized identity validation failure.
    pub fn new(
        principal: PrincipalRef,
        groups: Vec<GroupRef>,
        valid_until: Option<IdentityExpiry>,
        resolver_generation: ResolverGeneration,
    ) -> Result<Self, IdentityError> {
        Self::checked(
            principal,
            groups,
            valid_until,
            IdentitySource::Resolver(resolver_generation),
        )
    }

    /// Creates one immutable authenticated identity for a dynamic resolver.
    ///
    /// A dynamic resolver establishes identity facts per presentation instead
    /// of from an immutable catalog. The product supplies the [`IdentityStamp`]
    /// that distinguishes this identity's security facts, an optional
    /// [`IdentityAttachment`], and the resolver's declared
    /// [`DynamicIdentityLimits`]. The same group canonicalization and
    /// invariants as [`Self::new`] apply.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::AuthorityMismatch`] when the principal is
    /// outside the declared authority, [`IdentityError::LimitExceeded`] when
    /// the principal identifier, group count, or a group identifier exceeds a
    /// declared ceiling, and otherwise the failures of [`Self::new`].
    pub fn dynamic(
        principal: PrincipalRef,
        groups: Vec<GroupRef>,
        valid_until: Option<IdentityExpiry>,
        stamp: IdentityStamp,
        attachment: Option<IdentityAttachment>,
        limits: &DynamicIdentityLimits,
    ) -> Result<Self, IdentityError> {
        limits.check(&principal, &groups)?;
        Self::checked(
            principal,
            groups,
            valid_until,
            IdentitySource::Dynamic { stamp, attachment },
        )
    }

    fn checked(
        principal: PrincipalRef,
        mut groups: Vec<GroupRef>,
        valid_until: Option<IdentityExpiry>,
        source: IdentitySource,
    ) -> Result<Self, IdentityError> {
        if groups.len() > MAX_GROUPS_PER_PRINCIPAL {
            return Err(IdentityError::LimitExceeded);
        }
        if groups
            .iter()
            .any(|group| group.authority() != principal.authority())
        {
            return Err(IdentityError::AuthorityMismatch);
        }
        groups.sort();
        if groups.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(IdentityError::DuplicateRecord);
        }
        Ok(Self {
            principal,
            groups: groups.into_boxed_slice(),
            valid_until,
            source,
        })
    }

    /// Returns the authenticated principal.
    #[must_use]
    pub const fn principal(&self) -> &PrincipalRef {
        &self.principal
    }

    /// Returns sorted, duplicate-free group membership.
    #[must_use]
    pub const fn groups(&self) -> &[GroupRef] {
        &self.groups
    }

    /// Returns the optional checked expiry.
    #[must_use]
    pub const fn valid_until(&self) -> Option<&IdentityExpiry> {
        self.valid_until.as_ref()
    }

    /// Returns the opaque resolver generation, or `None` for an identity
    /// minted by a dynamic resolver.
    #[must_use]
    pub const fn resolver_generation(&self) -> Option<&ResolverGeneration> {
        match &self.source {
            IdentitySource::Resolver(generation) => Some(generation),
            IdentitySource::Dynamic { .. } => None,
        }
    }

    /// Returns the product attachment of an identity minted by a dynamic
    /// resolver.
    ///
    /// Identities from a resolver generation never carry one.
    #[must_use]
    pub const fn attachment(&self) -> Option<&IdentityAttachment> {
        match &self.source {
            IdentitySource::Resolver(_) => None,
            IdentitySource::Dynamic { attachment, .. } => attachment.as_ref(),
        }
    }
}

impl fmt::Debug for AuthenticatedIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = formatter.debug_struct("AuthenticatedIdentity");
        debug
            .field("principal", &self.principal)
            .field("groups", &self.groups)
            .field("valid_until", &self.valid_until);
        // Neither opaque value is rendered, and a product attachment is not
        // mentioned at all.
        match self.source {
            IdentitySource::Resolver(_) => debug.field("resolver_generation", &"<opaque>"),
            IdentitySource::Dynamic { .. } => debug.field("stamp", &"<opaque>"),
        };
        debug.finish()
    }
}

impl PartialEq for AuthenticatedIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.principal == other.principal
            && self.groups == other.groups
            && self.valid_until == other.valid_until
            && self.source == other.source
    }
}

impl Eq for AuthenticatedIdentity {}

/// Exact identity state available to policy.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum IdentityState {
    /// Identity is disabled for the connection or request.
    Disabled,
    /// The identity-aware boundary accepted anonymous identity.
    Anonymous,
    /// A resolver authenticated a principal.
    Authenticated,
}

/// The checked identity attached to a connection or request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IdentityContext {
    /// Identity is disabled.
    Disabled,
    /// Anonymous identity was explicitly or locally selected.
    Anonymous,
    /// A resolver authenticated the identity.
    Authenticated(AuthenticatedIdentity),
}

impl IdentityContext {
    /// Returns the exact policy-visible state.
    #[must_use]
    pub const fn state(&self) -> IdentityState {
        match self {
            Self::Disabled => IdentityState::Disabled,
            Self::Anonymous => IdentityState::Anonymous,
            Self::Authenticated(_) => IdentityState::Authenticated,
        }
    }

    /// Returns authenticated facts when present.
    #[must_use]
    pub const fn authenticated(&self) -> Option<&AuthenticatedIdentity> {
        match self {
            Self::Authenticated(identity) => Some(identity),
            Self::Disabled | Self::Anonymous => None,
        }
    }
}

/// Sanitized identity attribution safe for operational audit and diagnostics.
///
/// This projection is constructed only from a checked [`IdentityContext`]. It
/// deliberately excludes group membership, bearer material, expiry, and
/// resolver-generation state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityAttribution {
    state: IdentityState,
    principal: Option<PrincipalRef>,
}

impl IdentityAttribution {
    /// Returns the exact checked identity state.
    #[must_use]
    pub const fn state(&self) -> IdentityState {
        self.state
    }

    /// Returns the authenticated principal when present.
    #[must_use]
    pub const fn principal(&self) -> Option<&PrincipalRef> {
        self.principal.as_ref()
    }

    /// Returns the heap bytes retained by this sanitized projection.
    #[must_use]
    pub fn retained_heap_bytes(&self) -> usize {
        self.principal.as_ref().map_or(0, |principal| {
            principal
                .authority()
                .len()
                .saturating_add(principal.id().len())
        })
    }
}

impl From<&IdentityContext> for IdentityAttribution {
    fn from(context: &IdentityContext) -> Self {
        match context {
            IdentityContext::Disabled => Self {
                state: IdentityState::Disabled,
                principal: None,
            },
            IdentityContext::Anonymous => Self {
                state: IdentityState::Anonymous,
                principal: None,
            },
            IdentityContext::Authenticated(identity) => Self {
                state: IdentityState::Authenticated,
                principal: Some(identity.principal().clone()),
            },
        }
    }
}

/// One move-only identity admission with its retirement lifetime.
///
/// Disabled and anonymous admissions have no lifetime. Authenticated
/// admissions always retain the cancellation capability that retires their
/// checked facts. The admitting product chooses its scope: one capability
/// shared by every admission of a resolver generation retires them together,
/// while a capability owned by one identity retires only the admissions that
/// hold it and leaves every other identity from the same resolver live.
/// Consumers of an admission end its exchanges, tunnels, upgrades, and flows
/// when the capability is cancelled or the identity's own expiry elapses.
pub struct AdmittedIdentity {
    context: IdentityContext,
    retirement: Option<Arc<dyn AccessCancellation>>,
    bearer_fingerprint: Option<VerifiedBearerFingerprint>,
}

impl AdmittedIdentity {
    /// Creates an identity-disabled admission.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            context: IdentityContext::Disabled,
            retirement: None,
            bearer_fingerprint: None,
        }
    }

    /// Creates an explicitly anonymous admission.
    #[must_use]
    pub const fn anonymous() -> Self {
        Self {
            context: IdentityContext::Anonymous,
            retirement: None,
            bearer_fingerprint: None,
        }
    }

    /// Binds checked authenticated facts to their retirement capability.
    #[must_use]
    pub fn authenticated(
        identity: AuthenticatedIdentity,
        retirement: Arc<dyn AccessCancellation>,
    ) -> Self {
        Self {
            context: IdentityContext::Authenticated(identity),
            retirement: Some(retirement),
            bearer_fingerprint: None,
        }
    }

    /// Binds a successfully verified bearer to its checked identity and lifetime.
    ///
    /// Admission adapters must call this only after resolving this exact bearer.
    /// Peer-only authentication must use [`Self::authenticated`] instead.
    #[must_use]
    pub fn authenticated_bearer(
        identity: AuthenticatedIdentity,
        retirement: Arc<dyn AccessCancellation>,
        hash: crate::IdentityTokenHash,
    ) -> Self {
        Self {
            context: IdentityContext::Authenticated(identity),
            retirement: Some(retirement),
            bearer_fingerprint: Some(VerifiedBearerFingerprint(hash)),
        }
    }

    /// Returns private bearer provenance, separate from policy-visible facts.
    #[must_use]
    pub const fn bearer_fingerprint(&self) -> Option<&VerifiedBearerFingerprint> {
        self.bearer_fingerprint.as_ref()
    }

    /// Borrows the exact policy-visible identity facts.
    #[must_use]
    pub const fn context(&self) -> &IdentityContext {
        &self.context
    }

    /// Consumes the admission into its facts and optional retirement
    /// capability.
    ///
    /// The facts of a dynamic identity keep their [`IdentityAttachment`].
    #[must_use]
    pub fn into_parts(self) -> (IdentityContext, Option<Arc<dyn AccessCancellation>>) {
        (self.context, self.retirement)
    }
}

/// Private provenance of a bearer accepted by an identity admission adapter.
///
/// This value is not an authentication credential on its own. Forwarding it
/// requires an independently authenticated, explicitly selected recipient.
/// It is deliberately absent from policy facts, serialization, and diagnostics.
#[derive(Clone)]
pub struct VerifiedBearerFingerprint(crate::IdentityTokenHash);

impl VerifiedBearerFingerprint {
    /// Writes the canonical `sha256:<64 lowercase hex>` value into a fixed buffer
    /// for a private credential publication path. Never log or capture this value.
    pub fn write_canonical(&self, output: &mut [u8; 71]) {
        output[..7].copy_from_slice(b"sha256:");
        self.0.write_hex(&mut output[7..]);
    }
}

impl std::fmt::Debug for VerifiedBearerFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifiedBearerFingerprint([REDACTED])")
    }
}

/// An exact authority-qualified policy subject.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum IdentitySubject {
    /// Match one principal regardless of its kind.
    Principal {
        /// Exact authority.
        authority: AuthorityId,
        /// Exact authority-local principal identifier.
        id: PrincipalId,
    },
    /// Match one group membership.
    Group {
        /// Exact authority.
        authority: AuthorityId,
        /// Exact authority-local group identifier.
        id: GroupId,
    },
}

impl IdentitySubject {
    /// Tests exact subject membership. Disabled and anonymous identities never
    /// match an authenticated subject.
    #[must_use]
    pub fn matches(&self, context: &IdentityContext) -> bool {
        let Some(identity) = context.authenticated() else {
            return false;
        };
        match self {
            Self::Principal { authority, id } => {
                identity.principal.authority() == authority && identity.principal.id() == id
            }
            Self::Group { authority, id } => identity
                .groups
                .iter()
                .any(|group| group.authority() == authority && group.id() == id),
        }
    }
}

/// Complete provider-safe principal projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderPrincipalProjection {
    /// Exact authority.
    pub authority: AuthorityId,
    /// Exact principal identifier.
    pub id: PrincipalId,
    /// Exact principal kind.
    pub kind: PrincipalKind,
}

/// Complete provider-safe identity projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProviderIdentityProjection {
    /// Disabled identity with no fabricated principal.
    Disabled,
    /// Anonymous identity with no fabricated principal.
    Anonymous,
    /// Authenticated principal and complete sorted groups.
    Authenticated {
        /// Principal facts.
        principal: ProviderPrincipalProjection,
        /// Complete sorted group membership.
        groups: Box<[GroupRef]>,
    },
}

impl From<&IdentityContext> for ProviderIdentityProjection {
    fn from(context: &IdentityContext) -> Self {
        match context {
            IdentityContext::Disabled => Self::Disabled,
            IdentityContext::Anonymous => Self::Anonymous,
            IdentityContext::Authenticated(identity) => Self::Authenticated {
                principal: ProviderPrincipalProjection {
                    authority: identity.principal.authority.clone(),
                    id: identity.principal.id.clone(),
                    kind: identity.principal.kind,
                },
                groups: identity.groups.clone(),
            },
        }
    }
}

/// Checked retained-resource projection for an immutable identity catalog.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResourceProjection {
    /// Principal records.
    pub principals: u32,
    /// Group records.
    pub groups: u32,
    /// Token digest records.
    pub tokens: u32,
    /// Total group membership edges.
    pub memberships: u32,
    /// Retained heap bytes owned by the resolver.
    pub retained_bytes: u64,
    /// Largest temporary sensitive token scratch.
    pub sensitive_scratch_bytes: u64,
    /// Maximum complete provider identity JSON bytes for one principal.
    ///
    /// This includes every group and never relies on truncation. It covers
    /// the catalog's principals and, after
    /// [`Self::with_dynamic_identities`], every identity within the declared
    /// dynamic ceilings.
    pub max_provider_projection_bytes: u64,
}

impl ResourceProjection {
    /// Extends the provider identity projection bound to identities minted
    /// within one dynamic resolver's declared ceilings.
    ///
    /// The catalog counts and retained bytes are unchanged; a product accounts
    /// for the identities its dynamic resolver retains. A product without a
    /// static catalog starts from [`Self::default`].
    #[must_use]
    pub const fn with_dynamic_identities(mut self, limits: &DynamicIdentityLimits) -> Self {
        if limits.max_provider_projection_bytes > self.max_provider_projection_bytes {
            self.max_provider_projection_bytes = limits.max_provider_projection_bytes;
        }
        self
    }

    pub(crate) fn checked_add_retained(&mut self, bytes: usize) -> Result<(), IdentityError> {
        let bytes = u64::try_from(bytes).map_err(|_| IdentityError::ResourceOverflow)?;
        self.retained_bytes = self
            .retained_bytes
            .checked_add(bytes)
            .ok_or(IdentityError::ResourceOverflow)?;
        Ok(())
    }
}

/// Complete provider identity JSON bytes for a disabled or anonymous identity.
pub(crate) const NON_AUTHENTICATED_PROVIDER_PROJECTION_BYTES: usize = {
    let disabled = br#"{"identity":{"state":"disabled"}}"#.len();
    let anonymous = br#"{"identity":{"state":"anonymous"}}"#.len();
    if disabled > anonymous {
        disabled
    } else {
        anonymous
    }
};

/// Returns the complete provider identity JSON bytes for one authenticated
/// identity with the given authority, principal, kind, and group lengths.
pub(crate) fn provider_projection_bytes(
    authority_bytes: usize,
    principal_id_bytes: usize,
    kind_bytes: usize,
    group_id_bytes: impl IntoIterator<Item = usize>,
) -> Result<usize, IdentityError> {
    const PREFIX: usize =
        br#"{"identity":{"state":"authenticated","principal":{"authority":""#.len();
    const BETWEEN_AUTHORITY_AND_ID: usize = br#"","id":""#.len();
    const BETWEEN_ID_AND_KIND: usize = br#"","kind":""#.len();
    const BETWEEN_PRINCIPAL_AND_GROUPS: usize = br#""},"groups":["#.len();
    const GROUP_PREFIX: usize = br#"{"authority":""#.len();
    const GROUP_SUFFIX: usize = br#""}"#.len();
    const SUFFIX: usize = b"]}}".len();

    let mut bytes = PREFIX
        .checked_add(authority_bytes)
        .and_then(|value| value.checked_add(BETWEEN_AUTHORITY_AND_ID))
        .and_then(|value| value.checked_add(principal_id_bytes))
        .and_then(|value| value.checked_add(BETWEEN_ID_AND_KIND))
        .and_then(|value| value.checked_add(kind_bytes))
        .and_then(|value| value.checked_add(BETWEEN_PRINCIPAL_AND_GROUPS))
        .ok_or(IdentityError::ResourceOverflow)?;
    for (index, group) in group_id_bytes.into_iter().enumerate() {
        bytes = bytes
            .checked_add(usize::from(index != 0))
            .and_then(|value| value.checked_add(GROUP_PREFIX))
            .and_then(|value| value.checked_add(authority_bytes))
            .and_then(|value| value.checked_add(BETWEEN_AUTHORITY_AND_ID))
            .and_then(|value| value.checked_add(group))
            .and_then(|value| value.checked_add(GROUP_SUFFIX))
            .ok_or(IdentityError::ResourceOverflow)?;
    }
    bytes
        .checked_add(SUFFIX)
        .ok_or(IdentityError::ResourceOverflow)
}

/// A canonical identity-binding construction failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum IdentityBindingError {
    /// A checked length could not fit the frozen wire width.
    LengthOverflow,
    /// Canonical output allocation overflowed.
    AllocationOverflow,
}

impl fmt::Display for IdentityBindingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::LengthOverflow => "identity binding length overflow",
            Self::AllocationOverflow => "identity binding allocation overflow",
        })
    }
}

impl std::error::Error for IdentityBindingError {}

/// Opaque canonical binding for one complete checked identity.
#[derive(Clone, Eq, PartialEq)]
pub struct IdentityBinding(Box<[u8]>);

impl IdentityBinding {
    /// Returns the complete canonical binding bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for IdentityBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdentityBinding")
            .field("byte_length", &self.0.len())
            .finish()
    }
}

/// Produces the exact version-one canonical identity binding bytes.
///
/// An identity from a resolver generation and an identity from a dynamic
/// resolver use distinct state tags ahead of the same field layout, ending in
/// the resolver generation or the dynamic [`IdentityStamp`] respectively.
/// Their bindings therefore never coincide, and two dynamic identities that
/// differ only in their stamp have different bindings.
///
/// # Errors
///
/// Returns a checked error if a length or allocation cannot be represented.
pub fn identity_binding(
    context: &IdentityContext,
) -> Result<IdentityBinding, IdentityBindingError> {
    let mut output = Vec::new();
    output
        .try_reserve(IDENTITY_BINDING_DOMAIN.len() + 2)
        .map_err(|_| IdentityBindingError::AllocationOverflow)?;
    output.extend_from_slice(IDENTITY_BINDING_DOMAIN);
    output.push(0x01);
    match context {
        IdentityContext::Disabled => output.push(0x00),
        IdentityContext::Anonymous => output.push(0x01),
        IdentityContext::Authenticated(identity) => {
            let (tag, opaque) = match &identity.source {
                IdentitySource::Resolver(generation) => {
                    (RESOLVER_IDENTITY_BINDING_TAG, generation.bytes())
                }
                IdentitySource::Dynamic { stamp, .. } => {
                    (DYNAMIC_IDENTITY_BINDING_TAG, stamp.bytes())
                }
            };
            output.push(tag);
            encode_u16_bytes(
                &mut output,
                identity.principal.authority.as_str().as_bytes(),
            )?;
            output.push(identity.principal.kind.wire_tag());
            encode_u16_bytes(&mut output, identity.principal.id.as_str().as_bytes())?;
            let group_count = u16::try_from(identity.groups.len())
                .map_err(|_| IdentityBindingError::LengthOverflow)?;
            output.extend_from_slice(&group_count.to_be_bytes());
            for group in &identity.groups {
                encode_u16_bytes(&mut output, group.authority.as_str().as_bytes())?;
                encode_u16_bytes(&mut output, group.id.as_str().as_bytes())?;
            }
            if let Some(expiry) = &identity.valid_until {
                output.push(0x01);
                output.extend_from_slice(&expiry.unix_seconds.to_be_bytes());
                output.extend_from_slice(&expiry.nanoseconds.to_be_bytes());
            } else {
                output.push(0x00);
            }
            output.extend_from_slice(opaque);
        }
    }
    Ok(IdentityBinding(output.into_boxed_slice()))
}

/// Returns the frozen authenticated version-one identity-binding fixture.
///
/// The fixture is service account `aw/container-a`, in group `aw/git`, with no
/// expiry and resolver-generation bytes all equal to `0x5a`.
#[must_use]
pub fn authenticated_identity_binding_fixture() -> Box<[u8]> {
    let mut output = b"aw.identity-binding\x01\x02\x00\x02aw\x02\x00\x0bcontainer-a\
        \x00\x01\x00\x02aw\x00\x03git\x00"
        .to_vec();
    output.extend_from_slice(&[0x5a; 32]);
    output.into_boxed_slice()
}

/// Returns the checked authenticated identity used by the frozen binding
/// fixture.
///
/// The fixture is service account `aw/container-a`, in group `aw/git`, with no
/// expiry and resolver-generation bytes all equal to `0x5a`.
#[must_use]
#[cfg(feature = "conformance-fixtures")]
pub fn authenticated_identity_context_fixture() -> IdentityContext {
    authenticated_identity_context_fixture_with_generation([0x5a; 32])
}

/// Returns the authenticated binding fixture with only resolver generation
/// changed. This is available solely to conformance and development harnesses.
#[must_use]
#[cfg(feature = "conformance-fixtures")]
pub fn authenticated_identity_context_generation_mutation_fixture() -> IdentityContext {
    authenticated_identity_context_fixture_with_generation([0x5b; 32])
}

#[cfg(feature = "conformance-fixtures")]
fn authenticated_identity_context_fixture_with_generation(generation: [u8; 32]) -> IdentityContext {
    let principal = PrincipalRef::new(
        AuthorityId::new("aw").expect("frozen authority is valid"),
        PrincipalId::new("container-a").expect("frozen principal is valid"),
        PrincipalKind::ServiceAccount,
    );
    let group = GroupRef::new(
        AuthorityId::new("aw").expect("frozen authority is valid"),
        GroupId::new("git").expect("frozen group is valid"),
    );
    IdentityContext::Authenticated(
        AuthenticatedIdentity::new(principal, vec![group], None, ResolverGeneration(generation))
            .expect("frozen authenticated identity is valid"),
    )
}

fn encode_u16_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), IdentityBindingError> {
    let length = u16::try_from(bytes.len()).map_err(|_| IdentityBindingError::LengthOverflow)?;
    output
        .try_reserve(2 + bytes.len())
        .map_err(|_| IdentityBindingError::AllocationOverflow)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use access_async_contracts::BoxAccessFuture;

    use super::*;

    struct TestCancellation(AtomicBool);

    impl AccessCancellation for TestCancellation {
        fn is_cancelled(&self) -> bool {
            self.0.load(Ordering::Acquire)
        }

        fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
            Box::pin(async move {
                std::future::poll_fn(|context| {
                    if self.is_cancelled() {
                        std::task::Poll::Ready(())
                    } else {
                        context.waker().wake_by_ref();
                        std::task::Poll::Pending
                    }
                })
                .await;
            })
        }
    }

    #[test]
    fn verified_bearer_fingerprint_is_private_and_separate_from_identity_facts() {
        let bearer = crate::SensitiveBearer::new(b"185a3137-551b-4abf-9721-e51522ad3b70").unwrap();
        let hash = crate::IdentityTokenHash::from_bearer(&bearer);
        let cancellation = Arc::new(TestCancellation(AtomicBool::new(false)));
        let admitted = AdmittedIdentity::authenticated_bearer(
            authenticated(Vec::new()),
            cancellation.clone(),
            hash,
        );
        let fingerprint = admitted.bearer_fingerprint().unwrap();
        let mut wire = [0u8; 71];
        fingerprint.write_canonical(&mut wire);
        assert_eq!(std::str::from_utf8(&wire).unwrap(), hash.to_string());
        assert_eq!(
            format!("{fingerprint:?}"),
            "VerifiedBearerFingerprint([REDACTED])"
        );
        assert!(!format!("{:?}", admitted.context()).contains(&hash.to_string()));
        assert!(
            AdmittedIdentity::authenticated(authenticated(Vec::new()), cancellation)
                .bearer_fingerprint()
                .is_none()
        );
        assert!(AdmittedIdentity::anonymous().bearer_fingerprint().is_none());
        assert!(AdmittedIdentity::disabled().bearer_fingerprint().is_none());
    }

    fn authenticated(groups: Vec<GroupRef>) -> AuthenticatedIdentity {
        AuthenticatedIdentity::new(
            PrincipalRef::new(
                AuthorityId::new("aw").unwrap(),
                PrincipalId::new("container-a").unwrap(),
                PrincipalKind::ServiceAccount,
            ),
            groups,
            None,
            ResolverGeneration([0x5a; 32]),
        )
        .unwrap()
    }

    #[test]
    fn admitted_identity_constructors_preserve_exact_state_and_retirement() {
        let disabled = AdmittedIdentity::disabled();
        assert!(matches!(disabled.context(), IdentityContext::Disabled));
        let (disabled, retirement) = disabled.into_parts();
        assert!(matches!(disabled, IdentityContext::Disabled));
        assert!(retirement.is_none());

        let anonymous = AdmittedIdentity::anonymous();
        assert!(matches!(anonymous.context(), IdentityContext::Anonymous));
        let (anonymous, retirement) = anonymous.into_parts();
        assert!(matches!(anonymous, IdentityContext::Anonymous));
        assert!(retirement.is_none());

        let cancellation = Arc::new(TestCancellation(AtomicBool::new(false)));
        let admitted =
            AdmittedIdentity::authenticated(authenticated(Vec::new()), cancellation.clone());
        assert!(matches!(
            admitted.context(),
            IdentityContext::Authenticated(_)
        ));
        let (context, retirement) = admitted.into_parts();
        assert!(matches!(context, IdentityContext::Authenticated(_)));
        let retirement = retirement.unwrap();
        assert!(!retirement.is_cancelled());
        cancellation.0.store(true, Ordering::Release);
        assert!(retirement.is_cancelled());
    }

    #[test]
    fn identity_attribution_projects_only_state_and_principal() {
        let disabled = IdentityAttribution::from(&IdentityContext::Disabled);
        assert_eq!(disabled.state(), IdentityState::Disabled);
        assert_eq!(disabled.principal(), None);
        assert_eq!(disabled.retained_heap_bytes(), 0);

        let anonymous = IdentityAttribution::from(&IdentityContext::Anonymous);
        assert_eq!(anonymous.state(), IdentityState::Anonymous);
        assert_eq!(anonymous.principal(), None);
        assert_eq!(anonymous.retained_heap_bytes(), 0);

        let wall_now = SystemTime::now();
        let monotonic_now = Instant::now();
        let expiry = IdentityExpiry::checked_from_wall(
            wall_now + Duration::from_secs(8_642),
            wall_now,
            monotonic_now,
        )
        .unwrap();
        let identity = AuthenticatedIdentity::new(
            PrincipalRef::new(
                AuthorityId::new("aw").unwrap(),
                PrincipalId::new("container-a").unwrap(),
                PrincipalKind::ServiceAccount,
            ),
            vec![GroupRef::new(
                AuthorityId::new("aw").unwrap(),
                GroupId::new("token-shaped-secret-marker").unwrap(),
            )],
            Some(expiry),
            ResolverGeneration([0xa7; 32]),
        )
        .unwrap();
        let context = IdentityContext::Authenticated(identity.clone());
        let attribution = IdentityAttribution::from(&context);
        assert_eq!(attribution.state(), IdentityState::Authenticated);
        assert_eq!(attribution.principal(), Some(identity.principal()));
        assert_eq!(
            attribution.principal().unwrap().kind(),
            PrincipalKind::ServiceAccount
        );
        assert_eq!(
            attribution.retained_heap_bytes(),
            identity.principal().authority().len() + identity.principal().id().len()
        );
        let rendered = format!("{attribution:?}");
        assert!(!rendered.contains("token-shaped-secret-marker"));
        assert!(!rendered.contains("8642"));
        assert!(!rendered.contains("resolver_generation"));
        assert!(!rendered.contains("a7"));
    }

    #[test]
    fn canonicalizes_groups_and_rejects_invalid_membership() {
        let authority = AuthorityId::new("aw").unwrap();
        let a = GroupRef::new(authority.clone(), GroupId::new("a").unwrap());
        let z = GroupRef::new(authority.clone(), GroupId::new("z").unwrap());
        let identity = authenticated(vec![z.clone(), a.clone()]);
        assert_eq!(identity.groups(), &[a, z]);

        let duplicate = GroupRef::new(authority, GroupId::new("dup").unwrap());
        assert_eq!(
            AuthenticatedIdentity::new(
                identity.principal.clone(),
                vec![duplicate.clone(), duplicate],
                None,
                ResolverGeneration([0; 32]),
            )
            .unwrap_err(),
            IdentityError::DuplicateRecord
        );
        assert_eq!(
            AuthenticatedIdentity::new(
                identity.principal,
                vec![GroupRef::new(
                    AuthorityId::new("other").unwrap(),
                    GroupId::new("g").unwrap(),
                )],
                None,
                ResolverGeneration([0; 32]),
            )
            .unwrap_err(),
            IdentityError::AuthorityMismatch
        );
    }

    #[test]
    fn subjects_match_exact_authority_and_identifier() {
        let context = IdentityContext::Authenticated(authenticated(vec![GroupRef::new(
            AuthorityId::new("aw").unwrap(),
            GroupId::new("git").unwrap(),
        )]));
        assert!(
            IdentitySubject::Principal {
                authority: AuthorityId::new("aw").unwrap(),
                id: PrincipalId::new("container-a").unwrap(),
            }
            .matches(&context)
        );
        assert!(
            IdentitySubject::Group {
                authority: AuthorityId::new("aw").unwrap(),
                id: GroupId::new("git").unwrap(),
            }
            .matches(&context)
        );
        assert!(
            !IdentitySubject::Group {
                authority: AuthorityId::new("other").unwrap(),
                id: GroupId::new("git").unwrap(),
            }
            .matches(&context)
        );
    }

    #[test]
    fn frozen_disabled_and_anonymous_bindings() {
        assert_eq!(
            identity_binding(&IdentityContext::Disabled)
                .unwrap()
                .as_bytes(),
            DISABLED_IDENTITY_BINDING_FIXTURE
        );
        assert_eq!(
            identity_binding(&IdentityContext::Anonymous)
                .unwrap()
                .as_bytes(),
            ANONYMOUS_IDENTITY_BINDING_FIXTURE
        );
    }

    #[test]
    fn frozen_authenticated_binding() {
        let identity = authenticated(vec![GroupRef::new(
            AuthorityId::new("aw").unwrap(),
            GroupId::new("git").unwrap(),
        )]);
        let actual = identity_binding(&IdentityContext::Authenticated(identity)).unwrap();
        let mut expected = b"aw.identity-binding".to_vec();
        expected.extend_from_slice(&[0x01, 0x02]);
        expected.extend_from_slice(&2_u16.to_be_bytes());
        expected.extend_from_slice(b"aw");
        expected.push(0x02);
        expected.extend_from_slice(&11_u16.to_be_bytes());
        expected.extend_from_slice(b"container-a");
        expected.extend_from_slice(&1_u16.to_be_bytes());
        expected.extend_from_slice(&2_u16.to_be_bytes());
        expected.extend_from_slice(b"aw");
        expected.extend_from_slice(&3_u16.to_be_bytes());
        expected.extend_from_slice(b"git");
        expected.push(0x00);
        expected.extend_from_slice(&[0x5a; 32]);
        assert_eq!(actual.as_bytes(), expected);
        assert_eq!(
            actual.as_bytes(),
            authenticated_identity_binding_fixture().as_ref()
        );
    }

    #[test]
    fn authenticated_binding_is_sensitive_to_every_security_fact() {
        let principal = |id: &str, kind| {
            PrincipalRef::new(
                AuthorityId::new("aw").unwrap(),
                PrincipalId::new(id).unwrap(),
                kind,
            )
        };
        let group =
            |id: &str| GroupRef::new(AuthorityId::new("aw").unwrap(), GroupId::new(id).unwrap());
        let build = |principal, groups, valid_until, generation| {
            IdentityContext::Authenticated(
                AuthenticatedIdentity::new(
                    principal,
                    groups,
                    valid_until,
                    ResolverGeneration(generation),
                )
                .unwrap(),
            )
        };
        let baseline = build(
            principal("container-a", PrincipalKind::ServiceAccount),
            vec![group("git")],
            None,
            [0x5a; 32],
        );
        let wall_now = UNIX_EPOCH + Duration::from_secs(1_000);
        let monotonic_now = Instant::now();
        let expiry = IdentityExpiry::checked_from_unix(2_000, 7, wall_now, monotonic_now).unwrap();
        let mutations = [
            build(
                principal("container-b", PrincipalKind::ServiceAccount),
                vec![group("git")],
                None,
                [0x5a; 32],
            ),
            build(
                principal("container-a", PrincipalKind::System),
                vec![group("git")],
                None,
                [0x5a; 32],
            ),
            build(
                principal("container-a", PrincipalKind::ServiceAccount),
                vec![group("other")],
                None,
                [0x5a; 32],
            ),
            build(
                principal("container-a", PrincipalKind::ServiceAccount),
                vec![group("git")],
                Some(expiry),
                [0x5a; 32],
            ),
            build(
                principal("container-a", PrincipalKind::ServiceAccount),
                vec![group("git")],
                None,
                [0x5b; 32],
            ),
        ];
        let baseline = identity_binding(&baseline).unwrap();
        for mutation in &mutations {
            assert_ne!(baseline, identity_binding(mutation).unwrap());
        }
    }

    #[test]
    fn expiry_uses_one_checked_wall_to_monotonic_conversion() {
        let wall = UNIX_EPOCH + Duration::from_secs(1_000);
        let mono = Instant::now();
        let expiry = IdentityExpiry::checked_from_unix(1_005, 7, wall, mono).unwrap();
        assert_eq!(expiry.unix_seconds(), 1_005);
        assert_eq!(expiry.nanoseconds(), 7);
        assert_eq!(expiry.monotonic_deadline(), mono + Duration::new(5, 7));
        assert!(!expiry.is_expired_at(mono + Duration::from_secs(5)));
        assert!(expiry.is_expired_at(expiry.monotonic_deadline()));
        assert!(IdentityExpiry::checked_from_unix(999, 0, wall, mono).is_err());
        assert!(IdentityExpiry::checked_from_unix(1_005, 1_000_000_000, wall, mono).is_err());
    }

    #[test]
    fn provider_projection_preserves_every_checked_group() {
        let context = IdentityContext::Authenticated(authenticated(vec![
            GroupRef::new(AuthorityId::new("aw").unwrap(), GroupId::new("z").unwrap()),
            GroupRef::new(AuthorityId::new("aw").unwrap(), GroupId::new("a").unwrap()),
        ]));
        let ProviderIdentityProjection::Authenticated { principal, groups } =
            ProviderIdentityProjection::from(&context)
        else {
            panic!("authenticated projection expected");
        };
        assert_eq!(principal.id.as_str(), "container-a");
        assert_eq!(principal.kind, PrincipalKind::ServiceAccount);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].id().as_str(), "a");
        assert_eq!(groups[1].id().as_str(), "z");
    }

    struct ProductFacts {
        marker: &'static str,
    }

    const ATTACHMENT_MARKER: &str = "attachment-private-marker";

    fn authority() -> AuthorityId {
        AuthorityId::new("aw").unwrap()
    }

    fn principal(id: &str) -> PrincipalRef {
        PrincipalRef::new(
            authority(),
            PrincipalId::new(id).unwrap(),
            PrincipalKind::ServiceAccount,
        )
    }

    fn group(id: &str) -> GroupRef {
        GroupRef::new(authority(), GroupId::new(id).unwrap())
    }

    fn limits() -> DynamicIdentityLimits {
        DynamicIdentityLimits::new(authority(), 64, 4, 32).unwrap()
    }

    fn attachment() -> IdentityAttachment {
        IdentityAttachment::new(Arc::new(ProductFacts {
            marker: ATTACHMENT_MARKER,
        }))
    }

    fn dynamic(stamp: [u8; 32], attachment: Option<IdentityAttachment>) -> AuthenticatedIdentity {
        AuthenticatedIdentity::dynamic(
            principal("container-a"),
            vec![group("git")],
            None,
            IdentityStamp::new(stamp),
            attachment,
            &limits(),
        )
        .unwrap()
    }

    #[test]
    fn dynamic_identities_differing_only_in_stamp_are_unequal_and_bind_differently() {
        let first = dynamic([0x11; 32], None);
        let same = dynamic([0x11; 32], None);
        let second = dynamic([0x12; 32], None);
        assert_eq!(first, same);
        assert_ne!(first, second);
        assert_eq!(first.principal(), second.principal());
        assert_eq!(first.groups(), second.groups());
        assert_eq!(first.valid_until(), second.valid_until());

        let first = IdentityContext::Authenticated(first);
        let same = IdentityContext::Authenticated(same);
        let second = IdentityContext::Authenticated(second);
        assert_eq!(first, same);
        assert_ne!(first, second);
        assert_eq!(
            identity_binding(&first).unwrap(),
            identity_binding(&same).unwrap()
        );
        assert_ne!(
            identity_binding(&first).unwrap(),
            identity_binding(&second).unwrap()
        );
    }

    #[test]
    fn dynamic_binding_is_frozen_and_distinct_from_a_resolver_generation_binding() {
        let dynamic = dynamic([0x5a; 32], Some(attachment()));
        let resolver = authenticated(vec![group("git")]);
        assert_eq!(dynamic.principal(), resolver.principal());
        assert_eq!(dynamic.groups(), resolver.groups());
        assert!(dynamic.resolver_generation().is_none());
        assert!(
            resolver.resolver_generation().is_some_and(
                |generation| generation.same_generation(&ResolverGeneration([0x5a; 32]))
            )
        );
        assert_ne!(dynamic, resolver);

        let dynamic_binding = identity_binding(&IdentityContext::Authenticated(dynamic)).unwrap();
        let resolver_binding = identity_binding(&IdentityContext::Authenticated(resolver)).unwrap();
        assert_eq!(
            resolver_binding.as_bytes(),
            authenticated_identity_binding_fixture().as_ref()
        );
        let mut expected = b"aw.identity-binding\x01\x03\x00\x02aw\x02\x00\x0bcontainer-a\
            \x00\x01\x00\x02aw\x00\x03git\x00"
            .to_vec();
        expected.extend_from_slice(&[0x5a; 32]);
        assert_eq!(dynamic_binding.as_bytes(), expected);
        assert_ne!(dynamic_binding, resolver_binding);
        // Only the state tag separates the two encodings of otherwise equal
        // facts and equal opaque bytes.
        let differing = dynamic_binding
            .as_bytes()
            .iter()
            .zip(resolver_binding.as_bytes())
            .filter(|(left, right)| left != right)
            .count();
        assert_eq!(differing, 1);
    }

    #[test]
    fn dynamic_binding_is_sensitive_to_every_security_fact() {
        let build = |id: &str, kind, groups, valid_until, stamp| {
            IdentityContext::Authenticated(
                AuthenticatedIdentity::dynamic(
                    PrincipalRef::new(authority(), PrincipalId::new(id).unwrap(), kind),
                    groups,
                    valid_until,
                    IdentityStamp::new(stamp),
                    None,
                    &limits(),
                )
                .unwrap(),
            )
        };
        let wall_now = UNIX_EPOCH + Duration::from_secs(1_000);
        let expiry = IdentityExpiry::checked_from_unix(2_000, 7, wall_now, Instant::now()).unwrap();
        let service = PrincipalKind::ServiceAccount;
        let baseline = build("container-a", service, vec![group("git")], None, [1; 32]);
        let mutations = [
            build("container-b", service, vec![group("git")], None, [1; 32]),
            build(
                "container-a",
                PrincipalKind::User,
                vec![group("git")],
                None,
                [1; 32],
            ),
            build("container-a", service, vec![group("other")], None, [1; 32]),
            build("container-a", service, Vec::new(), None, [1; 32]),
            build(
                "container-a",
                service,
                vec![group("git")],
                Some(expiry),
                [1; 32],
            ),
            build("container-a", service, vec![group("git")], None, [2; 32]),
        ];
        let baseline_binding = identity_binding(&baseline).unwrap();
        for mutation in &mutations {
            assert_ne!(&baseline, mutation);
            assert_ne!(baseline_binding, identity_binding(mutation).unwrap());
        }
    }

    #[test]
    fn attachment_travels_with_the_identity_and_is_excluded_from_every_projection() {
        let identity = dynamic([0x21; 32], Some(attachment()));
        let read = |identity: &AuthenticatedIdentity| {
            identity
                .attachment()
                .and_then(IdentityAttachment::downcast_ref::<ProductFacts>)
                .map(|facts| facts.marker)
        };
        assert_eq!(read(&identity), Some(ATTACHMENT_MARKER));
        assert!(
            identity
                .attachment()
                .unwrap()
                .downcast_ref::<&'static str>()
                .is_none()
        );
        assert_eq!(read(&identity.clone()), Some(ATTACHMENT_MARKER));

        // Equality and the binding are defined by the stamp alone.
        let without = dynamic([0x21; 32], None);
        assert!(without.attachment().is_none());
        assert_eq!(identity, without);
        assert_eq!(
            identity_binding(&IdentityContext::Authenticated(identity.clone())).unwrap(),
            identity_binding(&IdentityContext::Authenticated(without)).unwrap()
        );

        let cancellation = Arc::new(TestCancellation(AtomicBool::new(false)));
        let admitted = AdmittedIdentity::authenticated(identity.clone(), cancellation);
        assert_eq!(
            admitted.context().authenticated().and_then(read),
            Some(ATTACHMENT_MARKER)
        );
        let (context, retirement) = admitted.into_parts();
        assert!(retirement.is_some());
        assert_eq!(
            context.authenticated().and_then(read),
            Some(ATTACHMENT_MARKER)
        );

        let rendered = [
            format!("{identity:?}"),
            format!("{context:?}"),
            format!("{:?}", identity.attachment()),
            format!("{:?}", IdentityAttribution::from(&context)),
            format!("{:?}", ProviderIdentityProjection::from(&context)),
            format!("{:?}", identity_binding(&context).unwrap()),
        ];
        for rendered in &rendered {
            assert!(!rendered.contains(ATTACHMENT_MARKER), "{rendered}");
            assert!(!rendered.contains("ProductFacts"), "{rendered}");
        }
        assert_eq!(
            format!("{:?}", identity.attachment().unwrap()),
            "IdentityAttachment([REDACTED])"
        );
        assert_eq!(
            format!("{:?}", IdentityStamp::new([0x21; 32])),
            "IdentityStamp([REDACTED])"
        );
        assert!(!rendered[0].contains("attachment"));
        assert!(rendered[0].contains(r#"stamp: "<opaque>""#));
        assert!(!rendered[0].contains("21"));

        let ProviderIdentityProjection::Authenticated { principal, groups } =
            ProviderIdentityProjection::from(&context)
        else {
            panic!("authenticated projection expected");
        };
        assert_eq!(principal.id.as_str(), "container-a");
        assert_eq!(groups.as_ref(), [group("git")].as_slice());
    }

    #[test]
    fn identities_with_attachments_stay_unwind_safe_without_assertions() {
        fn assert_unwind_safe<T: std::panic::UnwindSafe + RefUnwindSafe>() {}
        assert_unwind_safe::<IdentityAttachment>();
        assert_unwind_safe::<IdentityStamp>();
        assert_unwind_safe::<AuthenticatedIdentity>();
        assert_unwind_safe::<IdentityContext>();

        // The payload bound, not an assertion on the wrapper, carries the
        // property: an identity crosses an unwind boundary by shared reference
        // and by value without `AssertUnwindSafe`.
        let identity = dynamic([0x31; 32], Some(attachment()));
        let read = |identity: &AuthenticatedIdentity| {
            identity
                .attachment()
                .and_then(IdentityAttachment::downcast_ref::<ProductFacts>)
                .map(|facts| facts.marker)
        };
        assert_eq!(
            std::panic::catch_unwind(|| read(&identity)).unwrap(),
            Some(ATTACHMENT_MARKER)
        );
        let context = IdentityContext::Authenticated(identity);
        let unwound = std::panic::catch_unwind(move || {
            assert_eq!(
                context.authenticated().and_then(read),
                Some(ATTACHMENT_MARKER)
            );
            std::panic::resume_unwind(Box::new("unwind while the identity is owned"));
        });
        assert!(unwound.is_err());
    }

    #[test]
    fn resolver_generation_identities_are_unchanged_and_carry_no_attachment() {
        let identity = authenticated(vec![group("git")]);
        assert!(identity.attachment().is_none());
        assert!(identity.resolver_generation().is_some());
        assert_eq!(
            format!("{identity:?}"),
            "AuthenticatedIdentity { principal: PrincipalRef { authority: AuthorityId(\"aw\"), \
             id: PrincipalId(\"container-a\"), kind: ServiceAccount }, groups: [GroupRef { \
             authority: AuthorityId(\"aw\"), id: GroupId(\"git\") }], valid_until: None, \
             resolver_generation: \"<opaque>\" }"
        );
        assert_eq!(
            identity_binding(&IdentityContext::Authenticated(identity))
                .unwrap()
                .as_bytes(),
            authenticated_identity_binding_fixture().as_ref()
        );
    }

    #[test]
    fn dynamic_identities_keep_the_shared_membership_invariants() {
        let build = |groups| {
            AuthenticatedIdentity::dynamic(
                principal("container-a"),
                groups,
                None,
                IdentityStamp::new([0; 32]),
                None,
                &limits(),
            )
        };
        let canonical = build(vec![group("z"), group("a")]).unwrap();
        assert_eq!(canonical.groups(), &[group("a"), group("z")]);
        assert_eq!(
            build(vec![group("dup"), group("dup")]).unwrap_err(),
            IdentityError::DuplicateRecord
        );
        assert_eq!(
            build(vec![GroupRef::new(
                AuthorityId::new("other").unwrap(),
                GroupId::new("g").unwrap(),
            )])
            .unwrap_err(),
            IdentityError::AuthorityMismatch
        );
        assert_eq!(
            GroupId::new("anonymous").unwrap_err(),
            IdentityError::ReservedAnonymous
        );
    }

    #[test]
    fn declared_ceilings_reject_an_oversized_dynamic_identity_at_construction() {
        let limits = DynamicIdentityLimits::new(authority(), 8, 2, 4).unwrap();
        let build = |principal: PrincipalRef, groups| {
            AuthenticatedIdentity::dynamic(
                principal,
                groups,
                None,
                IdentityStamp::new([0; 32]),
                Some(attachment()),
                &limits,
            )
        };
        assert!(build(principal("12345678"), vec![group("abcd"), group("efgh")]).is_ok());
        assert_eq!(
            build(principal("123456789"), Vec::new()).unwrap_err(),
            IdentityError::LimitExceeded
        );
        assert_eq!(
            build(
                principal("12345678"),
                vec![group("a"), group("b"), group("c")]
            )
            .unwrap_err(),
            IdentityError::LimitExceeded
        );
        assert_eq!(
            build(principal("12345678"), vec![group("abcde")]).unwrap_err(),
            IdentityError::LimitExceeded
        );
        assert_eq!(
            build(
                PrincipalRef::new(
                    AuthorityId::new("other").unwrap(),
                    PrincipalId::new("12345678").unwrap(),
                    PrincipalKind::User,
                ),
                Vec::new()
            )
            .unwrap_err(),
            IdentityError::AuthorityMismatch
        );
    }

    #[test]
    fn declared_ceilings_stay_within_the_hard_identifier_and_membership_bounds() {
        assert!(DynamicIdentityLimits::new(authority(), 1, 0, 0).is_ok());
        assert!(DynamicIdentityLimits::new(authority(), 256, 256, 128).is_ok());
        for (principal_bytes, groups, group_bytes) in [
            (0, 0, 0),
            (257, 0, 0),
            (1, 257, 1),
            (1, 1, 0),
            (1, 1, 129),
            (1, 0, 129),
        ] {
            assert_eq!(
                DynamicIdentityLimits::new(authority(), principal_bytes, groups, group_bytes)
                    .unwrap_err(),
                IdentityError::LimitExceeded,
                "{principal_bytes} {groups} {group_bytes}"
            );
        }
    }

    #[test]
    fn declared_ceilings_size_the_complete_provider_projection() {
        // {"identity":{"state":"authenticated","principal":{"authority":"aw",
        // "id":"<8>","kind":"service_account"},"groups":[{"authority":"aw",
        // "id":"<4>"},{"authority":"aw","id":"<4>"}]}}
        let limits = DynamicIdentityLimits::new(authority(), 8, 2, 4).unwrap();
        let expected = concat!(
            r#"{"identity":{"state":"authenticated","principal":{"authority":"aw","#,
            r#""id":"12345678","kind":"service_account"},"groups":["#,
            r#"{"authority":"aw","id":"abcd"},{"authority":"aw","id":"efgh"}]}}"#,
        )
        .len();
        assert_eq!(
            limits.max_provider_projection_bytes(),
            u64::try_from(expected).unwrap()
        );

        // An authenticated identity is always larger than the disabled and
        // anonymous projections, which remain the floor of an empty catalog.
        let smallest = DynamicIdentityLimits::new(AuthorityId::new("a").unwrap(), 1, 0, 0).unwrap();
        assert!(
            smallest.max_provider_projection_bytes()
                > u64::try_from(NON_AUTHENTICATED_PROVIDER_PROJECTION_BYTES).unwrap()
        );

        let largest =
            DynamicIdentityLimits::new(AuthorityId::new("a".repeat(128)).unwrap(), 256, 256, 128)
                .unwrap();
        assert_eq!(
            largest.max_provider_projection_bytes(),
            u64::try_from(
                provider_projection_bytes(128, 256, 15, std::iter::repeat_n(128, 256)).unwrap()
            )
            .unwrap()
        );
    }

    #[test]
    fn resource_projection_uses_the_declared_dynamic_ceiling_without_lowering_a_catalog_bound() {
        let limits = DynamicIdentityLimits::new(authority(), 64, 4, 32).unwrap();
        let ceiling = limits.max_provider_projection_bytes();

        let dynamic_only = ResourceProjection::default().with_dynamic_identities(&limits);
        assert_eq!(dynamic_only.max_provider_projection_bytes, ceiling);
        assert_eq!(
            ResourceProjection {
                max_provider_projection_bytes: 0,
                ..dynamic_only
            },
            ResourceProjection::default()
        );

        let small_catalog = ResourceProjection {
            principals: 2,
            groups: 1,
            tokens: 2,
            memberships: 1,
            retained_bytes: 512,
            sensitive_scratch_bytes: 4096,
            max_provider_projection_bytes: ceiling - 1,
        };
        let raised = small_catalog.with_dynamic_identities(&limits);
        assert_eq!(raised.max_provider_projection_bytes, ceiling);
        assert_eq!(
            ResourceProjection {
                max_provider_projection_bytes: ceiling - 1,
                ..raised
            },
            small_catalog
        );

        let large_catalog = ResourceProjection {
            max_provider_projection_bytes: ceiling + 1,
            ..small_catalog
        };
        assert_eq!(
            large_catalog.with_dynamic_identities(&limits),
            large_catalog
        );
    }
}
