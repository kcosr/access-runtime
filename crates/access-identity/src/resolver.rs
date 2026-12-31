//! Asynchronous resolver contract and immutable static resolver.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::mem::size_of;
use std::time::Instant;

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use hmac::{Hmac, KeyInit, Mac};
use rand::TryCryptoRng;
use rand::rngs::SysRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::context::{NON_AUTHENTICATED_PROVIDER_PROJECTION_BYTES, provider_projection_bytes};
use crate::{
    AuthenticatedIdentity, AuthorityId, GroupId, GroupRef, IdentityAudience, IdentityError,
    PrincipalId, PrincipalKind, PrincipalRef, ResolverGeneration, ResourceProjection,
    SensitiveBearer, TokenId,
};

type HmacSha256 = Hmac<Sha256>;

const SEMANTIC_DOMAIN: &[u8] = b"aw.identity.semantic";
const LOOKUP_DOMAIN: &[u8] = b"aw.identity.lookup";
const DOMAIN_VERSION: u8 = 0x01;
const MAX_PRINCIPALS: usize = 4096;
const MAX_GROUPS: usize = 4096;
const MAX_TOKENS: usize = 8192;
const MAX_MEMBERSHIPS: usize = 65_536;
const MAX_GROUPS_PER_PRINCIPAL: usize = 256;

#[cfg(test)]
#[derive(Clone)]
struct KeyDropAudit(std::sync::Arc<std::sync::atomic::AtomicBool>);

#[cfg(test)]
impl KeyDropAudit {
    fn new() -> Self {
        Self(std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
            false,
        )))
    }

    fn record(&self, cleared: bool) {
        self.0.store(cleared, std::sync::atomic::Ordering::Release);
    }

    fn was_cleared(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Process-owned key for stable resolver semantic fingerprints.
///
/// One instance is generated at process activation and reused across resolver
/// candidates. Key material remains in clearing storage and is not cloneable,
/// serializable, or formatable.
pub struct IdentityFingerprintKey {
    bytes: Zeroizing<[u8; 32]>,
    #[cfg(test)]
    drop_audit: Option<KeyDropAudit>,
}

impl IdentityFingerprintKey {
    /// Generates one process key from the operating-system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns a sanitized failure if the operating-system random source is
    /// unavailable.
    pub fn generate() -> Result<Self, IdentityError> {
        Self::generate_with(&mut SysRng)
    }

    fn generate_with<R>(rng: &mut R) -> Result<Self, IdentityError>
    where
        R: TryCryptoRng + ?Sized,
    {
        let mut bytes = Zeroizing::new([0_u8; 32]);
        rng.try_fill_bytes(bytes.as_mut())
            .map_err(|_| IdentityError::RandomSourceUnavailable)?;
        Ok(Self {
            bytes,
            #[cfg(test)]
            drop_audit: None,
        })
    }

    #[cfg(test)]
    fn for_test(bytes: [u8; 32]) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
            drop_audit: None,
        }
    }

    #[cfg(test)]
    fn for_test_with_drop_audit(bytes: [u8; 32], drop_audit: KeyDropAudit) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
            drop_audit: Some(drop_audit),
        }
    }
}

impl Drop for IdentityFingerprintKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
        #[cfg(test)]
        if let Some(audit) = &self.drop_audit {
            audit.record(self.bytes.iter().all(|byte| *byte == 0));
        }
    }
}

/// One validated static principal definition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StaticPrincipal {
    /// Authority-local ID.
    pub id: PrincipalId,
    /// Exact principal kind.
    pub kind: PrincipalKind,
}

/// One validated static group definition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StaticGroup {
    /// Authority-local ID.
    pub id: GroupId,
    /// Member principal IDs. The builder canonicalizes this collection.
    pub members: Box<[PrincipalId]>,
}

/// One sensitive static token mapping.
pub struct StaticToken {
    /// Operator-facing record ID excluded from resolver semantics.
    pub id: TokenId,
    /// Principal selected by this token.
    pub principal: PrincipalId,
    /// Exact sensitive token value.
    pub bearer: SensitiveBearer,
}

/// A portable SHA-256 verifier for the exact bytes of an identity bearer.
///
/// The canonical text form is `sha256:` followed by exactly 64 lowercase
/// hexadecimal digits. This value is not a bearer and cannot authenticate by
/// itself, but callers should only derive it from high-entropy bearer values.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct IdentityTokenHash([u8; 32]);

impl IdentityTokenHash {
    /// Computes the verifier over the bearer's exact bytes.
    #[must_use]
    pub fn from_bearer(bearer: &SensitiveBearer) -> Self {
        bearer.expose(Self::from_bytes)
    }

    /// Parses the one canonical verifier text representation.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::InvalidTokenHash`] unless `value` is exactly
    /// `sha256:<64 lowercase hexadecimal digits>`.
    pub fn parse(value: &str) -> Result<Self, IdentityError> {
        const PREFIX: &str = "sha256:";
        let hex = value
            .strip_prefix(PREFIX)
            .filter(|hex| hex.len() == 64)
            .ok_or(IdentityError::InvalidTokenHash)?;
        let mut bytes = [0_u8; 32];
        for (output, [high, low]) in bytes.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
            *output = (decode_lower_hex(*high)? << 4) | decode_lower_hex(*low)?;
        }
        Ok(Self(bytes))
    }

    fn from_bytes(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    pub(crate) fn write_hex(&self, output: &mut [u8]) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for ([high, low], byte) in output.as_chunks_mut::<2>().0.iter_mut().zip(self.0) {
            *high = HEX[usize::from(byte >> 4)];
            *low = HEX[usize::from(byte & 15)];
        }
    }

    const fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for IdentityTokenHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("sha256:")?;
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl std::str::FromStr for IdentityTokenHash {
    type Err = IdentityError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

fn decode_lower_hex(byte: u8) -> Result<u8, IdentityError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(IdentityError::InvalidTokenHash),
    }
}

/// One precomputed static token-hash mapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StaticTokenHash {
    /// Operator-facing record ID excluded from resolver semantics.
    pub id: TokenId,
    /// Principal selected when a presented bearer matches this hash.
    pub principal: PrincipalId,
    /// Portable verifier computed over the bearer's exact bytes.
    pub hash: IdentityTokenHash,
}

struct PortableStaticToken {
    id: TokenId,
    principal: PrincipalId,
    hash: IdentityTokenHash,
}

/// Sanitized authentication failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResolveError {
    /// The configured application audience does not match this resolver.
    InvalidAudience,
    /// The presentation did not resolve to an authenticated identity.
    InvalidPresentation,
    /// The caller cancelled the operation.
    Cancelled,
    /// The caller's absolute deadline elapsed.
    DeadlineExceeded,
    /// A resolver backed by expiring assertions found the identity no longer valid.
    ///
    /// Static token mappings do not carry expiry metadata and therefore never
    /// return this category.
    Expired,
    /// The resolver is unavailable.
    Unavailable,
}

impl fmt::Display for ResolveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidAudience => "identity audience rejected",
            Self::InvalidPresentation => "identity presentation rejected",
            Self::Cancelled => "identity resolution cancelled",
            Self::DeadlineExceeded => "identity resolution deadline exceeded",
            Self::Expired => "resolved identity expired",
            Self::Unavailable => "identity resolver unavailable",
        })
    }
}

impl std::error::Error for ResolveError {}

/// Product-neutral asynchronous identity resolution.
pub trait IdentityResolver: Send + Sync {
    /// Resolves one sensitive bearer for a trusted application audience.
    ///
    /// Implementations independently enforce the absolute deadline and sticky
    /// caller-owned cancellation signal.
    fn resolve<'a>(
        &'a self,
        bearer: SensitiveBearer,
        audience: &'a IdentityAudience,
        deadline: Instant,
        cancellation: &'a dyn AccessCancellation,
    ) -> BoxAccessFuture<'a, Result<AuthenticatedIdentity, ResolveError>>;
}

/// Builder for one immutable static resolver candidate.
pub struct StaticResolverBuilder<'a> {
    authority: AuthorityId,
    audience: IdentityAudience,
    fingerprint_key: &'a IdentityFingerprintKey,
    principals: Vec<StaticPrincipal>,
    groups: Vec<StaticGroup>,
    tokens: Vec<StaticToken>,
    token_hashes: Vec<StaticTokenHash>,
    prepared_tokens: Vec<PortableStaticToken>,
}

impl<'a> StaticResolverBuilder<'a> {
    /// Begins one candidate using a caller-owned process fingerprint key.
    #[must_use]
    pub const fn new(
        authority: AuthorityId,
        audience: IdentityAudience,
        fingerprint_key: &'a IdentityFingerprintKey,
    ) -> Self {
        Self {
            authority,
            audience,
            fingerprint_key,
            principals: Vec::new(),
            groups: Vec::new(),
            tokens: Vec::new(),
            token_hashes: Vec::new(),
            prepared_tokens: Vec::new(),
        }
    }

    /// Sets all principal definitions.
    #[must_use]
    pub fn principals(mut self, principals: Vec<StaticPrincipal>) -> Self {
        self.principals = principals;
        self
    }

    /// Sets all group definitions.
    #[must_use]
    pub fn groups(mut self, groups: Vec<StaticGroup>) -> Self {
        self.groups = groups;
        self
    }

    /// Sets all sensitive token mappings.
    #[must_use]
    pub fn tokens(mut self, tokens: Vec<StaticToken>) -> Self {
        self.tokens = tokens;
        self
    }

    /// Sets all precomputed token-hash mappings.
    #[must_use]
    pub fn token_hashes(mut self, token_hashes: Vec<StaticTokenHash>) -> Self {
        self.token_hashes = token_hashes;
        self
    }

    /// Validates, canonicalizes, fingerprints, and builds one resolver.
    ///
    /// A fresh independent lookup key is generated for every invocation.
    ///
    /// # Errors
    ///
    /// Returns only sanitized structure, limit, reference, duplicate, resource,
    /// or operating-system random-source failures.
    pub fn build(self) -> Result<StaticResolver, IdentityError> {
        self.build_with_rng(&mut SysRng)
    }

    fn build_with_rng<R>(mut self, rng: &mut R) -> Result<StaticResolver, IdentityError>
    where
        R: TryCryptoRng + ?Sized,
    {
        let (membership_count, generation) = self.prepare_candidate()?;
        let lookup_key = LookupKey::generate_with(rng)?;
        self.finish_candidate(membership_count, generation, lookup_key)
    }

    fn prepare_candidate(&mut self) -> Result<(usize, ResolverGeneration), IdentityError> {
        self.prepared_tokens = normalize_tokens(
            std::mem::take(&mut self.tokens),
            std::mem::take(&mut self.token_hashes),
        )?;
        let membership_count = canonicalize_catalog(
            &mut self.principals,
            &mut self.groups,
            &self.prepared_tokens,
        )?;
        let generation = semantic_generation(
            self.fingerprint_key,
            &self.authority,
            &self.audience,
            &self.principals,
            &self.groups,
            &self.prepared_tokens,
        )?;
        Ok((membership_count, generation))
    }

    fn finish_candidate(
        self,
        membership_count: usize,
        generation: ResolverGeneration,
        lookup_key: LookupKey,
    ) -> Result<StaticResolver, IdentityError> {
        let entries = build_lookup_entries(self.prepared_tokens, &lookup_key)?;
        let identities =
            build_identities(&self.authority, &self.principals, &self.groups, &generation)?;

        let projection = project_resources(
            &self.authority,
            &self.audience,
            &self.principals,
            &self.groups,
            entries.iter().map(|entry| &entry.principal),
            membership_count,
        )?;
        Ok(StaticResolver {
            audience: self.audience,
            generation,
            lookup_key,
            entries,
            identities,
            projection,
        })
    }
}

/// Immutable, non-expiring static bearer resolver.
///
/// Static token mappings contain no expiry metadata. Resolver implementations
/// backed by expiring assertions use [`ResolveError::Expired`] instead.
pub struct StaticResolver {
    audience: IdentityAudience,
    generation: ResolverGeneration,
    lookup_key: LookupKey,
    entries: Box<[LookupEntry]>,
    identities: BTreeMap<PrincipalId, AuthenticatedIdentity>,
    projection: ResourceProjection,
}

struct LookupKey {
    bytes: Zeroizing<[u8; 32]>,
    #[cfg(test)]
    drop_audit: Option<KeyDropAudit>,
}

impl LookupKey {
    fn generate_with<R>(rng: &mut R) -> Result<Self, IdentityError>
    where
        R: TryCryptoRng + ?Sized,
    {
        let mut bytes = Zeroizing::new([0_u8; 32]);
        rng.try_fill_bytes(bytes.as_mut())
            .map_err(|_| IdentityError::RandomSourceUnavailable)?;
        Ok(Self {
            bytes,
            #[cfg(test)]
            drop_audit: None,
        })
    }

    fn bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    #[cfg(test)]
    fn for_test_with_drop_audit(bytes: [u8; 32], drop_audit: KeyDropAudit) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
            drop_audit: Some(drop_audit),
        }
    }
}

impl Drop for LookupKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
        #[cfg(test)]
        if let Some(audit) = &self.drop_audit {
            audit.record(self.bytes.iter().all(|byte| *byte == 0));
        }
    }
}

struct LookupEntry {
    digest: Zeroizing<[u8; 32]>,
    principal: PrincipalId,
}

impl StaticResolver {
    /// Returns the accepted trusted application audience.
    #[must_use]
    pub const fn audience(&self) -> &IdentityAudience {
        &self.audience
    }

    /// Returns the opaque semantic generation.
    #[must_use]
    pub const fn generation(&self) -> &ResolverGeneration {
        &self.generation
    }

    /// Returns the complete checked retained-resource projection.
    #[must_use]
    pub const fn resource_projection(&self) -> ResourceProjection {
        self.projection
    }

    /// Returns the complete checked identity for one authority-local principal.
    ///
    /// The caller supplies a structurally checked [`PrincipalId`], typically
    /// selected from compiled trusted configuration rather than network data.
    /// This bounded synchronous catalog lookup performs no bearer work and
    /// returns `None` when the principal is not part of this immutable
    /// resolver generation.
    #[must_use]
    pub fn identity_for_principal(&self, principal: &PrincipalId) -> Option<AuthenticatedIdentity> {
        self.identities.get(principal).cloned()
    }

    fn resolve_now(
        &self,
        bearer: &SensitiveBearer,
        audience: &IdentityAudience,
        deadline: Instant,
        cancellation: &dyn AccessCancellation,
    ) -> Result<AuthenticatedIdentity, ResolveError> {
        if cancellation.is_cancelled() {
            return Err(ResolveError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(ResolveError::DeadlineExceeded);
        }
        if audience != &self.audience {
            return Err(ResolveError::InvalidAudience);
        }

        let presented_hash = IdentityTokenHash::from_bearer(bearer);
        let presented_digest = lookup_digest(&self.lookup_key, presented_hash.bytes())
            .map_err(|_| ResolveError::Unavailable)?;
        let principal = matching_principal(&self.entries, |digest| {
            digests_equal(digest, &presented_digest)
        })
        .ok_or(ResolveError::InvalidPresentation)?;
        let identity = self
            .identities
            .get(principal)
            .ok_or(ResolveError::Unavailable)?;
        if cancellation.is_cancelled() {
            return Err(ResolveError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(ResolveError::DeadlineExceeded);
        }
        Ok(identity.clone())
    }
}

fn normalize_tokens(
    tokens: Vec<StaticToken>,
    token_hashes: Vec<StaticTokenHash>,
) -> Result<Vec<PortableStaticToken>, IdentityError> {
    let count = tokens
        .len()
        .checked_add(token_hashes.len())
        .ok_or(IdentityError::ResourceOverflow)?;
    if count > MAX_TOKENS {
        return Err(IdentityError::LimitExceeded);
    }
    let mut normalized = Vec::new();
    normalized
        .try_reserve_exact(count)
        .map_err(|_| IdentityError::ResourceOverflow)?;
    normalized.extend(tokens.into_iter().map(|token| PortableStaticToken {
        id: token.id,
        principal: token.principal,
        hash: IdentityTokenHash::from_bearer(&token.bearer),
    }));
    normalized.extend(token_hashes.into_iter().map(|token| PortableStaticToken {
        id: token.id,
        principal: token.principal,
        hash: token.hash,
    }));
    Ok(normalized)
}

impl IdentityResolver for StaticResolver {
    fn resolve<'a>(
        &'a self,
        bearer: SensitiveBearer,
        audience: &'a IdentityAudience,
        deadline: Instant,
        cancellation: &'a dyn AccessCancellation,
    ) -> BoxAccessFuture<'a, Result<AuthenticatedIdentity, ResolveError>> {
        Box::pin(async move { self.resolve_now(&bearer, audience, deadline, cancellation) })
    }
}

fn validate_bounds(principals: usize, groups: usize, tokens: usize) -> Result<(), IdentityError> {
    if principals > MAX_PRINCIPALS || groups > MAX_GROUPS || tokens > MAX_TOKENS {
        return Err(IdentityError::LimitExceeded);
    }
    Ok(())
}

fn canonicalize_catalog(
    principals: &mut [StaticPrincipal],
    groups: &mut [StaticGroup],
    tokens: &[PortableStaticToken],
) -> Result<usize, IdentityError> {
    validate_bounds(principals.len(), groups.len(), tokens.len())?;
    principals.sort_by(|left, right| left.id.cmp(&right.id));
    if principals.windows(2).any(|pair| pair[0].id == pair[1].id) {
        return Err(IdentityError::DuplicateRecord);
    }
    let principal_ids: BTreeSet<_> = principals.iter().map(|item| item.id.clone()).collect();
    groups.sort_by(|left, right| left.id.cmp(&right.id));
    if groups.windows(2).any(|pair| pair[0].id == pair[1].id) {
        return Err(IdentityError::DuplicateRecord);
    }
    let mut membership_count = 0_usize;
    let mut group_counts: BTreeMap<PrincipalId, usize> = BTreeMap::new();
    for group in groups {
        group.members.sort();
        if group.members.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(IdentityError::DuplicateRecord);
        }
        membership_count = membership_count
            .checked_add(group.members.len())
            .ok_or(IdentityError::ResourceOverflow)?;
        if membership_count > MAX_MEMBERSHIPS {
            return Err(IdentityError::LimitExceeded);
        }
        for member in &group.members {
            if !principal_ids.contains(member) {
                return Err(IdentityError::UnknownPrincipal);
            }
            let count = group_counts.entry(member.clone()).or_default();
            *count = count
                .checked_add(1)
                .ok_or(IdentityError::ResourceOverflow)?;
            if *count > MAX_GROUPS_PER_PRINCIPAL {
                return Err(IdentityError::LimitExceeded);
            }
        }
    }
    if tokens
        .iter()
        .any(|token| !principal_ids.contains(&token.principal))
    {
        return Err(IdentityError::UnknownPrincipal);
    }
    let mut token_ids = tokens.iter().map(|token| &token.id).collect::<Vec<_>>();
    token_ids.sort();
    if token_ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(IdentityError::DuplicateRecord);
    }
    Ok(membership_count)
}

fn build_lookup_entries(
    tokens: Vec<PortableStaticToken>,
    lookup_key: &LookupKey,
) -> Result<Box<[LookupEntry]>, IdentityError> {
    let mut entries: Vec<LookupEntry> = Vec::new();
    entries
        .try_reserve_exact(tokens.len())
        .map_err(|_| IdentityError::ResourceOverflow)?;
    for token in tokens {
        let digest = lookup_digest(lookup_key, token.hash.bytes())?;
        if entries
            .iter()
            .any(|entry| digests_equal(&entry.digest, &digest))
        {
            return Err(IdentityError::DuplicateRecord);
        }
        entries.push(LookupEntry {
            digest,
            principal: token.principal,
        });
    }
    entries.sort_by(|left, right| left.digest.cmp(&right.digest));
    Ok(entries.into_boxed_slice())
}

fn build_identities(
    authority: &AuthorityId,
    principals: &[StaticPrincipal],
    groups: &[StaticGroup],
    generation: &ResolverGeneration,
) -> Result<BTreeMap<PrincipalId, AuthenticatedIdentity>, IdentityError> {
    let mut groups_by_principal: BTreeMap<PrincipalId, Vec<GroupRef>> = BTreeMap::new();
    for group in groups {
        for member in &group.members {
            groups_by_principal
                .entry(member.clone())
                .or_default()
                .push(GroupRef::new(authority.clone(), group.id.clone()));
        }
    }
    let mut identities = BTreeMap::new();
    for principal in principals {
        let identity = AuthenticatedIdentity::new(
            PrincipalRef::new(authority.clone(), principal.id.clone(), principal.kind),
            groups_by_principal
                .remove(&principal.id)
                .unwrap_or_default(),
            None,
            generation.clone(),
        )?;
        identities.insert(principal.id.clone(), identity);
    }
    Ok(identities)
}

fn new_hmac(key: &[u8]) -> Result<HmacSha256, IdentityError> {
    HmacSha256::new_from_slice(key).map_err(|_| IdentityError::ResourceOverflow)
}

fn semantic_generation(
    key: &IdentityFingerprintKey,
    authority: &AuthorityId,
    audience: &IdentityAudience,
    principals: &[StaticPrincipal],
    groups: &[StaticGroup],
    tokens: &[PortableStaticToken],
) -> Result<ResolverGeneration, IdentityError> {
    let mut hmac = new_hmac(key.bytes.as_ref())?;
    hmac.update(SEMANTIC_DOMAIN);
    hmac.update(&[DOMAIN_VERSION]);
    update_u16_bytes(&mut hmac, authority.as_str().as_bytes())?;
    update_u16_bytes(&mut hmac, audience.as_str().as_bytes())?;
    update_count(&mut hmac, principals.len())?;
    for principal in principals {
        update_u16_bytes(&mut hmac, principal.id.as_str().as_bytes())?;
        hmac.update(&[principal.kind.wire_tag()]);
    }
    update_count(&mut hmac, groups.len())?;
    for group in groups {
        update_u16_bytes(&mut hmac, group.id.as_str().as_bytes())?;
        update_count(&mut hmac, group.members.len())?;
        for member in &group.members {
            update_u16_bytes(&mut hmac, member.as_str().as_bytes())?;
        }
    }
    let mut token_order: Vec<&PortableStaticToken> = tokens.iter().collect();
    token_order.sort_by(|left, right| {
        left.principal
            .cmp(&right.principal)
            .then_with(|| left.hash.cmp(&right.hash))
    });
    update_count(&mut hmac, token_order.len())?;
    for token in token_order {
        update_u16_bytes(&mut hmac, token.principal.as_str().as_bytes())?;
        update_u16_bytes(&mut hmac, token.hash.bytes())?;
    }
    Ok(ResolverGeneration(hmac.finalize().into_bytes().into()))
}

fn update_count(hmac: &mut HmacSha256, count: usize) -> Result<(), IdentityError> {
    let count = u32::try_from(count).map_err(|_| IdentityError::LimitExceeded)?;
    hmac.update(&count.to_be_bytes());
    Ok(())
}

fn update_u16_bytes(hmac: &mut HmacSha256, bytes: &[u8]) -> Result<(), IdentityError> {
    let length = u16::try_from(bytes.len()).map_err(|_| IdentityError::LimitExceeded)?;
    hmac.update(&length.to_be_bytes());
    hmac.update(bytes);
    Ok(())
}

fn lookup_digest(
    key: &LookupKey,
    token_hash: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
    let mut hmac = new_hmac(key.bytes())?;
    hmac.update(LOOKUP_DOMAIN);
    hmac.update(&[DOMAIN_VERSION]);
    hmac.update(token_hash);
    Ok(Zeroizing::new(hmac.finalize().into_bytes().into()))
}

fn digests_equal(left: &[u8; 32], right: &[u8; 32]) -> bool {
    bool::from(left.ct_eq(right))
}

fn matching_principal(
    entries: &[LookupEntry],
    mut verify: impl FnMut(&[u8; 32]) -> bool,
) -> Option<&PrincipalId> {
    let mut matched = None;
    for entry in entries {
        if verify(&entry.digest) {
            matched = Some(&entry.principal);
        }
    }
    matched
}

/// Projects the complete retained-resource budget for static resolver metadata.
///
/// This is the metadata-only counterpart to [`StaticResolverBuilder`]. It
/// lets products perform checked configuration budgeting before reading
/// bearer material. The builder remains responsible for semantic catalog
/// validation and duplicate-bearer detection.
///
/// # Errors
///
/// Returns [`IdentityError::LimitExceeded`] when a top-level catalog bound is
/// exceeded and [`IdentityError::ResourceOverflow`] when checked projection
/// arithmetic cannot be represented.
pub fn project_static_resolver_resources(
    authority: &AuthorityId,
    audience: &IdentityAudience,
    principals: &[StaticPrincipal],
    groups: &[StaticGroup],
    token_principals: &[PrincipalId],
) -> Result<ResourceProjection, IdentityError> {
    validate_bounds(principals.len(), groups.len(), token_principals.len())?;
    let membership_count = groups.iter().try_fold(0_usize, |count, group| {
        count
            .checked_add(group.members.len())
            .ok_or(IdentityError::ResourceOverflow)
    })?;
    if membership_count > MAX_MEMBERSHIPS {
        return Err(IdentityError::LimitExceeded);
    }
    project_resources(
        authority,
        audience,
        principals,
        groups,
        token_principals.iter(),
        membership_count,
    )
}

fn project_resources<'a>(
    authority: &AuthorityId,
    audience: &IdentityAudience,
    principals: &[StaticPrincipal],
    groups: &[StaticGroup],
    token_principals: impl ExactSizeIterator<Item = &'a PrincipalId>,
    memberships: usize,
) -> Result<ResourceProjection, IdentityError> {
    let token_count = token_principals.len();
    let mut projection = ResourceProjection {
        principals: u32::try_from(principals.len()).map_err(|_| IdentityError::ResourceOverflow)?,
        groups: u32::try_from(groups.len()).map_err(|_| IdentityError::ResourceOverflow)?,
        tokens: u32::try_from(token_count).map_err(|_| IdentityError::ResourceOverflow)?,
        memberships: u32::try_from(memberships).map_err(|_| IdentityError::ResourceOverflow)?,
        retained_bytes: 0,
        sensitive_scratch_bytes: 4096,
        max_provider_projection_bytes: max_provider_projection_bytes(
            authority, principals, groups,
        )?,
    };
    projection.checked_add_retained(authority.len())?;
    projection.checked_add_retained(audience.len())?;
    projection.checked_add_retained(
        principals
            .len()
            .checked_mul(size_of::<StaticPrincipal>())
            .ok_or(IdentityError::ResourceOverflow)?,
    )?;
    projection.checked_add_retained(
        groups
            .len()
            .checked_mul(size_of::<StaticGroup>())
            .ok_or(IdentityError::ResourceOverflow)?,
    )?;
    projection.checked_add_retained(
        token_count
            .checked_mul(size_of::<LookupEntry>())
            .ok_or(IdentityError::ResourceOverflow)?,
    )?;
    for principal in principals {
        projection.checked_add_retained(principal.id.len())?;
        // The immutable identity index owns both its key and principal copy.
        projection.checked_add_retained(principal.id.len())?;
        projection.checked_add_retained(authority.len())?;
        projection.checked_add_retained(principal.id.len())?;
    }
    for group in groups {
        projection.checked_add_retained(group.id.len())?;
        for member in &group.members {
            projection.checked_add_retained(member.len())?;
            // Each projected membership owns an authority-qualified group.
            projection.checked_add_retained(authority.len())?;
            projection.checked_add_retained(group.id.len())?;
        }
    }
    for principal in token_principals {
        projection.checked_add_retained(principal.len())?;
    }
    projection.checked_add_retained(32)?; // lookup key
    projection.checked_add_retained(32)?; // resolver generation
    Ok(projection)
}

fn max_provider_projection_bytes(
    authority: &AuthorityId,
    principals: &[StaticPrincipal],
    groups: &[StaticGroup],
) -> Result<u64, IdentityError> {
    let mut memberships: BTreeMap<&PrincipalId, Vec<&GroupId>> = BTreeMap::new();
    for group in groups {
        for member in &group.members {
            memberships.entry(member).or_default().push(&group.id);
        }
    }
    let mut maximum = NON_AUTHENTICATED_PROVIDER_PROJECTION_BYTES;
    for principal in principals {
        let groups = memberships
            .get(&principal.id)
            .map_or(&[][..], Vec::as_slice);
        maximum = maximum.max(provider_projection_bytes(
            authority.len(),
            principal.id.len(),
            principal.kind.as_str().len(),
            groups.iter().map(|group| group.len()),
        )?);
    }
    u64::try_from(maximum).map_err(|_| IdentityError::ResourceOverflow)
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use super::*;

    struct NeverCancelled;

    impl AccessCancellation for NeverCancelled {
        fn is_cancelled(&self) -> bool {
            false
        }

        fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
            Box::pin(std::future::pending())
        }
    }

    struct AlwaysCancelled;

    impl AccessCancellation for AlwaysCancelled {
        fn is_cancelled(&self) -> bool {
            true
        }

        fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
            Box::pin(std::future::ready(()))
        }
    }

    fn block_ready<F: Future>(future: F) -> F::Output {
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);
        let mut future = Box::pin(future);
        match Pin::as_mut(&mut future).poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("static resolver unexpectedly pending"),
        }
    }

    fn token(value: u8, id: &str, principal: &str) -> StaticToken {
        StaticToken {
            id: TokenId::new(id).unwrap(),
            principal: PrincipalId::new(principal).unwrap(),
            bearer: SensitiveBearer::new(&[value; 32]).unwrap(),
        }
    }

    fn token_hash(value: u8, id: &str, principal: &str) -> StaticTokenHash {
        let bearer = SensitiveBearer::new(&[value; 32]).unwrap();
        StaticTokenHash {
            id: TokenId::new(id).unwrap(),
            principal: PrincipalId::new(principal).unwrap(),
            hash: IdentityTokenHash::from_bearer(&bearer),
        }
    }

    fn builder(key: &IdentityFingerprintKey) -> StaticResolverBuilder<'_> {
        StaticResolverBuilder::new(
            AuthorityId::new("aw").unwrap(),
            IdentityAudience::new("runtime.identity").unwrap(),
            key,
        )
        .principals(vec![
            StaticPrincipal {
                id: PrincipalId::new("b").unwrap(),
                kind: PrincipalKind::User,
            },
            StaticPrincipal {
                id: PrincipalId::new("a").unwrap(),
                kind: PrincipalKind::ServiceAccount,
            },
        ])
        .groups(vec![StaticGroup {
            id: GroupId::new("git").unwrap(),
            members: vec![PrincipalId::new("a").unwrap()].into_boxed_slice(),
        }])
        .tokens(vec![
            token(b'z', "record-z", "b"),
            token(b'a', "record-a", "a"),
        ])
    }

    #[test]
    fn static_lookup_returns_complete_identity() {
        let key = IdentityFingerprintKey::for_test([7; 32]);
        let resolver = builder(&key)
            .build_with_rng(&mut FixedRng([9; 32]))
            .unwrap();
        let result = block_ready(resolver.resolve(
            SensitiveBearer::new(&[b'a'; 32]).unwrap(),
            &IdentityAudience::new("runtime.identity").unwrap(),
            Instant::now() + Duration::from_secs(1),
            &NeverCancelled,
        ))
        .unwrap();
        assert_eq!(result.principal().id().as_str(), "a");
        assert_eq!(result.groups()[0].id().as_str(), "git");
    }

    #[test]
    fn checked_principal_lookup_uses_complete_zero_token_catalog_identity() {
        let key = IdentityFingerprintKey::for_test([7; 32]);
        let resolver = StaticResolverBuilder::new(
            AuthorityId::new("workstations").unwrap(),
            IdentityAudience::new("runtime.identity").unwrap(),
            &key,
        )
        .principals(vec![StaticPrincipal {
            id: PrincipalId::new("alice").unwrap(),
            kind: PrincipalKind::User,
        }])
        .groups(vec![StaticGroup {
            id: GroupId::new("engineering").unwrap(),
            members: vec![PrincipalId::new("alice").unwrap()].into_boxed_slice(),
        }])
        .build_with_rng(&mut FixedRng([9; 32]))
        .unwrap();

        let identity = resolver
            .identity_for_principal(&PrincipalId::new("alice").unwrap())
            .unwrap();
        assert_eq!(identity.principal().authority().as_str(), "workstations");
        assert_eq!(identity.principal().kind(), PrincipalKind::User);
        assert_eq!(identity.groups()[0].id().as_str(), "engineering");
        assert!(identity.resolver_generation() == Some(resolver.generation()));
        assert_eq!(
            resolver.identity_for_principal(&PrincipalId::new("bob").unwrap()),
            None
        );
    }

    #[test]
    fn unknown_audience_token_deadline_and_cancellation_are_secret_free() {
        let key = IdentityFingerprintKey::for_test([7; 32]);
        let resolver = builder(&key)
            .build_with_rng(&mut FixedRng([9; 32]))
            .unwrap();
        let resolve = |bearer, audience, deadline, cancellation| {
            block_ready(resolver.resolve(bearer, audience, deadline, cancellation))
        };
        assert_eq!(
            resolve(
                SensitiveBearer::new(&[b'x'; 32]).unwrap(),
                resolver.audience(),
                Instant::now() + Duration::from_secs(1),
                &NeverCancelled
            )
            .unwrap_err(),
            ResolveError::InvalidPresentation
        );
        assert_eq!(
            resolve(
                SensitiveBearer::new(&[b'a'; 32]).unwrap(),
                &IdentityAudience::new("other").unwrap(),
                Instant::now() + Duration::from_secs(1),
                &NeverCancelled
            )
            .unwrap_err(),
            ResolveError::InvalidAudience
        );
    }

    #[test]
    fn semantic_generation_is_canonical_and_token_ids_are_excluded() {
        let key = IdentityFingerprintKey::for_test([7; 32]);
        let first = builder(&key)
            .build_with_rng(&mut FixedRng([1; 32]))
            .unwrap();
        let second = builder(&key)
            .build_with_rng(&mut FixedRng([2; 32]))
            .unwrap();
        assert!(first.generation().same_generation(second.generation()));
        assert_eq!(
            first.generation.bytes(),
            &[
                0x6b, 0x8f, 0xe8, 0x95, 0x77, 0x49, 0x4a, 0xc3, 0x23, 0xd3, 0x78, 0x15, 0x60, 0x9c,
                0x40, 0x41, 0x10, 0x8c, 0x58, 0x09, 0x7b, 0x6d, 0x73, 0x5b, 0xdc, 0x8b, 0x65, 0xa9,
                0xd4, 0x67, 0xa4, 0x10,
            ]
        );
        assert_ne!(first.entries[0].digest, second.entries[0].digest);

        let changed = StaticResolverBuilder::new(
            AuthorityId::new("aw").unwrap(),
            IdentityAudience::new("runtime.identity").unwrap(),
            &key,
        )
        .principals(vec![StaticPrincipal {
            id: PrincipalId::new("a").unwrap(),
            kind: PrincipalKind::System,
        }])
        .tokens(vec![token(b'a', "different-id", "a")])
        .build_with_rng(&mut FixedRng([3; 32]))
        .unwrap();
        assert!(!first.generation().same_generation(changed.generation()));
    }

    #[test]
    fn token_hash_format_is_exact_and_matches_sha256() {
        let bearer = SensitiveBearer::new(&[b'a'; 32]).unwrap();
        let hash = IdentityTokenHash::from_bearer(&bearer);
        let canonical = "sha256:3ba3f5f43b92602683c19aee62a20342b084dd5971ddd33808d81a328879a547";
        assert_eq!(hash.to_string(), canonical);
        assert_eq!(IdentityTokenHash::parse(canonical), Ok(hash));
        assert_eq!(canonical.parse::<IdentityTokenHash>(), Ok(hash));

        for invalid in [
            "3ba3f5f43b92602683c19aee62a20342b084dd5971ddd33808d81a328879a547",
            "sha256:3BA3F5F43B92602683C19AEE62A20342B084DD5971DDD33808D81A328879A547",
            "sha256:3ba3f5f43b92602683c19aee62a20342b084dd5971ddd33808d81a328879a54",
            "sha256:3ba3f5f43b92602683c19aee62a20342b084dd5971ddd33808d81a328879a5470",
            "sha512:3ba3f5f43b92602683c19aee62a20342b084dd5971ddd33808d81a328879a547",
            " sha256:3ba3f5f43b92602683c19aee62a20342b084dd5971ddd33808d81a328879a547",
        ] {
            assert_eq!(
                IdentityTokenHash::parse(invalid),
                Err(IdentityError::InvalidTokenHash),
                "accepted {invalid:?}"
            );
        }
    }

    #[test]
    fn precomputed_and_raw_tokens_share_one_lookup_and_semantics() {
        let key = IdentityFingerprintKey::for_test([7; 32]);
        let principal = StaticPrincipal {
            id: PrincipalId::new("a").unwrap(),
            kind: PrincipalKind::User,
        };
        let mixed = StaticResolverBuilder::new(
            AuthorityId::new("aw").unwrap(),
            IdentityAudience::new("app").unwrap(),
            &key,
        )
        .principals(vec![principal.clone()])
        .tokens(vec![token(b'a', "raw", "a")])
        .token_hashes(vec![token_hash(b'b', "hash", "a")])
        .build_with_rng(&mut FixedRng([4; 32]))
        .unwrap();

        for value in *b"ab" {
            let identity = block_ready(mixed.resolve(
                SensitiveBearer::new(&[value; 32]).unwrap(),
                mixed.audience(),
                Instant::now() + Duration::from_secs(1),
                &NeverCancelled,
            ))
            .unwrap();
            assert_eq!(identity.principal().id().as_str(), "a");
        }

        let from_raw = StaticResolverBuilder::new(
            AuthorityId::new("aw").unwrap(),
            IdentityAudience::new("app").unwrap(),
            &key,
        )
        .principals(vec![principal.clone()])
        .tokens(vec![token(b'a', "raw", "a")])
        .build_with_rng(&mut FixedRng([5; 32]))
        .unwrap();
        let from_hash = StaticResolverBuilder::new(
            AuthorityId::new("aw").unwrap(),
            IdentityAudience::new("app").unwrap(),
            &key,
        )
        .principals(vec![principal])
        .token_hashes(vec![token_hash(b'a', "different-id", "a")])
        .build_with_rng(&mut FixedRng([6; 32]))
        .unwrap();
        assert!(
            from_raw
                .generation()
                .same_generation(from_hash.generation())
        );
        assert_ne!(from_raw.entries[0].digest, from_hash.entries[0].digest);
    }

    #[test]
    fn duplicate_credentials_are_rejected_across_raw_and_hash_forms() {
        let key = IdentityFingerprintKey::for_test([7; 32]);
        let result = StaticResolverBuilder::new(
            AuthorityId::new("aw").unwrap(),
            IdentityAudience::new("app").unwrap(),
            &key,
        )
        .principals(vec![StaticPrincipal {
            id: PrincipalId::new("a").unwrap(),
            kind: PrincipalKind::User,
        }])
        .tokens(vec![token(b'a', "raw", "a")])
        .token_hashes(vec![token_hash(b'a', "hash", "a")])
        .build_with_rng(&mut FixedRng([4; 32]))
        .err();
        assert_eq!(result, Some(IdentityError::DuplicateRecord));
    }

    #[test]
    fn combined_token_limit_is_checked_before_normalization() {
        let hashes = vec![token_hash(b'a', "hash", "a"); MAX_TOKENS];
        let result = normalize_tokens(vec![token(b'b', "raw", "a")], hashes).err();
        assert_eq!(result, Some(IdentityError::LimitExceeded));
    }

    #[test]
    fn lookup_domain_is_frozen_and_separate_from_semantic_domain() {
        let lookup_key = LookupKey::for_test_with_drop_audit([7; 32], KeyDropAudit::new());
        let bearer = [b'a'; 32];
        let lookup = lookup_digest(&lookup_key, &bearer).unwrap();
        assert_eq!(
            lookup.as_ref(),
            &[
                0xed, 0x32, 0x37, 0x49, 0x47, 0x6f, 0xa6, 0xa3, 0x14, 0x5e, 0x6f, 0x1e, 0xcf, 0x83,
                0x21, 0xd7, 0xf8, 0xc6, 0x9b, 0x56, 0xbc, 0x0c, 0x68, 0xe5, 0xea, 0xb4, 0xbf, 0x46,
                0x1b, 0x81, 0xf9, 0x83,
            ]
        );

        let mut semantic = new_hmac(lookup_key.bytes()).unwrap();
        semantic.update(SEMANTIC_DOMAIN);
        semantic.update(&[DOMAIN_VERSION]);
        semantic.update(&bearer);
        let semantic: [u8; 32] = semantic.finalize().into_bytes().into();
        assert_ne!(lookup.as_ref(), &semantic);
        assert!(!digests_equal(&lookup, &semantic));
    }

    #[test]
    fn digest_comparison_accepts_only_the_exact_tag_and_scans_every_candidate() {
        let lookup_key = LookupKey::for_test_with_drop_audit([9; 32], KeyDropAudit::new());
        let bearer = [b'a'; 32];
        let exact = lookup_digest(&lookup_key, &bearer).unwrap();
        assert!(digests_equal(&exact, &exact));
        let mut changed = *exact;
        changed[31] ^= 1;
        assert!(!digests_equal(&exact, &changed));

        let fingerprint_key = IdentityFingerprintKey::for_test([7; 32]);
        let resolver = builder(&fingerprint_key)
            .build_with_rng(&mut FixedRng([9; 32]))
            .unwrap();
        let mut calls = 0;
        let matched = matching_principal(&resolver.entries, |_| {
            calls += 1;
            calls == 1
        });
        assert!(matched.is_some());
        assert_eq!(calls, resolver.entries.len());

        calls = 0;
        let matched = matching_principal(&resolver.entries, |_| {
            calls += 1;
            false
        });
        assert!(matched.is_none());
        assert_eq!(calls, resolver.entries.len());
    }

    #[test]
    fn failed_and_equivalent_candidates_clear_independent_lookup_keys() {
        let fingerprint_key = IdentityFingerprintKey::for_test([7; 32]);
        let first_audit = KeyDropAudit::new();
        let second_audit = KeyDropAudit::new();

        let mut first_builder = builder(&fingerprint_key);
        let (first_memberships, first_generation) = first_builder.prepare_candidate().unwrap();
        let first = first_builder
            .finish_candidate(
                first_memberships,
                first_generation,
                LookupKey::for_test_with_drop_audit([1; 32], first_audit.clone()),
            )
            .unwrap();
        let mut second_builder = builder(&fingerprint_key);
        let (second_memberships, second_generation) = second_builder.prepare_candidate().unwrap();
        let second = second_builder
            .finish_candidate(
                second_memberships,
                second_generation,
                LookupKey::for_test_with_drop_audit([2; 32], second_audit.clone()),
            )
            .unwrap();
        assert!(first.generation().same_generation(second.generation()));
        assert_ne!(first.entries[0].digest, second.entries[0].digest);
        drop(first);
        drop(second);
        assert!(first_audit.was_cleared());
        assert!(second_audit.was_cleared());

        let failed_audit = KeyDropAudit::new();
        let mut failed_builder = StaticResolverBuilder::new(
            AuthorityId::new("aw").unwrap(),
            IdentityAudience::new("runtime.identity").unwrap(),
            &fingerprint_key,
        )
        .principals(vec![StaticPrincipal {
            id: PrincipalId::new("a").unwrap(),
            kind: PrincipalKind::User,
        }])
        .tokens(vec![token(b'a', "one", "a"), token(b'a', "two", "a")]);
        let (memberships, generation) = failed_builder.prepare_candidate().unwrap();
        assert_eq!(
            failed_builder
                .finish_candidate(
                    memberships,
                    generation,
                    LookupKey::for_test_with_drop_audit([3; 32], failed_audit.clone()),
                )
                .err(),
            Some(IdentityError::DuplicateRecord)
        );
        assert!(failed_audit.was_cleared());
    }

    #[test]
    fn key_and_lookup_scratch_owners_zeroize_before_storage_release() {
        let fingerprint_audit = KeyDropAudit::new();
        {
            let _key = IdentityFingerprintKey::for_test_with_drop_audit(
                [0xa5; 32],
                fingerprint_audit.clone(),
            );
        }
        assert!(fingerprint_audit.was_cleared());

        let lookup_audit = KeyDropAudit::new();
        let lookup_key = LookupKey::for_test_with_drop_audit([0x5a; 32], lookup_audit.clone());
        let mut digest = lookup_digest(&lookup_key, &[b'a'; 32]).unwrap();
        assert!(digest.iter().any(|byte| *byte != 0));
        digest.zeroize();
        assert!(digest.iter().all(|byte| *byte == 0));
        drop(lookup_key);
        assert!(lookup_audit.was_cleared());
    }

    #[test]
    fn every_semantic_dimension_changes_generation() {
        fn one_generation(
            key: &IdentityFingerprintKey,
            authority: &str,
            audience: &str,
            kind: PrincipalKind,
            group: &str,
            token_value: u8,
        ) -> ResolverGeneration {
            StaticResolverBuilder::new(
                AuthorityId::new(authority).unwrap(),
                IdentityAudience::new(audience).unwrap(),
                key,
            )
            .principals(vec![StaticPrincipal {
                id: PrincipalId::new("a").unwrap(),
                kind,
            }])
            .groups(vec![StaticGroup {
                id: GroupId::new(group).unwrap(),
                members: vec![PrincipalId::new("a").unwrap()].into_boxed_slice(),
            }])
            .tokens(vec![token(token_value, "record", "a")])
            .build_with_rng(&mut FixedRng([1; 32]))
            .unwrap()
            .generation
        }

        let key = IdentityFingerprintKey::for_test([7; 32]);
        let baseline = one_generation(
            &key,
            "aw",
            "runtime.identity",
            PrincipalKind::User,
            "git",
            b'a',
        );
        for changed in [
            one_generation(
                &key,
                "other",
                "runtime.identity",
                PrincipalKind::User,
                "git",
                b'a',
            ),
            one_generation(&key, "aw", "other", PrincipalKind::User, "git", b'a'),
            one_generation(
                &key,
                "aw",
                "runtime.identity",
                PrincipalKind::System,
                "git",
                b'a',
            ),
            one_generation(
                &key,
                "aw",
                "runtime.identity",
                PrincipalKind::User,
                "engineering",
                b'a',
            ),
            one_generation(
                &key,
                "aw",
                "runtime.identity",
                PrincipalKind::User,
                "git",
                b'b',
            ),
        ] {
            assert!(!baseline.same_generation(&changed));
        }
    }

    #[test]
    fn duplicate_token_and_unknown_members_are_rejected() {
        let key = IdentityFingerprintKey::for_test([7; 32]);
        let duplicate = StaticResolverBuilder::new(
            AuthorityId::new("aw").unwrap(),
            IdentityAudience::new("runtime.identity").unwrap(),
            &key,
        )
        .principals(vec![StaticPrincipal {
            id: PrincipalId::new("a").unwrap(),
            kind: PrincipalKind::User,
        }])
        .tokens(vec![token(b'a', "one", "a"), token(b'a', "two", "a")])
        .build_with_rng(&mut FixedRng([3; 32]))
        .err();
        assert_eq!(duplicate, Some(IdentityError::DuplicateRecord));

        let duplicate_id = StaticResolverBuilder::new(
            AuthorityId::new("aw").unwrap(),
            IdentityAudience::new("runtime.identity").unwrap(),
            &key,
        )
        .principals(vec![StaticPrincipal {
            id: PrincipalId::new("a").unwrap(),
            kind: PrincipalKind::User,
        }])
        .tokens(vec![token(b'a', "same", "a"), token(b'b', "same", "a")])
        .build_with_rng(&mut FixedRng([3; 32]))
        .err();
        assert_eq!(duplicate_id, Some(IdentityError::DuplicateRecord));

        let cross_principal = StaticResolverBuilder::new(
            AuthorityId::new("aw").unwrap(),
            IdentityAudience::new("runtime.identity").unwrap(),
            &key,
        )
        .principals(vec![
            StaticPrincipal {
                id: PrincipalId::new("a").unwrap(),
                kind: PrincipalKind::User,
            },
            StaticPrincipal {
                id: PrincipalId::new("b").unwrap(),
                kind: PrincipalKind::User,
            },
        ])
        .tokens(vec![token(b'a', "one", "a"), token(b'a', "two", "b")])
        .build_with_rng(&mut FixedRng([3; 32]))
        .err();
        assert_eq!(cross_principal, Some(IdentityError::DuplicateRecord));

        let unknown = StaticResolverBuilder::new(
            AuthorityId::new("aw").unwrap(),
            IdentityAudience::new("runtime.identity").unwrap(),
            &key,
        )
        .groups(vec![StaticGroup {
            id: GroupId::new("g").unwrap(),
            members: vec![PrincipalId::new("missing").unwrap()].into_boxed_slice(),
        }])
        .build_with_rng(&mut FixedRng([3; 32]))
        .err();
        assert_eq!(unknown, Some(IdentityError::UnknownPrincipal));
    }

    #[test]
    fn multiple_tokens_for_one_principal_resolve_independently() {
        let key = IdentityFingerprintKey::for_test([7; 32]);
        let resolver = StaticResolverBuilder::new(
            AuthorityId::new("aw").unwrap(),
            IdentityAudience::new("app").unwrap(),
            &key,
        )
        .principals(vec![StaticPrincipal {
            id: PrincipalId::new("a").unwrap(),
            kind: PrincipalKind::ServiceAccount,
        }])
        .tokens(vec![token(b'a', "one", "a"), token(b'b', "two", "a")])
        .build_with_rng(&mut FixedRng([4; 32]))
        .unwrap();
        for value in *b"ab" {
            let identity = block_ready(resolver.resolve(
                SensitiveBearer::new(&[value; 32]).unwrap(),
                resolver.audience(),
                Instant::now() + Duration::from_secs(1),
                &NeverCancelled,
            ))
            .unwrap();
            assert_eq!(identity.principal().id().as_str(), "a");
        }
    }

    #[test]
    fn resolver_checks_deadline_and_sticky_cancellation() {
        let key = IdentityFingerprintKey::for_test([7; 32]);
        let resolver = builder(&key)
            .build_with_rng(&mut FixedRng([9; 32]))
            .unwrap();
        assert_eq!(
            block_ready(resolver.resolve(
                SensitiveBearer::new(&[b'a'; 32]).unwrap(),
                resolver.audience(),
                Instant::now(),
                &NeverCancelled,
            ))
            .unwrap_err(),
            ResolveError::DeadlineExceeded
        );
        assert_eq!(
            block_ready(resolver.resolve(
                SensitiveBearer::new(&[b'a'; 32]).unwrap(),
                resolver.audience(),
                Instant::now() + Duration::from_secs(1),
                &AlwaysCancelled,
            ))
            .unwrap_err(),
            ResolveError::Cancelled
        );
    }

    #[test]
    fn expiring_resolvers_report_the_shared_expired_category() {
        struct ExpiringResolver;

        impl IdentityResolver for ExpiringResolver {
            fn resolve<'a>(
                &'a self,
                _bearer: SensitiveBearer,
                _audience: &'a IdentityAudience,
                _deadline: Instant,
                _cancellation: &'a dyn AccessCancellation,
            ) -> BoxAccessFuture<'a, Result<AuthenticatedIdentity, ResolveError>> {
                Box::pin(std::future::ready(Err(ResolveError::Expired)))
            }
        }

        assert_eq!(
            block_ready(ExpiringResolver.resolve(
                SensitiveBearer::new(&[b'a'; 32]).unwrap(),
                &IdentityAudience::new("runtime.identity").unwrap(),
                Instant::now() + Duration::from_secs(1),
                &NeverCancelled,
            ))
            .unwrap_err(),
            ResolveError::Expired
        );
    }

    #[test]
    fn random_source_failure_is_sanitized_and_projection_is_complete() {
        assert_eq!(
            IdentityFingerprintKey::generate_with(&mut FailingRng).err(),
            Some(IdentityError::RandomSourceUnavailable)
        );
        let key = IdentityFingerprintKey::for_test([7; 32]);
        assert_eq!(
            builder(&key).build_with_rng(&mut FailingRng).err(),
            Some(IdentityError::RandomSourceUnavailable)
        );

        let resolver = builder(&key)
            .build_with_rng(&mut FixedRng([9; 32]))
            .unwrap();
        let projection = resolver.resource_projection();
        assert_eq!(projection.principals, 2);
        assert_eq!(projection.groups, 1);
        assert_eq!(projection.tokens, 2);
        assert_eq!(projection.memberships, 1);
        assert!(projection.retained_bytes > 64);
        assert_eq!(projection.sensitive_scratch_bytes, 4096);
        assert!(projection.max_provider_projection_bytes > 100);
    }

    #[test]
    fn catalog_projection_is_exact_and_combines_with_declared_dynamic_ceilings() {
        let key = IdentityFingerprintKey::for_test([7; 32]);
        let resolver = builder(&key)
            .build_with_rng(&mut FixedRng([9; 32]))
            .unwrap();
        let catalog = resolver.resource_projection();
        // Service account `a` in group `git` is the catalog's largest identity.
        let largest = concat!(
            r#"{"identity":{"state":"authenticated","principal":{"authority":"aw","#,
            r#""id":"a","kind":"service_account"},"groups":[{"authority":"aw","id":"git"}]}}"#,
        );
        assert_eq!(
            catalog.max_provider_projection_bytes,
            u64::try_from(largest.len()).unwrap()
        );

        // A dynamic resolver beside the catalog raises only the provider
        // projection bound, and only when its declared ceiling is larger.
        let authority = AuthorityId::new("aw").unwrap();
        let larger = crate::DynamicIdentityLimits::new(authority.clone(), 64, 8, 32).unwrap();
        let combined = catalog.with_dynamic_identities(&larger);
        assert!(larger.max_provider_projection_bytes() > catalog.max_provider_projection_bytes);
        assert_eq!(
            combined,
            ResourceProjection {
                max_provider_projection_bytes: larger.max_provider_projection_bytes(),
                ..catalog
            }
        );
        let smaller = crate::DynamicIdentityLimits::new(authority, 1, 0, 0).unwrap();
        assert!(smaller.max_provider_projection_bytes() < catalog.max_provider_projection_bytes);
        assert_eq!(catalog.with_dynamic_identities(&smaller), catalog);
    }

    #[test]
    fn metadata_projection_exactly_matches_built_resolver() {
        let authority = AuthorityId::new("aw").unwrap();
        let audience = IdentityAudience::new("runtime.identity").unwrap();
        let principals = vec![
            StaticPrincipal {
                id: PrincipalId::new("b").unwrap(),
                kind: PrincipalKind::User,
            },
            StaticPrincipal {
                id: PrincipalId::new("a").unwrap(),
                kind: PrincipalKind::ServiceAccount,
            },
        ];
        let groups = vec![StaticGroup {
            id: GroupId::new("git").unwrap(),
            members: vec![PrincipalId::new("a").unwrap()].into_boxed_slice(),
        }];
        let token_principals = vec![
            PrincipalId::new("b").unwrap(),
            PrincipalId::new("a").unwrap(),
        ];
        let projected = project_static_resolver_resources(
            &authority,
            &audience,
            &principals,
            &groups,
            &token_principals,
        )
        .unwrap();

        let key = IdentityFingerprintKey::for_test([7; 32]);
        let resolver = StaticResolverBuilder::new(authority, audience, &key)
            .principals(principals)
            .groups(groups)
            .tokens(vec![
                token(b'z', "record-z", "b"),
                token(b'a', "record-a", "a"),
            ])
            .build_with_rng(&mut FixedRng([9; 32]))
            .unwrap();

        assert_eq!(projected, resolver.resource_projection());
    }

    struct FixedRng([u8; 32]);

    impl rand::TryRng for FixedRng {
        type Error = std::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(0)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(0)
        }
        fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
            destination.copy_from_slice(&self.0[..destination.len()]);
            Ok(())
        }
    }

    impl TryCryptoRng for FixedRng {}

    struct FailingRng;

    impl rand::TryRng for FailingRng {
        type Error = std::io::Error;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(Self::failure())
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(Self::failure())
        }
        fn try_fill_bytes(&mut self, _destination: &mut [u8]) -> Result<(), Self::Error> {
            Err(Self::failure())
        }
    }

    impl TryCryptoRng for FailingRng {}

    impl FailingRng {
        fn failure() -> std::io::Error {
            std::io::Error::other("deterministic test failure")
        }
    }
}
