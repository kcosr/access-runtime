//! Snapshot identity, policy provenance, and opaque local references.

use std::fmt;
use std::sync::Arc;

use sha2::{Digest, Sha256};

/// A sanitized checked-value construction failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ContractError {
    /// A required identifier was empty, oversized, or contained a control byte.
    InvalidIdentifier,
    /// A generation or material version was zero.
    InvalidVersion,
    /// A collection exceeded its contract bound or was not canonical.
    InvalidCollection,
    /// Checked arithmetic overflowed or a configured bound was invalid.
    InvalidLimit,
    /// Values from different immutable snapshots were combined.
    ForeignSnapshot,
    /// A decision or plan contained an inconsistent combination.
    InvalidContract,
}

impl fmt::Display for ContractError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidIdentifier => "invalid checked identifier",
            Self::InvalidVersion => "invalid nonzero version",
            Self::InvalidCollection => "invalid bounded collection",
            Self::InvalidLimit => "invalid bounded limit",
            Self::ForeignSnapshot => "reference belongs to another snapshot",
            Self::InvalidContract => "inconsistent access contract",
        })
    }
}

impl std::error::Error for ContractError {}

/// A stable, nonempty UTF-8 identifier used in neutral intent.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StableId(String);

impl StableId {
    /// Maximum encoded identifier length.
    pub const MAX_LEN: usize = 4 * 1024;

    /// Checks and owns an identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidIdentifier`] for empty, oversized, or
    /// control-containing values.
    pub fn new(value: impl Into<String>) -> Result<Self, ContractError> {
        let value = value.into();
        if value.is_empty() || value.len() > Self::MAX_LEN || value.chars().any(char::is_control) {
            return Err(ContractError::InvalidIdentifier);
        }
        Ok(Self(value))
    }

    /// Returns the checked identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns retained identifier string capacity for exact resource projection.
    #[must_use]
    pub fn retained_heap_bytes(&self) -> usize {
        self.0.capacity()
    }
}

impl fmt::Debug for StableId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StableId")
            .field("byte_length", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// A nonzero published policy generation.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PolicyGeneration(u64);

impl PolicyGeneration {
    /// Creates a published generation number.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidVersion`] for zero.
    pub const fn new(value: u64) -> Result<Self, ContractError> {
        if value == 0 {
            Err(ContractError::InvalidVersion)
        } else {
            Ok(Self(value))
        }
    }

    /// Returns the generation number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Unforgeable in-process identity for one immutable snapshot.
#[derive(Clone)]
pub struct SnapshotIdentity(Arc<()>);

impl SnapshotIdentity {
    /// Creates a fresh identity, independent of all published generation numbers.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(()))
    }

    /// Tests whether two values name the exact same in-process snapshot.
    #[must_use]
    pub fn same_snapshot(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Default for SnapshotIdentity {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SnapshotIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SnapshotIdentity { .. }")
    }
}

impl PartialEq for SnapshotIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.same_snapshot(other)
    }
}

impl Eq for SnapshotIdentity {}

macro_rules! snapshot_reference {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Clone)]
        pub struct $name {
            identity: SnapshotIdentity,
            id: StableId,
            version: u64,
        }

        impl $name {
            /// Creates a reference owned by `identity`.
            ///
            /// # Errors
            ///
            /// Returns [`ContractError::InvalidVersion`] for version zero.
            pub fn new(
                identity: SnapshotIdentity,
                id: StableId,
                version: u64,
            ) -> Result<Self, ContractError> {
                if version == 0 {
                    return Err(ContractError::InvalidVersion);
                }
                Ok(Self {
                    identity,
                    id,
                    version,
                })
            }

            /// Returns the stable identifier without exposing a local index.
            #[must_use]
            pub const fn id(&self) -> &StableId {
                &self.id
            }

            /// Returns the bound material or configuration version.
            #[must_use]
            pub const fn version(&self) -> u64 {
                self.version
            }

            /// Tests whether this reference belongs to `identity`.
            #[must_use]
            pub fn belongs_to(&self, identity: &SnapshotIdentity) -> bool {
                self.identity.same_snapshot(identity)
            }

            pub(crate) const fn identity(&self) -> &SnapshotIdentity {
                &self.identity
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter
                    .debug_struct(stringify!($name))
                    .field("id_byte_length", &self.id.as_str().len())
                    .field("version", &self.version)
                    .finish_non_exhaustive()
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.identity == other.identity
                    && self.id == other.id
                    && self.version == other.version
            }
        }

        impl Eq for $name {}
    };
}

snapshot_reference!(
    CredentialRef,
    "An opaque, non-secret credential reference owned by one snapshot."
);
snapshot_reference!(
    RedactionRef,
    "An opaque redaction-policy reference owned by one snapshot."
);
snapshot_reference!(
    CaptureRef,
    "An opaque capture-policy reference owned by one snapshot."
);
/// Canonical digest of immutable custom TLS-root material.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TlsRootsBinding([u8; 32]);

impl TlsRootsBinding {
    /// Computes a binding over canonical root-set bytes.
    #[must_use]
    pub fn compute(canonical_bytes: &[u8]) -> Self {
        Self(Sha256::digest(canonical_bytes).into())
    }

    /// Creates a binding from its canonical digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the canonical digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for TlsRootsBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TlsRootsBinding { .. }")
    }
}

/// An immutable custom TLS-root reference owned by one snapshot.
#[derive(Clone)]
pub struct TlsRootsRef {
    identity: SnapshotIdentity,
    id: StableId,
    version: u64,
    binding: TlsRootsBinding,
}

impl TlsRootsRef {
    /// Creates a reference owned by `identity` and bound to exact root material.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidVersion`] for version zero.
    pub fn new(
        identity: SnapshotIdentity,
        id: StableId,
        version: u64,
        binding: TlsRootsBinding,
    ) -> Result<Self, ContractError> {
        if version == 0 {
            return Err(ContractError::InvalidVersion);
        }
        Ok(Self {
            identity,
            id,
            version,
            binding,
        })
    }

    /// Returns the stable identifier without exposing a local index.
    #[must_use]
    pub const fn id(&self) -> &StableId {
        &self.id
    }

    /// Returns the bound material version.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// Returns the canonical root-material binding.
    #[must_use]
    pub const fn binding(&self) -> TlsRootsBinding {
        self.binding
    }

    /// Tests whether this reference belongs to `identity`.
    #[must_use]
    pub fn belongs_to(&self, identity: &SnapshotIdentity) -> bool {
        self.identity.same_snapshot(identity)
    }

    pub(crate) const fn identity(&self) -> &SnapshotIdentity {
        &self.identity
    }
}

impl fmt::Debug for TlsRootsRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsRootsRef")
            .field("id_byte_length", &self.id.as_str().len())
            .field("version", &self.version)
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

impl PartialEq for TlsRootsRef {
    fn eq(&self, other: &Self) -> bool {
        self.identity == other.identity
            && self.id == other.id
            && self.version == other.version
            && self.binding == other.binding
    }
}

impl Eq for TlsRootsRef {}

/// Canonical digest of immutable managed network-policy material.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ManagedNetworkPolicyBinding([u8; 32]);

impl ManagedNetworkPolicyBinding {
    /// Computes a binding over canonical policy bytes.
    #[must_use]
    pub fn compute(canonical_bytes: &[u8]) -> Self {
        Self(Sha256::digest(canonical_bytes).into())
    }

    /// Creates a binding from its canonical digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the canonical digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for ManagedNetworkPolicyBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ManagedNetworkPolicyBinding { .. }")
    }
}

/// An immutable managed network-policy reference owned by one snapshot.
#[derive(Clone)]
pub struct ManagedNetworkPolicyRef {
    identity: SnapshotIdentity,
    id: StableId,
    version: u64,
    binding: ManagedNetworkPolicyBinding,
}

impl ManagedNetworkPolicyRef {
    /// Creates a reference owned by `identity` and bound to exact policy material.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidVersion`] for version zero.
    pub fn new(
        identity: SnapshotIdentity,
        id: StableId,
        version: u64,
        binding: ManagedNetworkPolicyBinding,
    ) -> Result<Self, ContractError> {
        if version == 0 {
            return Err(ContractError::InvalidVersion);
        }
        Ok(Self {
            identity,
            id,
            version,
            binding,
        })
    }

    /// Returns the stable identifier without exposing a local index.
    #[must_use]
    pub const fn id(&self) -> &StableId {
        &self.id
    }

    /// Returns the bound configuration version.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// Returns the canonical policy-material binding.
    #[must_use]
    pub const fn binding(&self) -> ManagedNetworkPolicyBinding {
        self.binding
    }

    /// Tests whether this reference belongs to `identity`.
    #[must_use]
    pub fn belongs_to(&self, identity: &SnapshotIdentity) -> bool {
        self.identity.same_snapshot(identity)
    }

    pub(crate) const fn identity(&self) -> &SnapshotIdentity {
        &self.identity
    }
}

impl fmt::Debug for ManagedNetworkPolicyRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ManagedNetworkPolicyRef")
            .field("id_byte_length", &self.id.as_str().len())
            .field("version", &self.version)
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

impl PartialEq for ManagedNetworkPolicyRef {
    fn eq(&self, other: &Self) -> bool {
        self.identity == other.identity
            && self.id == other.id
            && self.version == other.version
            && self.binding == other.binding
    }
}

impl Eq for ManagedNetworkPolicyRef {}

impl CredentialRef {
    /// Clones this reference with exact identifier capacity.
    #[must_use]
    pub fn compact_clone(&self) -> Self {
        Self {
            identity: self.identity.clone(),
            id: StableId(String::from(self.id.as_str())),
            version: self.version,
        }
    }
}

/// The effective policy source for a terminal decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EffectivePolicy {
    /// The snapshot default was effective.
    Default,
    /// One ordered rule was effective.
    Rule {
        /// Stable rule identifier.
        id: StableId,
        /// Zero-based ordinal in the compiled snapshot.
        ordinal: u32,
    },
}

/// Stable decision-reason categories used by plans and audit facts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecisionReasonCategory {
    /// A local policy result.
    Policy,
    /// A provider result.
    Provider,
    /// A sanitized provider failure.
    ProviderFailure,
    /// Loop prevention denied forwarding.
    Loop,
    /// Intent or validation was invalid.
    InvalidPlan,
    /// Managed authority or handle expiry failed.
    Expired,
    /// Required durable audit acceptance failed.
    Audit,
    /// A transport boundary denied progress.
    Transport,
}

/// A stable sanitized reason category and product-independent code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecisionReason {
    category: DecisionReasonCategory,
    code: u16,
}

impl DecisionReason {
    /// Creates a reason.
    #[must_use]
    pub const fn new(category: DecisionReasonCategory, code: u16) -> Self {
        Self { category, code }
    }

    /// Returns the reason category.
    #[must_use]
    pub const fn category(self) -> DecisionReasonCategory {
        self.category
    }

    /// Returns the stable code.
    #[must_use]
    pub const fn code(self) -> u16 {
        self.code
    }
}

/// Sanitized provenance bound into a terminal decision or plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecisionProvenance {
    generation: PolicyGeneration,
    effective_policy: EffectivePolicy,
    reason: DecisionReason,
    trace_id: Option<StableId>,
}

impl DecisionProvenance {
    /// Creates complete provenance.
    #[must_use]
    pub const fn new(
        generation: PolicyGeneration,
        effective_policy: EffectivePolicy,
        reason: DecisionReason,
        trace_id: Option<StableId>,
    ) -> Self {
        Self {
            generation,
            effective_policy,
            reason,
            trace_id,
        }
    }

    /// Returns the policy generation.
    #[must_use]
    pub const fn generation(&self) -> PolicyGeneration {
        self.generation
    }

    /// Returns the effective rule or default.
    #[must_use]
    pub const fn effective_policy(&self) -> &EffectivePolicy {
        &self.effective_policy
    }

    /// Returns the terminal reason.
    #[must_use]
    pub const fn reason(&self) -> DecisionReason {
        self.reason
    }

    /// Returns the optional sanitized trace identifier.
    #[must_use]
    pub const fn trace_id(&self) -> Option<&StableId> {
        self.trace_id.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_generation_numbers_do_not_equal_snapshot_identity() {
        let first = SnapshotIdentity::new();
        let clone = first.clone();
        let second = SnapshotIdentity::new();
        assert_eq!(first, clone);
        assert_ne!(first, second);
        assert_eq!(format!("{first:?}"), "SnapshotIdentity { .. }");
    }

    #[test]
    fn references_bind_identity_and_hide_identifier_in_debug() {
        let first = SnapshotIdentity::new();
        let second = SnapshotIdentity::new();
        let credential = CredentialRef::new(
            first.clone(),
            StableId::new("secret-looking-reference").unwrap(),
            7,
        )
        .unwrap();
        assert!(credential.belongs_to(&first));
        assert!(!credential.belongs_to(&second));
        assert!(!format!("{credential:?}").contains("secret-looking"));
    }
}
