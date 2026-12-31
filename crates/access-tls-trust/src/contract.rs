//! Public transport-neutral trust contracts.

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU64;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::projection::TlsTrustResourceProjection;
use crate::verifier::PreparedVerifier;

/// TLS client trust selection for one logical product scope.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsClientTrustMode {
    /// Trust only the process-visible native system store.
    System,
    /// Trust only one explicit custom certificate bundle.
    Custom,
    /// Trust the authorization-equivalent union of system and custom roots.
    SystemPlusCustom,
    /// Encrypt without authenticating the server certificate or name.
    Insecure,
}

impl TlsClientTrustMode {
    pub(crate) const fn binding_tag(self) -> u8 {
        match self {
            Self::System => 1,
            Self::Custom => 2,
            Self::SystemPlusCustom => 3,
            Self::Insecure => 4,
        }
    }
}

/// Strictly increasing, process-scoped trust generation identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TlsTrustGeneration(NonZeroU64);

impl TlsTrustGeneration {
    /// Creates a nonzero generation identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TlsTrustLoadError::InvalidPlan`] for zero.
    pub const fn new(value: u64) -> Result<Self, TlsTrustLoadError> {
        match NonZeroU64::new(value) {
            Some(value) => Ok(Self(value)),
            None => Err(TlsTrustLoadError::InvalidPlan),
        }
    }

    /// Returns the nonzero numeric generation value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// Opaque identity of one strictly validated authored source locator.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TlsTrustAuthoredSourceId(pub(crate) [u8; 32]);

impl fmt::Debug for TlsTrustAuthoredSourceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TlsTrustAuthoredSourceId([redacted])")
    }
}

/// Opaque identity of one canonical source resolved from an opened handle.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TlsTrustCanonicalSourceId(pub(crate) [u8; 32]);

impl fmt::Debug for TlsTrustCanonicalSourceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TlsTrustCanonicalSourceId([redacted])")
    }
}

/// Candidate-local binding of exact trust semantics and canonical material.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TlsTrustBinding(pub(crate) [u8; 32]);

impl TlsTrustBinding {
    /// Returns the opaque fixed-size binding bytes for domain-separated
    /// adapter bindings.
    ///
    /// These bytes identify prepared semantics and material but do not expose
    /// certificate content or verifier state.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for TlsTrustBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TlsTrustBinding([redacted])")
    }
}

/// Generation-independent binding of exact trust semantics and effective
/// canonical certificate material.
///
/// This opaque value deliberately excludes authored source locators and trust
/// generation identity, so products may use equality to decide whether TLS
/// client pools remain compatible across a configuration publication.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TlsTrustCompatibilityBinding(pub(crate) [u8; 32]);

impl TlsTrustCompatibilityBinding {
    /// Returns opaque fixed-size binding bytes for domain-separated adapter
    /// compatibility bindings.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for TlsTrustCompatibilityBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TlsTrustCompatibilityBinding([redacted])")
    }
}

/// Checked trust selection for one route or HTTP trust scope.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TlsClientTrustPlan {
    mode: TlsClientTrustMode,
    custom_source: Option<TlsTrustAuthoredSourceId>,
}

impl TlsClientTrustPlan {
    /// Creates a plan with the exact mode/source matrix.
    ///
    /// # Errors
    ///
    /// Returns [`TlsTrustLoadError::InvalidPlan`] when custom material is
    /// missing for a custom mode or supplied for a mode that forbids it.
    pub const fn new(
        mode: TlsClientTrustMode,
        custom_source: Option<TlsTrustAuthoredSourceId>,
    ) -> Result<Self, TlsTrustLoadError> {
        let valid = match mode {
            TlsClientTrustMode::System | TlsClientTrustMode::Insecure => custom_source.is_none(),
            TlsClientTrustMode::Custom | TlsClientTrustMode::SystemPlusCustom => {
                custom_source.is_some()
            }
        };
        if !valid {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        Ok(Self {
            mode,
            custom_source,
        })
    }

    /// Returns the selected trust mode.
    #[must_use]
    pub const fn mode(self) -> TlsClientTrustMode {
        self.mode
    }

    /// Returns the required authored custom source identity, when any.
    #[must_use]
    pub const fn custom_source(self) -> Option<TlsTrustAuthoredSourceId> {
        self.custom_source
    }
}

/// Fully validated and atomically preparable trust state for one candidate.
pub struct PreparedTlsTrustCandidate {
    generation: TlsTrustGeneration,
    prepared: BTreeMap<TlsClientTrustPlan, Arc<PreparedTlsClientTrust>>,
    projection: crate::TlsTrustCandidateProjection,
}

impl PreparedTlsTrustCandidate {
    pub(crate) fn new(
        generation: TlsTrustGeneration,
        prepared: BTreeMap<TlsClientTrustPlan, Arc<PreparedTlsClientTrust>>,
        projection: crate::TlsTrustCandidateProjection,
    ) -> Self {
        Self {
            generation,
            prepared,
            projection,
        }
    }

    /// Returns the finalized candidate generation.
    #[must_use]
    pub const fn generation(&self) -> TlsTrustGeneration {
        self.generation
    }

    /// Returns one prepared value only when its exact plan was registered.
    #[must_use]
    pub fn prepared(&self, plan: &TlsClientTrustPlan) -> Option<Arc<PreparedTlsClientTrust>> {
        self.prepared.get(plan).map(Arc::clone)
    }

    /// Returns the number of unique registered effective plans.
    #[must_use]
    pub fn plan_count(&self) -> usize {
        self.prepared.len()
    }

    /// Returns the exact finalized candidate resource projection.
    #[must_use]
    pub const fn resource_projection(&self) -> crate::TlsTrustCandidateProjection {
        self.projection
    }
}

impl fmt::Debug for PreparedTlsTrustCandidate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedTlsTrustCandidate")
            .field("generation", &self.generation)
            .field("plan_count", &self.prepared.len())
            .field("projection", &self.projection)
            .finish_non_exhaustive()
    }
}

/// Immutable prepared TLS client trust.
pub struct PreparedTlsClientTrust {
    pub(crate) generation: TlsTrustGeneration,
    pub(crate) mode: TlsClientTrustMode,
    pub(crate) verifier: PreparedVerifier,
    pub(crate) binding: TlsTrustBinding,
    pub(crate) compatibility_binding: TlsTrustCompatibilityBinding,
    pub(crate) resource_projection: TlsTrustResourceProjection,
    pub(crate) system_projection: Option<TlsTrustComponentProjection>,
    pub(crate) custom_projection: Option<TlsTrustComponentProjection>,
}

#[derive(Clone, Copy)]
pub(crate) struct TlsTrustComponentProjection {
    pub(crate) anchor_count: usize,
    pub(crate) der_bytes: u64,
    pub(crate) retained_bytes: u64,
}

impl PreparedTlsClientTrust {
    /// Returns the immutable trust generation.
    #[must_use]
    pub const fn generation(&self) -> TlsTrustGeneration {
        self.generation
    }

    /// Returns the selected trust mode.
    #[must_use]
    pub const fn mode(&self) -> TlsClientTrustMode {
        self.mode
    }

    /// Returns the candidate-local semantic/material binding.
    #[must_use]
    pub const fn binding(&self) -> TlsTrustBinding {
        self.binding
    }

    /// Returns the generation-independent semantic/material compatibility
    /// binding.
    #[must_use]
    pub const fn compatibility_binding(&self) -> TlsTrustCompatibilityBinding {
        self.compatibility_binding
    }

    /// Returns exact retained component and logical-material projection.
    #[must_use]
    pub const fn resource_projection(&self) -> TlsTrustResourceProjection {
        self.resource_projection
    }
}

impl fmt::Debug for PreparedTlsClientTrust {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedTlsClientTrust")
            .field("generation", &self.generation)
            .field("mode", &self.mode)
            .field("anchor_count", &self.resource_projection.anchor_count())
            .field("der_bytes", &self.resource_projection.der_bytes())
            .field("retained_bytes", &self.resource_projection.retained_bytes())
            .finish_non_exhaustive()
    }
}

/// Fixed, path-free TLS trust preparation failure.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum TlsTrustLoadError {
    /// The native trust store returned no certificates.
    #[error("system TLS trust store is empty")]
    SystemStoreEmpty,
    /// The native trust store was unavailable or only partially loaded.
    #[error("system TLS trust store is unavailable")]
    SystemStoreUnavailable,
    /// A custom source failed custody or stable-object validation.
    #[error("custom TLS trust source is not trusted")]
    UntrustedSource,
    /// Certificate material was malformed, empty, duplicated, or unusable.
    #[error("TLS trust material is invalid")]
    InvalidMaterial,
    /// A source, component, plan, or projection exceeded a frozen bound.
    #[error("TLS trust resource limit exceeded")]
    ResourceLimit,
    /// A mode/source/generation/identity relationship was inconsistent.
    #[error("TLS trust plan is invalid")]
    InvalidPlan,
    /// Candidate acquisition or revalidation was cancelled.
    #[error("TLS trust operation was cancelled")]
    Cancelled,
    /// A private implementation invariant failed.
    #[error("TLS trust preparation failed")]
    Internal,
}
