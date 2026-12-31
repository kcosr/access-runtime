//! Checked retained and candidate resource projection.

use crate::TlsTrustLoadError;

/// Maximum bytes in one DER certificate.
pub const MAX_DER_CERTIFICATE_BYTES: usize = 64 * 1024;
/// Maximum custom trust anchors in one component.
pub const MAX_CUSTOM_ROOTS: usize = 128;
/// Maximum aggregate custom DER bytes.
pub const MAX_CUSTOM_DER_BYTES: usize = 1024 * 1024;
/// Maximum bytes in one certificate-only custom PEM source.
pub const MAX_CUSTOM_PEM_BYTES: usize = 2 * MAX_CUSTOM_DER_BYTES + 128 * MAX_CUSTOM_ROOTS;
/// Maximum system trust anchors in one component.
pub const MAX_SYSTEM_ROOTS: usize = 4_096;
/// Maximum aggregate system DER bytes.
pub const MAX_SYSTEM_DER_BYTES: usize = 16 * 1024 * 1024;
/// Maximum anchors in one logical system-plus-custom union.
pub const MAX_EFFECTIVE_ROOTS: usize = MAX_SYSTEM_ROOTS + MAX_CUSTOM_ROOTS;
/// Maximum DER bytes in one logical system-plus-custom union.
pub const MAX_EFFECTIVE_DER_BYTES: usize = MAX_SYSTEM_DER_BYTES + MAX_CUSTOM_DER_BYTES;
/// Maximum distinct authored custom locators in one candidate.
pub const MAX_DISTINCT_AUTHORED_SOURCES: usize = 512;
/// Maximum bytes in one platform-normalized authored or canonical locator.
pub const MAX_TLS_TRUST_SOURCE_LOCATOR_BYTES: usize = 4_096;
/// Workspace custody and registry reserve per distinct authored source.
///
/// This conservatively covers four maximum-sized retained path/locator values
/// on Windows, stable platform identity/handle state, map nodes, vector
/// entries, Arc controls, and allocator overhead. It is released when
/// finalization drops acquisition state.
pub const TRUST_SOURCE_WORKSPACE_CONTROL_BYTES: u64 = 32 * 1024;
/// Conservative retained bytes for one custom component.
pub const CUSTOM_COMPONENT_RETAINED_CEILING: u64 = 3 * 1024 * 1024;
/// Conservative retained bytes for the system component.
pub const SYSTEM_COMPONENT_RETAINED_CEILING: u64 = 40 * 1024 * 1024;
/// Control reserve for one prepared verifier component.
pub const VERIFIER_COMPONENT_CONTROL_BYTES: u64 = 4 * 1024;
/// Control reserve for one unique effective plan.
pub const EFFECTIVE_PLAN_CONTROL_BYTES: u64 = 4 * 1024;
/// Control reserve for one trust generation.
pub const GENERATION_CONTROL_BYTES: u64 = 64 * 1024;
/// Reusable candidate sort, hash, and index scratch.
pub const WORKSPACE_SCRATCH_BYTES: u64 = 64 * 1024;
/// Descriptors beyond one retained handle per authored custom source.
pub const TRUST_CANDIDATE_DESCRIPTOR_ENVELOPE: u64 = 8;

/// Product-supplied limits for one unpublished trust candidate workspace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsTrustLoadLimits {
    max_working_bytes: u64,
    max_descriptors: u64,
}

impl TlsTrustLoadLimits {
    /// Creates positive candidate working-byte and descriptor limits.
    ///
    /// # Errors
    ///
    /// Returns [`TlsTrustLoadError::ResourceLimit`] when either limit is zero.
    pub const fn new(
        max_working_bytes: u64,
        max_descriptors: u64,
    ) -> Result<Self, TlsTrustLoadError> {
        if max_working_bytes == 0 || max_descriptors == 0 {
            return Err(TlsTrustLoadError::ResourceLimit);
        }
        Ok(Self {
            max_working_bytes,
            max_descriptors,
        })
    }

    /// Returns the maximum sequential candidate construction projection.
    #[must_use]
    pub const fn max_working_bytes(self) -> u64 {
        self.max_working_bytes
    }

    /// Returns the maximum candidate descriptor projection.
    #[must_use]
    pub const fn max_descriptors(self) -> u64 {
        self.max_descriptors
    }
}

/// Exact retained projection for one prepared trust plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsTrustResourceProjection {
    anchor_count: usize,
    der_bytes: u64,
    retained_bytes: u64,
    system_required: bool,
    custom_required: bool,
}

impl TlsTrustResourceProjection {
    pub(crate) fn new(
        anchor_count: usize,
        der_bytes: u64,
        retained_bytes: u64,
        system_required: bool,
        custom_required: bool,
    ) -> Self {
        Self {
            anchor_count,
            der_bytes,
            retained_bytes,
            system_required,
            custom_required,
        }
    }

    /// Returns the unique logical anchor count.
    #[must_use]
    pub const fn anchor_count(self) -> usize {
        self.anchor_count
    }

    /// Returns aggregate logical DER bytes.
    #[must_use]
    pub const fn der_bytes(self) -> u64 {
        self.der_bytes
    }

    /// Returns conservatively projected retained bytes.
    #[must_use]
    pub const fn retained_bytes(self) -> u64 {
        self.retained_bytes
    }

    /// Reports whether native system acquisition was required.
    #[must_use]
    pub const fn system_required(self) -> bool {
        self.system_required
    }

    /// Reports whether custom acquisition was required.
    #[must_use]
    pub const fn custom_required(self) -> bool {
        self.custom_required
    }
}

/// Exact candidate-scoped projection after stable source revalidation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsTrustCandidateProjection {
    retained_bytes: u64,
    working_bytes: u64,
    descriptor_count: u64,
    distinct_authored_sources: usize,
    unique_canonical_sources: usize,
    effective_plan_count: usize,
}

impl TlsTrustCandidateProjection {
    pub(crate) fn new(
        retained_bytes: u64,
        working_bytes: u64,
        descriptor_count: u64,
        distinct_authored_sources: usize,
        unique_canonical_sources: usize,
        effective_plan_count: usize,
    ) -> Self {
        Self {
            retained_bytes,
            working_bytes,
            descriptor_count,
            distinct_authored_sources,
            unique_canonical_sources,
            effective_plan_count,
        }
    }

    /// Returns candidate retained bytes before product generation overlap.
    #[must_use]
    pub const fn retained_bytes(self) -> u64 {
        self.retained_bytes
    }

    /// Returns the maximum sequential candidate construction projection.
    #[must_use]
    pub const fn working_bytes(self) -> u64 {
        self.working_bytes
    }

    /// Returns retained-source handles plus the fixed traversal envelope.
    #[must_use]
    pub const fn descriptor_count(self) -> u64 {
        self.descriptor_count
    }

    /// Returns the pre-I/O distinct authored custom source count.
    #[must_use]
    pub const fn distinct_authored_sources(self) -> usize {
        self.distinct_authored_sources
    }

    /// Returns the post-acquisition canonical component count.
    #[must_use]
    pub const fn unique_canonical_sources(self) -> usize {
        self.unique_canonical_sources
    }

    /// Returns the pre-I/O unique effective plan count.
    #[must_use]
    pub const fn effective_plan_count(self) -> usize {
        self.effective_plan_count
    }
}

pub(crate) fn projected_component_bytes(
    der_bytes: usize,
    certificate_count: usize,
) -> Result<u64, TlsTrustLoadError> {
    let der = u64::try_from(der_bytes).map_err(|_| TlsTrustLoadError::ResourceLimit)?;
    let count = u64::try_from(certificate_count).map_err(|_| TlsTrustLoadError::ResourceLimit)?;
    der.checked_mul(2)
        .and_then(|value| value.checked_add(count.checked_mul(512)?))
        .and_then(|value| {
            value.checked_add(u64::try_from(std::mem::size_of::<rustls::RootCertStore>()).ok()?)
        })
        .and_then(|value| value.checked_add(VERIFIER_COMPONENT_CONTROL_BYTES))
        .ok_or(TlsTrustLoadError::ResourceLimit)
}

pub(crate) fn checked_add(left: u64, right: u64) -> Result<u64, TlsTrustLoadError> {
    left.checked_add(right)
        .ok_or(TlsTrustLoadError::ResourceLimit)
}

pub(crate) fn checked_mul(left: u64, right: u64) -> Result<u64, TlsTrustLoadError> {
    left.checked_mul(right)
        .ok_or(TlsTrustLoadError::ResourceLimit)
}
