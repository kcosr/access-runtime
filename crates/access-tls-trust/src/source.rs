//! Candidate-scoped native and stable custom trust acquisition.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use access_async_contracts::AccessCancellation;
use sha2::{Digest, Sha256};

use crate::anchors::{CanonicalRoots, parse_certificate_pem};
use crate::projection::{
    CUSTOM_COMPONENT_RETAINED_CEILING, EFFECTIVE_PLAN_CONTROL_BYTES, GENERATION_CONTROL_BYTES,
    MAX_CUSTOM_DER_BYTES, MAX_CUSTOM_PEM_BYTES, MAX_DER_CERTIFICATE_BYTES,
    MAX_DISTINCT_AUTHORED_SOURCES, MAX_SYSTEM_DER_BYTES, MAX_SYSTEM_ROOTS,
    MAX_TLS_TRUST_SOURCE_LOCATOR_BYTES, SYSTEM_COMPONENT_RETAINED_CEILING,
    TRUST_CANDIDATE_DESCRIPTOR_ENVELOPE, TRUST_SOURCE_WORKSPACE_CONTROL_BYTES, TlsTrustLoadLimits,
    WORKSPACE_SCRATCH_BYTES, checked_add, checked_mul,
};
use crate::{
    PreparedTlsTrustCandidate, TlsClientTrustMode, TlsClientTrustPlan, TlsTrustAuthoredSourceId,
    TlsTrustCandidateProjection, TlsTrustCanonicalSourceId, TlsTrustGeneration, TlsTrustLoadError,
};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as platform;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;

const MAX_AUTHORED_PATH_BYTES: usize = MAX_TLS_TRUST_SOURCE_LOCATOR_BYTES;
const MAX_AUTHORED_PATH_COMPONENTS: usize = 256;
const AUTHORED_SOURCE_DOMAIN: &[u8] = b"access-tls-trust/authored-source/v1\0";
const CANONICAL_SOURCE_DOMAIN: &[u8] = b"access-tls-trust/canonical-source/v1\0";

/// Validated acquisition-only custom trust file source.
pub struct TlsTrustFileSource {
    path: PathBuf,
    authored_locator: Box<[u8]>,
    authored_id: TlsTrustAuthoredSourceId,
}

impl TlsTrustFileSource {
    /// Validates and retains one strict absolute custom trust path.
    ///
    /// # Errors
    ///
    /// Returns [`TlsTrustLoadError::InvalidPlan`] for a relative, root,
    /// traversal-bearing, repeated-separator, noncanonical, or NUL-bearing
    /// path, and [`TlsTrustLoadError::ResourceLimit`] for path bounds.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, TlsTrustLoadError> {
        let path = path.into();
        let authored_locator = validated_authored_locator(&path)?;
        let authored_id =
            TlsTrustAuthoredSourceId(digest_locator(AUTHORED_SOURCE_DOMAIN, &authored_locator));
        Ok(Self {
            path,
            authored_locator: authored_locator.into_boxed_slice(),
            authored_id,
        })
    }

    /// Returns the opaque identity of this exact authored locator.
    #[must_use]
    pub const fn authored_source_id(&self) -> TlsTrustAuthoredSourceId {
        self.authored_id
    }
}

impl fmt::Debug for TlsTrustFileSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = (&self.path, &self.authored_locator);
        formatter.write_str("TlsTrustFileSource([redacted])")
    }
}

struct LoadedSystemTlsRoots {
    pub(crate) roots: CanonicalRoots,
}

impl fmt::Debug for LoadedSystemTlsRoots {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LoadedSystemTlsRoots")
            .field("anchor_count", &self.roots.count())
            .field("der_bytes", &self.roots.der_bytes())
            .finish_non_exhaustive()
    }
}

struct LoadedCustomTlsRoots {
    pub(crate) roots: Arc<CanonicalRoots>,
    source: platform::StableSource,
    revalidated: std::sync::atomic::AtomicBool,
}

impl LoadedCustomTlsRoots {
    pub(crate) fn is_revalidated(&self) -> bool {
        self.revalidated.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl fmt::Debug for LoadedCustomTlsRoots {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = &self.source;
        formatter
            .debug_struct("LoadedCustomTlsRoots")
            .field("authored_source", &"[redacted]")
            .field("canonical_source", &"[redacted]")
            .field("anchor_count", &self.roots.count())
            .field("der_bytes", &self.roots.der_bytes())
            .finish_non_exhaustive()
    }
}

/// Progress of one bounded final source-revalidation operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsTrustRevalidationProgress {
    /// One source was revalidated; more remain.
    Pending {
        /// Number of sources still awaiting final revalidation.
        remaining: usize,
    },
    /// Every loaded custom source has passed final revalidation.
    Complete,
}

/// Candidate-scoped bounded acquisition and projection workspace.
pub struct TlsTrustLoadWorkspace {
    generation: TlsTrustGeneration,
    plans: BTreeSet<TlsClientTrustPlan>,
    expected_authored_sources: BTreeSet<TlsTrustAuthoredSourceId>,
    system_required: bool,
    pem_buffer: Vec<u8>,
    system: Option<Arc<LoadedSystemTlsRoots>>,
    authored: BTreeMap<TlsTrustAuthoredSourceId, Arc<LoadedCustomTlsRoots>>,
    canonical: BTreeMap<TlsTrustCanonicalSourceId, CanonicalRegistryEntry>,
    revalidation_order: Vec<Arc<LoadedCustomTlsRoots>>,
    revalidation_index: usize,
    revalidation_started: bool,
    retained_bytes: u64,
    working_bytes: u64,
    workspace_base_bytes: u64,
    limits: TlsTrustLoadLimits,
}

impl TlsTrustLoadWorkspace {
    /// Creates a preflightable candidate workspace.
    ///
    /// # Errors
    ///
    /// Returns [`TlsTrustLoadError::InvalidPlan`] for an empty plan set, or
    /// [`TlsTrustLoadError::ResourceLimit`] for excessive derived source counts
    /// or checked projection overflow.
    pub fn new(
        generation: TlsTrustGeneration,
        plans: impl IntoIterator<Item = TlsClientTrustPlan>,
        limits: TlsTrustLoadLimits,
    ) -> Result<Self, TlsTrustLoadError> {
        let mut plans_set = BTreeSet::new();
        let mut expected_authored_sources = BTreeSet::new();
        for plan in plans {
            let new_plan = !plans_set.contains(&plan);
            let new_source = plan
                .custom_source()
                .filter(|source| !expected_authored_sources.contains(source));
            if new_source.is_some()
                && expected_authored_sources.len() >= MAX_DISTINCT_AUTHORED_SOURCES
            {
                return Err(TlsTrustLoadError::ResourceLimit);
            }
            if new_plan || new_source.is_some() {
                let next_plan_count = plans_set
                    .len()
                    .checked_add(usize::from(new_plan))
                    .ok_or(TlsTrustLoadError::ResourceLimit)?;
                let next_source_count = expected_authored_sources
                    .len()
                    .checked_add(usize::from(new_source.is_some()))
                    .ok_or(TlsTrustLoadError::ResourceLimit)?;
                let (_, _, next_working_bytes, next_descriptors) =
                    initial_workspace_projection(next_plan_count, next_source_count)?;
                if next_working_bytes > limits.max_working_bytes()
                    || next_descriptors > limits.max_descriptors()
                {
                    return Err(TlsTrustLoadError::ResourceLimit);
                }
            }
            if let Some(source) = new_source {
                expected_authored_sources.insert(source);
            }
            plans_set.insert(plan);
        }
        let plans = plans_set;
        if plans.is_empty() {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        let distinct_authored_source_count = expected_authored_sources.len();
        let (retained_bytes, workspace_base_bytes, working_bytes, _) =
            initial_workspace_projection(plans.len(), distinct_authored_source_count)?;
        let system_required = plans.iter().any(|plan| {
            matches!(
                plan.mode(),
                TlsClientTrustMode::System | TlsClientTrustMode::SystemPlusCustom
            )
        });
        Ok(Self {
            generation,
            plans,
            expected_authored_sources,
            system_required,
            pem_buffer: Vec::with_capacity(if distinct_authored_source_count == 0 {
                0
            } else {
                MAX_CUSTOM_PEM_BYTES
            }),
            system: None,
            authored: BTreeMap::new(),
            canonical: BTreeMap::new(),
            revalidation_order: Vec::with_capacity(distinct_authored_source_count),
            revalidation_index: 0,
            revalidation_started: false,
            retained_bytes,
            working_bytes,
            workspace_base_bytes,
            limits,
        })
    }

    /// Returns the fixed pre-I/O candidate descriptor projection.
    ///
    /// # Errors
    ///
    /// Returns [`TlsTrustLoadError::ResourceLimit`] on conversion overflow.
    pub fn descriptor_projection(&self) -> Result<u64, TlsTrustLoadError> {
        checked_add(
            u64::try_from(self.expected_authored_sources.len())
                .map_err(|_| TlsTrustLoadError::ResourceLimit)?,
            TRUST_CANDIDATE_DESCRIPTOR_ENVELOPE,
        )
    }

    /// Returns the once-per-workspace byte projection.
    #[must_use]
    pub const fn workspace_base_bytes(&self) -> u64 {
        self.workspace_base_bytes
    }

    /// Returns the largest exact sequential working projection observed so far.
    #[must_use]
    pub const fn working_bytes(&self) -> u64 {
        self.working_bytes
    }

    /// Returns the admitted working-byte peak for loading the native trust
    /// component next, without performing I/O or changing the workspace.
    ///
    /// The value is the maximum of the peak already observed and the next
    /// native-load step. A successful load leaves [`Self::working_bytes`] equal
    /// to this value.
    ///
    /// # Errors
    ///
    /// Returns [`TlsTrustLoadError::InvalidPlan`] when the system component
    /// cannot be loaded in the current workspace state, or
    /// [`TlsTrustLoadError::ResourceLimit`] when the checked projection
    /// overflows or exceeds [`TlsTrustLoadLimits::max_working_bytes`].
    pub fn next_system_working_bytes(&self) -> Result<u64, TlsTrustLoadError> {
        if self.revalidation_started || !self.system_required {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        if self.system.is_some() {
            return Ok(self.working_bytes);
        }
        self.admit_next_working_bytes(
            SYSTEM_COMPONENT_RETAINED_CEILING,
            u64::try_from(MAX_SYSTEM_DER_BYTES).map_err(|_| TlsTrustLoadError::ResourceLimit)?,
        )
    }

    /// Returns the admitted working-byte peak for loading one custom trust
    /// component next, without performing I/O or changing the workspace.
    ///
    /// The value is the maximum of the peak already observed and the next
    /// custom-load step. A successful load leaves [`Self::working_bytes`] equal
    /// to this value.
    ///
    /// # Errors
    ///
    /// Returns [`TlsTrustLoadError::InvalidPlan`] when the source cannot be
    /// loaded in the current workspace state, or
    /// [`TlsTrustLoadError::ResourceLimit`] when the checked projection
    /// overflows or exceeds [`TlsTrustLoadLimits::max_working_bytes`].
    pub fn next_custom_working_bytes(
        &self,
        source: &TlsTrustFileSource,
    ) -> Result<u64, TlsTrustLoadError> {
        if self.revalidation_started
            || !self.expected_authored_sources.contains(&source.authored_id)
        {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        if let Some(loaded) = self.authored.get(&source.authored_id) {
            if source.authored_locator.as_ref() != loaded.source.authored_locator() {
                return Err(TlsTrustLoadError::InvalidPlan);
            }
            return Ok(self.working_bytes);
        }
        if self.authored.len() >= self.expected_authored_sources.len() {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        self.admit_next_working_bytes(
            CUSTOM_COMPONENT_RETAINED_CEILING,
            u64::try_from(MAX_CUSTOM_DER_BYTES).map_err(|_| TlsTrustLoadError::ResourceLimit)?,
        )
    }

    /// Returns the product limits governing this unpublished candidate.
    #[must_use]
    pub const fn limits(&self) -> TlsTrustLoadLimits {
        self.limits
    }

    /// Loads the native store once for this candidate.
    ///
    /// # Errors
    ///
    /// Returns a fixed empty, unavailable, invalid, resource, or cancellation
    /// category.
    pub fn load_system(
        &mut self,
        cancellation: &dyn AccessCancellation,
    ) -> Result<(), TlsTrustLoadError> {
        if self.revalidation_started {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        if !self.system_required {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        if self.system.is_some() {
            return Ok(());
        }
        check_cancelled(cancellation)?;
        self.reserve_next(
            SYSTEM_COMPONENT_RETAINED_CEILING,
            u64::try_from(MAX_SYSTEM_DER_BYTES).map_err(|_| TlsTrustLoadError::ResourceLimit)?,
        )?;
        let loaded = rustls_native_certs::load_native_certs();
        check_cancelled(cancellation)?;
        if !loaded.errors.is_empty() {
            return Err(TlsTrustLoadError::SystemStoreUnavailable);
        }
        if loaded.certs.is_empty() {
            return Err(TlsTrustLoadError::SystemStoreEmpty);
        }
        if loaded.certs.len() > MAX_SYSTEM_ROOTS {
            return Err(TlsTrustLoadError::ResourceLimit);
        }
        let mut der_bytes = 0_usize;
        let mut certificates = Vec::with_capacity(loaded.certs.len());
        for certificate in loaded.certs {
            let certificate = certificate.as_ref();
            if certificate.is_empty() {
                return Err(TlsTrustLoadError::InvalidMaterial);
            }
            if certificate.len() > MAX_DER_CERTIFICATE_BYTES {
                return Err(TlsTrustLoadError::ResourceLimit);
            }
            der_bytes = der_bytes
                .checked_add(certificate.len())
                .ok_or(TlsTrustLoadError::ResourceLimit)?;
            if der_bytes > MAX_SYSTEM_DER_BYTES {
                return Err(TlsTrustLoadError::ResourceLimit);
            }
            certificates.push(certificate.to_vec());
        }
        self.install_system(certificates)
    }

    /// Loads one stable custom source, deduplicating an already loaded authored
    /// identity.
    ///
    /// # Errors
    ///
    /// Returns a fixed plan, custody, material, resource, or cancellation
    /// category.
    pub fn load_custom(
        &mut self,
        source: &TlsTrustFileSource,
        cancellation: &dyn AccessCancellation,
    ) -> Result<(), TlsTrustLoadError> {
        if self.revalidation_started {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        if !self.expected_authored_sources.contains(&source.authored_id) {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        if let Some(loaded) = self.authored.get(&source.authored_id) {
            if source.authored_locator.as_ref() != loaded.source.authored_locator() {
                return Err(TlsTrustLoadError::InvalidPlan);
            }
            return Ok(());
        }
        if self.authored.len() >= self.expected_authored_sources.len() {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        check_cancelled(cancellation)?;
        self.reserve_next(
            CUSTOM_COMPONENT_RETAINED_CEILING,
            u64::try_from(MAX_CUSTOM_DER_BYTES).map_err(|_| TlsTrustLoadError::ResourceLimit)?,
        )?;
        self.pem_buffer.clear();
        let acquisition = (|| {
            let acquired = platform::acquire(
                &source.path,
                &source.authored_locator,
                &mut self.pem_buffer,
                cancellation,
            )?;
            check_cancelled(cancellation)?;
            let certificates = parse_certificate_pem(&self.pem_buffer)?;
            let roots = Arc::new(CanonicalRoots::custom(certificates)?);
            Ok((acquired, roots))
        })();
        self.pem_buffer.clear();
        let (acquired, roots) = acquisition?;
        let canonical_id = TlsTrustCanonicalSourceId(digest_locator(
            CANONICAL_SOURCE_DOMAIN,
            acquired.canonical_locator(),
        ));
        let (roots, inserted) = deduplicate_canonical_roots(
            &mut self.canonical,
            canonical_id,
            acquired.canonical_locator(),
            roots,
        )?;
        if inserted {
            self.retained_bytes = checked_add(self.retained_bytes, roots.projected_bytes())?;
        }
        let loaded = Arc::new(LoadedCustomTlsRoots {
            roots,
            source: acquired,
            revalidated: std::sync::atomic::AtomicBool::new(false),
        });
        self.authored
            .insert(source.authored_id, Arc::clone(&loaded));
        self.revalidation_order.push(Arc::clone(&loaded));
        self.update_complete_peak()?;
        Ok(())
    }

    /// Revalidates at most one custom source.
    ///
    /// # Errors
    ///
    /// Returns a fixed custody, cancellation, or internal category.
    pub fn revalidate_next(
        &mut self,
        cancellation: &dyn AccessCancellation,
    ) -> Result<TlsTrustRevalidationProgress, TlsTrustLoadError> {
        self.revalidation_started = true;
        check_cancelled(cancellation)?;
        let Some(source) = self.revalidation_order.get(self.revalidation_index) else {
            return Ok(TlsTrustRevalidationProgress::Complete);
        };
        platform::revalidate(&source.source, cancellation)?;
        source
            .revalidated
            .store(true, std::sync::atomic::Ordering::Release);
        self.revalidation_index = self
            .revalidation_index
            .checked_add(1)
            .ok_or(TlsTrustLoadError::ResourceLimit)?;
        let remaining = self
            .revalidation_order
            .len()
            .checked_sub(self.revalidation_index)
            .ok_or(TlsTrustLoadError::Internal)?;
        if remaining == 0 {
            Ok(TlsTrustRevalidationProgress::Complete)
        } else {
            Ok(TlsTrustRevalidationProgress::Pending { remaining })
        }
    }

    /// Finalizes all registered plans as one atomic candidate.
    ///
    /// # Errors
    ///
    /// Returns [`TlsTrustLoadError::InvalidPlan`] when required material is
    /// absent, a source is not revalidated, or the registered plan set cannot
    /// be prepared exactly.
    pub fn finalize(self) -> Result<PreparedTlsTrustCandidate, TlsTrustLoadError> {
        if self.system_required != self.system.is_some()
            || self.authored.len() != self.expected_authored_sources.len()
            || self.revalidation_index != self.revalidation_order.len()
            || self
                .revalidation_order
                .iter()
                .any(|source| !source.is_revalidated())
        {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        let projection = TlsTrustCandidateProjection::new(
            self.retained_bytes,
            self.working_bytes,
            self.descriptor_projection()?,
            self.expected_authored_sources.len(),
            self.canonical.len(),
            self.plans.len(),
        );
        let mut prepared = BTreeMap::new();
        for plan in &self.plans {
            let custom = plan
                .custom_source()
                .and_then(|source| self.authored.get(&source))
                .map(|loaded| loaded.roots.as_ref());
            let system = match plan.mode() {
                TlsClientTrustMode::System | TlsClientTrustMode::SystemPlusCustom => {
                    self.system.as_ref().map(|loaded| &loaded.roots)
                }
                TlsClientTrustMode::Custom | TlsClientTrustMode::Insecure => None,
            };
            let value = crate::verifier::prepare_from_roots(plan, self.generation, system, custom)?;
            prepared.insert(*plan, value);
        }
        Ok(PreparedTlsTrustCandidate::new(
            self.generation,
            prepared,
            projection,
        ))
    }

    fn install_system(&mut self, certificates: Vec<Vec<u8>>) -> Result<(), TlsTrustLoadError> {
        let roots = CanonicalRoots::system(certificates)?;
        self.retained_bytes = checked_add(self.retained_bytes, roots.projected_bytes())?;
        let loaded = Arc::new(LoadedSystemTlsRoots { roots });
        self.system = Some(Arc::clone(&loaded));
        self.update_complete_peak()?;
        Ok(())
    }

    fn reserve_next(
        &mut self,
        retained_ceiling: u64,
        canonical_copy: u64,
    ) -> Result<(), TlsTrustLoadError> {
        self.working_bytes = self.admit_next_working_bytes(retained_ceiling, canonical_copy)?;
        Ok(())
    }

    fn admit_next_working_bytes(
        &self,
        retained_ceiling: u64,
        canonical_copy: u64,
    ) -> Result<u64, TlsTrustLoadError> {
        let step = checked_add(
            checked_add(self.retained_bytes, self.workspace_base_bytes)?,
            checked_add(retained_ceiling, canonical_copy)?,
        )?;
        let peak = self.working_bytes.max(step);
        if peak > self.limits.max_working_bytes() {
            return Err(TlsTrustLoadError::ResourceLimit);
        }
        Ok(peak)
    }

    fn update_complete_peak(&mut self) -> Result<(), TlsTrustLoadError> {
        let complete = checked_add(self.retained_bytes, self.workspace_base_bytes)?;
        if complete > self.limits.max_working_bytes() {
            return Err(TlsTrustLoadError::ResourceLimit);
        }
        self.working_bytes = self.working_bytes.max(complete);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn load_system_injected(
        &mut self,
        certificates: Vec<Vec<u8>>,
        partial_error: bool,
        cancellation: &dyn AccessCancellation,
    ) -> Result<(), TlsTrustLoadError> {
        if self.revalidation_started {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        if !self.system_required {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        if self.system.is_some() {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        check_cancelled(cancellation)?;
        self.reserve_next(
            SYSTEM_COMPONENT_RETAINED_CEILING,
            u64::try_from(MAX_SYSTEM_DER_BYTES).map_err(|_| TlsTrustLoadError::ResourceLimit)?,
        )?;
        if partial_error {
            return Err(TlsTrustLoadError::SystemStoreUnavailable);
        }
        if certificates.is_empty() {
            return Err(TlsTrustLoadError::SystemStoreEmpty);
        }
        self.install_system(certificates)
    }
}

impl fmt::Debug for TlsTrustLoadWorkspace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsTrustLoadWorkspace")
            .field("generation", &self.generation)
            .field(
                "distinct_authored_source_count",
                &self.expected_authored_sources.len(),
            )
            .field("effective_plan_count", &self.plans.len())
            .field("loaded_system", &self.system.is_some())
            .field("loaded_authored_sources", &self.authored.len())
            .field("unique_canonical_sources", &self.canonical.len())
            .field("retained_bytes", &self.retained_bytes)
            .field("working_bytes", &self.working_bytes)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

fn check_cancelled(cancellation: &dyn AccessCancellation) -> Result<(), TlsTrustLoadError> {
    if cancellation.is_cancelled() {
        Err(TlsTrustLoadError::Cancelled)
    } else {
        Ok(())
    }
}

fn digest_locator(domain: &[u8], locator: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(
        u64::try_from(locator.len())
            .expect("bounded trust locator length fits u64")
            .to_be_bytes(),
    );
    digest.update(locator);
    digest.finalize().into()
}

fn deduplicate_canonical_roots(
    canonical: &mut BTreeMap<TlsTrustCanonicalSourceId, CanonicalRegistryEntry>,
    canonical_id: TlsTrustCanonicalSourceId,
    locator: &[u8],
    roots: Arc<CanonicalRoots>,
) -> Result<(Arc<CanonicalRoots>, bool), TlsTrustLoadError> {
    if let Some(existing) = canonical.get(&canonical_id) {
        if existing.locator.as_ref() != locator || !same_roots(&existing.roots, &roots) {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        return Ok((Arc::clone(&existing.roots), false));
    }
    canonical.insert(
        canonical_id,
        CanonicalRegistryEntry {
            locator: locator.into(),
            roots: Arc::clone(&roots),
        },
    );
    Ok((roots, true))
}

fn same_roots(left: &CanonicalRoots, right: &CanonicalRoots) -> bool {
    left.der().len() == right.der().len()
        && left
            .der()
            .iter()
            .zip(right.der())
            .all(|(left, right)| left == right)
}

fn initial_workspace_projection(
    plan_count: usize,
    source_count: usize,
) -> Result<(u64, u64, u64, u64), TlsTrustLoadError> {
    let plan_count = u64::try_from(plan_count).map_err(|_| TlsTrustLoadError::ResourceLimit)?;
    let source_count = u64::try_from(source_count).map_err(|_| TlsTrustLoadError::ResourceLimit)?;
    let retained_bytes = checked_add(
        GENERATION_CONTROL_BYTES,
        checked_mul(plan_count, EFFECTIVE_PLAN_CONTROL_BYTES)?,
    )?;
    let mut workspace_base_bytes = checked_add(
        WORKSPACE_SCRATCH_BYTES,
        checked_mul(source_count, TRUST_SOURCE_WORKSPACE_CONTROL_BYTES)?,
    )?;
    if source_count != 0 {
        workspace_base_bytes = checked_add(
            workspace_base_bytes,
            u64::try_from(MAX_CUSTOM_PEM_BYTES).map_err(|_| TlsTrustLoadError::ResourceLimit)?,
        )?;
    }
    let working_bytes = checked_add(retained_bytes, workspace_base_bytes)?;
    let descriptor_projection = checked_add(source_count, TRUST_CANDIDATE_DESCRIPTOR_ENVELOPE)?;
    Ok((
        retained_bytes,
        workspace_base_bytes,
        working_bytes,
        descriptor_projection,
    ))
}

struct CanonicalRegistryEntry {
    locator: Box<[u8]>,
    roots: Arc<CanonicalRoots>,
}

#[cfg(unix)]
fn validated_authored_locator(path: &Path) -> Result<Vec<u8>, TlsTrustLoadError> {
    use std::os::unix::ffi::OsStrExt as _;

    let bytes = path.as_os_str().as_bytes();
    if bytes.len() > MAX_AUTHORED_PATH_BYTES {
        return Err(TlsTrustLoadError::ResourceLimit);
    }
    if bytes.first() != Some(&b'/') || bytes == b"/" || bytes.contains(&0) {
        return Err(TlsTrustLoadError::InvalidPlan);
    }
    let mut component_count = 0_usize;
    for component in bytes[1..].split(|byte| *byte == b'/') {
        if component.is_empty() || component == b"." || component == b".." {
            return Err(TlsTrustLoadError::InvalidPlan);
        }
        component_count = component_count
            .checked_add(1)
            .ok_or(TlsTrustLoadError::ResourceLimit)?;
        if component_count > MAX_AUTHORED_PATH_COMPONENTS {
            return Err(TlsTrustLoadError::ResourceLimit);
        }
    }
    Ok(bytes.to_vec())
}

#[cfg(windows)]
fn validated_authored_locator(path: &Path) -> Result<Vec<u8>, TlsTrustLoadError> {
    platform::validated_authored_locator(path)
}

#[cfg(test)]
mod canonical_alias_tests {
    use std::sync::Arc;

    use base64::Engine as _;
    use serde_json::Value;

    use super::{
        CANONICAL_SOURCE_DOMAIN, CanonicalRegistryEntry, CanonicalRoots, TlsTrustAuthoredSourceId,
        TlsTrustCanonicalSourceId, TlsTrustLoadError, deduplicate_canonical_roots, digest_locator,
    };
    use crate::{
        TlsClientTrustMode, TlsClientTrustPlan, TlsTrustGeneration, verifier::prepare_from_roots,
    };

    const PKI_FIXTURE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../access-flow-conformance/data/tls-pki-v1.json"
    ));

    #[test]
    fn canonical_aliases_share_component_but_keep_authored_plan_bindings() {
        let fixture: Value = serde_json::from_str(PKI_FIXTURE).expect("fixture parses");
        let certificate = base64::engine::general_purpose::STANDARD
            .decode(
                fixture["trust_anchors_der_base64"][0]
                    .as_str()
                    .expect("root string"),
            )
            .expect("root base64");
        let first =
            Arc::new(CanonicalRoots::custom(vec![certificate.clone()]).expect("first roots"));
        let second =
            Arc::new(CanonicalRoots::custom(vec![certificate.clone()]).expect("second roots"));
        let locator = b"canonical-object";
        let canonical_id =
            TlsTrustCanonicalSourceId(digest_locator(CANONICAL_SOURCE_DOMAIN, locator));
        let mut registry =
            std::collections::BTreeMap::<TlsTrustCanonicalSourceId, CanonicalRegistryEntry>::new();

        let (retained, inserted) =
            deduplicate_canonical_roots(&mut registry, canonical_id, locator, first)
                .expect("first component");
        assert!(inserted);
        let (aliased, inserted) =
            deduplicate_canonical_roots(&mut registry, canonical_id, locator, second)
                .expect("aliased component");
        assert!(!inserted);
        assert_eq!(registry.len(), 1);
        assert!(Arc::ptr_eq(&retained, &aliased));
        assert_eq!(retained.projected_bytes(), aliased.projected_bytes());

        assert!(matches!(
            deduplicate_canonical_roots(
                &mut registry,
                canonical_id,
                b"different-canonical-object",
                Arc::new(
                    CanonicalRoots::custom(vec![certificate.clone()])
                        .expect("same roots under different locator"),
                ),
            ),
            Err(TlsTrustLoadError::InvalidPlan)
        ));

        let alternate_certificate = base64::engine::general_purpose::STANDARD
            .decode(
                fixture["certificate_chain_der_base64"][0]
                    .as_str()
                    .expect("alternate certificate string"),
            )
            .expect("alternate certificate base64");
        assert!(matches!(
            deduplicate_canonical_roots(
                &mut registry,
                canonical_id,
                locator,
                Arc::new(
                    CanonicalRoots::custom(vec![alternate_certificate])
                        .expect("different canonical roots"),
                ),
            ),
            Err(TlsTrustLoadError::InvalidPlan)
        ));

        let generation = TlsTrustGeneration::new(1).expect("generation");
        let first_plan = TlsClientTrustPlan::new(
            TlsClientTrustMode::Custom,
            Some(TlsTrustAuthoredSourceId([1; 32])),
        )
        .expect("first plan");
        let second_plan = TlsClientTrustPlan::new(
            TlsClientTrustMode::Custom,
            Some(TlsTrustAuthoredSourceId([2; 32])),
        )
        .expect("second plan");
        let first_prepared =
            prepare_from_roots(&first_plan, generation, None, Some(retained.as_ref()))
                .expect("first prepared trust");
        let second_prepared =
            prepare_from_roots(&second_plan, generation, None, Some(aliased.as_ref()))
                .expect("second prepared trust");
        assert_ne!(first_prepared.binding(), second_prepared.binding());
        assert_eq!(
            first_prepared.compatibility_binding(),
            second_prepared.compatibility_binding()
        );
        let next_generation = prepare_from_roots(
            &first_plan,
            TlsTrustGeneration::new(2).expect("next generation"),
            None,
            Some(retained.as_ref()),
        )
        .expect("next-generation prepared trust");
        assert_ne!(first_prepared.binding(), next_generation.binding());
        assert_eq!(
            first_prepared.compatibility_binding(),
            next_generation.compatibility_binding()
        );
        assert_eq!(
            format!("{:?}", first_prepared.compatibility_binding()),
            "TlsTrustCompatibilityBinding([redacted])"
        );
    }
}
