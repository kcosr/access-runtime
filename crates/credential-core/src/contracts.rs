use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// Hard ceiling for credentials in one request program.
pub const MAX_CREDENTIAL_BATCH_ENTRIES: usize = 256;
/// Hard ceiling for one raw credential.
pub const MAX_CREDENTIAL_MATERIAL_BYTES: usize = 64 * 1024;
/// Hard ceiling for unique raw material in one request program.
pub const MAX_CREDENTIAL_RAW_BATCH_BYTES: usize = 1024 * 1024;
/// Hard ceiling for rendered values in one request program.
pub const MAX_CREDENTIAL_RENDERED_BATCH_BYTES: usize = 1024 * 1024;

/// A boxed asynchronous credential operation.
pub type BoxCredentialFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Sanitized caller-owned allocation failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialBufferError {
    /// Aggregate admission is unavailable.
    #[error("credential buffer capacity exhausted")]
    CapacityExhausted,
    /// Exact allocation failed.
    #[error("credential buffer allocation failed")]
    AllocationFailed,
    /// An allocation had an unexpected length or authority.
    #[error("credential buffer reservation mismatch")]
    ReservationMismatch,
}

/// Sanitized credential failures containing no source locator or secret data.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialError {
    /// A checked input or combination is invalid.
    #[error("invalid credential contract")]
    InvalidContract,
    /// A reference is absent.
    #[error("unknown credential reference")]
    UnknownReference,
    /// A value belongs to another immutable snapshot or request session.
    #[error("credential binding mismatch")]
    BindingMismatch,
    /// The configured purpose or profile does not match the requested use.
    #[error("credential use is not permitted")]
    UseMismatch,
    /// Credential bytes are empty or invalid for the destination.
    #[error("invalid credential material")]
    InvalidMaterial,
    /// A count, length, or resource ceiling was exceeded.
    #[error("credential resource limit exceeded")]
    ResourceLimit,
    /// Work was cancelled at a required checkpoint.
    #[error("credential operation cancelled")]
    Cancelled,
    /// The neutral resolver or store is unavailable.
    #[error("credential service unavailable")]
    ServiceUnavailable,
    /// A managed handle or lease is expired, revoked, or already consumed.
    #[error("credential authority rejected the operation")]
    AuthorityRejected,
    /// Caller-owned storage failed closed.
    #[error("credential buffer operation failed")]
    Buffer,
}

impl From<CredentialBufferError> for CredentialError {
    fn from(_: CredentialBufferError) -> Self {
        Self::Buffer
    }
}

/// Allocation classes used by exact resource projection and admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialAllocationClass {
    /// Resolver-owned transient source bytes.
    ResolverStaging,
    /// Retained raw material.
    Material,
    /// Plain `username:password` Basic workspace.
    BasicWorkspace,
    /// Retained rendered field value.
    RenderedValue,
}

/// One exact initialized allocation. Its entire slice is wiped by shared owners.
pub trait CredentialExactBuffer: Send + 'static {
    /// Returns the exact initialized allocation.
    fn as_bytes(&self) -> &[u8];
    /// Returns the exact initialized allocation mutably.
    fn as_mut_bytes(&mut self) -> &mut [u8];
}

/// Aggregate admission retained until every derived secret owner is dropped.
pub trait CredentialBatchReservation: Send + Sync + 'static {
    /// Allocates exact initialized, caller-charged bytes.
    ///
    /// # Errors
    ///
    /// Returns a sanitized capacity, allocation, or authority failure.
    fn allocate_exact(
        &self,
        class: CredentialAllocationClass,
        len: usize,
    ) -> Result<Box<dyn CredentialExactBuffer>, CredentialBufferError>;
}

/// Product-supplied projection and aggregate admission authority.
pub trait CredentialBufferContext: Send + Sync {
    /// Returns the maximum charged resident bytes for any nonzero caller-owned
    /// buffer through the supplied inclusive payload bound.
    ///
    /// The charge includes the caller allocation's payload capacity and its own
    /// allocator/owner metadata. Shared collection capacities and `Bytes`
    /// control owners are projected separately by credential core.
    ///
    /// # Errors
    ///
    /// Returns a sanitized projection or arithmetic failure.
    fn projected_maximum_allocation_bytes(
        &self,
        class: CredentialAllocationClass,
        maximum_payload_bytes: usize,
    ) -> Result<u64, CredentialBufferError>;
    /// Returns the maximum charged bytes that may coexist while up to the
    /// supplied rendered count and payload bounds become transport owners.
    ///
    /// This charge includes the exact product-side collection and HTTP field
    /// owner slots used to move the shared `Bytes` owners without a payload
    /// copy. It must not include the rendered allocation charge above a second
    /// time.
    ///
    /// # Errors
    ///
    /// Returns a sanitized projection or arithmetic failure.
    fn projected_maximum_conversion_bytes(
        &self,
        maximum_rendered_values: usize,
        maximum_rendered_payload_bytes: usize,
    ) -> Result<u64, CredentialBufferError>;
    /// Returns the complete charged allocation for one batch-reservation authority.
    ///
    /// # Errors
    ///
    /// Returns a sanitized projection or arithmetic failure.
    fn projected_reservation_bytes(&self) -> Result<u64, CredentialBufferError>;
    /// Reserves the complete product-composed checked peak.
    ///
    /// `composed_process_peak_bytes` is at least the shared simultaneous peak
    /// and may include provider, map, and transport ownership projected by the
    /// product adapter.
    ///
    /// # Errors
    ///
    /// Returns a sanitized admission or allocation failure.
    fn reserve_batch(
        &self,
        projection: CredentialResourceProjection,
        composed_process_peak_bytes: u64,
    ) -> Result<Arc<dyn CredentialBatchReservation>, CredentialBufferError>;
}

/// Cancellation is polled around ambient I/O, resolution, rendering, and publication.
pub trait CredentialCancellation: Send + Sync {
    /// Reports whether the owning request has been cancelled.
    fn is_cancelled(&self) -> bool;
}

/// Complete phase-aware admitted heap projection for one program.
///
/// This covers shared preparation, execution collections, retained literals,
/// secret buffers, rendered owners, and the caller reservation authority.
/// Product-owned plan/snapshot storage, resolver futures, task containers, and
/// HTTP transport structures are added when composing the process peak passed
/// to [`CredentialBufferContext::reserve_batch`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::struct_field_names)]
pub struct CredentialResourceProjection {
    unique_material_payload_bytes: u64,
    resolver_staging_payload_bytes: u64,
    maximum_basic_workspace_payload_bytes: u64,
    rendered_payload_bytes: u64,
    material_allocation_bytes: u64,
    resolver_staging_allocation_bytes: u64,
    maximum_basic_workspace_allocation_bytes: u64,
    rendered_allocation_bytes: u64,
    conversion_allocation_bytes: u64,
    preparation_entry_bytes: u64,
    program_entry_bytes: u64,
    program_literal_bytes: u64,
    rendering_literal_bytes: u64,
    resolved_entry_bytes: u64,
    rendered_entry_bytes: u64,
    rendered_destination_bytes: u64,
    rendered_owner_control_bytes: u64,
    reservation_allocation_bytes: u64,
    admission_peak_bytes: u64,
    resolution_peak_bytes: u64,
    rendering_peak_bytes: u64,
    conversion_peak_bytes: u64,
    simultaneous_peak_bytes: u64,
}

impl CredentialResourceProjection {
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn new(
        unique_material_payload_bytes: u64,
        resolver_staging_payload_bytes: u64,
        maximum_basic_workspace_payload_bytes: u64,
        rendered_payload_bytes: u64,
        material_allocation_bytes: u64,
        resolver_staging_allocation_bytes: u64,
        maximum_basic_workspace_allocation_bytes: u64,
        rendered_allocation_bytes: u64,
        conversion_allocation_bytes: u64,
        preparation_entry_bytes: u64,
        program_entry_bytes: u64,
        program_literal_bytes: u64,
        rendering_literal_bytes: u64,
        resolved_entry_bytes: u64,
        rendered_entry_bytes: u64,
        rendered_destination_bytes: u64,
        rendered_owner_control_bytes: u64,
        reservation_allocation_bytes: u64,
        admission_peak_bytes: u64,
        resolution_peak_bytes: u64,
        rendering_peak_bytes: u64,
        conversion_peak_bytes: u64,
    ) -> Self {
        Self {
            unique_material_payload_bytes,
            resolver_staging_payload_bytes,
            maximum_basic_workspace_payload_bytes,
            rendered_payload_bytes,
            material_allocation_bytes,
            resolver_staging_allocation_bytes,
            maximum_basic_workspace_allocation_bytes,
            rendered_allocation_bytes,
            conversion_allocation_bytes,
            preparation_entry_bytes,
            program_entry_bytes,
            program_literal_bytes,
            rendering_literal_bytes,
            resolved_entry_bytes,
            rendered_entry_bytes,
            rendered_destination_bytes,
            rendered_owner_control_bytes,
            reservation_allocation_bytes,
            admission_peak_bytes,
            resolution_peak_bytes,
            rendering_peak_bytes,
            conversion_peak_bytes,
            simultaneous_peak_bytes: max4(
                admission_peak_bytes,
                resolution_peak_bytes,
                rendering_peak_bytes,
                conversion_peak_bytes,
            ),
        }
    }

    /// Returns unique raw payload bytes.
    #[must_use]
    pub const fn unique_material_payload_bytes(self) -> u64 {
        self.unique_material_payload_bytes
    }
    /// Returns the largest resolver-staging payload that may coexist with material.
    #[must_use]
    pub const fn resolver_staging_payload_bytes(self) -> u64 {
        self.resolver_staging_payload_bytes
    }
    /// Returns the largest live unencoded Basic workspace payload.
    #[must_use]
    pub const fn maximum_basic_workspace_payload_bytes(self) -> u64 {
        self.maximum_basic_workspace_payload_bytes
    }
    /// Returns rendered payload bytes.
    #[must_use]
    pub const fn rendered_payload_bytes(self) -> u64 {
        self.rendered_payload_bytes
    }
    /// Returns charged caller-owned retained-material allocation bytes.
    #[must_use]
    pub const fn material_allocation_bytes(self) -> u64 {
        self.material_allocation_bytes
    }
    /// Returns charged maximum resolver-staging allocation bytes.
    #[must_use]
    pub const fn resolver_staging_allocation_bytes(self) -> u64 {
        self.resolver_staging_allocation_bytes
    }
    /// Returns charged maximum Basic workspace allocation bytes.
    #[must_use]
    pub const fn maximum_basic_workspace_allocation_bytes(self) -> u64 {
        self.maximum_basic_workspace_allocation_bytes
    }
    /// Returns charged caller-owned retained rendered-value allocation bytes.
    #[must_use]
    pub const fn rendered_allocation_bytes(self) -> u64 {
        self.rendered_allocation_bytes
    }
    /// Returns caller-declared ownership-conversion coexistence bytes.
    #[must_use]
    pub const fn conversion_allocation_bytes(self) -> u64 {
        self.conversion_allocation_bytes
    }
    /// Returns exact requested capacity for preparation descriptor entries.
    #[must_use]
    pub const fn preparation_entry_bytes(self) -> u64 {
        self.preparation_entry_bytes
    }
    /// Returns exact requested capacity for the compiled program-entry vector.
    #[must_use]
    pub const fn program_entry_bytes(self) -> u64 {
        self.program_entry_bytes
    }
    /// Returns exact requested capacity for owned program username/header literals.
    #[must_use]
    pub const fn program_literal_bytes(self) -> u64 {
        self.program_literal_bytes
    }
    /// Returns exact retained mutation-literal capacity entering rendering.
    #[must_use]
    pub const fn rendering_literal_bytes(self) -> u64 {
        self.rendering_literal_bytes
    }
    /// Returns exact requested capacity for the resolved-entry vector.
    #[must_use]
    pub const fn resolved_entry_bytes(self) -> u64 {
        self.resolved_entry_bytes
    }
    /// Returns exact requested capacity for the rendered-entry vector.
    #[must_use]
    pub const fn rendered_entry_bytes(self) -> u64 {
        self.rendered_entry_bytes
    }
    /// Returns exact retained capacity for rendered custom destinations.
    #[must_use]
    pub const fn rendered_destination_bytes(self) -> u64 {
        self.rendered_destination_bytes
    }
    /// Returns exact requested capacity for all rendered `Bytes` owner controls.
    #[must_use]
    pub const fn rendered_owner_control_bytes(self) -> u64 {
        self.rendered_owner_control_bytes
    }
    /// Returns the caller-projected batch-reservation authority allocation.
    #[must_use]
    pub const fn reservation_allocation_bytes(self) -> u64 {
        self.reservation_allocation_bytes
    }
    /// Returns the aggregate admission/construction phase peak.
    #[must_use]
    pub const fn admission_peak_bytes(self) -> u64 {
        self.admission_peak_bytes
    }
    /// Returns the resolution phase peak.
    #[must_use]
    pub const fn resolution_peak_bytes(self) -> u64 {
        self.resolution_peak_bytes
    }
    /// Returns the rendering phase peak.
    #[must_use]
    pub const fn rendering_peak_bytes(self) -> u64 {
        self.rendering_peak_bytes
    }
    /// Returns the transport conversion phase peak.
    #[must_use]
    pub const fn conversion_peak_bytes(self) -> u64 {
        self.conversion_peak_bytes
    }
    /// Returns the maximum across all phases.
    #[must_use]
    pub const fn simultaneous_peak_bytes(self) -> u64 {
        self.simultaneous_peak_bytes
    }
}

const fn max4(a: u64, b: u64, c: u64, d: u64) -> u64 {
    let ab = if a > b { a } else { b };
    let cd = if c > d { c } else { d };
    if ab > cd { ab } else { cd }
}

pub(crate) fn checked_add(a: u64, b: u64) -> Result<u64, CredentialError> {
    a.checked_add(b).ok_or(CredentialError::ResourceLimit)
}

pub(crate) fn cancelled(signal: &dyn CredentialCancellation) -> Result<(), CredentialError> {
    if signal.is_cancelled() {
        Err(CredentialError::Cancelled)
    } else {
        Ok(())
    }
}
