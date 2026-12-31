use std::fmt;
use std::mem::size_of;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use http_access_types::{
    CredentialMutation, CredentialMutationKind, CredentialRef, CredentialTransportRequirement,
    ForwardingPlan, HeaderName, PlanBinding, RequestBinding, SnapshotIdentity,
};
use zeroize::{Zeroize, Zeroizing};

use crate::contracts::{
    BoxCredentialFuture, CredentialAllocationClass, CredentialBatchReservation,
    CredentialBufferContext, CredentialCancellation, CredentialError, CredentialExactBuffer,
    CredentialResourceProjection, MAX_CREDENTIAL_BATCH_ENTRIES, MAX_CREDENTIAL_MATERIAL_BYTES,
    MAX_CREDENTIAL_RAW_BATCH_BYTES, MAX_CREDENTIAL_RENDERED_BATCH_BYTES, cancelled, checked_add,
};
use crate::descriptor::{CredentialDescriptor, CredentialProfile, CredentialPurpose};

static NEXT_SESSION_BRAND: AtomicU64 = AtomicU64::new(1);

/// The checked destination of one rendered credential value.
#[derive(Debug, Eq, PartialEq)]
pub enum CredentialDestination {
    /// The `Authorization` field.
    Authorization,
    /// One exact checked custom field.
    CustomHeader(HeaderName),
}

/// One bounded, immutable static credential rendered during snapshot activation.
///
/// This value retains its source snapshot binding and transport requirement, but
/// does not authorize publication. The trusted consumer must check those against
/// the selected endpoint before using [`Self::expose`]. Retained secret bytes and
/// transient Basic encoding storage are wiped when released. Callers must bound
/// the total number and retained bytes of prepared credentials in each snapshot.
pub struct PreparedStaticCredential {
    reference: CredentialRef,
    destination: CredentialDestination,
    transport_requirement: CredentialTransportRequirement,
    value: Zeroizing<Box<[u8]>>,
}

impl PreparedStaticCredential {
    /// Validates and renders static material using the request credential rules.
    ///
    /// The input is borrowed and remains owned by the caller, which is responsible
    /// for its lifetime and wiping. No unrendered copy is retained here.
    ///
    /// # Errors
    ///
    /// Rejects empty or invalid material, material above the per-credential
    /// ceiling, rendered bytes above the batch ceiling, and allocation failure.
    pub fn new(mutation: &CredentialMutation, material: &[u8]) -> Result<Self, CredentialError> {
        let output_len = Self::projected_secret_bytes(mutation, material)?;
        let mut value = static_buffer(output_len)?;
        let mut workspace = static_buffer(basic_workspace_len(mutation, material.len())?)?;
        render_into(mutation, material, &mut value, &mut workspace)?;
        Ok(Self {
            reference: mutation.credential().clone(),
            destination: match mutation.kind() {
                CredentialMutationKind::Bearer(_) | CredentialMutationKind::Basic { .. } => {
                    CredentialDestination::Authorization
                }
                CredentialMutationKind::CustomHeader { name, .. } => {
                    CredentialDestination::CustomHeader(name.clone())
                }
            },
            transport_requirement: mutation.transport_requirement(),
            value,
        })
    }

    /// Validates material and projects the retained rendered secret payload.
    ///
    /// This does not allocate or retain material. Callers use this value to bound
    /// total snapshot secret storage before preparing individual credentials.
    ///
    /// # Errors
    ///
    /// Rejects empty or invalid material, material above the per-credential
    /// ceiling, and rendered bytes above the batch ceiling.
    pub fn projected_secret_bytes(
        mutation: &CredentialMutation,
        material: &[u8],
    ) -> Result<usize, CredentialError> {
        if material.len() > MAX_CREDENTIAL_MATERIAL_BYTES {
            return Err(CredentialError::ResourceLimit);
        }
        validate_credential_material(mutation.kind(), material)?;
        let output_len = rendered_len(mutation, material.len())?;
        if output_len > MAX_CREDENTIAL_RENDERED_BATCH_BYTES {
            return Err(CredentialError::ResourceLimit);
        }
        Ok(output_len)
    }

    /// Returns the exact retained secret payload byte count.
    #[must_use]
    pub fn retained_secret_bytes(&self) -> usize {
        self.value.len()
    }

    /// Returns the checked destination.
    #[must_use]
    pub const fn destination(&self) -> &CredentialDestination {
        &self.destination
    }

    /// Returns the transport requirement that the publishing adapter must enforce.
    #[must_use]
    pub const fn transport_requirement(&self) -> CredentialTransportRequirement {
        self.transport_requirement
    }

    /// Tests whether the originating credential reference belongs to this snapshot.
    #[must_use]
    pub fn belongs_to(&self, identity: &SnapshotIdentity) -> bool {
        self.reference.belongs_to(identity)
    }

    /// Borrows rendered bytes for an already authorized trusted transport adapter.
    ///
    /// Callers must not log the bytes or retain unprotected copies. This operation
    /// does not check endpoint authorization, source binding, or transport security.
    pub fn expose<R>(&self, use_bytes: impl FnOnce(&[u8]) -> R) -> R {
        use_bytes(&self.value)
    }
}

impl fmt::Debug for PreparedStaticCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PreparedStaticCredential(<redacted>)")
    }
}

fn static_buffer(len: usize) -> Result<Zeroizing<Box<[u8]>>, CredentialError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| CredentialError::ResourceLimit)?;
    bytes.resize(len, 0);
    // Convert before populating: any capacity shrink moves only initialized zeros.
    Ok(Zeroizing::new(bytes.into_boxed_slice()))
}

/// Exact request-local brand and bindings for one credential program.
pub struct CredentialRequestSession {
    plan: Arc<ForwardingPlan>,
    profile: CredentialProfile,
    brand: u64,
}

impl CredentialRequestSession {
    /// Creates one private request-local credential session from exact checked intent.
    #[must_use]
    pub fn new(plan: Arc<ForwardingPlan>, profile: CredentialProfile) -> Self {
        Self {
            plan,
            profile,
            brand: 0,
        }
    }

    /// Returns the exact request binding.
    #[must_use]
    pub fn request_binding(&self) -> RequestBinding {
        self.plan.request_binding()
    }

    /// Returns the exact plan binding.
    #[must_use]
    pub fn plan_binding(&self) -> PlanBinding {
        self.plan.binding()
    }

    /// Returns the session trust profile.
    #[must_use]
    pub const fn profile(&self) -> CredentialProfile {
        self.profile
    }
}

impl fmt::Debug for CredentialRequestSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialRequestSession")
            .field("snapshot_identity", self.plan.snapshot_identity())
            .field("request_binding", &self.plan.request_binding())
            .field("plan_binding", &self.plan.binding())
            .field("mutation_count", &self.plan.credential_mutations().len())
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

struct WipingBuffer {
    buffer: Box<dyn CredentialExactBuffer>,
    reservation: Arc<dyn CredentialBatchReservation>,
}

// Mirrors the pinned `bytes` 1.12.1 `Owned<T>` allocation used by
// `Bytes::from_owner`. A bytes upgrade must intentionally revalidate this
// requested layout before changing the exact projection baseline.
#[allow(dead_code)]
#[repr(C)]
struct BytesOwnedProjection<T> {
    ref_count: AtomicUsize,
    owner: T,
}

impl WipingBuffer {
    fn new(
        reservation: Arc<dyn CredentialBatchReservation>,
        class: CredentialAllocationClass,
        len: usize,
    ) -> Result<Self, CredentialError> {
        let mut buffer = reservation.allocate_exact(class, len)?;
        let (read_pointer, read_len) = {
            let bytes = buffer.as_bytes();
            (bytes.as_ptr(), bytes.len())
        };
        let (write_pointer, write_len) = {
            let bytes = buffer.as_mut_bytes();
            (bytes.as_mut_ptr().cast_const(), bytes.len())
        };
        if read_len != len || write_len != len || read_pointer != write_pointer {
            buffer.as_mut_bytes().zeroize();
            return Err(CredentialError::Buffer);
        }
        buffer.as_mut_bytes().zeroize();
        Ok(Self {
            buffer,
            reservation,
        })
    }

    fn as_bytes(&self) -> &[u8] {
        self.buffer.as_bytes()
    }

    fn as_mut_bytes(&mut self) -> &mut [u8] {
        self.buffer.as_mut_bytes()
    }
}

impl AsRef<[u8]> for WipingBuffer {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Drop for WipingBuffer {
    fn drop(&mut self) {
        self.buffer.as_mut_bytes().zeroize();
    }
}

/// Exact writable material storage minted by one resolution request.
pub struct SecretMaterialWriter {
    buffer: WipingBuffer,
    entry_ordinal: usize,
    request_binding: RequestBinding,
    plan_binding: PlanBinding,
    profile: CredentialProfile,
    brand: u64,
}

impl SecretMaterialWriter {
    /// Returns the complete exact writable material region.
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        self.buffer.as_mut_bytes()
    }

    /// Validates and seals the initialized material.
    ///
    /// # Errors
    ///
    /// Rejects empty material. Destination-byte validation occurs during the
    /// consuming render operation.
    pub fn finish(self) -> Result<ResolvedCredential, CredentialError> {
        if self.buffer.as_bytes().is_empty() {
            return Err(CredentialError::InvalidMaterial);
        }
        Ok(ResolvedCredential(SecretMaterial {
            buffer: self.buffer,
            entry_ordinal: self.entry_ordinal,
            request_binding: self.request_binding,
            plan_binding: self.plan_binding,
            profile: self.profile,
            brand: self.brand,
        }))
    }
}

impl fmt::Debug for SecretMaterialWriter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretMaterialWriter(<redacted>)")
    }
}

/// Exact writable transient resolver staging storage.
pub struct CredentialStagingBuffer {
    buffer: WipingBuffer,
    entry_ordinal: usize,
    request_binding: RequestBinding,
    plan_binding: PlanBinding,
    profile: CredentialProfile,
    brand: u64,
    maximum_material_bytes: usize,
}

impl CredentialStagingBuffer {
    /// Returns the complete exact writable staging region.
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        self.buffer.as_mut_bytes()
    }

    /// Rehomes one initialized subrange into exact retained material storage.
    ///
    /// # Errors
    ///
    /// Rejects an empty, out-of-range, or over-limit retained range, or a
    /// caller-owned allocation failure.
    pub fn rehome(self, retained: Range<usize>) -> Result<ResolvedCredential, CredentialError> {
        if retained.start > retained.end
            || retained.end > self.buffer.as_bytes().len()
            || retained.is_empty()
            || retained.len() > self.maximum_material_bytes
        {
            return Err(CredentialError::InvalidMaterial);
        }
        let reservation = Arc::clone(&self.buffer.reservation);
        let mut material = WipingBuffer::new(
            reservation,
            CredentialAllocationClass::Material,
            retained.len(),
        )?;
        material
            .as_mut_bytes()
            .copy_from_slice(&self.buffer.as_bytes()[retained]);
        Ok(ResolvedCredential(SecretMaterial {
            buffer: material,
            entry_ordinal: self.entry_ordinal,
            request_binding: self.request_binding,
            plan_binding: self.plan_binding,
            profile: self.profile,
            brand: self.brand,
        }))
    }
}

impl fmt::Debug for CredentialStagingBuffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CredentialStagingBuffer(<redacted>)")
    }
}

/// Non-cloneable sealed secret material.
pub struct SecretMaterial {
    buffer: WipingBuffer,
    entry_ordinal: usize,
    request_binding: RequestBinding,
    plan_binding: PlanBinding,
    profile: CredentialProfile,
    brand: u64,
}

impl fmt::Debug for SecretMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretMaterial(<redacted>)")
    }
}

impl fmt::Display for SecretMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted credential material>")
    }
}

/// A resolver result branded to one exact request session.
pub struct ResolvedCredential(SecretMaterial);

impl fmt::Debug for ResolvedCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ResolvedCredential(<redacted>)")
    }
}

/// Exact checked inputs and storage authority for one resolver call.
pub struct CredentialResolutionRequest<'a> {
    descriptor: &'a CredentialDescriptor,
    entry_ordinal: usize,
    request_binding: RequestBinding,
    plan_binding: PlanBinding,
    profile: CredentialProfile,
    brand: u64,
    reservation: Arc<dyn CredentialBatchReservation>,
}

impl CredentialResolutionRequest<'_> {
    /// Returns the exact non-secret descriptor.
    #[must_use]
    pub const fn descriptor(&self) -> &CredentialDescriptor {
        self.descriptor
    }

    /// Returns the exact request binding.
    #[must_use]
    pub const fn request_binding(&self) -> RequestBinding {
        self.request_binding
    }

    /// Returns the exact plan binding.
    #[must_use]
    pub const fn plan_binding(&self) -> PlanBinding {
        self.plan_binding
    }

    /// Consumes the request to allocate one exact retained material writer.
    ///
    /// # Errors
    ///
    /// Rejects zero or over-limit lengths and caller-owned storage failure.
    pub fn material_writer(self, len: usize) -> Result<SecretMaterialWriter, CredentialError> {
        if len == 0 || len > self.descriptor.limits().maximum_material_bytes() {
            return Err(CredentialError::ResourceLimit);
        }
        Ok(SecretMaterialWriter {
            buffer: WipingBuffer::new(
                Arc::clone(&self.reservation),
                CredentialAllocationClass::Material,
                len,
            )?,
            entry_ordinal: self.entry_ordinal,
            request_binding: self.request_binding,
            plan_binding: self.plan_binding,
            profile: self.profile,
            brand: self.brand,
        })
    }

    /// Consumes the request to allocate one exact transient staging buffer.
    ///
    /// # Errors
    ///
    /// Rejects zero or over-limit lengths and caller-owned storage failure.
    pub fn staging_buffer(self, len: usize) -> Result<CredentialStagingBuffer, CredentialError> {
        if len == 0 || len > self.descriptor.limits().maximum_resolver_staging_bytes() {
            return Err(CredentialError::ResourceLimit);
        }
        Ok(CredentialStagingBuffer {
            buffer: WipingBuffer::new(
                Arc::clone(&self.reservation),
                CredentialAllocationClass::ResolverStaging,
                len,
            )?,
            entry_ordinal: self.entry_ordinal,
            request_binding: self.request_binding,
            plan_binding: self.plan_binding,
            profile: self.profile,
            brand: self.brand,
            maximum_material_bytes: self.descriptor.limits().maximum_material_bytes(),
        })
    }
}

impl fmt::Debug for CredentialResolutionRequest<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialResolutionRequest")
            .field("descriptor", self.descriptor)
            .field("request_binding", &self.request_binding)
            .field("plan_binding", &self.plan_binding)
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

/// Product-neutral asynchronous secret resolver.
pub trait CredentialResolver: Send + Sync {
    /// Resolves one exact descriptor using only storage minted by the request.
    fn resolve<'a>(
        &'a self,
        request: CredentialResolutionRequest<'a>,
        cancellation: &'a dyn CredentialCancellation,
    ) -> BoxCredentialFuture<'a, Result<ResolvedCredential, CredentialError>>;
}

struct ProgramEntry {
    descriptor: Option<CredentialDescriptor>,
    mutation: CredentialMutation,
}

/// Validated credential intent awaiting product-composed aggregate admission.
pub struct CredentialProgramPreparation {
    session: CredentialRequestSession,
    descriptors: Vec<CredentialDescriptor>,
    projection: CredentialResourceProjection,
    buffers: Arc<dyn CredentialBufferContext>,
}

impl CredentialProgramPreparation {
    /// Returns the exact shared projection for product peak composition.
    #[must_use]
    pub const fn projection(&self) -> CredentialResourceProjection {
        self.projection
    }

    /// Admits the product-composed peak and creates one consuming program.
    ///
    /// # Errors
    ///
    /// Rejects a composed peak below the shared simultaneous peak, admission
    /// failure, session-brand exhaustion, or program-entry allocation failure.
    pub fn admit(
        mut self,
        composed_process_peak_bytes: u64,
    ) -> Result<CredentialProgram, CredentialError> {
        if composed_process_peak_bytes < self.projection.simultaneous_peak_bytes() {
            return Err(CredentialError::InvalidContract);
        }
        let reservation = self
            .buffers
            .reserve_batch(self.projection, composed_process_peak_bytes)?;
        self.session.brand = next_session_brand()?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(self.descriptors.len())
            .map_err(|_| CredentialError::ResourceLimit)?;
        entries.extend(
            self.descriptors
                .into_iter()
                .zip(
                    self.session
                        .plan
                        .credential_mutations()
                        .iter()
                        .map(CredentialMutation::compact_clone),
                )
                .map(|(descriptor, mutation)| ProgramEntry {
                    descriptor: Some(descriptor),
                    mutation,
                }),
        );
        Ok(CredentialProgram {
            session: self.session,
            entries,
            projection: self.projection,
            reservation,
        })
    }
}

impl fmt::Debug for CredentialProgramPreparation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialProgramPreparation")
            .field("session", &self.session)
            .field("entry_count", &self.descriptors.len())
            .field("projection", &self.projection)
            .finish_non_exhaustive()
    }
}

/// One non-reusable, exact request-bound credential program.
pub struct CredentialProgram {
    session: CredentialRequestSession,
    entries: Vec<ProgramEntry>,
    projection: CredentialResourceProjection,
    reservation: Arc<dyn CredentialBatchReservation>,
}

/// Validates and projects one credential mutation set without creating a
/// request-local execution session.
///
/// Product compilers use this to compose the same shared allocation schedule
/// into their process and quota peaks. Runtime execution still requires
/// [`CredentialProgram::prepare`] with an exact request-bound plan.
///
/// # Errors
///
/// Rejects empty or oversized programs, foreign or duplicate references,
/// descriptor purpose/profile/transport-requirement mismatches, resource overflow, and caller
/// projection failures.
pub fn project_credential_resources(
    snapshot_identity: &SnapshotIdentity,
    profile: CredentialProfile,
    descriptors: &[CredentialDescriptor],
    mutations: &[CredentialMutation],
    buffers: &dyn CredentialBufferContext,
) -> Result<CredentialResourceProjection, CredentialError> {
    validate_descriptors(snapshot_identity, profile, descriptors, mutations)?;
    project(descriptors, descriptors.len(), mutations, buffers)
}

impl CredentialProgram {
    /// Validates and projects exact descriptors against checked plan mutations.
    ///
    /// # Errors
    ///
    /// Rejects empty or oversized programs, foreign or duplicate references,
    /// descriptor, purpose, profile, transport-requirement, or destination mismatch, resource overflow,
    /// and caller projection failures.
    pub fn prepare(
        session: CredentialRequestSession,
        descriptors: Vec<CredentialDescriptor>,
        buffers: Arc<dyn CredentialBufferContext>,
    ) -> Result<CredentialProgramPreparation, CredentialError> {
        let descriptors = descriptors.into_boxed_slice().into_vec();
        let mutations = session.plan.credential_mutations();
        validate_descriptors(
            session.plan.snapshot_identity(),
            session.profile(),
            &descriptors,
            mutations,
        )?;
        let projection = project(&descriptors, descriptors.len(), mutations, buffers.as_ref())?;
        Ok(CredentialProgramPreparation {
            session,
            descriptors,
            projection,
            buffers,
        })
    }

    /// Returns the exact checked maximum resident projection.
    #[must_use]
    pub const fn projection(&self) -> CredentialResourceProjection {
        self.projection
    }

    /// Reports whether this admitted program belongs to the exact plan and profile.
    #[must_use]
    pub fn belongs_to(
        &self,
        plan: &Arc<ForwardingPlan>,
        expected_profile: CredentialProfile,
    ) -> bool {
        Arc::ptr_eq(&self.session.plan, plan) && self.session.profile == expected_profile
    }

    /// Resolves and renders the exact batch atomically.
    ///
    /// # Errors
    ///
    /// No batch is returned unless every resolver, binding, cancellation,
    /// material validation, render, and exact allocation check succeeds.
    pub async fn execute(
        mut self,
        resolver: &dyn CredentialResolver,
        cancellation: &dyn CredentialCancellation,
    ) -> Result<RenderedCredentialBatch, CredentialError> {
        cancelled(cancellation)?;
        let reservation = self.reservation;
        let mut materials = Vec::new();
        materials
            .try_reserve_exact(self.entries.len())
            .map_err(|_| CredentialError::ResourceLimit)?;
        for (entry_ordinal, entry) in self.entries.iter().enumerate() {
            cancelled(cancellation)?;
            let request = CredentialResolutionRequest {
                descriptor: entry
                    .descriptor
                    .as_ref()
                    .ok_or(CredentialError::InvalidContract)?,
                entry_ordinal,
                request_binding: self.session.request_binding(),
                plan_binding: self.session.plan_binding(),
                profile: self.session.profile,
                brand: self.session.brand,
                reservation: Arc::clone(&reservation),
            };
            let material = resolver.resolve(request, cancellation).await?;
            cancelled(cancellation)?;
            validate_resolved(&self.session, entry_ordinal, entry, &material)?;
            materials.push(material);
        }

        for entry in &mut self.entries {
            drop(entry.descriptor.take());
        }

        let mut rendered = Vec::new();
        rendered
            .try_reserve_exact(self.entries.len())
            .map_err(|_| CredentialError::ResourceLimit)?;
        for (entry, material) in self.entries.into_iter().zip(materials) {
            cancelled(cancellation)?;
            rendered.push(render(entry, material.0, Arc::clone(&reservation))?);
        }
        cancelled(cancellation)?;
        Ok(RenderedCredentialBatch {
            snapshot_identity: self.session.plan.snapshot_identity().clone(),
            request_binding: self.session.request_binding(),
            plan_binding: self.session.plan_binding(),
            profile: self.session.profile,
            values: rendered,
        })
    }
}

fn validate_descriptors(
    snapshot_identity: &SnapshotIdentity,
    profile: CredentialProfile,
    descriptors: &[CredentialDescriptor],
    mutations: &[CredentialMutation],
) -> Result<(), CredentialError> {
    if descriptors.is_empty()
        || descriptors.len() != mutations.len()
        || descriptors.len() > MAX_CREDENTIAL_BATCH_ENTRIES
    {
        return Err(CredentialError::InvalidContract);
    }
    for (index, (descriptor, mutation)) in descriptors.iter().zip(mutations).enumerate() {
        if !descriptor.reference().belongs_to(snapshot_identity) {
            return Err(CredentialError::BindingMismatch);
        }
        if descriptors[..index]
            .iter()
            .any(|previous| previous.reference() == descriptor.reference())
        {
            return Err(CredentialError::InvalidContract);
        }
        if descriptor.profile() != profile || !descriptor.accepts(mutation) {
            return Err(CredentialError::UseMismatch);
        }
    }
    Ok(())
}

impl fmt::Debug for CredentialProgram {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialProgram")
            .field("session", &self.session)
            .field("entry_count", &self.entries.len())
            .field("projection", &self.projection)
            .finish_non_exhaustive()
    }
}

fn validate_resolved(
    session: &CredentialRequestSession,
    entry_ordinal: usize,
    entry: &ProgramEntry,
    resolved: &ResolvedCredential,
) -> Result<(), CredentialError> {
    let material = &resolved.0;
    if session.brand != material.brand
        || session.request_binding() != material.request_binding
        || session.plan_binding() != material.plan_binding
        || session.profile != material.profile
        || entry_ordinal != material.entry_ordinal
        || material.buffer.as_bytes().is_empty()
        || material.buffer.as_bytes().len()
            > entry
                .descriptor
                .as_ref()
                .ok_or(CredentialError::InvalidContract)?
                .limits()
                .maximum_material_bytes()
    {
        return Err(CredentialError::BindingMismatch);
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn project(
    descriptors: &[CredentialDescriptor],
    descriptor_capacity: usize,
    mutations: &[CredentialMutation],
    buffers: &dyn CredentialBufferContext,
) -> Result<CredentialResourceProjection, CredentialError> {
    #[derive(Clone, Copy, Default)]
    struct EntryProjection {
        material: u64,
        rehomed_material: u64,
        staging: u64,
        workspace: u64,
        rendered: u64,
        rendered_owner_control: u64,
        mutation_literal: u64,
        rendered_destination: u64,
    }

    let mut raw_payload = 0_u64;
    let mut staging_payload = 0_u64;
    let mut workspace_payload = 0_u64;
    let mut rendered_payload = 0_u64;
    let mut material_allocation = 0_u64;
    let mut staging_allocation = 0_u64;
    let mut workspace_allocation = 0_u64;
    let mut rendered_allocation = 0_u64;
    let mut program_literal_bytes = 0_u64;
    let mut rendering_literal_bytes = 0_u64;
    let mut rendered_destination_bytes = 0_u64;
    let entry_count = descriptors.len();
    let preparation_entry_bytes =
        vector_capacity_bytes::<CredentialDescriptor>(descriptor_capacity)?;
    let program_entry_bytes = vector_capacity_bytes::<ProgramEntry>(entry_count)?;
    let resolved_entry_bytes = vector_capacity_bytes::<ResolvedCredential>(entry_count)?;
    let rendered_entry_bytes = vector_capacity_bytes::<RenderedCredential>(entry_count)?;
    let rendered_owner_control_per_entry =
        vector_capacity_bytes::<BytesOwnedProjection<WipingBuffer>>(1)?;
    let rendered_owner_control_bytes = rendered_owner_control_per_entry
        .checked_mul(usize_to_u64(entry_count)?)
        .ok_or(CredentialError::ResourceLimit)?;
    let reservation_allocation_bytes = buffers.projected_reservation_bytes()?;
    let mut projected_entries = [EntryProjection::default(); MAX_CREDENTIAL_BATCH_ENTRIES];

    for (index, (descriptor, mutation)) in descriptors.iter().zip(mutations).enumerate() {
        let material = descriptor.limits().maximum_material_bytes();
        let staging = descriptor.limits().maximum_resolver_staging_bytes();
        let workspace = basic_workspace_len(mutation, material)?;
        let rendered = rendered_len(mutation, material)?;
        let descriptor_literal = descriptor_literal_bytes(descriptor)?;
        let (mutation_literal, rendered_destination) = mutation_literal_bytes(mutation)?;
        let program_literal = checked_add(descriptor_literal, mutation_literal)?;
        raw_payload = checked_add(raw_payload, usize_to_u64(material)?)?;
        rendered_payload = checked_add(rendered_payload, usize_to_u64(rendered)?)?;
        staging_payload = staging_payload.max(usize_to_u64(staging)?);
        workspace_payload = workspace_payload.max(usize_to_u64(workspace)?);
        let material_allocation_for_entry = buffers
            .projected_maximum_allocation_bytes(CredentialAllocationClass::Material, material)?;
        let staging_allocation_for_entry =
            projected_allocation(buffers, CredentialAllocationClass::ResolverStaging, staging)?;
        let rehomed_material_allocation_for_entry = projected_allocation(
            buffers,
            CredentialAllocationClass::Material,
            material.min(staging),
        )?;
        let workspace_allocation_for_entry = projected_allocation(
            buffers,
            CredentialAllocationClass::BasicWorkspace,
            workspace,
        )?;
        let rendered_allocation_for_entry = buffers.projected_maximum_allocation_bytes(
            CredentialAllocationClass::RenderedValue,
            rendered,
        )?;
        material_allocation = checked_add(material_allocation, material_allocation_for_entry)?;
        staging_allocation = staging_allocation.max(staging_allocation_for_entry);
        workspace_allocation = workspace_allocation.max(workspace_allocation_for_entry);
        rendered_allocation = checked_add(rendered_allocation, rendered_allocation_for_entry)?;
        program_literal_bytes = checked_add(program_literal_bytes, program_literal)?;
        rendering_literal_bytes = checked_add(rendering_literal_bytes, mutation_literal)?;
        rendered_destination_bytes = checked_add(rendered_destination_bytes, rendered_destination)?;
        projected_entries[index] = EntryProjection {
            material: material_allocation_for_entry,
            rehomed_material: rehomed_material_allocation_for_entry,
            staging: staging_allocation_for_entry,
            workspace: workspace_allocation_for_entry,
            rendered: rendered_allocation_for_entry,
            rendered_owner_control: rendered_owner_control_per_entry,
            mutation_literal,
            rendered_destination,
        };
    }
    if raw_payload > MAX_CREDENTIAL_RAW_BATCH_BYTES as u64
        || rendered_payload > MAX_CREDENTIAL_RENDERED_BATCH_BYTES as u64
    {
        return Err(CredentialError::ResourceLimit);
    }
    let conversion_allocation = buffers.projected_maximum_conversion_bytes(
        entry_count,
        usize::try_from(rendered_payload).map_err(|_| CredentialError::ResourceLimit)?,
    )?;
    let admission_peak = checked_add(
        reservation_allocation_bytes,
        checked_add(
            preparation_entry_bytes,
            checked_add(program_entry_bytes, program_literal_bytes)?,
        )?,
    )?;
    let resolution_metadata = checked_add(
        reservation_allocation_bytes,
        checked_add(
            checked_add(program_entry_bytes, program_literal_bytes)?,
            resolved_entry_bytes,
        )?,
    )?;
    let mut resolution_peak = resolution_metadata;
    let mut material_prefix = 0_u64;
    for entry in &projected_entries[..entry_count] {
        let direct_buffers = checked_add(material_prefix, entry.material)?;
        let rehome_buffers = checked_add(
            checked_add(material_prefix, entry.staging)?,
            entry.rehomed_material,
        )?;
        resolution_peak = resolution_peak.max(checked_add(
            resolution_metadata,
            direct_buffers.max(rehome_buffers),
        )?);
        material_prefix = direct_buffers;
    }

    let rendering_metadata = checked_add(
        reservation_allocation_bytes,
        checked_add(
            checked_add(program_entry_bytes, resolved_entry_bytes)?,
            rendered_entry_bytes,
        )?,
    )?;
    let mut rendering_peak = rendering_metadata;
    let mut remaining_material = material_allocation;
    let mut rendered_prefix = 0_u64;
    let mut rendered_owner_prefix = 0_u64;
    let mut remaining_program_literals = rendering_literal_bytes;
    let mut rendered_destination_prefix = 0_u64;
    for entry in &projected_entries[..entry_count] {
        rendered_prefix = checked_add(rendered_prefix, entry.rendered)?;
        let secret_buffers = checked_add(remaining_material, rendered_prefix)?;
        let workspace_live = checked_add(
            checked_add(
                checked_add(
                    secret_buffers,
                    checked_add(remaining_program_literals, rendered_destination_prefix)?,
                )?,
                rendered_owner_prefix,
            )?,
            entry.workspace,
        )?;
        let owner_program_literals = remaining_program_literals
            .checked_sub(entry.mutation_literal)
            .ok_or(CredentialError::ResourceLimit)?;
        let next_destination_prefix =
            checked_add(rendered_destination_prefix, entry.rendered_destination)?;
        let next_owner_prefix = checked_add(rendered_owner_prefix, entry.rendered_owner_control)?;
        let owner_live = checked_add(
            checked_add(
                secret_buffers,
                checked_add(owner_program_literals, next_destination_prefix)?,
            )?,
            next_owner_prefix,
        )?;
        rendering_peak = rendering_peak.max(checked_add(
            rendering_metadata,
            workspace_live.max(owner_live),
        )?);
        rendered_owner_prefix = next_owner_prefix;
        remaining_program_literals = owner_program_literals;
        rendered_destination_prefix = next_destination_prefix;
        remaining_material = remaining_material
            .checked_sub(entry.material)
            .ok_or(CredentialError::ResourceLimit)?;
    }
    let conversion_peak = checked_add(
        reservation_allocation_bytes,
        checked_add(
            rendered_entry_bytes,
            checked_add(
                rendered_destination_bytes,
                checked_add(
                    rendered_owner_control_bytes,
                    checked_add(rendered_allocation, conversion_allocation)?,
                )?,
            )?,
        )?,
    )?;
    Ok(CredentialResourceProjection::new(
        raw_payload,
        staging_payload,
        workspace_payload,
        rendered_payload,
        material_allocation,
        staging_allocation,
        workspace_allocation,
        rendered_allocation,
        conversion_allocation,
        preparation_entry_bytes,
        program_entry_bytes,
        program_literal_bytes,
        rendering_literal_bytes,
        resolved_entry_bytes,
        rendered_entry_bytes,
        rendered_destination_bytes,
        rendered_owner_control_bytes,
        reservation_allocation_bytes,
        admission_peak,
        resolution_peak,
        rendering_peak,
        conversion_peak,
    ))
}

fn vector_capacity_bytes<T>(entries: usize) -> Result<u64, CredentialError> {
    size_of::<T>()
        .checked_mul(entries)
        .ok_or(CredentialError::ResourceLimit)
        .and_then(usize_to_u64)
}

fn projected_allocation(
    buffers: &dyn CredentialBufferContext,
    class: CredentialAllocationClass,
    payload_bytes: usize,
) -> Result<u64, CredentialError> {
    if payload_bytes == 0 {
        Ok(0)
    } else {
        buffers
            .projected_maximum_allocation_bytes(class, payload_bytes)
            .map_err(Into::into)
    }
}

fn rendered_len(mutation: &CredentialMutation, material: usize) -> Result<usize, CredentialError> {
    match mutation.kind() {
        CredentialMutationKind::Bearer(_) => 7_usize
            .checked_add(material)
            .ok_or(CredentialError::ResourceLimit),
        CredentialMutationKind::Basic { username, .. } => {
            let plain = username
                .len()
                .checked_add(1)
                .and_then(|value| value.checked_add(material))
                .ok_or(CredentialError::ResourceLimit)?;
            let encoded = plain
                .checked_add(2)
                .and_then(|value| value.checked_div(3))
                .and_then(|value| value.checked_mul(4))
                .ok_or(CredentialError::ResourceLimit)?;
            6_usize
                .checked_add(encoded)
                .ok_or(CredentialError::ResourceLimit)
        }
        CredentialMutationKind::CustomHeader { .. } => Ok(material),
    }
}

fn basic_workspace_len(
    mutation: &CredentialMutation,
    material: usize,
) -> Result<usize, CredentialError> {
    match mutation.kind() {
        CredentialMutationKind::Basic { username, .. } => username
            .len()
            .checked_add(1)
            .and_then(|value| value.checked_add(material))
            .ok_or(CredentialError::ResourceLimit),
        CredentialMutationKind::Bearer(_) | CredentialMutationKind::CustomHeader { .. } => Ok(0),
    }
}

fn mutation_literal_bytes(mutation: &CredentialMutation) -> Result<(u64, u64), CredentialError> {
    let reference = usize_to_u64(mutation.credential().id().as_str().len())?;
    match mutation.kind() {
        CredentialMutationKind::Bearer(_) => Ok((reference, 0)),
        CredentialMutationKind::Basic { username, .. } => {
            Ok((checked_add(reference, usize_to_u64(username.len())?)?, 0))
        }
        CredentialMutationKind::CustomHeader { name, .. } => {
            let bytes = usize_to_u64(name.as_str().len())?;
            Ok((checked_add(reference, bytes)?, bytes))
        }
    }
}

fn descriptor_literal_bytes(descriptor: &CredentialDescriptor) -> Result<u64, CredentialError> {
    let reference = usize_to_u64(descriptor.reference().id().retained_heap_bytes())?;
    match descriptor.purpose() {
        CredentialPurpose::CustomHeader(name) => {
            checked_add(reference, usize_to_u64(name.retained_heap_bytes())?)
        }
        CredentialPurpose::Bearer | CredentialPurpose::BasicPassword => Ok(reference),
    }
}

fn usize_to_u64(value: usize) -> Result<u64, CredentialError> {
    u64::try_from(value).map_err(|_| CredentialError::ResourceLimit)
}

fn next_session_brand() -> Result<u64, CredentialError> {
    NEXT_SESSION_BRAND
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            current.checked_add(1)
        })
        .map_err(|_| CredentialError::ResourceLimit)
}

#[allow(clippy::needless_pass_by_value)]
fn render(
    entry: ProgramEntry,
    material: SecretMaterial,
    reservation: Arc<dyn CredentialBatchReservation>,
) -> Result<RenderedCredential, CredentialError> {
    validate_credential_material(entry.mutation.kind(), material.buffer.as_bytes())?;
    let output_len = rendered_len(&entry.mutation, material.buffer.as_bytes().len())?;
    let mut output = WipingBuffer::new(
        Arc::clone(&reservation),
        CredentialAllocationClass::RenderedValue,
        output_len,
    )?;
    let workspace_len = basic_workspace_len(&entry.mutation, material.buffer.as_bytes().len())?;
    let mut workspace = if workspace_len == 0 {
        None
    } else {
        Some(WipingBuffer::new(
            reservation,
            CredentialAllocationClass::BasicWorkspace,
            workspace_len,
        )?)
    };
    render_into(
        &entry.mutation,
        material.buffer.as_bytes(),
        output.as_mut_bytes(),
        workspace
            .as_mut()
            .map_or(&mut [], WipingBuffer::as_mut_bytes),
    )?;
    drop(workspace);
    let destination = match entry.mutation.into_kind() {
        CredentialMutationKind::Bearer(reference) => {
            drop(reference);
            CredentialDestination::Authorization
        }
        CredentialMutationKind::Basic { username, password } => {
            drop(username);
            drop(password);
            CredentialDestination::Authorization
        }
        CredentialMutationKind::CustomHeader { name, credential } => {
            drop(credential);
            CredentialDestination::CustomHeader(name)
        }
    };
    Ok(RenderedCredential {
        destination,
        value: RenderedCredentialValue(Bytes::from_owner(output)),
    })
}

fn render_into(
    mutation: &CredentialMutation,
    material: &[u8],
    output: &mut [u8],
    basic_workspace: &mut [u8],
) -> Result<(), CredentialError> {
    validate_credential_material(mutation.kind(), material)?;
    if output.len() != rendered_len(mutation, material.len())?
        || basic_workspace.len() != basic_workspace_len(mutation, material.len())?
    {
        return Err(CredentialError::InvalidContract);
    }
    match mutation.kind() {
        CredentialMutationKind::Bearer(_) => {
            output[..7].copy_from_slice(b"Bearer ");
            output[7..].copy_from_slice(material);
        }
        CredentialMutationKind::Basic { username, .. } => {
            let username_end = username.len();
            basic_workspace[..username_end].copy_from_slice(username.as_bytes());
            basic_workspace[username_end] = b':';
            basic_workspace[username_end + 1..].copy_from_slice(material);
            output[..6].copy_from_slice(b"Basic ");
            let encoded = BASE64_STANDARD
                .encode_slice(basic_workspace, &mut output[6..])
                .map_err(|_| CredentialError::ResourceLimit)?;
            if encoded != output.len() - 6 {
                return Err(CredentialError::ResourceLimit);
            }
        }
        CredentialMutationKind::CustomHeader { .. } => output.copy_from_slice(material),
    }
    if valid_header_value(output) {
        Ok(())
    } else {
        Err(CredentialError::InvalidMaterial)
    }
}

/// Validates secret material against the same byte constraints used by rendering.
/// This does not allocate, render, resolve, publish, or retain the material.
///
/// # Errors
/// Rejects empty material and header control bytes for bearer/custom headers.
/// Basic passwords are encoded before publication and accept arbitrary nonempty bytes.
pub fn validate_credential_material(
    kind: &CredentialMutationKind,
    bytes: &[u8],
) -> Result<(), CredentialError> {
    if bytes.is_empty()
        || (!matches!(kind, CredentialMutationKind::Basic { .. }) && !valid_header_value(bytes))
    {
        Err(CredentialError::InvalidMaterial)
    } else {
        Ok(())
    }
}

fn valid_header_value(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|byte| *byte == b'\t' || (*byte >= 32 && *byte != 127))
}

/// One transport-ownable zeroizing rendered value.
struct RenderedCredentialValue(Bytes);

impl RenderedCredentialValue {
    fn into_bytes(self) -> Bytes {
        self.0
    }
}

impl fmt::Debug for RenderedCredentialValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RenderedCredentialValue(<redacted>)")
    }
}

impl fmt::Display for RenderedCredentialValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted rendered credential>")
    }
}

/// One checked destination and its transport-ownable secret value.
struct RenderedCredential {
    destination: CredentialDestination,
    value: RenderedCredentialValue,
}

impl RenderedCredential {
    fn into_parts(self) -> (CredentialDestination, RenderedCredentialValue) {
        (self.destination, self.value)
    }
}

impl fmt::Debug for RenderedCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RenderedCredential")
            .field("destination", &self.destination)
            .field("value", &self.value)
            .finish()
    }
}

/// One complete atomic rendered credential batch.
pub struct RenderedCredentialBatch {
    snapshot_identity: SnapshotIdentity,
    request_binding: RequestBinding,
    plan_binding: PlanBinding,
    profile: CredentialProfile,
    values: Vec<RenderedCredential>,
}

impl RenderedCredentialBatch {
    /// Returns the exact request binding.
    #[must_use]
    pub const fn request_binding(&self) -> RequestBinding {
        self.request_binding
    }

    /// Returns the exact plan binding.
    #[must_use]
    pub const fn plan_binding(&self) -> PlanBinding {
        self.plan_binding
    }

    pub(crate) const fn profile(&self) -> CredentialProfile {
        self.profile
    }

    /// Returns the number of rendered entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Reports whether the batch is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Checks the exact bindings and transfers values to the trusted transport adapter.
    ///
    /// The returned values are the deliberate boundary where a trusted adapter
    /// receives `Bytes` ownership for a no-copy transport conversion. Shared
    /// credential code retains no public raw-byte extraction path before this
    /// consuming binding check.
    ///
    /// # Errors
    ///
    /// Rejects a request or plan binding mismatch without releasing any value.
    pub fn into_transport_for(
        self,
        plan: &ForwardingPlan,
        expected_profile: CredentialProfile,
    ) -> Result<TransportCredentialBatch, CredentialError> {
        if !self
            .snapshot_identity
            .same_snapshot(plan.snapshot_identity())
            || self.request_binding != plan.request_binding()
            || self.plan_binding != plan.binding()
            || self.profile != expected_profile
        {
            return Err(CredentialError::BindingMismatch);
        }
        Ok(TransportCredentialBatch {
            values: self.values.into_iter(),
        })
    }
}

impl fmt::Debug for RenderedCredentialBatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RenderedCredentialBatch")
            .field("snapshot_identity", &self.snapshot_identity)
            .field("request_binding", &self.request_binding)
            .field("plan_binding", &self.plan_binding)
            .field("profile", &self.profile)
            .field("value_count", &self.values.len())
            .finish_non_exhaustive()
    }
}

/// Consuming exact-order transport handoff for one validated rendered batch.
pub struct TransportCredentialBatch {
    values: std::vec::IntoIter<RenderedCredential>,
}

impl TransportCredentialBatch {
    /// Iterates checked destinations and rendered byte lengths for all
    /// remaining entries in their exact consumption order without releasing
    /// ownership of any secret value.
    ///
    /// Trusted transport adapters use this view to validate an exact final
    /// wire projection before consuming the batch into transport values.
    /// Calling this method does not advance the batch; after partial
    /// consumption, a new iterator starts at the next remaining entry.
    pub fn metadata(&self) -> impl ExactSizeIterator<Item = (&CredentialDestination, usize)> + '_ {
        self.values
            .as_slice()
            .iter()
            .map(|value| (&value.destination, value.value.0.len()))
    }
}

impl Iterator for TransportCredentialBatch {
    type Item = TransportCredential;

    fn next(&mut self) -> Option<Self::Item> {
        self.values.next().map(|value| {
            let (destination, value) = value.into_parts();
            TransportCredential {
                destination,
                value: value.into_bytes(),
            }
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.values.size_hint()
    }
}

impl ExactSizeIterator for TransportCredentialBatch {}

impl fmt::Debug for TransportCredentialBatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TransportCredentialBatch")
            .field("remaining_value_count", &self.values.len())
            .finish_non_exhaustive()
    }
}

/// One checked value transferred across the trusted transport-adapter boundary.
///
/// This type is non-cloneable and redacted. Consuming it yields the exact
/// zeroizing `Bytes` owner required by ownership-preserving HTTP conversion.
pub struct TransportCredential {
    destination: CredentialDestination,
    value: Bytes,
}

impl TransportCredential {
    /// Returns the checked destination.
    #[must_use]
    pub const fn destination(&self) -> &CredentialDestination {
        &self.destination
    }

    /// Returns the rendered byte length without exposing the bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.value.len()
    }

    /// Reports whether the rendered value is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    /// Consumes the value into the checked destination and zeroizing owner.
    #[must_use]
    pub fn into_parts(self) -> (CredentialDestination, Bytes) {
        (self.destination, self.value)
    }
}

impl fmt::Debug for TransportCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TransportCredential")
            .field("destination", &self.destination)
            .field("value", &"<redacted>")
            .finish()
    }
}
