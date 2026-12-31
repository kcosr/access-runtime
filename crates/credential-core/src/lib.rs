//! Secret-safe, transport-neutral credential contracts.
//!
//! Secret-bearing and request-bound values deliberately cannot be cloned or
//! serialized. Each absence is proved independently so one expected compiler
//! error cannot mask a regression in another type:
//!
//! ```compile_fail
//! fn requires<T: Clone>() {}
//! requires::<credential_core::SecretMaterial>();
//! ```
//! ```compile_fail
//! fn requires<T: Clone>() {}
//! requires::<credential_core::SecretMaterialWriter>();
//! ```
//! ```compile_fail
//! fn requires<T: Clone>() {}
//! requires::<credential_core::CredentialStagingBuffer>();
//! ```
//! ```compile_fail
//! fn requires<T: Clone>() {}
//! requires::<credential_core::ResolvedCredential>();
//! ```
//! ```compile_fail
//! fn requires<T: Clone>() {}
//! requires::<credential_core::CredentialProgram>();
//! ```
//! ```compile_fail
//! fn requires<T: Clone>() {}
//! requires::<credential_core::CredentialProgramPreparation>();
//! ```
//! ```compile_fail
//! fn requires<T: Clone>() {}
//! requires::<credential_core::RenderedCredentialBatch>();
//! ```
//! ```compile_fail
//! fn requires<T: Clone>() {}
//! requires::<credential_core::TransportCredentialBatch>();
//! ```
//! ```compile_fail
//! fn requires<T: Clone>() {}
//! requires::<credential_core::TransportCredential>();
//! ```
//! ```compile_fail
//! fn requires<T: Clone>() {}
//! requires::<credential_core::RedeemedManagedCredential>();
//! ```
//! ```compile_fail
//! fn requires<T: Clone>() {}
//! requires::<credential_core::ManagedStreamLeaseGrant>();
//! ```
//! ```compile_fail
//! fn requires<T: Clone>() {}
//! requires::<credential_core::PreparedStaticCredential>();
//! ```
//!
//! ```compile_fail
//! fn requires<T: serde::Serialize>() {}
//! requires::<credential_core::SecretMaterial>();
//! ```
//! ```compile_fail
//! fn requires<T: serde::Serialize>() {}
//! requires::<credential_core::SecretMaterialWriter>();
//! ```
//! ```compile_fail
//! fn requires<T: serde::Serialize>() {}
//! requires::<credential_core::CredentialStagingBuffer>();
//! ```
//! ```compile_fail
//! fn requires<T: serde::Serialize>() {}
//! requires::<credential_core::ResolvedCredential>();
//! ```
//! ```compile_fail
//! fn requires<T: serde::Serialize>() {}
//! requires::<credential_core::CredentialProgram>();
//! ```
//! ```compile_fail
//! fn requires<T: serde::Serialize>() {}
//! requires::<credential_core::CredentialProgramPreparation>();
//! ```
//! ```compile_fail
//! fn requires<T: serde::Serialize>() {}
//! requires::<credential_core::RenderedCredentialBatch>();
//! ```
//! ```compile_fail
//! fn requires<T: serde::Serialize>() {}
//! requires::<credential_core::TransportCredentialBatch>();
//! ```
//! ```compile_fail
//! fn requires<T: serde::Serialize>() {}
//! requires::<credential_core::TransportCredential>();
//! ```
//! ```compile_fail
//! fn requires<T: serde::Serialize>() {}
//! requires::<credential_core::RedeemedManagedCredential>();
//! ```
//! ```compile_fail
//! fn requires<T: serde::Serialize>() {}
//! requires::<credential_core::PreparedStaticCredential>();
//! ```
//!
//! Request sessions and resolved values have private construction:
//!
//! ```compile_fail
//! use credential_core::CredentialRequestSession;
//! let _ = CredentialRequestSession {};
//! ```
//!
//! One resolution request can mint exactly one direct writer or one staging
//! buffer:
//!
//! ```compile_fail
//! fn mint_twice(request: credential_core::CredentialResolutionRequest<'_>) {
//!     let _writer = request.material_writer(1);
//!     let _staging = request.staging_buffer(1);
//! }
//! ```

mod contracts;
mod descriptor;
mod lifecycle;
mod managed;
mod program;

pub use contracts::{
    BoxCredentialFuture, CredentialAllocationClass, CredentialBatchReservation,
    CredentialBufferContext, CredentialBufferError, CredentialCancellation, CredentialError,
    CredentialExactBuffer, CredentialResourceProjection, MAX_CREDENTIAL_BATCH_ENTRIES,
    MAX_CREDENTIAL_MATERIAL_BYTES, MAX_CREDENTIAL_RAW_BATCH_BYTES,
    MAX_CREDENTIAL_RENDERED_BATCH_BYTES,
};
pub use descriptor::{
    CredentialDescriptor, CredentialLimits, CredentialProfile, CredentialPurpose,
};
pub use lifecycle::{CredentialLifecycleState, CredentialLifecycleStore, CredentialReadiness};
pub use managed::{
    MAX_MANAGED_LEASE_CHECK_MILLIS, MAX_MANAGED_LEASE_GRACE_MILLIS, ManagedConnectionEvidence,
    ManagedCredentialRedeemer, ManagedLeaseAuthority, ManagedLeaseRenewal, ManagedRedemptionHandle,
    ManagedRedemptionRequest, ManagedStreamLeaseGrant, ManagedTlsVersion,
    RedeemedManagedCredential,
};
pub use program::{
    CredentialDestination, CredentialProgram, CredentialProgramPreparation,
    CredentialRequestSession, CredentialResolutionRequest, CredentialResolver,
    CredentialStagingBuffer, PreparedStaticCredential, RenderedCredentialBatch, ResolvedCredential,
    SecretMaterial, SecretMaterialWriter, TransportCredential, TransportCredentialBatch,
    project_credential_resources, validate_credential_material,
};

#[cfg(test)]
mod tests;
