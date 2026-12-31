//! Product-neutral, bounded TLS client trust preparation.
//!
//! This crate owns immutable client trust generations, stable custom-root
//! acquisition, native-root loading, resource projection, and private Rustls
//! verifier activation. Products retain configuration, deadlines, worker
//! supervision, publication, readiness, and generation retirement.

mod anchors;
#[cfg(feature = "conformance-fixtures")]
mod conformance;
mod contract;
mod projection;
mod source;
#[cfg(test)]
mod tests;
mod verifier;

#[cfg(feature = "conformance-fixtures")]
pub use conformance::prepare_tls_client_trust_from_conformance_der;
pub use contract::{
    PreparedTlsClientTrust, PreparedTlsTrustCandidate, TlsClientTrustMode, TlsClientTrustPlan,
    TlsTrustAuthoredSourceId, TlsTrustBinding, TlsTrustCanonicalSourceId,
    TlsTrustCompatibilityBinding, TlsTrustGeneration, TlsTrustLoadError,
};
pub use projection::{
    CUSTOM_COMPONENT_RETAINED_CEILING, EFFECTIVE_PLAN_CONTROL_BYTES, GENERATION_CONTROL_BYTES,
    MAX_CUSTOM_DER_BYTES, MAX_CUSTOM_PEM_BYTES, MAX_CUSTOM_ROOTS, MAX_DER_CERTIFICATE_BYTES,
    MAX_DISTINCT_AUTHORED_SOURCES, MAX_EFFECTIVE_DER_BYTES, MAX_EFFECTIVE_ROOTS,
    MAX_SYSTEM_DER_BYTES, MAX_SYSTEM_ROOTS, MAX_TLS_TRUST_SOURCE_LOCATOR_BYTES,
    SYSTEM_COMPONENT_RETAINED_CEILING, TRUST_CANDIDATE_DESCRIPTOR_ENVELOPE,
    TRUST_SOURCE_WORKSPACE_CONTROL_BYTES, TlsTrustCandidateProjection, TlsTrustLoadLimits,
    TlsTrustResourceProjection, VERIFIER_COMPONENT_CONTROL_BYTES, WORKSPACE_SCRATCH_BYTES,
};
pub use source::{TlsTrustFileSource, TlsTrustLoadWorkspace, TlsTrustRevalidationProgress};

/// Computes the exact retained projection of prepared trust values.
///
/// Repeated prepared values and verifier components shared through `Arc` are
/// charged once. Independently allocated components remain independently
/// charged even when their certificate material is equal.
///
/// # Errors
///
/// Returns [`TlsTrustLoadError::ResourceLimit`] on aggregate overflow and
/// [`TlsTrustLoadError::Internal`] if prepared state is inconsistent.
pub fn aggregate_tls_client_trust_projection(
    trusts: &[std::sync::Arc<PreparedTlsClientTrust>],
) -> Result<TlsTrustResourceProjection, TlsTrustLoadError> {
    verifier::aggregate_resource_projection(trusts)
}
