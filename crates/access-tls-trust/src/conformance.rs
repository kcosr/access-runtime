//! Opt-in deterministic preparation for frozen conformance fixtures.

use std::sync::Arc;

use sha2::{Digest as _, Sha256};

use crate::anchors::CanonicalRoots;
use crate::verifier::prepare_from_roots;
use crate::{
    PreparedTlsClientTrust, TlsClientTrustMode, TlsClientTrustPlan, TlsTrustAuthoredSourceId,
    TlsTrustGeneration, TlsTrustLoadError,
};

const CONFORMANCE_SOURCE_DOMAIN: &[u8] = b"access-tls-trust/conformance-source/v1\0";

/// Prepares one trust mode from deterministic fixture DER without platform or
/// file I/O.
///
/// This function exists only with the `conformance-fixtures` feature. It is not
/// a production loading shortcut: production callers must use
/// [`crate::TlsTrustLoadWorkspace`] and its stable source validation.
///
/// # Errors
///
/// Returns the same fixed material, resource, and plan categories as ordinary
/// trust preparation.
pub fn prepare_tls_client_trust_from_conformance_der(
    mode: TlsClientTrustMode,
    generation: TlsTrustGeneration,
    system_certificates: &[Vec<u8>],
    custom_certificates: &[Vec<u8>],
) -> Result<Arc<PreparedTlsClientTrust>, TlsTrustLoadError> {
    let system = if system_certificates.is_empty() {
        None
    } else {
        Some(CanonicalRoots::system(system_certificates.to_vec())?)
    };
    let custom = if custom_certificates.is_empty() {
        None
    } else {
        Some(CanonicalRoots::custom(custom_certificates.to_vec())?)
    };
    let custom_source = custom.as_ref().map(conformance_source_id);
    let plan = TlsClientTrustPlan::new(mode, custom_source)?;
    prepare_from_roots(&plan, generation, system.as_ref(), custom.as_ref())
}

fn conformance_source_id(roots: &CanonicalRoots) -> TlsTrustAuthoredSourceId {
    let mut digest = Sha256::new();
    digest.update(CONFORMANCE_SOURCE_DOMAIN);
    digest.update(
        u64::try_from(roots.count())
            .expect("bounded fixture root count fits u64")
            .to_be_bytes(),
    );
    for certificate in roots.der() {
        digest.update(
            u64::try_from(certificate.len())
                .expect("bounded fixture DER length fits u64")
                .to_be_bytes(),
        );
        digest.update(certificate);
    }
    TlsTrustAuthoredSourceId(digest.finalize().into())
}
