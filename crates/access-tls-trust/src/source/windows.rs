//! Safe adapter to the private audited Windows source helper.

use std::path::Path;

use access_async_contracts::AccessCancellation;

use super::{
    MAX_AUTHORED_PATH_BYTES, MAX_AUTHORED_PATH_COMPONENTS, MAX_CUSTOM_PEM_BYTES, TlsTrustLoadError,
};

pub(super) struct StableSource {
    authored_locator: Box<[u8]>,
    inner: access_tls_trust_windows::StableSource,
}

impl StableSource {
    pub(super) fn authored_locator(&self) -> &[u8] {
        &self.authored_locator
    }

    pub(super) fn canonical_locator(&self) -> &[u8] {
        self.inner.canonical_locator()
    }
}

impl std::fmt::Debug for StableSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let _ = &self.inner;
        formatter.write_str("StableSource([redacted])")
    }
}

pub(super) fn validated_authored_locator(path: &Path) -> Result<Vec<u8>, TlsTrustLoadError> {
    access_tls_trust_windows::validate_authored_path(
        path,
        MAX_AUTHORED_PATH_BYTES,
        MAX_AUTHORED_PATH_COMPONENTS,
    )
    .map(|validated| validated.locator().to_vec())
    .map_err(map_error)
}

pub(super) fn acquire(
    path: &Path,
    authored_locator: &[u8],
    buffer: &mut Vec<u8>,
    cancellation: &dyn AccessCancellation,
) -> Result<StableSource, TlsTrustLoadError> {
    let inner = access_tls_trust_windows::acquire(
        path,
        MAX_AUTHORED_PATH_BYTES,
        MAX_AUTHORED_PATH_COMPONENTS,
        MAX_CUSTOM_PEM_BYTES,
        buffer,
        || cancellation.is_cancelled(),
    )
    .map_err(map_error)?;
    Ok(StableSource {
        authored_locator: authored_locator.into(),
        inner,
    })
}

pub(super) fn revalidate(
    source: &StableSource,
    cancellation: &dyn AccessCancellation,
) -> Result<(), TlsTrustLoadError> {
    access_tls_trust_windows::revalidate(
        &source.inner,
        MAX_AUTHORED_PATH_BYTES,
        MAX_AUTHORED_PATH_COMPONENTS,
        MAX_CUSTOM_PEM_BYTES,
        || cancellation.is_cancelled(),
    )
    .map_err(map_error)
}

fn map_error(error: access_tls_trust_windows::SourceError) -> TlsTrustLoadError {
    match error {
        access_tls_trust_windows::SourceError::InvalidPath => TlsTrustLoadError::InvalidPlan,
        access_tls_trust_windows::SourceError::ResourceLimit => TlsTrustLoadError::ResourceLimit,
        access_tls_trust_windows::SourceError::Untrusted => TlsTrustLoadError::UntrustedSource,
        access_tls_trust_windows::SourceError::Empty => TlsTrustLoadError::InvalidMaterial,
        access_tls_trust_windows::SourceError::Cancelled => TlsTrustLoadError::Cancelled,
    }
}
