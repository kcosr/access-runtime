use std::sync::Arc;

use access_tls_trust::{PreparedTlsClientTrust, TlsClientTrustMode};
use http_access_types::{SnapshotIdentity, StableId, TlsRootsBinding, TlsRootsRef, TlsTrust};
use sha2::{Digest, Sha256};

use crate::RuntimeError;

/// One exact HTTP trust selector bound to immutable prepared client trust.
///
/// The shared trust loader proves that custom material came from the authored
/// source in its preparation plan. This registration is the product-owned
/// boundary that binds that prepared plan to an exact HTTP policy selector.
/// It intentionally does not expose or recompute certificate material.
pub struct TlsTrustRegistration {
    pub(crate) selector: TlsTrust,
    pub(crate) prepared: Arc<PreparedTlsClientTrust>,
}

impl TlsTrustRegistration {
    /// Registers prepared native-system trust.
    ///
    /// # Errors
    ///
    /// Rejects prepared trust in any other mode.
    pub fn system(prepared: Arc<PreparedTlsClientTrust>) -> Result<Self, RuntimeError> {
        Self::without_reference(TlsClientTrustMode::System, TlsTrust::SystemRoots, prepared)
    }

    /// Registers prepared custom trust and derives its exact HTTP selector.
    ///
    /// # Errors
    ///
    /// Rejects prepared trust in any other mode or a zero material version.
    pub fn custom(
        identity: SnapshotIdentity,
        id: StableId,
        version: u64,
        prepared: Arc<PreparedTlsClientTrust>,
    ) -> Result<Self, RuntimeError> {
        Self::with_reference(
            TlsClientTrustMode::Custom,
            identity,
            id,
            version,
            prepared,
            TlsTrust::CustomRoots,
        )
    }

    /// Registers prepared system-plus-custom trust and derives its exact HTTP
    /// selector.
    ///
    /// # Errors
    ///
    /// Rejects prepared trust in any other mode or a zero material version.
    pub fn system_plus_custom(
        identity: SnapshotIdentity,
        id: StableId,
        version: u64,
        prepared: Arc<PreparedTlsClientTrust>,
    ) -> Result<Self, RuntimeError> {
        Self::with_reference(
            TlsClientTrustMode::SystemPlusCustom,
            identity,
            id,
            version,
            prepared,
            TlsTrust::SystemAndCustomRoots,
        )
    }

    /// Registers prepared encryption-only trust.
    ///
    /// # Errors
    ///
    /// Rejects prepared trust in any other mode.
    pub fn insecure(prepared: Arc<PreparedTlsClientTrust>) -> Result<Self, RuntimeError> {
        Self::without_reference(TlsClientTrustMode::Insecure, TlsTrust::Insecure, prepared)
    }

    /// Returns the exact selector derived for this registration.
    #[must_use]
    pub const fn selector(&self) -> &TlsTrust {
        &self.selector
    }

    fn without_reference(
        expected: TlsClientTrustMode,
        selector: TlsTrust,
        prepared: Arc<PreparedTlsClientTrust>,
    ) -> Result<Self, RuntimeError> {
        if prepared.mode() != expected {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self { selector, prepared })
    }

    fn with_reference(
        expected: TlsClientTrustMode,
        identity: SnapshotIdentity,
        id: StableId,
        version: u64,
        prepared: Arc<PreparedTlsClientTrust>,
        selector: impl FnOnce(TlsRootsRef) -> TlsTrust,
    ) -> Result<Self, RuntimeError> {
        if prepared.mode() != expected {
            return Err(RuntimeError::InvalidInput);
        }
        let reference = TlsRootsRef::new(identity, id, version, http_binding(prepared.as_ref()))
            .map_err(|_| RuntimeError::InvalidInput)?;
        Ok(Self {
            selector: selector(reference),
            prepared,
        })
    }
}

const HTTP_TLS_BINDING_DOMAIN: &[u8] = b"http-access-runtime/tls-trust-binding/v1\0";

fn http_binding(prepared: &PreparedTlsClientTrust) -> TlsRootsBinding {
    let mut digest = Sha256::new();
    digest.update(HTTP_TLS_BINDING_DOMAIN);
    digest.update(prepared.binding().as_bytes());
    TlsRootsBinding::from_bytes(digest.finalize().into())
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum TlsTrustKey {
    System,
    Custom {
        id: String,
        version: u64,
        binding: TlsRootsBinding,
    },
    SystemPlusCustom {
        id: String,
        version: u64,
        binding: TlsRootsBinding,
    },
    Insecure,
}

impl TlsTrustKey {
    pub(crate) fn from_selector(selector: &TlsTrust) -> Self {
        match selector {
            TlsTrust::SystemRoots => Self::System,
            TlsTrust::CustomRoots(reference) => Self::Custom {
                id: reference.id().as_str().to_owned(),
                version: reference.version(),
                binding: reference.binding(),
            },
            TlsTrust::SystemAndCustomRoots(reference) => Self::SystemPlusCustom {
                id: reference.id().as_str().to_owned(),
                version: reference.version(),
                binding: reference.binding(),
            },
            TlsTrust::Insecure => Self::Insecure,
        }
    }
}

pub(crate) const fn selector_reference(selector: &TlsTrust) -> Option<&TlsRootsRef> {
    match selector {
        TlsTrust::CustomRoots(reference) | TlsTrust::SystemAndCustomRoots(reference) => {
            Some(reference)
        }
        TlsTrust::SystemRoots | TlsTrust::Insecure => None,
    }
}

#[cfg(test)]
pub(crate) fn test_root_der(alternate: bool) -> Vec<u8> {
    use base64::Engine as _;

    const ONE: &str = "MIIDDTCCAfWgAwIBAgIUUjqEqhnTUSdm+eMykLUC66FL8VIwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLb25lLmV4YW1wbGUwHhcNMjYwNzE2MTcyNDIzWhcNMzYwNzEzMTcyNDIzWjAWMRQwEgYDVQQDDAtvbmUuZXhhbXBsZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALOuKxD2MXscDexEzt44mnFHP02mTFDTrjzYgre0IDiOorxz2eJMPsWw/MM9+MmcLfuHEtVXj4Rgf3bRy+v2e9AZu4Oy6eYwYRfgRAIZfem1dXbtaSdK7kIjjA+IdVqmH0PvO823dwqnVIdFkX6eDBo80+AniY3VAdfimrOehv9krYNB28CEqzykXEKx6WSk4tGEWwRuHFNCPSrkJBaC2LhKqqJ+55N5RuketC+rG7R/zw4qMOs3eo6XJkiYnJDWXwYT7iYnEyU04ZUgeGG88q/VgmELRwXuJlHTeqP+6O80buVWs9hqyjTEGTQ6nj3QEg3iWBIrZRV2XoGWq06oOp8CAwEAAaNTMFEwHQYDVR0OBBYEFLEFbgdZlMqBa4+N7rSNgVA+BE0RMB8GA1UdIwQYMBaAFLEFbgdZlMqBa4+N7rSNgVA+BE0RMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAJiA9ohIgoQDHs5xUbiML1eNBzYOeB2HKag8Rh7mUOZNnfkqMi9MA/AuS6+i4FWLeZ0Iqxn0FIZsgsWEIGB1CCIf571+z7QapR5QU4QpfI09utepUuDP+CkNDyXAcJdyHVlByYJ0QszmZWVPduHlHCo9Qn/l+agGknXOzF9Eamd2+2arm4WgRu6aT2B2SSLNL3aOpCQhtVYpwK8F97pvEdBla/gPVm4Pp+MS15KMCcn0yrOMRKxzeb9J803+xc6fhk6LE3dHJ35hn/U1LxE1YvXXcyZwFtOQ326l4vIbL4Rml/Nx0bcY85NI9Dr4BcrMWAvNw5CmHwqBN4uHkL1Nl3Q=";
    const TWO: &str = "MIIDDTCCAfWgAwIBAgIUWdAQcNvajSf9JvZmdbu9vnoWHxcwDQYJKoZIhvcNAQELBQAwFjEUMBIGA1UEAwwLdHdvLmV4YW1wbGUwHhcNMjYwNzE2MTcyNDIzWhcNMzYwNzEzMTcyNDIzWjAWMRQwEgYDVQQDDAt0d28uZXhhbXBsZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAN441c7hy2H13KGX8oTBxJOVRXhL+YXbGbSqvCVC0fxZosL5OsN+i1xdpsBbWnQbhY74lk+UQyehRQadSTDom2vBKCd8reuGmvzoXd4qXIJPx4DZIpS/DkYJLSRTum3XbokVzVgXhgqnnUGhuzSDGDb4QBgWAt7vVRTpJ95/Qqq3K5n1u8ne/JL03286h93J8OqeaftzG1zQhvnVFx/KsmzKg4lK6X3+Fm3SmRmeuj4JDKhawUOdHrzyKvsTxh6kCK10YOkWdJ7njdlIxRPoHeHUh/3JLckb+pPnrf0/Wfi6xtwJxJQXWizaREZPTeiIVgxUqhA8dFVQU/PvMzpX1wMCAwEAAaNTMFEwHQYDVR0OBBYEFKR81n9fEG8cH9QR67lPtQfOUDHAMB8GA1UdIwQYMBaAFKR81n9fEG8cH9QR67lPtQfOUDHAMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAJV0PGjgJIgqHPRS74AE5Esz62m60USTibZSEiLjpsto//80Z076dL5mRYYRrGeLakADrVQePMvBZfdPAUC33UQ/xZPBLxOcsjEKNmrNCefRm+p9HbcSFVC3zTimgsTL/RXq/onWhjTwQsgQp1X2Nm1DTs0tUVFsWrDigb/AX3HX8vBfD/CT9QvlUWgUEee2LvlB+EPeXMefJpq/l4LAIJ81xvcKkQ0RHtd2iLPPz7TICHVstn37M5wVDACoNzDiqefRD2HdETt+VdZEQ2BRc/kIh7+Fg95doBnykwyMvYZKe+6cj0v7zDCgATBibmr0HBS5/tYoC+bTEshKuPPZYs8=";
    base64::engine::general_purpose::STANDARD
        .decode(if alternate { TWO } else { ONE })
        .expect("fixed TLS-root fixture is valid base64")
}

#[cfg(test)]
pub(crate) fn test_system_registration(
    generation: http_access_types::PolicyGeneration,
) -> TlsTrustRegistration {
    let root = test_root_der(false);
    let prepared = access_tls_trust::prepare_tls_client_trust_from_conformance_der(
        TlsClientTrustMode::System,
        access_tls_trust::TlsTrustGeneration::new(generation.get()).unwrap(),
        std::slice::from_ref(&root),
        &[],
    )
    .unwrap();
    TlsTrustRegistration::system(prepared).unwrap()
}

#[cfg(test)]
pub(crate) fn test_insecure_registration(
    generation: http_access_types::PolicyGeneration,
) -> TlsTrustRegistration {
    let prepared = access_tls_trust::prepare_tls_client_trust_from_conformance_der(
        TlsClientTrustMode::Insecure,
        access_tls_trust::TlsTrustGeneration::new(generation.get()).unwrap(),
        &[],
        &[],
    )
    .unwrap();
    TlsTrustRegistration::insecure(prepared).unwrap()
}
