//! TLS interception mechanics for HTTP access runtimes.
//!
//! The public surface accepts canonical hosts, bounded certificate material,
//! and a neutral signer handle. Concrete TLS, HTTP, asynchronous-runtime, key
//! generation, cache, and storage types remain private implementation details.

mod contracts;
mod generated_storage;
#[cfg(unix)]
mod leaf_storage;
mod manager;
mod standalone;
mod storage;
#[cfg(test)]
mod test_certificates;
mod tls;

pub use contracts::{
    CaIdentity, CaIdentityId, CaSigner, CaSignerFuture, CaSignerHandle, ISSUANCE_BINDING_BYTES,
    IssuedLeafCertificate, LEAF_RENEWAL_WINDOW_SECONDS, LeafSigningRequest,
    MAX_ACTIVE_ISSUANCE_CALLS, MAX_CA_CHAIN_CERTIFICATES, MAX_CA_CHAIN_DER_BYTES,
    MAX_CACHED_IDENTITIES, MAX_CERTIFICATE_DER_BYTES, MAX_CONCURRENT_ISSUANCES,
    MAX_LEAF_BACKDATE_SECONDS, MAX_LEAF_SPKI_DER_BYTES, MAX_LEAF_VALIDITY_SECONDS,
    MAX_SIGNER_CALL_SECONDS, MIN_CACHED_IDENTITIES, MitmAdmissionDenial, MitmAdmissionStage,
    MitmError, MitmLimitingResource, MitmResourceScope, MitmResourceUnit,
};
pub use generated_storage::{GeneratedCertificateAuthority, GeneratedStorageError};
pub use manager::{
    MitmIdentityManager, MitmLimits, MitmServerIdentity, MitmWallClock, SystemMitmWallClock,
};
pub use standalone::{StandaloneCaError, StandaloneCertificateAuthority};
pub use storage::{PrivateStorageRoot, StorageError, TrustedIdentityFiles};
pub use tls::{
    ActivatedStaticTlsIdentity, MAX_STATIC_TLS_IDENTITIES, MAX_STATIC_TLS_SERVER_NAMES,
    MitmTlsAcceptor, MitmTlsError, MitmTlsSession, MitmTlsSniFailure, MitmTlsSniFailurePhase,
    MitmTransport, PreparedConnectTlsAcceptor, StaticTlsAcceptor, StaticTlsIdentity,
    StaticTlsIdentityId,
};
