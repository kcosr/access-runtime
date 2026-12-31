//! Checked, transport-neutral MITM certificate and signer contracts.

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use http_access_types::CanonicalHost;
use rustls_pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use thiserror::Error;
use x509_cert::Version;
use x509_cert::certificate::{CertificateInner, Profile};
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::oid::AssociatedOid;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, InhibitAnyPolicy, KeyUsage,
    KeyUsages, NameConstraints, PolicyConstraints, PolicyMappings, SubjectAltName,
};
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::Time;

/// RFC 5280 certificate decoding that re-encodes validity times exactly as
/// received.
///
/// The default `Rfc5280` profile rewrites pre-2050 `GeneralizedTime` as
/// `UTCTime` when encoding, which would make the exact-DER round trip and the
/// signature check over the encoded TBS reject such certificates.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
struct ExactTimeEncoding;

impl Profile for ExactTimeEncoding {
    fn time_encoding(time: Time) -> x509_cert::der::Result<Time> {
        Ok(time)
    }
}

/// A certificate decoded with [`ExactTimeEncoding`].
type Certificate = CertificateInner<ExactTimeEncoding>;

/// Maximum number of certificates in a CA chain.
pub const MAX_CA_CHAIN_CERTIFICATES: usize = 8;
/// Maximum DER size of one certificate.
pub const MAX_CERTIFICATE_DER_BYTES: usize = 64 * 1024;
/// Maximum aggregate DER size of a CA chain.
pub const MAX_CA_CHAIN_DER_BYTES: usize = 256 * 1024;
/// Maximum DER size of a requested leaf subject public key.
pub const MAX_LEAF_SPKI_DER_BYTES: usize = 8 * 1024;
/// Number of bytes in an issuance request binding.
pub const ISSUANCE_BINDING_BYTES: usize = 32;
/// Maximum leaf validity in seconds.
pub const MAX_LEAF_VALIDITY_SECONDS: i64 = 30 * 24 * 60 * 60;
/// Maximum permitted leaf backdating in seconds.
pub const MAX_LEAF_BACKDATE_SECONDS: i64 = 5 * 60;
/// Renewal window before a leaf or its CA expires, in seconds.
pub const LEAF_RENEWAL_WINDOW_SECONDS: i64 = 60 * 60;
/// Minimum configured identity-cache capacity.
pub const MIN_CACHED_IDENTITIES: usize = 1;
/// Maximum configured identity-cache capacity.
pub const MAX_CACHED_IDENTITIES: usize = 65_536;
/// Maximum number of concurrent distinct-host issuance operations.
pub const MAX_CONCURRENT_ISSUANCES: usize = 16;
/// Maximum number of active or waiting issuance calls.
pub const MAX_ACTIVE_ISSUANCE_CALLS: usize = 4_096;
/// Cooperative elapsed signer-call cap in seconds before a tighter caller deadline.
pub const MAX_SIGNER_CALL_SECONDS: u64 = 30;

/// Stage owning a configured MITM admission limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MitmAdmissionStage {
    /// Preparation or lookup of a server identity before TLS interception.
    IdentityPreparation,
}

/// Configured MITM resource that denied admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MitmLimitingResource {
    /// Active or waiting identity preparation calls.
    ActiveIdentityCalls,
}

/// Scope of a configured MITM admission limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MitmResourceScope {
    /// Process-wide shared MITM capacity.
    Global,
}

/// Unit used by a configured MITM admission limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MitmResourceUnit {
    /// Concurrent operations.
    Operations,
}

/// Sanitized facts captured by a failed configured MITM admission operation.
///
/// This closed contract contains no host, certificate, key, request, identity,
/// listener, peer, or product-policy value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MitmAdmissionDenial {
    stage: MitmAdmissionStage,
    resource: MitmLimitingResource,
    scope: MitmResourceScope,
    current_usage: usize,
    configured_limit: usize,
    requested: usize,
    unit: MitmResourceUnit,
}

impl MitmAdmissionDenial {
    pub(crate) const fn identity_call_capacity(configured_limit: usize) -> Self {
        Self {
            stage: MitmAdmissionStage::IdentityPreparation,
            resource: MitmLimitingResource::ActiveIdentityCalls,
            scope: MitmResourceScope::Global,
            current_usage: configured_limit,
            configured_limit,
            requested: 1,
            unit: MitmResourceUnit::Operations,
        }
    }

    /// Returns the owning admission stage.
    #[must_use]
    pub const fn stage(self) -> MitmAdmissionStage {
        self.stage
    }

    /// Returns the limiting configured resource.
    #[must_use]
    pub const fn resource(self) -> MitmLimitingResource {
        self.resource
    }

    /// Returns the limiting scope.
    #[must_use]
    pub const fn scope(self) -> MitmResourceScope {
        self.scope
    }

    /// Returns usage observed by the failed admission operation.
    #[must_use]
    pub const fn current_usage(self) -> usize {
        self.current_usage
    }

    /// Returns the configured maximum.
    #[must_use]
    pub const fn configured_limit(self) -> usize {
        self.configured_limit
    }

    /// Returns the amount requested by the failed operation.
    #[must_use]
    pub const fn requested(self) -> usize {
        self.requested
    }

    /// Returns the unit for all numeric facts.
    #[must_use]
    pub const fn unit(self) -> MitmResourceUnit {
        self.unit
    }
}

const CA_ID_DOMAIN: &[u8] = b"http-access-mitm-ca-identity-v1\0";
const SERVER_AUTH_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");

/// A sanitized MITM certificate-contract failure.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum MitmError {
    /// A configured MITM limit was outside its fixed accepted range.
    #[error("MITM limit is invalid")]
    InvalidLimits,
    /// A certificate or public-key input was empty or exceeded a fixed bound.
    #[error("certificate input violates a resource bound")]
    ResourceLimit,
    /// Certificate or public-key DER was malformed or had trailing bytes.
    #[error("certificate input is malformed")]
    MalformedCertificate,
    /// A CA chain was not ordered, signed, or rooted as required.
    #[error("CA certificate chain is invalid")]
    InvalidCaChain,
    /// A certificate did not have the required CA or leaf usage profile.
    #[error("certificate profile is invalid")]
    InvalidCertificateProfile,
    /// A requested validity interval was invalid or outside its CA interval.
    #[error("certificate validity is invalid")]
    InvalidValidity,
    /// An issued response did not match the requested CA identity or chain.
    #[error("issued certificate CA identity does not match")]
    CaIdentityMismatch,
    /// An issued response did not match the request binding.
    #[error("issued certificate request binding does not match")]
    RequestBindingMismatch,
    /// An issued leaf did not contain the exact requested DNS name or IP address.
    #[error("issued certificate host identity does not match")]
    HostMismatch,
    /// An issued leaf did not contain the exact requested subject public key.
    #[error("issued certificate public key does not match")]
    PublicKeyMismatch,
    /// An issued leaf was not signed by the configured issuing CA.
    #[error("issued certificate signature is invalid")]
    InvalidLeafSignature,
    /// The signer failed without returning certificate material.
    #[error("CA signer failed")]
    SignerFailed,
    /// A bounded issuance or waiter capacity was exhausted.
    #[error("MITM capacity is exhausted")]
    CapacityExceeded(MitmAdmissionDenial),
    /// A caller, handshake, or signer deadline expired.
    #[error("MITM operation timed out")]
    Timeout,
    /// The MITM manager is shutting down and accepts no new work.
    #[error("MITM manager is shutting down")]
    ShuttingDown,
    /// Wall time rolled back beyond the permitted safety tolerance.
    #[error("wall clock rollback exceeds the safety tolerance")]
    ClockRollback,
    /// A trustworthy wall-clock reading was unavailable.
    #[error("wall clock is unavailable")]
    ClockUnavailable,
    /// Runtime leaf-key generation failed.
    #[error("leaf key generation failed")]
    KeyGenerationFailed,
    /// Standalone CA private-key material was malformed or did not match its certificate.
    #[error("CA private key is invalid")]
    InvalidPrivateKey,
    /// Durable leaf-identity storage failed.
    #[error("MITM identity storage failed")]
    StorageFailed,
}

/// A stable SHA-256 identifier for an exact ordered CA certificate chain.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CaIdentityId([u8; 32]);

impl CaIdentityId {
    /// Returns the stable identifier bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A checked ordered CA certificate chain and its issuing validity interval.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaIdentity {
    id: CaIdentityId,
    certificate_chain_der: Vec<Vec<u8>>,
    not_before_unix_seconds: i64,
    not_after_unix_seconds: i64,
}

impl CaIdentity {
    /// Parses and verifies an ordered issuing-CA-to-root DER chain.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when bounds, DER, CA usages, order, signatures,
    /// or the self-signed root are invalid.
    pub fn from_der_chain(certificate_chain_der: Vec<Vec<u8>>) -> Result<Self, MitmError> {
        check_ca_chain_bounds(&certificate_chain_der)?;
        let certificates = certificate_chain_der
            .iter()
            .map(|der| parse_certificate(der))
            .collect::<Result<Vec<_>, _>>()?;

        let mut constraints = Vec::with_capacity(certificates.len());
        for (index, certificate) in certificates.iter().enumerate() {
            if index + 1 < certificates.len()
                && certificate.tbs_certificate().subject() == certificate.tbs_certificate().issuer()
            {
                return Err(MitmError::InvalidCaChain);
            }
            constraints.push(validate_ca_profile(certificate)?);
        }
        for (subordinate_ca_count, constraints) in constraints.iter().enumerate() {
            if constraints
                .path_len_constraint
                .is_some_and(|path_length| usize::from(path_length) < subordinate_ca_count)
            {
                return Err(MitmError::InvalidCaChain);
            }
        }
        for (index, pair) in certificates.windows(2).enumerate() {
            let certificate = &pair[0];
            let issuer = &pair[1];
            if certificate.tbs_certificate().issuer() != issuer.tbs_certificate().subject()
                || verify_certificate_signature(certificate, &certificate_chain_der[index + 1])
                    .is_err()
            {
                return Err(MitmError::InvalidCaChain);
            }
        }

        let root = certificates.last().ok_or(MitmError::ResourceLimit)?;
        if root.tbs_certificate().issuer() != root.tbs_certificate().subject()
            || verify_certificate_signature(
                root,
                certificate_chain_der
                    .last()
                    .ok_or(MitmError::ResourceLimit)?,
            )
            .is_err()
        {
            return Err(MitmError::InvalidCaChain);
        }

        let not_before_unix_seconds = certificates
            .iter()
            .map(certificate_not_before)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .max()
            .ok_or(MitmError::ResourceLimit)?;
        let not_after_unix_seconds = certificates
            .iter()
            .map(certificate_not_after)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .min()
            .ok_or(MitmError::ResourceLimit)?;
        if not_after_unix_seconds <= not_before_unix_seconds {
            return Err(MitmError::InvalidValidity);
        }

        let id = hash_ca_chain(&certificate_chain_der)?;
        Ok(Self {
            id,
            certificate_chain_der,
            not_before_unix_seconds,
            not_after_unix_seconds,
        })
    }

    /// Returns the stable identity of the exact ordered chain.
    #[must_use]
    pub const fn id(&self) -> CaIdentityId {
        self.id
    }

    /// Returns the exact ordered issuing-CA-to-root DER chain.
    #[must_use]
    pub fn certificate_chain_der(&self) -> &[Vec<u8>] {
        &self.certificate_chain_der
    }

    /// Returns the issuing CA's not-before Unix timestamp.
    #[must_use]
    pub const fn not_before_unix_seconds(&self) -> i64 {
        self.not_before_unix_seconds
    }

    /// Returns the issuing CA's not-after Unix timestamp.
    #[must_use]
    pub const fn not_after_unix_seconds(&self) -> i64 {
        self.not_after_unix_seconds
    }
}

/// A checked request for one CA-signed leaf certificate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeafSigningRequest {
    ca_identity_id: CaIdentityId,
    canonical_host: CanonicalHost,
    leaf_spki_der: Vec<u8>,
    not_before_unix_seconds: i64,
    not_after_unix_seconds: i64,
    request_binding: [u8; ISSUANCE_BINDING_BYTES],
}

impl LeafSigningRequest {
    /// Constructs a bounded request tied to one checked CA identity.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error if the SPKI is malformed or bounded validity
    /// is empty, too long, or outside the issuing CA validity interval.
    pub fn new(
        ca_identity: &CaIdentity,
        canonical_host: CanonicalHost,
        leaf_spki_der: Vec<u8>,
        not_before_unix_seconds: i64,
        not_after_unix_seconds: i64,
        request_binding: [u8; ISSUANCE_BINDING_BYTES],
    ) -> Result<Self, MitmError> {
        validate_spki(&leaf_spki_der)?;
        validate_requested_validity(ca_identity, not_before_unix_seconds, not_after_unix_seconds)?;
        Ok(Self {
            ca_identity_id: ca_identity.id(),
            canonical_host,
            leaf_spki_der,
            not_before_unix_seconds,
            not_after_unix_seconds,
            request_binding,
        })
    }

    /// Returns the exact CA identity requested for signing.
    #[must_use]
    pub const fn ca_identity_id(&self) -> CaIdentityId {
        self.ca_identity_id
    }

    /// Returns the canonical DNS name or IP address requested for the leaf.
    #[must_use]
    pub const fn canonical_host(&self) -> &CanonicalHost {
        &self.canonical_host
    }

    /// Returns the exact requested leaf SPKI DER.
    #[must_use]
    pub fn leaf_spki_der(&self) -> &[u8] {
        &self.leaf_spki_der
    }

    /// Returns the requested not-before Unix timestamp.
    #[must_use]
    pub const fn not_before_unix_seconds(&self) -> i64 {
        self.not_before_unix_seconds
    }

    /// Returns the requested not-after Unix timestamp.
    #[must_use]
    pub const fn not_after_unix_seconds(&self) -> i64 {
        self.not_after_unix_seconds
    }

    /// Returns the exact issuance request binding.
    #[must_use]
    pub const fn request_binding(&self) -> &[u8; ISSUANCE_BINDING_BYTES] {
        &self.request_binding
    }
}

/// A bounded untrusted leaf-certificate response from a CA signer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssuedLeafCertificate {
    ca_identity_id: CaIdentityId,
    leaf_certificate_der: Vec<u8>,
    ca_certificate_chain_der: Vec<Vec<u8>>,
    request_binding: [u8; ISSUANCE_BINDING_BYTES],
}

impl IssuedLeafCertificate {
    /// Constructs a resource-bounded signer response for later validation.
    ///
    /// # Errors
    ///
    /// Returns [`MitmError::ResourceLimit`] for empty or oversized material.
    pub fn new(
        ca_identity_id: CaIdentityId,
        leaf_certificate_der: Vec<u8>,
        ca_certificate_chain_der: Vec<Vec<u8>>,
        request_binding: [u8; ISSUANCE_BINDING_BYTES],
    ) -> Result<Self, MitmError> {
        check_certificate_bound(&leaf_certificate_der)?;
        check_ca_chain_bounds(&ca_certificate_chain_der)?;
        Ok(Self {
            ca_identity_id,
            leaf_certificate_der,
            ca_certificate_chain_der,
            request_binding,
        })
    }

    /// Returns the signer's claimed CA identity.
    #[must_use]
    pub const fn ca_identity_id(&self) -> CaIdentityId {
        self.ca_identity_id
    }

    /// Returns the issued leaf certificate DER.
    #[must_use]
    pub fn leaf_certificate_der(&self) -> &[u8] {
        &self.leaf_certificate_der
    }

    /// Returns the signer's ordered CA certificate chain DER.
    #[must_use]
    pub fn ca_certificate_chain_der(&self) -> &[Vec<u8>] {
        &self.ca_certificate_chain_der
    }

    /// Returns the echoed issuance request binding.
    #[must_use]
    pub const fn request_binding(&self) -> &[u8; ISSUANCE_BINDING_BYTES] {
        &self.request_binding
    }
}

/// A boxed, sendable CA-signing operation.
pub type CaSignerFuture<'a> =
    Pin<Box<dyn Future<Output = Result<IssuedLeafCertificate, MitmError>> + Send + 'a>>;

/// An object-safe asynchronous CA signer.
///
/// Implementations are trusted execution adapters: `sign` and every poll of
/// its returned future must return promptly. The manager bounds elapsed time
/// between asynchronous yield points, but Rust cannot preempt blocking code in
/// an in-process trait implementation. Managed process isolation is a separate
/// product integration responsibility.
pub trait CaSigner: Send + Sync {
    /// Starts one exact, bounded leaf request without blocking the caller.
    fn sign(&self, request: LeafSigningRequest) -> CaSignerFuture<'_>;
}

/// A cloneable handle to an object-safe CA signer.
#[derive(Clone)]
pub struct CaSignerHandle {
    signer: Arc<dyn CaSigner>,
}

impl CaSignerHandle {
    /// Wraps an object-safe signer without exposing CA private-key material.
    #[must_use]
    pub fn new(signer: Arc<dyn CaSigner>) -> Self {
        Self { signer }
    }

    /// Starts one asynchronous signing operation.
    pub fn sign(&self, request: LeafSigningRequest) -> CaSignerFuture<'_> {
        self.signer.sign(request)
    }
}

impl fmt::Debug for CaSignerHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CaSignerHandle(..)")
    }
}

/// Validated leaf facts safe for the manager and TLS implementation to consume.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ValidatedLeafCertificate {
    leaf_certificate_der: Vec<u8>,
    ca_certificate_chain_der: Vec<Vec<u8>>,
    not_before_unix_seconds: i64,
    not_after_unix_seconds: i64,
}

impl ValidatedLeafCertificate {
    pub(crate) fn leaf_certificate_der(&self) -> &[u8] {
        &self.leaf_certificate_der
    }

    pub(crate) fn ca_certificate_chain_der(&self) -> &[Vec<u8>] {
        &self.ca_certificate_chain_der
    }

    pub(crate) const fn not_before_unix_seconds(&self) -> i64 {
        self.not_before_unix_seconds
    }

    pub(crate) const fn not_after_unix_seconds(&self) -> i64 {
        self.not_after_unix_seconds
    }
}

/// Revalidates every untrusted signer response field before use or caching.
pub(crate) fn validate_issued_leaf(
    ca_identity: &CaIdentity,
    request: &LeafSigningRequest,
    issued: &IssuedLeafCertificate,
) -> Result<ValidatedLeafCertificate, MitmError> {
    if request.ca_identity_id() != ca_identity.id()
        || issued.ca_identity_id() != ca_identity.id()
        || issued.ca_certificate_chain_der() != ca_identity.certificate_chain_der()
    {
        return Err(MitmError::CaIdentityMismatch);
    }
    if issued.request_binding() != request.request_binding() {
        return Err(MitmError::RequestBindingMismatch);
    }

    let leaf = parse_certificate(issued.leaf_certificate_der())?;
    let issuing_ca_der = ca_identity
        .certificate_chain_der()
        .first()
        .ok_or(MitmError::InvalidCaChain)?;
    let issuing_ca = parse_certificate(issuing_ca_der)?;
    if leaf.tbs_certificate().issuer() != issuing_ca.tbs_certificate().subject()
        || verify_certificate_signature(&leaf, issuing_ca_der).is_err()
    {
        return Err(MitmError::InvalidLeafSignature);
    }

    validate_leaf_profile(&leaf)?;
    let leaf_spki = leaf
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| MitmError::MalformedCertificate)?;
    if leaf_spki != request.leaf_spki_der() {
        return Err(MitmError::PublicKeyMismatch);
    }
    validate_exact_san(&leaf, request.canonical_host())?;

    let not_before_unix_seconds = certificate_not_before(&leaf)?;
    let not_after_unix_seconds = certificate_not_after(&leaf)?;
    if not_before_unix_seconds != request.not_before_unix_seconds()
        || not_after_unix_seconds != request.not_after_unix_seconds()
        || not_before_unix_seconds < ca_identity.not_before_unix_seconds()
        || not_after_unix_seconds > ca_identity.not_after_unix_seconds()
        || not_after_unix_seconds
            .checked_sub(not_before_unix_seconds)
            .is_none_or(|duration| duration <= 0 || duration > MAX_LEAF_VALIDITY_SECONDS)
    {
        return Err(MitmError::InvalidValidity);
    }

    Ok(ValidatedLeafCertificate {
        leaf_certificate_der: issued.leaf_certificate_der.clone(),
        ca_certificate_chain_der: issued.ca_certificate_chain_der.clone(),
        not_before_unix_seconds,
        not_after_unix_seconds,
    })
}

/// Revalidates a persisted leaf against its canonical host, private-key SPKI,
/// exact CA identity, and encoded validity interval before it reenters a cache.
/// A valid leaf without an authority key identifier must be reissued on demand.
pub(crate) fn validate_persisted_leaf(
    ca_identity: &CaIdentity,
    canonical_host: CanonicalHost,
    leaf_spki_der: Vec<u8>,
    leaf_certificate_der: Vec<u8>,
    ca_certificate_chain_der: Vec<Vec<u8>>,
) -> Result<Option<ValidatedLeafCertificate>, MitmError> {
    let leaf = parse_certificate(&leaf_certificate_der)?;
    let request_binding = [0_u8; ISSUANCE_BINDING_BYTES];
    let request = LeafSigningRequest::new(
        ca_identity,
        canonical_host,
        leaf_spki_der,
        certificate_not_before(&leaf)?,
        certificate_not_after(&leaf)?,
        request_binding,
    )?;
    let issued = IssuedLeafCertificate::new(
        ca_identity.id(),
        leaf_certificate_der,
        ca_certificate_chain_der,
        request_binding,
    )?;
    let validated = validate_issued_leaf(ca_identity, &request, &issued)?;
    let key_id = leaf
        .tbs_certificate()
        .get_extension::<AuthorityKeyIdentifier>()
        .map_err(|_| MitmError::InvalidCertificateProfile)?
        .and_then(|(_, aki)| aki.key_identifier);
    Ok(key_id.is_some_and(|id| !id.is_empty()).then_some(validated))
}

fn parse_certificate(der: &[u8]) -> Result<Certificate, MitmError> {
    let certificate = Certificate::from_der(der).map_err(|_| MitmError::MalformedCertificate)?;
    if certificate.signature_algorithm() != certificate.tbs_certificate().signature()
        || certificate
            .to_der()
            .map_err(|_| MitmError::MalformedCertificate)?
            != der
    {
        return Err(MitmError::MalformedCertificate);
    }
    Ok(certificate)
}

fn validate_spki(der: &[u8]) -> Result<(), MitmError> {
    if der.is_empty() || der.len() > MAX_LEAF_SPKI_DER_BYTES {
        return Err(MitmError::ResourceLimit);
    }
    let spki =
        SubjectPublicKeyInfoOwned::from_der(der).map_err(|_| MitmError::MalformedCertificate)?;
    if spki.to_der().map_err(|_| MitmError::MalformedCertificate)? != der {
        return Err(MitmError::MalformedCertificate);
    }
    Ok(())
}

fn verify_certificate_signature(
    certificate: &Certificate,
    issuer_der: &[u8],
) -> Result<(), MitmError> {
    let issuer_der = CertificateDer::from(issuer_der);
    let issuer = webpki::EndEntityCert::try_from(&issuer_der)
        .map_err(|_| MitmError::InvalidLeafSignature)?;
    let mut signature_algorithm = certificate
        .signature_algorithm()
        .oid
        .to_der()
        .map_err(|_| MitmError::MalformedCertificate)?;
    if let Some(parameters) = &certificate.signature_algorithm().parameters {
        signature_algorithm.extend(
            parameters
                .to_der()
                .map_err(|_| MitmError::MalformedCertificate)?,
        );
    }
    let signed = certificate
        .tbs_certificate()
        .to_der()
        .map_err(|_| MitmError::MalformedCertificate)?;
    let signature = certificate
        .signature()
        .as_bytes()
        .ok_or(MitmError::InvalidLeafSignature)?;

    webpki::ALL_VERIFICATION_ALGS
        .iter()
        .filter(|algorithm| algorithm.signature_alg_id().as_ref() == signature_algorithm)
        .find_map(|algorithm| issuer.verify_signature(*algorithm, &signed, signature).ok())
        .ok_or(MitmError::InvalidLeafSignature)
}

fn certificate_not_before(certificate: &Certificate) -> Result<i64, MitmError> {
    i64::try_from(
        certificate
            .tbs_certificate()
            .validity()
            .not_before
            .to_unix_duration()
            .as_secs(),
    )
    .map_err(|_| MitmError::InvalidValidity)
}

fn certificate_not_after(certificate: &Certificate) -> Result<i64, MitmError> {
    i64::try_from(
        certificate
            .tbs_certificate()
            .validity()
            .not_after
            .to_unix_duration()
            .as_secs(),
    )
    .map_err(|_| MitmError::InvalidValidity)
}

fn validate_ca_profile(certificate: &Certificate) -> Result<BasicConstraints, MitmError> {
    validate_extension_structure(certificate, &[BasicConstraints::OID, KeyUsage::OID])?;
    reject_unsupported_path_constraints(certificate)?;
    if has_extension(certificate, ExtendedKeyUsage::OID) {
        return Err(MitmError::InvalidCertificateProfile);
    }
    let constraints = certificate
        .tbs_certificate()
        .get_extension::<BasicConstraints>()
        .map_err(|_| MitmError::InvalidCertificateProfile)?
        .ok_or(MitmError::InvalidCertificateProfile)?;
    let usage = certificate
        .tbs_certificate()
        .get_extension::<KeyUsage>()
        .map_err(|_| MitmError::InvalidCertificateProfile)?
        .ok_or(MitmError::InvalidCertificateProfile)?;
    let not_before = certificate_not_before(certificate)?;
    let not_after = certificate_not_after(certificate)?;
    if !constraints.0 || !constraints.1.ca || !usage.0 || !usage.1.key_cert_sign() {
        return Err(MitmError::InvalidCertificateProfile);
    }
    if not_after <= not_before {
        return Err(MitmError::InvalidValidity);
    }
    Ok(constraints.1)
}

fn validate_leaf_profile(certificate: &Certificate) -> Result<(), MitmError> {
    validate_extension_structure(
        certificate,
        &[
            BasicConstraints::OID,
            KeyUsage::OID,
            ExtendedKeyUsage::OID,
            SubjectAltName::OID,
        ],
    )?;
    reject_unsupported_path_constraints(certificate)?;
    let constraints = certificate
        .tbs_certificate()
        .get_extension::<BasicConstraints>()
        .map_err(|_| MitmError::InvalidCertificateProfile)?
        .ok_or(MitmError::InvalidCertificateProfile)?;
    let usage = certificate
        .tbs_certificate()
        .get_extension::<KeyUsage>()
        .map_err(|_| MitmError::InvalidCertificateProfile)?
        .ok_or(MitmError::InvalidCertificateProfile)?;
    let extended_usage = certificate
        .tbs_certificate()
        .get_extension::<ExtendedKeyUsage>()
        .map_err(|_| MitmError::InvalidCertificateProfile)?
        .ok_or(MitmError::InvalidCertificateProfile)?;
    if constraints.1.ca
        || constraints.1.path_len_constraint.is_some()
        || !usage.0
        || usage.1 != KeyUsage(KeyUsages::DigitalSignature.into())
        || extended_usage.1.0.as_slice() != [SERVER_AUTH_OID]
    {
        return Err(MitmError::InvalidCertificateProfile);
    }
    Ok(())
}

fn validate_extension_structure(
    certificate: &Certificate,
    allowed_critical: &[ObjectIdentifier],
) -> Result<(), MitmError> {
    if certificate.tbs_certificate().version() != Version::V3 {
        return Err(MitmError::InvalidCertificateProfile);
    }
    let extensions = certificate
        .tbs_certificate()
        .extensions()
        .ok_or(MitmError::InvalidCertificateProfile)?;
    let mut unique = HashSet::with_capacity(extensions.len());
    for extension in extensions {
        if !unique.insert(extension.extn_id)
            || (extension.critical && !allowed_critical.contains(&extension.extn_id))
        {
            return Err(MitmError::InvalidCertificateProfile);
        }
    }
    Ok(())
}

fn reject_unsupported_path_constraints(certificate: &Certificate) -> Result<(), MitmError> {
    let unsupported = [
        NameConstraints::OID,
        PolicyConstraints::OID,
        InhibitAnyPolicy::OID,
        PolicyMappings::OID,
    ];
    if certificate
        .tbs_certificate()
        .extensions()
        .into_iter()
        .flatten()
        .any(|extension| unsupported.contains(&extension.extn_id))
    {
        return Err(MitmError::InvalidCertificateProfile);
    }
    Ok(())
}

fn has_extension(certificate: &Certificate, oid: ObjectIdentifier) -> bool {
    certificate
        .tbs_certificate()
        .extensions()
        .into_iter()
        .flatten()
        .any(|extension| extension.extn_id == oid)
}

fn validate_exact_san(certificate: &Certificate, host: &CanonicalHost) -> Result<(), MitmError> {
    let names = certificate
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .map_err(|_| MitmError::InvalidCertificateProfile)?
        .ok_or(MitmError::HostMismatch)?;
    if names.1.0.len() != 1 {
        return Err(MitmError::HostMismatch);
    }

    let exact = match (host.as_str().parse::<IpAddr>(), &names.1.0[0]) {
        (Ok(IpAddr::V4(expected)), GeneralName::IpAddress(actual)) => {
            actual.as_bytes() == expected.octets()
        }
        (Ok(IpAddr::V6(expected)), GeneralName::IpAddress(actual)) => {
            actual.as_bytes() == expected.octets()
        }
        (Err(_), GeneralName::DnsName(actual)) => actual.as_str() == host.as_str(),
        _ => false,
    };
    if !exact {
        return Err(MitmError::HostMismatch);
    }
    Ok(())
}

fn validate_requested_validity(
    ca_identity: &CaIdentity,
    not_before_unix_seconds: i64,
    not_after_unix_seconds: i64,
) -> Result<(), MitmError> {
    let duration = not_after_unix_seconds
        .checked_sub(not_before_unix_seconds)
        .ok_or(MitmError::InvalidValidity)?;
    if duration <= 0
        || duration > MAX_LEAF_VALIDITY_SECONDS
        || not_before_unix_seconds < ca_identity.not_before_unix_seconds()
        || not_after_unix_seconds > ca_identity.not_after_unix_seconds()
    {
        return Err(MitmError::InvalidValidity);
    }
    Ok(())
}

fn check_certificate_bound(der: &[u8]) -> Result<(), MitmError> {
    if der.is_empty() || der.len() > MAX_CERTIFICATE_DER_BYTES {
        return Err(MitmError::ResourceLimit);
    }
    Ok(())
}

fn check_ca_chain_bounds(certificate_chain_der: &[Vec<u8>]) -> Result<(), MitmError> {
    if certificate_chain_der.is_empty() || certificate_chain_der.len() > MAX_CA_CHAIN_CERTIFICATES {
        return Err(MitmError::ResourceLimit);
    }
    let mut total = 0_usize;
    let mut unique = HashSet::with_capacity(certificate_chain_der.len());
    for certificate in certificate_chain_der {
        check_certificate_bound(certificate)?;
        if !unique.insert(certificate.as_slice()) {
            return Err(MitmError::InvalidCaChain);
        }
        total = total
            .checked_add(certificate.len())
            .ok_or(MitmError::ResourceLimit)?;
        if total > MAX_CA_CHAIN_DER_BYTES {
            return Err(MitmError::ResourceLimit);
        }
    }
    Ok(())
}

fn hash_ca_chain(certificate_chain_der: &[Vec<u8>]) -> Result<CaIdentityId, MitmError> {
    let mut hasher = Sha256::new();
    hasher.update(CA_ID_DOMAIN);
    hasher.update(
        u64::try_from(certificate_chain_der.len())
            .map_err(|_| MitmError::ResourceLimit)?
            .to_be_bytes(),
    );
    for certificate in certificate_chain_der {
        hasher.update(
            u64::try_from(certificate.len())
                .map_err(|_| MitmError::ResourceLimit)?
                .to_be_bytes(),
        );
        hasher.update(certificate);
    }
    Ok(CaIdentityId(hasher.finalize().into()))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use http_access_types::CanonicalHost;

    use super::{
        CaIdentity, CaSigner, CaSignerFuture, CaSignerHandle, ISSUANCE_BINDING_BYTES,
        IssuedLeafCertificate, LeafSigningRequest, MAX_CA_CHAIN_CERTIFICATES,
        MAX_CERTIFICATE_DER_BYTES, MitmError, validate_issued_leaf, validate_persisted_leaf,
    };
    use crate::manager::{MitmIdentityManager, MitmLimits};
    use crate::test_certificates::{
        TestCaMutation, TestCertificateAuthority, TestLeafKey, TestLeafProfile,
    };

    const NOT_BEFORE: i64 = 1_735_689_600;
    const NOT_AFTER: i64 = 1_736_899_200;
    const CA_NOT_BEFORE: i64 = 1_577_836_800;
    const CA_NOT_AFTER: i64 = 2_208_988_800;
    const EARLY_ROOT_NOT_AFTER: i64 = 1_893_456_000;

    struct RejectingSigner;

    impl CaSigner for RejectingSigner {
        fn sign(&self, _request: LeafSigningRequest) -> CaSignerFuture<'_> {
            Box::pin(async { Err(MitmError::SignerFailed) })
        }
    }

    fn test_ca(common_name: &str) -> TestCertificateAuthority {
        TestCertificateAuthority::root(common_name, CA_NOT_BEFORE, CA_NOT_AFTER)
    }

    fn test_ca_chain() -> TestCertificateAuthority {
        let root =
            TestCertificateAuthority::root("chain root CA", CA_NOT_BEFORE, EARLY_ROOT_NOT_AFTER);
        TestCertificateAuthority::issuing_ca(&root, "chain issuing CA", CA_NOT_BEFORE, CA_NOT_AFTER)
    }

    fn request(
        ca: &TestCertificateAuthority,
        host: &str,
        key: &TestLeafKey,
        binding: [u8; ISSUANCE_BINDING_BYTES],
    ) -> LeafSigningRequest {
        LeafSigningRequest::new(
            ca.identity(),
            CanonicalHost::new(host).expect("canonical host"),
            key.spki_der().to_vec(),
            NOT_BEFORE,
            NOT_AFTER,
            binding,
        )
        .expect("valid request")
    }

    fn issue(
        ca: &TestCertificateAuthority,
        host: &str,
        key: &TestLeafKey,
        request: &LeafSigningRequest,
        profile: TestLeafProfile,
        not_before: i64,
        not_after: i64,
    ) -> IssuedLeafCertificate {
        let certificate = ca.sign_leaf_der(
            key.spki_der(),
            &CanonicalHost::new(host).expect("canonical issued host"),
            not_before,
            not_after,
            profile,
        );
        IssuedLeafCertificate::new(
            ca.identity().id(),
            certificate,
            ca.certificate_chain_der().to_vec(),
            *request.request_binding(),
        )
        .expect("bounded issued leaf")
    }

    #[test]
    fn managed_constructor_has_no_standalone_storage_or_key_path() {
        let constructor: fn(CaIdentity, CaSignerHandle, MitmLimits) -> MitmIdentityManager =
            MitmIdentityManager::new_managed;
        let handle = CaSignerHandle::new(Arc::new(RejectingSigner));
        let ca_identity = test_ca("managed constructor CA").identity().clone();
        let _manager = constructor(
            ca_identity,
            handle.clone(),
            MitmLimits::new(1).expect("minimum managed cache"),
        );

        assert_eq!(format!("{handle:?}"), "CaSignerHandle(..)");
        assert_eq!(Arc::strong_count(&handle.signer), 2);
    }

    #[test]
    fn canonical_sni_dns_and_ip_identity_are_single_source() {
        let ca = test_ca("canonical source CA");
        for host in ["example.test", "192.0.2.1", "2001:db8::1"] {
            let key = TestLeafKey::generate();
            let request = request(&ca, host, &key, [1; ISSUANCE_BINDING_BYTES]);
            let issued = issue(
                &ca,
                host,
                &key,
                &request,
                TestLeafProfile::Server,
                NOT_BEFORE,
                NOT_AFTER,
            );
            let validated = validate_issued_leaf(ca.identity(), &request, &issued)
                .expect("exact canonical identity validates");
            assert_eq!(validated.not_before_unix_seconds(), NOT_BEFORE);
            assert_eq!(validated.not_after_unix_seconds(), NOT_AFTER);
            assert_eq!(
                validated.leaf_certificate_der(),
                issued.leaf_certificate_der()
            );
            assert_eq!(
                validated.ca_certificate_chain_der(),
                issued.ca_certificate_chain_der()
            );
        }
    }

    #[test]
    fn persisted_leaf_without_authority_key_identifier_is_checked_but_not_reused() {
        let ca = test_ca("persisted leaf CA");
        let key = TestLeafKey::generate();
        let leaf =
            ca.sign_leaf_der_for_dns_names(key.spki_der(), &["cached.test"], NOT_BEFORE, NOT_AFTER);
        let recover = |host: &str| {
            validate_persisted_leaf(
                ca.identity(),
                CanonicalHost::new(host).expect("canonical host"),
                key.spki_der().to_vec(),
                leaf.clone(),
                ca.certificate_chain_der().to_vec(),
            )
        };
        assert_eq!(recover("cached.test"), Ok(None));
        assert_eq!(recover("wrong.test"), Err(MitmError::HostMismatch));
    }

    #[test]
    fn signer_response_rejects_wrong_spki_or_san() {
        let ca = test_ca("SPKI CA");
        let leaf_key = TestLeafKey::generate();
        let other_key = TestLeafKey::generate();
        let wrong_key_request =
            request(&ca, "example.test", &other_key, [2; ISSUANCE_BINDING_BYTES]);
        let wrong_key = issue(
            &ca,
            "example.test",
            &leaf_key,
            &wrong_key_request,
            TestLeafProfile::Server,
            NOT_BEFORE,
            NOT_AFTER,
        );
        assert_eq!(
            validate_issued_leaf(ca.identity(), &wrong_key_request, &wrong_key),
            Err(MitmError::PublicKeyMismatch)
        );

        let wrong_san_request =
            request(&ca, "example.test", &leaf_key, [3; ISSUANCE_BINDING_BYTES]);
        let wrong_san = issue(
            &ca,
            "other.test",
            &leaf_key,
            &wrong_san_request,
            TestLeafProfile::Server,
            NOT_BEFORE,
            NOT_AFTER,
        );
        assert_eq!(
            validate_issued_leaf(ca.identity(), &wrong_san_request, &wrong_san),
            Err(MitmError::HostMismatch)
        );
    }

    #[test]
    fn signer_response_rejects_foreign_issuer_or_ca_identity() {
        let ca = test_ca("expected CA");
        let foreign = test_ca("foreign CA");
        let leaf_key = TestLeafKey::generate();
        let request = request(&ca, "example.test", &leaf_key, [4; ISSUANCE_BINDING_BYTES]);
        let foreign_certificate = foreign.sign_leaf_der(
            leaf_key.spki_der(),
            request.canonical_host(),
            NOT_BEFORE,
            NOT_AFTER,
            TestLeafProfile::Server,
        );
        let foreign_issuer = IssuedLeafCertificate::new(
            ca.identity().id(),
            foreign_certificate,
            ca.certificate_chain_der().to_vec(),
            *request.request_binding(),
        )
        .expect("bounded response");
        assert_eq!(
            validate_issued_leaf(ca.identity(), &request, &foreign_issuer),
            Err(MitmError::InvalidLeafSignature)
        );

        let valid_certificate = ca.sign_leaf_der(
            leaf_key.spki_der(),
            request.canonical_host(),
            NOT_BEFORE,
            NOT_AFTER,
            TestLeafProfile::Server,
        );
        let wrong_identity = IssuedLeafCertificate::new(
            foreign.identity().id(),
            valid_certificate,
            ca.certificate_chain_der().to_vec(),
            *request.request_binding(),
        )
        .expect("bounded response");
        assert_eq!(
            validate_issued_leaf(ca.identity(), &request, &wrong_identity),
            Err(MitmError::CaIdentityMismatch)
        );
    }

    #[test]
    fn signer_response_rejects_leaf_ca_constraints_or_key_usage() {
        let ca = test_ca("profile CA");
        let leaf_key = TestLeafKey::generate();
        let request = request(&ca, "example.test", &leaf_key, [5; ISSUANCE_BINDING_BYTES]);

        let invalid_ca = issue(
            &ca,
            "example.test",
            &leaf_key,
            &request,
            TestLeafProfile::Ca,
            NOT_BEFORE,
            NOT_AFTER,
        );
        assert_eq!(
            validate_issued_leaf(ca.identity(), &request, &invalid_ca),
            Err(MitmError::InvalidCertificateProfile)
        );

        let invalid_usage = issue(
            &ca,
            "example.test",
            &leaf_key,
            &request,
            TestLeafProfile::KeyCertSign,
            NOT_BEFORE,
            NOT_AFTER,
        );
        assert_eq!(
            validate_issued_leaf(ca.identity(), &request, &invalid_usage),
            Err(MitmError::InvalidCertificateProfile)
        );

        for profile in [
            TestLeafProfile::CrlSign,
            TestLeafProfile::ExtraExtendedUsage,
            TestLeafProfile::UnknownCritical,
            TestLeafProfile::Version2,
        ] {
            let hostile = issue(
                &ca,
                "example.test",
                &leaf_key,
                &request,
                profile,
                NOT_BEFORE,
                NOT_AFTER,
            );
            assert_eq!(
                validate_issued_leaf(ca.identity(), &request, &hostile),
                Err(MitmError::InvalidCertificateProfile),
                "accepted hostile leaf profile {profile:?}"
            );
        }
    }

    #[test]
    fn ca_identity_rejects_constraints_criticality_versions_and_redundancy() {
        let root = test_ca("hostile profile root");
        for mutation in [
            TestCaMutation::NameConstraint,
            TestCaMutation::UnknownCritical,
            TestCaMutation::NoncriticalBasicConstraints,
            TestCaMutation::DuplicateBasicConstraints,
            TestCaMutation::Version2,
        ] {
            assert_eq!(
                CaIdentity::from_der_chain(vec![root.mutated_root_der(mutation)]),
                Err(MitmError::InvalidCertificateProfile),
                "accepted hostile CA mutation {mutation:?}"
            );
        }

        assert_eq!(
            CaIdentity::from_der_chain(
                root.path_length_violating_chain_der(CA_NOT_BEFORE, EARLY_ROOT_NOT_AFTER)
            ),
            Err(MitmError::InvalidCaChain)
        );
        assert_eq!(
            CaIdentity::from_der_chain(vec![
                root.certificate_der().to_vec(),
                root.certificate_der().to_vec(),
            ]),
            Err(MitmError::InvalidCaChain)
        );
    }

    #[test]
    fn ca_identity_preserves_received_validity_time_encoding() {
        let root = test_ca("generalized time root");
        let generalized = root.generalized_time_root_der();
        assert_ne!(generalized, root.certificate_der());
        let identity = CaIdentity::from_der_chain(vec![generalized.clone()])
            .expect("pre-2050 GeneralizedTime validity remains accepted");
        assert_eq!(identity.certificate_chain_der(), [generalized]);
        assert_eq!(identity.not_before_unix_seconds(), CA_NOT_BEFORE);
        assert_eq!(identity.not_after_unix_seconds(), CA_NOT_AFTER);
    }

    #[test]
    fn signer_response_rejects_invalid_validity_window() {
        let ca = test_ca("validity CA");
        let leaf_key = TestLeafKey::generate();
        assert_eq!(
            LeafSigningRequest::new(
                ca.identity(),
                CanonicalHost::new("example.test").expect("canonical host"),
                leaf_key.spki_der().to_vec(),
                NOT_BEFORE,
                NOT_BEFORE,
                [6; ISSUANCE_BINDING_BYTES],
            ),
            Err(MitmError::InvalidValidity)
        );

        let request = request(&ca, "example.test", &leaf_key, [7; ISSUANCE_BINDING_BYTES]);
        let issued = issue(
            &ca,
            "example.test",
            &leaf_key,
            &request,
            TestLeafProfile::Server,
            NOT_BEFORE,
            NOT_AFTER + 24 * 60 * 60,
        );
        assert_eq!(
            validate_issued_leaf(ca.identity(), &request, &issued),
            Err(MitmError::InvalidValidity)
        );

        let chain = test_ca_chain();
        let chain_key = TestLeafKey::generate();
        assert_eq!(
            chain.identity().not_after_unix_seconds(),
            EARLY_ROOT_NOT_AFTER
        );
        assert_eq!(
            LeafSigningRequest::new(
                chain.identity(),
                CanonicalHost::new("example.test").expect("canonical host"),
                chain_key.spki_der().to_vec(),
                chain.identity().not_after_unix_seconds() - 10,
                chain.identity().not_after_unix_seconds() + 1,
                [11; ISSUANCE_BINDING_BYTES],
            ),
            Err(MitmError::InvalidValidity)
        );
    }

    #[test]
    fn signer_response_rejects_oversized_or_reordered_chain() {
        let ca = test_ca_chain();
        let leaf_key = TestLeafKey::generate();
        let request = request(&ca, "example.test", &leaf_key, [8; ISSUANCE_BINDING_BYTES]);
        assert_eq!(
            IssuedLeafCertificate::new(
                ca.identity().id(),
                vec![0; MAX_CERTIFICATE_DER_BYTES + 1],
                ca.certificate_chain_der().to_vec(),
                *request.request_binding(),
            ),
            Err(MitmError::ResourceLimit)
        );
        assert_eq!(
            IssuedLeafCertificate::new(
                ca.identity().id(),
                vec![1],
                vec![vec![1]; MAX_CA_CHAIN_CERTIFICATES + 1],
                *request.request_binding(),
            ),
            Err(MitmError::ResourceLimit)
        );

        let valid = issue(
            &ca,
            "example.test",
            &leaf_key,
            &request,
            TestLeafProfile::Server,
            NOT_BEFORE,
            NOT_AFTER,
        );
        let mut reversed_chain = ca.certificate_chain_der().to_vec();
        reversed_chain.reverse();
        let reordered = IssuedLeafCertificate::new(
            ca.identity().id(),
            valid.leaf_certificate_der().to_vec(),
            reversed_chain,
            *request.request_binding(),
        )
        .expect("bounded altered chain");
        assert_eq!(
            validate_issued_leaf(ca.identity(), &request, &reordered),
            Err(MitmError::CaIdentityMismatch)
        );
    }

    #[test]
    fn signer_response_rejects_replayed_or_late_binding() {
        let ca = test_ca("binding CA");
        let leaf_key = TestLeafKey::generate();
        let first = request(&ca, "example.test", &leaf_key, [9; ISSUANCE_BINDING_BYTES]);
        let issued = issue(
            &ca,
            "example.test",
            &leaf_key,
            &first,
            TestLeafProfile::Server,
            NOT_BEFORE,
            NOT_AFTER,
        );
        let later = request(&ca, "example.test", &leaf_key, [10; ISSUANCE_BINDING_BYTES]);
        assert_eq!(
            validate_issued_leaf(ca.identity(), &later, &issued),
            Err(MitmError::RequestBindingMismatch)
        );
    }
}
