//! Private P-256 certificate-authority mechanics for standalone deployments.

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use http_access_types::CanonicalHost;
use p256::SecretKey;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::elliptic_curve::Generate as _;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rand::TryRng as _;
use rand::rngs::SysRng;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{self, Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::asn1::{Ia5String, ObjectIdentifier};
use x509_cert::der::referenced::OwnedToRef as _;
use x509_cert::der::{DateTime, Decode, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
    SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoRef;
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, SubjectPublicKeyInfo};
use zeroize::{Zeroize, Zeroizing};

use crate::contracts::{
    CaIdentity, CaSigner, CaSignerFuture, CaSignerHandle, IssuedLeafCertificate,
    LeafSigningRequest, MitmError,
};
#[cfg(unix)]
use crate::leaf_storage::{LeafStorageActivation, validate_only};
use crate::manager::{MitmIdentityManager, MitmLimits};
#[cfg(unix)]
use crate::manager::{MitmWallClock, SystemMitmWallClock};
use crate::storage::{StorageError, TrustedIdentityFiles};

const GENERATED_CA_COMMON_NAME: &str = "CN=http-access-mitm standalone CA";
const LEAF_COMMON_NAME: &str = "CN=http-access-mitm server leaf";
const GENERATED_CA_VALIDITY_SECONDS: i64 = 10 * 365 * 24 * 60 * 60;
const GENERATED_CA_BACKDATE_SECONDS: i64 = 5 * 60;
const RANDOM_SERIAL_BYTES: usize = 16;
const SERVER_AUTH_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
const CERTIFICATE_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
const CERTIFICATE_END: &[u8] = b"-----END CERTIFICATE-----";
const PRIVATE_KEY_BEGIN: &[u8] = concat!("-----BEGIN PRIVATE ", "KEY-----").as_bytes();
const PRIVATE_KEY_END: &[u8] = b"-----END PRIVATE KEY-----";

/// A sanitized standalone certificate-authority construction failure.
#[derive(Clone, Debug, Eq, thiserror::Error, PartialEq)]
pub enum StandaloneCaError {
    /// Trusted path acquisition or bounded handle reading failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// A PEM container was malformed, ambiguous, or used an unsupported label.
    #[error("standalone CA PEM material is invalid")]
    InvalidPem,
    /// The decoded CA chain, key, or key-to-certificate binding was invalid.
    #[error(transparent)]
    Certificate(#[from] MitmError),
}

/// An explicit `StandaloneTrusted` CA with no public private-key accessor.
#[derive(Clone)]
pub struct StandaloneCertificateAuthority {
    signer: Arc<StandaloneCaSigner>,
}

impl StandaloneCertificateAuthority {
    /// Loads and cryptographically matches a retained trusted file pair.
    ///
    /// The certificate container must contain only an ordered PEM certificate
    /// chain. The key container must contain exactly one unencrypted P-256
    /// PKCS#8 `PRIVATE KEY` block.
    ///
    /// # Errors
    ///
    /// Returns a sanitized storage, PEM, certificate-profile, or key mismatch
    /// error.
    pub fn from_files(files: TrustedIdentityFiles) -> Result<Self, StandaloneCaError> {
        let (certificate_pem, private_key_pem) = files.read_bounded()?;
        let certificate_chain_der = parse_certificate_chain_pem(&certificate_pem)?;
        let private_key_der = parse_private_key_pem(&private_key_pem)?;
        let signer = StandaloneCaSigner::from_der(certificate_chain_der, &private_key_der)?;
        Ok(Self {
            signer: Arc::new(signer),
        })
    }

    /// Returns the exact checked issuing-CA-to-root identity.
    #[must_use]
    pub fn ca_identity(&self) -> &CaIdentity {
        self.signer.ca_identity()
    }

    /// Returns a neutral signer handle without exposing CA private-key material.
    #[must_use]
    pub fn signer_handle(&self) -> CaSignerHandle {
        self.signer.handle()
    }

    /// Returns a bounded clone of the public issuing-CA-to-root DER chain.
    #[must_use]
    pub fn public_ca_chain_der(&self) -> Vec<Vec<u8>> {
        self.ca_identity().certificate_chain_der().to_vec()
    }

    /// Creates a standalone in-memory leaf manager after validating any
    /// committed leaf state in the supplied private root.
    ///
    /// Newly issued leaf identities are not persisted by this manager.
    ///
    /// # Errors
    ///
    /// Returns a sanitized platform, storage, or recovery error.
    pub fn into_identity_manager(
        self,
        root: &crate::storage::PrivateStorageRoot,
        limits: MitmLimits,
    ) -> Result<MitmIdentityManager, MitmError> {
        #[cfg(unix)]
        {
            validate_only(root, self.ca_identity(), limits.cached_identities())?;
            Ok(MitmIdentityManager::new_managed(
                self.ca_identity().clone(),
                self.signer_handle(),
                limits,
            ))
        }
        #[cfg(not(unix))]
        {
            let _ = (self, root, limits);
            Err(MitmError::StorageFailed)
        }
    }

    /// Creates a standalone manager that durably persists newly issued leaf
    /// identities in the supplied private root.
    ///
    /// # Errors
    ///
    /// Returns a sanitized platform, storage, recovery, worker, or clock error.
    pub fn into_persisting_identity_manager(
        self,
        root: &crate::storage::PrivateStorageRoot,
        limits: MitmLimits,
    ) -> Result<MitmIdentityManager, MitmError> {
        #[cfg(unix)]
        {
            let clock = Arc::new(SystemMitmWallClock);
            let initial_time = clock.unix_seconds()?;
            let ca_identity = Arc::new(self.ca_identity().clone());
            let activation = LeafStorageActivation::activate(
                root,
                Arc::clone(&ca_identity),
                limits.cached_identities(),
            )?;
            Ok(MitmIdentityManager::new_with_storage(
                (*ca_identity).clone(),
                self.signer_handle(),
                limits,
                clock,
                initial_time,
                activation,
            ))
        }
        #[cfg(not(unix))]
        {
            let _ = (self, root, limits);
            Err(MitmError::StorageFailed)
        }
    }
}

impl std::fmt::Debug for StandaloneCertificateAuthority {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StandaloneCertificateAuthority")
            .field("ca_identity", self.ca_identity())
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

/// The exact standalone certificate profiles.
///
/// Every extension, its order, and its criticality are listed explicitly so
/// X.509 builder defaults cannot change the meaning of issued certificates.
enum StandaloneProfile<'a> {
    /// A self-signed CA: a non-critical subject key identifier (SHA-1 of the
    /// public key), critical `cA` basic constraints without a path length, and
    /// critical keyCertSign and cRLSign key usage.
    GeneratedCa { subject: Name },
    /// A server leaf with a non-critical authority key identifier, critical
    /// `cA=false` basic constraints, critical digitalSignature key usage,
    /// critical serverAuth extended key usage, and a non-critical subject
    /// alternative name holding exactly the host.
    ServerLeaf {
        issuer: &'a Name,
        authority_key_identifier: &'a AuthorityKeyIdentifier,
        subject: Name,
        host: GeneralName,
    },
}

impl BuilderProfile for StandaloneProfile<'_> {
    fn get_issuer(&self, subject: &Name) -> Name {
        match self {
            Self::GeneratedCa { .. } => subject.clone(),
            Self::ServerLeaf { issuer, .. } => (*issuer).clone(),
        }
    }

    fn get_subject(&self) -> Name {
        match self {
            Self::GeneratedCa { subject } | Self::ServerLeaf { subject, .. } => subject.clone(),
        }
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> builder::Result<Vec<Extension>> {
        let subject = tbs.subject();
        let extensions = match self {
            Self::GeneratedCa { .. } => Vec::from([
                (false, &SubjectKeyIdentifier::try_from(spk)?).to_extension(subject, &[])?,
                (
                    true,
                    &BasicConstraints {
                        ca: true,
                        path_len_constraint: None,
                    },
                )
                    .to_extension(subject, &[])?,
                (true, &KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign))
                    .to_extension(subject, &[])?,
            ]),
            Self::ServerLeaf {
                authority_key_identifier,
                host,
                ..
            } => Vec::from([
                (false, *authority_key_identifier).to_extension(subject, &[])?,
                (
                    true,
                    &BasicConstraints {
                        ca: false,
                        path_len_constraint: None,
                    },
                )
                    .to_extension(subject, &[])?,
                (true, &KeyUsage(KeyUsages::DigitalSignature.into())).to_extension(subject, &[])?,
                (true, &ExtendedKeyUsage(Vec::from([SERVER_AUTH_OID])))
                    .to_extension(subject, &[])?,
                (false, &SubjectAltName(Vec::from([host.clone()]))).to_extension(subject, &[])?,
            ]),
        };
        Ok(extensions)
    }
}

pub(crate) struct GeneratedCaMaterial {
    pub(crate) certificate_chain_der: Vec<Vec<u8>>,
    pub(crate) private_key_pkcs8_der: Zeroizing<Box<[u8]>>,
}

pub(crate) struct StandaloneCaSigner {
    ca_identity: CaIdentity,
    issuer: Name,
    authority_key_identifier: AuthorityKeyIdentifier,
    signing_key: SigningKey,
}

impl StandaloneCaSigner {
    pub(crate) fn from_der(
        certificate_chain_der: Vec<Vec<u8>>,
        private_key_pkcs8_der: &[u8],
    ) -> Result<Self, MitmError> {
        let ca_identity = CaIdentity::from_der_chain(certificate_chain_der)?;
        let issuer_certificate = Certificate::from_der(
            ca_identity
                .certificate_chain_der()
                .first()
                .ok_or(MitmError::InvalidCaChain)?,
        )
        .map_err(|_| MitmError::MalformedCertificate)?;
        let secret_key = SecretKey::from_pkcs8_der(private_key_pkcs8_der)
            .map_err(|_| MitmError::InvalidPrivateKey)?;
        let signing_key = SigningKey::from(secret_key);
        let key_spki = SubjectPublicKeyInfo::from_key(signing_key.verifying_key())
            .map_err(|_| MitmError::InvalidPrivateKey)?
            .to_der()
            .map_err(|_| MitmError::InvalidPrivateKey)?;
        let issuer = issuer_certificate.tbs_certificate();
        let certificate_spki = issuer
            .subject_public_key_info()
            .to_der()
            .map_err(|_| MitmError::MalformedCertificate)?;
        if key_spki != certificate_spki {
            return Err(MitmError::InvalidPrivateKey);
        }

        // RFC 5280 §4.2.1.2 requires the issuing CA's actual identifier.
        // A file-backed CA may use a different derivation than our generated CA.
        let authority_key_identifier = match issuer
            .get_extension::<SubjectKeyIdentifier>()
            .map_err(|_| MitmError::InvalidCertificateProfile)?
        {
            Some((_, id)) if id.0.is_empty() => return Err(MitmError::InvalidCertificateProfile),
            Some((_, id)) => AuthorityKeyIdentifier {
                key_identifier: Some(id.0),
                ..Default::default()
            },
            None => {
                AuthorityKeyIdentifier::try_from(issuer.subject_public_key_info().owned_to_ref())
                    .map_err(|_| MitmError::InvalidCertificateProfile)?
            }
        };
        Ok(Self {
            ca_identity,
            issuer: issuer.subject().clone(),
            authority_key_identifier,
            signing_key,
        })
    }

    pub(crate) const fn ca_identity(&self) -> &CaIdentity {
        &self.ca_identity
    }

    pub(crate) fn handle(self: &Arc<Self>) -> CaSignerHandle {
        CaSignerHandle::new(Arc::clone(self) as Arc<dyn CaSigner>)
    }

    fn issue(&self, request: &LeafSigningRequest) -> Result<IssuedLeafCertificate, MitmError> {
        if request.ca_identity_id() != self.ca_identity.id() {
            return Err(MitmError::CaIdentityMismatch);
        }
        let public_key = SubjectPublicKeyInfo::from_der(request.leaf_spki_der())
            .map_err(|_| MitmError::MalformedCertificate)?;
        let serial_number = random_serial()?;
        let validity = validity(
            request.not_before_unix_seconds(),
            request.not_after_unix_seconds(),
        )?;
        let profile = StandaloneProfile::ServerLeaf {
            issuer: &self.issuer,
            authority_key_identifier: &self.authority_key_identifier,
            subject: fixed_name(LEAF_COMMON_NAME)?,
            host: general_name(request.canonical_host())?,
        };
        let certificate = CertificateBuilder::new(profile, serial_number, validity, public_key)
            .map_err(|_| MitmError::SignerFailed)?
            .build::<_, DerSignature>(&self.signing_key)
            .map_err(|_| MitmError::SignerFailed)?;
        let leaf_certificate_der = certificate.to_der().map_err(|_| MitmError::SignerFailed)?;
        IssuedLeafCertificate::new(
            self.ca_identity.id(),
            leaf_certificate_der,
            self.ca_identity.certificate_chain_der().to_vec(),
            *request.request_binding(),
        )
    }
}

impl CaSigner for StandaloneCaSigner {
    fn sign(&self, request: LeafSigningRequest) -> CaSignerFuture<'_> {
        let result = self.issue(&request);
        Box::pin(async move { result })
    }
}

pub(crate) fn generate_ca(now_unix_seconds: i64) -> Result<GeneratedCaMaterial, MitmError> {
    let not_before = now_unix_seconds
        .checked_sub(GENERATED_CA_BACKDATE_SECONDS)
        .ok_or(MitmError::InvalidValidity)?;
    let not_after = now_unix_seconds
        .checked_add(GENERATED_CA_VALIDITY_SECONDS)
        .ok_or(MitmError::InvalidValidity)?;
    let secret_key = SecretKey::try_generate_from_rng(&mut SysRng)
        .map_err(|_| MitmError::KeyGenerationFailed)?;
    let signing_key = SigningKey::from(secret_key);
    let subject = fixed_name(GENERATED_CA_COMMON_NAME)?;
    let public_key = SubjectPublicKeyInfo::from_key(signing_key.verifying_key())
        .map_err(|_| MitmError::KeyGenerationFailed)?;
    let certificate = CertificateBuilder::new(
        StandaloneProfile::GeneratedCa { subject },
        random_serial()?,
        validity(not_before, not_after)?,
        public_key,
    )
    .map_err(|_| MitmError::KeyGenerationFailed)?
    .build::<_, DerSignature>(&signing_key)
    .map_err(|_| MitmError::KeyGenerationFailed)?;
    let certificate_der = certificate
        .to_der()
        .map_err(|_| MitmError::KeyGenerationFailed)?;
    CaIdentity::from_der_chain(vec![certificate_der.clone()])?;
    let private_key = signing_key
        .to_pkcs8_der()
        .map_err(|_| MitmError::KeyGenerationFailed)?;
    let private_key_pkcs8_der = Zeroizing::new(private_key.as_bytes().to_vec().into_boxed_slice());
    Ok(GeneratedCaMaterial {
        certificate_chain_der: vec![certificate_der],
        private_key_pkcs8_der,
    })
}

fn fixed_name(value: &str) -> Result<Name, MitmError> {
    Name::from_str(value).map_err(|_| MitmError::MalformedCertificate)
}

fn random_serial() -> Result<SerialNumber, MitmError> {
    let mut bytes = [0u8; RANDOM_SERIAL_BYTES];
    for _ in 0..16 {
        SysRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| MitmError::KeyGenerationFailed)?;
        if bytes.iter().any(|byte| *byte != 0) {
            return serial_from_bytes(&bytes);
        }
    }
    Err(MitmError::KeyGenerationFailed)
}

fn serial_from_bytes(bytes: &[u8; RANDOM_SERIAL_BYTES]) -> Result<SerialNumber, MitmError> {
    SerialNumber::new(bytes).map_err(|_| MitmError::KeyGenerationFailed)
}

fn validity(
    not_before_unix_seconds: i64,
    not_after_unix_seconds: i64,
) -> Result<Validity, MitmError> {
    if not_before_unix_seconds < 0 || not_after_unix_seconds <= not_before_unix_seconds {
        return Err(MitmError::InvalidValidity);
    }
    Ok(Validity::new(
        unix_time(not_before_unix_seconds)?,
        unix_time(not_after_unix_seconds)?,
    ))
}

/// Encodes a Unix time as `UTCTime` through 2049 and `GeneralizedTime` after.
fn unix_time(unix_seconds: i64) -> Result<Time, MitmError> {
    let unix_seconds = u64::try_from(unix_seconds).map_err(|_| MitmError::InvalidValidity)?;
    DateTime::from_unix_duration(Duration::from_secs(unix_seconds))
        .map(Time::from)
        .map_err(|_| MitmError::InvalidValidity)
}

fn general_name(host: &CanonicalHost) -> Result<GeneralName, MitmError> {
    match host.as_str().parse::<IpAddr>() {
        Ok(ip) => Ok(GeneralName::from(ip)),
        Err(_) => Ia5String::new(host.as_str())
            .map(GeneralName::DnsName)
            .map_err(|_| MitmError::HostMismatch),
    }
}

fn parse_certificate_chain_pem(input: &[u8]) -> Result<Vec<Vec<u8>>, StandaloneCaError> {
    let mut remaining = input;
    let mut certificates = Vec::new();
    while !remaining.trim_ascii().is_empty() {
        let (block, rest) = take_exact_pem_block(remaining, CERTIFICATE_BEGIN, CERTIFICATE_END)?;
        let certificate =
            CertificateDer::from_pem_slice(block).map_err(|_| StandaloneCaError::InvalidPem)?;
        certificates.push(certificate.as_ref().to_vec());
        remaining = rest;
    }
    if certificates.is_empty() {
        return Err(StandaloneCaError::InvalidPem);
    }
    Ok(certificates)
}

fn parse_private_key_pem(input: &[u8]) -> Result<Zeroizing<Vec<u8>>, StandaloneCaError> {
    let (block, rest) = take_exact_pem_block(input, PRIVATE_KEY_BEGIN, PRIVATE_KEY_END)?;
    if !rest.trim_ascii().is_empty() {
        return Err(StandaloneCaError::InvalidPem);
    }
    let mut key =
        PrivatePkcs8KeyDer::from_pem_slice(block).map_err(|_| StandaloneCaError::InvalidPem)?;
    let private_key_der = Zeroizing::new(key.secret_pkcs8_der().to_vec());
    key.zeroize();
    Ok(private_key_der)
}

fn take_exact_pem_block<'a>(
    input: &'a [u8],
    begin: &[u8],
    end: &[u8],
) -> Result<(&'a [u8], &'a [u8]), StandaloneCaError> {
    let trimmed = input.trim_ascii_start();
    if !trimmed.starts_with(begin) {
        return Err(StandaloneCaError::InvalidPem);
    }
    let end_offset = find_subslice(trimmed, end).ok_or(StandaloneCaError::InvalidPem)?;
    let block_end = end_offset
        .checked_add(end.len())
        .ok_or(StandaloneCaError::InvalidPem)?;
    Ok((&trimmed[..block_end], &trimmed[block_end..]))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::fs::{self, OpenOptions};
    #[cfg(unix)]
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    #[cfg(unix)]
    use std::path::{Path, PathBuf};
    #[cfg(unix)]
    use std::sync::atomic::{AtomicU64, Ordering};

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use p256::pkcs8::EncodePublicKey as _;
    use x509_cert::der::asn1::OctetString;
    use x509_cert::der::oid::AssociatedOid as _;

    use super::*;
    use crate::contracts::{ISSUANCE_BINDING_BYTES, validate_issued_leaf};
    use crate::test_certificates::{TestCertificateAuthority, edit_extensions, resign_with};

    const NOW: i64 = 1_735_689_600;
    #[cfg(unix)]
    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    #[cfg(unix)]
    struct TestDirectory(PathBuf);

    #[cfg(unix)]
    impl TestDirectory {
        fn new() -> Self {
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .canonicalize()
                .expect("canonical test temp directory")
                .join(format!(
                    "http-access-mitm-standalone-{}-{sequence}",
                    std::process::id()
                ));
            fs::create_dir(&path).expect("create standalone test directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("secure standalone test directory");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    #[cfg(unix)]
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn request(authority: &StandaloneCaSigner, host: &str) -> LeafSigningRequest {
        let leaf_key = SecretKey::try_generate_from_rng(&mut SysRng).expect("generate leaf key");
        let spki_der = leaf_key
            .public_key()
            .to_public_key_der()
            .expect("encode leaf SPKI")
            .as_bytes()
            .to_vec();
        LeafSigningRequest::new(
            authority.ca_identity(),
            CanonicalHost::new(host).expect("canonical test host"),
            spki_der,
            NOW - 300,
            NOW + 86_400,
            [3; ISSUANCE_BINDING_BYTES],
        )
        .expect("construct signing request")
    }

    #[test]
    fn generated_ca_round_trip_signs_the_strict_leaf_profile() {
        let generated = generate_ca(NOW).expect("generate standalone CA");
        let authority = StandaloneCaSigner::from_der(
            generated.certificate_chain_der.clone(),
            &generated.private_key_pkcs8_der,
        )
        .expect("load generated standalone CA");
        let request = request(&authority, "service.example.test");
        let issued = authority.issue(&request).expect("issue leaf");
        validate_issued_leaf(authority.ca_identity(), &request, &issued)
            .expect("validate issued leaf");
        assert_eq!(
            authority.ca_identity().not_before_unix_seconds(),
            NOW - GENERATED_CA_BACKDATE_SECONDS
        );
        assert_eq!(
            authority.ca_identity().not_after_unix_seconds(),
            NOW + GENERATED_CA_VALIDITY_SECONDS
        );
    }

    fn subject_key_identifier(certificate: &Certificate) -> SubjectKeyIdentifier {
        certificate
            .tbs_certificate()
            .get_extension::<SubjectKeyIdentifier>()
            .expect("decode CA identifier")
            .expect("CA identifier")
            .1
    }

    fn assert_leaf_identifier(signer: &StandaloneCaSigner, expected: &SubjectKeyIdentifier) {
        let issued = signer
            .issue(&request(signer, "service.test"))
            .expect("issue leaf");
        let leaf = Certificate::from_der(issued.leaf_certificate_der()).expect("decode leaf");
        let (critical, aki) = leaf
            .tbs_certificate()
            .get_extension::<AuthorityKeyIdentifier>()
            .expect("decode authority key identifier")
            .expect("leaf authority key identifier");
        assert!(!critical);
        assert_eq!(aki.key_identifier.as_ref(), Some(&expected.0));
    }

    #[test]
    fn standalone_leaf_uses_the_issuer_identifier_or_derives_one_if_absent() {
        let generated = generate_ca(NOW).expect("generate standalone CA");
        let key = SigningKey::from_pkcs8_der(&generated.private_key_pkcs8_der)
            .expect("read CA signing key");
        let ca_der = &generated.certificate_chain_der[0];
        let ca = Certificate::from_der(ca_der).expect("decode CA");
        let derived = subject_key_identifier(&ca);
        let custom = SubjectKeyIdentifier(OctetString::new([0x42; 8]).expect("custom identifier"));
        for (identifier, expected) in [(Some(&custom), &custom), (None, &derived)] {
            let modified_ca = resign_with(ca_der, &key, |tbs| {
                edit_extensions(tbs, |extensions| {
                    extensions.retain(|ext| ext.extn_id != SubjectKeyIdentifier::OID);
                    if let Some(id) = identifier {
                        extensions.push(
                            (false, id)
                                .to_extension(ca.tbs_certificate().subject(), &[])
                                .expect("encode issuer identifier"),
                        );
                    }
                });
            });
            let signer =
                StandaloneCaSigner::from_der(vec![modified_ca], &generated.private_key_pkcs8_der)
                    .expect("load modified CA");
            assert_leaf_identifier(&signer, expected);
        }
    }

    #[test]
    fn standalone_leaf_identifies_the_intermediate_that_signed_it() {
        let root = TestCertificateAuthority::root("test root", NOW - 600, NOW + 100_000);
        let intermediate =
            TestCertificateAuthority::issuing_ca(&root, "issuing CA", NOW - 500, NOW + 90_000);
        let identifier = |ca: &TestCertificateAuthority| {
            subject_key_identifier(&Certificate::from_der(ca.certificate_der()).expect("decode CA"))
        };
        let expected = identifier(&intermediate);
        assert_ne!(expected, identifier(&root));
        assert_leaf_identifier(&intermediate.standalone_signer(), &expected);
    }

    #[test]
    fn standalone_rejects_empty_or_malformed_issuer_key_identifiers() {
        let generated = generate_ca(NOW).expect("generate standalone CA");
        let key = SigningKey::from_pkcs8_der(&generated.private_key_pkcs8_der)
            .expect("read CA signing key");
        // An empty OCTET STRING and a NULL with the wrong DER tag.
        for value in [[0x04, 0x00], [0x05, 0x00]] {
            let ca = resign_with(&generated.certificate_chain_der[0], &key, |tbs| {
                edit_extensions(tbs, |extensions| {
                    let id = extensions
                        .iter_mut()
                        .find(|ext| ext.extn_id == SubjectKeyIdentifier::OID)
                        .expect("generated CA identifier");
                    id.extn_value = OctetString::new(value).expect("wrap invalid identifier");
                });
            });
            assert_eq!(
                StandaloneCaSigner::from_der(vec![ca], &generated.private_key_pkcs8_der).err(),
                Some(MitmError::InvalidCertificateProfile)
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn strict_files_mitm_rejects_missing_and_mismatched_material() {
        let directory = TestDirectory::new();
        assert!(matches!(
            TrustedIdentityFiles::open(
                &directory.path().join("missing-ca.pem"),
                &directory.path().join("missing-key.pem")
            ),
            Err(StorageError::PathUnavailable)
        ));

        let first = generate_ca(NOW).expect("generate first standalone CA");
        let second = generate_ca(NOW + 1).expect("generate second standalone CA");
        let certificate_path = directory.path().join("ca.pem");
        let private_key_path = directory.path().join("ca-key.pem");
        write_material(
            &certificate_path,
            &pem("CERTIFICATE", &first.certificate_chain_der[0]),
            0o644,
        );
        write_material(
            &private_key_path,
            &pem("PRIVATE KEY", &second.private_key_pkcs8_der),
            0o600,
        );
        let files = TrustedIdentityFiles::open(&certificate_path, &private_key_path)
            .expect("open mismatched trusted material");
        assert_eq!(
            StandaloneCertificateAuthority::from_files(files).unwrap_err(),
            StandaloneCaError::Certificate(MitmError::InvalidPrivateKey)
        );
    }

    #[test]
    fn strict_files_mitm_rejects_non_ca_signing_certificate() {
        use crate::test_certificates::{TestCertificateAuthority, TestLeafKey, TestLeafProfile};

        let issuer =
            TestCertificateAuthority::root("non-CA fixture issuer", NOW - 86_400, NOW + 2 * 86_400);
        let key = TestLeafKey::generate();
        let host = CanonicalHost::new("non-ca.test").expect("canonical fixture host");
        let leaf = issuer.sign_leaf_der(
            key.spki_der(),
            &host,
            NOW - 300,
            NOW + 86_400,
            TestLeafProfile::Server,
        );
        assert_eq!(
            StandaloneCaSigner::from_der(vec![leaf], key.pkcs8_der()).err(),
            Some(MitmError::InvalidCertificateProfile)
        );
    }

    #[test]
    #[cfg(unix)]
    fn file_backed_standalone_ca_uses_only_opened_matched_material() {
        let generated = generate_ca(NOW).expect("generate standalone CA");
        let directory = TestDirectory::new();
        let certificate_path = directory.path().join("ca.pem");
        let private_key_path = directory.path().join("ca-key.pem");
        write_material(
            &certificate_path,
            &pem("CERTIFICATE", &generated.certificate_chain_der[0]),
            0o644,
        );
        write_material(
            &private_key_path,
            &pem("PRIVATE KEY", &generated.private_key_pkcs8_der),
            0o600,
        );

        let files = TrustedIdentityFiles::open(&certificate_path, &private_key_path)
            .expect("open hardened file pair");
        let authority = StandaloneCertificateAuthority::from_files(files)
            .expect("load standalone file authority");
        assert_eq!(
            authority.public_ca_chain_der(),
            generated.certificate_chain_der
        );
        assert_eq!(
            format!("{:?}", authority.signer_handle()),
            "CaSignerHandle(..)"
        );
        let debug = format!("{authority:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("PRIVATE KEY"));
    }

    #[test]
    fn standalone_file_ca_rejects_extra_or_non_pkcs8_pem_items() {
        let generated = generate_ca(NOW).expect("generate standalone CA");
        let certificate = pem("CERTIFICATE", &generated.certificate_chain_der[0]);
        let private_key = pem("PRIVATE KEY", &generated.private_key_pkcs8_der);
        assert!(parse_certificate_chain_pem(&certificate).is_ok());
        assert!(parse_private_key_pem(&private_key).is_ok());

        let mut extra_certificate_item = certificate.clone();
        extra_certificate_item.extend_from_slice(
            concat!(
                "\n-----BEGIN PRIVATE ",
                "KEY-----\nAA==\n-----END PRIVATE KEY-----\n"
            )
            .as_bytes(),
        );
        assert_eq!(
            parse_certificate_chain_pem(&extra_certificate_item),
            Err(StandaloneCaError::InvalidPem)
        );
        assert_eq!(
            parse_private_key_pem(&pem("EC PRIVATE KEY", &[1, 2, 3])),
            Err(StandaloneCaError::InvalidPem)
        );
        let mut duplicate_key = private_key.clone();
        duplicate_key.extend_from_slice(&private_key);
        assert_eq!(
            parse_private_key_pem(&duplicate_key),
            Err(StandaloneCaError::InvalidPem)
        );

        let rsa_pkcs8 = [
            0x30, 0x14, 0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
            0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x00,
        ];
        let decoded_rsa = parse_private_key_pem(&pem("PRIVATE KEY", &rsa_pkcs8))
            .expect("decode permitted PKCS#8 container");
        assert_eq!(
            StandaloneCaSigner::from_der(generated.certificate_chain_der, &decoded_rsa).err(),
            Some(MitmError::InvalidPrivateKey)
        );
    }

    /// Generated CA and issued leaf certificate profiles, pinned independently
    /// of the X.509 builder so dependency upgrades cannot change their meaning.
    mod certificate_profile {
        use x509_cert::Version;

        use super::*;

        const ECDSA_WITH_SHA256_DER: &[u8] = &[
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
        ];
        const P256_SPKI_PREFIX: &[u8] = &[
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
        ];
        const P256_PKCS8_PREFIX: &[u8] = &[
            0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
            0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04,
            0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
        ];
        const P256_PKCS8_PUBLIC_KEY_PREFIX: &[u8] = &[0xa1, 0x44, 0x03, 0x42, 0x00, 0x04];
        const SUBJECT_KEY_IDENTIFIER: &str = "2.5.29.14";
        const KEY_USAGE: &str = "2.5.29.15";
        const SUBJECT_ALT_NAME: &str = "2.5.29.17";
        const BASIC_CONSTRAINTS: &str = "2.5.29.19";
        const AUTHORITY_KEY_IDENTIFIER: &str = "2.5.29.35";
        const EXTENDED_KEY_USAGE: &str = "2.5.29.37";
        /// `BasicConstraints { cA TRUE }` with no path length.
        const CA_BASIC_CONSTRAINTS: &[u8] = &[0x30, 0x03, 0x01, 0x01, 0xff];
        /// `BasicConstraints { }`: cA defaults to FALSE and is omitted in DER.
        const LEAF_BASIC_CONSTRAINTS: &[u8] = &[0x30, 0x00];
        /// keyCertSign and cRLSign.
        const CA_KEY_USAGE: &[u8] = &[0x03, 0x02, 0x01, 0x06];
        /// digitalSignature only.
        const LEAF_KEY_USAGE: &[u8] = &[0x03, 0x02, 0x07, 0x80];
        /// id-kp-serverAuth only.
        const LEAF_EXTENDED_KEY_USAGE: &[u8] = &[
            0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
        ];

        type ExtensionFacts = Vec<(String, bool, Vec<u8>)>;

        fn extension_facts(certificate: &Certificate) -> ExtensionFacts {
            certificate
                .tbs_certificate()
                .extensions()
                .expect("certificate extensions")
                .iter()
                .map(|extension| {
                    (
                        extension.extn_id.to_string(),
                        extension.critical,
                        extension.extn_value.as_bytes().to_vec(),
                    )
                })
                .collect()
        }

        fn expected(entries: &[(&str, bool, &[u8])]) -> ExtensionFacts {
            entries
                .iter()
                .map(|(oid, critical, value)| ((*oid).to_owned(), *critical, value.to_vec()))
                .collect()
        }

        /// `Name` with one RDN holding a `UTF8String` `commonName`.
        fn common_name_der(value: &str) -> Vec<u8> {
            let length = u8::try_from(value.len()).expect("short common name");
            assert!(length < 0x75, "single-byte DER lengths only");
            let mut der = vec![
                0x30,
                length + 11,
                0x31,
                length + 9,
                0x30,
                length + 7,
                0x06,
                0x03,
                0x55,
                0x04,
                0x03,
                0x0c,
                length,
            ];
            der.extend_from_slice(value.as_bytes());
            der
        }

        /// RFC 5280 validity: `UTCTime` through 2049, `GeneralizedTime` from 2050.
        fn validity_der(not_before: &str, not_after: &str) -> Vec<u8> {
            let mut times = Vec::new();
            for time in [not_before, not_after] {
                let tag = match time.len() {
                    13 => 0x17,
                    15 => 0x18,
                    _ => panic!("unexpected time encoding {time}"),
                };
                times.push(tag);
                times.push(u8::try_from(time.len()).expect("time length"));
                times.extend_from_slice(time.as_bytes());
            }
            let mut der = vec![0x30, u8::try_from(times.len()).expect("validity length")];
            der.extend_from_slice(&times);
            der
        }

        fn assert_common_shape(certificate: &Certificate) {
            let tbs = certificate.tbs_certificate();
            assert_eq!(tbs.version(), Version::V3);
            assert_eq!(
                certificate
                    .signature_algorithm()
                    .to_der()
                    .expect("encode algorithm"),
                ECDSA_WITH_SHA256_DER
            );
            assert_eq!(
                tbs.signature().to_der().expect("encode TBS algorithm"),
                ECDSA_WITH_SHA256_DER
            );
            assert!(tbs.issuer_unique_id().is_none());
            assert!(tbs.subject_unique_id().is_none());
            let serial = tbs.serial_number().as_bytes();
            assert!(!serial.is_empty() && serial.len() <= RANDOM_SERIAL_BYTES + 1);
            assert!(serial[0] < 0x80, "serial is positive");
            if serial.len() > 1 && serial[0] == 0 {
                assert!(serial[1] >= 0x80, "serial is minimally encoded");
            }
        }

        #[test]
        fn generated_ca_certificate_and_key_profile_is_pinned() {
            for (now, not_before, not_after) in [
                (NOW, "241231235500Z", "341230000000Z"),
                (2_240_611_200, "401231235500Z", "20501230000000Z"),
            ] {
                let generated = generate_ca(now).expect("generate standalone CA");
                assert_eq!(generated.certificate_chain_der.len(), 1);
                let certificate = Certificate::from_der(&generated.certificate_chain_der[0])
                    .expect("decode generated CA");
                assert_common_shape(&certificate);
                let tbs = certificate.tbs_certificate();
                let name = common_name_der("http-access-mitm standalone CA");
                assert_eq!(tbs.subject().to_der().expect("encode subject"), name);
                assert_eq!(tbs.issuer().to_der().expect("encode issuer"), name);
                assert_eq!(
                    tbs.validity().to_der().expect("encode validity"),
                    validity_der(not_before, not_after)
                );

                let spki = tbs
                    .subject_public_key_info()
                    .to_der()
                    .expect("encode CA SPKI");
                assert_eq!(spki.len(), P256_SPKI_PREFIX.len() + 64);
                assert!(spki.starts_with(P256_SPKI_PREFIX));

                let key = generated.private_key_pkcs8_der.as_ref();
                assert_eq!(
                    key.len(),
                    P256_PKCS8_PREFIX.len() + 32 + P256_PKCS8_PUBLIC_KEY_PREFIX.len() + 64
                );
                assert!(key.starts_with(P256_PKCS8_PREFIX));
                let public_key = &key[P256_PKCS8_PREFIX.len() + 32..];
                assert!(public_key.starts_with(P256_PKCS8_PUBLIC_KEY_PREFIX));
                assert_eq!(
                    &public_key[P256_PKCS8_PUBLIC_KEY_PREFIX.len()..],
                    &spki[P256_SPKI_PREFIX.len()..],
                    "PKCS#8 embeds the certificate public key"
                );

                let key_identifier =
                    SubjectKeyIdentifier::try_from(tbs.subject_public_key_info().owned_to_ref())
                        .expect("derive subject key identifier");
                assert_eq!(key_identifier.0.as_bytes().len(), 20, "RFC 5280 method 1");
                let mut subject_key_identifier = vec![0x04, 0x14];
                subject_key_identifier.extend_from_slice(key_identifier.0.as_bytes());
                assert_eq!(
                    extension_facts(&certificate),
                    expected(&[
                        (SUBJECT_KEY_IDENTIFIER, false, &subject_key_identifier),
                        (BASIC_CONSTRAINTS, true, CA_BASIC_CONSTRAINTS),
                        (KEY_USAGE, true, CA_KEY_USAGE),
                    ])
                );
            }
        }

        #[test]
        fn issued_leaf_certificate_profile_is_pinned() {
            let generated = generate_ca(NOW).expect("generate standalone CA");
            let authority = StandaloneCaSigner::from_der(
                generated.certificate_chain_der.clone(),
                &generated.private_key_pkcs8_der,
            )
            .expect("load generated standalone CA");
            let ca = Certificate::from_der(&generated.certificate_chain_der[0])
                .expect("decode generated CA");
            let (_, issuer_key_id) = ca
                .tbs_certificate()
                .get_extension::<SubjectKeyIdentifier>()
                .expect("decode CA subject key identifier")
                .expect("CA subject key identifier");
            // SEQUENCE containing just the implicit [0] keyIdentifier.
            let mut authority_key_identifier = vec![0x30, 0x16, 0x80, 0x14];
            authority_key_identifier.extend_from_slice(issuer_key_id.0.as_bytes());
            let dns = b"service.example.test";
            let mut dns_name = vec![0x30, 0x16, 0x82, 0x14];
            dns_name.extend_from_slice(dns);
            let ipv6_name = [
                0x30, 0x12, 0x87, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0x01,
            ];
            for (host, subject_alt_name) in [
                ("service.example.test", dns_name.as_slice()),
                (
                    "192.0.2.10",
                    &[0x30, 0x06, 0x87, 0x04, 0xc0, 0x00, 0x02, 0x0a],
                ),
                ("2001:db8::1", &ipv6_name),
            ] {
                let request = request(&authority, host);
                let issued = authority.issue(&request).expect("issue leaf");
                let leaf =
                    Certificate::from_der(issued.leaf_certificate_der()).expect("decode leaf");
                assert_common_shape(&leaf);
                let tbs = leaf.tbs_certificate();
                assert_eq!(
                    tbs.issuer().to_der().expect("encode leaf issuer"),
                    ca.tbs_certificate()
                        .subject()
                        .to_der()
                        .expect("encode CA subject")
                );
                assert_eq!(
                    tbs.subject().to_der().expect("encode leaf subject"),
                    common_name_der("http-access-mitm server leaf")
                );
                assert_eq!(
                    tbs.validity().to_der().expect("encode leaf validity"),
                    validity_der("241231235500Z", "250102000000Z")
                );
                assert_eq!(
                    tbs.subject_public_key_info()
                        .to_der()
                        .expect("encode leaf SPKI"),
                    request.leaf_spki_der()
                );
                assert_eq!(
                    extension_facts(&leaf),
                    expected(&[
                        (AUTHORITY_KEY_IDENTIFIER, false, &authority_key_identifier),
                        (BASIC_CONSTRAINTS, true, LEAF_BASIC_CONSTRAINTS),
                        (KEY_USAGE, true, LEAF_KEY_USAGE),
                        (EXTENDED_KEY_USAGE, true, LEAF_EXTENDED_KEY_USAGE),
                        (SUBJECT_ALT_NAME, false, subject_alt_name),
                    ])
                );
            }
        }
    }

    #[test]
    fn generated_ca_serial_preserves_all_128_random_bits() {
        let mut bytes = [0_u8; RANDOM_SERIAL_BYTES];
        bytes[0] = 0x80;
        bytes[RANDOM_SERIAL_BYTES - 1] = 1;
        let serial = serial_from_bytes(&bytes).expect("encode full-width positive serial");
        let mut expected = Vec::with_capacity(RANDOM_SERIAL_BYTES + 1);
        expected.push(0);
        expected.extend_from_slice(&bytes);
        assert_eq!(serial.as_bytes(), expected);
    }

    #[cfg(unix)]
    fn write_material(path: &Path, bytes: &[u8], mode: u32) {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(mode);
        let mut file = options.open(path).expect("create standalone material");
        file.write_all(bytes).expect("write standalone material");
    }

    fn pem(label: &str, der: &[u8]) -> Vec<u8> {
        let encoded = BASE64_STANDARD.encode(der);
        let mut output = format!("-----BEGIN {label}-----\n");
        for line in encoded.as_bytes().chunks(64) {
            output.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
            output.push('\n');
        }
        output.push_str("-----END ");
        output.push_str(label);
        output.push_str("-----\n");
        output.into_bytes()
    }
}
