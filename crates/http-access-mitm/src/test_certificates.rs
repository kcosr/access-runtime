//! Pure-Rust X.509 fixtures shared by the MITM unit tests.

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use http_access_types::CanonicalHost;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::elliptic_curve::Generate as _;
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rand::rngs::SysRng;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{self, Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::asn1::{
    Any, BitString, GeneralizedTime, Ia5String, ObjectIdentifier, OctetString,
};
use x509_cert::der::oid::AssociatedOid;
use x509_cert::der::referenced::OwnedToRef as _;
use x509_cert::der::{DateTime, Decode, Encode, Tag, TagNumber, Tagged as _};
use x509_cert::ext::pkix::constraints::name::GeneralSubtree;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
    NameConstraints, SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoRef;
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, SubjectPublicKeyInfo};

use crate::contracts::{CaIdentity, IssuedLeafCertificate, LeafSigningRequest};

const SERVER_AUTH_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
const CLIENT_AUTH_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");
const UNKNOWN_CRITICAL_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.55555.1.1");
static NEXT_SERIAL: AtomicU32 = AtomicU32::new(1);
/// Index of the explicit `[0]` version among decoded `TBSCertificate` fields.
const TBS_VERSION_INDEX: usize = 0;
/// Index of `Validity` among decoded `TBSCertificate` fields with a version.
const TBS_VALIDITY_INDEX: usize = 4;

/// The certificate profile emitted for a test leaf.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TestLeafProfile {
    /// A valid TLS server leaf: CA=false, digitalSignature, and serverAuth.
    Server,
    /// A hostile leaf that asserts CA=true and keyCertSign.
    Ca,
    /// A hostile CA=false leaf that asserts both digitalSignature and keyCertSign.
    KeyCertSign,
    /// A hostile leaf that asserts both digitalSignature and cRLSign.
    CrlSign,
    /// A hostile leaf that adds clientAuth to serverAuth.
    ExtraExtendedUsage,
    /// A hostile leaf with an unknown critical extension.
    UnknownCritical,
    /// A hostile leaf that carries extensions in a V2 certificate.
    Version2,
}

/// A hostile mutation applied to a correctly re-signed root certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TestCaMutation {
    /// Adds a valid DNS name constraint unsupported by the arbitrary-host signer.
    NameConstraint,
    /// Adds an unknown critical extension.
    UnknownCritical,
    /// Makes the mandatory CA basic constraints noncritical.
    NoncriticalBasicConstraints,
    /// Duplicates the basic-constraints extension.
    DuplicateBasicConstraints,
    /// Carries extensions in a V2 certificate.
    Version2,
}

/// A generated P-256 leaf key with SPKI and PKCS#8 encodings.
pub(crate) struct TestLeafKey {
    spki_der: Vec<u8>,
    pkcs8_der: Vec<u8>,
}

impl TestLeafKey {
    /// Generates a fresh P-256 leaf key.
    pub(crate) fn generate() -> Self {
        let signing_key = generate_signing_key();
        let spki_der = signing_key
            .verifying_key()
            .to_public_key_der()
            .expect("encode test leaf SPKI")
            .as_bytes()
            .to_vec();
        let pkcs8_der = signing_key
            .to_pkcs8_der()
            .expect("encode test leaf PKCS#8")
            .as_bytes()
            .to_vec();
        Self {
            spki_der,
            pkcs8_der,
        }
    }

    /// Returns the `SubjectPublicKeyInfo` DER.
    pub(crate) fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    /// Returns the PKCS#8 private-key DER.
    pub(crate) fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8_der
    }
}

/// A P-256 test CA with its checked public identity and private signing key.
pub(crate) struct TestCertificateAuthority {
    subject: Name,
    signing_key: SigningKey,
    certificate_der: Vec<u8>,
    certificate_chain_der: Vec<Vec<u8>>,
    identity: CaIdentity,
}

impl TestCertificateAuthority {
    /// Generates a self-signed root with the exact supplied Unix validity.
    pub(crate) fn root(
        common_name_value: &str,
        not_before_unix_seconds: i64,
        not_after_unix_seconds: i64,
    ) -> Self {
        let subject = common_name(common_name_value);
        let signing_key = generate_signing_key();
        let public_key = subject_public_key_info(&signing_key);
        let certificate = CertificateBuilder::new(
            TestProfile::Root {
                subject: subject.clone(),
            },
            next_serial(),
            validity(not_before_unix_seconds, not_after_unix_seconds),
            public_key,
        )
        .expect("construct test root certificate")
        .build::<_, DerSignature>(&signing_key)
        .expect("sign test root certificate");
        let certificate_der = certificate.to_der().expect("encode test root certificate");
        let certificate_chain_der = vec![certificate_der.clone()];
        let identity = CaIdentity::from_der_chain(certificate_chain_der.clone())
            .expect("validate test root certificate");
        Self {
            subject,
            signing_key,
            certificate_der,
            certificate_chain_der,
            identity,
        }
    }

    /// Generates a root-signed issuing CA and its issuing-CA-to-root chain.
    pub(crate) fn issuing_ca(
        root: &Self,
        common_name_value: &str,
        not_before_unix_seconds: i64,
        not_after_unix_seconds: i64,
    ) -> Self {
        let subject = common_name(common_name_value);
        let signing_key = generate_signing_key();
        let public_key = subject_public_key_info(&signing_key);
        let certificate = CertificateBuilder::new(
            TestProfile::SubCa {
                issuer: root.subject.clone(),
                subject: subject.clone(),
                path_len_constraint: Some(0),
            },
            next_serial(),
            validity(not_before_unix_seconds, not_after_unix_seconds),
            public_key,
        )
        .expect("construct test issuing CA certificate")
        .build::<_, DerSignature>(&root.signing_key)
        .expect("sign test issuing CA certificate");
        let certificate_der = certificate
            .to_der()
            .expect("encode test issuing CA certificate");
        let mut certificate_chain_der = Vec::with_capacity(
            root.certificate_chain_der
                .len()
                .checked_add(1)
                .expect("test CA chain length fits usize"),
        );
        certificate_chain_der.push(certificate_der.clone());
        certificate_chain_der.extend(root.certificate_chain_der.iter().cloned());
        let identity = CaIdentity::from_der_chain(certificate_chain_der.clone())
            .expect("validate test issuing CA chain");
        Self {
            subject,
            signing_key,
            certificate_der,
            certificate_chain_der,
            identity,
        }
    }

    /// Returns the checked exact CA identity.
    pub(crate) const fn identity(&self) -> &CaIdentity {
        &self.identity
    }

    /// Returns this CA's own certificate DER.
    pub(crate) fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    /// Returns the exact issuing-CA-to-root DER chain.
    pub(crate) fn certificate_chain_der(&self) -> &[Vec<u8>] {
        &self.certificate_chain_der
    }

    /// Loads this fixture's complete chain and key through the standalone signer.
    pub(crate) fn standalone_signer(&self) -> crate::standalone::StandaloneCaSigner {
        let key = self.signing_key.to_pkcs8_der().expect("encode test CA key");
        crate::standalone::StandaloneCaSigner::from_der(
            self.certificate_chain_der.clone(),
            key.as_bytes(),
        )
        .expect("load test CA")
    }

    /// Re-signs a leaf after editing its extensions, preserving its host and key.
    #[cfg(unix)]
    pub(crate) fn edit_leaf_extensions(
        &self,
        leaf: &[u8],
        edit: impl FnOnce(&mut Vec<Extension>),
    ) -> Vec<u8> {
        resign_with(leaf, &self.signing_key, |tbs| edit_extensions(tbs, edit))
    }

    /// Returns a correctly re-signed hostile variant of this self-signed root.
    pub(crate) fn mutated_root_der(&self, mutation: TestCaMutation) -> Vec<u8> {
        let subject = &self.subject;
        resign_with(
            &self.certificate_der,
            &self.signing_key,
            |tbs| match mutation {
                TestCaMutation::NameConstraint => edit_extensions(tbs, |extensions| {
                    let constraint = NameConstraints {
                        permitted_subtrees: Some(vec![GeneralSubtree {
                            base: GeneralName::DnsName(
                                Ia5String::new("permitted.test")
                                    .expect("valid constraint DNS name"),
                            ),
                            minimum: 0,
                            maximum: None,
                        }]),
                        excluded_subtrees: None,
                    };
                    extensions.push(
                        constraint
                            .to_extension(subject, extensions)
                            .expect("encode name constraint"),
                    );
                }),
                TestCaMutation::UnknownCritical => edit_extensions(tbs, |extensions| {
                    extensions.push(unknown_critical_extension());
                }),
                TestCaMutation::NoncriticalBasicConstraints => edit_extensions(tbs, |extensions| {
                    extensions
                        .iter_mut()
                        .find(|extension| extension.extn_id == BasicConstraints::OID)
                        .expect("test root basic constraints")
                        .critical = false;
                }),
                TestCaMutation::DuplicateBasicConstraints => edit_extensions(tbs, |extensions| {
                    let duplicate = extensions
                        .iter()
                        .find(|extension| extension.extn_id == BasicConstraints::OID)
                        .expect("test root basic constraints")
                        .clone();
                    extensions.push(duplicate);
                }),
                TestCaMutation::Version2 => set_version_2(tbs),
            },
        )
    }

    /// Returns this root re-signed with its pre-2050 validity encoded as
    /// `GeneralizedTime` instead of the RFC 5280 producer form `UTCTime`.
    pub(crate) fn generalized_time_root_der(&self) -> Vec<u8> {
        resign_with(&self.certificate_der, &self.signing_key, |tbs| {
            let validity = Validity::<x509_cert::certificate::Rfc5280>::from_der(
                &tbs[TBS_VALIDITY_INDEX]
                    .to_der()
                    .expect("encode test validity"),
            )
            .expect("decode test validity");
            let mut encoded = Vec::new();
            for time in [validity.not_before, validity.not_after] {
                encoded.extend(
                    GeneralizedTime::from_date_time(time.to_date_time())
                        .to_der()
                        .expect("encode test GeneralizedTime"),
                );
            }
            tbs[TBS_VALIDITY_INDEX] =
                Any::new(Tag::Sequence, encoded).expect("wrap GeneralizedTime validity");
        })
    }

    /// Builds a three-CA chain whose middle CA has `pathLenConstraint=0`.
    pub(crate) fn path_length_violating_chain_der(
        &self,
        not_before_unix_seconds: i64,
        not_after_unix_seconds: i64,
    ) -> Vec<Vec<u8>> {
        let intermediate = signed_sub_ca(
            &self.subject,
            &self.signing_key,
            "path-limited intermediate",
            not_before_unix_seconds,
            not_after_unix_seconds,
            Some(0),
        );
        let subordinate = signed_sub_ca(
            &intermediate.subject,
            &intermediate.signing_key,
            "forbidden subordinate CA",
            not_before_unix_seconds,
            not_after_unix_seconds,
            Some(0),
        );
        vec![
            subordinate.certificate_der,
            intermediate.certificate_der,
            self.certificate_der.clone(),
        ]
    }

    /// Signs arbitrary checked SPKI for one exact DNS or IP SAN.
    pub(crate) fn sign_leaf_der(
        &self,
        spki_der: &[u8],
        host: &CanonicalHost,
        not_before_unix_seconds: i64,
        not_after_unix_seconds: i64,
        profile: TestLeafProfile,
    ) -> Vec<u8> {
        let is_ca = profile == TestLeafProfile::Ca;
        let key_usages = match profile {
            TestLeafProfile::Server
            | TestLeafProfile::ExtraExtendedUsage
            | TestLeafProfile::UnknownCritical
            | TestLeafProfile::Version2 => KeyUsages::DigitalSignature.into(),
            TestLeafProfile::Ca | TestLeafProfile::KeyCertSign => {
                KeyUsages::DigitalSignature | KeyUsages::KeyCertSign
            }
            TestLeafProfile::CrlSign => KeyUsages::DigitalSignature | KeyUsages::CRLSign,
        };
        let extended_usages = match profile {
            TestLeafProfile::ExtraExtendedUsage => vec![SERVER_AUTH_OID, CLIENT_AUTH_OID],
            _ => vec![SERVER_AUTH_OID],
        };
        let authority_key_identifier = AuthorityKeyIdentifier::try_from(
            subject_public_key_info(&self.signing_key).owned_to_ref(),
        )
        .expect("derive test issuer identifier");
        let certificate = self.sign_server_leaf(
            spki_der,
            common_name(host.as_str()),
            (not_before_unix_seconds, not_after_unix_seconds),
            &[
                (false, &authority_key_identifier),
                (
                    true,
                    &BasicConstraints {
                        ca: is_ca,
                        path_len_constraint: is_ca.then_some(0),
                    },
                ),
                (true, &KeyUsage(key_usages)),
                (true, &ExtendedKeyUsage(extended_usages)),
                (false, &SubjectAltName(vec![general_name(host)])),
            ],
        );
        match profile {
            TestLeafProfile::UnknownCritical => {
                resign_with(&certificate, &self.signing_key, |tbs| {
                    edit_extensions(tbs, |extensions| {
                        extensions.push(unknown_critical_extension());
                    });
                })
            }
            TestLeafProfile::Version2 => {
                resign_with(&certificate, &self.signing_key, set_version_2)
            }
            _ => certificate,
        }
    }

    /// Signs a server leaf with exact or wildcard DNS SANs and no authority key identifier.
    pub(crate) fn sign_leaf_der_for_dns_names(
        &self,
        spki_der: &[u8],
        dns_names: &[&str],
        not_before_unix_seconds: i64,
        not_after_unix_seconds: i64,
    ) -> Vec<u8> {
        let first = dns_names.first().expect("test DNS SAN list is nonempty");
        let names = SubjectAltName(
            dns_names
                .iter()
                .map(|name| {
                    GeneralName::DnsName(Ia5String::new(*name).expect("test DNS SAN is valid IA5"))
                })
                .collect(),
        );
        self.sign_server_leaf(
            spki_der,
            common_name(first),
            (not_before_unix_seconds, not_after_unix_seconds),
            &[
                (
                    true,
                    &BasicConstraints {
                        ca: false,
                        path_len_constraint: None,
                    },
                ),
                (true, &KeyUsage(KeyUsages::DigitalSignature.into())),
                (true, &ExtendedKeyUsage(vec![SERVER_AUTH_OID])),
                (false, &names),
            ],
        )
    }

    /// Signs a leaf with exactly the supplied extensions and criticality.
    fn sign_server_leaf(
        &self,
        spki_der: &[u8],
        subject: Name,
        (not_before_unix_seconds, not_after_unix_seconds): (i64, i64),
        extensions: &[(bool, &dyn TestExtension)],
    ) -> Vec<u8> {
        let public_key = SubjectPublicKeyInfo::from_der(spki_der).expect("parse test leaf SPKI");
        let extensions = extensions
            .iter()
            .map(|(critical, extension)| extension.encode(*critical))
            .collect();
        CertificateBuilder::new(
            TestProfile::Leaf {
                issuer: self.subject.clone(),
                subject,
                extensions,
            },
            next_serial(),
            validity(not_before_unix_seconds, not_after_unix_seconds),
            public_key,
        )
        .expect("construct test leaf certificate")
        .build::<_, DerSignature>(&self.signing_key)
        .expect("sign test leaf certificate")
        .to_der()
        .expect("encode test leaf certificate")
    }

    /// Signs a complete response for an exact leaf request.
    ///
    /// Calling this on a different authority than the request's authority
    /// produces a correctly signed foreign-issuer response for hostile tests.
    pub(crate) fn issue(
        &self,
        request: &LeafSigningRequest,
        profile: TestLeafProfile,
    ) -> IssuedLeafCertificate {
        let leaf_der = self.sign_leaf_der(
            request.leaf_spki_der(),
            request.canonical_host(),
            request.not_before_unix_seconds(),
            request.not_after_unix_seconds(),
            profile,
        );
        IssuedLeafCertificate::new(
            self.identity.id(),
            leaf_der,
            self.certificate_chain_der.clone(),
            *request.request_binding(),
        )
        .expect("construct test issued-leaf response")
    }
}

struct TestCaMaterial {
    subject: Name,
    signing_key: SigningKey,
    certificate_der: Vec<u8>,
}

fn signed_sub_ca(
    issuer_subject: &Name,
    issuer_signing_key: &SigningKey,
    common_name_value: &str,
    not_before_unix_seconds: i64,
    not_after_unix_seconds: i64,
    path_len_constraint: Option<u8>,
) -> TestCaMaterial {
    let subject = common_name(common_name_value);
    let signing_key = generate_signing_key();
    let certificate = CertificateBuilder::new(
        TestProfile::SubCa {
            issuer: issuer_subject.clone(),
            subject: subject.clone(),
            path_len_constraint,
        },
        next_serial(),
        validity(not_before_unix_seconds, not_after_unix_seconds),
        subject_public_key_info(&signing_key),
    )
    .expect("construct hostile test sub-CA")
    .build::<_, DerSignature>(issuer_signing_key)
    .expect("sign hostile test sub-CA");
    TestCaMaterial {
        subject,
        signing_key,
        certificate_der: certificate.to_der().expect("encode hostile test sub-CA"),
    }
}

/// The test certificate profiles: CAs carry a subject key identifier, issued
/// CAs an authority key identifier, and both critical basic constraints and
/// keyCertSign/cRLSign key usage; leaves carry exactly the supplied extensions.
enum TestProfile {
    Root {
        subject: Name,
    },
    SubCa {
        issuer: Name,
        subject: Name,
        path_len_constraint: Option<u8>,
    },
    Leaf {
        issuer: Name,
        subject: Name,
        extensions: Vec<Extension>,
    },
}

impl BuilderProfile for TestProfile {
    fn get_issuer(&self, subject: &Name) -> Name {
        match self {
            Self::Root { .. } => subject.clone(),
            Self::SubCa { issuer, .. } | Self::Leaf { issuer, .. } => issuer.clone(),
        }
    }

    fn get_subject(&self) -> Name {
        match self {
            Self::Root { subject } | Self::SubCa { subject, .. } | Self::Leaf { subject, .. } => {
                subject.clone()
            }
        }
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> builder::Result<Vec<Extension>> {
        let subject = tbs.subject();
        let ca_usage = KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign);
        let extensions = match self {
            Self::Root { .. } => vec![
                (false, &SubjectKeyIdentifier::try_from(spk)?).to_extension(subject, &[])?,
                (
                    true,
                    &BasicConstraints {
                        ca: true,
                        path_len_constraint: None,
                    },
                )
                    .to_extension(subject, &[])?,
                (true, &ca_usage).to_extension(subject, &[])?,
            ],
            Self::SubCa {
                path_len_constraint,
                ..
            } => vec![
                (false, &SubjectKeyIdentifier::try_from(spk)?).to_extension(subject, &[])?,
                (false, &AuthorityKeyIdentifier::try_from(issuer_spk)?)
                    .to_extension(subject, &[])?,
                (
                    true,
                    &BasicConstraints {
                        ca: true,
                        path_len_constraint: *path_len_constraint,
                    },
                )
                    .to_extension(subject, &[])?,
                (true, &ca_usage).to_extension(subject, &[])?,
            ],
            Self::Leaf { extensions, .. } => extensions.clone(),
        };
        Ok(extensions)
    }
}

/// An extension value encoded with caller-selected criticality.
trait TestExtension {
    fn encode(&self, critical: bool) -> Extension;
}

impl<T: AssociatedOid + Encode> TestExtension for T {
    fn encode(&self, critical: bool) -> Extension {
        Extension {
            extn_id: T::OID,
            critical,
            extn_value: OctetString::new(self.to_der().expect("encode test extension"))
                .expect("wrap test extension"),
        }
    }
}

fn generate_signing_key() -> SigningKey {
    SigningKey::try_generate_from_rng(&mut SysRng).expect("generate test P-256 key")
}

fn unknown_critical_extension() -> Extension {
    Extension {
        extn_id: UNKNOWN_CRITICAL_OID,
        critical: true,
        extn_value: OctetString::new(vec![0x05, 0x00]).expect("encode unknown extension payload"),
    }
}

/// Edits the decoded `TBSCertificate` fields of a certificate and re-signs the
/// result with `signing_key` under its existing signature algorithm.
pub(crate) fn resign_with(
    certificate_der: &[u8],
    signing_key: &SigningKey,
    edit: impl FnOnce(&mut [Any]),
) -> Vec<u8> {
    let certificate = Certificate::from_der(certificate_der).expect("parse test certificate");
    let mut tbs = Vec::<Any>::from_der(
        &certificate
            .tbs_certificate()
            .to_der()
            .expect("encode test TBS certificate"),
    )
    .expect("decode test TBS fields");
    edit(tbs.as_mut_slice());
    let tbs_der = tbs.to_der().expect("encode mutated test TBS certificate");
    let signature: DerSignature = signing_key.sign(&tbs_der);
    let signature =
        BitString::from_bytes(signature.as_bytes()).expect("encode mutated test signature");
    vec![
        Any::from_der(&tbs_der).expect("wrap mutated test TBS certificate"),
        Any::from_der(
            &certificate
                .signature_algorithm()
                .to_der()
                .expect("encode test signature algorithm"),
        )
        .expect("wrap test signature algorithm"),
        Any::from_der(&signature.to_der().expect("encode test signature"))
            .expect("wrap test signature"),
    ]
    .to_der()
    .expect("encode mutated test certificate")
}

/// Rewrites the explicit `[3]` extensions among decoded `TBSCertificate` fields.
pub(crate) fn edit_extensions(tbs: &mut [Any], edit: impl FnOnce(&mut Vec<Extension>)) {
    let tag = TagNumber(3).context_specific(true);
    let field = tbs
        .iter_mut()
        .find(|field| field.tag() == tag)
        .expect("test certificate has extensions");
    let mut extensions = Vec::<Extension>::from_der(field.value()).expect("decode test extensions");
    edit(&mut extensions);
    *field = Any::new(tag, extensions.to_der().expect("encode test extensions"))
        .expect("wrap test extensions");
}

/// Replaces the explicit v3 version among decoded `TBSCertificate` fields
/// with v2 while keeping the extensions.
fn set_version_2(tbs: &mut [Any]) {
    let tag = TagNumber(0).context_specific(true);
    assert_eq!(tbs[TBS_VERSION_INDEX].tag(), tag, "test TBS has a version");
    tbs[TBS_VERSION_INDEX] = Any::new(tag, [0x02, 0x01, 0x01]).expect("encode test version 2");
}

fn common_name(value: &str) -> Name {
    Name::from_str(&format!("CN={value}")).expect("test certificate common name is valid")
}

fn next_serial() -> SerialNumber {
    SerialNumber::from(NEXT_SERIAL.fetch_add(1, Ordering::Relaxed))
}

fn subject_public_key_info(signing_key: &SigningKey) -> SubjectPublicKeyInfo {
    SubjectPublicKeyInfo::from_key(signing_key.verifying_key()).expect("encode test CA SPKI")
}

fn validity(not_before_unix_seconds: i64, not_after_unix_seconds: i64) -> Validity {
    assert!(
        not_before_unix_seconds >= 0 && not_after_unix_seconds > not_before_unix_seconds,
        "test certificate validity must be positive and ordered"
    );
    Validity::new(
        test_time(not_before_unix_seconds),
        test_time(not_after_unix_seconds),
    )
}

fn test_time(unix_seconds: i64) -> Time {
    let unix_seconds = u64::try_from(unix_seconds).expect("nonnegative test time");
    Time::from(
        DateTime::from_unix_duration(Duration::from_secs(unix_seconds)).expect("encode test time"),
    )
}

fn general_name(host: &CanonicalHost) -> GeneralName {
    match host.as_str().parse::<IpAddr>() {
        Ok(ip) => GeneralName::from(ip),
        Err(_) => {
            GeneralName::DnsName(Ia5String::new(host.as_str()).expect("canonical DNS name is IA5"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::{MitmError, validate_issued_leaf};

    const ROOT_NOT_BEFORE: i64 = 1_577_836_800;
    const ROOT_NOT_AFTER: i64 = 2_208_988_800;
    const ISSUING_NOT_BEFORE: i64 = 1_640_995_200;
    const ISSUING_NOT_AFTER: i64 = 2_051_222_400;
    const LEAF_NOT_BEFORE: i64 = 1_735_689_600;
    const LEAF_NOT_AFTER: i64 = 1_736_899_200;

    fn request(
        authority: &TestCertificateAuthority,
        host: &str,
        key: &TestLeafKey,
    ) -> LeafSigningRequest {
        LeafSigningRequest::new(
            authority.identity(),
            CanonicalHost::new(host).expect("canonical fixture host"),
            key.spki_der().to_vec(),
            LEAF_NOT_BEFORE,
            LEAF_NOT_AFTER,
            [7; crate::contracts::ISSUANCE_BINDING_BYTES],
        )
        .expect("construct fixture signing request")
    }

    #[test]
    fn p256_fixture_builds_valid_and_hostile_chains() {
        let root = TestCertificateAuthority::root("fixture root", ROOT_NOT_BEFORE, ROOT_NOT_AFTER);
        let issuing = TestCertificateAuthority::issuing_ca(
            &root,
            "fixture issuing",
            ISSUING_NOT_BEFORE,
            ISSUING_NOT_AFTER,
        );
        assert_eq!(issuing.certificate_chain_der().len(), 2);
        assert_eq!(
            issuing.certificate_chain_der()[0],
            issuing.certificate_der()
        );

        for host in ["fixture.test", "192.0.2.10", "2001:db8::10"] {
            let key = TestLeafKey::generate();
            assert_ne!(key.pkcs8_der(), b"");
            let request = request(&issuing, host, &key);
            let issued = issuing.issue(&request, TestLeafProfile::Server);
            validate_issued_leaf(issuing.identity(), &request, &issued)
                .expect("validate fixture server leaf");
        }

        let key = TestLeafKey::generate();
        let request = request(&issuing, "hostile.test", &key);
        for profile in [TestLeafProfile::Ca, TestLeafProfile::KeyCertSign] {
            let issued = issuing.issue(&request, profile);
            assert_eq!(
                validate_issued_leaf(issuing.identity(), &request, &issued),
                Err(MitmError::InvalidCertificateProfile)
            );
        }

        let foreign =
            TestCertificateAuthority::root("foreign fixture", ROOT_NOT_BEFORE, ROOT_NOT_AFTER);
        let issued = foreign.issue(&request, TestLeafProfile::Server);
        assert_eq!(
            validate_issued_leaf(issuing.identity(), &request, &issued),
            Err(MitmError::CaIdentityMismatch)
        );
    }
}
