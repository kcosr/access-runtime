//! Private verified, composite, and insecure verifier preparation.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use rustls::client::WantsClientCert;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ConfigBuilder, DigitallySignedStruct, Error as RustlsError, RootCertStore,
    SignatureScheme, WantsVerifier,
};
use sha2::{Digest, Sha256};

use crate::anchors::{CanonicalRoots, logical_union};
use crate::contract::TlsTrustComponentProjection;
use crate::projection::{
    EFFECTIVE_PLAN_CONTROL_BYTES, GENERATION_CONTROL_BYTES, MAX_EFFECTIVE_DER_BYTES,
    MAX_EFFECTIVE_ROOTS, TlsTrustResourceProjection, checked_add,
};
use crate::{
    PreparedTlsClientTrust, TlsClientTrustMode, TlsClientTrustPlan, TlsTrustBinding,
    TlsTrustCompatibilityBinding, TlsTrustGeneration, TlsTrustLoadError,
};

const TRUST_BINDING_DOMAIN: &[u8] = b"access-tls-trust/binding/v1\0";
const TRUST_COMPATIBILITY_BINDING_DOMAIN: &[u8] = b"access-tls-trust/compatibility-binding/v1\0";

pub(crate) enum PreparedVerifier {
    Verified(Arc<RootCertStore>),
    Composite {
        system: Arc<RootCertStore>,
        custom: Arc<RootCertStore>,
    },
    Insecure,
}

impl fmt::Debug for PreparedVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Verified(_) => "PreparedVerifier::Verified(..)",
            Self::Composite { .. } => "PreparedVerifier::Composite(..)",
            Self::Insecure => "PreparedVerifier::Insecure",
        })
    }
}

pub(crate) fn prepare_from_roots(
    plan: &TlsClientTrustPlan,
    generation: TlsTrustGeneration,
    system: Option<&CanonicalRoots>,
    custom: Option<&CanonicalRoots>,
) -> Result<Arc<PreparedTlsClientTrust>, TlsTrustLoadError> {
    let prepared = match (plan.mode(), system, custom) {
        (TlsClientTrustMode::System, Some(system), None) => {
            let projection = component_projection(system, true, false)?;
            let (binding, compatibility_binding) = bindings(
                TlsClientTrustMode::System,
                generation,
                None,
                system.der().iter().map(Box::as_ref),
            );
            PreparedTlsClientTrust {
                generation,
                mode: TlsClientTrustMode::System,
                verifier: PreparedVerifier::Verified(system.store()),
                binding,
                compatibility_binding,
                resource_projection: projection,
                system_projection: Some(component_resource_projection(system)?),
                custom_projection: None,
            }
        }
        (TlsClientTrustMode::Custom, None, Some(custom)) => {
            let projection = component_projection(custom, false, true)?;
            let (binding, compatibility_binding) = bindings(
                TlsClientTrustMode::Custom,
                generation,
                plan.custom_source(),
                custom.der().iter().map(Box::as_ref),
            );
            PreparedTlsClientTrust {
                generation,
                mode: TlsClientTrustMode::Custom,
                verifier: PreparedVerifier::Verified(custom.store()),
                binding,
                compatibility_binding,
                resource_projection: projection,
                system_projection: None,
                custom_projection: Some(component_resource_projection(custom)?),
            }
        }
        (TlsClientTrustMode::SystemPlusCustom, Some(system), Some(custom)) => {
            let (union, der_bytes) = logical_union(system, custom)?;
            if union.len() > MAX_EFFECTIVE_ROOTS || der_bytes > MAX_EFFECTIVE_DER_BYTES {
                return Err(TlsTrustLoadError::ResourceLimit);
            }
            let retained_bytes = checked_add(
                checked_add(system.projected_bytes(), custom.projected_bytes())?,
                EFFECTIVE_PLAN_CONTROL_BYTES,
            )?;
            let projection = TlsTrustResourceProjection::new(
                union.len(),
                u64::try_from(der_bytes).map_err(|_| TlsTrustLoadError::ResourceLimit)?,
                retained_bytes,
                true,
                true,
            );
            let (binding, compatibility_binding) = bindings(
                TlsClientTrustMode::SystemPlusCustom,
                generation,
                plan.custom_source(),
                union,
            );
            PreparedTlsClientTrust {
                generation,
                mode: TlsClientTrustMode::SystemPlusCustom,
                verifier: PreparedVerifier::Composite {
                    system: system.store(),
                    custom: custom.store(),
                },
                binding,
                compatibility_binding,
                resource_projection: projection,
                system_projection: Some(component_resource_projection(system)?),
                custom_projection: Some(component_resource_projection(custom)?),
            }
        }
        (TlsClientTrustMode::Insecure, None, None) => {
            let (binding, compatibility_binding) = insecure_bindings(generation);
            PreparedTlsClientTrust {
                generation,
                mode: TlsClientTrustMode::Insecure,
                verifier: PreparedVerifier::Insecure,
                binding,
                compatibility_binding,
                resource_projection: TlsTrustResourceProjection::new(
                    0,
                    0,
                    EFFECTIVE_PLAN_CONTROL_BYTES,
                    false,
                    false,
                ),
                system_projection: None,
                custom_projection: None,
            }
        }
        _ => return Err(TlsTrustLoadError::InvalidPlan),
    };
    Ok(Arc::new(prepared))
}

fn component_resource_projection(
    roots: &CanonicalRoots,
) -> Result<TlsTrustComponentProjection, TlsTrustLoadError> {
    Ok(TlsTrustComponentProjection {
        anchor_count: roots.count(),
        der_bytes: u64::try_from(roots.der_bytes())
            .map_err(|_| TlsTrustLoadError::ResourceLimit)?,
        retained_bytes: roots.projected_bytes(),
    })
}

fn component_projection(
    roots: &CanonicalRoots,
    system: bool,
    custom: bool,
) -> Result<TlsTrustResourceProjection, TlsTrustLoadError> {
    Ok(TlsTrustResourceProjection::new(
        roots.count(),
        u64::try_from(roots.der_bytes()).map_err(|_| TlsTrustLoadError::ResourceLimit)?,
        checked_add(roots.projected_bytes(), EFFECTIVE_PLAN_CONTROL_BYTES)?,
        system,
        custom,
    ))
}

pub(crate) fn aggregate_resource_projection(
    trusts: &[Arc<PreparedTlsClientTrust>],
) -> Result<TlsTrustResourceProjection, TlsTrustLoadError> {
    let mut prepared = BTreeSet::new();
    let mut generations = BTreeSet::new();
    let mut plans = BTreeSet::new();
    let mut components = BTreeSet::new();
    let mut anchor_count = 0_usize;
    let mut der_bytes = 0_u64;
    let mut retained_bytes = 0_u64;
    let mut system_required = false;
    let mut custom_required = false;

    for trust in trusts {
        if !prepared.insert(Arc::as_ptr(trust) as usize) {
            continue;
        }
        if generations.insert(trust.generation) {
            retained_bytes = checked_add(retained_bytes, GENERATION_CONTROL_BYTES)?;
        }
        if plans.insert((trust.generation, trust.binding)) {
            retained_bytes = checked_add(retained_bytes, EFFECTIVE_PLAN_CONTROL_BYTES)?;
        }
        system_required |= trust.system_projection.is_some();
        custom_required |= trust.custom_projection.is_some();
        match &trust.verifier {
            PreparedVerifier::Verified(store) => {
                add_component(
                    store,
                    trust
                        .system_projection
                        .or(trust.custom_projection)
                        .ok_or(TlsTrustLoadError::Internal)?,
                    &mut components,
                    &mut anchor_count,
                    &mut der_bytes,
                    &mut retained_bytes,
                )?;
            }
            PreparedVerifier::Composite { system, custom } => {
                add_component(
                    system,
                    trust.system_projection.ok_or(TlsTrustLoadError::Internal)?,
                    &mut components,
                    &mut anchor_count,
                    &mut der_bytes,
                    &mut retained_bytes,
                )?;
                add_component(
                    custom,
                    trust.custom_projection.ok_or(TlsTrustLoadError::Internal)?,
                    &mut components,
                    &mut anchor_count,
                    &mut der_bytes,
                    &mut retained_bytes,
                )?;
            }
            PreparedVerifier::Insecure => {}
        }
    }

    Ok(TlsTrustResourceProjection::new(
        anchor_count,
        der_bytes,
        retained_bytes,
        system_required,
        custom_required,
    ))
}

fn add_component(
    store: &Arc<RootCertStore>,
    projection: TlsTrustComponentProjection,
    components: &mut BTreeSet<usize>,
    anchor_count: &mut usize,
    der_bytes: &mut u64,
    retained_bytes: &mut u64,
) -> Result<(), TlsTrustLoadError> {
    if !components.insert(Arc::as_ptr(store) as usize) {
        return Ok(());
    }
    *anchor_count = anchor_count
        .checked_add(projection.anchor_count)
        .ok_or(TlsTrustLoadError::ResourceLimit)?;
    *der_bytes = checked_add(*der_bytes, projection.der_bytes)?;
    *retained_bytes = checked_add(*retained_bytes, projection.retained_bytes)?;
    Ok(())
}

fn insecure_bindings(
    generation: TlsTrustGeneration,
) -> (TlsTrustBinding, TlsTrustCompatibilityBinding) {
    bindings(
        TlsClientTrustMode::Insecure,
        generation,
        None,
        std::iter::empty(),
    )
}

fn bindings<'a>(
    mode: TlsClientTrustMode,
    generation: TlsTrustGeneration,
    authored_source: Option<crate::TlsTrustAuthoredSourceId>,
    certificates: impl IntoIterator<Item = &'a [u8]>,
) -> (TlsTrustBinding, TlsTrustCompatibilityBinding) {
    let certificates = certificates.into_iter().collect::<Vec<_>>();
    let mut digest = Sha256::new();
    digest.update(TRUST_BINDING_DOMAIN);
    digest.update([mode.binding_tag()]);
    digest.update(generation.get().to_be_bytes());
    match authored_source {
        Some(source) => {
            digest.update([1]);
            digest.update(source.0);
        }
        None => digest.update([0]),
    }
    digest.update(
        u64::try_from(certificates.len())
            .expect("bounded certificate count fits u64")
            .to_be_bytes(),
    );
    for certificate in &certificates {
        digest.update(
            u64::try_from(certificate.len())
                .expect("bounded certificate length fits u64")
                .to_be_bytes(),
        );
        digest.update(certificate);
    }
    let binding = TlsTrustBinding(digest.finalize().into());
    let mut compatibility = Sha256::new();
    compatibility.update(TRUST_COMPATIBILITY_BINDING_DOMAIN);
    compatibility.update([mode.binding_tag()]);
    compatibility.update(
        u64::try_from(certificates.len())
            .expect("bounded certificate count fits u64")
            .to_be_bytes(),
    );
    for certificate in &certificates {
        compatibility.update(
            u64::try_from(certificate.len())
                .expect("bounded certificate length fits u64")
                .to_be_bytes(),
        );
        compatibility.update(certificate);
    }
    (
        binding,
        TlsTrustCompatibilityBinding(compatibility.finalize().into()),
    )
}

impl PreparedTlsClientTrust {
    /// Installs this prepared trust into a caller-owned, version-selected
    /// Rustls client builder.
    ///
    /// This deliberately narrow activation API preserves the caller's exact
    /// crypto provider and returns no roots or verifier internals. The caller
    /// still selects client authentication, ALPN, SNI, resumption, and all
    /// transport policy.
    ///
    /// # Errors
    ///
    /// Returns [`TlsTrustLoadError::Internal`] if a previously validated
    /// verifier component cannot be constructed.
    pub fn install_into_rustls_builder(
        &self,
        builder: ConfigBuilder<ClientConfig, WantsVerifier>,
    ) -> Result<ConfigBuilder<ClientConfig, WantsClientCert>, TlsTrustLoadError> {
        match &self.verifier {
            PreparedVerifier::Verified(roots) => {
                Ok(builder.with_root_certificates(Arc::clone(roots)))
            }
            PreparedVerifier::Composite { system, custom } => {
                let provider = Arc::clone(builder.crypto_provider());
                let system = webpki_verifier(Arc::clone(system), Arc::clone(&provider))?;
                let custom = webpki_verifier(Arc::clone(custom), Arc::clone(&provider))?;
                let verifier = CompositeServerVerifier { system, custom };
                Ok(builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(verifier)))
            }
            PreparedVerifier::Insecure => {
                let algorithms = builder.crypto_provider().signature_verification_algorithms;
                Ok(builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(InsecureServerVerifier {
                        algorithms,
                    })))
            }
        }
    }
}

fn webpki_verifier(
    roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<rustls::client::WebPkiServerVerifier>, TlsTrustLoadError> {
    rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider)
        .build()
        .map_err(|_| TlsTrustLoadError::Internal)
}

#[derive(Debug)]
struct CompositeServerVerifier {
    system: Arc<rustls::client::WebPkiServerVerifier>,
    custom: Arc<rustls::client::WebPkiServerVerifier>,
}

impl ServerCertVerifier for CompositeServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        self.system
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .or_else(|_| {
                self.custom.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                )
            })
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.system
            .verify_tls12_signature(message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.system
            .verify_tls13_signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.system.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct InsecureServerVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for InsecureServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, certificate, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, certificate, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::sync::Arc;
    use std::time::Duration;

    use base64::Engine as _;
    use p256::ecdsa::{DerSignature, SigningKey};
    use rustls::RootCertStore;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use serde_json::Value;
    use x509_cert::SubjectPublicKeyInfo;
    use x509_cert::builder::profile::BuilderProfile;
    use x509_cert::builder::{self, Builder, CertificateBuilder};
    use x509_cert::certificate::TbsCertificate;
    use x509_cert::der::asn1::{Ia5String, ObjectIdentifier};
    use x509_cert::der::{DateTime, Encode};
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

    use super::{CompositeServerVerifier, InsecureServerVerifier, webpki_verifier};

    const SERVER_AUTH_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
    const TEST_VERIFICATION_TIME: u64 = 1_780_000_000;
    const PKI_FIXTURE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../access-flow-conformance/data/tls-pki-v1.json"
    ));
    const MATRIX_FIXTURE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../access-flow-conformance/data/tls-certificate-matrix-v1.json"
    ));

    fn decode(value: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(value)
            .expect("base64 fixture")
    }

    fn roots(certificates: &[Vec<u8>]) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        for certificate in certificates {
            roots
                .add(CertificateDer::from(certificate.clone()))
                .expect("root");
        }
        Arc::new(roots)
    }

    fn provider() -> Arc<CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    fn verifies(
        verifier: &dyn ServerCertVerifier,
        end_entity: &[u8],
        intermediates: &[Vec<u8>],
        server_name: &str,
    ) -> bool {
        verifies_at(
            verifier,
            end_entity,
            intermediates,
            server_name,
            UnixTime::now(),
        )
    }

    fn verifies_at(
        verifier: &dyn ServerCertVerifier,
        end_entity: &[u8],
        intermediates: &[Vec<u8>],
        server_name: &str,
        now: UnixTime,
    ) -> bool {
        let name = ServerName::try_from(server_name)
            .expect("server name")
            .to_owned();
        let intermediates = intermediates
            .iter()
            .cloned()
            .map(CertificateDer::from)
            .collect::<Vec<_>>();
        verifier
            .verify_server_cert(
                &CertificateDer::from(end_entity.to_vec()),
                &intermediates,
                &name,
                &[],
                now,
            )
            .is_ok()
    }

    struct TestAuthority {
        subject: Name,
        signing_key: SigningKey,
        certificate_der: Vec<u8>,
    }

    fn test_signing_key(byte: u8) -> SigningKey {
        SigningKey::from_slice(&[byte; 32]).expect("nonzero deterministic test key")
    }

    fn test_name(common_name: &str) -> Name {
        Name::from_str(&format!("CN={common_name}")).expect("valid test name")
    }

    fn test_spki(signing_key: &SigningKey) -> SubjectPublicKeyInfo {
        SubjectPublicKeyInfo::from_key(signing_key.verifying_key()).expect("test SPKI")
    }

    fn test_time(unix_seconds: u64) -> Time {
        Time::from(
            DateTime::from_unix_duration(Duration::from_secs(unix_seconds))
                .expect("encode test time"),
        )
    }

    fn test_validity(not_before: u64, not_after: u64) -> Validity {
        Validity::new(test_time(not_before), test_time(not_after))
    }

    /// The root, intermediate, and server-leaf profiles these fixtures use:
    /// a subject key identifier on CAs, an authority key identifier on issued
    /// certificates, critical basic constraints and key usage, and a critical
    /// server-authentication extended key usage with a DNS name on leaves.
    enum FixtureProfile {
        Root {
            subject: Name,
        },
        Intermediate {
            issuer: Name,
            subject: Name,
            path_len_constraint: u8,
        },
        ServerLeaf {
            issuer: Name,
            subject: Name,
            dns_name: Ia5String,
        },
    }

    impl BuilderProfile for FixtureProfile {
        fn get_issuer(&self, subject: &Name) -> Name {
            match self {
                Self::Root { .. } => subject.clone(),
                Self::Intermediate { issuer, .. } | Self::ServerLeaf { issuer, .. } => {
                    issuer.clone()
                }
            }
        }

        fn get_subject(&self) -> Name {
            match self {
                Self::Root { subject }
                | Self::Intermediate { subject, .. }
                | Self::ServerLeaf { subject, .. } => subject.clone(),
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
                Self::Intermediate {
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
                            path_len_constraint: Some(*path_len_constraint),
                        },
                    )
                        .to_extension(subject, &[])?,
                    (true, &ca_usage).to_extension(subject, &[])?,
                ],
                Self::ServerLeaf { dns_name, .. } => vec![
                    (false, &AuthorityKeyIdentifier::try_from(issuer_spk)?)
                        .to_extension(subject, &[])?,
                    (
                        true,
                        &BasicConstraints {
                            ca: false,
                            path_len_constraint: None,
                        },
                    )
                        .to_extension(subject, &[])?,
                    (
                        true,
                        &KeyUsage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation),
                    )
                        .to_extension(subject, &[])?,
                    (true, &ExtendedKeyUsage(vec![SERVER_AUTH_OID])).to_extension(subject, &[])?,
                    (
                        false,
                        &SubjectAltName(vec![GeneralName::DnsName(dns_name.clone())]),
                    )
                        .to_extension(subject, &[])?,
                ],
            };
            Ok(extensions)
        }
    }

    fn test_root(
        common_name: &str,
        key_byte: u8,
        serial: u32,
        not_before: u64,
        not_after: u64,
    ) -> TestAuthority {
        let subject = test_name(common_name);
        let signing_key = test_signing_key(key_byte);
        let certificate = CertificateBuilder::new(
            FixtureProfile::Root {
                subject: subject.clone(),
            },
            SerialNumber::from(serial),
            test_validity(not_before, not_after),
            test_spki(&signing_key),
        )
        .expect("construct test root")
        .build::<_, DerSignature>(&signing_key)
        .expect("sign test root");
        TestAuthority {
            subject,
            signing_key,
            certificate_der: certificate.to_der().expect("encode test root"),
        }
    }

    fn test_cross_signed_intermediate(
        issuer: &TestAuthority,
        subject: &Name,
        signing_key: &SigningKey,
        serial: u32,
    ) -> Vec<u8> {
        CertificateBuilder::new(
            FixtureProfile::Intermediate {
                issuer: issuer.subject.clone(),
                subject: subject.clone(),
                path_len_constraint: 0,
            },
            SerialNumber::from(serial),
            test_validity(1_577_836_800, 2_208_988_800),
            test_spki(signing_key),
        )
        .expect("construct cross-signed intermediate")
        .build::<_, DerSignature>(&issuer.signing_key)
        .expect("sign cross-signed intermediate")
        .to_der()
        .expect("encode cross-signed intermediate")
    }

    fn test_server_leaf(
        issuer_subject: &Name,
        issuer_signing_key: &SigningKey,
        common_name: &str,
        leaf_key_byte: u8,
        serial: u32,
    ) -> Vec<u8> {
        let leaf_key = test_signing_key(leaf_key_byte);
        CertificateBuilder::new(
            FixtureProfile::ServerLeaf {
                issuer: issuer_subject.clone(),
                subject: test_name(common_name),
                dns_name: Ia5String::new(common_name).expect("valid test DNS name"),
            },
            SerialNumber::from(serial),
            test_validity(1_577_836_800, 2_208_988_800),
            test_spki(&leaf_key),
        )
        .expect("construct test server leaf")
        .build::<_, DerSignature>(issuer_signing_key)
        .expect("sign test server leaf")
        .to_der()
        .expect("encode test server leaf")
    }

    fn composite_and_union(
        system_roots: &[Vec<u8>],
        custom_roots: &[Vec<u8>],
    ) -> (CompositeServerVerifier, Arc<dyn ServerCertVerifier>) {
        let provider = provider();
        let system = roots(system_roots);
        let custom = roots(custom_roots);
        let composite = CompositeServerVerifier {
            system: webpki_verifier(Arc::clone(&system), Arc::clone(&provider))
                .expect("system verifier"),
            custom: webpki_verifier(custom, Arc::clone(&provider)).expect("custom verifier"),
        };
        let mut union = system_roots
            .iter()
            .chain(custom_roots)
            .cloned()
            .collect::<Vec<_>>();
        union.sort();
        union.dedup();
        let reference = webpki_verifier(roots(&union), provider).expect("union verifier");
        (composite, reference)
    }

    #[test]
    fn composite_verifier_matches_materialized_union() {
        let pki: Value = serde_json::from_str(PKI_FIXTURE).expect("PKI fixture");
        let matrix: Value = serde_json::from_str(MATRIX_FIXTURE).expect("matrix fixture");
        let system_root = decode(
            pki["trust_anchors_der_base64"][0]
                .as_str()
                .expect("system root"),
        );
        let system_leaf = decode(
            pki["certificate_chain_der_base64"][0]
                .as_str()
                .expect("system leaf"),
        );
        let custom_root = decode(matrix["root_der_base64"].as_str().expect("custom root"));
        let custom_intermediate = decode(
            matrix["intermediate_der_base64"]
                .as_str()
                .expect("custom intermediate"),
        );
        let custom_leaf = decode(
            matrix["certificates_der_base64"]["valid_dns"]
                .as_str()
                .expect("custom leaf"),
        );
        let invalid_leaf = decode(
            matrix["certificates_der_base64"]["bad_signature"]
                .as_str()
                .expect("bad signature"),
        );
        let provider = provider();
        let system = roots(std::slice::from_ref(&system_root));
        let custom = roots(std::slice::from_ref(&custom_root));
        let composite = CompositeServerVerifier {
            system: webpki_verifier(Arc::clone(&system), Arc::clone(&provider))
                .expect("system verifier"),
            custom: webpki_verifier(Arc::clone(&custom), Arc::clone(&provider))
                .expect("custom verifier"),
        };
        let union = roots(&[system_root, custom_root]);
        let reference = webpki_verifier(union, provider).expect("union verifier");

        for (leaf, intermediates, name) in [
            (
                system_leaf.as_slice(),
                Vec::new(),
                pki["server_name"].as_str().expect("system name"),
            ),
            (
                custom_leaf.as_slice(),
                vec![custom_intermediate.clone()],
                matrix["dns_name"].as_str().expect("custom name"),
            ),
            (
                custom_leaf.as_slice(),
                vec![custom_intermediate.clone()],
                "wrong.example",
            ),
            (
                invalid_leaf.as_slice(),
                vec![custom_intermediate],
                matrix["dns_name"].as_str().expect("custom name"),
            ),
        ] {
            assert_eq!(
                verifies(&composite, leaf, &intermediates, name),
                verifies(reference.as_ref(), leaf, &intermediates, name)
            );
        }
    }

    #[test]
    fn composite_duplicate_anchor_matches_deduplicated_union() {
        let pki: Value = serde_json::from_str(PKI_FIXTURE).expect("PKI fixture");
        let anchor = decode(
            pki["trust_anchors_der_base64"][0]
                .as_str()
                .expect("shared root"),
        );
        let leaf = decode(
            pki["certificate_chain_der_base64"][0]
                .as_str()
                .expect("system leaf"),
        );
        let (composite, reference) =
            composite_and_union(std::slice::from_ref(&anchor), std::slice::from_ref(&anchor));

        for name in [
            pki["server_name"].as_str().expect("server name"),
            "wrong.example",
        ] {
            assert_eq!(
                verifies(&composite, &leaf, &[], name),
                verifies(reference.as_ref(), &leaf, &[], name)
            );
        }
    }

    #[test]
    fn composite_cross_signed_paths_and_intermediate_order_match_union() {
        let system_root = test_root("system root", 1, 1, 1_577_836_800, 2_208_988_800);
        let custom_root = test_root("custom root", 2, 2, 1_577_836_800, 2_208_988_800);
        let intermediate_subject = test_name("shared intermediate");
        let intermediate_key = test_signing_key(3);
        let system_intermediate = test_cross_signed_intermediate(
            &system_root,
            &intermediate_subject,
            &intermediate_key,
            3,
        );
        let custom_intermediate = test_cross_signed_intermediate(
            &custom_root,
            &intermediate_subject,
            &intermediate_key,
            4,
        );
        let leaf = test_server_leaf(
            &intermediate_subject,
            &intermediate_key,
            "cross.access-flow.test",
            4,
            5,
        );
        let (composite, reference) = composite_and_union(
            std::slice::from_ref(&system_root.certificate_der),
            std::slice::from_ref(&custom_root.certificate_der),
        );
        let verification_time =
            UnixTime::since_unix_epoch(Duration::from_secs(TEST_VERIFICATION_TIME));

        for intermediates in [
            vec![system_intermediate.clone()],
            vec![custom_intermediate.clone()],
            vec![system_intermediate.clone(), custom_intermediate.clone()],
            vec![custom_intermediate, system_intermediate],
        ] {
            let composite_result = verifies_at(
                &composite,
                &leaf,
                &intermediates,
                "cross.access-flow.test",
                verification_time,
            );
            let union_result = verifies_at(
                reference.as_ref(),
                &leaf,
                &intermediates,
                "cross.access-flow.test",
                verification_time,
            );
            assert!(union_result, "generated cross-signed path must verify");
            assert_eq!(composite_result, union_result);
        }
    }

    #[test]
    fn composite_expired_anchor_matches_materialized_union() {
        let expired_anchor = test_root("expired root", 5, 6, 1_577_836_800, 1_735_689_600);
        let unrelated_anchor = test_root("unrelated root", 6, 7, 1_577_836_800, 2_208_988_800);
        let leaf = test_server_leaf(
            &expired_anchor.subject,
            &expired_anchor.signing_key,
            "expired-anchor.access-flow.test",
            7,
            8,
        );
        let (composite, reference) = composite_and_union(
            std::slice::from_ref(&unrelated_anchor.certificate_der),
            std::slice::from_ref(&expired_anchor.certificate_der),
        );
        let verification_time =
            UnixTime::since_unix_epoch(Duration::from_secs(TEST_VERIFICATION_TIME));
        let composite_result = verifies_at(
            &composite,
            &leaf,
            &[],
            "expired-anchor.access-flow.test",
            verification_time,
        );
        let union_result = verifies_at(
            reference.as_ref(),
            &leaf,
            &[],
            "expired-anchor.access-flow.test",
            verification_time,
        );

        assert!(union_result, "trust-anchor validity is not path validity");
        assert_eq!(composite_result, union_result);
    }

    #[test]
    fn insecure_bypasses_certificate_checks_but_not_signatures() {
        let algorithms = provider().signature_verification_algorithms;
        let expected_schemes = algorithms.supported_schemes();
        let verifier = InsecureServerVerifier { algorithms };
        assert!(verifies(
            &verifier,
            b"not a certificate",
            &[],
            "wrong.example"
        ));
        assert_eq!(verifier.supported_verify_schemes(), expected_schemes);
    }
}
