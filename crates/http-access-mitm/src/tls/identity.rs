use std::fmt;
use std::sync::Arc;

use http_access_types::{HttpProtocol, HttpProtocolSet};
use rustls::ServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    ServerName, UnixTime,
};
use x509_cert::Certificate;
use x509_cert::der::Decode as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::manager::MitmServerIdentity;
use crate::storage::{StorageError, TrustedIdentityFiles};

const CERTIFICATE_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
const CERTIFICATE_END: &[u8] = b"-----END CERTIFICATE-----";
const PKCS8_BEGIN: &[u8] = concat!("-----BEGIN ", "PRIVATE KEY-----").as_bytes();
const PKCS8_END: &[u8] = concat!("-----END ", "PRIVATE KEY-----").as_bytes();
const PKCS1_BEGIN: &[u8] = concat!("-----BEGIN RSA ", "PRIVATE KEY-----").as_bytes();
const PKCS1_END: &[u8] = concat!("-----END RSA ", "PRIVATE KEY-----").as_bytes();
const SEC1_BEGIN: &[u8] = concat!("-----BEGIN EC ", "PRIVATE KEY-----").as_bytes();
const SEC1_END: &[u8] = concat!("-----END EC ", "PRIVATE KEY-----").as_bytes();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum IdentityError {
    Storage(StorageError),
    InvalidCertificate,
    InvalidPrivateKey,
    CertificateKeyMismatch,
    InvalidConfiguration,
}

pub(super) struct TlsIdentity {
    certificate_chain_der: Vec<Vec<u8>>,
    private_key_der: Zeroizing<PrivateKeyDer<'static>>,
}

impl TlsIdentity {
    pub(super) fn from_files(files: TrustedIdentityFiles) -> Result<Self, IdentityError> {
        let (certificate_pem, private_key_pem) =
            files.read_bounded().map_err(IdentityError::Storage)?;
        let certificate_chain_der = parse_certificate_chain_pem(&certificate_pem)?;
        let private_key_der = parse_private_key_pem(&private_key_pem)?;
        Self::from_der(certificate_chain_der, private_key_der)
    }

    pub(super) fn from_managed(identity: &MitmServerIdentity) -> Result<Self, IdentityError> {
        let mut certificate_chain_der =
            Vec::with_capacity(identity.ca_certificate_chain_der().len().saturating_add(1));
        certificate_chain_der.push(identity.leaf_certificate_der().to_vec());
        certificate_chain_der.extend(identity.ca_certificate_chain_der().iter().cloned());
        Self::from_der(
            certificate_chain_der,
            Zeroizing::new(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                identity.private_key_der().to_vec(),
            ))),
        )
    }

    pub(super) fn server_config(
        &self,
        protocols: &HttpProtocolSet,
    ) -> Result<ServerConfig, IdentityError> {
        let certificates = self
            .certificate_chain_der
            .iter()
            .cloned()
            .map(CertificateDer::from)
            .collect::<Vec<_>>();
        let signing_key = parse_signing_key(&self.private_key_der)?;
        let certified_key = CertifiedKey::new(certificates, signing_key);
        certified_key
            .keys_match()
            .map_err(|_| IdentityError::CertificateKeyMismatch)?;
        let resolver = FixedCertificateResolver(Arc::new(certified_key));
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .map_err(|_| IdentityError::InvalidConfiguration)?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(resolver));
        config.alpn_protocols = protocols
            .protocols()
            .iter()
            .map(|protocol| match protocol {
                HttpProtocol::Http1 => b"http/1.1".to_vec(),
                HttpProtocol::Http2 => b"h2".to_vec(),
            })
            .collect();
        Ok(config)
    }

    pub(super) fn validate_at(&self, now: UnixTime) -> Result<(), IdentityError> {
        for certificate_der in &self.certificate_chain_der {
            let certificate = Certificate::from_der(certificate_der)
                .map_err(|_| IdentityError::InvalidCertificate)?;
            let validity = certificate.tbs_certificate().validity();
            let not_before = validity.not_before.to_unix_duration().as_secs();
            let not_after = validity.not_after.to_unix_duration().as_secs();
            if !valid_certificate_interval(not_before, not_after, now.as_secs()) {
                return Err(IdentityError::InvalidCertificate);
            }
        }
        Ok(())
    }

    pub(super) fn covers_dns_name(&self, name: &str) -> Result<(), IdentityError> {
        let leaf_der = self
            .certificate_chain_der
            .first()
            .ok_or(IdentityError::InvalidCertificate)?;
        let leaf_der = CertificateDer::from(leaf_der.as_slice());
        let leaf = webpki::EndEntityCert::try_from(&leaf_der)
            .map_err(|_| IdentityError::InvalidCertificate)?;
        let name =
            ServerName::try_from(name.to_owned()).map_err(|_| IdentityError::InvalidCertificate)?;
        leaf.verify_is_valid_for_subject_name(&name)
            .map_err(|_| IdentityError::InvalidCertificate)
    }

    pub(super) fn from_der(
        certificate_chain_der: Vec<Vec<u8>>,
        private_key_der: Zeroizing<PrivateKeyDer<'static>>,
    ) -> Result<Self, IdentityError> {
        validate_certificate_key_match(&certificate_chain_der, &private_key_der)?;
        Ok(Self {
            certificate_chain_der,
            private_key_der,
        })
    }
}

fn valid_certificate_interval(not_before: u64, not_after: u64, now: u64) -> bool {
    not_before < not_after && not_before <= now && now <= not_after
}

#[derive(Debug)]
struct FixedCertificateResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCertificateResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

impl fmt::Debug for TlsIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsIdentity")
            .field("certificate_count", &self.certificate_chain_der.len())
            .field("private_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

fn parse_certificate_chain_pem(input: &[u8]) -> Result<Vec<Vec<u8>>, IdentityError> {
    let mut remaining = input;
    let mut certificates = Vec::new();
    while !remaining.trim_ascii().is_empty() {
        let (block, rest) = take_exact_pem_block(remaining, CERTIFICATE_BEGIN, CERTIFICATE_END)?;
        let certificate =
            CertificateDer::from_pem_slice(block).map_err(|_| IdentityError::InvalidCertificate)?;
        certificates.push(certificate.as_ref().to_vec());
        remaining = rest;
    }
    if certificates.is_empty() {
        return Err(IdentityError::InvalidCertificate);
    }
    Ok(certificates)
}

fn parse_private_key_pem(input: &[u8]) -> Result<Zeroizing<PrivateKeyDer<'static>>, IdentityError> {
    let trimmed = input.trim_ascii_start();
    let (rest, mut key) = if trimmed.starts_with(PKCS8_BEGIN) {
        let (block, rest) = take_exact_pem_block(trimmed, PKCS8_BEGIN, PKCS8_END)
            .map_err(|_| IdentityError::InvalidPrivateKey)?;
        validate_private_key_pem_block(block, PKCS8_BEGIN, PKCS8_END)?;
        let key = PrivatePkcs8KeyDer::from_pem_slice(block)
            .map(PrivateKeyDer::from)
            .map_err(|_| IdentityError::InvalidPrivateKey)?;
        (rest, key)
    } else if trimmed.starts_with(PKCS1_BEGIN) {
        let (block, rest) = take_exact_pem_block(trimmed, PKCS1_BEGIN, PKCS1_END)
            .map_err(|_| IdentityError::InvalidPrivateKey)?;
        validate_private_key_pem_block(block, PKCS1_BEGIN, PKCS1_END)?;
        let key = PrivatePkcs1KeyDer::from_pem_slice(block)
            .map(PrivateKeyDer::from)
            .map_err(|_| IdentityError::InvalidPrivateKey)?;
        (rest, key)
    } else if trimmed.starts_with(SEC1_BEGIN) {
        let (block, rest) = take_exact_pem_block(trimmed, SEC1_BEGIN, SEC1_END)
            .map_err(|_| IdentityError::InvalidPrivateKey)?;
        validate_private_key_pem_block(block, SEC1_BEGIN, SEC1_END)?;
        let key = PrivateSec1KeyDer::from_pem_slice(block)
            .map(PrivateKeyDer::from)
            .map_err(|_| IdentityError::InvalidPrivateKey)?;
        (rest, key)
    } else {
        return Err(IdentityError::InvalidPrivateKey);
    };
    if !rest.trim_ascii().is_empty() {
        key.zeroize();
        return Err(IdentityError::InvalidPrivateKey);
    }
    Ok(Zeroizing::new(key))
}

fn validate_private_key_pem_block(
    block: &[u8],
    begin: &[u8],
    end: &[u8],
) -> Result<(), IdentityError> {
    let body = block
        .strip_prefix(begin)
        .and_then(|remaining| remaining.strip_suffix(end))
        .ok_or(IdentityError::InvalidPrivateKey)?;
    if !matches!(body.first(), Some(b'\n' | b'\r')) || !matches!(body.last(), Some(b'\n' | b'\r')) {
        return Err(IdentityError::InvalidPrivateKey);
    }

    let mut data_symbols = 0_usize;
    let mut padding_symbols = 0_usize;
    for byte in body.iter().copied() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/') {
            if padding_symbols != 0 {
                return Err(IdentityError::InvalidPrivateKey);
            }
            data_symbols = data_symbols
                .checked_add(1)
                .ok_or(IdentityError::InvalidPrivateKey)?;
        } else if byte == b'=' {
            padding_symbols = padding_symbols
                .checked_add(1)
                .ok_or(IdentityError::InvalidPrivateKey)?;
            if padding_symbols > 2 {
                return Err(IdentityError::InvalidPrivateKey);
            }
        } else {
            return Err(IdentityError::InvalidPrivateKey);
        }
    }

    let trailing_symbols = data_symbols % 4;
    let valid_padding = match padding_symbols {
        0 => trailing_symbols != 1,
        1 => trailing_symbols == 3,
        2 => trailing_symbols == 2,
        _ => false,
    };
    if !valid_padding
        || data_symbols
            .checked_add(padding_symbols)
            .is_none_or(|total| padding_symbols != 0 && total % 4 != 0)
    {
        return Err(IdentityError::InvalidPrivateKey);
    }
    Ok(())
}

fn take_exact_pem_block<'a>(
    input: &'a [u8],
    begin: &[u8],
    end: &[u8],
) -> Result<(&'a [u8], &'a [u8]), IdentityError> {
    let trimmed = input.trim_ascii_start();
    if !trimmed.starts_with(begin) {
        return Err(IdentityError::InvalidCertificate);
    }
    let end_offset = find_subslice(trimmed, end).ok_or(IdentityError::InvalidCertificate)?;
    let block_end = end_offset
        .checked_add(end.len())
        .ok_or(IdentityError::InvalidCertificate)?;
    Ok((&trimmed[..block_end], &trimmed[block_end..]))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn validate_certificate_key_match(
    certificate_chain_der: &[Vec<u8>],
    private_key_der: &PrivateKeyDer<'_>,
) -> Result<(), IdentityError> {
    if certificate_chain_der.is_empty() {
        return Err(IdentityError::InvalidCertificate);
    }
    for certificate in certificate_chain_der {
        let certificate = CertificateDer::from(certificate.as_slice());
        webpki::EndEntityCert::try_from(&certificate)
            .map_err(|_| IdentityError::InvalidCertificate)?;
    }
    let signing_key = parse_signing_key(private_key_der)?;
    let certified_key = CertifiedKey::new(
        certificate_chain_der
            .iter()
            .cloned()
            .map(CertificateDer::from)
            .collect(),
        signing_key,
    );
    certified_key
        .keys_match()
        .map_err(|_| IdentityError::CertificateKeyMismatch)
}

fn parse_signing_key(
    private_key_der: &PrivateKeyDer<'_>,
) -> Result<Arc<dyn SigningKey>, IdentityError> {
    rustls::crypto::ring::sign::any_supported_type(private_key_der)
        .map_err(|_| IdentityError::InvalidPrivateKey)
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use http_access_types::{HttpProtocol, HttpProtocolSet};

    use super::*;
    use crate::standalone::generate_ca;

    const NOW: i64 = 1_735_689_600;
    const RSA_CERTIFICATE_DER_BASE64: &str = "MIIDTDCCAjSgAwIBAgIUGVTN5E9G+rAr1HFgOY8R+eMWNEIwDQYJKoZIhvcNAQELBQAwIzEhMB8GA1UEAwwYcnNhLWZpeHR1cmUuZXhhbXBsZS50ZXN0MB4XDTI2MDcxNzIxMjkwMVoXDTM2MDcxNDIxMjkwMVowIzEhMB8GA1UEAwwYcnNhLWZpeHR1cmUuZXhhbXBsZS50ZXN0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAp/LnPLzWAUs/yY/y57AyRsp14XaDVFOquy9rE8FDiSEycZPi9Lr4Xmfw0sMzzo3PK4+iZVTm1qX8su4JakXvJAAVDGsPGmz3c9RJPAEb682zByI/cJ5JemEaNeRd8zzT/fUwl8jxdyhmkZcjfL1Rkm+/rZmA0RF+eRvjWYcPkvEOWfAwMc6Q8OM/daNiTzU2AN72RODXIKtv9fIrpRibsZLBTKarfpmVlSra3iIlX94oCRwaiuybSn0sFHuJcNcPXDKDwKWddOuZ1Q1oQ1jgDHDZONOr253MD/EHexH4768zAnMb+Rz8PKHx3L3FUXCeaJZoQNTa9cQaFrNDrQBzKQIDAQABo3gwdjAdBgNVHQ4EFgQUbnCl6SgKptFDUJpZFxFQ8mwHzaUwHwYDVR0jBBgwFoAUbnCl6SgKptFDUJpZFxFQ8mwHzaUwDwYDVR0TAQH/BAUwAwEB/zAjBgNVHREEHDAaghhyc2EtZml4dHVyZS5leGFtcGxlLnRlc3QwDQYJKoZIhvcNAQELBQADggEBAE5Yb86Oeg0IQy6mNUwNvl15EHvtVsNaj0Xbk/gHXyGHxF5IOc9fTD0KOW5BGLuoYAYPNXWJyajzzH58Qtr7FZjhcrkaZc3aospa+Zy3qp6h3D3FXrQ+4oGOoGFzhgPUsI559pFMdFHX7cEt1zC8QmVT0ch9ZU6VLko6FsxT9+ChKF5RkpCy0+J+53PDVtRNr4SGEUKfRUuwZDqh8IQ8DB2SEqvlz5fCMS4+seK8pFkrR0PAZ9odDuZBTStRI8Ik6yfFErKJcZmIMHcDAryR7cRCKcb24cq4c/7EYT++0RrJH8OkuvhUPWycrptzbWFuuI2qxRQl24hFcdQ7inVm5IE=";
    const RSA_PKCS1_DER_BASE64: &str = "MIIEogIBAAKCAQEAp/LnPLzWAUs/yY/y57AyRsp14XaDVFOquy9rE8FDiSEycZPi9Lr4Xmfw0sMzzo3PK4+iZVTm1qX8su4JakXvJAAVDGsPGmz3c9RJPAEb682zByI/cJ5JemEaNeRd8zzT/fUwl8jxdyhmkZcjfL1Rkm+/rZmA0RF+eRvjWYcPkvEOWfAwMc6Q8OM/daNiTzU2AN72RODXIKtv9fIrpRibsZLBTKarfpmVlSra3iIlX94oCRwaiuybSn0sFHuJcNcPXDKDwKWddOuZ1Q1oQ1jgDHDZONOr253MD/EHexH4768zAnMb+Rz8PKHx3L3FUXCeaJZoQNTa9cQaFrNDrQBzKQIDAQABAoIBAAHkAi8JREQGdpwjxwc2CyofTc7fu1p6FEgALCe76dQg3mgY0yV491yKhxle2RjdT+j2xB2n0swptkpR6t2ruTze6+lgA1e9ljO8BKYg9foBdHxxwTW18EdddGLDkDx3cCdTO8sgL0uzVd4T/FsO/3Pb+bzV4a9+puBVg6DTs6KuaWzwIUjW+netY/sLAkPctVd+KE0dismMxA6lRJPVha8qv+4mDmjzFu5LQW+Q/8oaAWb8pBULgZv2JoFvcBav12xsefx+M2AtvXuyz5s5saPhsA5cowDTpriM8hbGbStbUcQUHCjXTdZKeDSqopEU/xMuK8aOkrdIolK2e29YLsECgYEA4/LIeI8cZOtphMLJpBrT/cLJUXDJ8uabSqSMZaGk2ViS89qPRs+IKaQ2Rh+djejMuX4XJ6AJ7GUgAvi1Qem4aWp6URMNkMe1rlBY0Wcy+Hi+VsR3V7gjQ874pVxHGOpzKSgG7Wn9QTsNR1dTonU1DqdFmbSLPY7c82pKxZs3s9kCgYEAvJ3pu998XFdJzjtlGDrzQ28i+tWwgAJiXHD4pYDCjRkMu8zZi6vBi4KsiEhj6geU9KA73BwAUCm5vVKON2WUnj/8GOqxqXalR336n3WCG9X8H+xycN9iJcPCZMW0i4ZRnqcgeJx204vkVUWjr+pXvU6pEWwZ+4R/GIQJHQ0bN9ECgYBnu5R/SKEjS/447GvWwl62nG4BIdLFNyx0S22Y0naychxt3IhXMRpF2PTZ9Ik+izKfN0JSRgI+Ecb/ky7pT/McBdikDIef20JSkT3aDZykdk4oLkAhKyrhMM72cYfpTsgZcp20bQdTKAxi6tqkk7IReQ2zZPX4jYr/Ot/MDVbMAQKBgHGn6kdGVQbDpnq6OaHPK/UPjBGAIJoSVbkEbiA0pYcmeBDWUKSkO71YYaTBkktchDqgL1HkIaAsdHsLuxzQfiyZu8w76BCIqPGajSH3Sg6B9Co8bX1sbhT5kDLvG2sT5izm4l8rUUMKQe3MR+ViHbq6IpCYBlQUNA3OyjsSQbtxAoGAPQ0Rj4frHR89IHHqllR+k6UgtjalkqbAm+GMp8Z3ErUxiIt0idmIm92GrR/eFeHajdQlK2gl6xl6q8s1XzLWQtMYH8048VciZo2S3QD0i655NlgvE1qhiag4TBCNSF1r6xo3vhotOzePz3p88co79e+Ip1FBrfdjk9mpZ+d7BuI=";
    const EC_CERTIFICATE_DER_BASE64: &str = "MIIBvTCCAWOgAwIBAgIUfZzK+c/bkzpOFY15IZR1upc+cGIwCgYIKoZIzj0EAwIwIjEgMB4GA1UEAwwXZWMtZml4dHVyZS5leGFtcGxlLnRlc3QwHhcNMjYwNzE3MjEyOTAxWhcNMzYwNzE0MjEyOTAxWjAiMSAwHgYDVQQDDBdlYy1maXh0dXJlLmV4YW1wbGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKjGfMXHtW2CxXWqtm8tqH2ey3oRlHZ8hPFIOXQg7sYRg3C0tHvxcjW9Sc5+UVMSyJz8ikMzBHfXchhDkGqEKh2jdzB1MB0GA1UdDgQWBBSH7pvX6ymCKRNKyJxTrQsyq9u0/jAfBgNVHSMEGDAWgBSH7pvX6ymCKRNKyJxTrQsyq9u0/jAPBgNVHRMBAf8EBTADAQH/MCIGA1UdEQQbMBmCF2VjLWZpeHR1cmUuZXhhbXBsZS50ZXN0MAoGCCqGSM49BAMCA0gAMEUCIQCai0tzOZvXio4y7cVNlTbFNRT1/7SIy2zc9I2G6jXNuQIgKSgeYQ1ZDjcH2gEvyaTbi/jBdgi15kW1sDL9abXUcaE=";
    const EC_SEC1_DER_BASE64: &str = "MHcCAQEEIIIAMY3o82/f3sE2rGzvoVlyZF2FHEX4JasBcJaGuaN6oAoGCCqGSM49AwEHoUQDQgAEqMZ8xce1bYLFdaq2by2ofZ7LehGUdnyE8Ug5dCDuxhGDcLS0e/FyNb1Jzn5RUxLInPyKQzMEd9dyGEOQaoQqHQ==";

    fn pem(label: &str, der: &[u8]) -> Vec<u8> {
        let encoded = BASE64_STANDARD.encode(der);
        format!("-----BEGIN {label}-----\n{encoded}\n-----END {label}-----\n").into_bytes()
    }

    #[test]
    fn certificate_validity_requires_a_nonempty_interval() {
        assert!(!valid_certificate_interval(10, 10, 10));
        assert!(valid_certificate_interval(9, 10, 10));
    }

    #[test]
    fn identity_material_requires_exact_certificate_and_key_blocks() {
        let generated = generate_ca(NOW).expect("generate CA");
        let certificate = pem("CERTIFICATE", &generated.certificate_chain_der[0]);
        let private_key = pem("PRIVATE KEY", &generated.private_key_pkcs8_der);
        assert!(parse_certificate_chain_pem(&certificate).is_ok());
        assert!(parse_private_key_pem(&private_key).is_ok());

        let mut duplicate = private_key.clone();
        duplicate.extend_from_slice(&private_key);
        assert_eq!(
            parse_private_key_pem(&duplicate),
            Err(IdentityError::InvalidPrivateKey)
        );
        let mut foreign = certificate.clone();
        foreign.extend_from_slice(&private_key);
        assert_eq!(
            parse_certificate_chain_pem(&foreign),
            Err(IdentityError::InvalidCertificate)
        );

        let mut late_malformed = private_key;
        let footer = find_subslice(&late_malformed, PKCS8_END).expect("locate test key footer");
        let last_symbol = late_malformed[..footer]
            .iter()
            .rposition(|byte| !byte.is_ascii_whitespace())
            .expect("locate final Base64 symbol");
        late_malformed[last_symbol] = b'!';
        assert_eq!(
            parse_private_key_pem(&late_malformed),
            Err(IdentityError::InvalidPrivateKey)
        );
    }

    #[test]
    fn identity_material_recognizes_each_supported_unencrypted_key_label() {
        let generated = generate_ca(NOW).expect("generate PKCS#8 identity");
        let fixtures = [
            (
                "PRIVATE KEY",
                generated.certificate_chain_der[0].clone(),
                generated.private_key_pkcs8_der.to_vec(),
            ),
            (
                "RSA PRIVATE KEY",
                BASE64_STANDARD
                    .decode(RSA_CERTIFICATE_DER_BASE64)
                    .expect("decode RSA certificate fixture"),
                BASE64_STANDARD
                    .decode(RSA_PKCS1_DER_BASE64)
                    .expect("decode RSA key fixture"),
            ),
            (
                "EC PRIVATE KEY",
                BASE64_STANDARD
                    .decode(EC_CERTIFICATE_DER_BASE64)
                    .expect("decode EC certificate fixture"),
                BASE64_STANDARD
                    .decode(EC_SEC1_DER_BASE64)
                    .expect("decode EC key fixture"),
            ),
        ];
        for (label, certificate_der, private_key_der) in fixtures {
            let certificates = parse_certificate_chain_pem(&pem("CERTIFICATE", &certificate_der))
                .expect("parse supported certificate fixture");
            let private_key = parse_private_key_pem(&pem(label, &private_key_der))
                .expect("parse supported private-key fixture");
            let identity = TlsIdentity::from_der(certificates, private_key)
                .expect("cryptographically match supported identity fixture");
            identity
                .server_config(
                    &HttpProtocolSet::new(vec![HttpProtocol::Http1])
                        .expect("valid fixture protocol set"),
                )
                .expect("build supported identity server config");
        }
        assert_eq!(
            parse_private_key_pem(&pem("ENCRYPTED PRIVATE KEY", &[0x30, 0x00])),
            Err(IdentityError::InvalidPrivateKey)
        );
    }

    #[test]
    fn identity_rejects_a_mismatched_private_key() {
        let first = generate_ca(NOW).expect("generate first CA");
        let second = generate_ca(NOW).expect("generate second CA");
        assert_eq!(
            TlsIdentity::from_der(
                first.certificate_chain_der,
                Zeroizing::new(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    second.private_key_pkcs8_der.to_vec(),
                )))
            )
            .err(),
            Some(IdentityError::CertificateKeyMismatch)
        );
    }

    #[test]
    fn identity_server_config_preserves_authored_alpn_order() {
        let generated = generate_ca(NOW).expect("generate CA");
        let identity = TlsIdentity::from_der(
            generated.certificate_chain_der,
            Zeroizing::new(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                generated.private_key_pkcs8_der.to_vec(),
            ))),
        )
        .expect("construct identity");
        let protocols = HttpProtocolSet::new(vec![HttpProtocol::Http2, HttpProtocol::Http1])
            .expect("protocol set");
        let config = identity.server_config(&protocols).expect("server config");
        assert_eq!(
            config.alpn_protocols,
            [b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }
}
