//! Bounded canonical trust anchors and strict PEM parsing.

use std::sync::Arc;

use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;

use crate::TlsTrustLoadError;
use crate::projection::{
    CUSTOM_COMPONENT_RETAINED_CEILING, MAX_CUSTOM_DER_BYTES, MAX_CUSTOM_ROOTS,
    MAX_DER_CERTIFICATE_BYTES, MAX_SYSTEM_DER_BYTES, MAX_SYSTEM_ROOTS,
    SYSTEM_COMPONENT_RETAINED_CEILING, projected_component_bytes,
};

const CERTIFICATE_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
const CERTIFICATE_END: &[u8] = b"-----END CERTIFICATE-----";

pub(crate) struct CanonicalRoots {
    der: Arc<[Box<[u8]>]>,
    store: Arc<RootCertStore>,
    der_bytes: usize,
    projected_bytes: u64,
}

impl CanonicalRoots {
    pub(crate) fn custom(certificates: Vec<Vec<u8>>) -> Result<Self, TlsTrustLoadError> {
        Self::new(
            certificates,
            MAX_CUSTOM_ROOTS,
            MAX_CUSTOM_DER_BYTES,
            CUSTOM_COMPONENT_RETAINED_CEILING,
            DuplicatePolicy::Reject,
        )
    }

    pub(crate) fn system(certificates: Vec<Vec<u8>>) -> Result<Self, TlsTrustLoadError> {
        Self::new(
            certificates,
            MAX_SYSTEM_ROOTS,
            MAX_SYSTEM_DER_BYTES,
            SYSTEM_COMPONENT_RETAINED_CEILING,
            DuplicatePolicy::Deduplicate,
        )
    }

    fn new(
        certificates: Vec<Vec<u8>>,
        maximum_count: usize,
        maximum_der_bytes: usize,
        retained_ceiling: u64,
        duplicates: DuplicatePolicy,
    ) -> Result<Self, TlsTrustLoadError> {
        if certificates.is_empty() || certificates.len() > maximum_count {
            return Err(if certificates.is_empty() {
                TlsTrustLoadError::InvalidMaterial
            } else {
                TlsTrustLoadError::ResourceLimit
            });
        }
        let mut certificates = certificates;
        if certificates.iter().any(Vec::is_empty) {
            return Err(TlsTrustLoadError::InvalidMaterial);
        }
        if certificates
            .iter()
            .any(|certificate| certificate.len() > MAX_DER_CERTIFICATE_BYTES)
        {
            return Err(TlsTrustLoadError::ResourceLimit);
        }
        certificates.sort_unstable();
        let duplicate = certificates.windows(2).any(|pair| pair[0] == pair[1]);
        match duplicates {
            DuplicatePolicy::Reject if duplicate => {
                return Err(TlsTrustLoadError::InvalidMaterial);
            }
            DuplicatePolicy::Deduplicate => certificates.dedup(),
            DuplicatePolicy::Reject => {}
        }
        let der_bytes = certificates.iter().try_fold(0_usize, |total, certificate| {
            total.checked_add(certificate.len())
        });
        let Some(der_bytes) = der_bytes else {
            return Err(TlsTrustLoadError::ResourceLimit);
        };
        if der_bytes > maximum_der_bytes {
            return Err(TlsTrustLoadError::ResourceLimit);
        }

        let mut store = RootCertStore::empty();
        for certificate in &certificates {
            store
                .add(CertificateDer::from(certificate.clone()))
                .map_err(|_| TlsTrustLoadError::InvalidMaterial)?;
        }
        if store.is_empty() {
            return Err(TlsTrustLoadError::InvalidMaterial);
        }
        let projected_bytes = projected_component_bytes(der_bytes, certificates.len())?;
        if projected_bytes > retained_ceiling {
            return Err(TlsTrustLoadError::ResourceLimit);
        }
        Ok(Self {
            der: certificates
                .into_iter()
                .map(Vec::into_boxed_slice)
                .collect::<Vec<_>>()
                .into(),
            store: Arc::new(store),
            der_bytes,
            projected_bytes,
        })
    }

    pub(crate) fn der(&self) -> &[Box<[u8]>] {
        &self.der
    }

    pub(crate) fn store(&self) -> Arc<RootCertStore> {
        Arc::clone(&self.store)
    }

    pub(crate) fn count(&self) -> usize {
        self.der.len()
    }

    pub(crate) const fn der_bytes(&self) -> usize {
        self.der_bytes
    }

    pub(crate) const fn projected_bytes(&self) -> u64 {
        self.projected_bytes
    }
}

#[derive(Clone, Copy)]
enum DuplicatePolicy {
    Reject,
    Deduplicate,
}

pub(crate) fn parse_certificate_pem(input: &[u8]) -> Result<Vec<Vec<u8>>, TlsTrustLoadError> {
    let mut remaining = input;
    let mut certificates = Vec::new();
    let mut der_bytes = 0_usize;
    while !remaining.trim_ascii().is_empty() {
        let (block, rest) = take_exact_pem_block(remaining)?;
        let (label, der) =
            pem_rfc7468::decode_vec(block).map_err(|_| TlsTrustLoadError::InvalidMaterial)?;
        if label != "CERTIFICATE" || der.is_empty() {
            return Err(TlsTrustLoadError::InvalidMaterial);
        }
        if der.len() > MAX_DER_CERTIFICATE_BYTES {
            return Err(TlsTrustLoadError::ResourceLimit);
        }
        der_bytes = der_bytes
            .checked_add(der.len())
            .ok_or(TlsTrustLoadError::ResourceLimit)?;
        if der_bytes > MAX_CUSTOM_DER_BYTES {
            return Err(TlsTrustLoadError::ResourceLimit);
        }
        certificates.push(der);
        if certificates.len() > MAX_CUSTOM_ROOTS {
            return Err(TlsTrustLoadError::ResourceLimit);
        }
        remaining = rest;
    }
    if certificates.is_empty() {
        return Err(TlsTrustLoadError::InvalidMaterial);
    }
    Ok(certificates)
}

fn take_exact_pem_block(input: &[u8]) -> Result<(&[u8], &[u8]), TlsTrustLoadError> {
    let trimmed = input.trim_ascii_start();
    if !trimmed.starts_with(CERTIFICATE_BEGIN) {
        return Err(TlsTrustLoadError::InvalidMaterial);
    }
    let end_offset = trimmed
        .windows(CERTIFICATE_END.len())
        .position(|window| window == CERTIFICATE_END)
        .ok_or(TlsTrustLoadError::InvalidMaterial)?;
    let block_end = end_offset
        .checked_add(CERTIFICATE_END.len())
        .ok_or(TlsTrustLoadError::ResourceLimit)?;
    Ok((&trimmed[..block_end], &trimmed[block_end..]))
}

pub(crate) fn logical_union<'a>(
    left: &'a CanonicalRoots,
    right: &'a CanonicalRoots,
) -> Result<(Vec<&'a [u8]>, usize), TlsTrustLoadError> {
    let mut union = Vec::with_capacity(
        left.count()
            .checked_add(right.count())
            .ok_or(TlsTrustLoadError::ResourceLimit)?,
    );
    let mut left_index = 0;
    let mut right_index = 0;
    let mut der_bytes = 0_usize;
    while left_index < left.der().len() || right_index < right.der().len() {
        let next = match (left.der().get(left_index), right.der().get(right_index)) {
            (Some(left), Some(right)) => match left.as_ref().cmp(right.as_ref()) {
                std::cmp::Ordering::Less => {
                    left_index += 1;
                    left.as_ref()
                }
                std::cmp::Ordering::Equal => {
                    left_index += 1;
                    right_index += 1;
                    left.as_ref()
                }
                std::cmp::Ordering::Greater => {
                    right_index += 1;
                    right.as_ref()
                }
            },
            (Some(left), None) => {
                left_index += 1;
                left.as_ref()
            }
            (None, Some(right)) => {
                right_index += 1;
                right.as_ref()
            }
            (None, None) => break,
        };
        der_bytes = der_bytes
            .checked_add(next.len())
            .ok_or(TlsTrustLoadError::ResourceLimit)?;
        union.push(next);
    }
    Ok((union, der_bytes))
}
