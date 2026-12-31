//! Product-neutral TLS/TCP channel contracts and adapters for AW Access Flow.
//!
//! This crate checks transport inputs, projects adapter-owned resources,
//! performs bounded DNS/TCP/TLS setup, and adopts application-owned bound TCP
//! listeners. It does not load files, parse PEM, bind product listeners, or
//! expose its concrete TLS implementation.

mod adapter;

pub use adapter::{
    EstablishedTlsAccessFlowChannel, TlsAccessFlowAdapterError, TlsAccessFlowAdapterFailureKind,
    TlsAccessFlowAdapterSnapshot, TlsAccessFlowAdapterStage, TlsAccessFlowConnector,
    TlsAccessFlowPreparedClientEndpoint, TlsAccessFlowResolution, TlsAccessFlowResolver,
    TlsAccessFlowServerAdapter, TlsAccessFlowServerChannel, TlsAccessFlowServerHandshake,
    TlsAccessFlowTcpListener, TokioTlsAccessFlowResolver,
};

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::{NonZeroU16, NonZeroU64};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use access_tls_trust::PreparedTlsClientTrust;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::Zeroizing;

/// Exact legacy TLS ALPN for AW Access Flow wire version 1.
pub const ACCESS_FLOW_TLS_ALPN_V1: &[u8] = b"aw-access-flow/1";
/// Exact current TLS ALPN for AW Access Flow wire version 2.
pub const ACCESS_FLOW_TLS_ALPN_V2: &[u8] = b"aw-access-flow/2";

/// Maximum number of certificates in a presented server chain.
pub const MAX_SERVER_CHAIN_CERTIFICATES: usize = 8;
/// Maximum bytes in one DER certificate or trust anchor.
pub const MAX_DER_CERTIFICATE_BYTES: usize = 64 * 1024;
/// Maximum aggregate bytes in one DER server certificate chain.
pub const MAX_SERVER_CHAIN_BYTES: usize = 512 * 1024;
/// Maximum bytes in one DER private key.
pub const MAX_PRIVATE_KEY_BYTES: usize = 64 * 1024;
/// Maximum DNS addresses retained for one client flow.
pub const MAX_DNS_ADDRESSES: u16 = 8;
/// Maximum server-side TLS handshake timeout.
pub const MAX_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default number of concurrent TLS handshakes.
pub const DEFAULT_MAX_HANDSHAKES: u16 = 128;
/// Hard maximum number of concurrent TLS handshakes.
pub const HARD_MAX_HANDSHAKES: u16 = 1024;
/// Hard maximum concurrent connections retained per physical source.
pub const HARD_MAX_CONNECTIONS_PER_SOURCE: u16 = 64;
/// Hard maximum accepted handshakes per second for one physical source.
pub const HARD_MAX_HANDSHAKES_PER_SECOND: u16 = 100;
/// Hard maximum source handshake-rate burst.
pub const HARD_MAX_HANDSHAKE_BURST: u16 = 200;
/// Hard maximum number of physical sources retained for abuse control.
pub const HARD_MAX_SOURCE_TABLE_CAPACITY: u32 = 65_536;

/// Conservative retained TLS state for one established channel.
pub const ACTIVE_CHANNEL_BYTES: u64 = 96 * 1024;
/// Server reserve for the canonical exact peer address retained through
/// application admission.
pub const SERVER_PEER_IP_BYTES: u64 = 32;
/// Conservative handshake-phase increment above active TLS state.
///
/// Any buffer capacity retained after the handshake is part of
/// [`ACTIVE_CHANNEL_BYTES`], not this increment.
pub const HANDSHAKE_BYTES: u64 = 64 * 1024;
/// Task allocation reserve counted for every connecting or active channel.
pub const CHANNEL_TASK_BYTES: u64 = 16 * 1024;
/// Client reserve for the bounded peer certificate chain retained by Rustls.
pub const CLIENT_PEER_CHAIN_BYTES: u64 = MAX_SERVER_CHAIN_BYTES as u64;
/// Client reserve for the bounded ordered DNS-address set.
pub const CLIENT_DNS_ADDRESS_BYTES: u64 = 256;
/// Control reserve retained by one security-material generation.
pub const GENERATION_CONTROL_BYTES: u64 = 64 * 1024;
/// Retained abuse-control state for one physical source.
pub const SOURCE_ENTRY_BYTES: u64 = 256;
/// Accounting reserve for one logical permit slot.
pub const PERMIT_SLOT_BYTES: u64 = 8;
/// Server listener and admission-control reserve.
pub const LISTENER_CONTROL_BYTES: u64 = 64 * 1024;
/// One descriptor accepted by the fixed listener coordinator while it applies
/// no-wait pre-handshake admission.
pub const SERVER_ACCEPT_CANDIDATE_DESCRIPTORS: u64 = 1;
/// Hard maximum simultaneous client setup channels.
pub const HARD_MAX_CLIENT_CONNECTING_CHANNELS: u32 = 1024;
/// Hard maximum admitted active channels in one projection.
pub const HARD_MAX_ACTIVE_CHANNELS: u32 = 65_536;

/// A fixed, sanitized TLS contract failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TlsAccessFlowContractError {
    /// A remote address did not contain exactly one valid host and nonzero port.
    InvalidAddress,
    /// A configured server name was not a canonical DNS name or IP literal.
    InvalidServerName,
    /// A material collection was empty.
    EmptyMaterial,
    /// A certificate or trust-anchor count exceeded its fixed bound.
    CertificateCountExceeded,
    /// One DER certificate or trust anchor exceeded its fixed bound.
    CertificateSizeExceeded,
    /// Aggregate DER certificate or trust material exceeded its fixed bound.
    CertificateAggregateExceeded,
    /// A DER certificate or trust anchor was duplicated.
    DuplicateCertificate,
    /// DER private-key material exceeded its fixed bound.
    PrivateKeySizeExceeded,
    /// A generation identifier was zero.
    InvalidGeneration,
    /// A timeout was zero or exceeded its fixed maximum.
    InvalidTimeout,
    /// A client or abuse-control limit was zero or exceeded its fixed maximum.
    InvalidLimit,
    /// Checked resource accounting overflowed.
    ResourceOverflow,
}

impl Display for TlsAccessFlowContractError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidAddress => "invalid TLS access flow address",
            Self::InvalidServerName => "invalid TLS access flow server name",
            Self::EmptyMaterial => "TLS access flow material is empty",
            Self::CertificateCountExceeded => "TLS access flow certificate count exceeds its limit",
            Self::CertificateSizeExceeded => "TLS access flow certificate size exceeds its limit",
            Self::CertificateAggregateExceeded => {
                "TLS access flow certificate aggregate exceeds its limit"
            }
            Self::DuplicateCertificate => "TLS access flow certificate material is duplicated",
            Self::PrivateKeySizeExceeded => "TLS access flow private key size exceeds its limit",
            Self::InvalidGeneration => "invalid TLS access flow generation",
            Self::InvalidTimeout => "invalid TLS access flow timeout",
            Self::InvalidLimit => "invalid TLS access flow resource limit",
            Self::ResourceOverflow => "TLS access flow resource projection overflow",
        })
    }
}

impl Error for TlsAccessFlowContractError {}

/// The checked kind of one canonical TLS host.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TlsAccessFlowHostKind {
    /// A lower-case ASCII IDNA DNS name.
    Dns,
    /// One canonical IP literal.
    Ip,
}

#[derive(Clone, Eq, Hash, PartialEq)]
enum TlsAccessFlowHostValue {
    Dns(Box<str>),
    Ip(IpAddr),
}

/// One invariant-preserving canonical DNS name or IP literal.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct TlsAccessFlowHost(TlsAccessFlowHostValue);

impl TlsAccessFlowHost {
    fn parse_address_host(value: &str) -> Result<Self, TlsAccessFlowContractError> {
        let host = canonical_host(value, TlsAccessFlowContractError::InvalidAddress)?;
        if let TlsAccessFlowHostValue::Ip(address) = host.0
            && invalid_destination_ip(address)
        {
            return Err(TlsAccessFlowContractError::InvalidAddress);
        }
        Ok(host)
    }

    fn retained_bytes(&self) -> usize {
        match &self.0 {
            TlsAccessFlowHostValue::Dns(name) => name.len(),
            TlsAccessFlowHostValue::Ip(IpAddr::V4(_)) => size_of::<Ipv4Addr>(),
            TlsAccessFlowHostValue::Ip(IpAddr::V6(_)) => size_of::<Ipv6Addr>(),
        }
    }

    /// Returns whether this host is a DNS name or IP literal.
    #[must_use]
    pub const fn kind(&self) -> TlsAccessFlowHostKind {
        match &self.0 {
            TlsAccessFlowHostValue::Dns(_) => TlsAccessFlowHostKind::Dns,
            TlsAccessFlowHostValue::Ip(_) => TlsAccessFlowHostKind::Ip,
        }
    }

    /// Returns the canonical DNS name, when this is a DNS host.
    #[must_use]
    pub fn dns_name(&self) -> Option<&str> {
        match &self.0 {
            TlsAccessFlowHostValue::Dns(name) => Some(name),
            TlsAccessFlowHostValue::Ip(_) => None,
        }
    }

    /// Returns the parsed address, when this is an IP host.
    #[must_use]
    pub const fn ip_address(&self) -> Option<IpAddr> {
        match &self.0 {
            TlsAccessFlowHostValue::Dns(_) => None,
            TlsAccessFlowHostValue::Ip(address) => Some(*address),
        }
    }
}

impl Debug for TlsAccessFlowHost {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("TlsAccessFlowHost([redacted])")
    }
}

/// One checked remote TLS/TCP address.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct TlsAccessFlowAddress {
    host: TlsAccessFlowHost,
    port: NonZeroU16,
}

impl TlsAccessFlowAddress {
    /// Parses and canonicalizes exactly one DNS-or-IP host plus a nonzero port.
    ///
    /// IPv6 literals require brackets. Unspecified, multicast, broadcast, and
    /// unscoped link-local IP destinations are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`TlsAccessFlowContractError::InvalidAddress`] for any malformed
    /// or rejected address.
    pub fn parse(value: &str) -> Result<Self, TlsAccessFlowContractError> {
        let bracketed = value.starts_with('[');
        let (host, port_text) = split_host_port(value)?;
        let port = NonZeroU16::new(
            port_text
                .parse::<u16>()
                .map_err(|_| TlsAccessFlowContractError::InvalidAddress)?,
        )
        .ok_or(TlsAccessFlowContractError::InvalidAddress)?;
        if port.get().to_string() != port_text {
            return Err(TlsAccessFlowContractError::InvalidAddress);
        }
        let host = TlsAccessFlowHost::parse_address_host(host)?;
        if bracketed && !matches!(host.ip_address(), Some(IpAddr::V6(_))) {
            return Err(TlsAccessFlowContractError::InvalidAddress);
        }
        Ok(Self { host, port })
    }

    /// Returns the canonical host independently of the verification name.
    #[must_use]
    pub const fn host(&self) -> &TlsAccessFlowHost {
        &self.host
    }

    /// Returns the checked nonzero TCP port.
    #[must_use]
    pub const fn port(&self) -> NonZeroU16 {
        self.port
    }

    fn retained_bytes(&self) -> usize {
        self.host
            .retained_bytes()
            .saturating_add(size_of::<NonZeroU16>())
    }
}

impl FromStr for TlsAccessFlowAddress {
    type Err = TlsAccessFlowContractError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl Debug for TlsAccessFlowAddress {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("TlsAccessFlowAddress([redacted])")
    }
}

/// One independently configured canonical TLS verification name.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct TlsAccessFlowServerName(TlsAccessFlowHost);

impl TlsAccessFlowServerName {
    /// Parses and canonicalizes one DNS name or IP literal.
    ///
    /// This name is independent from connection address resolution.
    ///
    /// # Errors
    ///
    /// Returns [`TlsAccessFlowContractError::InvalidServerName`] for an empty,
    /// malformed, wildcard, or root-dot-terminated name.
    pub fn parse(value: &str) -> Result<Self, TlsAccessFlowContractError> {
        canonical_host(value, TlsAccessFlowContractError::InvalidServerName).map(Self)
    }

    /// Returns the canonical DNS name or parsed IP literal.
    #[must_use]
    pub const fn host(&self) -> &TlsAccessFlowHost {
        &self.0
    }

    fn retained_bytes(&self) -> usize {
        self.0.retained_bytes()
    }
}

impl FromStr for TlsAccessFlowServerName {
    type Err = TlsAccessFlowContractError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl Debug for TlsAccessFlowServerName {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("TlsAccessFlowServerName([redacted])")
    }
}

fn split_host_port(value: &str) -> Result<(&str, &str), TlsAccessFlowContractError> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, port) = rest
            .split_once("]:")
            .ok_or(TlsAccessFlowContractError::InvalidAddress)?;
        if host.is_empty() || port.is_empty() || port.contains(':') {
            return Err(TlsAccessFlowContractError::InvalidAddress);
        }
        return Ok((host, port));
    }
    let (host, port) = value
        .rsplit_once(':')
        .ok_or(TlsAccessFlowContractError::InvalidAddress)?;
    if host.is_empty() || port.is_empty() || host.contains(':') || port.contains(':') {
        return Err(TlsAccessFlowContractError::InvalidAddress);
    }
    Ok((host, port))
}

fn canonical_host(
    value: &str,
    error: TlsAccessFlowContractError,
) -> Result<TlsAccessFlowHost, TlsAccessFlowContractError> {
    if value.is_empty()
        || value.ends_with('.')
        || value.starts_with('.')
        || value.contains('*')
        || value.chars().any(char::is_whitespace)
    {
        return Err(error);
    }
    if !value.is_ascii() || value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(error);
    }
    if let Ok(address) = value.parse::<IpAddr>() {
        if address.to_string() != value {
            return Err(error);
        }
        return Ok(TlsAccessFlowHost(TlsAccessFlowHostValue::Ip(address)));
    }
    let ascii = idna::domain_to_ascii(value).map_err(|_| error)?;
    if ascii.is_empty()
        || ascii.len() > 253
        || ascii != value
        || is_legacy_ipv4_spelling(&ascii)
        || ascii
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        || !ascii.split('.').all(valid_dns_label)
    {
        return Err(error);
    }
    Ok(TlsAccessFlowHost(TlsAccessFlowHostValue::Dns(
        ascii.into_boxed_str(),
    )))
}

fn is_legacy_ipv4_spelling(host: &str) -> bool {
    let parts: Vec<_> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    let Some(numbers) = parts
        .iter()
        .map(|part| parse_legacy_ipv4_number(part))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    if numbers[..numbers.len() - 1]
        .iter()
        .any(|number| *number > 255)
    {
        return false;
    }
    numbers[numbers.len() - 1] < (1_u64 << (8 * (5 - numbers.len())))
}

fn parse_legacy_ipv4_number(raw: &str) -> Option<u64> {
    let (digits, radix) =
        if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            (hex, 16)
        } else if raw.len() > 1 && raw.starts_with('0') {
            (&raw[1..], 8)
        } else {
            (raw, 10)
        };
    if digits.is_empty() {
        return (raw == "0").then_some(0);
    }
    u64::from_str_radix(digits, radix).ok()
}

fn valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && label
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
        && label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn invalid_destination_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_unspecified()
                || address.is_multicast()
                || address.is_broadcast()
                || address.is_link_local()
        }
        IpAddr::V6(address) => {
            address.is_unspecified()
                || address.is_multicast()
                || address.is_unicast_link_local()
                || address.to_ipv4_mapped().is_some()
        }
    }
}

/// One monotonic identifier for an immutable security-material generation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TlsAccessFlowGeneration(NonZeroU64);

impl TlsAccessFlowGeneration {
    /// Creates a nonzero generation identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TlsAccessFlowContractError::InvalidGeneration`] for zero.
    pub fn new(value: u64) -> Result<Self, TlsAccessFlowContractError> {
        NonZeroU64::new(value)
            .map(Self)
            .ok_or(TlsAccessFlowContractError::InvalidGeneration)
    }

    /// Returns the nonzero generation value.
    #[must_use]
    pub const fn get(self) -> NonZeroU64 {
        self.0
    }
}

/// Structurally bounded presented DER certificate chain.
pub struct TlsAccessFlowCertificateChain {
    certificates: Box<[Box<[u8]>]>,
    der_bytes: usize,
}

impl TlsAccessFlowCertificateChain {
    /// Checks one nonempty presented DER certificate chain.
    ///
    /// # Errors
    ///
    /// Returns a fixed contract error for empty, over-count, over-size, or
    /// aggregate-over-size material.
    pub fn new(certificates: Vec<Vec<u8>>) -> Result<Self, TlsAccessFlowContractError> {
        let (certificates, der_bytes) = checked_certificates(
            certificates,
            MAX_SERVER_CHAIN_CERTIFICATES,
            MAX_SERVER_CHAIN_BYTES,
        )?;
        Ok(Self {
            certificates,
            der_bytes,
        })
    }

    /// Returns the number of presented certificates.
    #[must_use]
    pub fn certificate_count(&self) -> usize {
        self.certificates.len()
    }

    /// Returns aggregate retained DER bytes.
    #[must_use]
    pub const fn der_bytes(&self) -> usize {
        self.der_bytes
    }
}

impl Debug for TlsAccessFlowCertificateChain {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsAccessFlowCertificateChain")
            .field("certificates", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// Move-only, clearing DER private-key material.
///
/// This type cannot be cloned and never formats or returns the key bytes.
///
/// ```compile_fail
/// # use access_flow_tls::TlsAccessFlowPrivateKey;
/// let key = TlsAccessFlowPrivateKey::new(vec![1]).unwrap();
/// let _copy = key.clone();
/// ```
pub struct TlsAccessFlowPrivateKey(Zeroizing<Vec<u8>>);

impl TlsAccessFlowPrivateKey {
    /// Moves nonempty, bounded DER private-key bytes into clearing storage.
    ///
    /// This constructor performs no cryptographic key parsing.
    ///
    /// # Errors
    ///
    /// Returns a fixed contract error for empty or over-size material.
    pub fn new(der: Vec<u8>) -> Result<Self, TlsAccessFlowContractError> {
        let der = Zeroizing::new(der);
        if der.is_empty() {
            return Err(TlsAccessFlowContractError::EmptyMaterial);
        }
        if der.len() > MAX_PRIVATE_KEY_BYTES {
            return Err(TlsAccessFlowContractError::PrivateKeySizeExceeded);
        }
        Ok(Self(der))
    }

    /// Returns retained private-key bytes without exposing them.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether the private key is empty.
    ///
    /// A successfully constructed key is never empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Debug for TlsAccessFlowPrivateKey {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("TlsAccessFlowPrivateKey([redacted])")
    }
}

/// Complete structurally bounded server identity for one immutable generation.
///
/// ```compile_fail
/// use access_flow_tls::TlsAccessFlowServerIdentity;
/// let _ = TlsAccessFlowServerIdentity {
///     generation: todo!(),
///     chain: todo!(),
///     private_key: todo!(),
/// };
/// ```
pub struct TlsAccessFlowServerIdentity {
    generation: TlsAccessFlowGeneration,
    chain: TlsAccessFlowCertificateChain,
    private_key: TlsAccessFlowPrivateKey,
}

impl TlsAccessFlowServerIdentity {
    /// Combines already bounded identity material.
    ///
    /// Certificate parsing, validity, usage, presented-chain consistency, and
    /// key-match checks remain adapter construction responsibilities. The
    /// adapter owns no trust anchor or expected subject name: configured trust
    /// and name authentication remain client responsibilities, and a
    /// one-certificate chain is therefore valid input after leaf checks.
    #[must_use]
    pub const fn new(
        generation: TlsAccessFlowGeneration,
        chain: TlsAccessFlowCertificateChain,
        private_key: TlsAccessFlowPrivateKey,
    ) -> Self {
        Self {
            generation,
            chain,
            private_key,
        }
    }

    /// Returns this immutable identity generation identifier.
    #[must_use]
    pub const fn generation(&self) -> TlsAccessFlowGeneration {
        self.generation
    }

    /// Returns the bounded certificate chain.
    #[must_use]
    pub const fn certificate_chain(&self) -> &TlsAccessFlowCertificateChain {
        &self.chain
    }

    /// Returns retained private-key bytes without exposing them.
    #[must_use]
    pub fn private_key_bytes(&self) -> usize {
        self.private_key.len()
    }
}

impl Debug for TlsAccessFlowServerIdentity {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsAccessFlowServerIdentity")
            .field("generation", &self.generation)
            .field("material", &"[redacted]")
            .finish_non_exhaustive()
    }
}

type DerCollection = Box<[Box<[u8]>]>;
type CheckedDerCollection = (DerCollection, usize);

fn checked_certificates(
    certificates: Vec<Vec<u8>>,
    max_count: usize,
    max_aggregate: usize,
) -> Result<CheckedDerCollection, TlsAccessFlowContractError> {
    if certificates.is_empty() {
        return Err(TlsAccessFlowContractError::EmptyMaterial);
    }
    if certificates.len() > max_count {
        return Err(TlsAccessFlowContractError::CertificateCountExceeded);
    }
    let mut aggregate = 0usize;
    let mut checked = Vec::with_capacity(certificates.len());
    for certificate in certificates {
        if certificate.is_empty() {
            return Err(TlsAccessFlowContractError::EmptyMaterial);
        }
        if certificate.len() > MAX_DER_CERTIFICATE_BYTES {
            return Err(TlsAccessFlowContractError::CertificateSizeExceeded);
        }
        aggregate = aggregate
            .checked_add(certificate.len())
            .ok_or(TlsAccessFlowContractError::CertificateAggregateExceeded)?;
        if aggregate > max_aggregate {
            return Err(TlsAccessFlowContractError::CertificateAggregateExceeded);
        }
        if checked
            .iter()
            .any(|existing| <Box<[u8]>>::as_ref(existing) == certificate.as_slice())
        {
            return Err(TlsAccessFlowContractError::DuplicateCertificate);
        }
        checked.push(certificate.into_boxed_slice());
    }
    Ok((checked.into_boxed_slice(), aggregate))
}

/// One checked client TLS endpoint and immutable trust generation.
pub struct TlsAccessFlowClientEndpoint {
    address: TlsAccessFlowAddress,
    server_name: TlsAccessFlowServerName,
    trust: Arc<PreparedTlsClientTrust>,
}

impl TlsAccessFlowClientEndpoint {
    /// Combines independent checked connection and verification inputs.
    #[must_use]
    pub fn new(
        address: TlsAccessFlowAddress,
        server_name: TlsAccessFlowServerName,
        trust: Arc<PreparedTlsClientTrust>,
    ) -> Self {
        Self {
            address,
            server_name,
            trust,
        }
    }

    /// Returns the checked connection address.
    #[must_use]
    pub const fn address(&self) -> &TlsAccessFlowAddress {
        &self.address
    }

    /// Returns the independently configured verification name.
    #[must_use]
    pub const fn server_name(&self) -> &TlsAccessFlowServerName {
        &self.server_name
    }

    /// Returns the immutable trust generation.
    #[must_use]
    pub fn trust(&self) -> &PreparedTlsClientTrust {
        &self.trust
    }

    fn retained_bytes(&self) -> Result<u64, TlsAccessFlowContractError> {
        usize_to_u64(self.address.retained_bytes())?
            .checked_add(usize_to_u64(self.server_name.retained_bytes())?)
            .ok_or(TlsAccessFlowContractError::ResourceOverflow)
    }
}

impl Debug for TlsAccessFlowClientEndpoint {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("TlsAccessFlowClientEndpoint([redacted])")
    }
}

/// A checked nonzero server handshake timeout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsAccessFlowHandshakeTimeout(Duration);

impl TlsAccessFlowHandshakeTimeout {
    /// Checks a nonzero timeout no greater than 30 seconds.
    ///
    /// # Errors
    ///
    /// Returns [`TlsAccessFlowContractError::InvalidTimeout`] outside the bound.
    pub fn new(value: Duration) -> Result<Self, TlsAccessFlowContractError> {
        if value.is_zero() || value > MAX_HANDSHAKE_TIMEOUT {
            return Err(TlsAccessFlowContractError::InvalidTimeout);
        }
        Ok(Self(value))
    }

    /// Returns the checked timeout.
    #[must_use]
    pub const fn get(self) -> Duration {
        self.0
    }
}

/// Checked physical-source pre-admission abuse-control limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsAccessFlowPerSourceLimits {
    max_connections_per_source: u16,
    handshakes_per_second: u16,
    handshake_burst: u16,
    source_table_capacity: u32,
}

impl TlsAccessFlowPerSourceLimits {
    /// Checks every nonzero physical-source limit against its hard maximum.
    ///
    /// # Errors
    ///
    /// Returns [`TlsAccessFlowContractError::InvalidLimit`] when any field is
    /// zero or exceeds its hard maximum.
    pub fn new(
        max_connections_per_source: u16,
        handshakes_per_second: u16,
        handshake_burst: u16,
        source_table_capacity: u32,
    ) -> Result<Self, TlsAccessFlowContractError> {
        if !(1..=HARD_MAX_CONNECTIONS_PER_SOURCE).contains(&max_connections_per_source)
            || !(1..=HARD_MAX_HANDSHAKES_PER_SECOND).contains(&handshakes_per_second)
            || !(1..=HARD_MAX_HANDSHAKE_BURST).contains(&handshake_burst)
            || !(1..=HARD_MAX_SOURCE_TABLE_CAPACITY).contains(&source_table_capacity)
        {
            return Err(TlsAccessFlowContractError::InvalidLimit);
        }
        Ok(Self {
            max_connections_per_source,
            handshakes_per_second,
            handshake_burst,
            source_table_capacity,
        })
    }

    /// Returns the maximum retained connections for one physical source.
    #[must_use]
    pub const fn max_connections_per_source(self) -> u16 {
        self.max_connections_per_source
    }

    /// Returns the accepted handshake rate for one physical source.
    #[must_use]
    pub const fn handshakes_per_second(self) -> u16 {
        self.handshakes_per_second
    }

    /// Returns the accepted handshake burst for one physical source.
    #[must_use]
    pub const fn handshake_burst(self) -> u16 {
        self.handshake_burst
    }

    /// Returns the fixed abuse source-table capacity.
    #[must_use]
    pub const fn source_table_capacity(self) -> u32 {
        self.source_table_capacity
    }
}

/// Checked server-side pre-admission limits.
///
/// The global handshake limit is always active. Physical-source tracking is
/// optional and allocates no source table when omitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsAccessFlowServerLimits {
    max_handshakes: u16,
    per_source: Option<TlsAccessFlowPerSourceLimits>,
}

impl TlsAccessFlowServerLimits {
    /// Checks the nonzero global handshake limit against its hard maximum.
    ///
    /// # Errors
    ///
    /// Returns [`TlsAccessFlowContractError::InvalidLimit`] when
    /// `max_handshakes` is zero or exceeds its hard maximum.
    pub fn new(
        max_handshakes: u16,
        per_source: Option<TlsAccessFlowPerSourceLimits>,
    ) -> Result<Self, TlsAccessFlowContractError> {
        if !(1..=HARD_MAX_HANDSHAKES).contains(&max_handshakes) {
            return Err(TlsAccessFlowContractError::InvalidLimit);
        }
        Ok(Self {
            max_handshakes,
            per_source,
        })
    }

    /// Returns the maximum concurrent TLS handshakes.
    #[must_use]
    pub const fn max_handshakes(self) -> u16 {
        self.max_handshakes
    }

    /// Returns configured physical-source controls, when enabled.
    #[must_use]
    pub const fn per_source(self) -> Option<TlsAccessFlowPerSourceLimits> {
        self.per_source
    }
}

/// Checked client-side address-retention limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsAccessFlowClientLimits {
    max_dns_addresses: u16,
}

impl TlsAccessFlowClientLimits {
    /// Checks a nonzero DNS result bound no greater than eight.
    ///
    /// # Errors
    ///
    /// Returns [`TlsAccessFlowContractError::InvalidLimit`] outside the bound.
    pub fn new(max_dns_addresses: u16) -> Result<Self, TlsAccessFlowContractError> {
        if !(1..=MAX_DNS_ADDRESSES).contains(&max_dns_addresses) {
            return Err(TlsAccessFlowContractError::InvalidLimit);
        }
        Ok(Self { max_dns_addresses })
    }

    /// Returns the maximum unique DNS addresses retained for one flow.
    #[must_use]
    pub const fn max_dns_addresses(self) -> u16 {
        self.max_dns_addresses
    }
}

impl Default for TlsAccessFlowClientLimits {
    fn default() -> Self {
        Self {
            max_dns_addresses: MAX_DNS_ADDRESSES,
        }
    }
}

/// The only negotiated TLS protocol version accepted by this adapter.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TlsAccessFlowVersion {
    /// TLS version 1.3.
    Tls13,
}

/// One ring-provider TLS 1.3 cipher-suite fact.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TlsAccessFlowCipherSuite {
    /// `TLS_AES_256_GCM_SHA384`.
    Aes256GcmSha384,
    /// `TLS_AES_128_GCM_SHA256`.
    Aes128GcmSha256,
    /// `TLS_CHACHA20_POLY1305_SHA256`.
    Chacha20Poly1305Sha256,
}

/// Sanitized, non-identity facts for one authenticated TLS channel.
///
/// There is intentionally no public constructor: only the private TLS adapter
/// may attest negotiated facts. The type carries no physical peer, certificate,
/// trust, server-name, or workload-identity value.
///
/// ```compile_fail
/// use access_flow_tls::{
///     TlsAccessFlowChannelFacts, TlsAccessFlowCipherSuite, TlsAccessFlowVersion,
/// };
/// let _ = TlsAccessFlowChannelFacts {
///     version: TlsAccessFlowVersion::Tls13,
///     cipher_suite: TlsAccessFlowCipherSuite::Aes256GcmSha384,
/// };
/// ```
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TlsAccessFlowChannelFacts {
    version: TlsAccessFlowVersion,
    cipher_suite: TlsAccessFlowCipherSuite,
    wire_version: access_flow::AccessFlowWireVersion,
}

impl TlsAccessFlowChannelFacts {
    #[allow(dead_code)]
    pub(crate) const fn new(
        cipher_suite: TlsAccessFlowCipherSuite,
        wire_version: access_flow::AccessFlowWireVersion,
    ) -> Self {
        Self {
            version: TlsAccessFlowVersion::Tls13,
            cipher_suite,
            wire_version,
        }
    }

    /// Returns the required negotiated TLS version.
    #[must_use]
    pub const fn version(self) -> TlsAccessFlowVersion {
        self.version
    }

    /// Returns the negotiated ring-provider TLS 1.3 cipher suite.
    #[must_use]
    pub const fn cipher_suite(self) -> TlsAccessFlowCipherSuite {
        self.cipher_suite
    }

    /// Returns the AW Access Flow wire version bound by ALPN.
    #[must_use]
    pub const fn wire_version(self) -> access_flow::AccessFlowWireVersion {
        self.wire_version
    }

    /// Returns the exact selected Access Flow ALPN.
    #[must_use]
    pub const fn alpn(self) -> &'static [u8] {
        match self.wire_version {
            access_flow::AccessFlowWireVersion::One => ACCESS_FLOW_TLS_ALPN_V1,
            access_flow::AccessFlowWireVersion::Two => ACCESS_FLOW_TLS_ALPN_V2,
        }
    }
}

trait TlsAccessFlowIo: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> TlsAccessFlowIo for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

/// Opaque asynchronous byte stream for one authenticated TLS Access Flow.
///
/// The wrapper exposes only the portable asynchronous byte-stream contract.
/// Concrete TCP, TLS-library, and client/server stream types remain private.
///
/// ```compile_fail
/// let _ = access_flow_tls::TlsAccessFlowStream {};
/// ```
pub struct TlsAccessFlowStream {
    inner: Pin<Box<dyn TlsAccessFlowIo>>,
    facts: TlsAccessFlowChannelFacts,
}

impl TlsAccessFlowStream {
    pub(crate) fn new<S>(stream: S, facts: TlsAccessFlowChannelFacts) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self {
            inner: Box::pin(stream),
            facts,
        }
    }

    /// Returns sanitized negotiated channel facts.
    #[must_use]
    pub const fn channel_facts(&self) -> TlsAccessFlowChannelFacts {
        self.facts
    }
}

impl Debug for TlsAccessFlowStream {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("TlsAccessFlowStream")
    }
}

impl AsyncRead for TlsAccessFlowStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.inner.as_mut().poll_read(context, buffer)
    }
}

impl AsyncWrite for TlsAccessFlowStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.inner.as_mut().poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.as_mut().poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.as_mut().poll_shutdown(context)
    }
}

/// Complete checked adapter-owned resource projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsAccessFlowResourceProjection {
    /// Adapter-owned security-generation bytes, including its control reserve.
    ///
    /// Client projections report zero because the shared trust candidate owns
    /// its generation, component, and unique effective-plan projection.
    generation_bytes: u64,
    /// Retained endpoint or source-table bytes.
    endpoint_bytes: u64,
    /// Maximum simultaneous connecting-channel bytes.
    connecting_bytes: u64,
    /// Maximum simultaneous active-channel bytes.
    active_bytes: u64,
    /// Bytes reserved for every projected logical permit slot.
    permit_bytes: u64,
    /// Total checked retained and concurrent bytes.
    total_bytes: u64,
    /// Listener, no-wait accept candidate, connecting, and active descriptors.
    descriptors: u64,
    /// Listener, connecting, and active owned tasks.
    tasks: u64,
    /// Global, handshake, preface, admitted, and source permit slots.
    permits: u64,
}

impl TlsAccessFlowResourceProjection {
    /// Returns adapter-owned security-generation bytes.
    #[must_use]
    pub const fn generation_bytes(self) -> u64 {
        self.generation_bytes
    }

    /// Returns retained endpoint or source-table bytes.
    #[must_use]
    pub const fn endpoint_bytes(self) -> u64 {
        self.endpoint_bytes
    }

    /// Returns maximum simultaneous connecting-phase bytes.
    #[must_use]
    pub const fn connecting_bytes(self) -> u64 {
        self.connecting_bytes
    }

    /// Returns maximum simultaneous active-channel bytes.
    #[must_use]
    pub const fn active_bytes(self) -> u64 {
        self.active_bytes
    }

    /// Returns bytes reserved for logical permit slots.
    #[must_use]
    pub const fn permit_bytes(self) -> u64 {
        self.permit_bytes
    }

    /// Returns total checked adapter-owned bytes.
    #[must_use]
    pub const fn total_bytes(self) -> u64 {
        self.total_bytes
    }

    /// Returns the total descriptor ceiling.
    #[must_use]
    pub const fn descriptors(self) -> u64 {
        self.descriptors
    }

    /// Returns the total owned-task ceiling.
    #[must_use]
    pub const fn tasks(self) -> u64 {
        self.tasks
    }

    /// Returns the total logical-permit ceiling.
    #[must_use]
    pub const fn permits(self) -> u64 {
        self.permits
    }
}

/// Projects one client endpoint and its connecting and active channel ceilings.
///
/// The two ceilings represent channels simultaneously in each phase.
/// Connecting bytes include retained TLS state and peer chain plus setup-only
/// handshake and DNS reserves. Active bytes include retained TLS state and peer
/// chain for the independently concurrent active population. The relay owns
/// client tasks and permits, so this adapter projection does not count them.
/// The product must account for the shared trust candidate once; this
/// per-endpoint projection does not duplicate candidate generation, component,
/// or effective-plan state.
///
/// # Errors
///
/// Returns [`TlsAccessFlowContractError::InvalidLimit`] for a zero ceiling or
/// [`TlsAccessFlowContractError::ResourceOverflow`] for checked overflow.
pub fn project_tls_client_resources(
    endpoint: &TlsAccessFlowClientEndpoint,
    max_connecting: u32,
    max_active: u32,
) -> Result<TlsAccessFlowResourceProjection, TlsAccessFlowContractError> {
    if !(1..=HARD_MAX_CLIENT_CONNECTING_CHANNELS).contains(&max_connecting)
        || !(1..=HARD_MAX_ACTIVE_CHANNELS).contains(&max_active)
    {
        return Err(TlsAccessFlowContractError::InvalidLimit);
    }
    let generation_bytes = 0;
    let endpoint_bytes = endpoint.retained_bytes()?;
    let connecting_unit = checked_sum(&[
        ACTIVE_CHANNEL_BYTES,
        HANDSHAKE_BYTES,
        CLIENT_PEER_CHAIN_BYTES,
        CLIENT_DNS_ADDRESS_BYTES,
    ])?;
    let connecting_bytes = checked_mul(u64::from(max_connecting), connecting_unit)?;
    let active_unit = checked_add(ACTIVE_CHANNEL_BYTES, CLIENT_PEER_CHAIN_BYTES)?;
    let active_bytes = checked_mul(u64::from(max_active), active_unit)?;
    let descriptors = checked_add(u64::from(max_connecting), u64::from(max_active))?;
    project_resource_totals(ProjectionComponents {
        generation_bytes,
        endpoint_bytes,
        connecting_bytes,
        active_bytes,
        permit_bytes: 0,
        descriptors,
        tasks: 0,
        permits: 0,
    })
}

/// Projects one server identity, listener, optional abuse table, and channel
/// ceilings.
///
/// The handshake limit controls global, handshake, and preface permits. The
/// active ceiling controls admitted permits. When physical-source controls are
/// enabled, the fixed source table reserves every configured per-source
/// connection slot.
///
/// # Errors
///
/// Returns [`TlsAccessFlowContractError::InvalidLimit`] for a zero active
/// ceiling or [`TlsAccessFlowContractError::ResourceOverflow`] for checked
/// overflow.
pub fn project_tls_server_resources(
    identity: &TlsAccessFlowServerIdentity,
    limits: TlsAccessFlowServerLimits,
    max_active: u32,
) -> Result<TlsAccessFlowResourceProjection, TlsAccessFlowContractError> {
    if !(1..=HARD_MAX_ACTIVE_CHANNELS).contains(&max_active) {
        return Err(TlsAccessFlowContractError::InvalidLimit);
    }
    let generation_der = checked_add(
        usize_to_u64(identity.certificate_chain().der_bytes())?,
        usize_to_u64(identity.private_key_bytes())?,
    )?;
    let generation_bytes = checked_add(generation_der, GENERATION_CONTROL_BYTES)?;
    let (source_table_bytes, source_permits) = limits.per_source().map_or(
        Ok((0, 0)),
        |per_source| -> Result<_, TlsAccessFlowContractError> {
            let sources = u64::from(per_source.source_table_capacity());
            Ok((
                checked_mul(sources, SOURCE_ENTRY_BYTES)?,
                checked_mul(sources, u64::from(per_source.max_connections_per_source()))?,
            ))
        },
    )?;
    let endpoint_bytes = checked_add(source_table_bytes, LISTENER_CONTROL_BYTES)?;
    let connecting_unit =
        checked_sum(&[ACTIVE_CHANNEL_BYTES, HANDSHAKE_BYTES, CHANNEL_TASK_BYTES])?;
    let active_unit = checked_sum(&[
        ACTIVE_CHANNEL_BYTES,
        CHANNEL_TASK_BYTES,
        SERVER_PEER_IP_BYTES,
    ])?;
    let connecting = u64::from(limits.max_handshakes());
    let active = u64::from(max_active);
    let connecting_bytes = checked_mul(connecting, connecting_unit)?;
    let active_bytes = checked_mul(active, active_unit)?;
    let permits = checked_sum(&[checked_mul(connecting, 3)?, active, source_permits])?;
    let permit_bytes = checked_mul(permits, PERMIT_SLOT_BYTES)?;
    let descriptors = checked_sum(&[1, SERVER_ACCEPT_CANDIDATE_DESCRIPTORS, connecting, active])?;
    let tasks = checked_sum(&[1, connecting, active])?;
    project_resource_totals(ProjectionComponents {
        generation_bytes,
        endpoint_bytes,
        connecting_bytes,
        active_bytes,
        permit_bytes,
        descriptors,
        tasks,
        permits,
    })
}

#[derive(Clone, Copy)]
struct ProjectionComponents {
    generation_bytes: u64,
    endpoint_bytes: u64,
    connecting_bytes: u64,
    active_bytes: u64,
    permit_bytes: u64,
    descriptors: u64,
    tasks: u64,
    permits: u64,
}

fn project_resource_totals(
    components: ProjectionComponents,
) -> Result<TlsAccessFlowResourceProjection, TlsAccessFlowContractError> {
    let total_bytes = checked_sum(&[
        components.generation_bytes,
        components.endpoint_bytes,
        components.connecting_bytes,
        components.active_bytes,
        components.permit_bytes,
    ])?;
    Ok(TlsAccessFlowResourceProjection {
        generation_bytes: components.generation_bytes,
        endpoint_bytes: components.endpoint_bytes,
        connecting_bytes: components.connecting_bytes,
        active_bytes: components.active_bytes,
        permit_bytes: components.permit_bytes,
        total_bytes,
        descriptors: components.descriptors,
        tasks: components.tasks,
        permits: components.permits,
    })
}

fn checked_sum(values: &[u64]) -> Result<u64, TlsAccessFlowContractError> {
    values.iter().try_fold(0u64, |sum, value| {
        sum.checked_add(*value)
            .ok_or(TlsAccessFlowContractError::ResourceOverflow)
    })
}

fn checked_add(left: u64, right: u64) -> Result<u64, TlsAccessFlowContractError> {
    left.checked_add(right)
        .ok_or(TlsAccessFlowContractError::ResourceOverflow)
}

fn checked_mul(left: u64, right: u64) -> Result<u64, TlsAccessFlowContractError> {
    left.checked_mul(right)
        .ok_or(TlsAccessFlowContractError::ResourceOverflow)
}

fn usize_to_u64(value: usize) -> Result<u64, TlsAccessFlowContractError> {
    u64::try_from(value).map_err(|_| TlsAccessFlowContractError::ResourceOverflow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use access_tls_trust::{
        EFFECTIVE_PLAN_CONTROL_BYTES, GENERATION_CONTROL_BYTES, TlsClientTrustMode,
        TlsClientTrustPlan, TlsTrustGeneration, TlsTrustLoadLimits, TlsTrustLoadWorkspace,
        prepare_tls_client_trust_from_conformance_der,
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    fn generation() -> TlsAccessFlowGeneration {
        TlsAccessFlowGeneration::new(7).expect("valid generation")
    }

    fn server_identity() -> TlsAccessFlowServerIdentity {
        TlsAccessFlowServerIdentity::new(
            generation(),
            TlsAccessFlowCertificateChain::new(vec![vec![0x30; 128]]).expect("bounded certificate"),
            TlsAccessFlowPrivateKey::new(vec![0x30; 96]).expect("bounded key"),
        )
    }

    fn client_endpoint() -> TlsAccessFlowClientEndpoint {
        let generation = TlsTrustGeneration::new(7).expect("valid trust generation");
        let trust = prepare_tls_client_trust_from_conformance_der(
            TlsClientTrustMode::Insecure,
            generation,
            &[],
            &[],
        )
        .expect("prepared test trust");
        TlsAccessFlowClientEndpoint::new(
            TlsAccessFlowAddress::parse("proxy.example.com:7443").expect("valid address"),
            TlsAccessFlowServerName::parse("proxy.example.com").expect("valid name"),
            trust,
        )
    }

    #[test]
    fn exact_alpn_is_frozen() {
        assert_eq!(ACCESS_FLOW_TLS_ALPN_V1, b"aw-access-flow/1");
        assert_eq!(ACCESS_FLOW_TLS_ALPN_V2, b"aw-access-flow/2");
        let facts = TlsAccessFlowChannelFacts::new(
            TlsAccessFlowCipherSuite::Chacha20Poly1305Sha256,
            access_flow::AccessFlowWireVersion::Two,
        );
        assert_eq!(facts.version(), TlsAccessFlowVersion::Tls13);
        assert_eq!(
            facts.cipher_suite(),
            TlsAccessFlowCipherSuite::Chacha20Poly1305Sha256
        );
        assert_eq!(facts.alpn(), ACCESS_FLOW_TLS_ALPN_V2);
    }

    #[tokio::test]
    async fn opaque_stream_delegates_bytes_and_half_close() {
        let (client, mut peer) = tokio::io::duplex(64);
        let facts = TlsAccessFlowChannelFacts::new(
            TlsAccessFlowCipherSuite::Chacha20Poly1305Sha256,
            access_flow::AccessFlowWireVersion::Two,
        );
        let mut stream = TlsAccessFlowStream::new(client, facts);
        stream.write_all(b"request").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut observed = Vec::new();
        peer.read_to_end(&mut observed).await.unwrap();
        assert_eq!(observed, b"request");
        assert_eq!(format!("{stream:?}"), "TlsAccessFlowStream");
    }

    #[test]
    fn accepts_canonical_dns_and_keeps_address_and_name_independent() {
        let address =
            TlsAccessFlowAddress::parse("xn--bcher-kva.example:7443").expect("canonical IDNA");
        assert_eq!(address.host().kind(), TlsAccessFlowHostKind::Dns);
        assert_eq!(address.host().dns_name(), Some("xn--bcher-kva.example"));
        assert_eq!(address.port().get(), 7443);

        let name = TlsAccessFlowServerName::parse("127.0.0.1").expect("valid name");
        assert_eq!(name.host().kind(), TlsAccessFlowHostKind::Ip);
        assert_eq!(
            name.host().ip_address(),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
    }

    #[test]
    fn parses_ipv4_and_bracketed_ipv6_addresses() {
        assert!(TlsAccessFlowAddress::parse("192.0.2.10:443").is_ok());
        let ipv6 = TlsAccessFlowAddress::parse("[2001:db8::10]:443").expect("valid IPv6");
        assert_eq!(
            ipv6.host().ip_address(),
            Some("2001:db8::10".parse().expect("test IP"))
        );
    }

    #[test]
    fn rejects_malformed_or_unsafe_connection_addresses() {
        for value in [
            "",
            "proxy.example.com",
            "proxy.example.com:0",
            "proxy.example.com:0443",
            "proxy.example.com:not-a-port",
            "proxy.example.com:443:extra",
            "Proxy.example.com:443",
            "bücher.example:443",
            "_proxy.example.com:443",
            "-proxy.example.com:443",
            "proxy-.example.com:443",
            "127.000.0.1:443",
            "2130706433:443",
            "0xa9fe0101:443",
            "0x7f.1:443",
            "2001:db8::10:443",
            "[proxy.example.com]:443",
            "[192.0.2.10]:443",
            "[2001:db8::10]443",
            "0.0.0.0:443",
            "224.0.0.1:443",
            "255.255.255.255:443",
            "169.254.1.1:443",
            "[::]:443",
            "[ff02::1]:443",
            "[fe80::1]:443",
            "[::ffff:169.254.1.1]:443",
        ] {
            assert_eq!(
                TlsAccessFlowAddress::parse(value),
                Err(TlsAccessFlowContractError::InvalidAddress),
                "{value}"
            );
        }
    }

    #[test]
    fn rejects_non_names_and_ambiguous_dns_forms() {
        for value in [
            "",
            ".",
            "example.com.",
            "*.example.com",
            "bad name",
            "EXAMPLE.com",
            "bücher.example",
            "2001:0db8::1",
        ] {
            assert_eq!(
                TlsAccessFlowServerName::parse(value),
                Err(TlsAccessFlowContractError::InvalidServerName),
                "{value}"
            );
        }
    }

    #[test]
    fn endpoint_debug_is_fixed_and_redacted() {
        assert_eq!(
            format!("{:?}", client_endpoint()),
            "TlsAccessFlowClientEndpoint([redacted])"
        );
        assert_eq!(
            format!("{:?}", server_identity()),
            "TlsAccessFlowServerIdentity { generation: TlsAccessFlowGeneration(7), material: \"[redacted]\", .. }"
        );
    }

    #[test]
    fn material_bounds_are_exact() {
        let chain = TlsAccessFlowCertificateChain::new(
            (0..MAX_SERVER_CHAIN_CERTIFICATES)
                .map(|index| {
                    let mut certificate = vec![1; MAX_DER_CERTIFICATE_BYTES];
                    certificate[0] = u8::try_from(index).expect("small index");
                    certificate
                })
                .collect(),
        )
        .expect("exact maximum chain");
        assert_eq!(chain.der_bytes(), MAX_SERVER_CHAIN_BYTES);

        assert!(TlsAccessFlowPrivateKey::new(vec![1; MAX_PRIVATE_KEY_BYTES]).is_ok());
    }

    #[test]
    fn material_rejects_empty_count_size_and_aggregate_violations() {
        assert_eq!(
            TlsAccessFlowCertificateChain::new(Vec::new()).unwrap_err(),
            TlsAccessFlowContractError::EmptyMaterial
        );
        assert_eq!(
            TlsAccessFlowCertificateChain::new(vec![Vec::new()]).unwrap_err(),
            TlsAccessFlowContractError::EmptyMaterial
        );
        assert_eq!(
            TlsAccessFlowCertificateChain::new(vec![vec![1]; MAX_SERVER_CHAIN_CERTIFICATES + 1])
                .unwrap_err(),
            TlsAccessFlowContractError::CertificateCountExceeded
        );
        assert_eq!(
            TlsAccessFlowPrivateKey::new(vec![1; MAX_PRIVATE_KEY_BYTES + 1]).unwrap_err(),
            TlsAccessFlowContractError::PrivateKeySizeExceeded
        );
    }

    #[test]
    fn timeout_and_limit_bounds_are_inclusive() {
        assert!(TlsAccessFlowHandshakeTimeout::new(Duration::from_nanos(1)).is_ok());
        assert!(TlsAccessFlowHandshakeTimeout::new(MAX_HANDSHAKE_TIMEOUT).is_ok());
        assert_eq!(
            TlsAccessFlowHandshakeTimeout::new(Duration::ZERO),
            Err(TlsAccessFlowContractError::InvalidTimeout)
        );
        assert_eq!(
            TlsAccessFlowHandshakeTimeout::new(MAX_HANDSHAKE_TIMEOUT + Duration::from_nanos(1)),
            Err(TlsAccessFlowContractError::InvalidTimeout)
        );
        assert!(TlsAccessFlowServerLimits::new(1, None).is_ok());
        assert!(TlsAccessFlowPerSourceLimits::new(1, 1, 1, 1).is_ok());
        assert!(
            TlsAccessFlowServerLimits::new(
                HARD_MAX_HANDSHAKES,
                Some(
                    TlsAccessFlowPerSourceLimits::new(
                        HARD_MAX_CONNECTIONS_PER_SOURCE,
                        HARD_MAX_HANDSHAKES_PER_SECOND,
                        HARD_MAX_HANDSHAKE_BURST,
                        HARD_MAX_SOURCE_TABLE_CAPACITY,
                    )
                    .expect("per-source limits"),
                ),
            )
            .is_ok()
        );
        assert_eq!(
            TlsAccessFlowServerLimits::new(0, None),
            Err(TlsAccessFlowContractError::InvalidLimit)
        );
        assert_eq!(
            TlsAccessFlowPerSourceLimits::new(0, 1, 1, 1),
            Err(TlsAccessFlowContractError::InvalidLimit)
        );
        for invalid in [
            TlsAccessFlowPerSourceLimits::new(HARD_MAX_CONNECTIONS_PER_SOURCE + 1, 1, 1, 1),
            TlsAccessFlowPerSourceLimits::new(1, 0, 1, 1),
            TlsAccessFlowPerSourceLimits::new(1, HARD_MAX_HANDSHAKES_PER_SECOND + 1, 1, 1),
            TlsAccessFlowPerSourceLimits::new(1, 1, 0, 1),
            TlsAccessFlowPerSourceLimits::new(1, 1, HARD_MAX_HANDSHAKE_BURST + 1, 1),
            TlsAccessFlowPerSourceLimits::new(1, 1, 1, 0),
            TlsAccessFlowPerSourceLimits::new(1, 1, 1, HARD_MAX_SOURCE_TABLE_CAPACITY + 1),
        ] {
            assert_eq!(invalid, Err(TlsAccessFlowContractError::InvalidLimit));
        }
        assert_eq!(
            TlsAccessFlowClientLimits::new(MAX_DNS_ADDRESSES + 1),
            Err(TlsAccessFlowContractError::InvalidLimit)
        );
        let endpoint = client_endpoint();
        assert_eq!(
            project_tls_client_resources(&endpoint, HARD_MAX_CLIENT_CONNECTING_CHANNELS + 1, 1,),
            Err(TlsAccessFlowContractError::InvalidLimit)
        );
        assert_eq!(
            project_tls_server_resources(
                &server_identity(),
                TlsAccessFlowServerLimits::new(DEFAULT_MAX_HANDSHAKES, None)
                    .expect("server limits"),
                HARD_MAX_ACTIVE_CHANNELS + 1,
            ),
            Err(TlsAccessFlowContractError::InvalidLimit)
        );
    }

    #[test]
    fn server_projection_accounts_for_every_frozen_component() {
        const MAX_CONNECTIONS_PER_SOURCE: u16 = 8;
        const SOURCE_TABLE_CAPACITY: u32 = 4096;
        let identity = server_identity();
        let per_source = TlsAccessFlowPerSourceLimits::new(
            MAX_CONNECTIONS_PER_SOURCE,
            4,
            8,
            SOURCE_TABLE_CAPACITY,
        )
        .expect("per-source limits");
        let limits = TlsAccessFlowServerLimits::new(DEFAULT_MAX_HANDSHAKES, Some(per_source))
            .expect("limits");
        let active = 256;
        let projected =
            project_tls_server_resources(&identity, limits, active).expect("projection");

        let expected_generation = 128 + 96 + GENERATION_CONTROL_BYTES;
        let expected_endpoint =
            u64::from(SOURCE_TABLE_CAPACITY) * SOURCE_ENTRY_BYTES + LISTENER_CONTROL_BYTES;
        let expected_connecting = u64::from(DEFAULT_MAX_HANDSHAKES)
            * (ACTIVE_CHANNEL_BYTES + HANDSHAKE_BYTES + CHANNEL_TASK_BYTES);
        let expected_active =
            u64::from(active) * (ACTIVE_CHANNEL_BYTES + CHANNEL_TASK_BYTES + SERVER_PEER_IP_BYTES);
        let expected_permits = u64::from(DEFAULT_MAX_HANDSHAKES) * 3
            + u64::from(active)
            + u64::from(SOURCE_TABLE_CAPACITY) * u64::from(MAX_CONNECTIONS_PER_SOURCE);
        assert_eq!(
            projected,
            TlsAccessFlowResourceProjection {
                generation_bytes: expected_generation,
                endpoint_bytes: expected_endpoint,
                connecting_bytes: expected_connecting,
                active_bytes: expected_active,
                permit_bytes: expected_permits * PERMIT_SLOT_BYTES,
                total_bytes: expected_generation
                    + expected_endpoint
                    + expected_connecting
                    + expected_active
                    + expected_permits * PERMIT_SLOT_BYTES,
                descriptors: 1
                    + SERVER_ACCEPT_CANDIDATE_DESCRIPTORS
                    + u64::from(DEFAULT_MAX_HANDSHAKES)
                    + u64::from(active),
                tasks: 1 + u64::from(DEFAULT_MAX_HANDSHAKES) + u64::from(active),
                permits: expected_permits,
            }
        );
    }

    #[test]
    fn server_projection_omits_disabled_per_source_state() {
        let identity = server_identity();
        let limits =
            TlsAccessFlowServerLimits::new(DEFAULT_MAX_HANDSHAKES, None).expect("server limits");
        let active = 256;
        let projected =
            project_tls_server_resources(&identity, limits, active).expect("projection");

        assert_eq!(limits.per_source(), None);
        assert_eq!(projected.endpoint_bytes(), LISTENER_CONTROL_BYTES);
        assert_eq!(
            projected.permits(),
            u64::from(DEFAULT_MAX_HANDSHAKES) * 3 + u64::from(active)
        );
    }

    #[test]
    fn client_projection_excludes_shared_trust_candidate_and_accounts_phases() {
        let endpoint = client_endpoint();
        let projected = project_tls_client_resources(&endpoint, 32, 128).expect("projection");
        assert_eq!(projected.generation_bytes(), 0);
        assert_eq!(
            projected.connecting_bytes(),
            32 * (ACTIVE_CHANNEL_BYTES
                + HANDSHAKE_BYTES
                + CLIENT_PEER_CHAIN_BYTES
                + CLIENT_DNS_ADDRESS_BYTES)
        );
        assert_eq!(
            projected.active_bytes(),
            128 * (ACTIVE_CHANNEL_BYTES + CLIENT_PEER_CHAIN_BYTES)
        );
        assert_eq!(projected.descriptors(), 32 + 128);
        assert_eq!(projected.tasks(), 0);
        assert_eq!(projected.permits(), 0);
        assert_eq!(projected.permit_bytes(), 0);
        assert_eq!(
            projected.total_bytes(),
            projected.generation_bytes()
                + projected.endpoint_bytes()
                + projected.connecting_bytes()
                + projected.active_bytes()
                + projected.permit_bytes()
        );
    }

    #[test]
    fn shared_trust_candidate_is_charged_once_across_routes() {
        let trust_generation = TlsTrustGeneration::new(7).expect("valid trust generation");
        let plan =
            TlsClientTrustPlan::new(TlsClientTrustMode::Insecure, None).expect("valid trust plan");
        let workspace = TlsTrustLoadWorkspace::new(
            trust_generation,
            [plan],
            TlsTrustLoadLimits::new(u64::MAX, u64::MAX).expect("positive limits"),
        )
        .expect("trust workspace");
        let candidate = workspace.finalize().expect("prepared trust candidate");
        let candidate_projection = candidate.resource_projection();
        assert_eq!(candidate.plan_count(), 1);
        assert_eq!(
            candidate_projection.retained_bytes(),
            GENERATION_CONTROL_BYTES + EFFECTIVE_PLAN_CONTROL_BYTES
        );

        let trust = candidate.prepared(&plan).expect("registered trust plan");
        let endpoints = [
            "proxy-a.example.com",
            "proxy-b.example.com",
            "proxy-c.example.com",
        ]
        .map(|host| {
            TlsAccessFlowClientEndpoint::new(
                TlsAccessFlowAddress::parse(&format!("{host}:7443")).expect("valid route address"),
                TlsAccessFlowServerName::parse(host).expect("valid route name"),
                Arc::clone(&trust),
            )
        });
        let endpoint_total = endpoints
            .iter()
            .map(|endpoint| {
                let projection =
                    project_tls_client_resources(endpoint, 2, 4).expect("route projection");
                assert_eq!(projection.generation_bytes(), 0);
                projection.total_bytes()
            })
            .try_fold(0u64, u64::checked_add)
            .expect("bounded route projection");
        let combined = candidate_projection
            .retained_bytes()
            .checked_add(endpoint_total)
            .expect("bounded combined projection");

        assert_eq!(
            combined - endpoint_total,
            GENERATION_CONTROL_BYTES + EFFECTIVE_PLAN_CONTROL_BYTES
        );
    }

    #[test]
    fn every_projection_operation_is_checked() {
        assert_eq!(
            checked_add(u64::MAX, 1),
            Err(TlsAccessFlowContractError::ResourceOverflow)
        );
        assert_eq!(
            checked_mul(u64::MAX, 2),
            Err(TlsAccessFlowContractError::ResourceOverflow)
        );
        assert_eq!(
            project_resource_totals(ProjectionComponents {
                generation_bytes: u64::MAX,
                endpoint_bytes: 0,
                connecting_bytes: 1,
                active_bytes: 1,
                permit_bytes: 0,
                descriptors: 0,
                tasks: 0,
                permits: 0,
            }),
            Err(TlsAccessFlowContractError::ResourceOverflow)
        );
        assert_eq!(
            project_resource_totals(ProjectionComponents {
                generation_bytes: 0,
                endpoint_bytes: u64::MAX,
                connecting_bytes: 1,
                active_bytes: 1,
                permit_bytes: 0,
                descriptors: 0,
                tasks: 0,
                permits: 0,
            }),
            Err(TlsAccessFlowContractError::ResourceOverflow)
        );
    }

    #[test]
    fn errors_and_secret_debug_never_include_input() {
        let canary = "private-key-canary";
        let key = TlsAccessFlowPrivateKey::new(canary.as_bytes().to_vec()).expect("bounded");
        assert!(!format!("{key:?}").contains(canary));
        assert!(
            !TlsAccessFlowContractError::PrivateKeySizeExceeded
                .to_string()
                .contains(canary)
        );
        assert!(!format!("{:?}", client_endpoint()).contains("proxy.example.com"));
    }

    #[test]
    fn crate_has_only_reviewed_runtime_activation_dependencies() {
        let manifest = include_str!("../Cargo.toml");
        for required in [
            "access-async-contracts",
            "access-flow",
            "access-flow-relay",
            "rustls",
            "rustls-pki-types",
            concat!("rustls-web", "pki"),
            "tokio-rustls",
            concat!("x509-", "cert"),
        ] {
            assert!(manifest.contains(required), "{required}");
        }
        for forbidden in ["hyper", "toml"] {
            assert!(!manifest.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn adapter_private_accessors_retain_exact_bytes() {
        let identity = server_identity();
        assert_eq!(identity.chain.certificates[0].len(), 128);
        assert_eq!(identity.private_key.0.len(), 96);
        let endpoint = client_endpoint();
        assert_eq!(endpoint.trust().mode(), TlsClientTrustMode::Insecure);
    }
}
