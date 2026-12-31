use std::collections::VecDeque;
use std::future::pending;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::num::{NonZeroU16, NonZeroUsize};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use access_flow::{
    AcceptedAccessFlowParts, AccessFlowAcceptError, AccessFlowAcceptor, AccessFlowAdmission,
    AccessFlowAdmissionInput, AccessFlowAdmissionOutcome, AccessFlowAllowedPresentations,
    AccessFlowDestination, AccessFlowWireVersion, write_access_flow_preface,
};
use access_flow_relay::{AccessFlowChannelFailure, AccessFlowConnectContext, AccessFlowConnector};
use access_flow_relay::{
    AccessFlowRelay, AccessFlowRelayPlan, AccessFlowRelayResourceBudget, AccessFlowRoute,
    AccessFlowRouteName, NoopAccessFlowRelayObserver,
};
use access_identity::IdentityPresentation;
use access_tls_trust::{
    PreparedTlsClientTrust, TlsClientTrustMode, TlsTrustGeneration,
    prepare_tls_client_trust_from_conformance_der,
};
use base64::Engine as _;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use x509_cert::der::asn1::{Any, OctetString};
use x509_cert::der::oid::AssociatedOid;
use x509_cert::der::{TagNumber, Tagged as _};
use x509_cert::ext::{Extension, ToExtension};

use super::*;
use crate::{
    ACCESS_FLOW_TLS_ALPN_V1, TlsAccessFlowAddress, TlsAccessFlowCertificateChain,
    TlsAccessFlowClientEndpoint, TlsAccessFlowGeneration, TlsAccessFlowPrivateKey,
    TlsAccessFlowServerName,
};

const FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../access-flow-conformance/data/tls-pki-v1.json"
));
const CERTIFICATE_MATRIX_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../access-flow-conformance/data/tls-certificate-matrix-v1.json"
));
const CLIENT_AUTH_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");
const UNKNOWN_CRITICAL_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.55555.1.1");
#[cfg(target_os = "linux")]
const ALTERNATE_LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
#[cfg(not(target_os = "linux"))]
const ALTERNATE_LOOPBACK: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

#[derive(Default)]
struct NeverCancelled;

impl AccessCancellation for NeverCancelled {
    fn is_cancelled(&self) -> bool {
        false
    }

    fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
        Box::pin(pending())
    }
}

#[derive(Default)]
struct TestCancellation {
    cancelled: AtomicBool,
    notify: tokio::sync::Notify,
}

impl TestCancellation {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
}

impl AccessCancellation for TestCancellation {
    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
        Box::pin(async move {
            loop {
                let notified = self.notify.notified();
                if self.cancelled.load(Ordering::Acquire) {
                    return;
                }
                notified.await;
            }
        })
    }
}

struct Pki {
    chain: Vec<Vec<u8>>,
    key: Vec<u8>,
    roots: Vec<Vec<u8>>,
}

struct CapturedIo<S> {
    inner: S,
    written: Arc<Mutex<Vec<u8>>>,
}

#[derive(Debug, Default)]
struct CountingClientSessionStore {
    tls13_tickets: AtomicUsize,
}

impl rustls::client::ClientSessionStore for CountingClientSessionStore {
    fn set_kx_hint(&self, _server_name: ServerName<'static>, _group: rustls::NamedGroup) {}

    fn kx_hint(&self, _server_name: &ServerName<'_>) -> Option<rustls::NamedGroup> {
        None
    }

    fn set_tls12_session(
        &self,
        _server_name: ServerName<'static>,
        _value: rustls::client::Tls12ClientSessionValue,
    ) {
    }

    fn tls12_session(
        &self,
        _server_name: &ServerName<'_>,
    ) -> Option<rustls::client::Tls12ClientSessionValue> {
        None
    }

    fn remove_tls12_session(&self, _server_name: &ServerName<'static>) {}

    fn insert_tls13_ticket(
        &self,
        _server_name: ServerName<'static>,
        _value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.tls13_tickets.fetch_add(1, Ordering::Relaxed);
    }

    fn take_tls13_ticket(
        &self,
        _server_name: &ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        None
    }
}

impl<S> CapturedIo<S> {
    fn new(inner: S) -> (Self, Arc<Mutex<Vec<u8>>>) {
        let written = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                inner,
                written: Arc::clone(&written),
            },
            written,
        )
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CapturedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CapturedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(context, buffer) {
            Poll::Ready(Ok(written)) => {
                self.written
                    .lock()
                    .expect("wire capture")
                    .extend_from_slice(&buffer[..written]);
                Poll::Ready(Ok(written))
            }
            result => result,
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

fn client_hello_extensions(wire: &[u8]) -> Vec<u16> {
    let mut handshake = Vec::new();
    let mut offset = 0;
    while offset + 5 <= wire.len() {
        let content_type = wire[offset];
        let record_len = usize::from(u16::from_be_bytes([wire[offset + 3], wire[offset + 4]]));
        let record_end = offset
            .checked_add(5)
            .and_then(|start| start.checked_add(record_len))
            .expect("TLS record length");
        assert!(record_end <= wire.len(), "complete captured TLS record");
        if content_type == 22 {
            handshake.extend_from_slice(&wire[offset + 5..record_end]);
        }
        offset = record_end;
    }
    assert!(handshake.len() >= 4, "captured ClientHello header");
    assert_eq!(handshake[0], 1, "first handshake message is ClientHello");
    let hello_len = (usize::from(handshake[1]) << 16)
        | (usize::from(handshake[2]) << 8)
        | usize::from(handshake[3]);
    let hello_end = 4 + hello_len;
    assert!(
        hello_end <= handshake.len(),
        "complete captured ClientHello"
    );
    let hello = &handshake[4..hello_end];

    let mut cursor = 2 + 32;
    let session_id_len = usize::from(*hello.get(cursor).expect("session ID length"));
    cursor += 1 + session_id_len;
    let cipher_len = usize::from(u16::from_be_bytes([
        *hello.get(cursor).expect("cipher length high"),
        *hello.get(cursor + 1).expect("cipher length low"),
    ]));
    cursor += 2 + cipher_len;
    let compression_len = usize::from(*hello.get(cursor).expect("compression length"));
    cursor += 1 + compression_len;
    let extensions_len = usize::from(u16::from_be_bytes([
        *hello.get(cursor).expect("extensions length high"),
        *hello.get(cursor + 1).expect("extensions length low"),
    ]));
    cursor += 2;
    let extensions_end = cursor + extensions_len;
    assert!(
        extensions_end <= hello.len(),
        "complete ClientHello extensions"
    );

    let mut extensions = Vec::new();
    while cursor < extensions_end {
        let extension = u16::from_be_bytes([
            *hello.get(cursor).expect("extension type high"),
            *hello.get(cursor + 1).expect("extension type low"),
        ]);
        let extension_payload_len = usize::from(u16::from_be_bytes([
            *hello.get(cursor + 2).expect("extension length high"),
            *hello.get(cursor + 3).expect("extension length low"),
        ]));
        cursor += 4 + extension_payload_len;
        assert!(cursor <= extensions_end, "complete ClientHello extension");
        extensions.push(extension);
    }
    extensions
}

fn pki() -> Pki {
    let fixture: Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
    let decode = |value: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(value)
            .expect("fixture base64")
    };
    Pki {
        chain: fixture["certificate_chain_der_base64"]
            .as_array()
            .expect("chain")
            .iter()
            .map(|value| decode(value.as_str().expect("chain item")))
            .collect(),
        key: decode(fixture["private_key_der_base64"].as_str().expect("key")),
        roots: fixture["trust_anchors_der_base64"]
            .as_array()
            .expect("roots")
            .iter()
            .map(|value| decode(value.as_str().expect("root item")))
            .collect(),
    }
}

fn matrix_pki(certificate_name: &str) -> Pki {
    let fixture: Value =
        serde_json::from_str(CERTIFICATE_MATRIX_FIXTURE).expect("certificate matrix JSON");
    let decode = |value: &Value| {
        base64::engine::general_purpose::STANDARD
            .decode(value.as_str().expect("base64 string"))
            .expect("fixture base64")
    };
    Pki {
        chain: vec![
            decode(&fixture["certificates_der_base64"][certificate_name]),
            decode(&fixture["intermediate_der_base64"]),
        ],
        key: decode(&fixture["private_keys_der_base64"][certificate_name]),
        roots: vec![decode(&fixture["root_der_base64"])],
    }
}

fn matrix_identity(
    certificate_name: &str,
    private_key_name: &str,
    include_issuer: bool,
) -> TlsAccessFlowServerIdentity {
    let fixture: Value =
        serde_json::from_str(CERTIFICATE_MATRIX_FIXTURE).expect("certificate matrix JSON");
    let decode = |value: &Value| {
        base64::engine::general_purpose::STANDARD
            .decode(value.as_str().expect("base64 string"))
            .expect("fixture base64")
    };
    let mut chain = vec![decode(
        &fixture["certificates_der_base64"][certificate_name],
    )];
    if include_issuer {
        chain.push(decode(&fixture["intermediate_der_base64"]));
    }
    TlsAccessFlowServerIdentity::new(
        generation(),
        TlsAccessFlowCertificateChain::new(chain).expect("bounded certificate chain"),
        TlsAccessFlowPrivateKey::new(decode(
            &fixture["private_keys_der_base64"][private_key_name],
        ))
        .expect("bounded private key"),
    )
}

fn matrix_identity_from_material(
    chain: Vec<Vec<u8>>,
    private_key: Vec<u8>,
) -> TlsAccessFlowServerIdentity {
    TlsAccessFlowServerIdentity::new(
        generation(),
        TlsAccessFlowCertificateChain::new(chain).expect("bounded certificate chain"),
        TlsAccessFlowPrivateKey::new(private_key).expect("bounded private key"),
    )
}

#[derive(Clone, Copy)]
enum TerminalIssuerMutation {
    ClientAuthOnly,
    PathLenZero,
    MalformedBasicConstraints,
    UnknownExtension { critical: bool },
}

/// Rewrites the TBS extensions of a certificate, keeping its original
/// signature.
fn edit_certificate_extensions(der: &[u8], edit: impl FnOnce(&mut Vec<Extension>)) -> Vec<u8> {
    let mut fields = Vec::<Any>::from_der(der).expect("decode test certificate fields");
    let mut tbs = Vec::<Any>::from_der(&fields[0].to_der().expect("encode test TBS field"))
        .expect("decode test TBS fields");
    let tag = TagNumber(3).context_specific(true);
    let field = tbs
        .iter_mut()
        .find(|field| field.tag() == tag)
        .expect("test certificate extensions");
    let mut extensions = Vec::<Extension>::from_der(field.value()).expect("decode test extensions");
    edit(&mut extensions);
    *field = Any::new(tag, extensions.to_der().expect("encode test extensions"))
        .expect("wrap test extensions");
    fields[0] = Any::from_der(&tbs.to_der().expect("encode mutated test TBS"))
        .expect("wrap mutated test TBS");
    fields.to_der().expect("encode mutated test certificate")
}

fn mutate_terminal_issuer(der: &[u8], mutation: TerminalIssuerMutation) -> Vec<u8> {
    let certificate = Certificate::from_der(der).expect("parse terminal test issuer");
    let subject = certificate.tbs_certificate().subject().clone();
    edit_certificate_extensions(der, |extensions| match mutation {
        TerminalIssuerMutation::ClientAuthOnly => {
            extensions.retain(|extension| extension.extn_id != ExtendedKeyUsage::OID);
            let replacement = (true, &ExtendedKeyUsage(vec![CLIENT_AUTH_OID]))
                .to_extension(&subject, extensions)
                .expect("encode clientAuth-only EKU");
            extensions.push(replacement);
        }
        TerminalIssuerMutation::PathLenZero => {
            let replacement = (
                true,
                &BasicConstraints {
                    ca: true,
                    path_len_constraint: Some(0),
                },
            )
                .to_extension(&subject, extensions)
                .expect("encode path-limited CA constraints");
            *extensions
                .iter_mut()
                .find(|extension| extension.extn_id == BasicConstraints::OID)
                .expect("terminal issuer basic constraints") = replacement;
        }
        TerminalIssuerMutation::MalformedBasicConstraints => {
            let extension = extensions
                .iter_mut()
                .find(|extension| extension.extn_id == BasicConstraints::OID)
                .expect("terminal issuer basic constraints");
            extension.extn_value =
                OctetString::new(vec![0x05, 0x00]).expect("encode malformed constraints payload");
        }
        TerminalIssuerMutation::UnknownExtension { critical } => {
            extensions.push(Extension {
                extn_id: UNKNOWN_CRITICAL_OID,
                critical,
                extn_value: OctetString::new(vec![0x05, 0x00])
                    .expect("encode unknown extension payload"),
            });
        }
    })
}

fn generation() -> TlsAccessFlowGeneration {
    TlsAccessFlowGeneration::new(1).expect("generation")
}

fn client_trust(roots: &[Vec<u8>]) -> Arc<PreparedTlsClientTrust> {
    prepare_tls_client_trust_from_conformance_der(
        TlsClientTrustMode::Custom,
        TlsTrustGeneration::new(1).expect("trust generation"),
        &[],
        roots,
    )
    .expect("prepared trust")
}

#[test]
fn server_identity_validity_uses_inclusive_fixed_webpki_boundaries() {
    const NOT_BEFORE: u64 = 1_577_836_800;
    const NOT_AFTER: u64 = 2_208_988_800;

    for now in [NOT_BEFORE, NOT_AFTER] {
        build_server_policy_at(
            matrix_identity("valid_dns", "valid_dns", true),
            UnixTime::since_unix_epoch(Duration::from_secs(now)),
        )
        .expect("certificate is valid at its inclusive boundary");
    }
    for now in [NOT_BEFORE - 1, NOT_AFTER + 1] {
        let failure = build_server_policy_at(
            matrix_identity("valid_dns", "valid_dns", true),
            UnixTime::since_unix_epoch(Duration::from_secs(now)),
        )
        .expect_err("certificate outside its validity interval");
        assert_eq!(failure.stage(), TlsAccessFlowAdapterStage::Configuration);
        assert_eq!(
            failure.kind(),
            TlsAccessFlowAdapterFailureKind::InvalidMaterial
        );
    }
}

#[test]
fn one_certificate_chain_does_not_require_adapter_trust_or_issuer() {
    const VALID_TIME: u64 = 1_767_225_600;
    build_server_policy_at(
        matrix_identity("valid_dns", "valid_dns", false),
        UnixTime::since_unix_epoch(Duration::from_secs(VALID_TIME)),
    )
    .expect("one-certificate identity needs no adapter-owned trust or issuer");
}

#[test]
fn terminal_issuer_constraints_survive_local_anchor_promotion() {
    const VALID_TIME: u64 = 1_767_225_600;
    let fixture: Value =
        serde_json::from_str(CERTIFICATE_MATRIX_FIXTURE).expect("certificate matrix JSON");
    let decode = |value: &Value| {
        base64::engine::general_purpose::STANDARD
            .decode(value.as_str().expect("base64 string"))
            .expect("fixture base64")
    };
    let leaf = decode(&fixture["certificates_der_base64"]["valid_dns"]);
    let intermediate = decode(&fixture["intermediate_der_base64"]);
    let root = decode(&fixture["root_der_base64"]);
    let key = decode(&fixture["private_keys_der_base64"]["valid_dns"]);

    let cases = [
        (
            "terminal issuer clientAuth-only EKU",
            vec![
                leaf.clone(),
                mutate_terminal_issuer(&intermediate, TerminalIssuerMutation::ClientAuthOnly),
            ],
        ),
        (
            "terminal issuer pathLen excludes presented subordinate CA",
            vec![
                leaf.clone(),
                intermediate.clone(),
                mutate_terminal_issuer(&root, TerminalIssuerMutation::PathLenZero),
            ],
        ),
        (
            "terminal issuer malformed critical basic constraints",
            vec![
                leaf.clone(),
                mutate_terminal_issuer(
                    &intermediate,
                    TerminalIssuerMutation::MalformedBasicConstraints,
                ),
            ],
        ),
        (
            "terminal issuer unknown critical extension",
            vec![
                leaf.clone(),
                mutate_terminal_issuer(
                    &intermediate,
                    TerminalIssuerMutation::UnknownExtension { critical: true },
                ),
            ],
        ),
    ];
    for (description, chain) in cases {
        let failure = build_server_policy_at(
            matrix_identity_from_material(chain, key.clone()),
            UnixTime::since_unix_epoch(Duration::from_secs(VALID_TIME)),
        )
        .expect_err(description);
        assert_eq!(failure.stage(), TlsAccessFlowAdapterStage::Configuration);
        assert_eq!(
            failure.kind(),
            TlsAccessFlowAdapterFailureKind::InvalidMaterial
        );
    }

    build_server_policy_at(
        matrix_identity_from_material(
            vec![
                leaf,
                mutate_terminal_issuer(
                    &intermediate,
                    TerminalIssuerMutation::UnknownExtension { critical: false },
                ),
            ],
            key,
        ),
        UnixTime::since_unix_epoch(Duration::from_secs(VALID_TIME)),
    )
    .expect("unknown noncritical terminal extension follows WebPKI policy");
}

fn server_adapter(limits: TlsAccessFlowServerLimits) -> TlsAccessFlowServerAdapter {
    let fixture = pki();
    TlsAccessFlowServerAdapter::new(
        TlsAccessFlowServerIdentity::new(
            generation(),
            TlsAccessFlowCertificateChain::new(fixture.chain).expect("chain"),
            TlsAccessFlowPrivateKey::new(fixture.key).expect("key"),
        ),
        TlsAccessFlowHandshakeTimeout::new(Duration::from_secs(2)).expect("timeout"),
        limits,
    )
    .expect("server adapter")
}

fn per_source_limits(
    max_connections_per_source: u16,
    handshakes_per_second: u16,
    handshake_burst: u16,
    source_table_capacity: u32,
) -> TlsAccessFlowPerSourceLimits {
    TlsAccessFlowPerSourceLimits::new(
        max_connections_per_source,
        handshakes_per_second,
        handshake_burst,
        source_table_capacity,
    )
    .expect("per-source limits")
}

fn server_limits(
    max_handshakes: u16,
    max_connections_per_source: u16,
    handshakes_per_second: u16,
    handshake_burst: u16,
    source_table_capacity: u32,
) -> TlsAccessFlowServerLimits {
    TlsAccessFlowServerLimits::new(
        max_handshakes,
        Some(per_source_limits(
            max_connections_per_source,
            handshakes_per_second,
            handshake_burst,
            source_table_capacity,
        )),
    )
    .expect("server limits")
}

fn default_global_server_limits() -> TlsAccessFlowServerLimits {
    TlsAccessFlowServerLimits::new(crate::DEFAULT_MAX_HANDSHAKES, None)
        .expect("default global server limits")
}

#[allow(clippy::needless_pass_by_value)]
fn endpoint(
    address: SocketAddr,
    roots: Vec<Vec<u8>>,
    name: &str,
) -> TlsAccessFlowPreparedClientEndpoint {
    TlsAccessFlowClientEndpoint::new(
        TlsAccessFlowAddress::parse(&address.to_string()).expect("address"),
        TlsAccessFlowServerName::parse(name).expect("server name"),
        client_trust(&roots),
    )
    .activate()
    .expect("activate endpoint")
}

#[test]
fn relay_projection_charges_shared_trust_once_outside_route_costs() {
    let trust = client_trust(&pki().roots);
    let trust_component_bytes = trust.resource_projection().retained_bytes();
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    let mut routes = Vec::new();
    let mut expected_endpoint_bytes = 0_u64;
    let mut expected_route_metadata_bytes = 0_u64;

    for (index, host) in [
        "proxy-a.example.com",
        "proxy-b.example.com",
        "proxy-c.example.com",
    ]
    .into_iter()
    .enumerate()
    {
        let route_name = format!("route-{index}");
        let endpoint = TlsAccessFlowClientEndpoint::new(
            TlsAccessFlowAddress::parse(&format!("{host}:7443")).expect("address"),
            TlsAccessFlowServerName::parse(host).expect("server name"),
            Arc::clone(&trust),
        )
        .activate()
        .expect("activate endpoint");
        let cost = connector
            .resource_projection(&endpoint)
            .expect("endpoint projection");
        assert_eq!(
            cost.retained_endpoint_bytes,
            u64::try_from(endpoint.address.retained_bytes()).expect("address bytes")
                + u64::try_from(endpoint.server_name.retained_bytes()).expect("server-name bytes")
                + access_tls_trust::EFFECTIVE_PLAN_CONTROL_BYTES,
        );
        assert!(cost.retained_endpoint_bytes < trust_component_bytes);
        expected_endpoint_bytes += cost.retained_endpoint_bytes;
        expected_route_metadata_bytes += u64::try_from(route_name.len()).expect("route-name bytes")
            + u64::try_from(std::mem::size_of::<NonZeroU16>()).expect("port-set bytes");
        routes.push(
            AccessFlowRoute::new(
                AccessFlowRouteName::new(route_name).expect("route name"),
                SocketAddrV4::new(
                    Ipv4Addr::LOCALHOST,
                    10_000 + u16::try_from(index).expect("route index"),
                ),
                access_flow::AccessFlowPortPolicy::only(vec![
                    NonZeroU16::new(80).expect("destination port"),
                ])
                .unwrap(),
                endpoint,
            )
            .expect("route"),
        );
    }

    let route_count = u64::try_from(routes.len()).expect("route count");
    let plan = AccessFlowRelayPlan::new(
        routes,
        IdentityPresentation::Disabled,
        None,
        Duration::from_secs(2),
        NonZeroUsize::new(4).expect("connection count"),
        NonZeroUsize::new(4096).expect("copy buffer"),
    )
    .expect("relay plan");
    let relay = AccessFlowRelay::new(
        plan,
        connector,
        Arc::new(NoopAccessFlowRelayObserver),
        AccessFlowRelayResourceBudget {
            descriptors: u64::MAX,
            memory_bytes: u64::MAX,
        },
    )
    .expect("relay projection");
    let expected_plan_bytes = route_count
        * u64::try_from(std::mem::size_of::<
            AccessFlowRoute<TlsAccessFlowPreparedClientEndpoint>,
        >())
        .expect("route control bytes")
        + expected_route_metadata_bytes
        + expected_endpoint_bytes;
    assert_eq!(
        relay.resource_projection().retained_plan_bytes,
        expected_plan_bytes,
    );
}

struct AdmitAndRelease;

impl AccessFlowAdmission<TlsAccessFlowServerChannel> for AdmitAndRelease {
    type Facts = ();
    type Error = std::convert::Infallible;

    fn admit<'a>(
        &'a self,
        input: AccessFlowAdmissionInput<'a, TlsAccessFlowServerChannel>,
    ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>> {
        input.channel_facts.mark_admitted();
        let execution_context = input.execution_context.cloned();
        Box::pin(async move { Ok(AccessFlowAdmissionOutcome::new((), execution_context)) })
    }
}

struct CountingAdmission {
    calls: Arc<AtomicUsize>,
}

impl AccessFlowAdmission<TlsAccessFlowServerChannel> for CountingAdmission {
    type Facts = ();
    type Error = std::convert::Infallible;

    fn admit<'a>(
        &'a self,
        input: AccessFlowAdmissionInput<'a, TlsAccessFlowServerChannel>,
    ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        input.channel_facts.mark_admitted();
        let execution_context = input.execution_context.cloned();
        Box::pin(async move { Ok(AccessFlowAdmissionOutcome::new((), execution_context)) })
    }
}

type Admitted = AcceptedAccessFlowParts<
    access_flow::PrefixedIo<TlsAccessFlowStream>,
    (),
    TlsAccessFlowServerChannel,
>;

async fn accept_application_flow(
    listener: &mut TlsAccessFlowTcpListener,
    adapter: &TlsAccessFlowServerAdapter,
) -> Admitted {
    let channel = accept_tls(adapter, listener, &NeverCancelled)
        .await
        .expect("TLS accept");
    let acceptor = AccessFlowAcceptor::new(
        AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
        access_flow::AccessFlowPortPolicy::only([NonZeroU16::new(80).expect("port")]).unwrap(),
    );
    acceptor
        .accept(
            channel,
            Instant::now() + Duration::from_secs(2),
            &NeverCancelled,
            &AdmitAndRelease,
        )
        .await
        .expect("AWAF accept")
        .into_parts()
}

async fn bind_adapter_listener() -> (SocketAddr, TlsAccessFlowTcpListener) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let address = listener.local_addr().expect("local address");
    let listener =
        TlsAccessFlowTcpListener::from_std(listener.into_std().expect("convert listener"))
            .expect("adopt listener");
    (address, listener)
}

async fn accept_tls(
    adapter: &TlsAccessFlowServerAdapter,
    listener: &mut TlsAccessFlowTcpListener,
    cancellation: &dyn AccessCancellation,
) -> Result<EstablishedTlsAccessFlowChannel, TlsAccessFlowAdapterError> {
    adapter
        .accept(listener, cancellation)
        .await?
        .establish(cancellation)
        .await
}

fn raw_server_policy(
    fixture: &Pki,
    alpn_protocols: Vec<Vec<u8>>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> rustls::ServerConfig {
    let provider = Arc::new(ring::default_provider());
    let mut policy = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            fixture
                .chain
                .iter()
                .cloned()
                .map(CertificateDer::from)
                .collect(),
            PrivateKeyDer::try_from(fixture.key.clone()).expect("private key"),
        )
        .expect("server identity");
    policy.alpn_protocols = alpn_protocols;
    policy.send_tls13_tickets = 0;
    policy
}

fn raw_client_policy(
    roots: Vec<Vec<u8>>,
    alpn_protocols: Vec<Vec<u8>>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> rustls::ClientConfig {
    let mut root_store = RootCertStore::empty();
    for root in roots {
        root_store
            .add(CertificateDer::from(root))
            .expect("trust anchor");
    }
    let provider = Arc::new(ring::default_provider());
    let mut policy = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    policy.alpn_protocols = alpn_protocols;
    policy.resumption = Resumption::disabled();
    policy
}

async fn connect_client(
    connector: &TlsAccessFlowConnector,
    endpoint: &TlsAccessFlowPreparedClientEndpoint,
) -> Result<TlsAccessFlowStream, AccessFlowChannelFailure> {
    connector
        .connect(
            endpoint,
            AccessFlowConnectContext::new(Instant::now() + Duration::from_secs(2), &NeverCancelled),
        )
        .await
}

async fn write_preface(stream: &mut TlsAccessFlowStream) {
    let destination =
        AccessFlowDestination::new(Ipv4Addr::new(192, 0, 2, 10), 80).expect("destination");
    write_access_flow_preface(stream, destination, &IdentityPresentation::Disabled, None)
        .await
        .expect("preface");
}

async fn write_raw_preface(
    stream: &mut (impl AsyncWrite + Unpin + Send),
    wire_version: AccessFlowWireVersion,
) {
    let destination =
        AccessFlowDestination::new(Ipv4Addr::new(192, 0, 2, 10), 80).expect("destination");
    match wire_version {
        AccessFlowWireVersion::One => stream
            .write_all(&[
                b'A', b'W', b'A', b'F', 1, 1, 1, 0, 0, 80, 192, 0, 2, 10, 0, 0,
            ])
            .await
            .expect("legacy v1 preface"),
        AccessFlowWireVersion::Two => {
            write_access_flow_preface(stream, destination, &IdentityPresentation::Disabled, None)
                .await
                .expect("v2 preface");
        }
    }
}

async fn connect_raw_client(
    address: SocketAddr,
    roots: Vec<Vec<u8>>,
    alpn_protocols: Vec<Vec<u8>>,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let policy = raw_client_policy(roots, alpn_protocols, &[&rustls::version::TLS13]);
    TlsConnector::from(Arc::new(policy))
        .connect(
            ServerName::try_from("access-flow.test".to_owned()).expect("server name"),
            TcpStream::connect(address).await.expect("TCP connect"),
        )
        .await
        .expect("raw TLS connect")
}

#[test]
fn listener_adoption_without_io_runtime_fails_sanitized() {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let error = TlsAccessFlowTcpListener::from_std(listener).expect_err("runtime required");
    assert_eq!(error.stage(), TlsAccessFlowAdapterStage::TcpAccept);
    assert_eq!(error.kind(), TlsAccessFlowAdapterFailureKind::Unavailable);
}

#[test]
fn relay_projection_keeps_the_peer_chain_in_active_stream_memory() {
    let fixture = pki();
    let endpoint = endpoint(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
        fixture.roots,
        "access-flow.test",
    );
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    let projection = connector.resource_projection(&endpoint).unwrap();

    assert_eq!(
        projection.connecting_bytes,
        HANDSHAKE_BYTES + CLIENT_DNS_ADDRESS_BYTES
    );
    assert_eq!(
        projection.active_bytes,
        ACTIVE_CHANNEL_BYTES + CLIENT_PEER_CHAIN_BYTES
    );
}

#[tokio::test]
async fn rustls_client_retains_the_peer_chain_after_connect_resolves() {
    let fixture = pki();
    let trust = client_trust(&fixture.roots);
    let client_policy = build_client_policy(&trust).expect("client policy");
    let identity = TlsAccessFlowServerIdentity::new(
        generation(),
        TlsAccessFlowCertificateChain::new(fixture.chain).expect("chain"),
        TlsAccessFlowPrivateKey::new(fixture.key).expect("key"),
    );
    let server_policy = build_server_policy(identity).expect("server policy");
    let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
    let server_name = ServerName::try_from("access-flow.test")
        .expect("server name")
        .to_owned();

    let (client, server) = tokio::join!(
        TlsConnector::from(client_policy).connect(server_name, client_io),
        TlsAcceptor::from(Arc::new(server_policy)).accept(server_io),
    );
    let client = client.expect("client handshake");
    let _server = server.expect("server handshake");

    assert_eq!(
        client
            .get_ref()
            .1
            .peer_certificates()
            .expect("retained peer chain")
            .len(),
        1
    );
}

#[test]
fn listener_adoption_on_runtime_without_io_fails_sanitized() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let error = runtime.block_on(async {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        TlsAccessFlowTcpListener::from_std(listener).expect_err("IO driver required")
    });
    assert_eq!(error.stage(), TlsAccessFlowAdapterStage::TcpAccept);
    assert_eq!(error.kind(), TlsAccessFlowAdapterFailureKind::Unavailable);
}

struct ScriptedTcpAccept {
    outcomes: VecDeque<io::Result<u8>>,
    attempts: usize,
}

impl ScriptedTcpAccept {
    fn new(outcomes: impl IntoIterator<Item = io::Result<u8>>) -> Self {
        Self {
            outcomes: outcomes.into_iter().collect(),
            attempts: 0,
        }
    }
}

impl TcpAcceptOperation for ScriptedTcpAccept {
    type Output = u8;

    fn accept(&mut self) -> impl Future<Output = io::Result<Self::Output>> + Send {
        self.attempts += 1;
        let outcome = self.outcomes.pop_front().expect("scripted outcome");
        async move { outcome }
    }
}

#[tokio::test]
async fn tcp_accept_retries_expected_transients_and_surfaces_structural_loss() {
    let mut transient = ScriptedTcpAccept::new([
        Err(io::Error::from(io::ErrorKind::Interrupted)),
        Err(io::Error::from(io::ErrorKind::WouldBlock)),
        Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
        Err(io::Error::from(io::ErrorKind::ConnectionReset)),
        Ok(7),
    ]);
    assert_eq!(
        run_tcp_accept(&mut transient, &NeverCancelled)
            .await
            .expect("transients retried"),
        7
    );
    assert_eq!(transient.attempts, 5);

    let mut structural =
        ScriptedTcpAccept::new([Err(io::Error::from(io::ErrorKind::InvalidInput))]);
    let failure = run_tcp_accept(&mut structural, &NeverCancelled)
        .await
        .expect_err("structural listener loss must be terminal");
    assert_eq!(failure.stage(), TlsAccessFlowAdapterStage::TcpAccept);
    assert_eq!(failure.kind(), TlsAccessFlowAdapterFailureKind::Unavailable);
    assert_eq!(structural.attempts, 1);
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn tcp_accept_descriptor_exhaustion_has_bounded_backoff_and_exact_failure() {
    let errno = rustix::io::Errno::MFILE.raw_os_error();
    let mut operation =
        ScriptedTcpAccept::new((0..6).map(|_| Err(io::Error::from_raw_os_error(errno))));
    let started = TokioInstant::now();
    let failure = run_tcp_accept(&mut operation, &NeverCancelled)
        .await
        .expect_err("persistent descriptor exhaustion must become terminal");
    assert_eq!(failure.stage(), TlsAccessFlowAdapterStage::TcpAccept);
    assert_eq!(
        failure.kind(),
        TlsAccessFlowAdapterFailureKind::ResourceExhausted
    );
    assert_eq!(operation.attempts, 6);
    assert_eq!(
        TokioInstant::now().duration_since(started),
        Duration::from_millis(310)
    );
    assert_eq!(failure.to_string(), "TLS access flow TCP listener failed");
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn tcp_accept_cancellation_preempts_resource_backoff() {
    let errno = rustix::io::Errno::NFILE.raw_os_error();
    let mut operation = ScriptedTcpAccept::new([Err(io::Error::from_raw_os_error(errno))]);
    let cancellation = Arc::new(TestCancellation::default());
    let cancelling = {
        let cancellation = Arc::clone(&cancellation);
        async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            cancellation.cancel();
        }
    };
    let accepting = run_tcp_accept(&mut operation, cancellation.as_ref());
    let (failure, ()) = tokio::join!(accepting, cancelling);
    let failure = failure.expect_err("cancellation must interrupt accept backoff");
    assert_eq!(failure.stage(), TlsAccessFlowAdapterStage::TcpAccept);
    assert_eq!(failure.kind(), TlsAccessFlowAdapterFailureKind::Cancelled);
    assert_eq!(operation.attempts, 1);
}

#[cfg(unix)]
#[test]
fn tcp_accept_resource_errno_matrix_uses_the_same_bounded_policy() {
    for errno in [
        rustix::io::Errno::MFILE,
        rustix::io::Errno::NFILE,
        rustix::io::Errno::NOBUFS,
        rustix::io::Errno::NOMEM,
    ] {
        let mut backoff = TcpAcceptResourceBackoff::new();
        let error = io::Error::from_raw_os_error(errno.raw_os_error());
        assert!(matches!(
            tcp_accept_error_disposition(&error, &mut backoff),
            TcpAcceptErrorDisposition::RetryAfter(delay)
                if delay == ACCEPT_RESOURCE_INITIAL_BACKOFF
        ));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn tcp_accept_linux_pending_network_errno_matrix_retries() {
    for errno in [
        rustix::io::Errno::PROTO,
        rustix::io::Errno::NETDOWN,
        rustix::io::Errno::NOPROTOOPT,
        rustix::io::Errno::HOSTDOWN,
        rustix::io::Errno::NONET,
        rustix::io::Errno::HOSTUNREACH,
        rustix::io::Errno::OPNOTSUPP,
        rustix::io::Errno::NETUNREACH,
    ] {
        let mut backoff = TcpAcceptResourceBackoff::new();
        let error = io::Error::from_raw_os_error(errno.raw_os_error());
        assert!(matches!(
            tcp_accept_error_disposition(&error, &mut backoff),
            TcpAcceptErrorDisposition::Retry
        ));
    }
}

#[test]
fn resolution_is_nonempty_duplicate_free_bounded_and_safe() {
    let limits = TlsAccessFlowClientLimits::default();
    let valid = TlsAccessFlowResolution::new(
        [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ],
        limits,
    )
    .expect("valid answer");
    assert_eq!(valid.len(), 2);
    assert!(!valid.is_empty());
    assert!(!format!("{valid:?}").contains("127.0.0.1"));

    let duplicate = TlsAccessFlowResolution::new(
        [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ],
        limits,
    )
    .expect("duplicates skipped");
    assert_eq!(duplicate.len(), 1);
    let over = TlsAccessFlowResolution::new(
        (1..=9).map(|last| IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))),
        limits,
    )
    .expect("first eight retained");
    assert_eq!(over.len(), 8);

    for answer in [
        Vec::new(),
        vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)],
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1))],
    ] {
        assert_eq!(
            TlsAccessFlowResolution::new(answer, limits)
                .expect_err("invalid answer")
                .stage(),
            TlsAccessFlowAdapterStage::Dns
        );
    }
}

#[tokio::test]
async fn exact_tls13_alpn_awaf_bytes_and_bidirectional_half_close_work() {
    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let endpoint = endpoint(address, fixture.roots, "access-flow.test");
    let adapter = server_adapter(default_global_server_limits());
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());

    let server = tokio::spawn(async move {
        let mut accepted = accept_application_flow(&mut listener, &adapter).await;
        assert_eq!(
            accepted.ingress_origin,
            AccessFlowIngressOrigin::RemoteAccessFlow
        );
        assert_eq!(
            accepted.channel_peer.channel_facts().alpn(),
            ACCESS_FLOW_TLS_ALPN_V2
        );
        let mut request = [0; 7];
        accepted.io.read_exact(&mut request).await.expect("request");
        assert_eq!(&request, b"request");
        let mut eof = [0; 1];
        assert_eq!(accepted.io.read(&mut eof).await.expect("clean EOF"), 0);
        accepted.io.write_all(b"response").await.expect("response");
        accepted.io.shutdown().await.expect("close notify");
    });

    let mut client = connect_client(&connector, &endpoint)
        .await
        .expect("client connect");
    assert_eq!(client.channel_facts().alpn(), ACCESS_FLOW_TLS_ALPN_V2);
    write_preface(&mut client).await;
    client.write_all(b"request").await.expect("request");
    client.shutdown().await.expect("client close notify");
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.expect("response");
    assert_eq!(response, b"response");
    server.await.expect("server task");
}

#[tokio::test]
async fn server_accepts_legacy_v1_alpn_with_a_v1_preface() {
    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let adapter = server_adapter(default_global_server_limits());

    let (channel, mut client) = tokio::join!(
        accept_tls(&adapter, &mut listener, &NeverCancelled),
        connect_raw_client(
            address,
            fixture.roots,
            vec![ACCESS_FLOW_TLS_ALPN_V1.to_vec()],
        ),
    );
    let channel = channel.expect("legacy TLS channel");
    write_raw_preface(&mut client, AccessFlowWireVersion::One).await;

    let accepted = AccessFlowAcceptor::new(
        AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
        access_flow::AccessFlowPortPolicy::only([NonZeroU16::new(80).expect("port")]).unwrap(),
    )
    .accept(
        channel,
        Instant::now() + Duration::from_secs(2),
        &NeverCancelled,
        &AdmitAndRelease,
    )
    .await
    .expect("legacy AWAF admission");
    assert!(accepted.execution_context().is_none());
    assert_eq!(
        accepted.channel_peer().peer_ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    assert_eq!(
        accepted.channel_peer().channel_facts().wire_version(),
        AccessFlowWireVersion::One
    );
    assert_eq!(
        accepted.channel_peer().channel_facts().alpn(),
        ACCESS_FLOW_TLS_ALPN_V1
    );
}

#[test]
fn exact_peer_canonicalization_preserves_native_ipv6_and_normalizes_mapped_ipv4() {
    assert_eq!(
        canonical_peer_ip("2001:db8::41".parse().unwrap()),
        "2001:db8::41".parse::<IpAddr>().unwrap()
    );
    assert_eq!(
        canonical_peer_ip("::ffff:192.0.2.41".parse().unwrap()),
        "192.0.2.41".parse::<IpAddr>().unwrap()
    );
}

#[tokio::test]
async fn server_prefers_v2_when_the_client_offers_both_access_flow_alpns() {
    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let adapter = server_adapter(default_global_server_limits());

    let (channel, mut client) = tokio::join!(
        accept_tls(&adapter, &mut listener, &NeverCancelled),
        connect_raw_client(
            address,
            fixture.roots,
            vec![
                ACCESS_FLOW_TLS_ALPN_V1.to_vec(),
                ACCESS_FLOW_TLS_ALPN_V2.to_vec(),
            ],
        ),
    );
    let channel = channel.expect("TLS channel");
    write_raw_preface(&mut client, AccessFlowWireVersion::Two).await;
    let accepted = AccessFlowAcceptor::new(
        AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
        access_flow::AccessFlowPortPolicy::only([NonZeroU16::new(80).expect("port")]).unwrap(),
    )
    .accept(
        channel,
        Instant::now() + Duration::from_secs(2),
        &NeverCancelled,
        &AdmitAndRelease,
    )
    .await
    .expect("v2 AWAF admission");
    assert_eq!(
        accepted.channel_peer().channel_facts().wire_version(),
        AccessFlowWireVersion::Two
    );
    assert_eq!(
        client.get_ref().1.alpn_protocol(),
        Some(ACCESS_FLOW_TLS_ALPN_V2)
    );
}

#[tokio::test]
async fn crossed_alpn_and_awaf_versions_are_rejected_before_admission() {
    for (alpn, inner_wire_version) in [
        (ACCESS_FLOW_TLS_ALPN_V1, AccessFlowWireVersion::Two),
        (ACCESS_FLOW_TLS_ALPN_V2, AccessFlowWireVersion::One),
    ] {
        let fixture = pki();
        let (address, mut listener) = bind_adapter_listener().await;
        let adapter = server_adapter(default_global_server_limits());
        let (channel, mut client) = tokio::join!(
            accept_tls(&adapter, &mut listener, &NeverCancelled),
            connect_raw_client(address, fixture.roots, vec![alpn.to_vec()]),
        );
        let channel = channel.expect("TLS channel");
        write_raw_preface(&mut client, inner_wire_version).await;

        let calls = Arc::new(AtomicUsize::new(0));
        let admission = CountingAdmission {
            calls: Arc::clone(&calls),
        };
        let result = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
            access_flow::AccessFlowPortPolicy::only([NonZeroU16::new(80).expect("port")]).unwrap(),
        )
        .accept(
            channel,
            Instant::now() + Duration::from_secs(2),
            &NeverCancelled,
            &admission,
        )
        .await;
        let Err(error) = result else {
            panic!("crossed ALPN and inner wire version admitted");
        };
        assert!(matches!(error, AccessFlowAcceptError::WireVersionMismatch));
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn delayed_reader_preserves_large_stream_and_half_close() {
    const PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let endpoint = endpoint(address, fixture.roots, "access-flow.test");
    let adapter = server_adapter(default_global_server_limits());
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    let server = tokio::spawn(async move {
        let mut accepted = accept_application_flow(&mut listener, &adapter).await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        let mut total = 0;
        let mut buffer = vec![0; 32 * 1024].into_boxed_slice();
        while total < PAYLOAD_BYTES {
            let read = accepted.io.read(&mut buffer).await.expect("payload");
            assert!(read > 0, "payload ended early");
            assert!(buffer[..read].iter().all(|byte| *byte == 0x5a));
            total += read;
        }
        assert_eq!(total, PAYLOAD_BYTES);
        let mut eof = [0; 1];
        assert_eq!(accepted.io.read(&mut eof).await.expect("clean EOF"), 0);
        accepted.io.write_all(b"done").await.expect("response");
        accepted.io.shutdown().await.expect("server close notify");
    });

    let mut client = connect_client(&connector, &endpoint).await.expect("client");
    write_preface(&mut client).await;
    client
        .write_all(&vec![0x5a; PAYLOAD_BYTES])
        .await
        .expect("large payload");
    client.shutdown().await.expect("client close notify");
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.expect("response");
    assert_eq!(response, b"done");
    server.await.expect("server");
}

#[tokio::test]
async fn wrong_server_name_is_terminal_authentication_failure() {
    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let endpoint = endpoint(address, fixture.roots, "wrong.example");
    let adapter = server_adapter(default_global_server_limits());
    let server =
        tokio::spawn(async move { accept_tls(&adapter, &mut listener, &NeverCancelled).await });
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    assert_eq!(
        connect_client(&connector, &endpoint)
            .await
            .expect_err("name rejection"),
        AccessFlowChannelFailure::TlsAuthentication
    );
    let _ = server.await.expect("server task");
}

#[tokio::test]
async fn untrusted_server_is_terminal_authentication_failure() {
    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let endpoint = endpoint(address, vec![fixture.chain[0].clone()], "access-flow.test");
    let adapter = server_adapter(default_global_server_limits());
    let server =
        tokio::spawn(async move { accept_tls(&adapter, &mut listener, &NeverCancelled).await });
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    assert_eq!(
        connect_client(&connector, &endpoint)
            .await
            .expect_err("trust rejection"),
        AccessFlowChannelFailure::TlsAuthentication
    );
    let _ = server.await.expect("server task");
}

#[tokio::test]
async fn expired_and_not_yet_valid_peers_fail_authentication_before_awaf() {
    for (description, certificate_name) in [
        ("expired peer certificate", "expired"),
        ("not-yet-valid peer certificate", "not_yet_valid"),
    ] {
        let fixture = matrix_pki(certificate_name);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind raw TLS server");
        let address = listener.local_addr().expect("raw server address");
        let endpoint = endpoint(address, fixture.roots.clone(), "matrix.access-flow.test");
        let policy = raw_server_policy(
            &fixture,
            vec![ACCESS_FLOW_TLS_ALPN_V2.to_vec()],
            &[&rustls::version::TLS13],
        );

        let server = async move {
            let (stream, _) = listener.accept().await.expect("raw server accept");
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                TlsAcceptor::from(Arc::new(policy)).accept(stream),
            )
            .await
            .expect("peer rejection reaches raw server");
            assert!(result.is_err(), "{description}: client sent TLS Finished");
        };
        let connector =
            TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
        let (client, ()) = tokio::join!(connect_client(&connector, &endpoint), server);
        let failure = client.expect_err(description);
        assert_eq!(failure, AccessFlowChannelFailure::TlsAuthentication);
        let display = failure.to_string();
        let debug = format!("{failure:?}");
        assert_eq!(display, "access flow channel TLS authentication failed");
        for secret in [
            "matrix.access-flow.test",
            "127.0.0.1",
            "certificate",
            "issuer",
            "expired",
            "not yet valid",
            "2025",
            "2037",
        ] {
            assert!(!display.contains(secret), "{description}: {display}");
            assert!(!debug.contains(secret), "{description}: {debug}");
        }
        assert_eq!(connector.snapshot().connecting_channels(), 0);
        assert_eq!(connector.snapshot().active_channels(), 0);
    }
}

#[tokio::test]
async fn missing_alpn_is_rejected_before_awaf() {
    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let adapter = server_adapter(default_global_server_limits());
    let server = tokio::spawn(async move {
        match accept_tls(&adapter, &mut listener, &NeverCancelled).await {
            Ok(_) => panic!("ALPN accepted"),
            Err(error) => error,
        }
    });

    let mut roots = RootCertStore::empty();
    for root in fixture.roots {
        roots.add(CertificateDer::from(root)).expect("root");
    }
    let provider = Arc::new(ring::default_provider());
    let policy = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(policy));
    let stream = TcpStream::connect(address).await.expect("TCP");
    connector
        .connect(
            ServerName::try_from("access-flow.test".to_owned()).expect("name"),
            stream,
        )
        .await
        .expect("TLS without ALPN completes");
    let error = server.await.expect("server task");
    assert_eq!(error.stage(), TlsAccessFlowAdapterStage::Alpn);
    assert_eq!(error.kind(), TlsAccessFlowAdapterFailureKind::AlpnMismatch);
}

#[tokio::test]
async fn wrong_client_alpn_is_rejected_before_awaf() {
    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let adapter = server_adapter(default_global_server_limits());
    let server = tokio::spawn(async move {
        let Err(error) = accept_tls(&adapter, &mut listener, &NeverCancelled).await else {
            panic!("wrong ALPN accepted");
        };
        error
    });
    let policy = raw_client_policy(
        fixture.roots,
        vec![b"wrong-access-flow/1".to_vec()],
        &[&rustls::version::TLS13],
    );
    let stream = TcpStream::connect(address).await.expect("TCP");
    let _ = TlsConnector::from(Arc::new(policy))
        .connect(
            ServerName::try_from("access-flow.test".to_owned()).expect("name"),
            stream,
        )
        .await;
    let error = server.await.expect("server");
    assert_eq!(error.stage(), TlsAccessFlowAdapterStage::Alpn);
    assert_eq!(error.kind(), TlsAccessFlowAdapterFailureKind::AlpnMismatch);
}

#[tokio::test]
async fn client_rejects_missing_and_wrong_server_alpn() {
    for alpn_protocols in [Vec::new(), vec![b"wrong-access-flow/1".to_vec()]] {
        let fixture = pki();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let endpoint = endpoint(address, fixture.roots.clone(), "access-flow.test");
        let policy = raw_server_policy(&fixture, alpn_protocols, &[&rustls::version::TLS13]);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let _ = TlsAcceptor::from(Arc::new(policy)).accept(stream).await;
        });
        let connector =
            TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
        assert_eq!(
            connect_client(&connector, &endpoint)
                .await
                .expect_err("server ALPN accepted"),
            AccessFlowChannelFailure::AlpnMismatch
        );
        server.await.expect("server");
        assert_eq!(connector.snapshot().connecting_channels(), 0);
        assert_eq!(connector.snapshot().active_channels(), 0);
    }
}

#[tokio::test]
async fn plaintext_peer_is_terminal_tls_failure() {
    let fixture = pki();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let endpoint = endpoint(
        listener.local_addr().unwrap(),
        fixture.roots,
        "access-flow.test",
    );
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        stream.write_all(b"not tls").await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    assert_eq!(
        connect_client(&connector, &endpoint)
            .await
            .expect_err("TLS rejection"),
        AccessFlowChannelFailure::TlsHandshake
    );
    peer.await.expect("peer");
}

#[tokio::test]
async fn tls12_peer_is_rejected_by_tls13_only_server() {
    let (address, mut listener) = bind_adapter_listener().await;
    let adapter = server_adapter(default_global_server_limits());
    let server = tokio::spawn(async move {
        match accept_tls(&adapter, &mut listener, &NeverCancelled).await {
            Ok(_) => panic!("TLS 1.2 accepted"),
            Err(error) => error,
        }
    });

    let provider = Arc::new(ring::default_provider());
    let policy = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("TLS 1.2")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCertificate))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(policy));
    let stream = TcpStream::connect(address).await.expect("TCP");
    let _ = connector
        .connect(
            ServerName::try_from("access-flow.test".to_owned()).expect("name"),
            stream,
        )
        .await;
    let error = server.await.expect("server");
    assert_eq!(error.stage(), TlsAccessFlowAdapterStage::TlsHandshake);
    assert_eq!(error.kind(), TlsAccessFlowAdapterFailureKind::Protocol);
}

#[tokio::test]
async fn tls13_client_rejects_tls12_only_server() {
    let fixture = pki();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    let endpoint = endpoint(address, fixture.roots.clone(), "access-flow.test");
    let policy = raw_server_policy(
        &fixture,
        vec![ACCESS_FLOW_TLS_ALPN_V2.to_vec()],
        &[&rustls::version::TLS12],
    );
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let _ = TlsAcceptor::from(Arc::new(policy)).accept(stream).await;
    });
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    assert_eq!(
        connect_client(&connector, &endpoint)
            .await
            .expect_err("TLS 1.2 server accepted"),
        AccessFlowChannelFailure::TlsHandshake
    );
    server.await.expect("server");
    assert_eq!(connector.snapshot().connecting_channels(), 0);
}

#[tokio::test]
async fn client_auth_required_server_rejects_client_without_certificate() {
    let fixture = pki();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    let endpoint = endpoint(address, fixture.roots.clone(), "access-flow.test");
    let mut client_roots = RootCertStore::empty();
    for root in &fixture.roots {
        client_roots
            .add(CertificateDer::from(root.clone()))
            .expect("client root");
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(client_roots))
        .build()
        .expect("client verifier");
    let provider = Arc::new(ring::default_provider());
    let mut policy = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            fixture
                .chain
                .iter()
                .cloned()
                .map(CertificateDer::from)
                .collect(),
            PrivateKeyDer::try_from(fixture.key).expect("private key"),
        )
        .expect("server identity");
    policy.alpn_protocols = vec![ACCESS_FLOW_TLS_ALPN_V2.to_vec()];
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        TlsAcceptor::from(Arc::new(policy))
            .accept(stream)
            .await
            .expect_err("client without certificate accepted")
    });
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    let mut client = connect_client(&connector, &endpoint)
        .await
        .expect("client sends empty certificate flight");
    let _ = server.await.expect("server");
    let mut byte = [0; 1];
    assert!(
        client.read(&mut byte).await.is_err(),
        "client-auth rejection was not observed"
    );
    drop(client);
    assert_eq!(connector.snapshot().connecting_channels(), 0);
    assert_eq!(connector.snapshot().active_channels(), 0);
}

#[tokio::test]
async fn repeated_connections_each_complete_a_full_handshake() {
    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let endpoint = endpoint(address, fixture.roots, "access-flow.test");
    let adapter = server_adapter(default_global_server_limits());
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());

    for _ in 0..3 {
        let accept = accept_tls(&adapter, &mut listener, &NeverCancelled);
        let connect = connect_client(&connector, &endpoint);
        let (server, client) = tokio::join!(accept, connect);
        let server = server.expect("server full handshake");
        let client = client.expect("client full handshake");
        assert_eq!(client.channel_facts().alpn(), ACCESS_FLOW_TLS_ALPN_V2);
        drop(server);
        drop(client);
    }
    assert_eq!(adapter.snapshot().active_channels(), 0);
    assert_eq!(connector.snapshot().active_channels(), 0);
}

#[tokio::test]
async fn full_tls13_handshake_with_hello_retry_request_is_accepted() {
    let fixture = pki();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    let endpoint = endpoint(address, fixture.roots.clone(), "access-flow.test");

    let mut provider = ring::default_provider();
    provider.kx_groups = vec![ring::kx_group::SECP256R1];
    let mut policy = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(
            fixture
                .chain
                .iter()
                .cloned()
                .map(CertificateDer::from)
                .collect(),
            PrivateKeyDer::try_from(fixture.key).expect("private key"),
        )
        .expect("server identity");
    policy.alpn_protocols = vec![ACCESS_FLOW_TLS_ALPN_V2.to_vec()];
    policy.send_tls13_tickets = 0;

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut stream = TlsAcceptor::from(Arc::new(policy))
            .accept(stream)
            .await
            .expect("HelloRetryRequest handshake");
        assert_eq!(
            stream.get_ref().1.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
        let mut first_application_byte = [0_u8; 1];
        stream
            .read_exact(&mut first_application_byte)
            .await
            .expect("application stream remains usable");
    });

    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    let mut client = connect_client(&connector, &endpoint)
        .await
        .expect("full handshake with HelloRetryRequest");
    assert_eq!(client.channel_facts().alpn(), ACCESS_FLOW_TLS_ALPN_V2);
    write_preface(&mut client).await;
    drop(client);
    server.await.expect("server");
    assert_eq!(connector.snapshot().connecting_channels(), 0);
}

#[tokio::test]
async fn wire_policy_omits_psk_early_data_tickets_and_key_logging() {
    const PRE_SHARED_KEY_EXTENSION: u16 = 41;
    const EARLY_DATA_EXTENSION: u16 = 42;
    const KEY_LOG_LABELS: [&str; 4] = [
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        "CLIENT_TRAFFIC_SECRET_0",
        "SERVER_TRAFFIC_SECRET_0",
    ];

    let fixture = pki();
    let trust = client_trust(&fixture.roots);
    let client_policy = build_client_policy(&trust).expect("client policy");
    let identity = TlsAccessFlowServerIdentity::new(
        generation(),
        TlsAccessFlowCertificateChain::new(fixture.chain).expect("chain"),
        TlsAccessFlowPrivateKey::new(fixture.key).expect("key"),
    );
    let server_policy = build_server_policy(identity).expect("server policy");

    assert!(!client_policy.enable_early_data);
    assert_eq!(server_policy.send_tls13_tickets, 0);
    assert_eq!(server_policy.max_tls13_tickets, 0);
    assert_eq!(server_policy.max_early_data_size, 0);
    for label in KEY_LOG_LABELS {
        assert!(!client_policy.key_log.will_log(label));
        assert!(!server_policy.key_log.will_log(label));
    }

    let server_policy = Arc::new(server_policy);
    for _ in 0..3 {
        let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
        let (client_io, client_wire) = CapturedIo::new(client_io);
        let (server_io, server_wire) = CapturedIo::new(server_io);
        let server_name = ServerName::try_from("access-flow.test")
            .expect("server name")
            .to_owned();
        let connect =
            TlsConnector::from(Arc::clone(&client_policy)).connect(server_name, client_io);
        let accept = TlsAcceptor::from(Arc::clone(&server_policy)).accept(server_io);
        let (client, server) = tokio::join!(connect, accept);
        let mut client = client.expect("client full handshake");
        let mut server = server.expect("server full handshake");

        assert_eq!(
            client.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Full)
        );
        assert_eq!(
            server.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Full)
        );
        let extensions = client_hello_extensions(&client_wire.lock().expect("client wire"));
        assert!(!extensions.contains(&PRE_SHARED_KEY_EXTENSION));
        assert!(!extensions.contains(&EARLY_DATA_EXTENSION));

        // With tickets disabled, reading authenticated application data does
        // not cause a post-handshake server record to appear.
        let server_bytes_after_handshake = server_wire.lock().expect("server wire").len();
        client
            .write_all(b"x")
            .await
            .expect("client application byte");
        client.flush().await.expect("client flush");
        let mut application = [0_u8; 1];
        server
            .read_exact(&mut application)
            .await
            .expect("server application byte");
        assert_eq!(application, *b"x");
        tokio::task::yield_now().await;
        assert_eq!(
            server_wire.lock().expect("server wire").len(),
            server_bytes_after_handshake
        );
    }
}

#[tokio::test]
async fn server_policy_emits_no_tls13_session_tickets() {
    let fixture = pki();
    let trust = client_trust(&fixture.roots);
    let mut client_policy =
        Arc::unwrap_or_clone(build_client_policy(&trust).expect("client policy"));
    let sessions = Arc::new(CountingClientSessionStore::default());
    client_policy.resumption = Resumption::store(sessions.clone());
    let identity = TlsAccessFlowServerIdentity::new(
        generation(),
        TlsAccessFlowCertificateChain::new(fixture.chain).expect("chain"),
        TlsAccessFlowPrivateKey::new(fixture.key).expect("key"),
    );
    let server_policy = Arc::new(build_server_policy(identity).expect("server policy"));

    let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
    let server_name = ServerName::try_from("access-flow.test")
        .expect("server name")
        .to_owned();
    let connect = TlsConnector::from(Arc::new(client_policy)).connect(server_name, client_io);
    let accept = TlsAcceptor::from(server_policy).accept(server_io);
    let (client, server) = tokio::join!(connect, accept);
    let mut client = client.expect("client handshake");
    let mut server = server.expect("server handshake");

    let mut received = Vec::new();
    let (server_closed, client_closed) =
        tokio::join!(server.shutdown(), client.read_to_end(&mut received));
    server_closed.expect("server close_notify");
    client_closed.expect("client consumed server close");
    assert_eq!(sessions.tls13_tickets.load(Ordering::Relaxed), 0);
}

#[derive(Debug)]
struct AcceptAnyServerCertificate;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[tokio::test]
async fn raw_transport_eof_is_typed_truncation() {
    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let endpoint = endpoint(address, fixture.roots, "access-flow.test");
    let adapter = server_adapter(default_global_server_limits());
    let server = tokio::spawn(async move {
        let accepted = accept_application_flow(&mut listener, &adapter).await;
        drop(accepted);
    });
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    let mut client = connect_client(&connector, &endpoint)
        .await
        .expect("connect");
    write_preface(&mut client).await;
    let mut data = Vec::new();
    let error = client.read_to_end(&mut data).await.expect_err("truncation");
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    let classified = TlsAccessFlowAdapterError::from_stream_error(&error).expect("typed source");
    assert_eq!(
        classified.kind(),
        TlsAccessFlowAdapterFailureKind::Truncation
    );
    server.await.expect("server");
}

struct FixedResolver {
    addresses: Vec<IpAddr>,
}

impl TlsAccessFlowResolver for FixedResolver {
    fn resolve<'a>(
        &'a self,
        _dns_name: &'a str,
        limits: TlsAccessFlowClientLimits,
    ) -> BoxAccessFuture<'a, Result<TlsAccessFlowResolution, TlsAccessFlowAdapterError>> {
        Box::pin(async move { TlsAccessFlowResolution::new(self.addresses.clone(), limits) })
    }
}

#[tokio::test]
async fn tcp_reachability_advances_in_resolver_order_before_tls() {
    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let port = address.port();
    let address = format!("proxy.example.test:{port}");
    let endpoint = TlsAccessFlowClientEndpoint::new(
        TlsAccessFlowAddress::parse(&address).expect("address"),
        TlsAccessFlowServerName::parse("access-flow.test").expect("name"),
        client_trust(&fixture.roots),
    )
    .activate()
    .expect("activate");
    let adapter = server_adapter(default_global_server_limits());
    let server = tokio::spawn(async move {
        accept_tls(&adapter, &mut listener, &NeverCancelled)
            .await
            .expect("TLS")
    });
    let connector = TlsAccessFlowConnector::new(
        Arc::new(FixedResolver {
            addresses: vec![ALTERNATE_LOOPBACK, IpAddr::V4(Ipv4Addr::LOCALHOST)],
        }),
        TlsAccessFlowClientLimits::default(),
    );
    let client = connect_client(&connector, &endpoint)
        .await
        .expect("second address");
    drop(client);
    drop(server.await.expect("server"));
}

#[tokio::test]
async fn tcp_setup_failure_advances_to_the_next_resolved_address() {
    let first = TcpListener::bind(SocketAddr::new(ALTERNATE_LOOPBACK, 0))
        .await
        .expect("first bind");
    let port = first.local_addr().expect("first address").port();
    let second = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("second bind");
    let mut second =
        TlsAccessFlowTcpListener::from_std(second.into_std().expect("convert second listener"))
            .expect("second listener");
    let fixture = pki();
    let endpoint = TlsAccessFlowClientEndpoint::new(
        TlsAccessFlowAddress::parse(&format!("proxy.example.test:{port}")).expect("address"),
        TlsAccessFlowServerName::parse("access-flow.test").expect("name"),
        client_trust(&fixture.roots),
    )
    .activate()
    .expect("endpoint");
    let adapter = server_adapter(default_global_server_limits());
    let first_peer = tokio::spawn(async move {
        let (mut stream, _) = first.accept().await.expect("first accept");
        let mut bytes = Vec::new();
        stream
            .read_to_end(&mut bytes)
            .await
            .expect("first address close");
        assert!(
            bytes.is_empty(),
            "TLS bytes reached the failed setup address"
        );
    });
    let second_peer = tokio::spawn(async move {
        accept_tls(&adapter, &mut second, &NeverCancelled)
            .await
            .expect("second address TLS")
    });
    let setup_attempts = Arc::new(AtomicUsize::new(0));
    let observed_attempts = Arc::clone(&setup_attempts);
    let connector = TlsAccessFlowConnector::new(
        Arc::new(FixedResolver {
            addresses: vec![ALTERNATE_LOOPBACK, IpAddr::V4(Ipv4Addr::LOCALHOST)],
        }),
        TlsAccessFlowClientLimits::default(),
    )
    .with_tcp_stream_setup(move |address, stream| {
        observed_attempts.fetch_add(1, Ordering::Relaxed);
        if address.ip() == ALTERNATE_LOOPBACK {
            return Err(std::io::Error::other("injected TCP setup failure"));
        }
        stream.set_nodelay(true)
    });

    let client = connect_client(&connector, &endpoint)
        .await
        .expect("second address");
    assert_eq!(setup_attempts.load(Ordering::Relaxed), 2);
    drop(client);
    first_peer.await.expect("first peer");
    drop(second_peer.await.expect("second peer"));
}

#[derive(Clone, Copy)]
enum FirstAddressFailure {
    Tls,
    Authentication,
    Alpn,
}

#[tokio::test]
async fn tls_authentication_and_alpn_failures_never_try_a_second_address_or_send_awaf() {
    for (failure, expected) in [
        (
            FirstAddressFailure::Tls,
            AccessFlowChannelFailure::TlsHandshake,
        ),
        (
            FirstAddressFailure::Authentication,
            AccessFlowChannelFailure::TlsAuthentication,
        ),
        (
            FirstAddressFailure::Alpn,
            AccessFlowChannelFailure::AlpnMismatch,
        ),
    ] {
        let first = TcpListener::bind(SocketAddr::new(ALTERNATE_LOOPBACK, 0))
            .await
            .expect("first bind");
        let port = first.local_addr().expect("first address").port();
        let second = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .expect("second bind");
        let fixture = pki();
        let endpoint = TlsAccessFlowClientEndpoint::new(
            TlsAccessFlowAddress::parse(&format!("proxy.example.test:{port}")).expect("address"),
            TlsAccessFlowServerName::parse("access-flow.test").expect("name"),
            client_trust(&fixture.roots),
        )
        .activate()
        .expect("endpoint");
        let application_bytes = Arc::new(AtomicUsize::new(0));
        let peer_bytes = Arc::clone(&application_bytes);
        let peer = tokio::spawn(async move {
            let (mut stream, _) = first.accept().await.expect("first accept");
            if matches!(failure, FirstAddressFailure::Tls) {
                stream.write_all(b"not tls").await.expect("plaintext");
                stream.shutdown().await.expect("shutdown");
                return;
            }
            let mut peer_fixture = pki();
            let alpn = if matches!(failure, FirstAddressFailure::Alpn) {
                vec![b"wrong-access-flow/1".to_vec()]
            } else {
                vec![ACCESS_FLOW_TLS_ALPN_V2.to_vec()]
            };
            if matches!(failure, FirstAddressFailure::Authentication) {
                let last = peer_fixture.chain[0].last_mut().expect("leaf signature");
                *last ^= 1;
            }
            let policy = raw_server_policy(&peer_fixture, alpn, &[&rustls::version::TLS13]);
            if let Ok(mut tls) = TlsAcceptor::from(Arc::new(policy)).accept(stream).await {
                let mut byte = [0; 1];
                if let Ok(Ok(read)) =
                    tokio::time::timeout(Duration::from_millis(50), tls.read(&mut byte)).await
                {
                    peer_bytes.fetch_add(read, Ordering::Relaxed);
                }
            }
        });
        let connector = TlsAccessFlowConnector::new(
            Arc::new(FixedResolver {
                addresses: vec![ALTERNATE_LOOPBACK, IpAddr::V4(Ipv4Addr::LOCALHOST)],
            }),
            TlsAccessFlowClientLimits::default(),
        );
        assert_eq!(
            connect_client(&connector, &endpoint)
                .await
                .expect_err("first failure advanced"),
            expected
        );
        peer.await.expect("first peer");
        assert_eq!(application_bytes.load(Ordering::Relaxed), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), second.accept())
                .await
                .is_err(),
            "second address was connected"
        );
        assert_eq!(connector.snapshot().connecting_channels(), 0);
    }
}

struct PendingResolver;

impl TlsAccessFlowResolver for PendingResolver {
    fn resolve<'a>(
        &'a self,
        _dns_name: &'a str,
        _limits: TlsAccessFlowClientLimits,
    ) -> BoxAccessFuture<'a, Result<TlsAccessFlowResolution, TlsAccessFlowAdapterError>> {
        Box::pin(pending())
    }
}

#[tokio::test(start_paused = true)]
async fn one_absolute_deadline_and_cancellation_bound_resolution() {
    let fixture = pki();
    let endpoint = TlsAccessFlowClientEndpoint::new(
        TlsAccessFlowAddress::parse("proxy.example.test:7443").expect("address"),
        TlsAccessFlowServerName::parse("access-flow.test").expect("name"),
        client_trust(&fixture.roots),
    )
    .activate()
    .expect("activate");
    let connector = TlsAccessFlowConnector::new(
        Arc::new(PendingResolver),
        TlsAccessFlowClientLimits::default(),
    );
    let cancellation = Arc::new(TestCancellation::default());
    let deadline = Instant::now() + Duration::from_secs(10);
    let connecting = {
        let cancellation = Arc::clone(&cancellation);
        tokio::spawn(async move {
            connector
                .connect(
                    &endpoint,
                    AccessFlowConnectContext::new(deadline, cancellation.as_ref()),
                )
                .await
        })
    };
    tokio::task::yield_now().await;
    cancellation.cancel();
    assert_eq!(
        connecting.await.expect("task").expect_err("cancelled"),
        AccessFlowChannelFailure::Cancelled
    );

    let fixture = pki();
    let expired = TlsAccessFlowClientEndpoint::new(
        TlsAccessFlowAddress::parse("proxy.example.test:7443").expect("address"),
        TlsAccessFlowServerName::parse("access-flow.test").expect("name"),
        client_trust(&fixture.roots),
    )
    .activate()
    .expect("activate");
    let connector = TlsAccessFlowConnector::new(
        Arc::new(PendingResolver),
        TlsAccessFlowClientLimits::default(),
    );
    assert_eq!(
        connector
            .connect(
                &expired,
                AccessFlowConnectContext::new(Instant::now(), &NeverCancelled),
            )
            .await
            .expect_err("deadline"),
        AccessFlowChannelFailure::DeadlineExceeded
    );
    assert_eq!(connector.snapshot().connecting_channels(), 0);
}

#[tokio::test]
async fn server_handshake_timeout_and_accept_cancellation_are_bounded() {
    let fixture = pki();
    let identity = TlsAccessFlowServerIdentity::new(
        generation(),
        TlsAccessFlowCertificateChain::new(fixture.chain).expect("chain"),
        TlsAccessFlowPrivateKey::new(fixture.key).expect("key"),
    );
    let adapter = TlsAccessFlowServerAdapter::new(
        identity,
        TlsAccessFlowHandshakeTimeout::new(Duration::from_millis(10)).expect("timeout"),
        default_global_server_limits(),
    )
    .expect("adapter");
    let (address, mut listener) = bind_adapter_listener().await;
    let accept = accept_tls(&adapter, &mut listener, &NeverCancelled);
    let connect = TcpStream::connect(address);
    let (result, client) = tokio::join!(accept, connect);
    let _client = client.expect("TCP");
    let Err(error) = result else {
        panic!("slowloris accepted");
    };
    assert_eq!(
        error.kind(),
        TlsAccessFlowAdapterFailureKind::DeadlineExceeded
    );
    assert_eq!(adapter.snapshot().connecting_channels(), 0);
    assert_eq!(adapter.snapshot().held_global_permits(), 0);
    assert_eq!(adapter.snapshot().held_handshake_permits(), 0);
    assert_eq!(adapter.snapshot().held_source_permits(), 0);

    let cancellation = TestCancellation::default();
    cancellation.cancel();
    let Err(error) = accept_tls(&adapter, &mut listener, &cancellation).await else {
        panic!("cancelled accept succeeded");
    };
    assert_eq!(error.kind(), TlsAccessFlowAdapterFailureKind::Cancelled);
}

#[tokio::test]
async fn cancellation_during_client_and_server_tls_releases_every_resource() {
    let fixture = pki();
    let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind peer");
    let endpoint = endpoint(
        peer.local_addr().expect("peer address"),
        fixture.roots,
        "access-flow.test",
    );
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    let client_cancellation = Arc::new(TestCancellation::default());
    let peer_accepted = Arc::new(tokio::sync::Notify::new());
    let peer_task = {
        let peer_accepted = Arc::clone(&peer_accepted);
        tokio::spawn(async move {
            let (_stream, _) = peer.accept().await.expect("accept");
            peer_accepted.notify_one();
            pending::<()>().await;
        })
    };
    let connecting = {
        let cancellation = Arc::clone(&client_cancellation);
        let connector = connector.clone();
        tokio::spawn(async move {
            connector
                .connect(
                    &endpoint,
                    AccessFlowConnectContext::new(
                        Instant::now() + Duration::from_secs(2),
                        cancellation.as_ref(),
                    ),
                )
                .await
        })
    };
    peer_accepted.notified().await;
    client_cancellation.cancel();
    assert_eq!(
        connecting
            .await
            .expect("client task")
            .expect_err("cancelled"),
        AccessFlowChannelFailure::Cancelled
    );
    peer_task.abort();
    let _ = peer_task.await;
    assert_eq!(connector.snapshot().connecting_channels(), 0);
    assert_eq!(connector.snapshot().active_channels(), 0);

    let (address, mut listener) = bind_adapter_listener().await;
    let adapter = server_adapter(default_global_server_limits());
    let server_cancellation = Arc::new(TestCancellation::default());
    let accepting = {
        let adapter = adapter.clone();
        let cancellation = Arc::clone(&server_cancellation);
        tokio::spawn(
            async move { accept_tls(&adapter, &mut listener, cancellation.as_ref()).await },
        )
    };
    let _client = TcpStream::connect(address).await.expect("TCP");
    for _ in 0..100 {
        if adapter.snapshot().held_handshake_permits() == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(adapter.snapshot().held_handshake_permits(), 1);
    server_cancellation.cancel();
    let Err(error) = accepting.await.expect("server task") else {
        panic!("server TLS was not cancelled");
    };
    assert_eq!(error.kind(), TlsAccessFlowAdapterFailureKind::Cancelled);
    let snapshot = adapter.snapshot();
    assert_eq!(snapshot.connecting_channels(), 0);
    assert_eq!(snapshot.active_channels(), 0);
    assert_eq!(snapshot.held_global_permits(), 0);
    assert_eq!(snapshot.held_handshake_permits(), 0);
    assert_eq!(snapshot.held_preface_permits(), 0);
    assert_eq!(snapshot.held_source_permits(), 0);
}

#[tokio::test]
async fn malformed_truncated_and_slow_client_hello_release_all_permits() {
    let fixture = pki();
    let identity = TlsAccessFlowServerIdentity::new(
        generation(),
        TlsAccessFlowCertificateChain::new(fixture.chain).expect("chain"),
        TlsAccessFlowPrivateKey::new(fixture.key).expect("key"),
    );
    let adapter = TlsAccessFlowServerAdapter::new(
        identity,
        TlsAccessFlowHandshakeTimeout::new(Duration::from_millis(20)).expect("timeout"),
        default_global_server_limits(),
    )
    .expect("adapter");
    let (address, mut listener) = bind_adapter_listener().await;

    let malicious_inputs: [Option<&[u8]>; 5] = [
        Some(b"not tls"),
        Some(&[0x16, 0x03, 0x03, 0x00, 0x10, 0x01, 0x00]),
        Some(&[0x16, 0x03, 0x03, 0xff, 0xff]),
        Some(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0xff, 0xff, 0xff]),
        None,
    ];
    for input in malicious_inputs {
        let accept = accept_tls(&adapter, &mut listener, &NeverCancelled);
        let malicious = async {
            let mut stream = TcpStream::connect(address).await.expect("TCP");
            if let Some(input) = input {
                stream.write_all(input).await.expect("malicious input");
                stream.shutdown().await.expect("shutdown");
            } else {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        };
        let (result, ()) = tokio::join!(accept, malicious);
        assert!(result.is_err(), "malicious ClientHello accepted");
        let snapshot = adapter.snapshot();
        assert_eq!(snapshot.connecting_channels(), 0);
        assert_eq!(snapshot.active_channels(), 0);
        assert_eq!(snapshot.held_global_permits(), 0);
        assert_eq!(snapshot.held_handshake_permits(), 0);
        assert_eq!(snapshot.held_preface_permits(), 0);
        assert_eq!(snapshot.held_source_permits(), 0);
    }
}

#[tokio::test]
async fn no_wait_source_and_global_capacity_survive_tls_until_admission() {
    let limits = server_limits(1, 1, 100, 100, 1);
    let adapter = server_adapter(limits);
    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let endpoint = endpoint(address, fixture.roots, "access-flow.test");
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    let first_server = accept_tls(&adapter, &mut listener, &NeverCancelled);
    let first_client = connect_client(&connector, &endpoint);
    let (held_channel, client) = tokio::join!(first_server, first_client);
    let held_channel = held_channel.expect("first TLS");
    let client = client.expect("first client");
    let held = adapter.snapshot();
    assert_eq!(held.connecting_channels(), 0);
    assert_eq!(held.active_channels(), 1);
    assert_eq!(held.held_global_permits(), 1);
    assert_eq!(held.held_handshake_permits(), 0);
    assert_eq!(held.held_preface_permits(), 1);
    assert_eq!(held.held_source_permits(), 1);
    assert_eq!(held.configured_global_permits(), 1);
    assert_eq!(held.configured_handshake_permits(), 1);
    assert_eq!(held.configured_preface_permits(), 1);
    assert_eq!(held.configured_source_permits(), 1);
    assert_eq!(held.owned_tasks(), 0);
    assert_eq!(held.known_buffer_bytes(), 0);

    let second_accept = accept_tls(&adapter, &mut listener, &NeverCancelled);
    let second_connect = TcpStream::connect(address);
    let (error, second_client) = tokio::join!(second_accept, second_connect);
    let Err(error) = error else {
        panic!("capacity accepted");
    };
    let _second_client = second_client.expect("second TCP");
    assert_eq!(error.stage(), TlsAccessFlowAdapterStage::Capacity);
    assert_eq!(
        error.kind(),
        TlsAccessFlowAdapterFailureKind::ResourceExhausted
    );
    drop(held_channel);
    drop(client);
    assert_eq!(adapter.snapshot().active_channels(), 0);
    assert_eq!(adapter.snapshot().held_source_permits(), 0);
}

#[tokio::test]
async fn disabled_per_source_controls_allocate_no_table_or_channel_permits() {
    let limits = TlsAccessFlowServerLimits::new(2, None).expect("limits");
    let adapter = server_adapter(limits);
    assert!(adapter.capacity.sources.is_none());
    let configured = adapter.snapshot();
    assert_eq!(configured.configured_source_permits(), 0);
    assert_eq!(configured.held_source_permits(), 0);

    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let endpoint = endpoint(address, fixture.roots, "access-flow.test");
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    let first_server = accept_tls(&adapter, &mut listener, &NeverCancelled);
    let first_client = connect_client(&connector, &endpoint);
    let (first_channel, first_client) = tokio::join!(first_server, first_client);
    let first_channel = first_channel.expect("first server TLS");
    let first_client = first_client.expect("first client TLS");

    let second_server = accept_tls(&adapter, &mut listener, &NeverCancelled);
    let second_client = connect_client(&connector, &endpoint);
    let (second_channel, second_client) = tokio::join!(second_server, second_client);
    let second_channel = second_channel.expect("second same-source server TLS");
    let second_client = second_client.expect("second same-source client TLS");

    let held = adapter.snapshot();
    assert_eq!(held.active_channels(), 2);
    assert_eq!(held.configured_source_permits(), 0);
    assert_eq!(held.held_source_permits(), 0);

    let third_server = adapter.accept(&mut listener, &NeverCancelled);
    let third_client = TcpStream::connect(address);
    let (third_result, third_client) = tokio::join!(third_server, third_client);
    let error = third_result.expect_err("global capacity must reject a third channel");
    let _third_client = third_client.expect("third TCP reaches global admission");
    assert_eq!(error.stage(), TlsAccessFlowAdapterStage::Capacity);
    assert_eq!(
        error.kind(),
        TlsAccessFlowAdapterFailureKind::ResourceExhausted
    );
    assert_eq!(adapter.snapshot().configured_source_permits(), 0);
    assert_eq!(adapter.snapshot().held_source_permits(), 0);

    drop(first_channel);
    drop(first_client);
    let replacement_server = accept_tls(&adapter, &mut listener, &NeverCancelled);
    let replacement_client = connect_client(&connector, &endpoint);
    let (replacement_channel, replacement_client) =
        tokio::join!(replacement_server, replacement_client);
    let replacement_channel = replacement_channel.expect("released global capacity is reusable");
    let replacement_client =
        replacement_client.expect("replacement same-source client establishes TLS");
    assert_eq!(adapter.snapshot().active_channels(), 2);
    assert_eq!(adapter.snapshot().configured_source_permits(), 0);
    assert_eq!(adapter.snapshot().held_source_permits(), 0);

    drop(second_channel);
    drop(second_client);
    drop(replacement_channel);
    drop(replacement_client);
    assert_eq!(adapter.snapshot().active_channels(), 0);
    assert_eq!(adapter.snapshot().held_source_permits(), 0);
}

#[tokio::test]
async fn accepted_handshake_drop_closes_peer_and_releases_every_lease() {
    let adapter = server_adapter(server_limits(4, 1, 100, 100, 1));
    let (address, mut listener) = bind_adapter_listener().await;
    let (handshake, client) = tokio::join!(
        adapter.accept(&mut listener, &NeverCancelled),
        TcpStream::connect(address),
    );
    let handshake = handshake.expect("TCP candidate is admitted");
    let mut client = client.expect("TCP client connects");

    let held = adapter.snapshot();
    assert_eq!(held.connecting_channels(), 1);
    assert_eq!(held.active_channels(), 0);
    assert_eq!(held.held_global_permits(), 1);
    assert_eq!(held.held_handshake_permits(), 1);
    assert_eq!(held.held_preface_permits(), 0);
    assert_eq!(held.held_source_permits(), 1);

    drop(handshake);
    let released = adapter.snapshot();
    assert_eq!(released.connecting_channels(), 0);
    assert_eq!(released.active_channels(), 0);
    assert_eq!(released.held_global_permits(), 0);
    assert_eq!(released.held_handshake_permits(), 0);
    assert_eq!(released.held_preface_permits(), 0);
    assert_eq!(released.held_source_permits(), 0);

    let mut byte = [0_u8; 1];
    let closed = tokio::time::timeout(Duration::from_secs(1), client.read(&mut byte))
        .await
        .expect("peer closure is prompt");
    assert!(
        matches!(closed, Ok(0) | Err(_)),
        "dropped handshake left a readable peer"
    );
}

#[tokio::test]
async fn delayed_and_pre_cancelled_establish_fail_with_exact_precedence_and_release() {
    let fixture = pki();
    let identity = TlsAccessFlowServerIdentity::new(
        generation(),
        TlsAccessFlowCertificateChain::new(fixture.chain).expect("chain"),
        TlsAccessFlowPrivateKey::new(fixture.key).expect("key"),
    );
    let adapter = TlsAccessFlowServerAdapter::new(
        identity,
        TlsAccessFlowHandshakeTimeout::new(Duration::from_millis(10)).expect("timeout"),
        default_global_server_limits(),
    )
    .expect("adapter");
    let (address, mut listener) = bind_adapter_listener().await;

    let (handshake, client) = tokio::join!(
        adapter.accept(&mut listener, &NeverCancelled),
        TcpStream::connect(address),
    );
    let handshake = handshake.expect("delayed handshake admitted");
    let _client = client.expect("delayed client connects");
    tokio::time::sleep(Duration::from_millis(20)).await;
    let Err(error) = handshake.establish(&NeverCancelled).await else {
        panic!("accept-time deadline must not restart");
    };
    assert_eq!(
        error.kind(),
        TlsAccessFlowAdapterFailureKind::DeadlineExceeded
    );
    assert_eq!(adapter.snapshot().connecting_channels(), 0);
    assert_eq!(adapter.snapshot().held_global_permits(), 0);
    assert_eq!(adapter.snapshot().held_handshake_permits(), 0);
    assert_eq!(adapter.snapshot().held_source_permits(), 0);

    let (handshake, client) = tokio::join!(
        adapter.accept(&mut listener, &NeverCancelled),
        TcpStream::connect(address),
    );
    let handshake = handshake.expect("cancelled handshake admitted");
    let _client = client.expect("cancelled client connects");
    let cancellation = TestCancellation::default();
    cancellation.cancel();
    let Err(error) = handshake.establish(&cancellation).await else {
        panic!("pre-cancelled establish must fail");
    };
    assert_eq!(error.kind(), TlsAccessFlowAdapterFailureKind::Cancelled);
    assert_eq!(adapter.snapshot().connecting_channels(), 0);
    assert_eq!(adapter.snapshot().held_global_permits(), 0);
    assert_eq!(adapter.snapshot().held_handshake_permits(), 0);
    assert_eq!(adapter.snapshot().held_source_permits(), 0);
}

#[tokio::test]
async fn malformed_awaf_after_tls_releases_every_server_permit() {
    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let endpoint = endpoint(address, fixture.roots, "access-flow.test");
    let limits = server_limits(1, 1, 100, 100, 1);
    let adapter = server_adapter(limits);
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());

    let (channel, client) = tokio::join!(
        accept_tls(&adapter, &mut listener, &NeverCancelled),
        connect_client(&connector, &endpoint),
    );
    let channel = channel.expect("server TLS");
    let mut client = client.expect("client TLS");
    let after_tls = adapter.snapshot();
    assert_eq!(after_tls.active_channels(), 1);
    assert_eq!(after_tls.held_global_permits(), 1);
    assert_eq!(after_tls.held_handshake_permits(), 0);
    assert_eq!(after_tls.held_preface_permits(), 1);
    assert_eq!(after_tls.held_source_permits(), 1);

    client
        .write_all(&[0_u8; access_flow::ACCESS_FLOW_BASE_HEADER_LEN])
        .await
        .expect("malformed AWAF");
    client.flush().await.expect("flush malformed AWAF");
    let acceptor = AccessFlowAcceptor::new(
        AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
        access_flow::AccessFlowPortPolicy::only([NonZeroU16::new(80).expect("port")]).unwrap(),
    );
    assert!(
        acceptor
            .accept(
                channel,
                Instant::now() + Duration::from_secs(2),
                &NeverCancelled,
                &AdmitAndRelease,
            )
            .await
            .is_err(),
        "malformed AWAF was admitted"
    );

    let closed = adapter.snapshot();
    assert_eq!(closed.connecting_channels(), 0);
    assert_eq!(closed.active_channels(), 0);
    assert_eq!(closed.held_global_permits(), 0);
    assert_eq!(closed.held_handshake_permits(), 0);
    assert_eq!(closed.held_preface_permits(), 0);
    assert_eq!(closed.held_source_permits(), 0);
    drop(client);
    assert_eq!(connector.snapshot().connecting_channels(), 0);
    assert_eq!(connector.snapshot().active_channels(), 0);
}

#[tokio::test]
async fn source_and_active_leases_survive_channel_fact_drop_until_stream_drop() {
    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let endpoint = endpoint(address, fixture.roots, "access-flow.test");
    let adapter = server_adapter(server_limits(4, 1, 100, 100, 1));
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    let server = accept_application_flow(&mut listener, &adapter);
    let client = async {
        let mut stream = connect_client(&connector, &endpoint)
            .await
            .expect("connect");
        write_preface(&mut stream).await;
        stream
    };
    let (accepted, client) = tokio::join!(server, client);
    assert_eq!(adapter.snapshot().active_channels(), 1);
    assert_eq!(adapter.snapshot().held_source_permits(), 1);
    assert_eq!(connector.snapshot().active_channels(), 1);

    let AcceptedAccessFlowParts {
        io, channel_peer, ..
    } = accepted;
    drop(channel_peer);
    assert_eq!(adapter.snapshot().held_source_permits(), 1);
    assert_eq!(adapter.snapshot().active_channels(), 1);
    drop(io);
    assert_eq!(adapter.snapshot().held_source_permits(), 0);
    assert_eq!(adapter.snapshot().active_channels(), 0);
    drop(client);
    assert_eq!(connector.snapshot().active_channels(), 0);
}

#[tokio::test]
async fn raw_client_eof_is_typed_truncation_on_server_stream() {
    let fixture = pki();
    let (address, mut listener) = bind_adapter_listener().await;
    let endpoint = endpoint(address, fixture.roots, "access-flow.test");
    let adapter = server_adapter(default_global_server_limits());
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    let server = accept_application_flow(&mut listener, &adapter);
    let client = async {
        let mut client = connect_client(&connector, &endpoint)
            .await
            .expect("connect");
        write_preface(&mut client).await;
        drop(client);
    };
    let (mut accepted, ()) = tokio::join!(server, client);
    let mut bytes = Vec::new();
    let error = accepted
        .io
        .read_to_end(&mut bytes)
        .await
        .expect_err("raw client EOF");
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    assert_eq!(
        TlsAccessFlowAdapterError::from_stream_error(&error)
            .expect("typed truncation")
            .kind(),
        TlsAccessFlowAdapterFailureKind::Truncation
    );
    drop(accepted);
    assert_eq!(adapter.snapshot().active_channels(), 0);
    assert_eq!(adapter.snapshot().held_source_permits(), 0);
}

#[test]
fn source_keys_and_inactive_eviction_match_the_contract() {
    assert_ne!(
        SourceKey::from(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        SourceKey::from(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
    );
    assert_eq!(
        SourceKey::from("2001:db8:1:2::1".parse::<IpAddr>().unwrap()),
        SourceKey::from("2001:db8:1:2::ffff".parse::<IpAddr>().unwrap())
    );
    assert_ne!(
        SourceKey::from("2001:db8:1:2::1".parse::<IpAddr>().unwrap()),
        SourceKey::from("2001:db8:1:3::1".parse::<IpAddr>().unwrap())
    );
    assert_eq!(
        SourceKey::from(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))),
        SourceKey::from("::ffff:192.0.2.9".parse::<IpAddr>().unwrap())
    );

    let limits = per_source_limits(1, 100, 100, 2);
    let counters = Arc::new(AdapterCounters::default());
    let table = Arc::new(SourceTable::new(limits, &counters));
    let now = Instant::now();
    let first = table
        .acquire(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), now)
        .unwrap();
    let second = table
        .acquire(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), now)
        .unwrap();
    drop(first);
    drop(second);
    let third_key = SourceKey::from(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)));
    drop(
        table
            .acquire(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)), now)
            .unwrap(),
    );
    let state = table.state.lock().unwrap();
    assert!(state.entries.contains_key(&third_key));
    assert!(
        !state
            .entries
            .contains_key(&SourceKey::from(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))))
    );

    let single = per_source_limits(1, 1, 1, 1);
    let counters = Arc::new(AdapterCounters::default());
    let full = Arc::new(SourceTable::new(single, &counters));
    let held = full
        .acquire(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)), now)
        .unwrap();
    let Err(rejected) = full.acquire(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 21)), now) else {
        panic!("evicted active source");
    };
    assert_eq!(
        rejected.kind(),
        TlsAccessFlowAdapterFailureKind::ResourceExhausted
    );
    drop(held);
    let Err(rate_limited) = full.acquire(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)), now) else {
        panic!("rate limit bypassed");
    };
    assert_eq!(
        rate_limited.kind(),
        TlsAccessFlowAdapterFailureKind::RateLimited
    );
}

#[test]
fn source_connection_cap_rejection_does_not_consume_a_handshake_token() {
    let limits = per_source_limits(1, 1, 2, 1);
    let counters = Arc::new(AdapterCounters::default());
    let table = Arc::new(SourceTable::new(limits, &counters));
    let source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let now = Instant::now();
    let held = table.acquire(source, now).expect("first admission");

    let Err(rejected) = table.acquire(source, now) else {
        panic!("source connection cap admitted");
    };
    assert_eq!(
        rejected.kind(),
        TlsAccessFlowAdapterFailureKind::ResourceExhausted
    );

    drop(held);
    let immediate = table
        .acquire(source, now)
        .expect("cap rejection retained the remaining handshake token");
    drop(immediate);
    assert_eq!(counters.held_source.load(Ordering::Relaxed), 0);
}

#[test]
fn source_admission_contention_serializes_without_false_capacity_failure() {
    let limits = per_source_limits(2, 100, 100, 1);
    let counters = Arc::new(AdapterCounters::default());
    let table = Arc::new(SourceTable::new(limits, &counters));
    let now = Instant::now();
    let source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let lease = table.acquire(source, now).expect("first source");

    let guard = table.state.lock().expect("table lock");
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (finished_tx, finished_rx) = std::sync::mpsc::channel();
    let contender = Arc::clone(&table);
    let thread = std::thread::spawn(move || {
        started_tx.send(()).expect("started");
        let result = contender.acquire(source, now);
        finished_tx.send(()).expect("finished");
        result
    });
    started_rx.recv().expect("contender started");
    assert!(
        finished_rx.recv_timeout(Duration::from_millis(20)).is_err(),
        "contender bypassed the held source-table lock"
    );

    // Lease retirement remains lock-free while source-table maintenance is
    // serialized behind the same lock.
    drop(lease);
    assert_eq!(counters.held_source.load(Ordering::Relaxed), 0);
    drop(guard);

    finished_rx.recv().expect("contender completed");
    let acquired_lease = thread
        .join()
        .expect("contender thread")
        .expect("ordinary mutex contention is not capacity exhaustion");
    assert_eq!(counters.held_source.load(Ordering::Relaxed), 1);
    drop(acquired_lease);
    assert_eq!(counters.held_source.load(Ordering::Relaxed), 0);
}

#[test]
fn concurrent_source_admission_with_available_capacity_has_no_false_exhaustion() {
    const CONTENDERS: usize = 32;

    let limits = per_source_limits(64, 100, 100, 1);
    let counters = Arc::new(AdapterCounters::default());
    let table = Arc::new(SourceTable::new(limits, &counters));
    let barrier = Arc::new(Barrier::new(CONTENDERS + 1));
    let (result_tx, result_rx) = std::sync::mpsc::channel();
    let source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let now = Instant::now();

    std::thread::scope(|scope| {
        for _ in 0..CONTENDERS {
            let table = Arc::clone(&table);
            let barrier = Arc::clone(&barrier);
            let result_tx = result_tx.clone();
            scope.spawn(move || {
                barrier.wait();
                result_tx
                    .send(table.acquire(source, now))
                    .expect("result receiver");
            });
        }
        drop(result_tx);
        barrier.wait();
        let leases = result_rx
            .into_iter()
            .map(|result| {
                result.unwrap_or_else(|error| {
                    panic!(
                        "available source capacity failed at {:?}/{:?}",
                        error.stage(),
                        error.kind()
                    )
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(leases.len(), CONTENDERS);
        assert_eq!(
            counters.held_source.load(Ordering::Relaxed),
            CONTENDERS as u64
        );
        drop(leases);
    });
    assert_eq!(counters.held_source.load(Ordering::Relaxed), 0);
}

#[test]
fn source_inactivity_notification_survives_drop_reacquire_interleaving() {
    let limits = per_source_limits(1, 100, 100, 1);
    let counters = Arc::new(AdapterCounters::default());
    let table = Arc::new(SourceTable::new(limits, &counters));
    let now = Instant::now();
    let first_source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let replacement_source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let mut first = table.acquire(first_source, now).expect("first source");
    let mut reacquired = None;

    first.release_with(|| {
        reacquired = Some(
            table
                .acquire(first_source, now)
                .expect("reacquire before inactive event publication"),
        );
    });
    drop(first);
    drop(reacquired.take().expect("reacquired lease"));

    drop(
        table
            .acquire(replacement_source, now)
            .expect("coalesced inactivity event permits eviction"),
    );
    let state = table.state.lock().expect("state");
    assert!(!state.entries.contains_key(&SourceKey::from(first_source)));
    assert!(
        state
            .entries
            .contains_key(&SourceKey::from(replacement_source))
    );
    assert_eq!(counters.held_source.load(Ordering::Relaxed), 0);
}

#[test]
fn source_with_new_event_cannot_be_evicted_during_journal_receive() {
    let limits = per_source_limits(1, 100, 100, 1);
    let counters = Arc::new(AdapterCounters::default());
    let table = Arc::new(SourceTable::new(limits, &counters));
    let now = Instant::now();
    let first_source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let replacement_source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let final_source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
    let mut first = table.acquire(first_source, now).expect("first source");
    let mut reacquired = None;

    first.release_with(|| {
        reacquired = Some(
            table
                .acquire(first_source, now)
                .expect("reacquire before first event publication"),
        );
    });
    drop(first);

    let publication_ready = Arc::new(Barrier::new(2));
    let publish = Arc::new(Barrier::new(2));
    let mut release_thread = None;
    let mut state = table.state.lock().expect("state");
    assert_eq!(
        drain_inactive_events_with(&mut state, |_| {
            let mut lease = reacquired.take().expect("reacquired source");
            let thread_publication_ready = Arc::clone(&publication_ready);
            let thread_publish = Arc::clone(&publish);
            release_thread = Some(std::thread::spawn(move || {
                lease.release_with(|| {
                    thread_publication_ready.wait();
                    thread_publish.wait();
                });
            }));
            publication_ready.wait();
        }),
        1
    );
    assert_eq!(state.inactive.len(), 1);
    assert_eq!(
        find_eviction(&mut state),
        None,
        "entry with a newer queued event must not be evicted"
    );
    publish.wait();
    release_thread
        .take()
        .expect("release thread")
        .join()
        .expect("release thread completed");
    drop(state);

    drop(
        table
            .acquire(replacement_source, now)
            .expect("newer event makes first source evictable"),
    );
    drop(
        table
            .acquire(final_source, now)
            .expect("replacement release was not lost behind a stale event"),
    );
    let state = table.state.lock().expect("state");
    assert!(state.entries.contains_key(&SourceKey::from(final_source)));
    assert_eq!(counters.held_source.load(Ordering::Relaxed), 0);
}

#[test]
fn source_inactivity_maintenance_is_bounded_per_admission() {
    const SOURCE_COUNT: usize = MAX_INACTIVE_EVENTS_PER_ACQUIRE * 4;

    let limits = per_source_limits(
        1,
        100,
        100,
        u32::try_from(SOURCE_COUNT).expect("source count fits u32"),
    );
    let counters = Arc::new(AdapterCounters::default());
    let table = Arc::new(SourceTable::new(limits, &counters));
    let now = Instant::now();
    let mut leases = Vec::with_capacity(SOURCE_COUNT);

    for ordinal in 0..SOURCE_COUNT {
        let [third, fourth] = u16::try_from(ordinal)
            .expect("source count fits u16")
            .to_be_bytes();
        leases.push(
            table
                .acquire(IpAddr::V4(Ipv4Addr::new(198, 18, third, fourth)), now)
                .expect("source"),
        );
    }
    drop(leases);

    let mut state = table.state.lock().expect("state");
    for batch in 1..=4 {
        assert_eq!(
            drain_inactive_events(&mut state),
            MAX_INACTIVE_EVENTS_PER_ACQUIRE
        );
        assert_eq!(
            state.inactive.len(),
            batch * MAX_INACTIVE_EVENTS_PER_ACQUIRE
        );
    }
    assert_eq!(drain_inactive_events(&mut state), 0);
    assert_eq!(state.inactive.len(), SOURCE_COUNT);
    assert_eq!(counters.held_source.load(Ordering::Relaxed), 0);
}

#[test]
fn preadmission_release_is_nonblocking_idempotent_and_concurrent() {
    let global_held = Arc::new(AtomicU64::new(0));
    let preface_held = Arc::new(AtomicU64::new(0));
    let global = Arc::new(PermitPool::new(1, Arc::clone(&global_held)))
        .acquire()
        .expect("global");
    let preface = Arc::new(PermitPool::new(1, Arc::clone(&preface_held)))
        .acquire()
        .expect("preface");
    let channel = Arc::new(TlsAccessFlowServerChannel {
        facts: TlsAccessFlowChannelFacts::new(
            TlsAccessFlowCipherSuite::Aes256GcmSha384,
            access_flow::AccessFlowWireVersion::Two,
        ),
        peer_ip: "192.0.2.10".parse().unwrap(),
        admission: PreAdmissionLease {
            global,
            preface,
            released: AtomicBool::new(false),
        },
    });
    let transitions = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(9));

    std::thread::scope(|scope| {
        for _ in 0..8 {
            let channel = Arc::clone(&channel);
            let transitions = Arc::clone(&transitions);
            let barrier = Arc::clone(&barrier);
            scope.spawn(move || {
                barrier.wait();
                if channel.mark_admitted() {
                    transitions.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        barrier.wait();
    });

    assert_eq!(transitions.load(Ordering::Relaxed), 1);
    assert_eq!(global_held.load(Ordering::Relaxed), 0);
    assert_eq!(preface_held.load(Ordering::Relaxed), 0);
    assert!(!channel.mark_admitted());
}

#[test]
fn poisoned_source_table_fails_closed() {
    let limits = per_source_limits(1, 100, 100, 1);
    let counters = Arc::new(AdapterCounters::default());
    let table = Arc::new(SourceTable::new(limits, &counters));
    let poison = Arc::clone(&table);
    assert!(
        std::thread::spawn(move || {
            let _guard = poison.state.lock().expect("lock");
            panic!("poison source table");
        })
        .join()
        .is_err()
    );
    let Err(error) = table.acquire(IpAddr::V4(Ipv4Addr::LOCALHOST), Instant::now()) else {
        panic!("poisoned source table admitted");
    };
    assert_eq!(error.kind(), TlsAccessFlowAdapterFailureKind::Unavailable);
}

#[test]
fn source_table_churn_at_hard_capacity_remains_bounded() {
    let limits = per_source_limits(
        1,
        crate::HARD_MAX_HANDSHAKES_PER_SECOND,
        crate::HARD_MAX_HANDSHAKE_BURST,
        crate::HARD_MAX_SOURCE_TABLE_CAPACITY,
    );
    let counters = Arc::new(AdapterCounters::default());
    let table = Arc::new(SourceTable::new(limits, &counters));
    let now = Instant::now();

    for ordinal in 0..crate::HARD_MAX_SOURCE_TABLE_CAPACITY {
        let [third, fourth] = u16::try_from(ordinal)
            .expect("capacity fits u16")
            .to_be_bytes();
        drop(
            table
                .acquire(IpAddr::V4(Ipv4Addr::new(10, 1, third, fourth)), now)
                .expect("fill source"),
        );
    }
    assert_eq!(
        table.state.lock().expect("state").entries.len(),
        usize::try_from(crate::HARD_MAX_SOURCE_TABLE_CAPACITY).expect("capacity")
    );

    for ordinal in 0..1024_u16 {
        let [third, fourth] = ordinal.to_be_bytes();
        drop(
            table
                .acquire(IpAddr::V4(Ipv4Addr::new(10, 2, third, fourth)), now)
                .expect("churn source"),
        );
    }
    let state = table.state.lock().expect("state");
    assert_eq!(
        state.entries.len(),
        usize::try_from(crate::HARD_MAX_SOURCE_TABLE_CAPACITY).expect("capacity")
    );
    assert!(state.inactive.len() <= state.entries.len());
    assert_eq!(counters.held_source.load(Ordering::Relaxed), 0);
}
