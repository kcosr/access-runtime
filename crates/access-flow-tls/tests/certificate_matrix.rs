//! Public-API certificate validation matrix for the TLS Access Flow adapter.

use std::future::pending;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use access_flow_relay::{AccessFlowChannelFailure, AccessFlowConnectContext, AccessFlowConnector};
use access_flow_tls::{
    DEFAULT_MAX_HANDSHAKES, TlsAccessFlowAdapterError, TlsAccessFlowAdapterFailureKind,
    TlsAccessFlowAdapterStage, TlsAccessFlowAddress, TlsAccessFlowCertificateChain,
    TlsAccessFlowClientEndpoint, TlsAccessFlowClientLimits, TlsAccessFlowConnector,
    TlsAccessFlowGeneration, TlsAccessFlowHandshakeTimeout, TlsAccessFlowPrivateKey,
    TlsAccessFlowServerAdapter, TlsAccessFlowServerIdentity, TlsAccessFlowServerLimits,
    TlsAccessFlowServerName, TlsAccessFlowTcpListener,
};
use access_tls_trust::{
    TlsClientTrustMode, TlsTrustGeneration, prepare_tls_client_trust_from_conformance_der,
};
use base64::Engine as _;
use serde_json::Value;

const FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../access-flow-conformance/data/tls-certificate-matrix-v1.json"
));
const OPERATION_TIMEOUT: Duration = Duration::from_secs(2);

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

struct MatrixFixture {
    value: Value,
}

impl MatrixFixture {
    fn load() -> Self {
        let value: Value = serde_json::from_str(FIXTURE).expect("certificate matrix JSON");
        assert_eq!(value["fixture_version"], 1);
        Self { value }
    }

    fn dns_name(&self) -> &str {
        self.value["dns_name"].as_str().expect("DNS name")
    }

    fn ip_name(&self) -> &str {
        self.value["ip_name"].as_str().expect("IP name")
    }

    fn root(&self) -> Vec<u8> {
        self.decode_field("root_der_base64")
    }

    fn intermediate(&self) -> Vec<u8> {
        self.decode_field("intermediate_der_base64")
    }

    fn certificate(&self, name: &str) -> Vec<u8> {
        Self::decode_value(
            self.value["certificates_der_base64"][name]
                .as_str()
                .expect("named certificate"),
        )
    }

    fn private_key(&self, name: &str) -> Vec<u8> {
        Self::decode_value(
            self.value["private_keys_der_base64"][name]
                .as_str()
                .expect("named private key"),
        )
    }

    fn decode_field(&self, name: &str) -> Vec<u8> {
        Self::decode_value(self.value[name].as_str().expect("fixture field"))
    }

    fn decode_value(value: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(value)
            .expect("fixture base64")
    }
}

struct TestListener {
    address: SocketAddr,
    listener: TlsAccessFlowTcpListener,
}

impl TestListener {
    fn bind() -> Self {
        let listener =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind test listener");
        let address = listener.local_addr().expect("listener address");
        let listener = TlsAccessFlowTcpListener::from_std(listener).expect("adopt test listener");
        Self { address, listener }
    }
}

struct AuthenticationCase<'a> {
    description: &'static str,
    certificate: &'a str,
    private_key: &'a str,
    server_name: &'a str,
    chain: ChainShape,
}

struct ActivationCase {
    description: &'static str,
    certificate: &'static str,
    private_key: &'static str,
    chain: ChainShape,
}

#[derive(Clone, Copy)]
enum ChainShape {
    Complete,
    Incomplete,
    Reordered,
}

fn generation() -> TlsAccessFlowGeneration {
    TlsAccessFlowGeneration::new(1).expect("generation")
}

fn identity(
    fixture: &MatrixFixture,
    certificate: &str,
    private_key: &str,
    chain: ChainShape,
) -> TlsAccessFlowServerIdentity {
    let leaf = fixture.certificate(certificate);
    let intermediate = fixture.intermediate();
    let certificates = match chain {
        ChainShape::Complete => vec![leaf, intermediate],
        ChainShape::Incomplete => vec![leaf],
        ChainShape::Reordered => vec![intermediate, leaf],
    };
    TlsAccessFlowServerIdentity::new(
        generation(),
        TlsAccessFlowCertificateChain::new(certificates).expect("bounded certificate chain"),
        TlsAccessFlowPrivateKey::new(fixture.private_key(private_key))
            .expect("bounded private key"),
    )
}

fn server_adapter(
    fixture: &MatrixFixture,
    certificate: &str,
    private_key: &str,
    chain: ChainShape,
) -> Result<TlsAccessFlowServerAdapter, TlsAccessFlowAdapterError> {
    server_adapter_for_identity(identity(fixture, certificate, private_key, chain))
}

fn server_adapter_for_identity(
    identity: TlsAccessFlowServerIdentity,
) -> Result<TlsAccessFlowServerAdapter, TlsAccessFlowAdapterError> {
    TlsAccessFlowServerAdapter::new(
        identity,
        TlsAccessFlowHandshakeTimeout::new(OPERATION_TIMEOUT).expect("handshake timeout"),
        TlsAccessFlowServerLimits::new(DEFAULT_MAX_HANDSHAKES, None).expect("server limits"),
    )
}

fn endpoint(
    fixture: &MatrixFixture,
    address: SocketAddr,
    server_name: &str,
) -> access_flow_tls::TlsAccessFlowPreparedClientEndpoint {
    TlsAccessFlowClientEndpoint::new(
        TlsAccessFlowAddress::parse(&address.to_string()).expect("connection address"),
        TlsAccessFlowServerName::parse(server_name).expect("verification name"),
        prepare_tls_client_trust_from_conformance_der(
            TlsClientTrustMode::Custom,
            TlsTrustGeneration::new(1).expect("trust generation"),
            &[],
            &[fixture.root()],
        )
        .expect("prepared trust"),
    )
    .activate()
    .expect("activate client endpoint")
}

async fn handshake(
    adapter: &TlsAccessFlowServerAdapter,
    listener: &mut TestListener,
    endpoint: &access_flow_tls::TlsAccessFlowPreparedClientEndpoint,
) -> (
    Result<access_flow_tls::TlsAccessFlowStream, AccessFlowChannelFailure>,
    Result<access_flow_tls::EstablishedTlsAccessFlowChannel, TlsAccessFlowAdapterError>,
) {
    let cancellation = NeverCancelled;
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    let client = connector.connect(
        endpoint,
        AccessFlowConnectContext::new(Instant::now() + OPERATION_TIMEOUT, &cancellation),
    );
    let server = async {
        adapter
            .accept(&mut listener.listener, &cancellation)
            .await?
            .establish(&cancellation)
            .await
    };
    tokio::join!(client, server)
}

fn assert_sanitized_authentication_failure(description: &str, failure: AccessFlowChannelFailure) {
    assert_eq!(
        failure,
        AccessFlowChannelFailure::TlsAuthentication,
        "{description}"
    );
    let display = failure.to_string();
    let debug = format!("{failure:?}");
    assert_eq!(
        display, "access flow channel TLS authentication failed",
        "{description}"
    );
    for secret in [
        "matrix.access-flow.test",
        "127.0.0.1",
        "certificate",
        "issuer",
    ] {
        assert!(!display.contains(secret), "{description}: {display}");
        assert!(!debug.contains(secret), "{description}: {debug}");
    }
}

fn assert_sanitized_configuration_failure(description: &str, failure: TlsAccessFlowAdapterError) {
    assert_eq!(
        failure.stage(),
        TlsAccessFlowAdapterStage::Configuration,
        "{description}"
    );
    assert_eq!(
        failure.kind(),
        TlsAccessFlowAdapterFailureKind::InvalidMaterial,
        "{description}"
    );
    assert_eq!(
        failure.to_string(),
        "TLS access flow configuration invalid",
        "{description}"
    );
    assert_eq!(
        format!("{failure:?}"),
        "TlsAccessFlowAdapterError { stage: Configuration, kind: InvalidMaterial }",
        "{description}"
    );
}

#[tokio::test]
async fn dns_and_ip_san_controls_complete_tls_before_awaf() {
    let fixture = MatrixFixture::load();
    for (certificate, private_key, server_name) in [
        ("valid_dns", "valid_dns", fixture.dns_name()),
        ("valid_ip", "valid_ip", fixture.ip_name()),
    ] {
        let mut listener = TestListener::bind();
        let adapter = server_adapter(&fixture, certificate, private_key, ChainShape::Complete)
            .expect("valid server adapter");
        let endpoint = endpoint(&fixture, listener.address, server_name);
        let (client, server) = handshake(&adapter, &mut listener, &endpoint).await;
        drop(client.expect("authenticated client stream"));
        drop(server.expect("authenticated server channel"));
    }
}

#[test]
fn invalid_server_identity_is_fixed_configuration_failure_before_bind_or_awaf() {
    let fixture = MatrixFixture::load();
    let cases = [
        ActivationCase {
            description: "client-only EKU is the wrong application usage",
            certificate: "wrong_eku",
            private_key: "wrong_eku",
            chain: ChainShape::Complete,
        },
        ActivationCase {
            description: "CA certificate as leaf",
            certificate: "ca_leaf",
            private_key: "ca_leaf",
            chain: ChainShape::Complete,
        },
        ActivationCase {
            description: "reordered chain",
            certificate: "valid_dns",
            private_key: "intermediate",
            chain: ChainShape::Reordered,
        },
        ActivationCase {
            description: "bad certificate signature",
            certificate: "bad_signature",
            private_key: "valid_dns",
            chain: ChainShape::Complete,
        },
    ];

    for case in cases {
        let failure = server_adapter(&fixture, case.certificate, case.private_key, case.chain)
            .expect_err(case.description);
        assert_sanitized_configuration_failure(case.description, failure);
    }

    for (description, malformed_chain) in [
        (
            "malformed leaf DER",
            vec![
                {
                    let mut leaf = fixture.certificate("valid_dns");
                    leaf.push(0);
                    leaf
                },
                fixture.intermediate(),
            ],
        ),
        (
            "malformed issuer DER",
            vec![fixture.certificate("valid_dns"), {
                let mut issuer = fixture.intermediate();
                issuer.push(0);
                issuer
            }],
        ),
    ] {
        let identity = TlsAccessFlowServerIdentity::new(
            generation(),
            TlsAccessFlowCertificateChain::new(malformed_chain)
                .expect("structurally bounded malformed chain"),
            TlsAccessFlowPrivateKey::new(fixture.private_key("valid_dns"))
                .expect("bounded private key"),
        );
        let failure = server_adapter_for_identity(identity).expect_err(description);
        assert_sanitized_configuration_failure(description, failure);
    }
}

#[tokio::test]
async fn peer_authentication_matrix_remains_fixed_failure_before_awaf() {
    let fixture = MatrixFixture::load();
    let cases = [
        AuthenticationCase {
            description: "incomplete chain",
            certificate: "valid_dns",
            private_key: "valid_dns",
            server_name: fixture.dns_name(),
            chain: ChainShape::Incomplete,
        },
        AuthenticationCase {
            description: "DNS SAN does not match IP verification name",
            certificate: "valid_dns",
            private_key: "valid_dns",
            server_name: fixture.ip_name(),
            chain: ChainShape::Complete,
        },
        AuthenticationCase {
            description: "IP SAN does not match DNS verification name",
            certificate: "valid_ip",
            private_key: "valid_ip",
            server_name: fixture.dns_name(),
            chain: ChainShape::Complete,
        },
        AuthenticationCase {
            description: "CN-only certificate has no SAN fallback",
            certificate: "cn_only",
            private_key: "cn_only",
            server_name: fixture.dns_name(),
            chain: ChainShape::Complete,
        },
    ];

    for case in cases {
        let mut listener = TestListener::bind();
        let adapter = server_adapter(&fixture, case.certificate, case.private_key, case.chain)
            .unwrap_or_else(|error| panic!("{} adapter failed: {error}", case.description));
        let endpoint = endpoint(&fixture, listener.address, case.server_name);
        let (client, server) = handshake(&adapter, &mut listener, &endpoint).await;
        assert_sanitized_authentication_failure(
            case.description,
            client.expect_err(case.description),
        );
        drop(server);
    }
}

#[test]
fn server_key_mismatch_is_fixed_configuration_failure_before_bind_or_awaf() {
    let fixture = MatrixFixture::load();
    let failure = server_adapter(&fixture, "valid_dns", "mismatch", ChainShape::Complete)
        .expect_err("mismatched key must fail");
    assert_sanitized_configuration_failure("mismatched private key", failure);
}
