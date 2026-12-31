//! Prepared client-trust mode coverage through the public TLS and AWAF adapters.

use std::convert::Infallible;
use std::future::pending;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use access_flow::{
    AccessFlowAcceptor, AccessFlowAdmission, AccessFlowAdmissionInput, AccessFlowAdmissionOutcome,
    AccessFlowAllowedPresentations, AccessFlowDestination, write_access_flow_preface,
};
use access_flow_relay::{AccessFlowChannelFailure, AccessFlowConnectContext, AccessFlowConnector};
use access_flow_tls::{
    ACCESS_FLOW_TLS_ALPN_V2, DEFAULT_MAX_HANDSHAKES, TlsAccessFlowAddress,
    TlsAccessFlowCertificateChain, TlsAccessFlowClientEndpoint, TlsAccessFlowClientLimits,
    TlsAccessFlowConnector, TlsAccessFlowGeneration, TlsAccessFlowHandshakeTimeout,
    TlsAccessFlowPrivateKey, TlsAccessFlowServerAdapter, TlsAccessFlowServerChannel,
    TlsAccessFlowServerIdentity, TlsAccessFlowServerLimits, TlsAccessFlowServerName,
    TlsAccessFlowTcpListener,
};
use access_identity::IdentityPresentation;
use access_tls_trust::{
    PreparedTlsClientTrust, TlsClientTrustMode, TlsTrustGeneration,
    prepare_tls_client_trust_from_conformance_der,
};
use base64::Engine as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const ACCESS_FLOW_PKI: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../access-flow-conformance/data/tls-pki-v1.json"
));
const MATRIX_PKI: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../access-flow-conformance/data/tls-certificate-matrix-v1.json"
));
const OPERATION_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone)]
struct Pki {
    chain: Vec<Vec<u8>>,
    private_key: Vec<u8>,
    root: Vec<u8>,
    server_name: Box<str>,
}

impl Pki {
    fn access_flow() -> Self {
        let fixture: Value = serde_json::from_str(ACCESS_FLOW_PKI).expect("Access Flow PKI JSON");
        let decode = |value: &Value| {
            base64::engine::general_purpose::STANDARD
                .decode(value.as_str().expect("base64 string"))
                .expect("fixture base64")
        };
        Self {
            chain: fixture["certificate_chain_der_base64"]
                .as_array()
                .expect("certificate chain")
                .iter()
                .map(decode)
                .collect(),
            private_key: decode(&fixture["private_key_der_base64"]),
            root: decode(
                fixture["trust_anchors_der_base64"]
                    .as_array()
                    .expect("trust anchors")
                    .first()
                    .expect("one trust anchor"),
            ),
            server_name: fixture["server_name"].as_str().expect("server name").into(),
        }
    }

    fn matrix() -> Self {
        let fixture: Value = serde_json::from_str(MATRIX_PKI).expect("certificate matrix JSON");
        let decode = |value: &Value| {
            base64::engine::general_purpose::STANDARD
                .decode(value.as_str().expect("base64 string"))
                .expect("fixture base64")
        };
        Self {
            chain: vec![
                decode(&fixture["certificates_der_base64"]["valid_dns"]),
                decode(&fixture["intermediate_der_base64"]),
            ],
            private_key: decode(&fixture["private_keys_der_base64"]["valid_dns"]),
            root: decode(&fixture["root_der_base64"]),
            server_name: fixture["dns_name"]
                .as_str()
                .expect("matrix DNS name")
                .into(),
        }
    }
}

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

struct AdmitAndRelease;

impl AccessFlowAdmission<TlsAccessFlowServerChannel> for AdmitAndRelease {
    type Facts = ();
    type Error = Infallible;

    fn admit<'a>(
        &'a self,
        input: AccessFlowAdmissionInput<'a, TlsAccessFlowServerChannel>,
    ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>> {
        input.channel_facts.mark_admitted();
        let execution_context = input.execution_context.cloned();
        Box::pin(async move { Ok(AccessFlowAdmissionOutcome::new((), execution_context)) })
    }
}

#[derive(Debug)]
struct CaptureSniResolver {
    identity: Arc<rustls::sign::CertifiedKey>,
    observed: Arc<Mutex<Option<String>>>,
}

impl rustls::server::ResolvesServerCert for CaptureSniResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        *self.observed.lock().expect("SNI observation") =
            client_hello.server_name().map(str::to_owned);
        Some(Arc::clone(&self.identity))
    }
}

fn prepared_trust(
    mode: TlsClientTrustMode,
    system_roots: &[Vec<u8>],
    custom_roots: &[Vec<u8>],
) -> Arc<PreparedTlsClientTrust> {
    prepare_tls_client_trust_from_conformance_der(
        mode,
        TlsTrustGeneration::new(1).expect("trust generation"),
        system_roots,
        custom_roots,
    )
    .expect("prepared deterministic trust")
}

fn endpoint(
    address: SocketAddr,
    server_name: &str,
    trust: Arc<PreparedTlsClientTrust>,
) -> access_flow_tls::TlsAccessFlowPreparedClientEndpoint {
    TlsAccessFlowClientEndpoint::new(
        TlsAccessFlowAddress::parse(&address.to_string()).expect("connection address"),
        TlsAccessFlowServerName::parse(server_name).expect("verification name"),
        trust,
    )
    .activate()
    .expect("activate client endpoint")
}

fn server_adapter(pki: Pki) -> TlsAccessFlowServerAdapter {
    TlsAccessFlowServerAdapter::new(
        TlsAccessFlowServerIdentity::new(
            TlsAccessFlowGeneration::new(1).expect("server generation"),
            TlsAccessFlowCertificateChain::new(pki.chain).expect("certificate chain"),
            TlsAccessFlowPrivateKey::new(pki.private_key).expect("private key"),
        ),
        TlsAccessFlowHandshakeTimeout::new(OPERATION_TIMEOUT).expect("handshake timeout"),
        TlsAccessFlowServerLimits::new(DEFAULT_MAX_HANDSHAKES, None).expect("server limits"),
    )
    .expect("server adapter")
}

fn listener() -> (SocketAddr, TlsAccessFlowTcpListener) {
    let listener =
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind test listener");
    let address = listener.local_addr().expect("listener address");
    let listener = TlsAccessFlowTcpListener::from_std(listener).expect("adopt test listener");
    (address, listener)
}

async fn connect(
    endpoint: &access_flow_tls::TlsAccessFlowPreparedClientEndpoint,
) -> Result<access_flow_tls::TlsAccessFlowStream, AccessFlowChannelFailure> {
    TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default())
        .connect(
            endpoint,
            AccessFlowConnectContext::new(Instant::now() + OPERATION_TIMEOUT, &NeverCancelled),
        )
        .await
}

async fn assert_rejected(pki: Pki, trust: Arc<PreparedTlsClientTrust>) {
    let (address, mut listener) = listener();
    let endpoint = endpoint(address, &pki.server_name, trust);
    let adapter = server_adapter(pki);
    let server = async {
        adapter
            .accept(&mut listener, &NeverCancelled)
            .await
            .expect("TCP candidate")
            .establish(&NeverCancelled)
            .await
    };
    let (client, server) = tokio::join!(connect(&endpoint), server);
    assert_eq!(
        client.expect_err("untrusted server accepted"),
        AccessFlowChannelFailure::TlsAuthentication
    );
    assert!(
        server.is_err(),
        "server observed a completed client handshake"
    );
}

async fn assert_tls_and_awaf_accepted(
    pki: Pki,
    verification_name: &str,
    trust: Arc<PreparedTlsClientTrust>,
) {
    let (address, mut listener) = listener();
    let endpoint = endpoint(address, verification_name, trust);
    let adapter = server_adapter(pki);
    let server = async {
        let channel = adapter
            .accept(&mut listener, &NeverCancelled)
            .await
            .expect("TCP candidate")
            .establish(&NeverCancelled)
            .await
            .expect("TLS and exact ALPN");
        AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
            access_flow::AccessFlowPortPolicy::only([NonZeroU16::new(80).expect("port")]).unwrap(),
        )
        .accept(
            channel,
            Instant::now() + OPERATION_TIMEOUT,
            &NeverCancelled,
            &AdmitAndRelease,
        )
        .await
        .expect("AWAF admission")
        .destination()
    };
    let client = async {
        let mut stream = connect(&endpoint).await.expect("authenticated client");
        let destination =
            AccessFlowDestination::new(Ipv4Addr::new(192, 0, 2, 10), 80).expect("destination");
        write_access_flow_preface(
            &mut stream,
            destination,
            &IdentityPresentation::Disabled,
            None,
        )
        .await
        .expect("AWAF preface");
        destination
    };
    let (client_destination, server_destination) = tokio::join!(client, server);
    assert_eq!(client_destination, server_destination);
}

#[tokio::test]
async fn system_trust_accepts_its_issuer_and_rejects_an_unrelated_authority() {
    let system = Pki::matrix();
    assert_tls_and_awaf_accepted(
        system.clone(),
        &system.server_name,
        prepared_trust(
            TlsClientTrustMode::System,
            std::slice::from_ref(&system.root),
            &[],
        ),
    )
    .await;

    let unrelated = Pki::access_flow();
    assert_rejected(
        unrelated,
        prepared_trust(
            TlsClientTrustMode::System,
            std::slice::from_ref(&system.root),
            &[],
        ),
    )
    .await;
}

#[tokio::test]
async fn system_plus_custom_accepts_either_authority_and_rejects_neither() {
    let system = Pki::matrix();
    let custom = Pki::access_flow();
    for accepted in [system.clone(), custom.clone()] {
        assert_tls_and_awaf_accepted(
            accepted.clone(),
            &accepted.server_name,
            prepared_trust(
                TlsClientTrustMode::SystemPlusCustom,
                std::slice::from_ref(&system.root),
                std::slice::from_ref(&custom.root),
            ),
        )
        .await;
    }

    // With only the second fixture in both components, the first fixture is
    // unrelated to either effective authority even though the mode is still
    // composite.
    assert_rejected(
        system,
        prepared_trust(
            TlsClientTrustMode::SystemPlusCustom,
            std::slice::from_ref(&custom.root),
            std::slice::from_ref(&custom.root),
        ),
    )
    .await;
}

#[tokio::test]
async fn insecure_accepts_unknown_issuer_and_wrong_name_through_awaf() {
    let server = Pki::matrix();
    assert_tls_and_awaf_accepted(
        server,
        "wrong.example",
        prepared_trust(TlsClientTrustMode::Insecure, &[], &[]),
    )
    .await;
}

#[tokio::test]
async fn configured_verification_name_is_also_sent_as_sni() {
    let pki = Pki::matrix();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind raw server");
    let address = listener.local_addr().expect("raw server address");
    let endpoint = endpoint(
        address,
        &pki.server_name,
        prepared_trust(
            TlsClientTrustMode::Custom,
            &[],
            std::slice::from_ref(&pki.root),
        ),
    );
    let private_key = PrivateKeyDer::try_from(pki.private_key).expect("private key");
    let signing_key =
        rustls::crypto::ring::sign::any_supported_type(&private_key).expect("signing key");
    let identity = rustls::sign::CertifiedKey::new(
        pki.chain.into_iter().map(CertificateDer::from).collect(),
        signing_key,
    );
    let observed = Arc::new(Mutex::new(None));
    let resolver = CaptureSniResolver {
        identity: Arc::new(identity),
        observed: Arc::clone(&observed),
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut policy = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    policy.alpn_protocols = vec![ACCESS_FLOW_TLS_ALPN_V2.to_vec()];
    let server = async move {
        let (stream, _) = listener.accept().await.expect("raw server accept");
        TlsAcceptor::from(Arc::new(policy))
            .accept(stream)
            .await
            .expect("raw TLS accept");
    };
    let (client, ()) = tokio::join!(connect(&endpoint), server);
    drop(client.expect("client connect"));
    assert_eq!(
        observed.lock().expect("SNI observation").as_deref(),
        Some(pki.server_name.as_ref())
    );
}
