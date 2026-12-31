use super::*;
use credential_core::PreparedStaticCredential;
use http_access_types::{CredentialTransportRequirement, NamedDirectConnectEndpoint};

fn named(transport: DirectEndpointTransport) -> NamedDirectConnectEndpoint {
    NamedDirectConnectEndpoint::new(
        DirectEndpointId::new("probe-model").unwrap(),
        DirectConnectEndpoint::new(
            CanonicalHost::new("physical.example").unwrap(),
            std::num::NonZeroU16::new(443).unwrap(),
        )
        .unwrap(),
        transport,
        Some(
            DirectEndpointUpstreamAuthority::new(CanonicalHost::new("parent.example").unwrap())
                .unwrap(),
        ),
    )
}

fn fixture(
    named: &NamedDirectConnectEndpoint,
    endpoint: SocketAddr,
    trust: TlsTrust,
) -> ForwardingExecutor {
    let network = Arc::new(
        ForwardingDevHarness::new(
            ForwardingNetworkFacts::new(Vec::new(), None, None, None).unwrap(),
        )
        .map_direct_endpoint(named.endpoint(), endpoint)
        .unwrap()
        .into_standalone_guard(),
    );
    let identity = SnapshotIdentity::new();
    let generation = PolicyGeneration::new(1).unwrap();
    let registration = if trust == TlsTrust::Insecure {
        crate::tls_trust::test_insecure_registration(generation)
    } else {
        crate::tls_trust::test_system_registration(generation)
    };
    let snapshot = SnapshotLease::new(SnapshotLeaseInput {
        identity: identity.clone(),
        generation,
        sensitive_headers: Vec::new(),
        registries: SnapshotRegistries::empty(&identity),
        managed_network_policies: Vec::new(),
        tls_trust: vec![registration],
        resource_limits: RuntimeResourceLimits::new(8 * 1024 * 1024, 8 * 1024 * 1024, 0).unwrap(),
        templates: Vec::new(),
        handles: Vec::new(),
    })
    .unwrap();
    ForwardingExecutor::activate(
        network,
        HttpProtocolSet::new(vec![HttpProtocol::Http1, HttpProtocol::Http2]).unwrap(),
        trust,
        AllowedForwardingRoutes::new(
            identity,
            Route::direct_origin(),
            AllowedForwardingRouteSet::new(
                vec![http_access_types::DirectEndpointDefinition::try_from(named.clone()).unwrap()],
                Vec::new(),
            ),
        )
        .unwrap(),
        None,
        None,
        &snapshot,
        &ForwardingCancellation::new(),
    )
    .unwrap()
}

fn credential(
    identity: &SnapshotIdentity,
    custom: Option<&str>,
    transport: CredentialTransportRequirement,
    value: &[u8],
) -> PreparedStaticCredential {
    let reference =
        CredentialRef::new(identity.clone(), StableId::new("probe-token").unwrap(), 1).unwrap();
    let mutation = if let Some(custom) = custom {
        CredentialMutation::custom_header(
            AccessHeaderName::new(custom).unwrap(),
            reference,
            transport,
        )
        .unwrap()
    } else {
        CredentialMutation::bearer(reference, transport)
    };
    PreparedStaticCredential::new(&mutation, value).unwrap()
}

fn input(named: NamedDirectConnectEndpoint, protocol: HttpProtocol) -> EndpointProbeInput {
    EndpointProbeInput::new(named, protocol, "/healthz".into(), vec![200]).unwrap()
}

#[test]
fn authentication_requires_exact_scope_and_unique_destinations() {
    let named = named(DirectEndpointTransport::Https);
    let executor = fixture(&named, "127.0.0.1:9".parse().unwrap(), TlsTrust::Insecure);
    let input = input(named.clone(), HttpProtocol::Http1);
    let make = |requirement| {
        credential(
            &executor.snapshot_identity,
            None,
            requirement,
            b"probe-secret",
        )
    };
    assert_eq!(
        executor
            .prepare_endpoint_probe_authentication(&input, vec![])
            .unwrap_err(),
        EndpointProbeAuthenticationError::InvalidActions
    );
    assert_eq!(
        executor
            .prepare_endpoint_probe_authentication(
                &input,
                vec![make(CredentialTransportRequirement::TlsVerified)]
            )
            .unwrap_err(),
        EndpointProbeAuthenticationError::Transport
    );
    assert_eq!(
        executor
            .prepare_endpoint_probe_authentication(
                &input,
                vec![
                    make(CredentialTransportRequirement::TlsRequired),
                    make(CredentialTransportRequirement::TlsRequired)
                ]
            )
            .unwrap_err(),
        EndpointProbeAuthenticationError::InvalidActions
    );
    assert_eq!(
        executor
            .prepare_endpoint_probe_authentication(
                &input,
                vec![credential(
                    &SnapshotIdentity::new(),
                    None,
                    CredentialTransportRequirement::TlsRequired,
                    b"secret"
                )]
            )
            .unwrap_err(),
        EndpointProbeAuthenticationError::Binding
    );
    let authentication = executor
        .prepare_endpoint_probe_authentication(
            &input,
            vec![make(CredentialTransportRequirement::TlsRequired)],
        )
        .unwrap();
    assert_eq!(authentication.retained_secret_bytes(), 19);
    assert!(!format!("{authentication:?}").contains("probe-secret"));
    let mut headers = HeaderMap::new();
    publish_probe_authentication(&authentication, &mut headers).unwrap();
    assert_eq!(headers["authorization"], "Bearer probe-secret");
    assert!(headers["authorization"].is_sensitive());
    assert!(authentication.belongs_to(&executor.snapshot_identity, &executor.identity, &input));
    assert!(!authentication.belongs_to(&SnapshotIdentity::new(), &executor.identity, &input));
}

#[test]
fn authentication_bounds_total_fields_and_header_bytes() {
    let named = named(DirectEndpointTransport::Https);
    let executor = fixture(&named, "127.0.0.1:9".parse().unwrap(), TlsTrust::Insecure);
    let input = input(named, HttpProtocol::Http1);
    let oversized = (0..=MAX_ENDPOINT_PROBE_AUTHENTICATION_FIELDS)
        .map(|index| {
            credential(
                &executor.snapshot_identity,
                Some(&format!("x-probe-{index}")),
                CredentialTransportRequirement::TlsRequired,
                b"secret",
            )
        })
        .collect();
    assert_eq!(
        executor
            .prepare_endpoint_probe_authentication(&input, oversized)
            .unwrap_err(),
        EndpointProbeAuthenticationError::InvalidActions
    );
    let oversized = (0..17)
        .map(|index| {
            credential(
                &executor.snapshot_identity,
                Some(&format!("x-probe-{index}")),
                CredentialTransportRequirement::TlsRequired,
                &vec![b'x'; 64 * 1024],
            )
        })
        .collect();
    assert_eq!(
        executor
            .prepare_endpoint_probe_authentication(&input, oversized)
            .unwrap_err(),
        EndpointProbeAuthenticationError::InvalidActions
    );
}

#[test]
fn authentication_accepts_verified_trust_and_rejects_tls_credentials_on_cleartext() {
    let named = named(DirectEndpointTransport::Https);
    let input = input(named.clone(), HttpProtocol::Http1);
    let verified = fixture(
        &named,
        "127.0.0.1:9".parse().unwrap(),
        TlsTrust::SystemRoots,
    );
    assert!(
        verified
            .prepare_endpoint_probe_authentication(
                &input,
                vec![credential(
                    &verified.snapshot_identity,
                    None,
                    CredentialTransportRequirement::TlsVerified,
                    b"secret"
                )]
            )
            .is_ok()
    );
    let http_named = self::named(DirectEndpointTransport::Http);
    let cleartext = fixture(
        &http_named,
        "127.0.0.1:9".parse().unwrap(),
        TlsTrust::Insecure,
    );
    assert_eq!(
        cleartext
            .prepare_endpoint_probe_authentication(
                &self::input(http_named, HttpProtocol::Http1),
                vec![credential(
                    &cleartext.snapshot_identity,
                    None,
                    CredentialTransportRequirement::TlsRequired,
                    b"secret"
                )]
            )
            .unwrap_err(),
        EndpointProbeAuthenticationError::Transport
    );
}

#[tokio::test]
async fn probe_authentication_rejects_cross_snapshot_endpoint_protocol_and_path_before_network() {
    let named = named(DirectEndpointTransport::Https);
    let executor = fixture(&named, "127.0.0.1:9".parse().unwrap(), TlsTrust::Insecure);
    let original = input(named.clone(), HttpProtocol::Http1);
    let auth = executor
        .prepare_endpoint_probe_authentication(
            &original,
            vec![credential(
                &executor.snapshot_identity,
                None,
                CredentialTransportRequirement::TlsRequired,
                b"secret",
            )],
        )
        .unwrap();
    let foreign = fixture(&named, "127.0.0.1:9".parse().unwrap(), TlsTrust::Insecure);
    let changed_endpoint = NamedDirectConnectEndpoint::new(
        named.id().clone(),
        named.endpoint().clone(),
        named.transport(),
        Some(
            DirectEndpointUpstreamAuthority::new(CanonicalHost::new("other.example").unwrap())
                .unwrap(),
        ),
    );
    let cases = [
        (&foreign, original.clone()),
        (&executor, input(named.clone(), HttpProtocol::Http2)),
        (&executor, input(changed_endpoint, HttpProtocol::Http1)),
        (
            &executor,
            EndpointProbeInput::new(named, HttpProtocol::Http1, "/other".into(), vec![200])
                .unwrap(),
        ),
    ];
    for (executor, input) in cases {
        let clock = TestClock::running();
        assert_eq!(
            executor
                .probe_endpoint(
                    &input,
                    Some(&auth),
                    None,
                    &ForwardingCancellation::new(),
                    clock.clone(),
                    clock.monotonic_millis() + 1000
                )
                .await,
            EndpointProbeOutcome::Failed(EndpointProbeFailureCategory::Binding)
        );
    }
}

#[tokio::test]
async fn authenticated_http1_probe_isolated_headers_status_and_no_redirect_following() {
    for status in [200, 302] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let named = named(DirectEndpointTransport::Http);
        let executor = fixture(&named, listener.local_addr().unwrap(), TlsTrust::Insecure);
        let input = input(named, HttpProtocol::Http1);
        let auth = executor
            .prepare_endpoint_probe_authentication(
                &input,
                vec![
                    credential(
                        &executor.snapshot_identity,
                        None,
                        CredentialTransportRequirement::CleartextAllowed,
                        b"http1-secret",
                    ),
                    credential(
                        &executor.snapshot_identity,
                        Some("x-monitor-secret"),
                        CredentialTransportRequirement::CleartextAllowed,
                        b"custom-secret",
                    ),
                ],
            )
            .unwrap();
        let mut headers = HeaderMap::new();
        publish_probe_authentication(&auth, &mut headers).unwrap();
        assert!(headers.values().all(HeaderValue::is_sensitive));
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_http_request_head(&mut stream).await;
            stream.write_all(format!("HTTP/1.1 {status} Probe\r\nLocation: http://other.example/redirect\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err()
            );
            request
        });
        let clock = TestClock::running();
        let outcome = executor
            .probe_endpoint(
                &input,
                Some(&auth),
                None,
                &ForwardingCancellation::new(),
                clock.clone(),
                clock.monotonic_millis() + 2000,
            )
            .await;
        assert_eq!(
            outcome,
            if status == 200 {
                EndpointProbeOutcome::Healthy { status }
            } else {
                EndpointProbeOutcome::Failed(EndpointProbeFailureCategory::Status)
            }
        );
        let request = server.await.unwrap();
        assert_eq!(request, b"GET /healthz HTTP/1.1\r\nhost: parent.example\r\nauthorization: Bearer http1-secret\r\nx-monitor-secret: custom-secret\r\n\r\n");
    }
}

#[tokio::test]
async fn authenticated_https_http2_probe_keeps_authority_protocol_and_only_explicit_credentials() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let named = named(DirectEndpointTransport::Https);
    let executor = fixture(&named, listener.local_addr().unwrap(), TlsTrust::Insecure);
    let input = input(named, HttpProtocol::Http2);
    let auth = executor
        .prepare_endpoint_probe_authentication(
            &input,
            vec![credential(
                &executor.snapshot_identity,
                None,
                CredentialTransportRequirement::TlsRequired,
                b"h2-secret",
            )],
        )
        .unwrap();
    let mut outbound = HeaderMap::new();
    publish_probe_authentication(&auth, &mut outbound).unwrap();
    assert!(outbound["authorization"].is_sensitive());
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let tls = accept_test_tls(stream, HttpProtocol::Http2).await;
        assert_eq!(tls.get_ref().1.server_name(), Some("parent.example"));
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        serve_selected_protocol(tls, HttpProtocol::Http2).await
    });
    let clock = TestClock::running();
    assert_eq!(
        executor
            .probe_endpoint(
                &input,
                Some(&auth),
                None,
                &ForwardingCancellation::new(),
                clock.clone(),
                clock.monotonic_millis() + 2000
            )
            .await,
        EndpointProbeOutcome::Healthy { status: 200 }
    );
    let request = server.await.unwrap();
    assert_eq!(request.version, Version::HTTP_2);
    assert_eq!(request.uri, "https://parent.example/healthz");
    assert_eq!(request.headers["authorization"], "Bearer h2-secret");
    for prohibited in [
        "cookie",
        "proxy-authorization",
        "x-session-affinity",
        HTTP_IDENTITY_TOKEN_HEADER,
    ] {
        assert!(!request.headers.contains_key(prohibited));
    }
}

#[tokio::test]
async fn authenticated_probe_rejects_untrusted_certificate_before_http_publication() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let named = named(DirectEndpointTransport::Https);
    let executor = fixture(
        &named,
        listener.local_addr().unwrap(),
        TlsTrust::SystemRoots,
    );
    let input = input(named, HttpProtocol::Http1);
    let auth = executor
        .prepare_endpoint_probe_authentication(
            &input,
            vec![credential(
                &executor.snapshot_identity,
                None,
                CredentialTransportRequirement::TlsVerified,
                b"never-published",
            )],
        )
        .unwrap();
    let server = tokio::spawn(async move {
        let certificate = rustls::pki_types::CertificateDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(TEST_TLS_CERT_DER)
                .unwrap(),
        );
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(TEST_TLS_KEY_DER)
                .unwrap(),
        );
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key.into())
            .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let (stream, _) = listener.accept().await.unwrap();
        // The unrelated test root is configured as trusted. The handshake must
        // fail before the server can obtain an application byte stream.
        assert!(
            TlsAcceptor::from(Arc::new(config))
                .accept(stream)
                .await
                .is_err()
        );
    });
    let clock = TestClock::running();
    assert_eq!(
        executor
            .probe_endpoint(
                &input,
                Some(&auth),
                None,
                &ForwardingCancellation::new(),
                clock.clone(),
                clock.monotonic_millis() + 2000
            )
            .await,
        EndpointProbeOutcome::Failed(EndpointProbeFailureCategory::Tls)
    );
    server.await.unwrap();
}
