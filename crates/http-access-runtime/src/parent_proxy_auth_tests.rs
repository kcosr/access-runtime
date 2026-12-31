use super::*;
use crate::{
    ParentAuthenticationFailure, ParentProxyAuthentication, ParentProxyBasicAuthentication,
    ParentProxyConnectMode,
};
use http_access_types::CredentialTransportRequirement;

const BASIC_VALUE: &str = "Basic cHJveHktdXNlcjpwcm94eS1wYXNzd29yZA==";

fn auth_url(scheme: HttpScheme, host: &str, port: u16, path: &str) -> CanonicalUrl {
    CanonicalUrl::new(
        scheme,
        CanonicalAuthority::new(scheme, CanonicalHost::new(host).unwrap(), port).unwrap(),
        path,
        None,
    )
    .unwrap()
}

#[test]
fn basic_credentials_validate_text_and_bounds_without_echoing_secrets() {
    for failure in [
        ParentAuthenticationFailure::NotConfigured,
        ParentAuthenticationFailure::CredentialsRejected,
        ParentAuthenticationFailure::SchemeUnsupported,
        ParentAuthenticationFailure::MalformedChallenge,
    ] {
        let error = ForwardingError::ParentAuthentication(failure);
        assert_eq!(
            http_terminal_cause(error),
            crate::HttpTerminalCause::ParentAuthentication(failure)
        );
        let response = local_failure_response(error);
        assert_eq!(response.status(), 502);
        assert_eq!(response.body(), "upstream failed\n");
    }
    for (username, password) in [
        ("", b"secret".as_slice()),
        ("invalid:user", b"secret"),
        ("user\n", b"secret"),
        ("user", b""),
        ("user", b"secret\r\n"),
        ("user", b"secret\0"),
        ("user", b"\xff"),
    ] {
        let result = ParentProxyBasicAuthentication::new(
            username,
            password,
            ParentProxyConnectMode::Challenge,
            CredentialTransportRequirement::TlsRequired,
        );
        let error = result.err().expect("invalid credential accepted");
        assert_eq!(error.to_string(), "invalid parent proxy credential");
        assert!(!format!("{error:?}").contains("secret"));
    }
    for (username, password) in [
        ("u".repeat(257), vec![b'p']),
        ("user".into(), vec![b'p'; 4097]),
    ] {
        assert!(
            ParentProxyBasicAuthentication::new(
                &username,
                &password,
                ParentProxyConnectMode::Challenge,
                CredentialTransportRequirement::TlsRequired
            )
            .is_err()
        );
    }
    let auth = ParentProxyBasicAuthentication::new(
        "proxy-user",
        b"proxy-password",
        ParentProxyConnectMode::Challenge,
        CredentialTransportRequirement::TlsRequired,
    )
    .unwrap();
    assert_eq!(auth.retained_secret_bytes(), BASIC_VALUE.len());
    assert!(
        ParentProxyBasicAuthentication::new(
            "user",
            b"password:with:colons",
            ParentProxyConnectMode::Challenge,
            CredentialTransportRequirement::TlsRequired
        )
        .is_ok()
    );
}

#[tokio::test]
async fn basic_activation_enforces_parent_route_and_verified_tls_unless_opted_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let network = network();
    let fixture = exchange(
        listener.local_addr().unwrap(),
        ManualClock::running(),
        SnapshotIdentity::new(),
        None,
        &network,
    )
    .await;
    for acl_parent in [false, true] {
        for parent_tls in [false, true] {
            for allow_cleartext in [false, true] {
                let scheme = if parent_tls {
                    HttpScheme::Https
                } else {
                    HttpScheme::Http
                };
                let target = auth_url(scheme, "parent.example", 8443, "/");
                let security = if parent_tls {
                    TransportSecurity::Tls(ClientTlsIntent::new(
                        target.authority().host().clone(),
                        TlsTrust::Insecure,
                    ))
                } else {
                    TransportSecurity::Cleartext
                };
                let route = if acl_parent {
                    Route::AclProxyParent { target, security }
                } else {
                    Route::GenericParent { target, security }
                };
                let auth = ParentProxyBasicAuthentication::new(
                    "user",
                    b"secret",
                    ParentProxyConnectMode::Challenge,
                    if allow_cleartext {
                        CredentialTransportRequirement::CleartextAllowed
                    } else {
                        CredentialTransportRequirement::TlsRequired
                    },
                )
                .unwrap();
                let result = ForwardingExecutor::activate(
                    Arc::clone(&network),
                    HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                    TlsTrust::Insecure,
                    allowed_routes(&fixture.snapshot, route),
                    Some(ParentProxyAuthentication::Basic(auth)),
                    None,
                    &fixture.snapshot,
                    &ForwardingCancellation::new(),
                );
                if allow_cleartext {
                    assert!(result.is_ok());
                } else {
                    assert!(matches!(
                        result,
                        Err(ForwardingActivationError::InvalidPresentation)
                    ));
                }
            }
        }
    }
    let result = ForwardingExecutor::activate(
        network,
        HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
        TlsTrust::Insecure,
        allowed_routes(&fixture.snapshot, Route::direct_origin()),
        Some(basic_auth(ParentProxyConnectMode::Challenge)),
        None,
        &fixture.snapshot,
        &ForwardingCancellation::new(),
    );
    assert!(matches!(
        result,
        Err(ForwardingActivationError::InvalidPresentation)
    ));
}

fn basic_auth(mode: ParentProxyConnectMode) -> ParentProxyAuthentication {
    ParentProxyAuthentication::Basic(
        ParentProxyBasicAuthentication::new(
            "proxy-user",
            b"proxy-password",
            mode,
            CredentialTransportRequirement::CleartextAllowed,
        )
        .unwrap(),
    )
}

async fn auth_fixture(
    endpoint: SocketAddr,
    parent_tls: bool,
    origin_tls: bool,
    authentication: Option<ParentProxyAuthentication>,
    request_body: Option<RuntimeBody>,
    clock: Arc<TestClock>,
) -> (ForwardingExecutor, ExchangeFixture, ForwardingResources) {
    auth_fixture_with_protocol(
        endpoint,
        parent_tls,
        origin_tls,
        authentication,
        request_body,
        clock,
        HttpProtocol::Http1,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn auth_fixture_with_protocol(
    endpoint: SocketAddr,
    parent_tls: bool,
    origin_tls: bool,
    authentication: Option<ParentProxyAuthentication>,
    request_body: Option<RuntimeBody>,
    clock: Arc<TestClock>,
    protocol: HttpProtocol,
) -> (ForwardingExecutor, ExchangeFixture, ForwardingResources) {
    let parent_scheme = if parent_tls {
        HttpScheme::Https
    } else {
        HttpScheme::Http
    };
    let parent = auth_url(parent_scheme, "parent.example", 8443, "/");
    let origin_scheme = if origin_tls {
        HttpScheme::Https
    } else {
        HttpScheme::Http
    };
    let origin = auth_url(origin_scheme, "origin.example", 443, "/authenticated");
    let route = Route::GenericParent {
        target: parent.clone(),
        security: if parent_tls {
            TransportSecurity::Tls(ClientTlsIntent::new(
                parent.authority().host().clone(),
                TlsTrust::Insecure,
            ))
        } else {
            TransportSecurity::Cleartext
        },
    };
    let network = Arc::new(
        ForwardingDevHarness::new(
            ForwardingNetworkFacts::new(Vec::new(), None, None, None).unwrap(),
        )
        .map_local_parent(&parent, endpoint)
        .unwrap()
        .into_standalone_guard(),
    );
    let identity = SnapshotIdentity::new();
    let reference =
        CredentialRef::new(identity.clone(), StableId::new("origin-token").unwrap(), 1).unwrap();
    let fixture = exchange_with_options(
        endpoint,
        Some(origin.clone()),
        HttpVersion::Http11,
        request_body.as_ref().map(|_| BodyFraming::Chunked),
        clock,
        identity,
        Some(&reference),
        protocol,
        route.clone(),
        if origin_tls {
            TransportSecurity::Tls(ClientTlsIntent::new(
                origin.authority().host().clone(),
                TlsTrust::Insecure,
            ))
        } else {
            TransportSecurity::Cleartext
        },
        StageTimeouts::new(5_000, 5_000, 5_000, 5_000).unwrap(),
        Vec::new(),
        request_body,
        &network,
    )
    .await;
    let executor = ForwardingExecutor::activate(
        network,
        HttpProtocolSet::new(vec![protocol]).unwrap(),
        TlsTrust::Insecure,
        allowed_routes(&fixture.snapshot, route),
        authentication,
        None,
        &fixture.snapshot,
        &ForwardingCancellation::new(),
    )
    .unwrap();
    let resources = resources(
        fixture.exchange.plan(),
        fixture.cancellation.clone(),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(AtomicUsize::new(0)),
    )
    .with_credentials(static_credentials(
        fixture.exchange.plan_arc(),
        reference,
        b"origin-secret".to_vec(),
        Arc::new(AtomicUsize::new(0)),
    ));
    (executor, fixture, resources)
}

async fn accept_parent(listener: &TcpListener, tls: bool) -> BoxForwardingIo {
    let (stream, _) = listener.accept().await.unwrap();
    if tls {
        Box::new(accept_test_tls(stream, HttpProtocol::Http1).await)
    } else {
        Box::new(stream)
    }
}

fn assert_proxy_header(head: &str, expected: bool) {
    assert_eq!(
        head.to_ascii_lowercase().contains("proxy-authorization:"),
        expected,
        "{head}"
    );
    if expected {
        assert!(head.contains(BASIC_VALUE), "{head}");
    }
    assert!(
        !head.contains("origin-secret"),
        "origin bearer escaped CONNECT tunnel: {head}"
    );
}

#[tokio::test]
async fn basic_connect_challenge_http_and_https_keep_origin_credentials_inside_tunnel() {
    for parent_tls in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (executor, fixture, resources) = auth_fixture(
            listener.local_addr().unwrap(),
            parent_tls,
            true,
            Some(basic_auth(ParentProxyConnectMode::Challenge)),
            None,
            TestClock::running(),
        )
        .await;
        let (release, released) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut first = accept_parent(&listener, parent_tls).await;
            let first_head = String::from_utf8(read_http_request_head(&mut first).await).unwrap();
            assert!(first_head.starts_with("CONNECT origin.example:443 HTTP/1.1\r\n"));
            assert_proxy_header(&first_head, false);
            // The close plus deliberately unfulfilled response body verifies that retry
            // neither reuses the challenged connection nor waits to drain its body.
            first.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Digest realm=\"other\", Basic realm=\"parent, proxy\"\r\nContent-Length: 999\r\nConnection: close\r\n\r\n").await.unwrap();
            first.flush().await.unwrap();
            drop(first);
            let mut second = accept_parent(&listener, parent_tls).await;
            let second_head = accept_parent_connect(&mut second).await;
            assert_proxy_header(&second_head, true);
            let mut origin = accept_test_tls(second, HttpProtocol::Http1).await;
            let captured = serve_http1_capture(&mut origin).await;
            origin.get_mut().1.send_close_notify();
            origin.flush().await.unwrap();
            let _ = released.await;
            captured
        });
        let response = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await
            .unwrap();
        finish_empty_response(response).await;
        let _ = release.send(());
        let captured = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            captured.headers.get("authorization").unwrap(),
            "Bearer origin-secret"
        );
        assert!(!captured.headers.contains_key("proxy-authorization"));
        assert_eq!(captured.uri, "/authenticated");
    }
}

#[tokio::test]
async fn basic_connect_preemptive_authenticates_first_request_only_on_parent_hop() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (executor, fixture, resources) = auth_fixture(
        listener.local_addr().unwrap(),
        true,
        true,
        Some(basic_auth(ParentProxyConnectMode::Preemptive)),
        None,
        TestClock::running(),
    )
    .await;
    let (release, released) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut parent = accept_parent(&listener, true).await;
        assert_proxy_header(&accept_parent_connect(&mut parent).await, true);
        let mut origin = accept_test_tls(parent, HttpProtocol::Http1).await;
        let captured = serve_http1_capture(&mut origin).await;
        origin.get_mut().1.send_close_notify();
        origin.flush().await.unwrap();
        let _ = released.await;
        captured
    });
    let response = executor
        .execute(fixture.exchange, fixture.target, resources)
        .await
        .unwrap();
    finish_empty_response(response).await;
    let _ = release.send(());
    let captured = server.await.unwrap();
    assert_eq!(
        captured.headers.get("authorization").unwrap(),
        "Bearer origin-secret"
    );
    assert!(!captured.headers.contains_key("proxy-authorization"));
}

#[tokio::test]
async fn basic_connect_challenges_have_bounded_classified_failures() {
    let cases = [
        (
            None,
            "Basic realm=\"parent\"",
            1,
            ParentAuthenticationFailure::NotConfigured,
        ),
        (
            Some(ParentProxyConnectMode::Challenge),
            "Basic realm=\"parent\"",
            2,
            ParentAuthenticationFailure::CredentialsRejected,
        ),
        (
            Some(ParentProxyConnectMode::Preemptive),
            "Basic realm=\"parent\"",
            1,
            ParentAuthenticationFailure::CredentialsRejected,
        ),
        (
            Some(ParentProxyConnectMode::Challenge),
            "Digest realm=\"parent\"",
            1,
            ParentAuthenticationFailure::SchemeUnsupported,
        ),
        (
            Some(ParentProxyConnectMode::Challenge),
            "Basic realm=\"unterminated",
            1,
            ParentAuthenticationFailure::MalformedChallenge,
        ),
    ];
    for (mode, challenge, attempts, expected) in cases {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (executor, fixture, resources) = auth_fixture(
            listener.local_addr().unwrap(),
            false,
            true,
            mode.map(basic_auth),
            None,
            TestClock::running(),
        )
        .await;
        let server = tokio::spawn(async move {
            for attempt in 0..attempts {
                let mut parent = accept_parent(&listener, false).await;
                let head = String::from_utf8(read_http_request_head(&mut parent).await).unwrap();
                assert_proxy_header(
                    &head,
                    attempt != 0 || mode == Some(ParentProxyConnectMode::Preemptive),
                );
                parent.write_all(format!("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: {challenge}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err(),
                "unexpected extra authentication attempt"
            );
        });
        let result = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await;
        assert_eq!(
            expect_error(&result),
            ForwardingError::ParentAuthentication(expected)
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn basic_plain_http_is_preemptive_with_origin_authorization_on_both_parent_transports() {
    for parent_tls in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (executor, fixture, resources) = auth_fixture(
            listener.local_addr().unwrap(),
            parent_tls,
            false,
            Some(basic_auth(ParentProxyConnectMode::Challenge)),
            None,
            TestClock::running(),
        )
        .await;
        let server = tokio::spawn(async move {
            let mut parent = accept_parent(&listener, parent_tls).await;
            let request = serve_http1_capture(&mut parent).await;
            parent.shutdown().await.unwrap();
            request
        });
        let response = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await
            .unwrap();
        finish_empty_response(response).await;
        let captured = server.await.unwrap();
        assert_eq!(captured.uri, "http://origin.example:443/authenticated");
        assert_eq!(
            captured.headers.get("proxy-authorization").unwrap(),
            BASIC_VALUE
        );
        assert_eq!(
            captured.headers.get("authorization").unwrap(),
            "Bearer origin-secret"
        );
    }
}

#[tokio::test]
async fn basic_plain_http2_parent_publishes_both_credentials_on_both_transports() {
    for parent_tls in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (executor, fixture, resources) = auth_fixture_with_protocol(
            listener.local_addr().unwrap(),
            parent_tls,
            false,
            Some(basic_auth(ParentProxyConnectMode::Challenge)),
            None,
            TestClock::running(),
            HttpProtocol::Http2,
        )
        .await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let parent: BoxForwardingIo = if parent_tls {
                Box::new(accept_test_tls(stream, HttpProtocol::Http2).await)
            } else {
                Box::new(stream)
            };
            serve_selected_protocol(parent, HttpProtocol::Http2).await
        });
        let response = executor
            .execute(fixture.exchange, fixture.target, resources)
            .await
            .unwrap();
        finish_empty_response(response).await;
        let captured = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(captured.version, Version::HTTP_2);
        assert_eq!(captured.uri, "http://origin.example:443/authenticated");
        assert_eq!(
            captured.headers.get("proxy-authorization").unwrap(),
            BASIC_VALUE
        );
        assert_eq!(
            captured.headers.get("authorization").unwrap(),
            "Bearer origin-secret"
        );
    }
}

#[tokio::test]
async fn basic_plain_http_rejection_does_not_replay_streamed_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let clock = TestClock::running();
    let drops = Arc::new(AtomicUsize::new(0));
    let body = RuntimeBody::new(
        Box::pin(PrefixThenPendingSource {
            phase: 0,
            dropped: Arc::clone(&drops),
        }),
        BodyBounds::new(1024, 1024, 1024, 0, 0, 5_000).unwrap(),
        clock.clone(),
        crate::test_body_budget(4096).unwrap(),
        10_000,
    )
    .unwrap();
    let (executor, fixture, resources) = auth_fixture(
        listener.local_addr().unwrap(),
        false,
        false,
        Some(basic_auth(ParentProxyConnectMode::Challenge)),
        Some(body),
        clock,
    )
    .await;
    let server = tokio::spawn(async move {
        let mut parent = accept_parent(&listener, false).await;
        let head = String::from_utf8(read_http_request_head(&mut parent).await).unwrap();
        assert!(head.contains(BASIC_VALUE));
        parent.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"parent\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
        drop(parent);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "streamed request was replayed"
        );
    });
    let result = executor
        .execute(fixture.exchange, fixture.target, resources)
        .await;
    assert_eq!(
        expect_error(&result),
        ForwardingError::ParentAuthentication(ParentAuthenticationFailure::CredentialsRejected)
    );
    server.await.unwrap();
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_plain_parent_upgrade_authentication_rejection().await;
}

#[allow(clippy::too_many_lines)]
async fn assert_plain_parent_upgrade_authentication_rejection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let clock = TestClock::running();
    let (executor, fixture, initial_resources) = auth_fixture(
        listener.local_addr().unwrap(),
        false,
        false,
        Some(basic_auth(ParentProxyConnectMode::Challenge)),
        None,
        clock.clone(),
    )
    .await;
    drop(initial_resources);
    let base = fixture.exchange.plan();
    let protocol = UpgradeProtocol::new("test-echo").unwrap();
    let facts = InterceptedRequestFacts::new(
        IngressMode::ExplicitHttp,
        HttpVersion::Http11,
        HttpMethod::new("GET").unwrap(),
        base.origin().clone(),
        Vec::new(),
        BodyMetadata::new(BodyFraming::None),
        Some(UpgradeIntent::Other(protocol.clone())),
    )
    .unwrap();
    let request = RuntimeRequest::new(
        facts.clone(),
        "127.0.0.1".parse().unwrap(),
        PolicyHeaderFacts::new(facts.headers().to_vec(), Vec::new()).unwrap(),
        BodyRepresentation::PreservedContentCoded,
        RuntimeBody::from_chunks(
            Vec::new(),
            BodyBounds::new(1024, 1024, 1024, 0, 0, 1_000).unwrap(),
            clock,
            crate::test_body_budget(4096).unwrap(),
            10_000,
        )
        .unwrap(),
        10_000,
        Arc::new(access_identity::IdentityContext::Disabled),
        None,
        crate::HttpIdentityProvenance::default(),
    )
    .unwrap();
    let lineage = request.begin_provider_invocation();
    let plan = ForwardingPlan::new(ForwardingPlanInput {
        snapshot_identity: base.snapshot_identity().clone(),
        request_binding: request.binding().unwrap(),
        origin: base.origin().clone(),
        origin_protocol: HttpProtocol::Http1,
        route: base.route().clone(),
        origin_security: TransportSecurity::Cleartext,
        managed_network_policy: None,
        timeouts: base.timeouts(),
        request_body: base.request_body(),
        response: base.response(),
        request_mutation_batches: Vec::new(),
        response_mutation_batches: Vec::new(),
        redaction: None,
        capture: None,
        upgrade: UpgradePolicy::Opaque(protocol),
        provenance: base.provenance().clone(),
        credential_mutations: Vec::new(),
    })
    .unwrap();
    let prepared = executor
        .network
        .preflight(
            plan.origin(),
            HttpProtocol::Http1,
            HttpProtocol::Http1,
            plan.route(),
        )
        .unwrap()
        .bind_for_request(
            &request,
            HttpProtocol::Http1,
            plan.route(),
            &executor.network,
        )
        .unwrap();
    let target = executor
        .network
        .resolve(prepared, &fixture.cancellation)
        .await
        .unwrap();
    let standalone = StandaloneTrusted::validate(plan, &request, &fixture.snapshot).unwrap();
    let exchange = prepare_standalone_exchange(lineage, standalone, request).unwrap();
    let outcomes = Arc::new(Mutex::new(Vec::new()));
    let abandons = Arc::new(AtomicUsize::new(0));
    let drops = Arc::new(AtomicUsize::new(0));
    let resources = upgrade_resources(
        exchange.plan(),
        fixture.cancellation.clone(),
        Arc::clone(&drops),
        Arc::clone(&outcomes),
        Arc::clone(&abandons),
    )
    .await;
    let server = tokio::spawn(async move {
        let (mut parent, _) = listener.accept().await.unwrap();
        let head = String::from_utf8(read_http_request_head(&mut parent).await).unwrap();
        assert!(head.starts_with("GET http://origin.example:443/authenticated HTTP/1.1\r\n"));
        assert!(
            head.to_ascii_lowercase()
                .contains("connection: upgrade\r\n")
        );
        assert!(head.to_ascii_lowercase().contains("upgrade: test-echo\r\n"));
        assert!(head.contains(BASIC_VALUE));
        parent.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"parent\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
        drop(parent);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "upgrade request retried after authenticated rejection"
        );
    });
    let result = executor.execute(exchange, target, resources).await;
    let error = expect_error(&result);
    assert_eq!(
        error,
        ForwardingError::ParentAuthentication(ParentAuthenticationFailure::CredentialsRejected)
    );
    assert_eq!(
        http_terminal_cause(error),
        crate::HttpTerminalCause::ParentAuthentication(
            ParentAuthenticationFailure::CredentialsRejected
        )
    );
    assert_eq!(local_failure_response(error).status(), 502);
    assert_eq!(
        *outcomes.lock().unwrap(),
        [ForwardingTerminalOutcome::Failed]
    );
    assert_eq!(abandons.load(Ordering::SeqCst), 0);
    assert_eq!(drops.load(Ordering::SeqCst), 2);
    server.await.unwrap();
}

#[tokio::test]
async fn basic_origin_407_inside_tunnel_is_not_parent_authentication_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (executor, fixture, resources) = auth_fixture(
        listener.local_addr().unwrap(),
        false,
        true,
        Some(basic_auth(ParentProxyConnectMode::Preemptive)),
        None,
        TestClock::running(),
    )
    .await;
    let (release, released) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut parent = accept_parent(&listener, false).await;
        let _ = accept_parent_connect(&mut parent).await;
        let mut origin = accept_test_tls(parent, HttpProtocol::Http1).await;
        let _ = read_http_request_head(&mut origin).await;
        origin.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"origin\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
        origin.get_mut().1.send_close_notify();
        origin.flush().await.unwrap();
        let _ = released.await;
    });
    let response = executor
        .execute(fixture.exchange, fixture.target, resources)
        .await
        .unwrap();
    let head = finish_empty_response(response).await;
    assert_eq!(head.status(), 407);
    let _ = release.send(());
    server.await.unwrap();
}

#[tokio::test]
async fn basic_connect_retry_respects_cancellation_and_existing_deadline() {
    for expire_deadline in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clock = TestClock::running();
        let (executor, fixture, resources) = auth_fixture(
            listener.local_addr().unwrap(),
            false,
            true,
            Some(basic_auth(ParentProxyConnectMode::Challenge)),
            None,
            clock.clone(),
        )
        .await;
        let cancellation = fixture.cancellation.clone();
        let (retry_started, retry_observed) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut first = accept_parent(&listener, false).await;
            let _ = read_http_request_head(&mut first).await;
            first.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"parent\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            drop(first);
            let mut second = accept_parent(&listener, false).await;
            let _ = read_http_request_head(&mut second).await;
            let _ = retry_started.send(());
            let _ = released.await;
        });
        let execution = tokio::spawn(async move {
            executor
                .execute(fixture.exchange, fixture.target, resources)
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), retry_observed)
            .await
            .unwrap()
            .unwrap();
        if expire_deadline {
            clock.expire_sleeps();
        } else {
            cancellation.cancel();
        }
        let result = tokio::time::timeout(Duration::from_secs(2), execution)
            .await
            .unwrap()
            .unwrap();
        let error = expect_error(&result);
        if expire_deadline {
            assert!(matches!(error, ForwardingError::Timeout { .. }));
        } else {
            assert_eq!(error, ForwardingError::Cancelled);
        }
        let _ = release.send(());
        server.await.unwrap();
    }
}
