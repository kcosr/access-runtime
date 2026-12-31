use std::num::NonZeroU16;

use http_access_types::{
    CredentialTransportRequirement, DirectEndpointDefinition, EndpointDistributionPolicy,
    EndpointDistributionPolicyId, EndpointDistributionUnavailable, EndpointMemberWeight,
    EndpointPool, EndpointPoolId, EndpointPoolMember, NamedDirectConnectEndpoint,
    SelectedDirectEndpoint, TransportMember, TransportMemberId, TransportPool, TransportPoolId,
};

use super::*;
use crate::endpoint_health::{
    ActiveProbeOutcome, EndpointHealthPolicy, EndpointHealthRegistry, InitialEligibility,
    NoopEndpointHealthObserver, PassiveEndpointHealthPolicy,
};

const HTTP1: HttpProtocol = HttpProtocol::Http1;
const HTTP2: HttpProtocol = HttpProtocol::Http2;
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

fn definition(socket: SocketAddr, name: &str) -> DirectEndpointDefinition {
    let address = DirectConnectEndpoint::new(
        CanonicalHost::new(socket.ip().to_string()).unwrap(),
        NonZeroU16::new(socket.port()).unwrap(),
    )
    .unwrap();
    let member = TransportMember::new(TransportMemberId::new("edge").unwrap(), address, false);
    DirectEndpointDefinition::pooled(
        DirectEndpointId::new(name).unwrap(),
        TransportPool::new(TransportPoolId::new("cluster").unwrap(), vec![member]).unwrap(),
        DirectEndpointTransport::Http,
        DirectEndpointUpstreamAuthority::new(CanonicalHost::new(format!("{name}.test")).unwrap())
            .unwrap(),
    )
}

fn selected(path: &NamedDirectConnectEndpoint) -> Route {
    Route::selected_pool_member(SelectedDirectEndpoint::new(
        EndpointPoolId::new("models").unwrap(),
        EndpointDistributionPolicyId::new("sessions").unwrap(),
        path.clone(),
    ))
}

fn registry(
    snapshot: &SnapshotIdentity,
    endpoints: &[DirectEndpointDefinition],
    passive: bool,
) -> EndpointHealthRegistry {
    let registry = EndpointHealthRegistry::for_snapshot(
        TestClock::running(),
        Arc::new(NoopEndpointHealthObserver),
        snapshot.clone(),
        [0; 16],
    );
    let pool = endpoints[0].transport_pool().unwrap();
    for member in pool.members() {
        registry
            .register_transport_member(pool.id(), member.id(), false)
            .unwrap();
    }
    let policy = EndpointHealthPolicy {
        active_monitoring: true,
        initial_eligibility: InitialEligibility::RequireHealthyProbe,
        passive: passive.then(|| PassiveEndpointHealthPolicy::new(1, 1, vec![503]).unwrap()),
        active_failure_threshold: 1,
        active_success_threshold: 1,
        half_open_success_threshold: 1,
        base_ejection_millis: 1_000,
        max_ejection_millis: 1_000,
    };
    for definition in endpoints {
        for protocol in [HTTP1, HTTP2] {
            registry.expect_endpoint(definition, protocol).unwrap();
            for path in definition.paths() {
                registry
                    .register_endpoint(path.clone(), protocol, Some(policy.clone()))
                    .unwrap();
            }
        }
    }
    registry.seal().unwrap();
    for definition in endpoints {
        for protocol in [HTTP1, HTTP2] {
            for path in definition.paths() {
                registry
                    .acquire_endpoint_probe(path, protocol)
                    .unwrap()
                    .complete(ActiveProbeOutcome::Success)
                    .unwrap();
            }
        }
    }
    registry
}

fn request(upgrade: Option<UpgradeProtocol>) -> RuntimeRequest {
    let facts = InterceptedRequestFacts::new(
        IngressMode::ExplicitHttp,
        HttpVersion::Http11,
        HttpMethod::new("GET").unwrap(),
        origin("192.0.2.10:80".parse().unwrap()),
        Vec::new(),
        BodyMetadata::new(BodyFraming::None),
        upgrade.map(UpgradeIntent::Other),
    )
    .unwrap();
    RuntimeRequest::new(
        facts,
        "127.0.0.1".parse().unwrap(),
        PolicyHeaderFacts::new(Vec::new(), Vec::new()).unwrap(),
        BodyRepresentation::PreservedContentCoded,
        small_runtime_body(Vec::new(), TestClock::running()),
        10_000,
        Arc::new(access_identity::IdentityContext::Disabled),
        None,
        crate::HttpIdentityProvenance::default(),
    )
    .unwrap()
}

struct Fixture {
    endpoints: [DirectEndpointDefinition; 2],
    health: EndpointHealthRegistry,
    executor: Arc<ForwardingExecutor>,
    exchange: crate::StandaloneExchange,
    snapshot: SnapshotLease,
    cancellation: ForwardingCancellation,
    reference: CredentialRef,
}

impl Fixture {
    fn new(socket: SocketAddr, passive: bool) -> Self {
        Self::with_upgrade(socket, passive, None)
    }

    fn with_upgrade(socket: SocketAddr, passive: bool, upgrade: Option<UpgradeProtocol>) -> Self {
        let endpoints = [definition(socket, "first"), definition(socket, "second")];
        let identity = SnapshotIdentity::new();
        let health = registry(&identity, &endpoints, passive);
        let reference =
            CredentialRef::new(identity.clone(), StableId::new("app-token").unwrap(), 1).unwrap();
        let network = network();
        let (exchange, _, snapshot) = prepare_exchange_for_request(
            request(upgrade.clone()),
            identity.clone(),
            Some(&reference),
            HTTP1,
            selected(&endpoints[0].paths()[0]),
            TransportSecurity::Cleartext,
            upgrade.map_or(UpgradePolicy::Deny, UpgradePolicy::Opaque),
            StageTimeouts::new(1_000, 1_000, 1_000, 1_000).unwrap(),
            Vec::new(),
            TrailerPolicy::Deny,
            BodyLimits::new(1024, 1024, 1, 1, 1024, 4, 256).unwrap(),
            None,
            &network,
        );
        let pool = EndpointPool::new(
            EndpointPoolId::new("models").unwrap(),
            EndpointDistributionPolicy::weighted_rendezvous_v1(
                EndpointDistributionPolicyId::new("sessions").unwrap(),
                EndpointDistributionUnavailable::NextEligible,
            ),
            endpoints
                .iter()
                .map(|definition| {
                    EndpointPoolMember::new(
                        definition.clone(),
                        EndpointMemberWeight::new(1).unwrap(),
                        false,
                    )
                })
                .collect(),
        )
        .unwrap();
        let routes = AllowedForwardingRoutes::new(
            identity,
            Route::direct_origin(),
            AllowedForwardingRouteSet::new(Vec::new(), vec![pool]),
        )
        .unwrap();
        let cancellation = ForwardingCancellation::new();
        let executor = Arc::new(
            ForwardingExecutor::activate(
                network,
                HttpProtocolSet::new(vec![HTTP1, HTTP2]).unwrap(),
                TlsTrust::Insecure,
                routes,
                None,
                Some(health.verifier()),
                &snapshot,
                &cancellation,
            )
            .unwrap(),
        );
        Self {
            endpoints,
            health,
            executor,
            exchange,
            snapshot,
            cancellation,
            reference,
        }
    }

    fn target(&self, route: &Route, protocol: HttpProtocol) -> crate::PreparedForwardingTarget {
        let network = &self.executor.network;
        network
            .preflight(self.exchange.facts().url(), HTTP1, protocol, route)
            .unwrap()
            .bind_for_request(&self.exchange.request, protocol, route, network)
            .unwrap()
    }

    fn reservation(&self) -> RequestHealthPermit {
        self.health
            .reserve_endpoint(self.endpoints[0].id(), HTTP1)
            .unwrap()
    }

    async fn resolve(
        &self,
        permit: &mut Option<RequestHealthPermit>,
    ) -> Result<ResolvedForwardingTarget, ForwardingNetworkError> {
        self.executor
            .resolve_with_health_permit(
                self.target(self.exchange.plan().route(), HTTP1),
                &self.cancellation,
                permit,
            )
            .await
    }

    fn resources(&self, calls: Arc<AtomicUsize>) -> ForwardingResources {
        let credentials = static_credentials(
            self.exchange.plan_arc(),
            self.reference.clone(),
            b"selected-app".to_vec(),
            calls,
        );
        resources(
            self.exchange.plan(),
            self.cancellation.clone(),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_credentials(credentials)
    }

    fn hold(&self) {
        let pool = self.endpoints[0].transport_pool().unwrap();
        self.health
            .set_transport_member_excluded(pool.id(), pool.members()[0].id(), true)
            .unwrap();
    }
}

#[tokio::test]
async fn path_resolution_requires_exact_graph_registry_snapshot_and_protocol() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = Fixture::new(listener.local_addr().unwrap(), false);
    let foreign = registry(&SnapshotIdentity::new(), &fixture.endpoints, false);
    let duplicate = registry(fixture.snapshot.identity(), &fixture.endpoints, false);
    for verifier in [None, Some(foreign.verifier())] {
        let activation = ForwardingExecutor::activate(
            Arc::clone(&fixture.executor.network),
            HttpProtocolSet::new(vec![HTTP1]).unwrap(),
            TlsTrust::Insecure,
            fixture.executor.allowed_routes.clone(),
            None,
            verifier,
            &fixture.snapshot,
            &fixture.cancellation,
        );
        assert!(matches!(
            activation,
            Err(ForwardingActivationError::HealthBinding)
        ));
    }
    let origin = fixture.target(fixture.exchange.plan().route(), HTTP1);
    assert!(matches!(
        fixture
            .executor
            .network
            .resolve(origin, &fixture.cancellation)
            .await,
        Err(ForwardingNetworkError::BindingMismatch)
    ));
    let first = fixture.endpoints[0].id();
    for mut permit in [
        None,
        Some(foreign.reserve_endpoint(first, HTTP1).unwrap()),
        Some(duplicate.reserve_endpoint(first, HTTP1).unwrap()),
        Some(fixture.health.reserve_endpoint(first, HTTP2).unwrap()),
        Some(
            fixture
                .health
                .reserve_endpoint(fixture.endpoints[1].id(), HTTP1)
                .unwrap(),
        ),
    ] {
        assert!(matches!(
            fixture.resolve(&mut permit).await,
            Err(ForwardingNetworkError::BindingMismatch)
        ));
    }
    let unauthorized = Route::direct_endpoint(fixture.endpoints[0].paths()[0].clone());
    let rejected = fixture
        .executor
        .resolve_with_health_permit(
            fixture.target(&unauthorized, HTTP1),
            &fixture.cancellation,
            &mut Some(fixture.reservation()),
        )
        .await;
    assert!(matches!(
        rejected,
        Err(ForwardingNetworkError::BindingMismatch)
    ));
}

#[tokio::test]
async fn missing_or_replaced_reservations_never_release_credentials_or_dial() {
    verify_reservation_rejection(None).await;
}

#[tokio::test]
async fn upgraded_path_rejects_a_missing_or_swapped_permit_before_dial_and_credential_release() {
    verify_reservation_rejection(Some(UpgradeProtocol::new("test-echo").unwrap())).await;
}

async fn verify_reservation_rejection(upgrade: Option<UpgradeProtocol>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    for passive in [false, true] {
        for replace in [false, true] {
            let fixture =
                Fixture::with_upgrade(listener.local_addr().unwrap(), passive, upgrade.clone());
            let mut original = Some(fixture.reservation());
            let target = fixture.resolve(&mut original).await.unwrap();
            let plan = fixture.exchange.plan();
            assert!(
                fixture
                    .executor
                    .allows_execution(plan, &target, original.as_ref())
            );
            let mut resources = fixture.resources(Arc::clone(&calls));
            if let Some(protocol) = &upgrade {
                assert_eq!(plan.upgrade(), &UpgradePolicy::Opaque(protocol.clone()));
                resources = resources.with_upgrade_handshake(upgrade_handshake(plan).await);
            }
            let result = if replace {
                // The second permit names even the same endpoint, member and protocol.
                let replacement = fixture.reservation();
                fixture
                    .executor
                    .execute_with_health_permit(fixture.exchange, target, resources, replacement)
                    .await
            } else {
                fixture
                    .executor
                    .execute(fixture.exchange, target, resources)
                    .await
            };
            assert!(matches!(result, Err(ForwardingError::Binding)));
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn standalone_boundary_rejects_a_missing_permit_before_execution() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = Fixture::new(listener.local_addr().unwrap(), false);
    let mut permit = Some(fixture.reservation());
    let target = fixture.resolve(&mut permit).await.unwrap();
    let resources = fixture.resources(Arc::new(AtomicUsize::new(0)));
    let forwarding = crate::StandaloneForwarding::new(
        fixture.executor,
        fixture.exchange,
        target,
        resources,
        (),
        None,
        None,
    )
    .unwrap();
    assert!(matches!(
        forwarding.with_optional_health_permit(None),
        Err(RuntimeError::BindingMismatch)
    ));
}

#[tokio::test]
async fn later_hold_keeps_the_existing_permit_and_request_on_the_selected_application() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = Fixture::new(listener.local_addr().unwrap(), false);
    let mut permit = Some(fixture.reservation());
    fixture.hold();
    assert!(matches!(
        fixture
            .health
            .reserve_endpoint(fixture.endpoints[0].id(), HTTP1),
        Err(crate::endpoint_distribution::EndpointDistributionError::NoUsablePath)
    ));
    let target = fixture.resolve(&mut permit).await.unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let resources = fixture.resources(Arc::clone(&calls));
    let server = tokio::spawn(read_request_and_respond(listener, OK));
    let response = fixture
        .executor
        .execute_with_health_permit(fixture.exchange, target, resources, permit.unwrap())
        .await
        .unwrap();
    assert_eq!(response.head().status(), 200);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let request = String::from_utf8(server.await.unwrap())
        .unwrap()
        .to_ascii_lowercase();
    assert!(request.contains("host: first.test\r\n"));
    assert!(request.contains("authorization: bearer selected-app\r\n"));
}

#[tokio::test]
async fn pooled_probe_permits_and_credentials_bind_the_complete_application_input() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = Fixture::new(listener.local_addr().unwrap(), false);
    let path = &fixture.endpoints[0].paths()[0];
    let sibling = &fixture.endpoints[1].paths()[0];
    fixture.hold();
    let make = |endpoint: &NamedDirectConnectEndpoint, protocol, path: &str, status| {
        EndpointProbeInput::new(endpoint.clone(), protocol, path.into(), vec![status]).unwrap()
    };
    let input = make(path, HTTP1, "/health", 200);
    let mutation = CredentialMutation::bearer(
        fixture.reference.clone(),
        CredentialTransportRequirement::CleartextAllowed,
    );
    let credential =
        credential_core::PreparedStaticCredential::new(&mutation, b"app-probe").unwrap();
    let auth = fixture
        .executor
        .prepare_endpoint_probe_authentication(&input, vec![credential])
        .unwrap();
    let probe = fixture.health.acquire_endpoint_probe(path, HTTP1).unwrap();
    let duplicate = registry(fixture.snapshot.identity(), &fixture.endpoints, false);
    let other_registry = duplicate.acquire_endpoint_probe(path, HTTP1).unwrap();
    let other_application = fixture
        .health
        .acquire_endpoint_probe(sibling, HTTP1)
        .unwrap();
    let wrong_protocol = fixture.health.acquire_endpoint_probe(path, HTTP2).unwrap();
    let expected_failure = EndpointProbeOutcome::Failed(EndpointProbeFailureCategory::Binding);
    for permit in [
        None,
        Some(&other_registry),
        Some(&other_application),
        Some(&wrong_protocol),
    ] {
        assert_eq!(
            fixture
                .executor
                .probe_endpoint(
                    &input,
                    Some(&auth),
                    permit,
                    &fixture.cancellation,
                    TestClock::running(),
                    5_000,
                )
                .await,
            expected_failure
        );
    }
    for (replacement, permit) in [
        (make(path, HTTP1, "/other", 200), &probe),
        (make(path, HTTP1, "/health", 204), &probe),
        (make(sibling, HTTP1, "/health", 200), &other_application),
        (make(path, HTTP2, "/health", 200), &wrong_protocol),
    ] {
        assert_eq!(
            fixture
                .executor
                .probe_endpoint(
                    &replacement,
                    Some(&auth),
                    Some(permit),
                    &fixture.cancellation,
                    TestClock::running(),
                    5_000,
                )
                .await,
            expected_failure
        );
    }
    let server = tokio::spawn(read_request_and_respond(listener, OK));
    for outcome in [
        EndpointProbeOutcome::Healthy { status: 200 },
        expected_failure,
    ] {
        assert_eq!(
            fixture
                .executor
                .probe_endpoint(
                    &input,
                    Some(&auth),
                    Some(&probe),
                    &fixture.cancellation,
                    TestClock::running(),
                    5_000,
                )
                .await,
            outcome
        );
    }
    let request = String::from_utf8(server.await.unwrap())
        .unwrap()
        .to_ascii_lowercase();
    assert!(request.starts_with("get /health http/1.1\r\n"));
    assert!(request.contains("host: first.test\r\n"));
    assert!(request.contains("authorization: bearer app-probe\r\n"));
    probe.complete(ActiveProbeOutcome::Success).unwrap();
}
