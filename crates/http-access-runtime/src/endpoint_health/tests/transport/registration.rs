use super::*;

#[test]
fn activation_distinguishes_absent_fixed_and_monitored_paths_and_fails_closed() {
    let registry = EndpointHealthRegistry::for_snapshot(
        Arc::new(FakeClock::new(0)),
        Arc::new(NoopEndpointHealthObserver),
        SnapshotIdentity::new(),
        [7; 16],
    );
    let nodes = pool("node");
    let app = application("alpha", nodes.clone());
    let fixed = fixed();
    let first = &app.paths()[0];
    assert_eq!(
        registry.expect_endpoint(&app, Http1),
        Err(HealthError::Binding)
    );
    for node in nodes.members() {
        registry
            .register_transport_member(nodes.id(), node.id(), false)
            .unwrap();
    }
    registry.expect_endpoint(&app, Http1).unwrap();
    registry.expect_endpoint(&fixed, Http1).unwrap();
    assert_eq!(
        registry.register_endpoint(first.clone(), Http1, None),
        Err(HealthError::InvalidPolicy)
    );
    assert_eq!(
        registry.register_endpoint(first.clone(), Http1, Some(policy(true))),
        Err(HealthError::InvalidPolicy)
    );
    assert_eq!(
        registry.register_endpoint(first.clone(), Http2, Some(health_policy(false))),
        Err(HealthError::Binding)
    );
    assert_eq!(
        registry.expect_endpoint(&application("beta", pool("changed")), Http1),
        Err(HealthError::Binding)
    );
    for path in app.paths().iter().skip(1) {
        registry
            .register_endpoint(path.clone(), Http1, Some(health_policy(false)))
            .unwrap();
    }
    registry
        .register_endpoint(fixed.paths()[0].clone(), Http1, None)
        .unwrap();
    assert_eq!(registry.seal(), Err(HealthError::Binding));
    assert!(registry.try_observe(10).is_none());
    assert_eq!(
        registry.reserve_endpoint(fixed.id(), Http1).unwrap_err(),
        Failure::Binding
    );
    assert!(
        registry
            .acquire_endpoint_probe(&app.paths()[1], Http1)
            .is_none()
    );
    registry
        .register_endpoint(first.clone(), Http1, Some(health_policy(false)))
        .unwrap();
    registry.seal().unwrap();
    assert_eq!(
        registry.register_endpoint(first.clone(), Http1, Some(health_policy(false))),
        Err(HealthError::Binding)
    );
    assert_eq!(
        registry
            .reserve_endpoint(fixed.id(), Http1)
            .unwrap()
            .endpoint(),
        fixed.fixed_endpoint().unwrap()
    );
    assert_eq!(
        registry.reserve_endpoint(fixed.id(), Http2).unwrap_err(),
        Failure::Binding
    );
    assert_eq!(
        registry.reserve_endpoint(app.id(), Http1).unwrap_err(),
        Failure::NoUsablePath
    );
    registry
        .acquire_endpoint_probe(first, Http1)
        .unwrap()
        .complete(ActiveProbeOutcome::Success)
        .unwrap();
    registry
        .lock()
        .records
        .remove(&HealthKey::for_endpoint(&app.paths()[2], Http1))
        .unwrap();
    assert!(registry.try_observe(10).is_none());
    assert_eq!(
        registry.reserve_endpoint(app.id(), Http1).unwrap_err(),
        Failure::Binding
    );
    assert!(registry.acquire_endpoint_probe(first, Http1).is_none());
}

#[test]
fn exact_path_generation_and_registry_brand_are_independent_of_passive_bookkeeping() {
    for passive in [false, true] {
        let f = Fixture::new(passive);
        let verifier = f.health.verifier();
        let duplicate = Fixture::configured(
            passive,
            verifier.snapshot_identity().clone(),
            Arc::new(NoopEndpointHealthObserver),
        );
        let fresh = Fixture::new(passive);
        f.warm(Http1);
        let permit = f.direct(0, Http1).unwrap();
        let path = permit.endpoint();
        let index = path_index(&f.apps[0], path);
        let probe = f.health.acquire_endpoint_probe(path, Http1).unwrap();
        assert!(verifier.matches(&permit, path, Http1));
        assert!(verifier.matches_probe(&probe, path, Http1));
        assert!(probe.claim_execution());
        assert!(!probe.claim_execution());
        assert_ne!(
            permit.request_identity(),
            f.direct(0, Http1).unwrap().request_identity()
        );
        for other in [duplicate.health.verifier(), fresh.health.verifier()] {
            assert!(!other.matches(&permit, path, Http1));
            assert!(!other.matches_probe(&probe, path, Http1));
        }
        let changed_address = application("alpha", pool("changed"));
        let changed_authority = Definition::pooled(
            path.id().clone(),
            f.nodes.clone(),
            Transport::Https,
            Authority::new(CanonicalHost::new("another.example").unwrap()).unwrap(),
        );
        let changed_transport = Definition::pooled(
            path.id().clone(),
            f.nodes.clone(),
            Transport::Http,
            path.upstream_authority().unwrap().clone(),
        );
        for (target, protocol) in [
            (path, Http2),
            (&f.apps[0].paths()[(index + 1) % 3], Http1),
            (&f.apps[1].paths()[index], Http1),
            (&changed_address.paths()[index], Http1),
            (&changed_authority.paths()[index], Http1),
            (&changed_transport.paths()[index], Http1),
        ] {
            assert!(!permit.matches_endpoint(target, protocol));
            assert!(!verifier.matches(&permit, target, protocol));
            assert!(!verifier.matches_probe(&probe, target, protocol));
        }
        assert!(
            f.health
                .acquire_endpoint_probe(&changed_authority.paths()[index], Http1)
                .is_none()
        );
        f.exclude(index, true);
        assert!(verifier.matches(&permit, path, Http1));
        assert!(verifier.matches_probe(&probe, path, Http1));
    }
}

#[test]
fn unready_snapshots_never_advance_expired_cooldowns_or_deliver_transitions() {
    let observer = Arc::new(RecordingObserver::default());
    let f = Fixture::configured(false, SnapshotIdentity::new(), observer.clone());
    f.probe(0, 0, Http1, ActiveProbeOutcome::Failure);
    f.clock.advance(1_000);
    let key = HealthKey::for_endpoint(&f.apps[0].paths()[0], Http1);
    let before = observer.events();
    let phase = f.health.lock().records[&key].active.phase;
    assert!(matches!(phase, CausePhase::Ejected { .. }));
    f.health.lock().graph.sealed = false;
    assert_eq!(f.health.snapshot(), Vec::<EndpointHealthSnapshot>::new());
    assert_eq!(f.health.lock().records[&key].active.phase, phase);
    {
        let mut state = f.health.lock();
        state.graph.sealed = true;
        state
            .records
            .remove(&HealthKey::for_endpoint(&f.apps[1].paths()[0], Http1))
            .unwrap();
    }
    assert_eq!(f.health.snapshot(), Vec::<EndpointHealthSnapshot>::new());
    assert_eq!(f.health.lock().records[&key].active.phase, phase);
    assert_eq!(observer.events(), before);
}
