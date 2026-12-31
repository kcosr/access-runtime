use super::*;

#[test]
fn reload_carries_history_and_pins_without_leasing_or_releasing_successor_work() {
    let old = Fixture::new(true);
    let fresh = Fixture::new(true);
    let outer = EndpointPoolId::new("reload").unwrap();
    let key = digest(&outer, "pinned");
    let path = &old.apps[0].paths()[2];
    old.probe(0, 2, Http1, ActiveProbeOutcome::Success);
    old.direct(0, Http1)
        .unwrap()
        .complete(CONNECT_FAILURE)
        .unwrap();
    old.clock.advance(1_000);
    fresh.clock.advance(1_000);
    let old_trial = old
        .load(Http1, &outer, &old.members(), Some(&key), NextEligible)
        .unwrap();
    let old_probe = old.health.acquire_endpoint_probe(path, Http1).unwrap();
    old.exclude(2, true);
    assert!(
        fresh
            .health
            .carry_endpoint_record_from(&old.health, path, Http1)
            .unwrap()
    );
    assert_eq!(fresh.summary(0, Http1).trial_paths, 1);
    assert_eq!(
        fresh
            .activity
            .carry_soft_cache_from(
                &old.activity,
                &outer,
                cache(NextEligible),
                fresh.clock.monotonic_millis()
            )
            .unwrap(),
        1
    );
    assert_eq!(fresh.activity.active_requests(path.id()), 0);
    let successor = fresh
        .load(Http1, &outer, &fresh.members(), Some(&key), NextEligible)
        .unwrap();
    assert_eq!(successor.mode(), Mode::CacheHit);
    let current_probe = fresh.health.acquire_endpoint_probe(path, Http1).unwrap();
    let (stream, old_permit) = old_trial.into_permits();
    assert!(!fresh.health.verifier().matches(&old_permit, path, Http1));
    assert!(
        !fresh
            .health
            .verifier()
            .matches_probe(&old_probe, path, Http1)
    );
    std::thread::scope(|scope| {
        scope.spawn(|| old_permit.complete(CONNECT_FAILURE).unwrap());
        scope.spawn(|| old_probe.complete(ActiveProbeOutcome::Failure).unwrap());
        scope.spawn(|| drop(stream));
    });
    assert_eq!(old.activity.active_requests(path.id()), 0);
    assert_eq!(fresh.activity.active_requests(path.id()), 1);
    assert_eq!(fresh.direct(0, Http1).unwrap_err(), Failure::TrialOccupied);
    assert!(fresh.health.acquire_endpoint_probe(path, Http1).is_none());
    current_probe.complete(ActiveProbeOutcome::Success).unwrap();
    let (live_stream, trial) = successor.into_permits();
    trial.complete(valid_response(200)).unwrap();
    assert_eq!(fresh.summary(0, Http1).ordinary_paths, 1);
    assert_eq!(fresh.activity.active_requests(path.id()), 1);
    drop(live_stream);
    assert_eq!(fresh.activity.active_requests(path.id()), 0);
}

#[test]
fn carry_uses_the_new_member_index_and_requires_exact_physical_destination() {
    let old = Fixture::new(false);
    old.warm(Http1);
    old.probe(0, 0, Http1, ActiveProbeOutcome::Failure);
    let deadline = old.clock.monotonic_millis() + 1_000;
    for replaced in [false, true] {
        let nodes = pool(if replaced { "replacement" } else { "node" });
        let fresh = EndpointHealthRegistry::for_snapshot(
            old.clock.clone(),
            Arc::new(NoopEndpointHealthObserver),
            SnapshotIdentity::new(),
            [1; 16],
        );
        let app = application("alpha", nodes.clone());
        for node in nodes.members().iter().rev() {
            fresh
                .register_transport_member(
                    nodes.id(),
                    node.id(),
                    node.id() == nodes.members()[2].id(),
                )
                .unwrap();
        }
        fresh.expect_endpoint(&app, Http1).unwrap();
        for path in app.paths() {
            fresh
                .register_endpoint(path.clone(), Http1, Some(health_policy(false)))
                .unwrap();
        }
        fresh.seal().unwrap();
        for path in app.paths() {
            assert_eq!(
                fresh
                    .carry_endpoint_record_from(&old.health, path, Http1)
                    .unwrap(),
                !replaced
            );
        }
        assert_eq!(
            fresh.active_cooldown_until(&app.paths()[0], Http1).unwrap(),
            (!replaced).then_some(deadline)
        );
        let rows = fresh.try_observe(3).unwrap();
        assert_eq!(rows.iter().filter(|row| row.excluded).count(), 1);
        assert_eq!(
            rows.iter()
                .find(|row| row.excluded)
                .unwrap()
                .transport_member_id
                .as_ref(),
            app.paths()[2].transport_member_id()
        );
        if replaced {
            assert_eq!(
                fresh.reserve_endpoint(app.id(), Http1).unwrap_err(),
                Failure::NoUsablePath
            );
        } else {
            assert_eq!(
                fresh.reserve_endpoint(app.id(), Http1).unwrap().endpoint(),
                &app.paths()[1]
            );
        }
    }
}

#[test]
fn self_carry_cannot_reset_a_registry_or_free_a_live_trial() {
    let f = Fixture::new(true);
    let path = &f.apps[0].paths()[0];
    assert_eq!(
        f.health.carry_endpoint_record_from(&f.health, path, Http1),
        Err(HealthError::IncompatibleCarry)
    );
    let fixed = PassiveFixture::new(policy(false));
    fixed.eject();
    fixed.clock.advance(1_000);
    let trial = fixed.acquire().unwrap();
    assert_eq!(
        fixed.registry.carry_endpoint_record_from(
            &fixed.registry,
            &fixed_path(&fixed.endpoint),
            HttpProtocol::Http1
        ),
        Err(HealthError::IncompatibleCarry)
    );
    assert!(fixed.acquire().is_none());
    drop(trial);
    assert!(fixed.acquire().is_some());
}

#[test]
fn any_prior_admission_closes_snapshot_carry_across_endpoints_and_protocols() {
    let old = Fixture::new(true);
    old.probe(0, 0, Http1, ActiveProbeOutcome::Success);
    let path = &old.apps[0].paths()[0];
    for unmonitored in [false, true] {
        let fresh = Fixture::new(true);
        let prior = if unmonitored {
            fresh.health.reserve_endpoint(fixed().id(), Http2).unwrap()
        } else {
            fresh.probe(1, 2, Http2, ActiveProbeOutcome::Success);
            fresh.direct(1, Http2).unwrap()
        };
        drop(prior);
        assert_eq!(
            fresh
                .health
                .carry_endpoint_record_from(&old.health, path, Http1),
            Err(HealthError::IncompatibleCarry)
        );
        assert_eq!(fresh.direct(0, Http1).unwrap_err(), Failure::NoUsablePath);
    }
}
