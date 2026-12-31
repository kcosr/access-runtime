use super::*;

#[test]
fn direct_weighted_and_pinned_requests_compete_for_one_cancellable_trial() {
    let f = Fixture::new(true);
    let outer = EndpointPoolId::new("single").unwrap();
    let key = digest(&outer, "pinned");
    f.probe(0, 0, Http2, ActiveProbeOutcome::Success);
    drop(
        f.load(Http2, &outer, &f.members(), Some(&key), NextEligible)
            .unwrap(),
    );
    let late_success = f.direct(0, Http2).unwrap();
    let late_failure = f.direct(0, Http2).unwrap();
    f.direct(0, Http2)
        .unwrap()
        .complete(CONNECT_FAILURE)
        .unwrap();
    f.clock.advance(1_000);
    assert_eq!(f.summary(0, Http2).trial_paths, 1);
    let start = Barrier::new(12);
    let contenders = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..12)
            .map(|i| {
                let (start, f, outer, key) = (&start, &f, &outer, &key);
                scope.spawn(move || {
                    start.wait();
                    match i % 3 {
                        0 => f.direct(0, Http2),
                        1 => f
                            .weighted(Http2, outer, None, NextEligible)
                            .map(|s| s.into_permits().1),
                        _ => f
                            .load(Http2, outer, &f.members(), Some(key), NextEligible)
                            .map(|s| s.into_permits().1),
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(contenders.iter().filter(|item| item.is_ok()).count(), 1);
    for (index, result) in contenders.iter().enumerate() {
        if let Err(reason) = result {
            assert_eq!(
                *reason,
                if index % 3 == 0 {
                    Failure::TrialOccupied
                } else {
                    Failure::Unavailable
                }
            );
        }
    }
    assert_eq!(f.activity.active_requests(f.apps[0].id()), 0);
    f.clock.advance(4_000);
    f.probe(0, 0, Http2, ActiveProbeOutcome::Success);
    late_failure.complete(CONNECT_FAILURE).unwrap();
    late_success.complete(valid_response(200)).unwrap();
    assert_eq!(f.direct(0, Http2).unwrap_err(), Failure::TrialOccupied);
    assert_eq!(f.summary(0, Http2).trial_paths, 0);
    drop(contenders);
    assert_eq!(f.summary(0, Http2).trial_paths, 1);
    f.direct(0, Http2)
        .unwrap()
        .complete(valid_response(200))
        .unwrap();
    assert_eq!(f.summary(0, Http2).ordinary_paths, 1);
}

#[test]
fn ordinary_paths_do_not_starve_recovery_or_share_passive_evidence() {
    let f = Fixture::new(true);
    f.warm(Http1);
    f.warm(Http2);
    let failed = f.direct(0, Http1).unwrap();
    let path = failed.endpoint().clone();
    failed.complete(valid_response(503)).unwrap();
    assert_eq!(f.summary(0, Http1).ordinary_paths, 2);
    assert_eq!(f.summary(0, Http2).ordinary_paths, 3);
    assert_eq!(f.summary(1, Http1).ordinary_paths, 3);
    f.clock.advance(1_000);
    let summary = f.summary(0, Http1);
    assert_eq!(summary.admission, EndpointHealthAdmission::Ordinary);
    assert_eq!(summary.trial_paths, 1);
    for _ in 0..2 {
        assert_ne!(f.direct(0, Http1).unwrap().endpoint(), &path);
    }
    let trial = f.direct(0, Http1).unwrap();
    assert_eq!(trial.endpoint(), &path);
    assert_eq!(f.summary(0, Http1).blocked_paths, 1);
    for _ in 0..5 {
        assert_ne!(f.direct(0, Http1).unwrap().endpoint(), &path);
    }
    trial.complete(valid_response(200)).unwrap();
    assert_eq!(f.summary(0, Http1).ordinary_paths, 3);
}

#[derive(Default)]
struct Reentrant {
    health: OnceLock<Weak<EndpointHealthRegistry>>,
    activity: OnceLock<Weak<EndpointActivityCoordinator>>,
    transitions: AtomicU64,
    trials_during_delivery: AtomicU64,
}

impl EndpointHealthObserver for Reentrant {
    fn observe(&self, event: EndpointHealthEvent) {
        let registry = self.health.get().unwrap().upgrade().unwrap();
        let activity = self.activity.get().unwrap().upgrade().unwrap();
        let rows = registry
            .try_observe(12)
            .expect("registry guard released before delivery");
        activity
            .try_observe(8, 8, 8)
            .expect("coordinator guard released before delivery");
        if let EndpointHealthEvent::PhaseChanged {
            transport_pool_id,
            transport_member_id,
            current: EndpointHealthPhase::HalfOpen,
            ..
        } = event
        {
            assert!(transport_pool_id.is_some() && transport_member_id.is_some());
            self.transitions.fetch_add(1, Ordering::SeqCst);
            self.trials_during_delivery.store(
                u64::try_from(
                    rows.iter()
                        .filter(|row| row.admission == EndpointHealthAdmission::TrialOccupied)
                        .count(),
                )
                .unwrap(),
                Ordering::SeqCst,
            );
        }
    }
}

fn reentrant_fixture() -> (Fixture, Arc<Reentrant>) {
    let observer = Arc::new(Reentrant::default());
    let f = Fixture::configured(true, SnapshotIdentity::new(), observer.clone());
    observer.health.set(Arc::downgrade(&f.health)).unwrap();
    observer.activity.set(Arc::downgrade(&f.activity)).unwrap();
    f.probe(0, 0, Http1, ActiveProbeOutcome::Success);
    (f, observer)
}

#[test]
fn observer_can_reenter_on_cache_capacity_failure_and_provisional_trial_is_released() {
    let (f, observer) = reentrant_fixture();
    let outer = EndpointPoolId::new("capacity").unwrap();
    let live = digest(&outer, "live");
    let new = digest(&outer, "new");
    let pin = f
        .load(Http1, &outer, &f.members(), Some(&live), NextEligible)
        .unwrap();
    let (activity, permit) = pin.into_permits();
    permit.complete(CONNECT_FAILURE).unwrap();
    f.clock.advance(1_000);
    assert_eq!(
        f.load(Http1, &outer, &f.members(), Some(&new), NextEligible)
            .unwrap_err(),
        Failure::Capacity
    );
    assert_eq!(observer.transitions.load(Ordering::SeqCst), 1);
    assert_eq!(observer.trials_during_delivery.load(Ordering::SeqCst), 0);
    assert_eq!(f.summary(0, Http1).trial_paths, 1);
    assert_eq!(f.activity.active_requests(f.apps[0].id()), 1);
    assert_eq!(f.activity.cache_entries(&outer), 1);
    let hit = f
        .load(Http1, &outer, &f.members(), Some(&live), NextEligible)
        .unwrap();
    assert_eq!(hit.mode(), Mode::CacheHit);
    drop((hit, activity));
    assert_eq!(f.activity.active_requests(f.apps[0].id()), 0);
    assert_eq!(f.summary(0, Http1).trial_paths, 1);
}

#[test]
fn observer_receives_skipped_transitions_on_success_strict_denial_and_internal_fault() {
    let outer = EndpointPoolId::new("events").unwrap();
    let key = digest(&outer, "pinned");
    for unavailable in [Reject, NextEligible] {
        let (f, observer) = reentrant_fixture();
        let hit = f
            .load(Http1, &outer, &f.members(), Some(&key), unavailable)
            .unwrap();
        f.probe(0, 0, Http1, ActiveProbeOutcome::Failure);
        f.probe(1, 1, Http1, ActiveProbeOutcome::Success);
        f.clock.advance(1_000);
        let changed = f.load(Http1, &outer, &f.members(), Some(&key), unavailable);
        if unavailable == Reject {
            assert_eq!(changed.unwrap_err(), Failure::NoUsablePath);
        } else {
            assert_eq!(changed.unwrap().mode(), Mode::Rebind);
        }
        drop(hit);
        assert_eq!(observer.transitions.load(Ordering::SeqCst), 1);
    }
    let (f, observer) = reentrant_fixture();
    let missing = DirectEndpointId::new("missing").unwrap();
    let mut members = f.members();
    members[0].weight = 10;
    members[1].endpoint_id = &missing;
    f.probe(0, 0, Http1, ActiveProbeOutcome::Failure);
    f.clock.advance(1_000);
    assert_eq!(
        f.load(Http1, &outer, &members, None, NextEligible)
            .unwrap_err(),
        Failure::Binding
    );
    assert_eq!(observer.transitions.load(Ordering::SeqCst), 1);
    assert_eq!(f.activity.cache_entries(&outer), 0);
}

#[test]
fn exclusion_serializes_with_a_contended_reservation_while_observation_stays_nonblocking() {
    let f = Fixture::new(false);
    f.probe(0, 1, Http1, ActiveProbeOutcome::Success);
    let member = f.nodes.members()[1].id();
    std::thread::scope(|scope| {
        let guard = f.health.lock();
        let (observed, contended) = std::sync::mpsc::channel();
        let registry = &f.health;
        let pool = f.nodes.id();
        let update = scope.spawn(move || {
            assert!(registry.state.try_lock().is_err());
            observed.send(()).unwrap();
            registry.set_transport_member_excluded(pool, member, true)
        });
        contended.recv().unwrap();
        assert!(f.health.try_observe(12).is_none());
        assert!(!update.is_finished());
        assert!(!guard.graph.excluded[1]);
        drop(guard);
        update.join().unwrap().unwrap();
    });
    assert_eq!(f.direct(0, Http1).unwrap_err(), Failure::NoUsablePath);
    f.exclude(1, false);
    assert!(f.direct(0, Http1).is_ok());
}

#[test]
fn acknowledged_exclusions_apply_to_subsequent_reservations_only() {
    let f = Fixture::new(false);
    f.probe(0, 1, Http1, ActiveProbeOutcome::Success);
    f.probe(1, 1, Http2, ActiveProbeOutcome::Success);
    std::thread::scope(|scope| {
        let (chosen, reserved) = std::sync::mpsc::channel();
        let (resume, wait) = std::sync::mpsc::channel();
        let fixture = &f;
        let admitted = scope.spawn(move || {
            fixture.health.with_reservations(|batch| {
                assert!(batch.reserve(fixture.apps[0].id(), Http1)?);
                chosen.send(()).unwrap();
                wait.recv().unwrap();
                batch.take()
            })
        });
        reserved.recv().unwrap();
        f.exclude(1, true);
        resume.send(()).unwrap();
        let held = admitted.join().unwrap().unwrap();
        assert!(
            f.health
                .verifier()
                .matches(&held, &f.apps[0].paths()[1], Http1)
        );
        assert_eq!(f.direct(0, Http1).unwrap_err(), Failure::NoUsablePath);
        assert_eq!(f.direct(1, Http2).unwrap_err(), Failure::NoUsablePath);
        f.probe(0, 1, Http1, ActiveProbeOutcome::Success);
        f.exclude(1, false);
        assert!(f.direct(0, Http1).is_ok());
    });
}

#[test]
fn exclusion_between_ranked_candidates_is_observed_by_the_next_reservation() {
    let f = Fixture::new(false);
    f.probe(1, 0, Http1, ActiveProbeOutcome::Success);
    std::thread::scope(|scope| {
        let (skipped, ranked) = std::sync::mpsc::channel();
        let (resume, wait) = std::sync::mpsc::channel();
        let fixture = &f;
        let search = scope.spawn(move || {
            fixture.health.with_reservations(|batch| {
                assert!(!batch.reserve(fixture.apps[0].id(), Http1)?);
                skipped.send(()).unwrap();
                wait.recv().unwrap();
                batch.reserve(fixture.apps[1].id(), Http1)
            })
        });
        ranked.recv().unwrap();
        f.exclude(0, true);
        resume.send(()).unwrap();
        assert!(!search.join().unwrap().unwrap());
    });
    assert_eq!(f.summary(1, Http1).blocked_paths, 3);
}
