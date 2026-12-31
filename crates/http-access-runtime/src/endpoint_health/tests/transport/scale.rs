//! Verify bounded expansion and rotation at both the example and maximum sizes.
//! Elapsed times are diagnostic only. No correctness assertion depends on timing.

use std::time::Instant;

use super::*;

fn graph(applications: usize, width: usize) -> (EndpointHealthRegistry, Vec<Definition>) {
    let registry = EndpointHealthRegistry::for_snapshot(
        Arc::new(FakeClock::new(0)),
        Arc::new(NoopEndpointHealthObserver),
        SnapshotIdentity::new(),
        [9; 16],
    );
    let nodes = TransportPool::new(
        TransportPoolId::new("shared").unwrap(),
        (0..width)
            .map(|n| {
                TransportMember::new(
                    TransportMemberId::new(format!("node-{n}")).unwrap(),
                    address(&format!("gateway-{n}.example")),
                    false,
                )
            })
            .collect(),
    )
    .unwrap();
    for node in nodes.members() {
        registry
            .register_transport_member(nodes.id(), node.id(), false)
            .unwrap();
    }
    let apps: Vec<_> = (0..applications)
        .map(|n| application(&format!("service-{n}"), nodes.clone()))
        .collect();
    for app in &apps {
        for protocol in [Http1, Http2] {
            registry.expect_endpoint(app, protocol).unwrap();
            for path in app.paths() {
                registry
                    .register_endpoint(path.clone(), protocol, Some(health_policy(true)))
                    .unwrap();
            }
        }
    }
    if applications * width == MAX_DIRECT_CONNECT_ENDPOINTS {
        assert_eq!(
            registry.expect_endpoint(&fixed(), Http1),
            Err(HealthError::RecordLimit)
        );
    }
    registry.seal().unwrap();
    (registry, apps)
}

fn contention(registry: &EndpointHealthRegistry, app: &Definition) {
    const THREADS: usize = 8;
    const REQUESTS: usize = 384;
    let start = Barrier::new(THREADS);
    let counts: Vec<_> = app.paths().iter().map(|_| AtomicU64::new(0)).collect();
    let busy = AtomicU64::new(0);
    let elapsed = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                start.wait();
                for _ in 0..REQUESTS {
                    if registry.state.try_lock().is_err() {
                        busy.fetch_add(1, Ordering::Relaxed);
                    }
                    let permit = registry.reserve_endpoint(app.id(), Http1).unwrap();
                    let index = path_index(app, permit.endpoint());
                    counts[index].fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    let elapsed = elapsed.elapsed();
    let total = THREADS * REQUESTS;
    let busy = busy.into_inner();
    eprintln!(
        "concurrent direct requests={total} workers={THREADS} elapsed={elapsed:?} contended_before_reservation={busy}"
    );
    for count in counts {
        assert_eq!(
            count.into_inner(),
            u64::try_from(total / app.paths().len()).unwrap()
        );
    }
}

fn exercise(applications: usize, width: usize) {
    let (registry, apps) = graph(applications, width);
    let rows = applications * width * 2;
    assert!(registry.try_observe(rows - 1).is_none());
    let sample = Instant::now();
    let observed = registry.try_observe(rows).unwrap();
    assert_eq!(observed.len(), rows);
    eprintln!(
        "applications={applications} members={width} records={rows} observation={:?}",
        sample.elapsed()
    );
    let coordinator = EndpointActivityCoordinator::new(Arc::new(FakeClock::new(0)));
    let members: Vec<_> = apps.iter().take(64).map(member).collect();
    let hasher = hash();
    let ordinary = OrdinaryRequestSource::new([1; 16]);
    let outer = EndpointPoolId::new("shared-services").unwrap();
    let select = || {
        coordinator.select_weighted(
            &hasher,
            &ordinary,
            &registry,
            Http1,
            &outer,
            &members,
            None,
            NextEligible,
        )
    };
    let cold = Instant::now();
    for _ in 0..16 {
        assert_eq!(select().unwrap_err(), Failure::Unavailable);
    }
    eprintln!(
        "weighted cold search members=64 mean={:?}",
        cold.elapsed() / 16
    );
    for app in &apps {
        for path in app.paths() {
            registry
                .acquire_endpoint_probe(path, Http1)
                .unwrap()
                .complete(ActiveProbeOutcome::Success)
                .unwrap();
        }
    }
    let warm = Instant::now();
    for _ in 0..16 {
        drop(select().unwrap());
    }
    eprintln!(
        "weighted warm search members=64 mean={:?}",
        warm.elapsed() / 16
    );
    contention(&registry, &apps[0]);
    assert!(
        coordinator
            .try_observe(64, 1, 1)
            .unwrap()
            .active_requests
            .is_empty()
    );
    assert!(
        registry
            .try_observe(rows)
            .unwrap()
            .iter()
            .all(|row| row.admission
                == if row.protocol == Http1 {
                    EndpointHealthAdmission::Ordinary
                } else {
                    EndpointHealthAdmission::Blocked(EndpointHealthBlockedReason::Warming)
                })
    );
}

#[test]
fn concurrent_three_path_service_matrix() {
    exercise(100, 3);
}

#[test]
fn maximum_expansion_and_full_candidate_scan() {
    exercise(128, 32);
}
