use super::*;

#[test]
fn rotation_is_shared_across_rules_isolated_by_protocol_and_advances_past_the_winner() {
    let f = Fixture::new(false);
    f.warm(Http1);
    f.warm(Http2);
    let start = f.cursor(0, Http1);
    let other_protocol = f.cursor(0, Http2);
    let other_app = f.cursor(1, Http1);
    f.probe(0, start, Http1, ActiveProbeOutcome::Failure);
    assert_eq!(f.summary(0, Http1).ordinary_paths, 2);
    assert_eq!(f.summary(0, Http2).ordinary_paths, 3);
    assert_eq!(f.summary(1, Http1).ordinary_paths, 3);
    let only_a = &f.members()[..1];
    for turn in 0..18 {
        let outer = EndpointPoolId::new(if turn % 2 == 0 { "first" } else { "second" }).unwrap();
        let permit = match turn % 3 {
            0 => f.direct(0, Http1).unwrap(),
            1 => {
                f.load(Http1, &outer, only_a, None, NextEligible)
                    .unwrap()
                    .into_permits()
                    .1
            }
            _ => {
                f.activity
                    .select_weighted(
                        &hash(),
                        &f.ordinary,
                        &f.health,
                        Http1,
                        &outer,
                        only_a,
                        None,
                        NextEligible,
                    )
                    .unwrap()
                    .into_permits()
                    .1
            }
        };
        assert_eq!(
            path_index(&f.apps[0], permit.endpoint()),
            (start + 1 + turn % 2) % 3
        );
    }
    assert_eq!(f.cursor(1, Http1), other_app);
    assert_eq!(f.cursor(0, Http2), other_protocol);
    f.exclude(start, true);
    f.clock.advance(1_000);
    f.probe(0, start, Http1, ActiveProbeOutcome::Success);
    for app in 0..2 {
        for protocol in [Http1, Http2] {
            assert_eq!(f.summary(app, protocol).ordinary_paths, 2);
        }
    }
    let rows = f.health.try_observe(12).unwrap();
    assert_eq!(rows.iter().filter(|row| row.excluded).count(), 4);
    for row in rows.iter().filter(|row| row.excluded) {
        assert_eq!(
            row.admission,
            EndpointHealthAdmission::Blocked(EndpointHealthBlockedReason::Excluded)
        );
        assert_eq!(row.state, EndpointHealthState::Healthy);
    }
    f.exclude(start, false);
    assert_eq!(f.cursor(0, Http1), start);
    assert_eq!(
        f.direct(0, Http1).unwrap().endpoint(),
        &f.apps[0].paths()[start]
    );
}

#[test]
fn one_and_three_paths_have_equal_logical_load_and_weights_still_apply() {
    for protocol in [Http1, Http2] {
        let f = Fixture::new(false);
        f.warm(protocol);
        for node in [0, 1] {
            f.probe(0, node, protocol, ActiveProbeOutcome::Failure);
        }
        let outer = EndpointPoolId::new("load").unwrap();
        for weight in [1, 3] {
            let mut members = f.members();
            members[0].weight = weight;
            let live: Vec<_> = (0..(1 + weight) * 6)
                .map(|_| {
                    f.load(protocol, &outer, &members, None, NextEligible)
                        .unwrap()
                })
                .collect();
            assert_eq!(
                f.activity.active_requests(f.apps[0].id()),
                6 * u64::from(weight)
            );
            assert_eq!(f.activity.active_requests(f.apps[1].id()), 6);
            drop(live);
        }
        let fixed = fixed();
        let members = [member(&f.apps[0]), member(&fixed)];
        f.exclude(2, true);
        let winner = f
            .load(protocol, &outer, &members, None, NextEligible)
            .unwrap();
        assert_eq!(winner.endpoint(), fixed.fixed_endpoint().unwrap());
        assert_eq!(f.activity.active_requests(fixed.id()), 1);
    }
}

#[test]
fn pinned_grace_and_expiry_never_override_an_excluded_transport() {
    for unavailable in [Reject, NextEligible] {
        let f = Fixture::new(false);
        f.warm(Http1);
        let outer = EndpointPoolId::new("grace").unwrap();
        let key = digest(&outer, "pin");
        let mut members = f.members();
        let initial = f
            .load(Http1, &outer, &members, Some(&key), unavailable)
            .unwrap();
        let pinned = usize::from(initial.endpoint_id() == f.apps[1].id());
        members[pinned].draining_since = Some(f.clock.monotonic_millis());
        let first = path_index(&f.apps[pinned], initial.endpoint());
        f.exclude(first, true);
        let hit = f
            .load(Http1, &outer, &members, Some(&key), unavailable)
            .unwrap();
        assert_eq!(hit.mode(), Mode::CacheHit);
        assert_ne!(hit.endpoint(), initial.endpoint());
        drop(hit);
        drop(initial);
        f.clock.advance(500);
        let late = f.load(Http1, &outer, &members, Some(&key), unavailable);
        if unavailable == Reject {
            assert_eq!(late.unwrap_err(), Failure::Unavailable);
        } else {
            let rebound = late.unwrap();
            assert_eq!(rebound.mode(), Mode::Rebind);
            assert_ne!(rebound.endpoint_id(), f.apps[pinned].id());
        }
        f.clock.advance(1_000);
        let new = f
            .load(Http1, &outer, &members, Some(&key), unavailable)
            .unwrap();
        assert_eq!(new.mode(), Mode::CacheMiss);
        assert_ne!(new.endpoint_id(), f.apps[pinned].id());
    }
}
