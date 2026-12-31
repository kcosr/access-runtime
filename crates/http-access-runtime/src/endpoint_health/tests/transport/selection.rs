use super::*;

fn check_matrix(protocol: HttpProtocol, mask: u8, unavailable: UnavailablePolicy) {
    let f = Fixture::new(false);
    f.warm(protocol);
    let pools = ["first", "second"].map(|id| EndpointPoolId::new(id).unwrap());
    let preferences = pools.each_ref().map(|outer| {
        let key = digest(outer, "current");
        let weighted = f
            .weighted(protocol, outer, Some(&key), unavailable)
            .unwrap();
        let id = weighted.endpoint_id().clone();
        drop(weighted);
        let load = f
            .load(protocol, outer, &f.members(), Some(&key), unavailable)
            .unwrap();
        assert_eq!(load.mode(), Mode::CacheMiss);
        assert_eq!(load.endpoint_id(), &id);
        usize::from(&id == f.apps[1].id())
    });

    let masks = [mask & 7, mask >> 3];
    check_direct(&f, protocol, masks);
    for (outer, preferred) in pools.iter().zip(preferences) {
        let key = digest(outer, "current");
        let preferred_down = masks[preferred] == 0;
        let refused = mask == 0 || (preferred_down && unavailable == Reject);
        let expected = if preferred_down {
            1 - preferred
        } else {
            preferred
        };
        for load in [false, true] {
            let result = if load {
                f.load(protocol, outer, &f.members(), Some(&key), unavailable)
            } else {
                f.weighted(protocol, outer, Some(&key), unavailable)
            };
            if refused {
                assert_eq!(
                    result.unwrap_err(),
                    if unavailable == Reject {
                        Failure::NoUsablePath
                    } else {
                        Failure::Unavailable
                    }
                );
            } else {
                let selection = result.unwrap();
                assert_eq!(selection.endpoint_id(), f.apps[expected].id());
                assert_eq!(selection.fallback_due_to_health_or_drain(), preferred_down);
                assert_eq!(selection.fallback_rank(), usize::from(preferred_down));
                assert_ne!(
                    masks[expected] & (1 << path_index(&f.apps[expected], selection.endpoint())),
                    0
                );
                if load {
                    assert_eq!(
                        selection.mode(),
                        if preferred_down {
                            Mode::Rebind
                        } else {
                            Mode::CacheHit
                        }
                    );
                }
            }
        }
        let fresh = digest(outer, "fresh");
        for candidate in [
            f.weighted(protocol, outer, None, unavailable),
            f.load(protocol, outer, &f.members(), None, unavailable),
            f.load(protocol, outer, &f.members(), Some(&fresh), unavailable),
        ] {
            if mask == 0 {
                assert_eq!(candidate.unwrap_err(), Failure::Unavailable);
            } else {
                let selection = candidate.unwrap();
                let app = usize::from(selection.endpoint_id() == f.apps[1].id());
                assert_ne!(
                    masks[app] & (1 << path_index(&f.apps[app], selection.endpoint())),
                    0
                );
            }
        }
        for app in &f.apps {
            assert_eq!(f.activity.active_requests(app.id()), 0);
        }
    }
}

#[test]
fn all_two_by_three_availability_matrices_respect_logical_policy_for_both_protocols() {
    for protocol in [Http1, Http2] {
        for mask in 0..64 {
            for unavailable in [Reject, NextEligible] {
                check_matrix(protocol, mask, unavailable);
            }
        }
    }
}

fn check_direct(f: &Fixture, protocol: HttpProtocol, masks: [u8; 2]) {
    for (app, bits) in masks.into_iter().enumerate() {
        for node in 0..3 {
            if bits & (1 << node) == 0 {
                f.probe(app, node, protocol, ActiveProbeOutcome::Failure);
            }
        }
        let summary = f.summary(app, protocol);
        assert_eq!(summary.total_paths, 3);
        assert_eq!(
            u32::try_from(summary.ordinary_paths).unwrap(),
            bits.count_ones()
        );
        let mut observed = 0;
        for _ in 0..3 {
            let before = f.cursor(app, protocol);
            let direct = f.direct(app, protocol);
            if bits == 0 {
                assert_eq!(direct.unwrap_err(), Failure::NoUsablePath);
                assert_eq!(f.cursor(app, protocol), before);
            } else {
                let winner = path_index(&f.apps[app], direct.unwrap().endpoint());
                observed |= 1 << winner;
                assert_eq!(f.cursor(app, protocol), (winner + 1) % 3);
            }
        }
        assert_eq!(observed, bits);
    }
}

#[test]
fn occupied_trial_is_specific_to_a_direct_single_or_strict_candidate() {
    let f = Fixture::new(true);
    let outer = EndpointPoolId::new("strict").unwrap();
    let key = digest(&outer, "pinned");
    f.warm(Http1);
    let pinned = f
        .load(Http1, &outer, &f.members(), Some(&key), Reject)
        .unwrap();
    let chosen = usize::from(pinned.endpoint_id() == f.apps[1].id());
    let node = path_index(&f.apps[chosen], pinned.endpoint());
    for other in 0..3 {
        if other != node {
            f.exclude(other, true);
        }
    }
    let (stream, permit) = pinned.into_permits();
    permit.complete(CONNECT_FAILURE).unwrap();
    f.probe(1 - chosen, node, Http1, ActiveProbeOutcome::Failure);
    f.clock.advance(1_000);
    let trial = f.direct(chosen, Http1).unwrap();
    assert_eq!(f.direct(chosen, Http1).unwrap_err(), Failure::TrialOccupied);
    assert_eq!(
        f.direct(1 - chosen, Http1).unwrap_err(),
        Failure::NoUsablePath
    );
    assert_eq!(
        f.weighted(Http1, &outer, Some(&key), Reject).unwrap_err(),
        Failure::TrialOccupied
    );
    assert_eq!(
        f.load(Http1, &outer, &f.members(), Some(&key), Reject)
            .unwrap_err(),
        Failure::TrialOccupied
    );
    assert_eq!(
        f.load(Http1, &outer, &[member(&f.apps[chosen])], None, Reject)
            .unwrap_err(),
        Failure::TrialOccupied
    );
    assert_eq!(
        f.weighted(Http1, &outer, Some(&key), NextEligible)
            .unwrap_err(),
        Failure::Unavailable
    );
    assert_eq!(
        f.load(Http1, &outer, &f.members(), None, Reject)
            .unwrap_err(),
        Failure::Unavailable
    );
    drop((stream, trial));
}
