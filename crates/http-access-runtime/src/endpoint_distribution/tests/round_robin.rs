//! Exercise actual health reservations, pin ownership and rotation together.

use super::*;
use crate::endpoint_health::{
    EndpointHealthPolicy, InitialEligibility, PassiveAttemptOutcome, PassiveEndpointFailure,
    PassiveEndpointHealthPolicy,
};
use http_access_types::{
    CanonicalHost, DirectConnectEndpoint, DirectEndpointDefinition, DirectEndpointTransport,
    EndpointDistributionPolicy, EndpointDistributionPolicyId, EndpointDistributionUnavailable,
    EndpointMemberWeight, EndpointPool, EndpointPoolMember, SnapshotIdentity,
};
use std::num::NonZeroU16;
use std::sync::Barrier;

use DistributionSelectionMode::{CacheHit, CacheMiss, Ordinary, Rebind};
use EndpointDistributionError::{Capacity, InvalidInput, TrialOccupied, Unavailable};
use HttpProtocol::{Http1, Http2};
use UnavailablePolicy::{NextEligible, Reject};

struct Fixture {
    clock: Arc<FakeClock>,
    health: EndpointHealthRegistry,
    coordinator: EndpointActivityCoordinator,
    pool: EndpointPool,
    policy: AffinityCachePolicy,
    ordinary: OrdinaryRequestSource,
}

impl Fixture {
    fn new(weights: &[u16], capacity: usize, unavailable: UnavailablePolicy) -> Self {
        let clock = Arc::new(FakeClock::new(0));
        let health = EndpointHealthRegistry::for_snapshot(
            clock.clone(),
            Arc::new(NoopEndpointHealthObserver),
            SnapshotIdentity::new(),
            [7; 16],
        );
        let passive = EndpointHealthPolicy {
            active_monitoring: false,
            initial_eligibility: InitialEligibility::Optimistic,
            passive: Some(PassiveEndpointHealthPolicy::new(1, 1, vec![]).unwrap()),
            active_failure_threshold: 1,
            active_success_threshold: 1,
            half_open_success_threshold: 1,
            base_ejection_millis: 1_000,
            max_ejection_millis: 1_000,
        };
        let mut members = Vec::new();
        for (i, weight) in weights.iter().enumerate() {
            let endpoint = DirectEndpointDefinition::fixed(
                DirectEndpointId::new(format!("node-{i}")).unwrap(),
                DirectConnectEndpoint::new(
                    CanonicalHost::new(format!("node-{i}.example")).unwrap(),
                    NonZeroU16::new(443).unwrap(),
                )
                .unwrap(),
                DirectEndpointTransport::Https,
                None,
            );
            for protocol in [Http1, Http2] {
                health.expect_endpoint(&endpoint, protocol).unwrap();
                health
                    .register_endpoint(endpoint.paths()[0].clone(), protocol, Some(passive.clone()))
                    .unwrap();
            }
            members.push(EndpointPoolMember::new(
                endpoint,
                EndpointMemberWeight::new(*weight).unwrap(),
                false,
            ));
        }
        health.seal().unwrap();
        let policy = AffinityCachePolicy {
            unavailable,
            ..load_policy(capacity)
        };
        let distribution = EndpointDistributionPolicy::weighted_round_robin_affinity_v1(
            EndpointDistributionPolicyId::new("rotation").unwrap(),
            match unavailable {
                NextEligible => EndpointDistributionUnavailable::NextEligible,
                Reject => EndpointDistributionUnavailable::Reject,
            },
            capacity.try_into().unwrap(),
            policy.idle_ttl_millis,
            policy.drain_grace_millis,
        )
        .unwrap();
        let pool = EndpointPool::new(pool("sessions"), distribution, members).unwrap();
        let mut coordinator = EndpointActivityCoordinator::new(clock.clone());
        coordinator.register_round_robin(&pool, [3; 16]).unwrap();
        Self {
            clock,
            health,
            coordinator,
            pool,
            policy,
            ordinary: OrdinaryRequestSource::new([2; 16]),
        }
    }

    fn members(&self, drains: &[&DirectEndpointId]) -> Vec<DistributionMember<'_>> {
        self.pool
            .members()
            .iter()
            .map(|member| DistributionMember {
                endpoint_id: member.endpoint().id(),
                weight: member.weight().get().try_into().unwrap(),
                draining_since: drains.contains(&member.endpoint().id()).then_some(0),
            })
            .collect()
    }

    fn select(
        &self,
        protocol: HttpProtocol,
        session: Option<u8>,
        drains: &[&DirectEndpointId],
    ) -> Result<EndpointSelection, EndpointDistributionError> {
        self.coordinator.select_round_robin(
            &key([1; 32]),
            &self.ordinary,
            &self.health,
            protocol,
            self.pool.id(),
            &self.members(drains),
            session.map(|value| AffinityDigest([value; 32])).as_ref(),
            self.policy,
        )
    }

    fn pin(&self, session: u8) -> EndpointSelection {
        self.select(Http1, Some(session), &[]).unwrap()
    }

    fn concurrent_pins(&self, sessions: &[u8]) -> Vec<EndpointSelection> {
        let start = Barrier::new(sessions.len());
        std::thread::scope(|scope| {
            let handles: Vec<_> = sessions
                .iter()
                .map(|&session| {
                    let start = &start;
                    scope.spawn(move || {
                        start.wait();
                        self.pin(session)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        })
    }

    // These fixtures declare equal-weight members in canonical ID order.
    fn successor(&self, id: &DirectEndpointId) -> &DirectEndpointId {
        let members = self.pool.members();
        let index = members
            .iter()
            .position(|m| m.endpoint().id() == id)
            .unwrap();
        members[(index + 1) % members.len()].endpoint().id()
    }

    fn eject(&self, id: &DirectEndpointId, protocol: HttpProtocol) {
        self.health
            .reserve_endpoint(id, protocol)
            .unwrap()
            .complete(PassiveAttemptOutcome::EndpointFailure(
                PassiveEndpointFailure::Connect,
            ))
            .unwrap();
    }
}

#[test]
fn registered_members_and_policy_are_checked_before_a_turn_is_taken() {
    let mut f = Fixture::new(&[1, 1, 1], 4, NextEligible);
    assert_eq!(
        f.coordinator.register_round_robin(&f.pool, [4; 16]),
        Err(InvalidInput)
    );
    let first = f.pin(1);
    let select = |members: &[DistributionMember<'_>], policy| {
        f.coordinator.select_round_robin(
            &key([1; 32]),
            &f.ordinary,
            &f.health,
            Http1,
            f.pool.id(),
            members,
            Some(&AffinityDigest([2; 32])),
            policy,
        )
    };
    let mut members = f.members(&[]);
    let mut changed = members.clone();
    changed[0].weight += 1;
    assert_eq!(select(&changed, f.policy).unwrap_err(), InvalidInput);
    changed[0] = members[1];
    assert_eq!(select(&changed, f.policy).unwrap_err(), InvalidInput);
    assert_eq!(select(&members[1..], f.policy).unwrap_err(), InvalidInput);
    assert_eq!(select(&members, load_policy(5)).unwrap_err(), InvalidInput);
    assert_eq!(f.coordinator.cache_entries(f.pool.id()), 1);
    members.rotate_left(1);
    let next = select(&members, f.policy).unwrap();
    assert_eq!(next.mode(), CacheMiss);
    assert_eq!(next.endpoint_id(), f.successor(first.endpoint_id()));
}

#[test]
fn hits_share_pins_across_protocols_but_only_new_assignments_rotate_each_protocol() {
    let f = Fixture::new(&[1, 1, 1], 8, NextEligible);
    let first = f.pin(1);
    let next = f.successor(first.endpoint_id());
    let idle = f.successor(next);
    let direct = f.coordinator.admit_direct(next).unwrap();
    let hit = f.select(Http2, Some(1), &[]).unwrap();
    assert_eq!(hit.mode(), CacheHit);
    assert_eq!(hit.endpoint_id(), first.endpoint_id());
    assert_eq!(f.coordinator.active_requests(first.endpoint_id()), 2);
    let regular = f.select(Http1, None, &[]).unwrap();
    assert_eq!(regular.mode(), Ordinary);
    assert_eq!(regular.endpoint_id(), idle);
    assert_eq!(f.coordinator.cache_entries(f.pool.id()), 1);
    drop((regular, hit));
    let h2 = f.select(Http2, Some(2), &[]).unwrap();
    assert_eq!(f.pin(2).endpoint_id(), h2.endpoint_id());
    // H1's next turn is still owed to the member carrying direct traffic.
    assert_eq!(f.pin(3).endpoint_id(), next);
    let second_h2 = f.select(Http2, Some(4), &[]).unwrap();
    assert_eq!(second_h2.endpoint_id(), f.successor(h2.endpoint_id()));
    drop((first, direct, h2, second_h2));
    assert_cache_summaries(&f.coordinator);
}

#[test]
fn a_full_active_cache_consumes_no_turn_and_idle_eviction_and_expiry_consume_one_each() {
    let f = Fixture::new(&[1, 1, 1], 1, NextEligible);
    let first = f.pin(1);
    let id = first.endpoint_id().clone();
    f.clock.advance(1_000);
    assert_eq!(f.pin(1).mode(), CacheHit);
    assert_eq!(f.select(Http1, Some(2), &[]).unwrap_err(), Capacity);
    assert_eq!(f.coordinator.active_requests(f.successor(&id)), 0);
    drop(first);
    let second = f.pin(2);
    assert_eq!(second.endpoint_id(), f.successor(&id));
    drop(second);
    let restored = f.pin(1);
    assert_eq!(restored.mode(), CacheMiss);
    assert_eq!(restored.endpoint_id(), f.successor(f.successor(&id)));
    drop(restored);
    f.clock.advance(999);
    assert_eq!(f.pin(1).mode(), CacheHit);
    f.clock.advance(1_000);
    let expired = f.pin(1);
    assert_eq!(expired.mode(), CacheMiss);
    assert_eq!(expired.endpoint_id(), &id);
    assert!(!expired.fallback_due_to_health_or_drain());
    assert_cache_summaries(&f.coordinator);
}

#[test]
fn drain_grace_and_strict_rejection_leave_the_pin_and_next_turn_intact() {
    let f = Fixture::new(&[1, 1, 1], 4, Reject);
    let id = f.pin(1).endpoint_id().clone();
    let next = f.successor(&id);
    f.clock.advance(499);
    assert_eq!(f.select(Http1, Some(1), &[&id]).unwrap().mode(), CacheHit);
    f.clock.advance(1);
    assert_eq!(f.select(Http1, Some(1), &[&id]).unwrap_err(), Unavailable);
    assert_eq!(
        f.select(Http1, Some(2), &[&id, next, f.successor(next)])
            .unwrap_err(),
        Unavailable
    );
    let hit = f.pin(1);
    assert_eq!(hit.mode(), CacheHit);
    assert_eq!(hit.endpoint_id(), &id);
    assert_eq!(f.pin(2).endpoint_id(), next);
}

#[test]
fn protocol_failure_rebinds_the_shared_pin_and_advances_past_the_actual_winner() {
    let f = Fixture::new(&[1, 1, 1], 3, NextEligible);
    let old = f.pin(1);
    let a = old.endpoint_id();
    let b = f.successor(a);
    let c = f.successor(b);
    f.eject(a, Http1);
    f.eject(b, Http1);
    assert_eq!(f.select(Http2, Some(1), &[]).unwrap().endpoint_id(), a);
    let rebound = f.pin(1);
    assert_eq!(rebound.mode(), Rebind);
    assert_eq!(rebound.endpoint_id(), c);
    assert_eq!(rebound.fallback_rank(), 2);
    assert!(rebound.fallback_due_to_health_or_drain());
    let restored = a.clone();
    drop(old);
    f.clock.advance(1_000);
    let hit = f.select(Http2, Some(1), &[]).unwrap();
    assert_eq!(hit.mode(), CacheHit);
    assert_eq!(hit.endpoint_id(), c);
    assert_eq!(f.pin(2).endpoint_id(), &restored);
    assert_cache_summaries(&f.coordinator);
}

#[test]
fn alternating_protocols_keep_their_own_eligible_weight_shares() {
    let f = Fixture::new(&[2, 1, 1], 12, NextEligible);
    let a = f.pool.members()[0].endpoint().id();
    let b = f.pool.members()[1].endpoint().id();
    let c = f.pool.members()[2].endpoint().id();
    f.eject(c, Http1);
    f.eject(b, Http2);
    let mut ones = Vec::new();
    let mut twos = Vec::new();
    for session in 1..=6 {
        ones.push(f.pin(session));
        twos.push(f.select(Http2, Some(session + 6), &[]).unwrap());
    }
    for (requests, light) in [(&ones, b), (&twos, c)] {
        for window in requests.windows(3) {
            assert_eq!(window.iter().filter(|r| r.endpoint_id() == a).count(), 2);
            assert_eq!(
                window.iter().filter(|r| r.endpoint_id() == light).count(),
                1
            );
        }
    }
}

#[test]
fn repeated_slots_of_one_failed_member_count_as_one_skipped_candidate() {
    let f = Fixture::new(&[5, 1], 8, NextEligible);
    let heavy = f.pool.members()[0].endpoint().id();
    let light = f.pool.members()[1].endpoint().id();
    // End on the single light slot so the next five slots are all heavy.
    let mut session = 1;
    while f.pin(session).endpoint_id() != light {
        session += 1;
        assert!(session <= 6);
    }
    let bound = f.pin(7);
    assert_eq!(bound.endpoint_id(), heavy);
    f.eject(heavy, Http1);
    let rebound = f.pin(7);
    assert_eq!(rebound.mode(), Rebind);
    assert_eq!(rebound.endpoint_id(), light);
    assert_eq!(rebound.fallback_rank(), 1);
}

#[test]
fn single_member_trial_rejection_is_preserved_and_capacity_returns_its_lease() {
    let f = Fixture::new(&[1], 1, NextEligible);
    let pin = f.select(Http2, Some(1), &[]).unwrap();
    f.eject(pin.endpoint_id(), Http1);
    f.clock.advance(1_000);
    let trial = f.health.reserve_endpoint(pin.endpoint_id(), Http1).unwrap();
    assert_eq!(f.select(Http1, Some(1), &[]).unwrap_err(), TrialOccupied);
    drop(trial);
    assert_eq!(f.select(Http1, Some(2), &[]).unwrap_err(), Capacity);
    assert_eq!(f.pin(1).mode(), CacheHit);
}

#[test]
fn occupied_trial_is_skipped_once_per_new_placement_and_rebind() {
    let f = Fixture::new(&[5, 1, 1], 8, NextEligible);
    let heavy = f.pool.members()[0].endpoint().id();
    let left = f.pool.members()[1].endpoint().id();
    let right = f.pool.members()[2].endpoint().id();
    // Align on the only right slot. Four consecutive heavy slots follow it
    // across the cycle boundary, regardless of the initial position.
    let aligned = f.select(Http1, Some(1), &[heavy, left]).unwrap();
    assert_eq!(aligned.endpoint_id(), right);
    drop(aligned);
    f.eject(heavy, Http1);
    f.clock.advance(1_000);
    let trial = f.pin(2);
    assert_eq!(trial.endpoint_id(), heavy);
    assert_eq!(trial.fallback_rank(), 0);
    assert_eq!(
        f.health.reserve_endpoint(heavy, Http1).unwrap_err(),
        TrialOccupied
    );

    for (session, expected, mode) in [
        (3, left, CacheMiss),
        (4, right, CacheMiss),
        (2, left, Rebind),
    ] {
        let selected = f.pin(session);
        assert_eq!(selected.mode(), mode);
        assert_eq!(selected.endpoint_id(), expected);
        assert_eq!(selected.fallback_rank(), 1);
        assert!(selected.fallback_due_to_health_or_drain());
    }
    assert_eq!(
        f.health.reserve_endpoint(heavy, Http1).unwrap_err(),
        TrialOccupied
    );
    assert_eq!(f.coordinator.active_requests(heavy), 1);
    drop(trial);
    let hit = f.pin(2);
    assert_eq!(hit.mode(), CacheHit);
    assert_eq!(hit.endpoint_id(), left);
    let replacement_trial = f.pin(5);
    assert_eq!(replacement_trial.endpoint_id(), heavy);
    assert_eq!(replacement_trial.fallback_rank(), 0);
    assert_eq!(
        f.health.reserve_endpoint(heavy, Http1).unwrap_err(),
        TrialOccupied
    );
}

#[test]
fn simultaneous_first_turns_share_a_single_placement() {
    let f = Fixture::new(&[1, 1, 1], 12, NextEligible);
    let requests = f.concurrent_pins(&[1; 12]);
    let id = requests[0].endpoint_id();
    assert!(requests.iter().all(|request| request.endpoint_id() == id));
    assert_eq!(requests.iter().filter(|r| r.mode() == CacheMiss).count(), 1);
    assert_eq!(f.coordinator.active_requests(id), 12);
    assert_eq!(f.coordinator.cache_entries(f.pool.id()), 1);
    assert_eq!(f.pin(2).endpoint_id(), f.successor(id));
    drop(requests);
    assert_cache_summaries(&f.coordinator);
}

#[test]
fn simultaneous_distinct_sessions_receive_weighted_turns_even_with_direct_load() {
    let f = Fixture::new(&[1, 2, 3], 12, NextEligible);
    let busy = f.pool.members()[0].endpoint().id();
    let direct: Vec<_> = (0..8)
        .map(|_| f.coordinator.admit_direct(busy).unwrap())
        .collect();
    let requests = f.concurrent_pins(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    drop(direct);
    assert!(requests.iter().all(|r| r.mode() == CacheMiss));
    for (member, expected) in f.pool.members().iter().zip([2, 4, 6]) {
        assert_eq!(
            f.coordinator.active_requests(member.endpoint().id()),
            expected
        );
    }
    drop(requests);
    assert_eq!(f.coordinator.cache_entries(f.pool.id()), 12);
    assert_cache_summaries(&f.coordinator);
}

#[test]
fn ordinary_requests_use_only_active_load_even_when_idle_pins_are_skewed() {
    let f = Fixture::new(&[2, 1], 8, NextEligible);
    let heavy = f.pool.members()[0].endpoint().id();
    let light = f.pool.members()[1].endpoint().id();
    for id in 1..=8 {
        let pinned = f.select(Http1, Some(id), &[light]).unwrap();
        assert_eq!(pinned.endpoint_id(), heavy);
    }
    assert_eq!(f.coordinator.cache_entries(f.pool.id()), 8);
    assert_eq!(f.coordinator.active_requests(heavy), 0);
    let regular = f.select(Http1, None, &[]).unwrap();
    assert_eq!(regular.endpoint_id(), heavy);
    let pinned = f.pin(1);
    assert_eq!(pinned.mode(), CacheHit);
    // Two live requests on the heavier member make the other preferable.
    assert_eq!(f.select(Http2, None, &[]).unwrap().endpoint_id(), light);
    assert_eq!(f.coordinator.cache_entries(f.pool.id()), 8);
}

#[test]
fn rejected_transfer_cannot_poison_a_registered_schedule() {
    let f = Fixture::new(&[1, 1], 4, NextEligible);
    let plain = EndpointActivityCoordinator::new(f.clock.clone());
    for (candidate, predecessor) in [(&f.coordinator, &plain), (&plain, &f.coordinator)] {
        assert_eq!(
            candidate.carry_soft_cache_from(predecessor, f.pool.id(), load_policy(3), 0),
            Err(InvalidInput)
        );
        assert!(candidate.lock().caches.is_empty());
    }
    let wider = Fixture::new(&[1, 1, 1], 4, NextEligible);
    let extra = wider.members(&[])[2];
    let old = plain
        .select_load_aware(
            &key([1; 32]),
            &wider.ordinary,
            &wider.health,
            Http1,
            wider.pool.id(),
            &[extra],
            Some(&AffinityDigest([1; 32])),
            wider.policy,
        )
        .unwrap();
    assert_eq!(old.endpoint_id(), extra.endpoint_id);
    assert_eq!(
        f.coordinator
            .carry_soft_cache_from(&plain, f.pool.id(), f.policy, 0),
        Err(InvalidInput)
    );
    assert!(f.coordinator.lock().caches.is_empty());
    assert_eq!(f.pin(1).mode(), CacheMiss);
    assert_eq!(
        f.coordinator
            .select_weighted(
                &key([1; 32]),
                &f.ordinary,
                &f.health,
                Http1,
                f.pool.id(),
                &f.members(&[]),
                None,
                NextEligible,
            )
            .unwrap_err(),
        InvalidInput
    );
}

#[test]
fn carry_preflights_all_lineages_before_restoring_cursors() {
    let old = Fixture::new(&[1, 1], 4, NextEligible);
    let new = Fixture::new(&[1, 1], 4, NextEligible);
    drop((old.pin(1), old.pin(2)));
    new.coordinator.lock().next_cache_lineage = u64::MAX - 1;
    assert_eq!(
        new.coordinator
            .carry_soft_cache_from(&old.coordinator, new.pool.id(), new.policy, 0),
        Err(EndpointDistributionError::CounterExhausted)
    );
    assert!(new.coordinator.lock().caches.is_empty());
    assert_eq!(new.pin(1).mode(), CacheMiss);
}

#[test]
fn reload_retains_positions_and_idle_ages_but_resets_live_activity() {
    let old = Fixture::new(&[1, 1, 1], 8, NextEligible);
    let new = Fixture::new(&[1, 1, 1], 8, NextEligible);
    drop(old.pin(1));
    old.clock.advance(600);
    let second = old
        .select(Http2, Some(2), &[])
        .unwrap()
        .endpoint_id()
        .clone();
    let live = old.pin(3);
    old.clock.advance(400);
    new.clock.advance(1_000);
    let pool = old.pool.id();
    for weights in [&[1, 2, 1][..], &[1, 1][..]] {
        let changed = Fixture::new(weights, 8, NextEligible);
        assert_eq!(
            changed
                .coordinator
                .carry_soft_cache_from(&old.coordinator, pool, old.policy, 1_000),
            Err(InvalidInput)
        );
    }
    assert_eq!(
        new.coordinator
            .carry_soft_cache_from(&old.coordinator, pool, old.policy, 1_000),
        Ok(2)
    );
    {
        let state = new.coordinator.lock();
        let entries = &state.caches[pool].entries;
        assert!(!entries.contains_key(&AffinityDigest([1; 32])));
        assert_eq!(entries[&AffinityDigest([2; 32])].last_idle_at, 600);
        assert_eq!(entries[&AffinityDigest([3; 32])].last_idle_at, 1_000);
        assert!(entries.values().all(|entry| entry.active_count == 0));
    }
    assert_eq!(new.coordinator.active_requests(live.endpoint_id()), 0);
    assert_eq!(new.pin(2).mode(), CacheHit);
    assert_eq!(new.pin(4).endpoint_id(), old.successor(live.endpoint_id()));
    assert_eq!(
        new.select(Http2, Some(5), &[]).unwrap().endpoint_id(),
        old.successor(&second)
    );
    drop(live);
    assert_cache_summaries(&new.coordinator);
}

#[test]
fn expired_entries_leave_a_carried_position_that_cannot_be_overwritten() {
    let old = Fixture::new(&[1, 1], 4, NextEligible);
    let new = Fixture::new(&[1, 1], 4, NextEligible);
    let first = old.pin(1).endpoint_id().clone();
    let carry = || {
        new.coordinator
            .carry_soft_cache_from(&old.coordinator, old.pool.id(), old.policy, 1_000)
    };
    assert_eq!(carry(), Ok(0));
    assert_eq!(carry(), Err(InvalidInput));
    assert_eq!(new.pin(2).endpoint_id(), old.successor(&first));
}

#[test]
fn strict_policy_replaces_an_expired_pin_even_when_its_old_member_is_draining() {
    let f = Fixture::new(&[1, 1, 1], 4, Reject);
    let id = f.pin(1).endpoint_id().clone();
    f.clock.advance(1_000);
    let new = f.select(Http1, Some(1), &[&id]).unwrap();
    assert_eq!(new.mode(), CacheMiss);
    assert_eq!(new.endpoint_id(), f.successor(&id));
    assert!(!new.fallback_due_to_health_or_drain());
    assert_eq!(f.pin(2).endpoint_id(), f.successor(new.endpoint_id()));
}

#[test]
fn recovered_member_resumes_weighted_rotation_without_catch_up() {
    let f = Fixture::new(&[3, 1], 32, NextEligible);
    let heavy = f.pool.members()[0].endpoint().id();
    f.eject(heavy, Http1);
    for session in 1..=12 {
        assert_ne!(f.pin(session).endpoint_id(), heavy);
    }
    f.clock.advance(1_000);
    f.health
        .reserve_endpoint(heavy, Http1)
        .unwrap()
        .complete(PassiveAttemptOutcome::ValidResponseHead(
            crate::endpoint_health::PassiveResponseStatus::new(200).unwrap(),
        ))
        .unwrap();
    let resumed: Vec<_> = (13..=24).map(|i| f.pin(i)).collect();
    for window in resumed.windows(4) {
        assert_eq!(
            window.iter().filter(|r| r.endpoint_id() == heavy).count(),
            3
        );
    }
}

#[test]
fn schedule_registration_is_exclusive_and_bounds_pool_and_member_totals() {
    let f = Fixture::new(&[1; 64], 4, NextEligible);
    let mut candidate = EndpointActivityCoordinator::new(f.clock.clone());
    let other = EndpointPool::new(
        f.pool.id().clone(),
        EndpointDistributionPolicy::weighted_rendezvous_v1(
            EndpointDistributionPolicyId::new("hash").unwrap(),
            EndpointDistributionUnavailable::NextEligible,
        ),
        f.pool.members().to_vec(),
    )
    .unwrap();
    assert_eq!(
        candidate.register_round_robin(&other, [0; 16]),
        Err(InvalidInput)
    );
    let select = |c: &EndpointActivityCoordinator| {
        c.select_load_aware(
            &key([1; 32]),
            &f.ordinary,
            &f.health,
            Http1,
            f.pool.id(),
            &f.members(&[]),
            None,
            f.policy,
        )
    };
    assert_eq!(select(&f.coordinator).unwrap_err(), InvalidInput);
    drop(select(&candidate).unwrap());
    assert_eq!(
        candidate.register_round_robin(&f.pool, [0; 16]),
        Err(InvalidInput)
    );
    for (size, bound) in [
        (1, MAX_ENDPOINT_POOLS),
        (64, MAX_ENDPOINT_POOL_MEMBER_REFERENCES / 64),
    ] {
        let mut c = EndpointActivityCoordinator::new(f.clock.clone());
        for i in 0..=bound {
            let current = EndpointPool::new(
                pool(&format!("pool-{i}")),
                f.pool.distribution_policy().clone(),
                f.pool.members()[..size].to_vec(),
            )
            .unwrap();
            let result = c.register_round_robin(&current, [1; 16]);
            assert_eq!(result, if i == bound { Err(Capacity) } else { Ok(()) });
        }
    }
}
