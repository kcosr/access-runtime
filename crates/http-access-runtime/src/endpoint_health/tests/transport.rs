//! The same logical endpoint is reachable directly and through multiple selectors.

use std::num::NonZeroU16;
use std::sync::{Barrier, OnceLock, Weak};

use http_access_types::{
    CanonicalHost, DirectConnectEndpoint, DirectEndpointDefinition as Definition,
    DirectEndpointTransport as Transport, DirectEndpointUpstreamAuthority as Authority,
    EndpointPoolId,
    HttpProtocol::{Http1, Http2},
    TransportMember, TransportPool,
};

use super::*;
use crate::endpoint_distribution::{
    AffinityCachePolicy, AffinityDigest, AffinityPrincipal, DistributionMember,
    DistributionSelectionMode as Mode, EndpointActivityCoordinator,
    EndpointDistributionError as Failure, EndpointDistributionHasher,
    EndpointDistributionNamespace, EndpointSelection, OrdinaryRequestSource, PrivateAffinityValue,
    UnavailablePolicy::{self, NextEligible, Reject},
    canonical_affinity_digest,
};

fn address(host: &str) -> DirectConnectEndpoint {
    DirectConnectEndpoint::new(
        CanonicalHost::new(host).unwrap(),
        NonZeroU16::new(443).unwrap(),
    )
    .unwrap()
}

fn pool(prefix: &str) -> TransportPool {
    TransportPool::new(
        TransportPoolId::new("shared").unwrap(),
        (0..3)
            .map(|n| {
                TransportMember::new(
                    TransportMemberId::new(format!("node-{n}")).unwrap(),
                    address(&format!("{prefix}-{n}.example")),
                    false,
                )
            })
            .collect(),
    )
    .unwrap()
}

fn application(id: &str, transport: TransportPool) -> Definition {
    Definition::pooled(
        DirectEndpointId::new(id).unwrap(),
        transport,
        Transport::Https,
        Authority::new(CanonicalHost::new(format!("{id}.example")).unwrap()).unwrap(),
    )
}

fn fixed() -> Definition {
    Definition::fixed(
        DirectEndpointId::new("fixed").unwrap(),
        address("fixed.example"),
        Transport::Https,
        None,
    )
}

fn health_policy(passive: bool) -> EndpointHealthPolicy {
    EndpointHealthPolicy {
        active_failure_threshold: 1,
        active_success_threshold: 1,
        initial_eligibility: InitialEligibility::RequireHealthyProbe,
        passive: passive.then(|| PassiveEndpointHealthPolicy::new(1, 1, vec![503]).unwrap()),
        ..policy(true)
    }
}

fn path_index(definition: &Definition, endpoint: &NamedDirectConnectEndpoint) -> usize {
    definition
        .paths()
        .iter()
        .position(|path| path == endpoint)
        .unwrap()
}

fn member(definition: &Definition) -> DistributionMember<'_> {
    DistributionMember {
        endpoint_id: definition.id(),
        weight: 1,
        draining_since: None,
    }
}

fn hash() -> EndpointDistributionHasher {
    EndpointDistributionHasher::keyed(
        EndpointDistributionNamespace::new("transport-test").unwrap(),
        [1; 32],
    )
}

fn digest(outer: &EndpointPoolId, value: &str) -> AffinityDigest {
    canonical_affinity_digest(
        &hash(),
        outer,
        &AffinityPrincipal::Anonymous,
        &PrivateAffinityValue::new(value.as_bytes().to_vec()).unwrap(),
    )
    .unwrap()
}

fn cache(unavailable: UnavailablePolicy) -> AffinityCachePolicy {
    AffinityCachePolicy {
        capacity: 1,
        idle_ttl_millis: 1_000,
        drain_grace_millis: 500,
        unavailable,
    }
}

struct Fixture {
    clock: Arc<FakeClock>,
    health: Arc<EndpointHealthRegistry>,
    activity: Arc<EndpointActivityCoordinator>,
    ordinary: OrdinaryRequestSource,
    apps: [Definition; 2],
    nodes: TransportPool,
}

impl Fixture {
    fn new(passive: bool) -> Self {
        Self::configured(
            passive,
            SnapshotIdentity::new(),
            Arc::new(NoopEndpointHealthObserver),
        )
    }

    fn configured(
        passive: bool,
        snapshot: SnapshotIdentity,
        observer: Arc<dyn EndpointHealthObserver>,
    ) -> Self {
        let clock = Arc::new(FakeClock::new(10_000));
        let health = Arc::new(EndpointHealthRegistry::for_snapshot(
            clock.clone(),
            observer,
            snapshot,
            [3; 16],
        ));
        let nodes = pool("node");
        let apps = [
            application("alpha", nodes.clone()),
            application("beta", nodes.clone()),
        ];
        for node in nodes.members() {
            health
                .register_transport_member(nodes.id(), node.id(), false)
                .unwrap();
        }
        for protocol in [Http1, Http2] {
            for app in &apps {
                health.expect_endpoint(app, protocol).unwrap();
                for path in app.paths() {
                    health
                        .register_endpoint(path.clone(), protocol, Some(health_policy(passive)))
                        .unwrap();
                }
            }
            let fixed = fixed();
            health.expect_endpoint(&fixed, protocol).unwrap();
            health
                .register_endpoint(fixed.paths()[0].clone(), protocol, None)
                .unwrap();
        }
        health.seal().unwrap();
        Self {
            activity: Arc::new(EndpointActivityCoordinator::new(clock.clone())),
            ordinary: OrdinaryRequestSource::new([4; 16]),
            clock,
            health,
            apps,
            nodes,
        }
    }

    fn probe(&self, app: usize, node: usize, protocol: HttpProtocol, outcome: ActiveProbeOutcome) {
        self.health
            .acquire_endpoint_probe(&self.apps[app].paths()[node], protocol)
            .unwrap()
            .complete(outcome)
            .unwrap();
    }

    fn warm(&self, protocol: HttpProtocol) {
        for app in 0..2 {
            for node in 0..3 {
                self.probe(app, node, protocol, ActiveProbeOutcome::Success);
            }
        }
    }

    fn exclude(&self, node: usize, held: bool) {
        self.health
            .set_transport_member_excluded(self.nodes.id(), self.nodes.members()[node].id(), held)
            .unwrap();
    }

    fn direct(&self, app: usize, protocol: HttpProtocol) -> Result<RequestHealthPermit, Failure> {
        self.health.reserve_endpoint(self.apps[app].id(), protocol)
    }

    fn members(&self) -> [DistributionMember<'_>; 2] {
        [member(&self.apps[0]), member(&self.apps[1])]
    }

    fn weighted(
        &self,
        protocol: HttpProtocol,
        outer: &EndpointPoolId,
        key: Option<&AffinityDigest>,
        unavailable: UnavailablePolicy,
    ) -> Result<EndpointSelection, Failure> {
        self.activity.select_weighted(
            &hash(),
            &self.ordinary,
            &self.health,
            protocol,
            outer,
            &self.members(),
            key,
            unavailable,
        )
    }

    fn load(
        &self,
        protocol: HttpProtocol,
        outer: &EndpointPoolId,
        members: &[DistributionMember<'_>],
        key: Option<&AffinityDigest>,
        unavailable: UnavailablePolicy,
    ) -> Result<EndpointSelection, Failure> {
        self.activity.select_load_aware(
            &hash(),
            &self.ordinary,
            &self.health,
            protocol,
            outer,
            members,
            key,
            cache(unavailable),
        )
    }

    fn summary(&self, app: usize, protocol: HttpProtocol) -> EndpointHealthSummary {
        EndpointHealthSummary::from_paths(
            self.health
                .try_observe(12)
                .unwrap()
                .iter()
                .filter(|row| &row.endpoint_id == self.apps[app].id() && row.protocol == protocol),
        )
    }

    fn cursor(&self, app: usize, protocol: HttpProtocol) -> usize {
        self.health.lock().graph.rotations[self.apps[app].id()][&protocol].cursor
    }
}

mod races;
mod registration;
mod reload;
mod rotation;
mod scale;
mod selection;
