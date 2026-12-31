use std::num::NonZeroU16;

use super::*;
use crate::{
    AllowedForwardingRouteSet, AllowedForwardingRoutes, CanonicalHost, EndpointDistributionPolicy,
    EndpointDistributionPolicyId, EndpointDistributionUnavailable, EndpointMemberWeight,
    EndpointPool, EndpointPoolId, EndpointPoolMember, Route, SelectedDirectEndpoint,
    SnapshotIdentity,
};

fn destination(host: &str, port: u16) -> DirectConnectEndpoint {
    DirectConnectEndpoint::new(
        CanonicalHost::new(host).unwrap(),
        NonZeroU16::new(port).unwrap(),
    )
    .unwrap()
}

fn member(id: &str, host: &str, port: u16) -> TransportMember {
    TransportMember::new(
        TransportMemberId::new(id).unwrap(),
        destination(host, port),
        false,
    )
}

fn pool(id: &str, members: Vec<TransportMember>) -> TransportPool {
    TransportPool::new(TransportPoolId::new(id).unwrap(), members).unwrap()
}

fn definition(name: &str, pool: TransportPool, authority: &str) -> DirectEndpointDefinition {
    DirectEndpointDefinition::pooled(
        DirectEndpointId::new(name).unwrap(),
        pool,
        DirectEndpointTransport::Https,
        DirectEndpointUpstreamAuthority::new(CanonicalHost::new(authority).unwrap()).unwrap(),
    )
}

fn outer(id: &str, policy: &str, endpoint: DirectEndpointDefinition) -> EndpointPool {
    EndpointPool::new(
        EndpointPoolId::new(id).unwrap(),
        EndpointDistributionPolicy::weighted_rendezvous_v1(
            EndpointDistributionPolicyId::new(policy).unwrap(),
            EndpointDistributionUnavailable::NextEligible,
        ),
        vec![EndpointPoolMember::new(
            endpoint,
            EndpointMemberWeight::new(1).unwrap(),
            false,
        )],
    )
    .unwrap()
}

fn graph(
    direct: Vec<DirectEndpointDefinition>,
    outer: Vec<EndpointPool>,
) -> Result<AllowedForwardingRoutes, ContractError> {
    AllowedForwardingRoutes::new(
        SnapshotIdentity::new(),
        Route::direct_origin(),
        AllowedForwardingRouteSet::new(direct, outer),
    )
}

fn selected(pool: &str, policy: &str, path: &NamedDirectConnectEndpoint) -> Route {
    Route::selected_pool_member(SelectedDirectEndpoint::new(
        EndpointPoolId::new(pool).unwrap(),
        EndpointDistributionPolicyId::new(policy).unwrap(),
        path.clone(),
    ))
}

#[test]
fn transport_ids_are_bounded_case_sensitive_and_redacted() {
    for id in ["", "has space", "é", "x/y", "a:b", "a\0b", &"x".repeat(129)] {
        assert_eq!(
            TransportPoolId::new(id),
            Err(ContractError::InvalidIdentifier)
        );
        assert_eq!(
            TransportMemberId::new(id),
            Err(ContractError::InvalidIdentifier)
        );
    }
    let id = "A.b-c_d9".repeat(16);
    let pool = TransportPoolId::new(id.clone()).unwrap();
    let member = TransportMemberId::new(id.clone()).unwrap();
    assert_eq!(pool.as_str(), id);
    assert_eq!(member.as_str(), id);
    assert_ne!(pool, TransportPoolId::new(id.to_lowercase()).unwrap());
    assert!(!format!("{pool:?} {member:?}").contains(&id));
}

#[test]
fn transport_pools_bound_unique_ids_and_canonical_destinations() {
    let base = member("a", "2001:db8::17", 443);
    let build = |members| TransportPool::new(TransportPoolId::new("cluster").unwrap(), members);
    for invalid in [
        vec![],
        vec![base.clone(), member("a", "192.0.2.17", 443)],
        vec![base.clone(), member("b", "2001:db8::17", 443)],
        (0..=MAX_TRANSPORT_POOL_MEMBERS)
            .map(|index| member(&index.to_string(), &format!("192.0.2.{}", index + 1), 443))
            .collect(),
    ] {
        assert_eq!(build(invalid), Err(ContractError::InvalidCollection));
    }
    let held = TransportMember::new(
        TransportMemberId::new("A").unwrap(),
        destination("2001:db8::17", 80),
        true,
    );
    let checked = build(vec![base.clone(), held.clone()]).unwrap();
    assert_eq!(checked.members(), &[base, held]);
    let endpoint = definition("app", checked, "app.example");
    assert!(endpoint.fixed_endpoint().is_none());
    assert_eq!(
        endpoint.paths()[0].endpoint().authority(),
        "[2001:db8::17]:443"
    );
    assert_eq!(
        endpoint.paths()[1].transport_member_id().unwrap().as_str(),
        "A"
    );
    assert_eq!(
        DirectEndpointDefinition::try_from(endpoint.paths()[0].clone()),
        Err(ContractError::InvalidContract)
    );
}

#[test]
fn monitor_paths_do_not_authorize_direct_or_unrelated_outer_members() {
    let transport = pool(
        "shared",
        vec![member("n1", "edge.one", 443), member("n2", "edge.two", 443)],
    );
    let a = definition("a", transport.clone(), "a.example");
    let b = definition("b", transport, "b.example");
    let routes = graph(
        vec![a.clone(), a.clone()],
        vec![
            outer("first", "affinity", a.clone()),
            outer("second", "balance", b.clone()),
            outer("third", "affinity", a.clone()),
        ],
    )
    .unwrap();
    assert!(routes.has_transport_paths());
    assert_eq!(routes.endpoint_count(), 2);
    assert_eq!(routes.path_count(), 4);
    for path in a.paths() {
        assert!(routes.contains_monitor_path(path));
        assert!(routes.contains(&Route::direct_endpoint(path.clone())));
        assert!(routes.contains(&selected("first", "affinity", path)));
        assert!(routes.contains(&selected("third", "affinity", path)));
        assert!(!routes.contains(&selected("second", "balance", path)));
        assert!(!routes.contains(&selected("first", "balance", path)));
    }
    for path in b.paths() {
        assert!(routes.contains_monitor_path(path));
        assert!(routes.contains(&selected("second", "balance", path)));
        assert!(!routes.contains(&Route::direct_endpoint(path.clone())));
        assert!(!routes.contains(&selected("first", "affinity", path)));
    }
}

#[test]
fn exact_child_binding_resists_independent_substitutions() {
    let path = |pool_id, member_id, host, port, authority| {
        definition(
            "app",
            pool(pool_id, vec![member(member_id, host, port)]),
            authority,
        )
    };
    let authorized = path("pool", "edge", "physical.test", 443, "app.example");
    let exact = &authorized.paths()[0];
    let fixed = DirectEndpointDefinition::fixed(
        exact.id().clone(),
        exact.endpoint().clone(),
        exact.transport(),
        exact.upstream_authority().cloned(),
    );
    let routes = graph(
        vec![authorized.clone()],
        vec![outer("models", "sticky", authorized.clone())],
    )
    .unwrap();
    let other_transport = DirectEndpointDefinition::pooled(
        authorized.id().clone(),
        authorized.transport_pool().unwrap().clone(),
        DirectEndpointTransport::Http,
        authorized.upstream_authority().unwrap().clone(),
    );
    for replacement in [
        fixed,
        other_transport,
        path("other", "edge", "physical.test", 443, "app.example"),
        path("pool", "other", "physical.test", 443, "app.example"),
        path("pool", "edge", "other.test", 443, "app.example"),
        path("pool", "edge", "physical.test", 8443, "app.example"),
        path("pool", "edge", "physical.test", 443, "other.example"),
    ] {
        let substituted = &replacement.paths()[0];
        assert!(!routes.contains_monitor_path(substituted));
        assert!(!routes.contains(&Route::direct_endpoint(substituted.clone())));
        assert!(!routes.contains(&selected("models", "sticky", substituted)));
        assert_eq!(
            graph(
                vec![authorized.clone()],
                vec![outer("models", "sticky", replacement)]
            )
            .unwrap_err(),
            ContractError::InvalidCollection,
        );
    }
    let other_endpoint = definition(
        "different",
        pool("pool", vec![member("edge", "other.test", 443)]),
        "other.example",
    );
    assert_eq!(
        graph(vec![authorized, other_endpoint], vec![]).unwrap_err(),
        ContractError::InvalidCollection
    );
}

#[test]
fn graph_bounds_count_physical_paths_once_per_logical_endpoint() {
    let transport = pool(
        "shared",
        (0..MAX_TRANSPORT_POOL_MEMBERS)
            .map(|n| member(&format!("edge-{n}"), &format!("192.0.2.{}", n + 1), 443))
            .collect(),
    );
    let mut direct: Vec<_> = (0..128)
        .map(|index| definition(&index.to_string(), transport.clone(), "app.example"))
        .collect();
    let outer = (0..MAX_TRANSPORT_POOLS)
        .map(|index| outer(&index.to_string(), "sticky", direct[0].clone()))
        .collect();
    let routes = graph(direct.clone(), outer).unwrap();
    assert_eq!(routes.path_count(), 4096);
    direct.push(definition("overflow", transport, "app.example"));
    assert_eq!(
        graph(direct, vec![]).unwrap_err(),
        ContractError::InvalidCollection
    );

    let too_many = (0..=MAX_TRANSPORT_POOLS)
        .map(|n| {
            definition(
                &n.to_string(),
                pool(&n.to_string(), vec![member("edge", "physical.test", 443)]),
                "app.example",
            )
        })
        .collect();
    assert_eq!(
        graph(too_many, vec![]).unwrap_err(),
        ContractError::InvalidCollection
    );
}
