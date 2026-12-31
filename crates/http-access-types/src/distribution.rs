//! Checked endpoint-pool and distribution-policy contracts.

use std::fmt;
use std::num::{NonZeroU16, NonZeroU32};

use crate::{
    ContractError, DirectEndpointDefinition, DirectEndpointId, NamedDirectConnectEndpoint, StableId,
};

/// Maximum endpoint pools in one published generation.
pub const MAX_ENDPOINT_POOLS: usize = 256;
/// Maximum endpoint distribution policies in one published generation.
pub const MAX_ENDPOINT_DISTRIBUTION_POLICIES: usize = 256;
/// Maximum members in one endpoint pool.
pub const MAX_ENDPOINT_POOL_MEMBERS: usize = 64;
/// Maximum weight of one endpoint-pool member.
pub const MAX_ENDPOINT_MEMBER_WEIGHT: u16 = 100;
/// Maximum sum of member weights in one endpoint pool.
pub const MAX_ENDPOINT_POOL_WEIGHT_SUM: u16 = 4_096;
/// Maximum endpoint-pool member references in one published generation.
pub const MAX_ENDPOINT_POOL_MEMBER_REFERENCES: usize = 4_096;
/// Maximum cached affinity entries in one distribution policy.
pub const MAX_ENDPOINT_AFFINITY_CACHE_CAPACITY: u32 = 1_048_576;
/// Maximum cache idle TTL or drain grace in milliseconds.
pub const MAX_ENDPOINT_AFFINITY_DURATION_MS: u64 = 24 * 60 * 60 * 1_000;
const MIN_ENDPOINT_AFFINITY_IDLE_TTL_MS: u64 = 1_000;

/// Stable configured identity for one endpoint pool.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EndpointPoolId(StableId);

impl EndpointPoolId {
    /// Checks and owns an endpoint-pool identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidIdentifier`] for an invalid stable ID.
    pub fn new(value: impl Into<String>) -> Result<Self, ContractError> {
        StableId::new(value).map(Self)
    }

    /// Returns the checked identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for EndpointPoolId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EndpointPoolId")
            .field("byte_length", &self.as_str().len())
            .finish_non_exhaustive()
    }
}

/// Stable configured identity for one endpoint distribution policy.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EndpointDistributionPolicyId(StableId);

impl EndpointDistributionPolicyId {
    /// Checks and owns a distribution-policy identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidIdentifier`] for an invalid stable ID.
    pub fn new(value: impl Into<String>) -> Result<Self, ContractError> {
        StableId::new(value).map(Self)
    }

    /// Returns the checked identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for EndpointDistributionPolicyId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EndpointDistributionPolicyId")
            .field("byte_length", &self.as_str().len())
            .finish_non_exhaustive()
    }
}

/// Checked integer weight for one endpoint-pool member.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EndpointMemberWeight(NonZeroU16);

impl EndpointMemberWeight {
    /// Creates a member weight in the inclusive range `1..=100`.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidLimit`] for zero or an excessive weight.
    pub const fn new(value: u16) -> Result<Self, ContractError> {
        if value == 0 || value > MAX_ENDPOINT_MEMBER_WEIGHT {
            return Err(ContractError::InvalidLimit);
        }
        let Some(value) = NonZeroU16::new(value) else {
            return Err(ContractError::InvalidLimit);
        };
        Ok(Self(value))
    }

    /// Returns the exact positive integer weight.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

/// Behavior when a preferred pool member is unavailable.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum EndpointDistributionUnavailable {
    /// Walk the stable ranking and select the next eligible member.
    NextEligible,
    /// Reject affinity or cache hits whose preferred member is unavailable.
    Reject,
}

/// Exact versioned distribution algorithm and its checked parameters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EndpointDistributionPolicyKind {
    /// Stateless integer-ticket weighted rendezvous version 1.
    WeightedRendezvousV1,
    /// Bounded process-local load-aware affinity version 1.
    LoadAwareAffinityV1 {
        /// Maximum retained affinity assignments.
        cache_capacity: NonZeroU32,
        /// Idle-entry TTL in monotonic milliseconds.
        cache_idle_ttl_ms: u64,
        /// Compatible assignment drain grace in monotonic milliseconds.
        drain_grace_ms: u64,
    },
    /// Bounded process-local affinity with smooth weighted round-robin placement version 1.
    WeightedRoundRobinAffinityV1 {
        /// Maximum retained affinity assignments.
        cache_capacity: NonZeroU32,
        /// Idle-entry TTL in monotonic milliseconds.
        cache_idle_ttl_ms: u64,
        /// Compatible assignment drain grace in monotonic milliseconds.
        drain_grace_ms: u64,
    },
}

impl EndpointDistributionPolicyKind {
    /// Returns capacity, idle TTL in milliseconds and drain grace in milliseconds
    /// for a stateful policy. Stateless placement has no cache settings.
    #[must_use]
    pub const fn cache_settings(&self) -> Option<(NonZeroU32, u64, u64)> {
        match self {
            Self::WeightedRendezvousV1 => None,
            Self::LoadAwareAffinityV1 {
                cache_capacity,
                cache_idle_ttl_ms,
                drain_grace_ms,
            }
            | Self::WeightedRoundRobinAffinityV1 {
                cache_capacity,
                cache_idle_ttl_ms,
                drain_grace_ms,
            } => Some((*cache_capacity, *cache_idle_ttl_ms, *drain_grace_ms)),
        }
    }
}

/// One immutable named endpoint distribution policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointDistributionPolicy {
    id: EndpointDistributionPolicyId,
    unavailable: EndpointDistributionUnavailable,
    kind: EndpointDistributionPolicyKind,
}

impl EndpointDistributionPolicy {
    /// Creates the stateless weighted-rendezvous-v1 policy.
    #[must_use]
    pub const fn weighted_rendezvous_v1(
        id: EndpointDistributionPolicyId,
        unavailable: EndpointDistributionUnavailable,
    ) -> Self {
        Self {
            id,
            unavailable,
            kind: EndpointDistributionPolicyKind::WeightedRendezvousV1,
        }
    }

    /// Creates the bounded load-aware-affinity-v1 policy.
    ///
    /// # Errors
    ///
    /// Rejects a zero or excessive capacity, an idle TTL outside one second to
    /// 24 hours, or a drain grace above 24 hours.
    pub fn load_aware_affinity_v1(
        id: EndpointDistributionPolicyId,
        unavailable: EndpointDistributionUnavailable,
        cache_capacity: u32,
        cache_idle_ttl_ms: u64,
        drain_grace_ms: u64,
    ) -> Result<Self, ContractError> {
        Ok(Self {
            id,
            unavailable,
            kind: EndpointDistributionPolicyKind::LoadAwareAffinityV1 {
                cache_capacity: Self::checked_cache_capacity(
                    cache_capacity,
                    cache_idle_ttl_ms,
                    drain_grace_ms,
                )?,
                cache_idle_ttl_ms,
                drain_grace_ms,
            },
        })
    }

    /// Creates the bounded weighted-round-robin-affinity-v1 policy.
    ///
    /// # Errors
    ///
    /// Rejects a zero or excessive capacity, an idle TTL outside one second to
    /// 24 hours, or a drain grace above 24 hours.
    pub fn weighted_round_robin_affinity_v1(
        id: EndpointDistributionPolicyId,
        unavailable: EndpointDistributionUnavailable,
        cache_capacity: u32,
        cache_idle_ttl_ms: u64,
        drain_grace_ms: u64,
    ) -> Result<Self, ContractError> {
        Ok(Self {
            id,
            unavailable,
            kind: EndpointDistributionPolicyKind::WeightedRoundRobinAffinityV1 {
                cache_capacity: Self::checked_cache_capacity(
                    cache_capacity,
                    cache_idle_ttl_ms,
                    drain_grace_ms,
                )?,
                cache_idle_ttl_ms,
                drain_grace_ms,
            },
        })
    }

    fn checked_cache_capacity(
        cache_capacity: u32,
        cache_idle_ttl_ms: u64,
        drain_grace_ms: u64,
    ) -> Result<NonZeroU32, ContractError> {
        let capacity = NonZeroU32::new(cache_capacity).ok_or(ContractError::InvalidLimit)?;
        if cache_capacity > MAX_ENDPOINT_AFFINITY_CACHE_CAPACITY
            || !(MIN_ENDPOINT_AFFINITY_IDLE_TTL_MS..=MAX_ENDPOINT_AFFINITY_DURATION_MS)
                .contains(&cache_idle_ttl_ms)
            || drain_grace_ms > MAX_ENDPOINT_AFFINITY_DURATION_MS
        {
            return Err(ContractError::InvalidLimit);
        }
        Ok(capacity)
    }

    /// Returns the stable configured policy identity.
    #[must_use]
    pub const fn id(&self) -> &EndpointDistributionPolicyId {
        &self.id
    }

    /// Returns the exact unavailable-member behavior.
    #[must_use]
    pub const fn unavailable(&self) -> EndpointDistributionUnavailable {
        self.unavailable
    }

    /// Returns the exact versioned algorithm and parameters.
    #[must_use]
    pub const fn kind(&self) -> &EndpointDistributionPolicyKind {
        &self.kind
    }
}

/// One exact immutable endpoint-pool member.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointPoolMember {
    endpoint: DirectEndpointDefinition,
    weight: EndpointMemberWeight,
    draining: bool,
}

impl EndpointPoolMember {
    /// Creates one checked member from a logical endpoint definition.
    #[must_use]
    pub const fn new(
        endpoint: DirectEndpointDefinition,
        weight: EndpointMemberWeight,
        draining: bool,
    ) -> Self {
        Self {
            endpoint,
            weight,
            draining,
        }
    }

    /// Returns the logical endpoint definition.
    #[must_use]
    pub const fn endpoint(&self) -> &DirectEndpointDefinition {
        &self.endpoint
    }

    /// Returns the exact member weight.
    #[must_use]
    pub const fn weight(&self) -> EndpointMemberWeight {
        self.weight
    }

    /// Reports whether new assignments must exclude this member.
    #[must_use]
    pub const fn draining(&self) -> bool {
        self.draining
    }
}

/// One immutable bounded endpoint pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointPool {
    id: EndpointPoolId,
    distribution_policy: EndpointDistributionPolicy,
    members: Box<[EndpointPoolMember]>,
    endpoint_ids: std::collections::BTreeSet<DirectEndpointId>,
}

impl EndpointPool {
    /// Creates a nonempty bounded pool with unique endpoint IDs and bounded work.
    ///
    /// # Errors
    ///
    /// Rejects an empty or excessive member list, a duplicate endpoint ID, or
    /// a total member weight above 4096.
    pub fn new(
        id: EndpointPoolId,
        distribution_policy: EndpointDistributionPolicy,
        members: Vec<EndpointPoolMember>,
    ) -> Result<Self, ContractError> {
        if members.is_empty() || members.len() > MAX_ENDPOINT_POOL_MEMBERS {
            return Err(ContractError::InvalidCollection);
        }
        let mut endpoint_ids = std::collections::BTreeSet::new();
        let mut weight_sum = 0_u16;
        for member in &members {
            if !endpoint_ids.insert(member.endpoint().id().clone()) {
                return Err(ContractError::InvalidCollection);
            }
            weight_sum = weight_sum
                .checked_add(member.weight().get())
                .ok_or(ContractError::InvalidLimit)?;
        }
        if weight_sum > MAX_ENDPOINT_POOL_WEIGHT_SUM {
            return Err(ContractError::InvalidLimit);
        }
        Ok(Self {
            id,
            distribution_policy,
            members: members.into_boxed_slice(),
            endpoint_ids,
        })
    }

    /// Returns the stable pool identity.
    #[must_use]
    pub const fn id(&self) -> &EndpointPoolId {
        &self.id
    }

    /// Returns the exact named distribution-policy reference.
    #[must_use]
    pub const fn distribution_policy(&self) -> &EndpointDistributionPolicy {
        &self.distribution_policy
    }

    /// Returns members in authored order.
    #[must_use]
    pub const fn members(&self) -> &[EndpointPoolMember] {
        &self.members
    }

    pub(crate) fn contains_endpoint(&self, id: &DirectEndpointId) -> bool {
        self.endpoint_ids.contains(id)
    }

    /// Returns the checked sum of member weights.
    #[must_use]
    pub fn weight_sum(&self) -> u16 {
        self.members
            .iter()
            .map(|member| member.weight().get())
            .sum()
    }
}

/// Exact pool provenance and physical endpoint selected for one request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectedDirectEndpoint {
    pool_id: EndpointPoolId,
    distribution_policy_id: EndpointDistributionPolicyId,
    endpoint: NamedDirectConnectEndpoint,
}

impl SelectedDirectEndpoint {
    /// Creates one immutable selected endpoint. Pool membership is checked by
    /// the generation's [`crate::AllowedForwardingRoutes`].
    #[must_use]
    pub const fn new(
        pool_id: EndpointPoolId,
        distribution_policy_id: EndpointDistributionPolicyId,
        endpoint: NamedDirectConnectEndpoint,
    ) -> Self {
        Self {
            pool_id,
            distribution_policy_id,
            endpoint,
        }
    }

    /// Returns the exact selected pool identity.
    #[must_use]
    pub const fn pool_id(&self) -> &EndpointPoolId {
        &self.pool_id
    }

    /// Returns the exact selected distribution-policy identity.
    #[must_use]
    pub const fn distribution_policy_id(&self) -> &EndpointDistributionPolicyId {
        &self.distribution_policy_id
    }

    /// Returns the exact existing endpoint capability.
    #[must_use]
    pub const fn endpoint(&self) -> &NamedDirectConnectEndpoint {
        &self.endpoint
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use crate::{CanonicalHost, DirectConnectEndpoint, DirectEndpointId, DirectEndpointTransport};

    use super::*;

    fn endpoint(id: &str) -> NamedDirectConnectEndpoint {
        NamedDirectConnectEndpoint::new(
            DirectEndpointId::new(id).unwrap(),
            DirectConnectEndpoint::new(
                CanonicalHost::new("192.0.2.1").unwrap(),
                NonZeroU16::new(443).unwrap(),
            )
            .unwrap(),
            DirectEndpointTransport::Https,
            None,
        )
    }

    fn member(id: &str, weight: u16) -> EndpointPoolMember {
        EndpointPoolMember::new(
            DirectEndpointDefinition::try_from(endpoint(id)).unwrap(),
            EndpointMemberWeight::new(weight).unwrap(),
            false,
        )
    }

    #[test]
    fn pool_rejects_empty_duplicate_excess_and_weight_overflow() {
        let pool_id = || EndpointPoolId::new("pool").unwrap();
        let policy = || {
            EndpointDistributionPolicy::weighted_rendezvous_v1(
                EndpointDistributionPolicyId::new("policy").unwrap(),
                EndpointDistributionUnavailable::NextEligible,
            )
        };
        assert_eq!(
            EndpointPool::new(pool_id(), policy(), Vec::new()),
            Err(ContractError::InvalidCollection)
        );
        assert_eq!(
            EndpointPool::new(pool_id(), policy(), vec![member("a", 1), member("a", 2)]),
            Err(ContractError::InvalidCollection)
        );
        assert_eq!(
            EndpointPool::new(
                pool_id(),
                policy(),
                (0..=MAX_ENDPOINT_POOL_MEMBERS)
                    .map(|index| member(&format!("endpoint-{index}"), 1))
                    .collect(),
            ),
            Err(ContractError::InvalidCollection)
        );
        assert_eq!(
            EndpointMemberWeight::new(0),
            Err(ContractError::InvalidLimit)
        );
        assert_eq!(
            EndpointMemberWeight::new(MAX_ENDPOINT_MEMBER_WEIGHT + 1),
            Err(ContractError::InvalidLimit)
        );
    }

    #[test]
    fn distribution_policy_bounds_are_exact() {
        let id = || EndpointDistributionPolicyId::new("sessions").unwrap();
        let unavailable = EndpointDistributionUnavailable::NextEligible;
        assert_eq!(
            EndpointDistributionPolicy::weighted_rendezvous_v1(id(), unavailable)
                .kind()
                .cache_settings(),
            None
        );
        for create in [
            EndpointDistributionPolicy::load_aware_affinity_v1,
            EndpointDistributionPolicy::weighted_round_robin_affinity_v1,
        ] {
            for (capacity, ttl, grace) in [
                (1, 1_000, 0),
                (
                    MAX_ENDPOINT_AFFINITY_CACHE_CAPACITY,
                    MAX_ENDPOINT_AFFINITY_DURATION_MS,
                    MAX_ENDPOINT_AFFINITY_DURATION_MS,
                ),
            ] {
                let policy = create(id(), unavailable, capacity, ttl, grace).unwrap();
                assert_eq!(
                    policy.kind().cache_settings(),
                    Some((NonZeroU32::new(capacity).unwrap(), ttl, grace))
                );
            }
            for (capacity, ttl, grace) in [
                (0, 1_000, 0),
                (MAX_ENDPOINT_AFFINITY_CACHE_CAPACITY + 1, 1_000, 0),
                (1, 999, 0),
                (1, MAX_ENDPOINT_AFFINITY_DURATION_MS + 1, 0),
                (1, 1_000, MAX_ENDPOINT_AFFINITY_DURATION_MS + 1),
            ] {
                assert_eq!(
                    create(
                        id(),
                        EndpointDistributionUnavailable::Reject,
                        capacity,
                        ttl,
                        grace,
                    ),
                    Err(ContractError::InvalidLimit)
                );
            }
        }
    }
}
