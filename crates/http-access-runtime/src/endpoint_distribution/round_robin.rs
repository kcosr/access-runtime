//! Fixed smooth weighted order for new pins. The per-pool cache owns the
//! mutable positions, so picking a candidate has no scheduling side effects.

use http_access_types::{
    DirectEndpointId, EndpointDistributionPolicyKind, EndpointDistributionUnavailable,
    EndpointPool, HttpProtocol,
};
use sha2::{Digest, Sha256};

use super::{
    AffinityCachePolicy, DistributionMember, EndpointDistributionError as Error, UnavailablePolicy,
};

pub(super) struct Schedule {
    members: Box<[(DirectEndpointId, u8)]>,
    pub(super) policy: AffinityCachePolicy,
    slots: Box<[u8]>,
    initial: [usize; 2],
}

pub(super) struct Candidate<'a> {
    pub member: DistributionMember<'a>,
    pub rank: usize,
    pub cursors: Option<[usize; 2]>,
}

impl Schedule {
    pub(super) fn new(pool: &EndpointPool, seed: [u8; 16]) -> Result<Self, Error> {
        let policy = pool.distribution_policy();
        let EndpointDistributionPolicyKind::WeightedRoundRobinAffinityV1 {
            cache_capacity,
            cache_idle_ttl_ms,
            drain_grace_ms,
        } = policy.kind()
        else {
            return Err(Error::InvalidInput);
        };
        let policy = AffinityCachePolicy {
            capacity: usize::try_from(cache_capacity.get()).map_err(|_| Error::InvalidInput)?,
            idle_ttl_millis: *cache_idle_ttl_ms,
            drain_grace_millis: *drain_grace_ms,
            unavailable: match policy.unavailable() {
                EndpointDistributionUnavailable::NextEligible => UnavailablePolicy::NextEligible,
                EndpointDistributionUnavailable::Reject => UnavailablePolicy::Reject,
            },
        };
        let mut members = Vec::with_capacity(pool.members().len());
        for member in pool.members() {
            let weight = u8::try_from(member.weight().get()).map_err(|_| Error::InvalidInput)?;
            members.push((member.endpoint().id().clone(), weight));
        }
        members.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let weights = members.iter().map(|(_, w)| *w).collect::<Vec<_>>();
        let slots = smooth_order(&weights)?;
        let initial = [1_u8, 2].map(|protocol| {
            let mut hash = Sha256::new();
            hash.update(b"endpoint-pin-rotation:v1\0");
            hash.update(seed);
            hash.update([protocol]);
            hash.update(pool.id().as_str().as_bytes());
            let digest = hash.finalize();
            let start = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
            start as usize % slots.len()
        });
        Ok(Self {
            members: members.into_boxed_slice(),
            policy,
            slots,
            initial,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.members.len()
    }

    pub(super) fn contains(&self, id: &DirectEndpointId) -> bool {
        self.members
            .binary_search_by(|(member, _)| member.cmp(id))
            .is_ok()
    }

    pub(super) fn compatible(&self, other: &Self) -> bool {
        self.members == other.members && self.policy == other.policy
    }

    pub(super) fn bind<'a>(
        &self,
        members: &[DistributionMember<'a>],
        policy: AffinityCachePolicy,
    ) -> Result<Vec<DistributionMember<'a>>, Error> {
        if self.policy != policy || self.members.len() != members.len() {
            return Err(Error::InvalidInput);
        }
        let mut ordered = members.to_vec();
        ordered.sort_unstable_by_key(|m| m.endpoint_id);
        if !ordered
            .iter()
            .zip(&self.members)
            .all(|(m, (id, w))| m.endpoint_id == id && m.weight == *w)
        {
            return Err(Error::InvalidInput);
        }
        Ok(ordered)
    }

    pub(super) fn choose<'a>(
        &self,
        members: &[DistributionMember<'a>],
        cursors: Option<[usize; 2]>,
        protocol: HttpProtocol,
        failed_hit: Option<&DirectEndpointId>,
        mut reserve: impl FnMut(DistributionMember<'a>) -> Result<bool, Error>,
    ) -> Result<Option<Candidate<'a>>, Error> {
        let index = match protocol {
            HttpProtocol::Http1 => 0,
            HttpProtocol::Http2 => 1,
        };
        let mut next = cursors.unwrap_or(self.initial);
        let mut seen = 0_u64;
        let mut rank = 0;
        if let Some(id) = failed_hit {
            let i = members
                .binary_search_by_key(&id, |m| m.endpoint_id)
                .map_err(|_| Error::InvalidInput)?;
            seen |= 1_u64 << i;
            rank = 1;
        }
        for offset in 0..self.slots.len() {
            if rank == members.len() {
                break;
            }
            let slot = (next[index] + offset) % self.slots.len();
            let i = self.slots[slot];
            let bit = 1_u64 << i;
            if seen & bit != 0 {
                continue;
            }
            seen |= bit;
            let member = members[usize::from(i)];
            if reserve(member)? {
                next[index] = (slot + 1) % self.slots.len();
                return Ok(Some(Candidate {
                    member,
                    rank,
                    cursors: Some(next),
                }));
            }
            rank += 1;
        }
        Ok(None)
    }
}

fn gcd(mut a: u8, mut b: u8) -> u8 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

// EndpointPool already bounds the member count to 64 and the weight sum to
// 4096. Each step charges the sum to the winner, keeping total credit zero.
fn smooth_order(weights: &[u8]) -> Result<Box<[u8]>, Error> {
    let divisor = weights
        .iter()
        .copied()
        .reduce(gcd)
        .ok_or(Error::InvalidInput)?;
    let weights: Vec<i32> = weights.iter().map(|w| i32::from(*w / divisor)).collect();
    let total = weights.iter().sum::<i32>();
    let mut credits = vec![0_i32; weights.len()];
    let mut slots = Vec::new();
    for _ in 0..total {
        let mut best = 0;
        for (i, w) in weights.iter().enumerate() {
            credits[i] += w;
            // Stable endpoint ID order resolves equal credits.
            if credits[i] > credits[best] {
                best = i;
            }
        }
        credits[best] -= total;
        slots.push(u8::try_from(best).map_err(|_| Error::InvalidInput)?);
    }
    // Zero ending credit for each member also proves exact slot counts.
    if credits.iter().any(|&v| v != 0) {
        return Err(Error::InvalidInput);
    }
    Ok(slots.into_boxed_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smooth_cycle_resolves_ties_and_reduces_common_factors() {
        assert_eq!(&*smooth_order(&[1, 1, 1, 1]).unwrap(), &[0, 1, 2, 3]);
        assert_eq!(&*smooth_order(&[10, 5]).unwrap(), &[0, 1, 0]);
        assert_eq!(&*smooth_order(&[100]).unwrap(), &[0]);
        assert_eq!(&*smooth_order(&[5, 1, 1]).unwrap(), &[0, 0, 1, 0, 2, 0, 0]);
    }

    #[test]
    fn maximum_cycle_uses_every_member_in_exact_proportion() {
        let mut weights = [64; 64];
        weights[0] = 100;
        weights[63] = 1;
        weights[2] = 91;
        let cycle = smooth_order(&weights).unwrap();
        assert_eq!(cycle.len(), 4096);
        let mut counts = [0_u8; 64];
        for &i in &cycle {
            counts[usize::from(i)] += 1;
        }
        assert_eq!(counts, weights);
        let ids: Vec<_> = (0..64)
            .map(|i| DirectEndpointId::new(format!("node-{i:02}")).unwrap())
            .collect();
        let members: Vec<_> = ids
            .iter()
            .zip(weights)
            .map(|(endpoint_id, weight)| DistributionMember {
                endpoint_id,
                weight,
                draining_since: None,
            })
            .collect();
        // Start immediately after the only slot for the last member.
        let start = (cycle.iter().position(|i| *i == 63).unwrap() + 1) % cycle.len();
        let schedule = Schedule {
            members: ids.iter().cloned().zip(weights).collect(),
            policy: AffinityCachePolicy {
                capacity: 1,
                idle_ttl_millis: 1000,
                drain_grace_millis: 0,
                unavailable: UnavailablePolicy::NextEligible,
            },
            slots: cycle,
            initial: [start, 0],
        };
        for allow_last in [false, true] {
            let mut visits = [0_u8; 64];
            let choice = schedule
                .choose(&members, None, HttpProtocol::Http1, None, |m| {
                    let i = ids.binary_search(m.endpoint_id).unwrap();
                    visits[i] += 1;
                    Ok(allow_last && i == 63)
                })
                .unwrap();
            assert_eq!(visits, [1; 64]);
            assert_eq!(choice.is_some(), allow_last);
            if let Some(choice) = choice {
                assert_eq!(choice.rank, 63);
                assert_eq!(choice.cursors, Some([start, 0]));
            }
        }
    }
}
