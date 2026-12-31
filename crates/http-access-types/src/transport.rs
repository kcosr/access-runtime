//! Checked physical transports and immutable logical endpoint definitions.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use crate::{
    ContractError, DirectConnectEndpoint, DirectEndpointId, DirectEndpointTransport,
    DirectEndpointUpstreamAuthority, NamedDirectConnectEndpoint,
};

/// Maximum distinct transport pools in one activated generation.
pub const MAX_TRANSPORT_POOLS: usize = 256;
/// Maximum physical destinations for one transport pool.
pub const MAX_TRANSPORT_POOL_MEMBERS: usize = 32;
/// Maximum transport members across all pools in one generation.
pub const MAX_TRANSPORT_MEMBERS: usize = 4_096;

fn checked_transport_id(value: String) -> Result<Arc<str>, ContractError> {
    if !(1..=128).contains(&value.len())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(ContractError::InvalidIdentifier);
    }
    Ok(value.into())
}

/// Stable configured identity for a set of physical destinations.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TransportPoolId(Arc<str>);

impl TransportPoolId {
    /// Checks a case-sensitive transport pool ID.
    ///
    /// # Errors
    ///
    /// Rejects IDs outside 1–128 ASCII letters, digits, dots, hyphens and underscores.
    pub fn new(value: impl Into<String>) -> Result<Self, ContractError> {
        checked_transport_id(value.into()).map(Self)
    }

    /// Returns the checked identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for TransportPoolId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TransportPoolId")
            .field("byte_length", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// Stable identity for one physical destination within its transport pool.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TransportMemberId(Arc<str>);

impl TransportMemberId {
    /// Checks a case-sensitive transport member ID.
    ///
    /// # Errors
    ///
    /// Rejects IDs outside 1–128 ASCII letters, digits, dots, hyphens and underscores.
    pub fn new(value: impl Into<String>) -> Result<Self, ContractError> {
        checked_transport_id(value.into()).map(Self)
    }

    /// Returns the checked identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for TransportMemberId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TransportMemberId")
            .field("byte_length", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// One physical destination with a configured hold on new requests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportMember {
    id: TransportMemberId,
    endpoint: DirectConnectEndpoint,
    draining: bool,
}

impl TransportMember {
    /// Creates one member from a checked identifier and physical address.
    #[must_use]
    pub const fn new(
        id: TransportMemberId,
        endpoint: DirectConnectEndpoint,
        draining: bool,
    ) -> Self {
        Self {
            id,
            endpoint,
            draining,
        }
    }

    /// Returns the identity within this member's pool.
    #[must_use]
    pub const fn id(&self) -> &TransportMemberId {
        &self.id
    }

    /// Returns the exact canonical physical destination.
    #[must_use]
    pub const fn endpoint(&self) -> &DirectConnectEndpoint {
        &self.endpoint
    }

    /// Reports whether configuration excludes this member from new admissions.
    #[must_use]
    pub const fn draining(&self) -> bool {
        self.draining
    }
}

/// An immutable ordered set of physical destinations for round-robin admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportPool(Arc<TransportPoolData>);

#[derive(Debug, Eq, PartialEq)]
struct TransportPoolData {
    id: TransportPoolId,
    members: Box<[TransportMember]>,
    positions: BTreeMap<TransportMemberId, usize>,
}

impl TransportPool {
    /// Creates a bounded pool with unique IDs and canonical destinations.
    ///
    /// # Errors
    ///
    /// Rejects an empty or excessive list, duplicate IDs or repeated host/port pairs.
    pub fn new(id: TransportPoolId, members: Vec<TransportMember>) -> Result<Self, ContractError> {
        if members.is_empty() || members.len() > MAX_TRANSPORT_POOL_MEMBERS {
            return Err(ContractError::InvalidCollection);
        }
        let mut positions = BTreeMap::new();
        for (index, member) in members.iter().enumerate() {
            if positions.insert(member.id().clone(), index).is_some()
                || members[..index]
                    .iter()
                    .any(|previous| previous.endpoint() == member.endpoint())
            {
                return Err(ContractError::InvalidCollection);
            }
        }
        Ok(Self(Arc::new(TransportPoolData {
            id,
            members: members.into_boxed_slice(),
            positions,
        })))
    }

    /// Returns the identity of this transport pool.
    #[must_use]
    pub fn id(&self) -> &TransportPoolId {
        &self.0.id
    }

    /// Returns members in rotation order, including drained members.
    #[must_use]
    pub fn members(&self) -> &[TransportMember] {
        &self.0.members
    }
}

/// One named logical endpoint, shared by direct uses and ordinary pool members.
///
/// Only a fixed definition or a member of its checked transport pool can
/// produce a concrete forwarding or probe destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectEndpointDefinition(Arc<EndpointDestination>);

#[derive(Debug, Eq, PartialEq)]
enum EndpointDestination {
    Fixed(NamedDirectConnectEndpoint),
    Pooled {
        pool: TransportPool,
        paths: Box<[NamedDirectConnectEndpoint]>,
    },
}

impl DirectEndpointDefinition {
    /// Defines a fixed destination with an optional authority override.
    #[must_use]
    pub fn fixed(
        id: DirectEndpointId,
        endpoint: DirectConnectEndpoint,
        transport: DirectEndpointTransport,
        upstream_authority: Option<DirectEndpointUpstreamAuthority>,
    ) -> Self {
        Self(Arc::new(EndpointDestination::Fixed(
            NamedDirectConnectEndpoint::new(id, endpoint, transport, upstream_authority),
        )))
    }

    /// Defines destinations sharing an explicit application authority and transport.
    #[must_use]
    pub fn pooled(
        id: DirectEndpointId,
        pool: TransportPool,
        transport: DirectEndpointTransport,
        upstream_authority: DirectEndpointUpstreamAuthority,
    ) -> Self {
        let paths = pool
            .members()
            .iter()
            .zip(std::iter::repeat_n(
                (id, upstream_authority),
                pool.members().len(),
            ))
            .map(|(member, (id, authority))| {
                NamedDirectConnectEndpoint::for_member(
                    id,
                    pool.id().clone(),
                    member,
                    transport,
                    authority,
                )
            })
            .collect();
        Self(Arc::new(EndpointDestination::Pooled { pool, paths }))
    }

    /// Returns the stable logical endpoint identity.
    #[must_use]
    pub fn id(&self) -> &DirectEndpointId {
        self.paths()[0].id()
    }

    /// Returns the transport shared by all paths.
    #[must_use]
    pub fn transport(&self) -> DirectEndpointTransport {
        self.paths()[0].transport()
    }

    /// Returns the authority override shared by all paths.
    #[must_use]
    pub fn upstream_authority(&self) -> Option<&DirectEndpointUpstreamAuthority> {
        self.paths()[0].upstream_authority()
    }

    /// Returns the sole fixed capability, or none for any transport pool.
    #[must_use]
    pub fn fixed_endpoint(&self) -> Option<&NamedDirectConnectEndpoint> {
        match self.0.as_ref() {
            EndpointDestination::Fixed(endpoint) => Some(endpoint),
            EndpointDestination::Pooled { .. } => None,
        }
    }

    /// Returns the physical pool for an endpoint using transport selection.
    #[must_use]
    pub fn transport_pool(&self) -> Option<&TransportPool> {
        match self.0.as_ref() {
            EndpointDestination::Fixed(_) => None,
            EndpointDestination::Pooled { pool, .. } => Some(pool),
        }
    }

    /// Returns the fixed destination or all concrete paths in rotation order.
    #[must_use]
    pub fn paths(&self) -> &[NamedDirectConnectEndpoint] {
        match self.0.as_ref() {
            EndpointDestination::Fixed(endpoint) => std::slice::from_ref(endpoint),
            EndpointDestination::Pooled { paths, .. } => paths,
        }
    }

    pub(crate) fn contains(&self, endpoint: &NamedDirectConnectEndpoint) -> bool {
        match self.0.as_ref() {
            EndpointDestination::Fixed(fixed) => fixed == endpoint,
            EndpointDestination::Pooled { pool, paths } => endpoint
                .transport_member_id()
                .and_then(|id| pool.0.positions.get(id))
                .is_some_and(|&index| paths[index] == *endpoint),
        }
    }
}

impl TryFrom<NamedDirectConnectEndpoint> for DirectEndpointDefinition {
    type Error = ContractError;

    /// Promotes a fixed endpoint only. A selected transport path cannot define a pool.
    fn try_from(endpoint: NamedDirectConnectEndpoint) -> Result<Self, Self::Error> {
        if endpoint.transport_pool_id().is_some() {
            return Err(ContractError::InvalidContract);
        }
        Ok(Self(Arc::new(EndpointDestination::Fixed(endpoint))))
    }
}

#[cfg(test)]
mod tests;
