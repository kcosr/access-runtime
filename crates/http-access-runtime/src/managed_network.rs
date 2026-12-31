use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use http_access_types::{ManagedNetworkPolicyBinding, ManagedNetworkPolicyRef, PolicyGeneration};

use crate::RuntimeError;

const MAX_ADDRESS_GRANTS: usize = 256;
const MAX_PROTECTED_ENDPOINTS: usize = 4_096;
const MAX_WILDCARD_LISTENER_PORTS: usize = 256;
const MAX_VALIDATED_ANSWER_SET: usize = 256;

/// Address families used by wildcard listener protection.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum IpFamily {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// Explicit non-global address classes that managed policy may grant.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum NetworkAddressClass {
    /// Private-use address space.
    Private,
    /// Loopback address space.
    Loopback,
    /// Link-local address space.
    LinkLocal,
    /// Shared carrier-grade NAT address space.
    Shared,
    /// Documentation-only address space.
    Documentation,
    /// Benchmark address space.
    Benchmark,
    /// Cloud or platform metadata address space.
    Metadata,
}

/// One canonical IP network grant.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct NetworkCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl NetworkCidr {
    /// Creates a canonical CIDR, normalizing IPv4-mapped IPv6 networks.
    ///
    /// # Errors
    ///
    /// Rejects an invalid prefix or an address with host bits set.
    pub fn new(network: IpAddr, prefix_len: u8) -> Result<Self, RuntimeError> {
        let (network, prefix_len) = normalize_cidr(network, prefix_len)?;
        if masked(network, prefix_len) != network {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self {
            network,
            prefix_len,
        })
    }

    /// Returns the canonical network address.
    #[must_use]
    pub const fn network(self) -> IpAddr {
        self.network
    }

    /// Returns the canonical prefix length.
    #[must_use]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }
}

/// One checked managed endpoint retaining IPv6 scope identity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ManagedEndpoint(SocketAddr);

impl ManagedEndpoint {
    /// Creates a checked endpoint and normalizes unscoped IPv4-mapped IPv6.
    ///
    /// # Errors
    ///
    /// Rejects port zero, wildcard, multicast, broadcast, IPv6 flow labels,
    /// invalid scope use, and unscoped IPv6 link-local endpoints.
    pub fn new(endpoint: SocketAddr) -> Result<Self, RuntimeError> {
        if endpoint.port() == 0 {
            return Err(RuntimeError::InvalidInput);
        }
        let endpoint = match endpoint {
            SocketAddr::V4(value) => SocketAddr::V4(value),
            SocketAddr::V6(value) => normalize_v6_endpoint(value)?,
        };
        if endpoint.ip().is_unspecified()
            || endpoint.ip().is_multicast()
            || endpoint.ip() == IpAddr::V4(Ipv4Addr::BROADCAST)
        {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self(endpoint))
    }

    /// Returns the normalized endpoint.
    #[must_use]
    pub const fn socket_addr(self) -> SocketAddr {
        self.0
    }
}

/// One explicit managed address grant.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AddressGrant {
    /// Grants one named non-global class.
    Class(NetworkAddressClass),
    /// Grants one canonical network.
    Cidr(NetworkCidr),
}

/// One wildcard listener port protected for an address family.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct WildcardListenerPort {
    family: IpFamily,
    port: u16,
}

impl WildcardListenerPort {
    /// Creates a nonzero wildcard listener port.
    ///
    /// # Errors
    ///
    /// Rejects port zero.
    pub const fn new(family: IpFamily, port: u16) -> Result<Self, RuntimeError> {
        if port == 0 {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self { family, port })
    }

    /// Returns the listener address family.
    #[must_use]
    pub const fn family(self) -> IpFamily {
        self.family
    }

    /// Returns the listener port.
    #[must_use]
    pub const fn port(self) -> u16 {
        self.port
    }
}

/// Immutable checked network policy for one managed generation.
pub struct ManagedNetworkPolicy {
    generation: PolicyGeneration,
    grants: Box<[AddressGrant]>,
    protected_endpoints: Box<[ManagedEndpoint]>,
    wildcard_listener_ports: Box<[WildcardListenerPort]>,
    binding: ManagedNetworkPolicyBinding,
}

impl ManagedNetworkPolicy {
    /// Creates one bounded canonical policy.
    ///
    /// # Errors
    ///
    /// Rejects oversized collections or duplicate entries.
    pub fn new(
        generation: PolicyGeneration,
        grants: Vec<AddressGrant>,
        protected_endpoints: Vec<ManagedEndpoint>,
        wildcard_listener_ports: Vec<WildcardListenerPort>,
    ) -> Result<Self, RuntimeError> {
        if grants.len() > MAX_ADDRESS_GRANTS
            || protected_endpoints.len() > MAX_PROTECTED_ENDPOINTS
            || wildcard_listener_ports.len() > MAX_WILDCARD_LISTENER_PORTS
        {
            return Err(RuntimeError::LimitExceeded);
        }
        let grants = canonical_unique(grants)?.into_boxed_slice();
        let protected_endpoints = canonical_unique(protected_endpoints)?.into_boxed_slice();
        let wildcard_listener_ports = canonical_unique(wildcard_listener_ports)?.into_boxed_slice();
        let binding = compute_policy_binding(
            generation,
            &grants,
            &protected_endpoints,
            &wildcard_listener_ports,
        );
        Ok(Self {
            generation,
            grants,
            protected_endpoints,
            wildcard_listener_ports,
            binding,
        })
    }

    /// Returns the generation this policy was compiled for.
    #[must_use]
    pub const fn generation(&self) -> PolicyGeneration {
        self.generation
    }

    /// Returns the number of explicit grants.
    #[must_use]
    pub const fn grant_count(&self) -> usize {
        self.grants.len()
    }

    /// Returns the number of exact protected endpoints.
    #[must_use]
    pub const fn protected_endpoint_count(&self) -> usize {
        self.protected_endpoints.len()
    }

    /// Returns the number of wildcard listener protections.
    #[must_use]
    pub const fn wildcard_listener_port_count(&self) -> usize {
        self.wildcard_listener_ports.len()
    }

    /// Returns the canonical binding for this exact policy material.
    #[must_use]
    pub const fn binding(&self) -> ManagedNetworkPolicyBinding {
        self.binding
    }

    pub(crate) fn validate_endpoint(
        &self,
        endpoint: SocketAddr,
        is_live_local: bool,
    ) -> Result<ManagedEndpoint, RuntimeError> {
        let endpoint = ManagedEndpoint::new(endpoint)?;
        if self.protected_endpoints.contains(&endpoint)
            || self.wildcard_listener_ports.iter().any(|listener| {
                listener.port() == endpoint.socket_addr().port()
                    && listener.family() == endpoint_family(endpoint.socket_addr())
                    && (endpoint.socket_addr().ip().is_loopback() || is_live_local)
            })
        {
            return Err(RuntimeError::ManagedProfileViolation);
        }

        let address = endpoint.socket_addr().ip();
        if let Some(class) = address_class(address) {
            if self.grants.iter().any(|grant| match grant {
                AddressGrant::Class(granted) => *granted == class,
                AddressGrant::Cidr(cidr) => cidr_contains(*cidr, address),
            }) {
                return Ok(endpoint);
            }
            return Err(RuntimeError::ManagedProfileViolation);
        }
        is_globally_routable(address)
            .then_some(endpoint)
            .ok_or(RuntimeError::ManagedProfileViolation)
    }

    pub(crate) fn validate_answer_set(
        &self,
        answers: &[SocketAddr],
        is_live_local: impl Fn(SocketAddr) -> bool,
    ) -> Result<Vec<ManagedEndpoint>, RuntimeError> {
        if answers.is_empty() {
            return Err(RuntimeError::InvalidInput);
        }
        if answers.len() > MAX_VALIDATED_ANSWER_SET {
            return Err(RuntimeError::LimitExceeded);
        }
        let mut validated = Vec::new();
        validated
            .try_reserve_exact(answers.len())
            .map_err(|_| RuntimeError::LimitExceeded)?;
        for &answer in answers {
            let endpoint = self.validate_endpoint(answer, is_live_local(answer))?;
            if !validated.contains(&endpoint) {
                validated.push(endpoint);
            }
        }
        Ok(validated)
    }
}

fn endpoint_family(endpoint: SocketAddr) -> IpFamily {
    match endpoint {
        SocketAddr::V4(_) => IpFamily::V4,
        SocketAddr::V6(_) => IpFamily::V6,
    }
}

fn address_class(address: IpAddr) -> Option<NetworkAddressClass> {
    if is_metadata(address) {
        return Some(NetworkAddressClass::Metadata);
    }
    match address {
        IpAddr::V4(address) if address.is_private() => Some(NetworkAddressClass::Private),
        IpAddr::V6(address) if address.is_unique_local() => Some(NetworkAddressClass::Private),
        address if address.is_loopback() => Some(NetworkAddressClass::Loopback),
        IpAddr::V4(address) if address.is_link_local() => Some(NetworkAddressClass::LinkLocal),
        IpAddr::V6(address) if address.is_unicast_link_local() => {
            Some(NetworkAddressClass::LinkLocal)
        }
        IpAddr::V4(address) if ipv4_in(address, Ipv4Addr::new(100, 64, 0, 0), 10) => {
            Some(NetworkAddressClass::Shared)
        }
        address if is_documentation(address) => Some(NetworkAddressClass::Documentation),
        address if is_benchmark(address) => Some(NetworkAddressClass::Benchmark),
        _ => None,
    }
}

fn is_globally_routable(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let octets = address.octets();
            let globally_reachable_protocol_assignment =
                address == Ipv4Addr::new(192, 0, 0, 9) || address == Ipv4Addr::new(192, 0, 0, 10);
            octets[0] != 0
                && octets[0] < 224
                && (globally_reachable_protocol_assignment
                    || !ipv4_in(address, Ipv4Addr::new(192, 0, 0, 0), 24))
                && !ipv4_in(address, Ipv4Addr::new(192, 88, 99, 0), 24)
                && !ipv4_in(address, Ipv4Addr::new(240, 0, 0, 0), 4)
        }
        IpAddr::V6(address) => {
            let value = u128::from(address);
            let global_unicast = value >> 125 == 0b001;
            global_unicast
                && !ipv6_in(address, Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23)
                && !ipv6_in(address, Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16)
                && !ipv6_in(address, Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0), 16)
        }
    }
}

fn is_metadata(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address == Ipv4Addr::new(169, 254, 169, 254)
                || address == Ipv4Addr::new(169, 254, 170, 2)
                || address == Ipv4Addr::new(100, 100, 100, 200)
        }
        IpAddr::V6(address) => address == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
    }
}

fn is_documentation(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            ipv4_in(address, Ipv4Addr::new(192, 0, 2, 0), 24)
                || ipv4_in(address, Ipv4Addr::new(198, 51, 100, 0), 24)
                || ipv4_in(address, Ipv4Addr::new(203, 0, 113, 0), 24)
        }
        IpAddr::V6(address) => {
            masked(IpAddr::V6(address), 32)
                == IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0))
                || ipv6_in(address, Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20)
        }
    }
}

fn is_benchmark(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => ipv4_in(address, Ipv4Addr::new(198, 18, 0, 0), 15),
        IpAddr::V6(address) => {
            masked(IpAddr::V6(address), 48)
                == IpAddr::V6(Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0))
        }
    }
}

fn ipv4_in(address: Ipv4Addr, network: Ipv4Addr, prefix_len: u8) -> bool {
    masked(IpAddr::V4(address), prefix_len) == IpAddr::V4(network)
}

fn ipv6_in(address: Ipv6Addr, network: Ipv6Addr, prefix_len: u8) -> bool {
    masked(IpAddr::V6(address), prefix_len) == IpAddr::V6(network)
}

fn cidr_contains(cidr: NetworkCidr, address: IpAddr) -> bool {
    match (cidr.network(), address) {
        (IpAddr::V4(network), IpAddr::V4(address)) => {
            masked(IpAddr::V4(address), cidr.prefix_len()) == IpAddr::V4(network)
        }
        (IpAddr::V6(network), IpAddr::V6(address)) => {
            masked(IpAddr::V6(address), cidr.prefix_len()) == IpAddr::V6(network)
        }
        _ => false,
    }
}

/// One snapshot-bound managed network policy registration.
pub struct ManagedNetworkPolicyRegistration {
    pub(crate) reference: ManagedNetworkPolicyRef,
    pub(crate) policy: ManagedNetworkPolicy,
}

impl ManagedNetworkPolicyRegistration {
    /// Binds checked policy material to one exact snapshot reference.
    ///
    /// # Errors
    ///
    /// Rejects a reference whose material binding does not match `policy`.
    pub fn new(
        reference: ManagedNetworkPolicyRef,
        policy: ManagedNetworkPolicy,
    ) -> Result<Self, RuntimeError> {
        if reference.binding() != policy.binding() {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Self { reference, policy })
    }
}

fn compute_policy_binding(
    generation: PolicyGeneration,
    grants: &[AddressGrant],
    protected_endpoints: &[ManagedEndpoint],
    wildcard_listener_ports: &[WildcardListenerPort],
) -> ManagedNetworkPolicyBinding {
    let mut encoded = Vec::new();
    encoded.extend_from_slice(b"access-runtime/managed-network-policy-binding/v1\0");
    encoded.extend_from_slice(&generation.get().to_be_bytes());
    push_len(&mut encoded, grants.len());
    for grant in grants {
        match grant {
            AddressGrant::Class(class) => {
                encoded.push(0);
                encoded.push(match class {
                    NetworkAddressClass::Private => 0,
                    NetworkAddressClass::Loopback => 1,
                    NetworkAddressClass::LinkLocal => 2,
                    NetworkAddressClass::Shared => 3,
                    NetworkAddressClass::Documentation => 4,
                    NetworkAddressClass::Benchmark => 5,
                    NetworkAddressClass::Metadata => 6,
                });
            }
            AddressGrant::Cidr(cidr) => {
                encoded.push(1);
                push_ip(&mut encoded, cidr.network());
                encoded.push(cidr.prefix_len());
            }
        }
    }
    push_len(&mut encoded, protected_endpoints.len());
    for endpoint in protected_endpoints {
        match endpoint.socket_addr() {
            SocketAddr::V4(value) => {
                encoded.push(0);
                encoded.extend_from_slice(&value.ip().octets());
                encoded.extend_from_slice(&value.port().to_be_bytes());
            }
            SocketAddr::V6(value) => {
                encoded.push(1);
                encoded.extend_from_slice(&value.ip().octets());
                encoded.extend_from_slice(&value.port().to_be_bytes());
                encoded.extend_from_slice(&value.scope_id().to_be_bytes());
            }
        }
    }
    push_len(&mut encoded, wildcard_listener_ports.len());
    for listener in wildcard_listener_ports {
        encoded.push(match listener.family() {
            IpFamily::V4 => 0,
            IpFamily::V6 => 1,
        });
        encoded.extend_from_slice(&listener.port().to_be_bytes());
    }
    ManagedNetworkPolicyBinding::compute(&encoded)
}

fn push_len(encoded: &mut Vec<u8>, len: usize) {
    encoded.extend_from_slice(
        &u32::try_from(len)
            .expect("policy bounds fit u32")
            .to_be_bytes(),
    );
}

fn push_ip(encoded: &mut Vec<u8>, address: IpAddr) {
    match address {
        IpAddr::V4(value) => {
            encoded.push(0);
            encoded.extend_from_slice(&value.octets());
        }
        IpAddr::V6(value) => {
            encoded.push(1);
            encoded.extend_from_slice(&value.octets());
        }
    }
}

fn canonical_unique<T: Ord>(values: Vec<T>) -> Result<Vec<T>, RuntimeError> {
    let original_len = values.len();
    let values = values.into_iter().collect::<BTreeSet<_>>();
    if values.len() != original_len {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(values.into_iter().collect())
}

fn normalize_cidr(network: IpAddr, prefix_len: u8) -> Result<(IpAddr, u8), RuntimeError> {
    match network {
        IpAddr::V4(_) if prefix_len <= 32 => Ok((network, prefix_len)),
        IpAddr::V6(value) => {
            if let Some(mapped) = value.to_ipv4_mapped() {
                if prefix_len < 96 {
                    return Err(RuntimeError::InvalidInput);
                }
                Ok((IpAddr::V4(mapped), prefix_len - 96))
            } else if prefix_len <= 128 {
                Ok((network, prefix_len))
            } else {
                Err(RuntimeError::InvalidInput)
            }
        }
        IpAddr::V4(_) => Err(RuntimeError::InvalidInput),
    }
}

fn masked(address: IpAddr, prefix_len: u8) -> IpAddr {
    match address {
        IpAddr::V4(value) => {
            let bits = u32::from(value);
            let mask = if prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - prefix_len)
            };
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(value) => {
            let bits = u128::from(value);
            let mask = if prefix_len == 0 {
                0
            } else {
                u128::MAX << (128 - prefix_len)
            };
            IpAddr::V6((bits & mask).into())
        }
    }
}

fn normalize_v6_endpoint(value: SocketAddrV6) -> Result<SocketAddr, RuntimeError> {
    if value.flowinfo() != 0 {
        return Err(RuntimeError::InvalidInput);
    }
    if let Some(mapped) = value.ip().to_ipv4_mapped() {
        if value.scope_id() != 0 {
            return Err(RuntimeError::InvalidInput);
        }
        return Ok(SocketAddr::new(IpAddr::V4(mapped), value.port()));
    }
    let link_local = value.ip().is_unicast_link_local();
    if (link_local && value.scope_id() == 0) || (!link_local && value.scope_id() != 0) {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(SocketAddr::V6(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV4};

    #[test]
    fn cidrs_are_canonical_and_mapped_networks_normalize() {
        let mapped = NetworkCidr::new("::ffff:192.0.2.0".parse().unwrap(), 120).unwrap();
        assert_eq!(mapped.network(), "192.0.2.0".parse::<IpAddr>().unwrap());
        assert_eq!(mapped.prefix_len(), 24);
        assert_eq!(
            NetworkCidr::new("::ffff:0.0.0.0".parse().unwrap(), 96)
                .unwrap()
                .prefix_len(),
            0
        );
        assert_eq!(
            NetworkCidr::new("::ffff:192.0.2.1".parse().unwrap(), 128)
                .unwrap()
                .prefix_len(),
            32
        );
        assert_eq!(
            NetworkCidr::new("192.0.2.1".parse().unwrap(), 24),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(
            NetworkCidr::new("::ffff:192.0.2.0".parse().unwrap(), 95),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(
            NetworkCidr::new("::ffff:192.0.2.1".parse().unwrap(), 120),
            Err(RuntimeError::InvalidInput)
        );
    }

    #[test]
    fn endpoints_preserve_valid_scope_and_normalize_mapped_ipv4() {
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            "::ffff:192.0.2.10".parse().unwrap(),
            443,
            0,
            0,
        ));
        assert_eq!(
            ManagedEndpoint::new(mapped).unwrap().socket_addr(),
            SocketAddr::V4(SocketAddrV4::new("192.0.2.10".parse().unwrap(), 443))
        );
        let scoped = SocketAddr::V6(SocketAddrV6::new(
            "fe80::1".parse::<Ipv6Addr>().unwrap(),
            443,
            0,
            3,
        ));
        assert_eq!(ManagedEndpoint::new(scoped).unwrap().socket_addr(), scoped);
        assert_eq!(
            ManagedEndpoint::new("[fe80::1]:443".parse().unwrap()),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(
            ManagedEndpoint::new(SocketAddr::V6(SocketAddrV6::new(
                "2606:4700:4700::1111".parse().unwrap(),
                443,
                1,
                0,
            ))),
            Err(RuntimeError::InvalidInput)
        );
        for endpoint in [
            "0.0.0.0:443",
            "[::]:443",
            "224.0.0.1:443",
            "[ff02::1]:443",
            "[ff02::1%3]:443",
            "255.255.255.255:443",
        ] {
            assert_eq!(
                ManagedEndpoint::new(endpoint.parse().unwrap()),
                Err(RuntimeError::InvalidInput),
                "{endpoint}"
            );
        }
        assert_eq!(
            WildcardListenerPort::new(IpFamily::V4, 443).unwrap().port(),
            443
        );
    }

    #[test]
    fn policy_rejects_duplicates_and_bounds() {
        let generation = PolicyGeneration::new(1).unwrap();
        assert!(matches!(
            ManagedNetworkPolicy::new(
                generation,
                vec![
                    AddressGrant::Class(NetworkAddressClass::Private),
                    AddressGrant::Class(NetworkAddressClass::Private),
                ],
                Vec::new(),
                Vec::new(),
            ),
            Err(RuntimeError::InvalidInput)
        ));
        assert!(matches!(
            ManagedNetworkPolicy::new(
                generation,
                vec![AddressGrant::Class(NetworkAddressClass::Private); MAX_ADDRESS_GRANTS + 1],
                Vec::new(),
                Vec::new(),
            ),
            Err(RuntimeError::LimitExceeded)
        ));

        let native_cidr = NetworkCidr::new("192.0.2.0".parse().unwrap(), 24).unwrap();
        let mapped_cidr = NetworkCidr::new("::ffff:192.0.2.0".parse().unwrap(), 120).unwrap();
        assert!(matches!(
            ManagedNetworkPolicy::new(
                generation,
                vec![
                    AddressGrant::Cidr(native_cidr),
                    AddressGrant::Cidr(mapped_cidr)
                ],
                Vec::new(),
                Vec::new(),
            ),
            Err(RuntimeError::InvalidInput)
        ));

        let native_endpoint = ManagedEndpoint::new("192.0.2.10:443".parse().unwrap()).unwrap();
        let mapped_endpoint =
            ManagedEndpoint::new("[::ffff:192.0.2.10]:443".parse().unwrap()).unwrap();
        assert!(matches!(
            ManagedNetworkPolicy::new(
                generation,
                Vec::new(),
                vec![native_endpoint, mapped_endpoint],
                Vec::new(),
            ),
            Err(RuntimeError::InvalidInput)
        ));

        let wildcard = WildcardListenerPort::new(IpFamily::V6, 8881).unwrap();
        assert!(matches!(
            ManagedNetworkPolicy::new(generation, Vec::new(), Vec::new(), vec![wildcard, wildcard],),
            Err(RuntimeError::InvalidInput)
        ));
    }

    #[test]
    fn policy_binding_is_canonical_and_content_sensitive() {
        let generation = PolicyGeneration::new(7).unwrap();
        let private = AddressGrant::Class(NetworkAddressClass::Private);
        let documentation = AddressGrant::Class(NetworkAddressClass::Documentation);
        let first = ManagedNetworkPolicy::new(
            generation,
            vec![private, documentation],
            vec![ManagedEndpoint::new("192.0.2.10:443".parse().unwrap()).unwrap()],
            vec![WildcardListenerPort::new(IpFamily::V6, 8881).unwrap()],
        )
        .unwrap();
        let reordered = ManagedNetworkPolicy::new(
            generation,
            vec![documentation, private],
            vec![ManagedEndpoint::new("192.0.2.10:443".parse().unwrap()).unwrap()],
            vec![WildcardListenerPort::new(IpFamily::V6, 8881).unwrap()],
        )
        .unwrap();
        let widened = ManagedNetworkPolicy::new(
            generation,
            vec![
                documentation,
                private,
                AddressGrant::Class(NetworkAddressClass::Loopback),
            ],
            vec![ManagedEndpoint::new("192.0.2.10:443".parse().unwrap()).unwrap()],
            vec![WildcardListenerPort::new(IpFamily::V6, 8881).unwrap()],
        )
        .unwrap();
        assert_eq!(first.binding(), reordered.binding());
        assert_ne!(first.binding(), widened.binding());
    }

    #[test]
    fn policy_allows_global_default_and_exact_non_global_grants() {
        let generation = PolicyGeneration::new(1).unwrap();
        let cases = [
            (NetworkAddressClass::Private, "10.1.2.3:443"),
            (NetworkAddressClass::Loopback, "127.0.0.1:443"),
            (NetworkAddressClass::LinkLocal, "169.254.1.2:443"),
            (NetworkAddressClass::Shared, "100.64.1.2:443"),
            (NetworkAddressClass::Documentation, "192.0.2.10:443"),
            (NetworkAddressClass::Benchmark, "198.18.1.2:443"),
            (NetworkAddressClass::Metadata, "169.254.169.254:443"),
        ];
        let global =
            ManagedNetworkPolicy::new(generation, Vec::new(), Vec::new(), Vec::new()).unwrap();
        assert!(
            global
                .validate_endpoint("8.8.8.8:443".parse().unwrap(), false)
                .is_ok()
        );
        assert!(
            global
                .validate_endpoint("[2606:4700:4700::1111]:443".parse().unwrap(), false)
                .is_ok()
        );
        for (class, endpoint) in cases {
            let policy = ManagedNetworkPolicy::new(
                generation,
                vec![AddressGrant::Class(class)],
                Vec::new(),
                Vec::new(),
            )
            .unwrap();
            assert!(
                policy
                    .validate_endpoint(endpoint.parse().unwrap(), false)
                    .is_ok(),
                "{class:?} did not grant {endpoint}"
            );
            assert!(
                global
                    .validate_endpoint(endpoint.parse().unwrap(), false)
                    .is_err(),
                "ungranted {endpoint} was accepted"
            );
        }

        let cidr = ManagedNetworkPolicy::new(
            generation,
            vec![AddressGrant::Cidr(
                NetworkCidr::new("10.20.0.0".parse().unwrap(), 16).unwrap(),
            )],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        assert!(
            cidr.validate_endpoint("10.20.1.2:443".parse().unwrap(), false)
                .is_ok()
        );
        assert!(
            cidr.validate_endpoint("10.21.1.2:443".parse().unwrap(), false)
                .is_err()
        );
    }

    #[test]
    fn mapped_literal_and_whole_answer_set_policy_are_identical() {
        let policy = ManagedNetworkPolicy::new(
            PolicyGeneration::new(1).unwrap(),
            vec![AddressGrant::Class(NetworkAddressClass::Documentation)],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let native = "192.0.2.10:443".parse().unwrap();
        let mapped = "[::ffff:192.0.2.10]:443".parse().unwrap();
        assert_eq!(
            policy.validate_endpoint(native, false).unwrap(),
            policy.validate_endpoint(mapped, false).unwrap()
        );
        assert_eq!(
            policy
                .validate_answer_set(&[native, mapped], |_| false)
                .unwrap(),
            vec![ManagedEndpoint::new(native).unwrap()]
        );
        assert!(
            policy
                .validate_answer_set(&[native, "10.0.0.1:443".parse().unwrap()], |_| false)
                .is_err()
        );
    }

    #[test]
    fn invalid_and_protected_endpoints_override_every_grant() {
        let policy = ManagedNetworkPolicy::new(
            PolicyGeneration::new(1).unwrap(),
            vec![
                AddressGrant::Class(NetworkAddressClass::Loopback),
                AddressGrant::Class(NetworkAddressClass::Private),
                AddressGrant::Class(NetworkAddressClass::Documentation),
                AddressGrant::Cidr(NetworkCidr::new("0.0.0.0".parse().unwrap(), 0).unwrap()),
            ],
            vec![ManagedEndpoint::new("192.0.2.10:443".parse().unwrap()).unwrap()],
            vec![WildcardListenerPort::new(IpFamily::V4, 8443).unwrap()],
        )
        .unwrap();
        for endpoint in ["0.0.0.1:443", "240.0.0.1:443", "224.0.0.1:443"] {
            assert!(
                policy
                    .validate_endpoint(endpoint.parse().unwrap(), false)
                    .is_err(),
                "invalid endpoint {endpoint} was granted"
            );
        }
        assert!(
            policy
                .validate_endpoint("192.0.2.10:443".parse().unwrap(), false)
                .is_err()
        );
        assert!(
            policy
                .validate_endpoint("127.0.0.1:8443".parse().unwrap(), false)
                .is_err()
        );
        assert!(
            policy
                .validate_endpoint("10.1.2.3:8443".parse().unwrap(), true)
                .is_err()
        );
        assert!(
            policy
                .validate_endpoint("10.1.2.3:8443".parse().unwrap(), false)
                .is_ok()
        );
    }
}
