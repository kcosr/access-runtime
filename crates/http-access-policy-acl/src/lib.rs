//! Product-neutral ACL evaluation over canonical HTTP access facts.
//!
//! This crate deliberately owns no configuration, provider, or product action
//! types. Callers compile those concerns into checked predicates, opaque action
//! references, and a generic effect value.
//!
//! Delegate state cannot be cloned or inspected for staged effects:
//!
//! ```compile_fail
//! use http_access_policy_acl::DelegateMatch;
//! fn requires_clone<T: Clone>() {}
//! requires_clone::<DelegateMatch<()>>();
//! ```
//!
//! ```compile_fail
//! use http_access_policy_acl::DelegateMatch;
//! fn staged<E>(value: &DelegateMatch<E>) -> &E { &value.effects }
//! ```
//!
//! Delegation cursors and snapshots are local, consuming capabilities rather
//! than cloneable or serialized continuation tokens:
//!
//! ```compile_fail
//! use http_access_policy_acl::RuleCursor;
//! fn requires_clone<T: Clone>() {}
//! requires_clone::<RuleCursor>();
//! ```
//!
//! ```compile_fail
//! use http_access_policy_acl::{RuleCursor, TrafficPolicySnapshot};
//! fn requires_serialize<T: serde::Serialize>() {}
//! requires_serialize::<RuleCursor>();
//! requires_serialize::<TrafficPolicySnapshot<()>>();
//! ```

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use access_execution_context::ExecutionContext;
use access_identity::{IdentityContext, IdentityState, IdentitySubject};
use http_access_types::{
    BodyObservation, BodyRepresentation, DecisionProvenance, DecisionReason,
    DecisionReasonCategory, EffectivePolicy, HTTP_IDENTITY_TOKEN_HEADER, HeaderName, HeaderValue,
    HttpMethod, InterceptedRequestFacts, PolicyGeneration, PolicyHeaderFacts, RequestBinding,
    RequestBindingInput, SnapshotIdentity, StableId,
};
use http_access_url::CompiledUrlPattern;

/// Maximum ordered rules in one neutral ACL snapshot.
pub const MAX_RULES: usize = 100_000;
/// Maximum URL patterns in one rule.
pub const MAX_URL_PATTERNS_PER_RULE: usize = 1_024;
/// Maximum aggregate semantic predicates in one rule.
pub const MAX_SEMANTIC_PREDICATES_PER_RULE: usize = 4_096;
/// Maximum aggregate identity subjects retained by one policy snapshot.
pub const MAX_IDENTITY_SUBJECTS_PER_SNAPSHOT: usize = 4_096;
/// Maximum aggregate execution contexts retained by one policy snapshot.
pub const MAX_EXECUTION_CONTEXTS_PER_SNAPSHOT: usize = 4_096;
/// Maximum sensitive header names visible only as presence facts.
pub const MAX_SENSITIVE_HEADER_NAMES: usize = 4_096;
const MAX_HEADER_PREDICATE_VALUE_BYTES: usize = 64 * 1024;
const MAX_HEADER_PREDICATE_GROUP_BYTES: usize = 1024 * 1024;

const POLICY_ALLOW_CODE: u16 = 0;
const POLICY_DENY_CODE: u16 = 1;
const PROVIDER_ALLOW_CODE: u16 = 0;
const PROVIDER_DENY_CODE: u16 = 1;

/// A sanitized ACL construction or evaluation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AclError {
    /// A snapshot or predicate collection exceeded its fixed bound.
    InvalidCollection,
    /// A CIDR or predicate combination was not canonical.
    InvalidPredicate,
    /// A reference or cursor belongs to another immutable snapshot.
    ForeignSnapshot,
    /// A cursor belongs to another published policy generation.
    GenerationMismatch,
    /// Delegate resolution used facts from a different request binding.
    InputBindingMismatch,
}

impl fmt::Display for AclError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidCollection => "invalid bounded ACL collection",
            Self::InvalidPredicate => "invalid canonical ACL predicate",
            Self::ForeignSnapshot => "ACL value belongs to another snapshot",
            Self::GenerationMismatch => "ACL cursor belongs to another policy generation",
            Self::InputBindingMismatch => "delegate input binding does not match",
        })
    }
}

impl std::error::Error for AclError {}

/// A canonical IP network used by a peer predicate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl PeerCidr {
    /// Creates a canonical network whose host bits are already zero.
    ///
    /// IPv4-mapped IPv6 values are rejected; adapters must canonicalize them to
    /// IPv4 before constructing policy or evaluation facts.
    ///
    /// # Errors
    ///
    /// Returns [`AclError::InvalidPredicate`] for an invalid prefix, mapped
    /// address, or nonzero host bits.
    pub fn new(network: IpAddr, prefix_len: u8) -> Result<Self, AclError> {
        let canonical = match network {
            IpAddr::V4(address) if prefix_len <= 32 => {
                let bits = u32::from(address);
                let mask = prefix_mask_v4(prefix_len);
                bits & mask == bits
            }
            IpAddr::V6(address) if prefix_len <= 128 && address.to_ipv4_mapped().is_none() => {
                let bits = u128::from(address);
                let mask = prefix_mask_v6(prefix_len);
                bits & mask == bits
            }
            IpAddr::V4(_) | IpAddr::V6(_) => false,
        };
        if !canonical {
            return Err(AclError::InvalidPredicate);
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

    /// Returns the network prefix width.
    #[must_use]
    pub const fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// Tests a canonical peer address for membership.
    #[must_use]
    pub fn contains(self, peer: IpAddr) -> bool {
        match (self.network, peer) {
            (IpAddr::V4(network), IpAddr::V4(peer)) => {
                let mask = prefix_mask_v4(self.prefix_len);
                u32::from(network) == u32::from(peer) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(peer)) if peer.to_ipv4_mapped().is_none() => {
                let mask = prefix_mask_v6(self.prefix_len);
                u128::from(network) == u128::from(peer) & mask
            }
            (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_) | IpAddr::V6(_)) => {
                false
            }
        }
    }
}

const fn prefix_mask_v4(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

const fn prefix_mask_v6(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

/// A checked nonempty group of canonical header names.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeaderNames(Vec<HeaderName>);

impl HeaderNames {
    /// Creates a bounded nonempty name group.
    ///
    /// # Errors
    ///
    /// Returns [`AclError::InvalidCollection`] for an empty or oversized group.
    pub fn new(names: Vec<HeaderName>) -> Result<Self, AclError> {
        if names
            .iter()
            .any(|name| name.as_str() == HTTP_IDENTITY_TOKEN_HEADER)
        {
            return Err(AclError::InvalidPredicate);
        }
        if names.is_empty() || names.len() > MAX_SEMANTIC_PREDICATES_PER_RULE {
            return Err(AclError::InvalidCollection);
        }
        Ok(Self(names))
    }

    /// Returns the checked names in authored order.
    #[must_use]
    pub fn as_slice(&self) -> &[HeaderName] {
        &self.0
    }
}

/// A checked nonempty group of exact HTTP header values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeaderValues(Vec<HeaderValue>);

impl HeaderValues {
    /// Creates a bounded nonempty exact-value group.
    ///
    /// # Errors
    ///
    /// Returns [`AclError::InvalidCollection`] for an empty or oversized group.
    pub fn new(values: Vec<HeaderValue>) -> Result<Self, AclError> {
        let total = values.iter().try_fold(0usize, |total, value| {
            total.checked_add(value.as_bytes().len())
        });
        if values.is_empty()
            || values.len() > MAX_SEMANTIC_PREDICATES_PER_RULE
            || values
                .iter()
                .any(|value| value.as_bytes().len() > MAX_HEADER_PREDICATE_VALUE_BYTES)
            || total.is_none_or(|total| total > MAX_HEADER_PREDICATE_GROUP_BYTES)
        {
            return Err(AclError::InvalidCollection);
        }
        Ok(Self(values))
    }

    /// Returns the checked values in authored order.
    #[must_use]
    pub fn as_slice(&self) -> &[HeaderValue] {
        &self.0
    }
}

/// One normalized header predicate group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HeaderPredicate {
    /// At least one grouped name must be absent.
    AbsentAny(HeaderNames),
    /// This name must occur in ordinary facts or sensitive-presence facts.
    Present(HeaderName),
    /// At least one actual value for this name must equal one listed value.
    AnyValue {
        /// Canonical ordinary header name.
        name: HeaderName,
        /// Checked nonempty alternatives.
        values: HeaderValues,
    },
    /// No actual value for this name may equal any listed value.
    NoValues {
        /// Canonical ordinary header name.
        name: HeaderName,
        /// Checked nonempty forbidden alternatives.
        values: HeaderValues,
    },
}

impl HeaderPredicate {
    /// Creates an OR group that matches when at least one name is absent.
    ///
    /// # Errors
    ///
    /// Returns [`AclError::InvalidCollection`] for an empty or oversized group.
    pub fn absent_any(names: Vec<HeaderName>) -> Result<Self, AclError> {
        HeaderNames::new(names).map(Self::AbsentAny)
    }

    /// Creates one required-presence predicate.
    ///
    /// # Errors
    ///
    /// Returns [`AclError::InvalidPredicate`] for the protected identity carrier.
    pub fn present(name: HeaderName) -> Result<Self, AclError> {
        if name.as_str() == HTTP_IDENTITY_TOKEN_HEADER {
            return Err(AclError::InvalidPredicate);
        }
        Ok(Self::Present(name))
    }

    /// Creates an exact-value OR group for one name.
    ///
    /// # Errors
    ///
    /// Returns [`AclError::InvalidCollection`] for an empty or oversized value
    /// list.
    pub fn any_value(name: HeaderName, values: Vec<HeaderValue>) -> Result<Self, AclError> {
        if name.as_str() == HTTP_IDENTITY_TOKEN_HEADER {
            return Err(AclError::InvalidPredicate);
        }
        Ok(Self::AnyValue {
            name,
            values: HeaderValues::new(values)?,
        })
    }

    /// Creates an exact-value exclusion group for one name.
    ///
    /// # Errors
    ///
    /// Returns [`AclError::InvalidCollection`] for an empty or oversized value
    /// list.
    pub fn no_values(name: HeaderName, values: Vec<HeaderValue>) -> Result<Self, AclError> {
        if name.as_str() == HTTP_IDENTITY_TOKEN_HEADER {
            return Err(AclError::InvalidPredicate);
        }
        Ok(Self::NoValues {
            name,
            values: HeaderValues::new(values)?,
        })
    }

    fn semantic_count(&self) -> usize {
        match self {
            Self::AbsentAny(names) => names.0.len(),
            Self::Present(_) => 1,
            Self::AnyValue { values, .. } | Self::NoValues { values, .. } => values.0.len(),
        }
    }
}

/// The complete predicate set for one ordered rule.
///
/// URL, method, peer, identity-state, identity-subject, and execution-context lists use OR
/// semantics within their own category. Categories and header predicate groups
/// combine with AND semantics. Omitted identity and execution-context
/// predicates impose no constraint in their category.
#[derive(Debug)]
pub struct RulePredicates {
    urls: Vec<CompiledUrlPattern>,
    methods: Vec<HttpMethod>,
    peers: Vec<PeerCidr>,
    headers: Vec<HeaderPredicate>,
    identity: Option<IdentityPredicate>,
    execution_context: Option<ExecutionContextPredicate>,
}

/// One canonical nonempty execution-context predicate.
#[derive(Debug)]
pub struct ExecutionContextPredicate {
    contexts: Box<[ExecutionContext]>,
}

impl ExecutionContextPredicate {
    /// Creates a canonical execution-context predicate.
    ///
    /// Contexts must be nonempty, sorted, and duplicate-free.
    ///
    /// # Errors
    ///
    /// Returns [`AclError::InvalidPredicate`] for every noncanonical input.
    pub fn new(contexts: Vec<ExecutionContext>) -> Result<Self, AclError> {
        if contexts.is_empty()
            || contexts
                .windows(2)
                .any(|pair| pair[0].as_str() >= pair[1].as_str())
        {
            return Err(AclError::InvalidPredicate);
        }
        Ok(Self {
            contexts: contexts.into_boxed_slice(),
        })
    }

    fn matches(&self, context: Option<&ExecutionContext>) -> bool {
        context.is_some_and(|context| self.contexts.contains(context))
    }
}

/// One canonical identity-state and optional authenticated-subject predicate.
#[derive(Debug)]
pub struct IdentityPredicate {
    states: Box<[IdentityState]>,
    subjects: Box<[IdentitySubject]>,
}

impl IdentityPredicate {
    /// Creates a canonical identity predicate.
    ///
    /// States must be a nonempty, duplicate-free subset in fixed
    /// disabled/anonymous/authenticated order. Subjects must be sorted and
    /// duplicate-free. When subjects are present, the state set must be
    /// exactly authenticated.
    ///
    /// # Errors
    ///
    /// Returns [`AclError::InvalidPredicate`] for every noncanonical or invalid
    /// combination.
    pub fn new(
        states: Vec<IdentityState>,
        subjects: Vec<IdentitySubject>,
    ) -> Result<Self, AclError> {
        if states.is_empty()
            || states
                .windows(2)
                .any(|pair| identity_state_rank(pair[0]) >= identity_state_rank(pair[1]))
            || subjects.windows(2).any(|pair| pair[0] >= pair[1])
            || (!subjects.is_empty() && states.as_slice() != [IdentityState::Authenticated])
        {
            return Err(AclError::InvalidPredicate);
        }
        Ok(Self {
            states: states.into_boxed_slice(),
            subjects: subjects.into_boxed_slice(),
        })
    }

    fn semantic_count(&self) -> usize {
        self.states.len() + self.subjects.len()
    }

    fn matches(&self, identity: &IdentityContext) -> bool {
        self.states.contains(&identity.state())
            && (self.subjects.is_empty()
                || self
                    .subjects
                    .iter()
                    .any(|subject| subject.matches(identity)))
    }
}

const fn identity_state_rank(state: IdentityState) -> u8 {
    match state {
        IdentityState::Disabled => 0,
        IdentityState::Anonymous => 1,
        IdentityState::Authenticated => 2,
    }
}

impl RulePredicates {
    /// Creates a bounded, product-neutral predicate set.
    ///
    /// # Errors
    ///
    /// Returns [`AclError::InvalidCollection`] when URL patterns exceed
    /// [`MAX_URL_PATTERNS_PER_RULE`] or the complete semantic predicate count
    /// exceeds [`MAX_SEMANTIC_PREDICATES_PER_RULE`].
    pub fn new(
        urls: Vec<CompiledUrlPattern>,
        methods: Vec<HttpMethod>,
        peers: Vec<PeerCidr>,
        headers: Vec<HeaderPredicate>,
        identity: Option<IdentityPredicate>,
        execution_context: Option<ExecutionContextPredicate>,
    ) -> Result<Self, AclError> {
        let semantic_count = urls
            .len()
            .checked_add(methods.len())
            .and_then(|count| count.checked_add(peers.len()))
            .and_then(|count| {
                headers.iter().try_fold(count, |count, predicate| {
                    count.checked_add(predicate.semantic_count())
                })
            })
            .and_then(|count| {
                identity.as_ref().map_or(Some(count), |predicate| {
                    count.checked_add(predicate.semantic_count())
                })
            })
            .and_then(|count| {
                execution_context.as_ref().map_or(Some(count), |predicate| {
                    count.checked_add(predicate.contexts.len())
                })
            });
        if urls.len() > MAX_URL_PATTERNS_PER_RULE
            || semantic_count.is_none_or(|count| count > MAX_SEMANTIC_PREDICATES_PER_RULE)
        {
            return Err(AclError::InvalidCollection);
        }
        Ok(Self {
            urls,
            methods,
            peers,
            headers,
            identity,
            execution_context,
        })
    }

    /// Creates a rule that matches every valid evaluation input.
    #[must_use]
    pub const fn any() -> Self {
        Self {
            urls: Vec::new(),
            methods: Vec::new(),
            peers: Vec::new(),
            headers: Vec::new(),
            identity: None,
            execution_context: None,
        }
    }

    fn matches(&self, input: &EvaluationInput<'_>) -> bool {
        (self.urls.is_empty()
            || self
                .urls
                .iter()
                .any(|pattern| pattern.is_match(input.facts.url())))
            && (self.methods.is_empty() || self.methods.contains(input.facts.method()))
            && (self.peers.is_empty()
                || input.policy_peer_ip.is_some_and(|peer_ip| {
                    self.peers.iter().any(|network| network.contains(peer_ip))
                }))
            && self
                .headers
                .iter()
                .all(|predicate| header_matches(predicate, input))
            && self
                .identity
                .as_ref()
                .is_none_or(|predicate| predicate.matches(input.identity))
            && self
                .execution_context
                .as_ref()
                .is_none_or(|predicate| predicate.matches(input.execution_context))
    }
}

fn header_matches(predicate: &HeaderPredicate, input: &EvaluationInput<'_>) -> bool {
    match predicate {
        HeaderPredicate::AbsentAny(names) => names
            .as_slice()
            .iter()
            .any(|name| !header_present(name, input)),
        HeaderPredicate::Present(name) => header_present(name, input),
        HeaderPredicate::AnyValue { name, values } => {
            ordinary_values(name, input).any(|actual| values.as_slice().contains(actual))
        }
        HeaderPredicate::NoValues { name, values } => {
            ordinary_values(name, input).all(|actual| !values.as_slice().contains(actual))
        }
    }
}

fn header_present(name: &HeaderName, input: &EvaluationInput<'_>) -> bool {
    ordinary_values(name, input).next().is_some()
        || input
            .header_facts
            .sensitive_header_presence()
            .binary_search(name)
            .is_ok()
}

fn ordinary_values<'a>(
    name: &'a HeaderName,
    input: &'a EvaluationInput<'_>,
) -> impl Iterator<Item = &'a HeaderValue> {
    input
        .facts
        .headers()
        .iter()
        .filter(move |field| field.name() == name)
        .map(http_access_types::HeaderField::value)
}

/// An opaque product action key branded to one snapshot.
#[derive(Clone, Eq, PartialEq)]
pub struct ProductActionRef {
    identity: SnapshotIdentity,
    id: StableId,
}

impl ProductActionRef {
    /// Brands a stable product registry key to one snapshot.
    #[must_use]
    pub fn new(identity: &SnapshotIdentity, id: StableId) -> Self {
        Self {
            identity: identity.clone(),
            id,
        }
    }

    /// Returns the stable key needed for product registry dispatch.
    #[must_use]
    pub const fn id(&self) -> &StableId {
        &self.id
    }

    /// Tests whether the key belongs to an exact snapshot identity.
    #[must_use]
    pub fn belongs_to(&self, identity: &SnapshotIdentity) -> bool {
        self.identity.same_snapshot(identity)
    }
}

impl fmt::Debug for ProductActionRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProductActionRef")
            .field("id_byte_length", &self.id.as_str().len())
            .finish_non_exhaustive()
    }
}

enum RuleDecision<E> {
    Allow(E),
    Deny,
    Delegate {
        action: ProductActionRef,
        effects: E,
    },
}

/// One checked ordered ACL rule.
pub struct Rule<E> {
    id: StableId,
    predicates: RulePredicates,
    decision: RuleDecision<E>,
}

impl<E> Rule<E> {
    /// Creates an allow rule whose effects are released on a terminal allow.
    #[must_use]
    pub const fn allow(id: StableId, predicates: RulePredicates, effects: E) -> Self {
        Self {
            id,
            predicates,
            decision: RuleDecision::Allow(effects),
        }
    }

    /// Creates a deny rule with no forwarding effects.
    #[must_use]
    pub const fn deny(id: StableId, predicates: RulePredicates) -> Self {
        Self {
            id,
            predicates,
            decision: RuleDecision::Deny,
        }
    }

    /// Creates a delegate rule whose effects remain opaque until provider allow.
    #[must_use]
    pub const fn delegate(
        id: StableId,
        predicates: RulePredicates,
        action: ProductActionRef,
        effects: E,
    ) -> Self {
        Self {
            id,
            predicates,
            decision: RuleDecision::Delegate { action, effects },
        }
    }

    /// Returns the stable rule identifier.
    #[must_use]
    pub const fn id(&self) -> &StableId {
        &self.id
    }
}

/// The terminal decision used after the ordered rule list is exhausted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DefaultDecision {
    /// Allow with an empty effect set.
    Allow,
    /// Deny with no effects.
    Deny,
}

/// Borrowed canonical inputs for one deterministic evaluation.
#[derive(Clone)]
pub struct EvaluationInput<'a> {
    request_binding: RequestBinding,
    facts: &'a InterceptedRequestFacts,
    request_binding_peer_ip: IpAddr,
    policy_peer_ip: Option<IpAddr>,
    header_facts: &'a PolicyHeaderFacts,
    identity: &'a IdentityContext,
    execution_context: Option<&'a ExecutionContext>,
}

impl<'a> EvaluationInput<'a> {
    /// Atomically computes the request binding from the exact facts that policy
    /// will authorize.
    ///
    /// # Errors
    ///
    /// Rejects facts that do not match the trusted header partition or an
    /// incoherent request-binding body, identity state, or peer projection.
    /// An authoritative policy peer must be specified and equal the canonical
    /// binding peer. An absent policy peer is reserved for remote Access Flow
    /// ingress and requires the exact IPv4 `0.0.0.0` binding sentinel. The
    /// sentinel is independent of disabled, anonymous, or authenticated
    /// identity state and never becomes source-address policy authority.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        facts: &'a InterceptedRequestFacts,
        request_binding_peer_ip: IpAddr,
        policy_peer_ip: Option<IpAddr>,
        header_facts: &'a PolicyHeaderFacts,
        revision: u64,
        body_representation: BodyRepresentation,
        body_observation: BodyObservation,
        identity: &'a IdentityContext,
        execution_context: Option<&'a ExecutionContext>,
        asserted_subject: Option<&'a access_identity::AssertedSubjectEvidence>,
        request_trailers_declared: bool,
    ) -> Result<Self, AclError> {
        if facts.headers() != header_facts.ordinary_headers() {
            return Err(AclError::InvalidPredicate);
        }
        let original_request_binding_peer_ip = request_binding_peer_ip;
        let request_binding_peer_ip = canonicalize_peer_ip(request_binding_peer_ip);
        let policy_peer_ip = match policy_peer_ip {
            Some(policy_peer_ip) => {
                let policy_peer_ip = canonicalize_peer_ip(policy_peer_ip);
                if policy_peer_ip.is_unspecified() || policy_peer_ip != request_binding_peer_ip {
                    return Err(AclError::InvalidPredicate);
                }
                Some(policy_peer_ip)
            }
            None if original_request_binding_peer_ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED) => None,
            None => return Err(AclError::InvalidPredicate),
        };
        let identity_binding =
            access_identity::identity_binding(identity).map_err(|_| AclError::InvalidPredicate)?;
        let request_binding = RequestBinding::compute(RequestBindingInput {
            facts,
            peer_ip: request_binding_peer_ip,
            sensitive_header_presence: header_facts.sensitive_header_presence(),
            revision,
            body_representation,
            body_observation,
            identity_binding: &identity_binding,
            execution_context,
            asserted_subject,
            request_trailers_declared,
        })
        .map_err(|_| AclError::InvalidPredicate)?;
        Ok(Self {
            request_binding,
            facts,
            request_binding_peer_ip,
            policy_peer_ip,
            header_facts,
            identity,
            execution_context,
        })
    }

    /// Returns the binding computed from this exact evaluation input.
    #[must_use]
    pub const fn request_binding(&self) -> RequestBinding {
        self.request_binding
    }

    /// Returns the canonical peer included in the request binding.
    #[must_use]
    pub const fn request_binding_peer_ip(&self) -> IpAddr {
        self.request_binding_peer_ip
    }

    /// Returns the canonical source authority available to peer predicates.
    #[must_use]
    pub const fn policy_peer_ip(&self) -> Option<IpAddr> {
        self.policy_peer_ip
    }
}

fn canonicalize_peer_ip(peer_ip: IpAddr) -> IpAddr {
    match peer_ip {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(address), IpAddr::V4),
        address @ IpAddr::V4(_) => address,
    }
}

/// Effects released by a terminal allow.
pub enum MatchedEffects<E> {
    /// The allow came from the snapshot default.
    Empty,
    /// One matching rule released its generic compiled effects.
    Rule(E),
}

/// A matched rule before its action is converted to a public evaluation.
///
/// This value is intentionally non-`Clone`; staged effects have one owner.
pub struct MatchedRule<E> {
    provenance: DecisionProvenance,
    decision: RuleDecision<E>,
    next_rule: usize,
}

impl<E> MatchedRule<E> {
    /// Returns sanitized provenance for the matched rule.
    #[must_use]
    pub const fn provenance(&self) -> &DecisionProvenance {
        &self.provenance
    }
}

/// A consuming cursor that resumes strictly after one delegated rule.
///
/// Its fields are private and the type is intentionally non-`Clone` and
/// non-serializable.
pub struct RuleCursor {
    identity: SnapshotIdentity,
    generation: PolicyGeneration,
    request_binding: RequestBinding,
    next_rule: usize,
}

/// An opaque delegated match with one owner for its cursor and staged effects.
///
/// Callers can inspect only sanitized provenance and the action key needed for
/// dispatch. The value is intentionally non-`Clone` and non-serializable.
pub struct DelegateMatch<E> {
    provenance: DecisionProvenance,
    action: ProductActionRef,
    effects: E,
    cursor: RuleCursor,
}

impl<E> DelegateMatch<E> {
    /// Returns sanitized provenance for the delegated rule.
    #[must_use]
    pub const fn provenance(&self) -> &DecisionProvenance {
        &self.provenance
    }

    /// Returns the opaque snapshot-branded action key needed for dispatch.
    #[must_use]
    pub const fn action(&self) -> &ProductActionRef {
        &self.action
    }
}

impl<E> fmt::Debug for DelegateMatch<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DelegateMatch")
            .field("provenance", &self.provenance)
            .field("action", &self.action)
            .finish_non_exhaustive()
    }
}

/// A terminal ACL result or an opaque delegated match.
pub enum PolicyEvaluation<E> {
    /// Forwarding is denied and no effects are available.
    Deny {
        /// Sanitized effective-policy provenance.
        provenance: DecisionProvenance,
    },
    /// Forwarding is allowed with the exact released effects.
    Allow {
        /// Sanitized effective-policy provenance.
        provenance: DecisionProvenance,
        /// Empty default effects or one rule's generic effects.
        effects: MatchedEffects<E>,
    },
    /// Product dispatch is required before a terminal result exists.
    Delegate(DelegateMatch<E>),
}

/// A product provider's normalized disposition for one delegated match.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderDisposition {
    /// Commit the delegated rule's staged effects.
    Allow,
    /// Deny and discard the staged effects.
    Deny,
    /// Discard the staged effects and resume after the delegated rule.
    Pass,
}

/// An immutable product-neutral ordered ACL snapshot.
pub struct TrafficPolicySnapshot<E> {
    generation: PolicyGeneration,
    identity: SnapshotIdentity,
    default: DefaultDecision,
    sensitive_headers: Vec<HeaderName>,
    rules: Vec<Rule<E>>,
}

impl<E> TrafficPolicySnapshot<E> {
    /// Creates a bounded snapshot after validating snapshot-branded actions and
    /// all sensitive-header/value predicate combinations.
    ///
    /// Sensitive names must be strictly sorted and duplicate-free. A value
    /// predicate cannot target one because its value is deliberately absent
    /// from evaluation facts.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for oversized collections, duplicate rule
    /// identifiers, foreign action references, or invalid sensitive predicates.
    pub fn new(
        generation: PolicyGeneration,
        identity: SnapshotIdentity,
        default: DefaultDecision,
        sensitive_headers: Vec<HeaderName>,
        rules: Vec<Rule<E>>,
    ) -> Result<Self, AclError> {
        if rules.len() > MAX_RULES
            || sensitive_headers.len() > MAX_SENSITIVE_HEADER_NAMES
            || !strictly_sorted(&sensitive_headers)
        {
            return Err(AclError::InvalidCollection);
        }
        let mut rule_ids = BTreeSet::new();
        let mut identity_subjects = 0_usize;
        let mut execution_contexts = 0_usize;
        for rule in &rules {
            if !rule_ids.insert(&rule.id) {
                return Err(AclError::InvalidCollection);
            }
            match &rule.decision {
                RuleDecision::Delegate { action, .. } if !action.belongs_to(&identity) => {
                    return Err(AclError::ForeignSnapshot);
                }
                RuleDecision::Allow(_) | RuleDecision::Deny | RuleDecision::Delegate { .. } => {}
            }
            if rule.predicates.headers.iter().any(|predicate| {
                let value_name = match predicate {
                    HeaderPredicate::AnyValue { name, .. }
                    | HeaderPredicate::NoValues { name, .. } => Some(name),
                    HeaderPredicate::AbsentAny(_) | HeaderPredicate::Present(_) => None,
                };
                value_name.is_some_and(|name| sensitive_headers.binary_search(name).is_ok())
            }) {
                return Err(AclError::InvalidPredicate);
            }
            identity_subjects = identity_subjects
                .checked_add(
                    rule.predicates
                        .identity
                        .as_ref()
                        .map_or(0, |predicate| predicate.subjects.len()),
                )
                .ok_or(AclError::InvalidCollection)?;
            if identity_subjects > MAX_IDENTITY_SUBJECTS_PER_SNAPSHOT {
                return Err(AclError::InvalidCollection);
            }
            execution_contexts = execution_contexts
                .checked_add(
                    rule.predicates
                        .execution_context
                        .as_ref()
                        .map_or(0, |predicate| predicate.contexts.len()),
                )
                .ok_or(AclError::InvalidCollection)?;
            if execution_contexts > MAX_EXECUTION_CONTEXTS_PER_SNAPSHOT {
                return Err(AclError::InvalidCollection);
            }
        }
        Ok(Self {
            generation,
            identity,
            default,
            sensitive_headers,
            rules,
        })
    }

    /// Returns the published generation number.
    #[must_use]
    pub const fn generation(&self) -> PolicyGeneration {
        self.generation
    }

    /// Returns the unforgeable identity shared with sibling registries.
    #[must_use]
    pub const fn identity(&self) -> &SnapshotIdentity {
        &self.identity
    }

    /// Evaluates ordered rules and returns the first match or snapshot default.
    ///
    /// # Errors
    ///
    /// Returns [`AclError::InvalidPredicate`] when sensitive presence facts are
    /// not canonical for this snapshot.
    pub fn evaluate(&self, input: &EvaluationInput<'_>) -> Result<PolicyEvaluation<E>, AclError>
    where
        E: Clone,
    {
        self.validate_input(input)?;
        self.evaluate_from(0, input)
    }

    /// Consumes one delegated match and resolves the provider disposition.
    ///
    /// Provider allow releases staged effects exactly once, deny drops them,
    /// and pass drops them before resuming strictly after the matched rule.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for a foreign snapshot, changed policy
    /// generation, or changed request binding. The delegated match is consumed
    /// on every outcome.
    pub fn resolve_delegate(
        &self,
        delegated: DelegateMatch<E>,
        disposition: ProviderDisposition,
        input: &EvaluationInput<'_>,
    ) -> Result<PolicyEvaluation<E>, AclError>
    where
        E: Clone,
    {
        let DelegateMatch {
            provenance,
            action: _,
            effects,
            cursor,
        } = delegated;
        if !cursor.identity.same_snapshot(&self.identity) {
            return Err(AclError::ForeignSnapshot);
        }
        if cursor.generation != self.generation {
            return Err(AclError::GenerationMismatch);
        }
        self.validate_input(input)?;
        if cursor.request_binding != input.request_binding {
            return Err(AclError::InputBindingMismatch);
        }
        match disposition {
            ProviderDisposition::Allow => Ok(PolicyEvaluation::Allow {
                provenance: provider_provenance(&provenance, PROVIDER_ALLOW_CODE),
                effects: MatchedEffects::Rule(effects),
            }),
            ProviderDisposition::Deny => Ok(PolicyEvaluation::Deny {
                provenance: provider_provenance(&provenance, PROVIDER_DENY_CODE),
            }),
            ProviderDisposition::Pass => self.evaluate_from(cursor.next_rule, input),
        }
    }

    fn validate_input(&self, input: &EvaluationInput<'_>) -> Result<(), AclError> {
        if !strictly_sorted(input.header_facts.sensitive_header_presence())
            || input.header_facts.sensitive_headers() != self.sensitive_headers
            || input
                .facts
                .headers()
                .iter()
                .any(|field| self.sensitive_headers.binary_search(field.name()).is_ok())
        {
            return Err(AclError::InvalidPredicate);
        }
        Ok(())
    }

    fn evaluate_from(
        &self,
        start: usize,
        input: &EvaluationInput<'_>,
    ) -> Result<PolicyEvaluation<E>, AclError>
    where
        E: Clone,
    {
        for (index, rule) in self.rules.iter().enumerate().skip(start) {
            if rule.predicates.matches(input) {
                let ordinal = u32::try_from(index).map_err(|_| AclError::InvalidCollection)?;
                let matched = MatchedRule {
                    provenance: rule_provenance(
                        self.generation,
                        rule.id.clone(),
                        ordinal,
                        matches!(&rule.decision, RuleDecision::Deny),
                    ),
                    decision: clone_decision(&rule.decision),
                    next_rule: index + 1,
                };
                return Ok(self.finish_match(matched, input.request_binding));
            }
        }
        Ok(self.default_evaluation())
    }

    fn finish_match(
        &self,
        matched: MatchedRule<E>,
        request_binding: RequestBinding,
    ) -> PolicyEvaluation<E> {
        match matched.decision {
            RuleDecision::Allow(effects) => PolicyEvaluation::Allow {
                provenance: matched.provenance,
                effects: MatchedEffects::Rule(effects),
            },
            RuleDecision::Deny => PolicyEvaluation::Deny {
                provenance: matched.provenance,
            },
            RuleDecision::Delegate { action, effects } => {
                PolicyEvaluation::Delegate(DelegateMatch {
                    provenance: matched.provenance,
                    action,
                    effects,
                    cursor: RuleCursor {
                        identity: self.identity.clone(),
                        generation: self.generation,
                        request_binding,
                        next_rule: matched.next_rule,
                    },
                })
            }
        }
    }

    fn default_evaluation(&self) -> PolicyEvaluation<E> {
        let deny = self.default == DefaultDecision::Deny;
        let provenance = DecisionProvenance::new(
            self.generation,
            EffectivePolicy::Default,
            policy_reason(deny),
            None,
        );
        if deny {
            PolicyEvaluation::Deny { provenance }
        } else {
            PolicyEvaluation::Allow {
                provenance,
                effects: MatchedEffects::Empty,
            }
        }
    }
}

fn clone_decision<E: Clone>(decision: &RuleDecision<E>) -> RuleDecision<E> {
    match decision {
        RuleDecision::Allow(effects) => RuleDecision::Allow(effects.clone()),
        RuleDecision::Deny => RuleDecision::Deny,
        RuleDecision::Delegate { action, effects } => RuleDecision::Delegate {
            action: action.clone(),
            effects: effects.clone(),
        },
    }
}

fn rule_provenance(
    generation: PolicyGeneration,
    id: StableId,
    ordinal: u32,
    deny: bool,
) -> DecisionProvenance {
    DecisionProvenance::new(
        generation,
        EffectivePolicy::Rule { id, ordinal },
        policy_reason(deny),
        None,
    )
}

const fn policy_reason(deny: bool) -> DecisionReason {
    DecisionReason::new(
        DecisionReasonCategory::Policy,
        if deny {
            POLICY_DENY_CODE
        } else {
            POLICY_ALLOW_CODE
        },
    )
}

fn provider_provenance(matched: &DecisionProvenance, code: u16) -> DecisionProvenance {
    DecisionProvenance::new(
        matched.generation(),
        matched.effective_policy().clone(),
        DecisionReason::new(DecisionReasonCategory::Provider, code),
        matched.trace_id().cloned(),
    )
}

fn strictly_sorted<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use http_access_types::{BodyFraming, BodyMetadata, HeaderField, HttpVersion, IngressMode};
    use http_access_url::canonicalize_http_url;

    #[derive(Debug)]
    struct Effect {
        name: &'static str,
        drops: Arc<AtomicUsize>,
    }

    impl Effect {
        fn new(name: &'static str, drops: &Arc<AtomicUsize>) -> Self {
            Self {
                name,
                drops: Arc::clone(drops),
            }
        }
    }

    impl Clone for Effect {
        fn clone(&self) -> Self {
            Self {
                name: self.name,
                drops: Arc::clone(&self.drops),
            }
        }
    }

    impl Drop for Effect {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn id(value: &str) -> StableId {
        StableId::new(value).unwrap()
    }

    fn header(name: &str, value: &[u8]) -> HeaderField {
        HeaderField::new(
            HeaderName::new(name).unwrap(),
            HeaderValue::new(value.to_vec()).unwrap(),
        )
    }

    fn facts(method: &str, url: &str, headers: Vec<HeaderField>) -> InterceptedRequestFacts {
        InterceptedRequestFacts::new(
            IngressMode::ExplicitHttps,
            HttpVersion::Http11,
            HttpMethod::new(method).unwrap(),
            canonicalize_http_url(url).unwrap(),
            headers,
            BodyMetadata::new(BodyFraming::None),
            None,
        )
        .unwrap()
    }

    fn policy_header_facts(
        facts: &InterceptedRequestFacts,
        sensitive_header_presence: &[HeaderName],
    ) -> PolicyHeaderFacts {
        let mut raw_headers = facts.headers().to_vec();
        raw_headers.extend(
            sensitive_header_presence
                .iter()
                .cloned()
                .map(|name| HeaderField::new(name, HeaderValue::new(b"hidden".to_vec()).unwrap())),
        );
        raw_headers.sort_by(|left, right| left.name().cmp(right.name()));
        PolicyHeaderFacts::new(raw_headers, sensitive_header_presence.to_vec()).unwrap()
    }

    fn input<'a>(
        facts: &'a InterceptedRequestFacts,
        revision: u64,
        header_facts: &'a PolicyHeaderFacts,
    ) -> EvaluationInput<'a> {
        input_with_identity(facts, revision, header_facts, &IdentityContext::Disabled)
    }

    fn input_with_identity<'a>(
        facts: &'a InterceptedRequestFacts,
        revision: u64,
        header_facts: &'a PolicyHeaderFacts,
        identity: &'a IdentityContext,
    ) -> EvaluationInput<'a> {
        input_with_identity_and_context(facts, revision, header_facts, identity, None)
    }

    fn input_with_identity_and_context<'a>(
        facts: &'a InterceptedRequestFacts,
        revision: u64,
        header_facts: &'a PolicyHeaderFacts,
        identity: &'a IdentityContext,
        execution_context: Option<&'a ExecutionContext>,
    ) -> EvaluationInput<'a> {
        EvaluationInput::new(
            facts,
            "192.0.2.19".parse().unwrap(),
            Some("192.0.2.19".parse().unwrap()),
            header_facts,
            revision,
            BodyRepresentation::PreservedContentCoded,
            BodyObservation::unobserved(),
            identity,
            execution_context,
            None,
            false,
        )
        .unwrap()
    }

    fn delegate_from(evaluation: PolicyEvaluation<Effect>) -> DelegateMatch<Effect> {
        let PolicyEvaluation::Delegate(delegated) = evaluation else {
            panic!("expected delegate")
        };
        delegated
    }

    #[test]
    fn ordered_predicates_select_the_first_matching_rule() {
        let identity = SnapshotIdentity::new();
        let drops = Arc::new(AtomicUsize::new(0));
        let rule = Rule::allow(
            id("matching-rule"),
            RulePredicates::new(
                vec![
                    CompiledUrlPattern::compile("https://unrelated.test/**").unwrap(),
                    CompiledUrlPattern::compile("https://*.example.test/api/**").unwrap(),
                ],
                vec![HttpMethod::new("POST").unwrap()],
                vec![PeerCidr::new("192.0.2.0".parse().unwrap(), 24).unwrap()],
                vec![
                    HeaderPredicate::any_value(
                        HeaderName::new("content-type").unwrap(),
                        vec![
                            HeaderValue::new(b"text/plain".to_vec()).unwrap(),
                            HeaderValue::new(b"application/json".to_vec()).unwrap(),
                        ],
                    )
                    .unwrap(),
                    HeaderPredicate::present(HeaderName::new("x-identity-token").unwrap()).unwrap(),
                    HeaderPredicate::present(HeaderName::new("x-present").unwrap()).unwrap(),
                    HeaderPredicate::absent_any(vec![
                        HeaderName::new("x-present").unwrap(),
                        HeaderName::new("x-blocked").unwrap(),
                    ])
                    .unwrap(),
                    HeaderPredicate::no_values(
                        HeaderName::new("x-risk").unwrap(),
                        vec![
                            HeaderValue::new(b"blocked".to_vec()).unwrap(),
                            HeaderValue::new(b"denied".to_vec()).unwrap(),
                        ],
                    )
                    .unwrap(),
                ],
                None,
                None,
            )
            .unwrap(),
            Effect::new("matched", &drops),
        );
        let snapshot = TrafficPolicySnapshot::new(
            PolicyGeneration::new(7).unwrap(),
            identity,
            DefaultDecision::Deny,
            vec![HeaderName::new("x-identity-token").unwrap()],
            vec![rule],
        )
        .unwrap();
        let facts = facts(
            "POST",
            "https://service.example.test/api/items",
            vec![
                header("content-type", b"application/json"),
                header("x-present", b"yes"),
                header("x-risk", b"safe"),
            ],
        );
        let sensitive = vec![HeaderName::new("x-identity-token").unwrap()];
        let header_facts = policy_header_facts(&facts, &sensitive);

        let result = snapshot.evaluate(&input(&facts, 1, &header_facts)).unwrap();
        let PolicyEvaluation::Allow {
            provenance,
            effects: MatchedEffects::Rule(effect),
        } = result
        else {
            panic!("expected rule allow")
        };
        assert_eq!(effect.name, "matched");
        assert_eq!(provenance.generation(), PolicyGeneration::new(7).unwrap());
        assert!(matches!(
            provenance.effective_policy(),
            EffectivePolicy::Rule { ordinal: 0, .. }
        ));
    }

    #[test]
    fn normalized_header_group_semantics_are_exact() {
        let request_facts = facts(
            "GET",
            "https://example.test/",
            vec![
                header("x-first", b"alpha"),
                header("x-first", b"beta"),
                header("x-second", b"present"),
            ],
        );
        let header_facts = policy_header_facts(&request_facts, &[]);
        let input = input(&request_facts, 9, &header_facts);

        assert!(header_matches(
            &HeaderPredicate::absent_any(vec![
                HeaderName::new("x-first").unwrap(),
                HeaderName::new("x-missing").unwrap(),
            ])
            .unwrap(),
            &input,
        ));
        assert!(!header_matches(
            &HeaderPredicate::absent_any(vec![
                HeaderName::new("x-first").unwrap(),
                HeaderName::new("x-second").unwrap(),
            ])
            .unwrap(),
            &input,
        ));
        assert!(header_matches(
            &HeaderPredicate::present(HeaderName::new("x-second").unwrap()).unwrap(),
            &input,
        ));
        assert!(!header_matches(
            &HeaderPredicate::present(HeaderName::new("x-missing").unwrap()).unwrap(),
            &input,
        ));
        assert!(header_matches(
            &HeaderPredicate::any_value(
                HeaderName::new("x-first").unwrap(),
                vec![
                    HeaderValue::new(b"other".to_vec()).unwrap(),
                    HeaderValue::new(b"beta".to_vec()).unwrap(),
                ],
            )
            .unwrap(),
            &input,
        ));
        assert!(!header_matches(
            &HeaderPredicate::any_value(
                HeaderName::new("x-first").unwrap(),
                vec![HeaderValue::new(b"other".to_vec()).unwrap()],
            )
            .unwrap(),
            &input,
        ));
        assert!(header_matches(
            &HeaderPredicate::no_values(
                HeaderName::new("x-first").unwrap(),
                vec![HeaderValue::new(b"other".to_vec()).unwrap()],
            )
            .unwrap(),
            &input,
        ));
        assert!(!header_matches(
            &HeaderPredicate::no_values(
                HeaderName::new("x-first").unwrap(),
                vec![HeaderValue::new(b"alpha".to_vec()).unwrap()],
            )
            .unwrap(),
            &input,
        ));
        assert!(header_matches(
            &HeaderPredicate::no_values(
                HeaderName::new("x-missing").unwrap(),
                vec![HeaderValue::new(b"anything".to_vec()).unwrap()],
            )
            .unwrap(),
            &input,
        ));
    }

    #[test]
    fn protected_identity_carrier_is_not_an_acl_header_predicate() {
        let carrier = || HeaderName::new(HTTP_IDENTITY_TOKEN_HEADER).unwrap();
        let value = || HeaderValue::new(b"value".to_vec()).unwrap();

        assert_eq!(
            HeaderNames::new(vec![carrier()]),
            Err(AclError::InvalidPredicate)
        );
        assert_eq!(
            HeaderPredicate::present(carrier()),
            Err(AclError::InvalidPredicate)
        );
        assert_eq!(
            HeaderPredicate::any_value(carrier(), vec![value()]),
            Err(AclError::InvalidPredicate)
        );
        assert_eq!(
            HeaderPredicate::no_values(carrier(), vec![value()]),
            Err(AclError::InvalidPredicate)
        );
    }

    #[test]
    fn product_contract_predicate_bounds_are_exact() {
        assert_eq!(MAX_RULES, 100_000);
        assert_eq!(MAX_URL_PATTERNS_PER_RULE, 1_024);
        assert_eq!(MAX_SEMANTIC_PREDICATES_PER_RULE, 4_096);
        assert_eq!(MAX_IDENTITY_SUBJECTS_PER_SNAPSHOT, 4_096);

        let pattern = CompiledUrlPattern::compile("https://example.test/**").unwrap();
        assert!(
            RulePredicates::new(
                vec![pattern.clone(); MAX_URL_PATTERNS_PER_RULE],
                vec![],
                vec![],
                vec![],
                None,
                None,
            )
            .is_ok()
        );
        assert!(matches!(
            RulePredicates::new(
                vec![pattern; MAX_URL_PATTERNS_PER_RULE + 1],
                vec![],
                vec![],
                vec![],
                None,
                None,
            ),
            Err(AclError::InvalidCollection)
        ));

        let empty_value = HeaderValue::new(Vec::new()).unwrap();
        let maximum_values = HeaderPredicate::any_value(
            HeaderName::new("x-many").unwrap(),
            vec![empty_value; MAX_SEMANTIC_PREDICATES_PER_RULE],
        )
        .unwrap();
        assert!(
            RulePredicates::new(vec![], vec![], vec![], vec![maximum_values], None, None).is_ok()
        );

        let over_aggregate = HeaderPredicate::absent_any(vec![
            HeaderName::new("x-one").unwrap();
            MAX_SEMANTIC_PREDICATES_PER_RULE
        ])
        .unwrap();
        assert!(matches!(
            RulePredicates::new(
                vec![],
                vec![HttpMethod::new("GET").unwrap()],
                vec![],
                vec![over_aggregate],
                None,
                None,
            ),
            Err(AclError::InvalidCollection)
        ));
    }

    #[test]
    fn identity_state_subsets_and_canonical_constructor_are_exact() {
        use IdentityState::{Anonymous, Authenticated, Disabled};

        let disabled = IdentityContext::Disabled;
        let anonymous = IdentityContext::Anonymous;
        let authenticated = access_identity::authenticated_identity_context_fixture();
        let contexts = [
            (Disabled, &disabled),
            (Anonymous, &anonymous),
            (Authenticated, &authenticated),
        ];
        for states in [
            vec![Disabled],
            vec![Anonymous],
            vec![Authenticated],
            vec![Disabled, Anonymous],
            vec![Disabled, Authenticated],
            vec![Anonymous, Authenticated],
            vec![Disabled, Anonymous, Authenticated],
        ] {
            let predicate = IdentityPredicate::new(states.clone(), Vec::new()).unwrap();
            for &(state, context) in &contexts {
                assert_eq!(
                    predicate.matches(context),
                    states.contains(&state),
                    "{states:?} against {state:?}"
                );
            }
        }
        assert!(matches!(
            IdentityPredicate::new(Vec::new(), Vec::new()),
            Err(AclError::InvalidPredicate)
        ));
        assert!(matches!(
            IdentityPredicate::new(vec![Disabled, Disabled], Vec::new()),
            Err(AclError::InvalidPredicate)
        ));
        assert!(matches!(
            IdentityPredicate::new(vec![Authenticated, Disabled], Vec::new()),
            Err(AclError::InvalidPredicate)
        ));
        assert!(RulePredicates::new(vec![], vec![], vec![], vec![], None, None).is_ok());
    }

    #[test]
    fn identity_subjects_are_exact_or_sets_and_require_authenticated_only() {
        let principal = IdentitySubject::Principal {
            authority: access_identity::AuthorityId::new("aw").unwrap(),
            id: access_identity::PrincipalId::new("container-a").unwrap(),
        };
        let group = IdentitySubject::Group {
            authority: access_identity::AuthorityId::new("aw").unwrap(),
            id: access_identity::GroupId::new("git").unwrap(),
        };
        let mut canonical = vec![principal.clone(), group.clone()];
        canonical.sort();
        assert!(
            IdentityPredicate::new(vec![IdentityState::Authenticated], canonical.clone()).is_ok()
        );
        assert!(matches!(
            IdentityPredicate::new(
                vec![IdentityState::Anonymous, IdentityState::Authenticated],
                vec![principal.clone()]
            ),
            Err(AclError::InvalidPredicate)
        ));
        assert!(matches!(
            IdentityPredicate::new(
                vec![IdentityState::Authenticated],
                vec![principal.clone(), principal]
            ),
            Err(AclError::InvalidPredicate)
        ));
        let mut noncanonical = canonical;
        noncanonical.reverse();
        assert!(matches!(
            IdentityPredicate::new(vec![IdentityState::Authenticated], noncanonical),
            Err(AclError::InvalidPredicate)
        ));
    }

    #[test]
    fn identity_subject_or_and_rule_wide_and_are_enforced() {
        let authenticated = access_identity::authenticated_identity_context_fixture();
        let request_facts = facts("POST", "https://example.test/allowed", vec![]);
        let headers = policy_header_facts(&request_facts, &[]);
        let mut subjects = vec![
            IdentitySubject::Principal {
                authority: access_identity::AuthorityId::new("other").unwrap(),
                id: access_identity::PrincipalId::new("container-a").unwrap(),
            },
            IdentitySubject::Group {
                authority: access_identity::AuthorityId::new("aw").unwrap(),
                id: access_identity::GroupId::new("git").unwrap(),
            },
        ];
        subjects.sort();
        let predicates = RulePredicates::new(
            vec![CompiledUrlPattern::compile("https://example.test/allowed").unwrap()],
            vec![HttpMethod::new("POST").unwrap()],
            vec![],
            vec![],
            Some(IdentityPredicate::new(vec![IdentityState::Authenticated], subjects).unwrap()),
            None,
        )
        .unwrap();
        assert!(predicates.matches(&input_with_identity(
            &request_facts,
            1,
            &headers,
            &authenticated
        )));

        let wrong_method = facts("GET", "https://example.test/allowed", vec![]);
        let wrong_headers = policy_header_facts(&wrong_method, &[]);
        assert!(!predicates.matches(&input_with_identity(
            &wrong_method,
            1,
            &wrong_headers,
            &authenticated
        )));
        assert!(!predicates.matches(&input(&request_facts, 1, &headers)));
    }

    #[test]
    fn execution_context_predicates_are_optional_exact_or_sets_and_rule_wide_and() {
        let internal = ExecutionContext::new("internal").unwrap();
        let external = ExecutionContext::new("external").unwrap();
        assert!(matches!(
            ExecutionContextPredicate::new(Vec::new()),
            Err(AclError::InvalidPredicate)
        ));
        assert!(matches!(
            ExecutionContextPredicate::new(vec![internal.clone(), internal.clone()]),
            Err(AclError::InvalidPredicate)
        ));
        assert!(matches!(
            ExecutionContextPredicate::new(vec![internal.clone(), external.clone()]),
            Err(AclError::InvalidPredicate)
        ));

        let request_facts = facts("POST", "https://example.test/allowed", vec![]);
        let headers = policy_header_facts(&request_facts, &[]);
        let mut contexts = vec![internal.clone(), external.clone()];
        contexts.sort_by(|left, right| left.as_str().cmp(right.as_str()));
        let predicates = RulePredicates::new(
            vec![CompiledUrlPattern::compile("https://example.test/allowed").unwrap()],
            vec![HttpMethod::new("POST").unwrap()],
            vec![],
            vec![],
            None,
            Some(ExecutionContextPredicate::new(contexts).unwrap()),
        )
        .unwrap();
        assert!(predicates.matches(&input_with_identity_and_context(
            &request_facts,
            1,
            &headers,
            &IdentityContext::Disabled,
            Some(&internal),
        )));
        assert!(!predicates.matches(&input(&request_facts, 1, &headers)));
        let wrong_method = facts("GET", "https://example.test/allowed", vec![]);
        let wrong_headers = policy_header_facts(&wrong_method, &[]);
        assert!(!predicates.matches(&input_with_identity_and_context(
            &wrong_method,
            1,
            &wrong_headers,
            &IdentityContext::Disabled,
            Some(&external),
        )));

        let unconstrained = RulePredicates::any();
        assert!(unconstrained.matches(&input(&request_facts, 1, &headers)));
        assert!(unconstrained.matches(&input_with_identity_and_context(
            &request_facts,
            1,
            &headers,
            &IdentityContext::Disabled,
            Some(&internal),
        )));
    }

    #[test]
    fn snapshot_identity_subject_limit_is_aggregate_across_rules() {
        fn subject(index: usize) -> IdentitySubject {
            IdentitySubject::Group {
                authority: access_identity::AuthorityId::new("aw").unwrap(),
                id: access_identity::GroupId::new(format!("group-{index:04}")).unwrap(),
            }
        }
        fn rule(start: usize, count: usize, id_value: &str) -> Rule<()> {
            Rule::deny(
                id(id_value),
                RulePredicates::new(
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    Some(
                        IdentityPredicate::new(
                            vec![IdentityState::Authenticated],
                            (start..start + count).map(subject).collect(),
                        )
                        .unwrap(),
                    ),
                    None,
                )
                .unwrap(),
            )
        }
        let snapshot = |rules| {
            TrafficPolicySnapshot::new(
                PolicyGeneration::new(1).unwrap(),
                SnapshotIdentity::new(),
                DefaultDecision::Deny,
                vec![],
                rules,
            )
        };
        assert!(snapshot(vec![rule(0, 2_047, "a"), rule(2_047, 2_048, "b")]).is_ok());
        assert!(snapshot(vec![rule(0, 2_048, "a"), rule(2_048, 2_048, "b")]).is_ok());
        assert!(matches!(
            snapshot(vec![rule(0, 2_048, "a"), rule(2_048, 2_049, "b")]),
            Err(AclError::InvalidCollection)
        ));
    }

    #[test]
    fn first_matching_rule_wins_without_releasing_later_effects() {
        let identity = SnapshotIdentity::new();
        let first_drops = Arc::new(AtomicUsize::new(0));
        let later_drops = Arc::new(AtomicUsize::new(0));
        let snapshot = TrafficPolicySnapshot::new(
            PolicyGeneration::new(8).unwrap(),
            identity,
            DefaultDecision::Deny,
            vec![],
            vec![
                Rule::allow(
                    id("first"),
                    RulePredicates::any(),
                    Effect::new("first", &first_drops),
                ),
                Rule::allow(
                    id("later"),
                    RulePredicates::any(),
                    Effect::new("later", &later_drops),
                ),
            ],
        )
        .unwrap();
        let facts = facts("GET", "https://example.test/", vec![]);
        let header_facts = policy_header_facts(&facts, &[]);

        let result = snapshot.evaluate(&input(&facts, 8, &header_facts)).unwrap();
        let PolicyEvaluation::Allow {
            provenance,
            effects: MatchedEffects::Rule(effect),
        } = result
        else {
            panic!("expected first allow")
        };
        assert_eq!(effect.name, "first");
        assert_eq!(later_drops.load(Ordering::SeqCst), 0);
        assert!(matches!(
            provenance.effective_policy(),
            EffectivePolicy::Rule { ordinal: 0, .. }
        ));
    }

    #[test]
    fn matched_deny_precedes_later_allow_and_default_allow_without_releasing_effects() {
        let identity = SnapshotIdentity::new();
        let later_drops = Arc::new(AtomicUsize::new(0));
        let snapshot = TrafficPolicySnapshot::new(
            PolicyGeneration::new(8).unwrap(),
            identity,
            DefaultDecision::Allow,
            vec![],
            vec![
                Rule::deny(id("deny-first"), RulePredicates::any()),
                Rule::allow(
                    id("allow-later"),
                    RulePredicates::any(),
                    Effect::new("later", &later_drops),
                ),
            ],
        )
        .unwrap();
        let facts = facts("GET", "https://example.test/", vec![]);
        let header_facts = policy_header_facts(&facts, &[]);

        let result = snapshot.evaluate(&input(&facts, 8, &header_facts)).unwrap();
        let PolicyEvaluation::Deny { provenance } = result else {
            panic!("expected matched deny")
        };
        assert_eq!(later_drops.load(Ordering::SeqCst), 0);
        assert_eq!(
            provenance.effective_policy(),
            &EffectivePolicy::Rule {
                id: id("deny-first"),
                ordinal: 0,
            }
        );
        assert_eq!(
            provenance.reason().category(),
            DecisionReasonCategory::Policy
        );
        assert_eq!(provenance.reason().code(), POLICY_DENY_CODE);

        drop(snapshot);
        assert_eq!(later_drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn pass_discards_staged_effects_and_reaches_later_rule() {
        let identity = SnapshotIdentity::new();
        let staged_drops = Arc::new(AtomicUsize::new(0));
        let later_drops = Arc::new(AtomicUsize::new(0));
        let action = ProductActionRef::new(&identity, id("provider"));
        let snapshot = TrafficPolicySnapshot::new(
            PolicyGeneration::new(9).unwrap(),
            identity,
            DefaultDecision::Deny,
            vec![],
            vec![
                Rule::delegate(
                    id("delegate"),
                    RulePredicates::any(),
                    action,
                    Effect::new("staged", &staged_drops),
                ),
                Rule::allow(
                    id("later"),
                    RulePredicates::any(),
                    Effect::new("later", &later_drops),
                ),
            ],
        )
        .unwrap();
        let facts = facts("GET", "https://example.test/", vec![]);
        let header_facts = policy_header_facts(&facts, &[]);
        let input = input(&facts, 2, &header_facts);
        let delegated = delegate_from(snapshot.evaluate(&input).unwrap());

        let result = snapshot
            .resolve_delegate(delegated, ProviderDisposition::Pass, &input)
            .unwrap();
        assert_eq!(staged_drops.load(Ordering::SeqCst), 1);
        let PolicyEvaluation::Allow {
            provenance,
            effects: MatchedEffects::Rule(effect),
        } = result
        else {
            panic!("expected later allow")
        };
        assert_eq!(effect.name, "later");
        assert!(matches!(
            provenance.effective_policy(),
            EffectivePolicy::Rule { ordinal: 1, .. }
        ));
    }

    #[test]
    fn pass_reaches_later_deny_before_allow_default() {
        let identity = SnapshotIdentity::new();
        let staged_drops = Arc::new(AtomicUsize::new(0));
        let action = ProductActionRef::new(&identity, id("provider"));
        let snapshot = TrafficPolicySnapshot::new(
            PolicyGeneration::new(9).unwrap(),
            identity,
            DefaultDecision::Allow,
            vec![],
            vec![
                Rule::delegate(
                    id("delegate"),
                    RulePredicates::any(),
                    action,
                    Effect::new("staged", &staged_drops),
                ),
                Rule::deny(id("later-deny"), RulePredicates::any()),
            ],
        )
        .unwrap();
        let facts = facts("GET", "https://example.test/", vec![]);
        let header_facts = policy_header_facts(&facts, &[]);
        let input = input(&facts, 2, &header_facts);
        let delegated = delegate_from(snapshot.evaluate(&input).unwrap());

        let result = snapshot
            .resolve_delegate(delegated, ProviderDisposition::Pass, &input)
            .unwrap();
        assert_eq!(staged_drops.load(Ordering::SeqCst), 1);
        let PolicyEvaluation::Deny { provenance } = result else {
            panic!("expected deny after pass")
        };
        assert_eq!(
            provenance.effective_policy(),
            &EffectivePolicy::Rule {
                id: id("later-deny"),
                ordinal: 1,
            }
        );
        assert_eq!(provenance.reason().code(), POLICY_DENY_CODE);
    }

    #[test]
    fn pass_reaches_both_default_variants() {
        for default in [DefaultDecision::Allow, DefaultDecision::Deny] {
            let identity = SnapshotIdentity::new();
            let action = ProductActionRef::new(&identity, id("provider"));
            let drops = Arc::new(AtomicUsize::new(0));
            let snapshot = TrafficPolicySnapshot::new(
                PolicyGeneration::new(5).unwrap(),
                identity,
                default,
                vec![],
                vec![Rule::delegate(
                    id("delegate"),
                    RulePredicates::any(),
                    action,
                    Effect::new("staged", &drops),
                )],
            )
            .unwrap();
            let facts = facts("GET", "https://example.test/", vec![]);
            let header_facts = policy_header_facts(&facts, &[]);
            let input = input(&facts, 3, &header_facts);
            let delegated = delegate_from(snapshot.evaluate(&input).unwrap());
            let result = snapshot
                .resolve_delegate(delegated, ProviderDisposition::Pass, &input)
                .unwrap();
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            match (default, result) {
                (
                    DefaultDecision::Allow,
                    PolicyEvaluation::Allow {
                        provenance,
                        effects: MatchedEffects::Empty,
                    },
                )
                | (DefaultDecision::Deny, PolicyEvaluation::Deny { provenance }) => {
                    assert_eq!(provenance.effective_policy(), &EffectivePolicy::Default);
                }
                _ => panic!("wrong default outcome"),
            }
        }
    }

    #[test]
    fn provider_allow_releases_effect_once_and_deny_releases_none() {
        for disposition in [ProviderDisposition::Allow, ProviderDisposition::Deny] {
            let identity = SnapshotIdentity::new();
            let action = ProductActionRef::new(&identity, id("provider"));
            let drops = Arc::new(AtomicUsize::new(0));
            let snapshot = TrafficPolicySnapshot::new(
                PolicyGeneration::new(11).unwrap(),
                identity,
                DefaultDecision::Deny,
                vec![],
                vec![Rule::delegate(
                    id("delegate"),
                    RulePredicates::any(),
                    action,
                    Effect::new("staged", &drops),
                )],
            )
            .unwrap();
            let facts = facts("GET", "https://example.test/", vec![]);
            let header_facts = policy_header_facts(&facts, &[]);
            let input = input(&facts, 4, &header_facts);
            let delegated = delegate_from(snapshot.evaluate(&input).unwrap());
            let result = snapshot
                .resolve_delegate(delegated, disposition, &input)
                .unwrap();
            match (disposition, result) {
                (
                    ProviderDisposition::Allow,
                    PolicyEvaluation::Allow {
                        provenance,
                        effects: MatchedEffects::Rule(effect),
                    },
                ) => {
                    assert_eq!(drops.load(Ordering::SeqCst), 0);
                    assert_eq!(effect.name, "staged");
                    assert_eq!(
                        provenance.reason().category(),
                        DecisionReasonCategory::Provider
                    );
                    drop(effect);
                    assert_eq!(drops.load(Ordering::SeqCst), 1);
                }
                (ProviderDisposition::Deny, PolicyEvaluation::Deny { provenance }) => {
                    assert_eq!(drops.load(Ordering::SeqCst), 1);
                    assert_eq!(
                        provenance.reason().category(),
                        DecisionReasonCategory::Provider
                    );
                }
                _ => panic!("wrong provider outcome"),
            }
        }
    }

    #[test]
    fn same_generation_foreign_snapshot_and_changed_binding_fail_closed() {
        let generation = PolicyGeneration::new(13).unwrap();
        let first_identity = SnapshotIdentity::new();
        let second_identity = SnapshotIdentity::new();
        let action = ProductActionRef::new(&first_identity, id("provider"));
        let drops = Arc::new(AtomicUsize::new(0));
        let first = TrafficPolicySnapshot::new(
            generation,
            first_identity,
            DefaultDecision::Deny,
            vec![],
            vec![Rule::delegate(
                id("delegate"),
                RulePredicates::any(),
                action,
                Effect::new("staged", &drops),
            )],
        )
        .unwrap();
        let second = TrafficPolicySnapshot::new(
            generation,
            second_identity,
            DefaultDecision::Deny,
            vec![],
            vec![],
        )
        .unwrap();
        let original_facts = facts("GET", "https://example.test/", vec![]);
        let original_header_facts = policy_header_facts(&original_facts, &[]);
        let original = input(&original_facts, 5, &original_header_facts);
        let delegated = delegate_from(first.evaluate(&original).unwrap());
        assert!(matches!(
            second.resolve_delegate(delegated, ProviderDisposition::Pass, &original),
            Err(AclError::ForeignSnapshot)
        ));

        let delegated = delegate_from(first.evaluate(&original).unwrap());
        let changed = input(&original_facts, 6, &original_header_facts);
        assert!(matches!(
            first.resolve_delegate(delegated, ProviderDisposition::Allow, &changed),
            Err(AclError::InputBindingMismatch)
        ));

        let delegated = delegate_from(first.evaluate(&original).unwrap());
        let changed_facts = facts("POST", "https://example.test/", vec![]);
        let changed_header_facts = policy_header_facts(&changed_facts, &[]);
        let changed = input(&changed_facts, 5, &changed_header_facts);
        assert!(matches!(
            first.resolve_delegate(delegated, ProviderDisposition::Pass, &changed),
            Err(AclError::InputBindingMismatch)
        ));

        let delegated = delegate_from(first.evaluate(&original).unwrap());
        let empty_header_facts = PolicyHeaderFacts::new(Vec::new(), Vec::new()).unwrap();
        let changed_peer = EvaluationInput::new(
            &original_facts,
            "192.0.2.20".parse().unwrap(),
            Some("192.0.2.20".parse().unwrap()),
            &empty_header_facts,
            5,
            BodyRepresentation::PreservedContentCoded,
            BodyObservation::unobserved(),
            &IdentityContext::Disabled,
            None,
            None,
            false,
        )
        .unwrap();
        assert!(matches!(
            first.resolve_delegate(delegated, ProviderDisposition::Pass, &changed_peer),
            Err(AclError::InputBindingMismatch)
        ));

        let delegated = delegate_from(first.evaluate(&original).unwrap());
        let authenticated = access_identity::authenticated_identity_context_fixture();
        let changed_identity =
            input_with_identity(&original_facts, 5, &original_header_facts, &authenticated);
        assert!(matches!(
            first.resolve_delegate(delegated, ProviderDisposition::Pass, &changed_identity),
            Err(AclError::InputBindingMismatch)
        ));
    }

    #[test]
    fn delegated_dispositions_bind_context_and_pass_resumes_with_the_same_context() {
        let internal = ExecutionContext::new("internal").unwrap();
        let external = ExecutionContext::new("external").unwrap();
        let identity = SnapshotIdentity::new();
        let action = ProductActionRef::new(&identity, id("provider"));
        let drops = Arc::new(AtomicUsize::new(0));
        let snapshot = TrafficPolicySnapshot::new(
            PolicyGeneration::new(14).unwrap(),
            identity,
            DefaultDecision::Deny,
            vec![],
            vec![
                Rule::delegate(
                    id("delegate"),
                    RulePredicates::any(),
                    action,
                    Effect::new("staged", &drops),
                ),
                Rule::allow(
                    id("internal"),
                    RulePredicates::new(
                        vec![],
                        vec![],
                        vec![],
                        vec![],
                        None,
                        Some(ExecutionContextPredicate::new(vec![internal.clone()]).unwrap()),
                    )
                    .unwrap(),
                    Effect::new("internal", &drops),
                ),
            ],
        )
        .unwrap();
        let request_facts = facts("GET", "https://example.test/", vec![]);
        let header_facts = policy_header_facts(&request_facts, &[]);
        let original = input_with_identity_and_context(
            &request_facts,
            14,
            &header_facts,
            &IdentityContext::Disabled,
            Some(&internal),
        );
        let changed = input_with_identity_and_context(
            &request_facts,
            14,
            &header_facts,
            &IdentityContext::Disabled,
            Some(&external),
        );
        for disposition in [
            ProviderDisposition::Allow,
            ProviderDisposition::Deny,
            ProviderDisposition::Pass,
        ] {
            let delegated = delegate_from(snapshot.evaluate(&original).unwrap());
            assert!(matches!(
                snapshot.resolve_delegate(delegated, disposition, &changed),
                Err(AclError::InputBindingMismatch)
            ));
        }

        let delegated = delegate_from(snapshot.evaluate(&original).unwrap());
        let PolicyEvaluation::Allow {
            provenance,
            effects: MatchedEffects::Rule(effect),
        } = snapshot
            .resolve_delegate(delegated, ProviderDisposition::Pass, &original)
            .unwrap()
        else {
            panic!("same-context pass did not resume to the next rule")
        };
        assert_eq!(effect.name, "internal");
        assert_eq!(
            provenance.effective_policy(),
            &EffectivePolicy::Rule {
                id: id("internal"),
                ordinal: 1,
            }
        );
    }

    #[test]
    fn same_identity_cursor_from_another_generation_fails_before_pass_resume() {
        let identity = SnapshotIdentity::new();
        let action = ProductActionRef::new(&identity, id("provider"));
        let drops = Arc::new(AtomicUsize::new(0));
        let first = TrafficPolicySnapshot::new(
            PolicyGeneration::new(7).unwrap(),
            identity.clone(),
            DefaultDecision::Allow,
            vec![],
            vec![Rule::delegate(
                id("delegate"),
                RulePredicates::any(),
                action,
                Effect::new("staged", &drops),
            )],
        )
        .unwrap();
        let replacement = TrafficPolicySnapshot::new(
            PolicyGeneration::new(8).unwrap(),
            identity,
            DefaultDecision::Allow,
            vec![],
            vec![Rule::deny(id("new-deny"), RulePredicates::any())],
        )
        .unwrap();
        let facts = facts("GET", "https://example.test/", vec![]);
        let header_facts = policy_header_facts(&facts, &[]);
        let input = input(&facts, 5, &header_facts);
        let delegated = delegate_from(first.evaluate(&input).unwrap());

        assert!(matches!(
            replacement.resolve_delegate(delegated, ProviderDisposition::Pass, &input),
            Err(AclError::GenerationMismatch)
        ));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn continuation_rejects_resolver_generation_swap_with_identical_subjects() {
        let snapshot_identity = SnapshotIdentity::new();
        let action = ProductActionRef::new(&snapshot_identity, id("provider"));
        let drops = Arc::new(AtomicUsize::new(0));
        let snapshot = TrafficPolicySnapshot::new(
            PolicyGeneration::new(7).unwrap(),
            snapshot_identity,
            DefaultDecision::Deny,
            vec![],
            vec![Rule::delegate(
                id("delegate"),
                RulePredicates::any(),
                action,
                Effect::new("staged", &drops),
            )],
        )
        .unwrap();
        let facts = facts("GET", "https://example.test/", vec![]);
        let headers = policy_header_facts(&facts, &[]);
        let original_identity = access_identity::authenticated_identity_context_fixture();
        let original = input_with_identity(&facts, 1, &headers, &original_identity);
        let delegated = delegate_from(snapshot.evaluate(&original).unwrap());
        let changed_identity =
            access_identity::authenticated_identity_context_generation_mutation_fixture();
        let changed = input_with_identity(&facts, 1, &headers, &changed_identity);
        assert!(matches!(
            snapshot.resolve_delegate(delegated, ProviderDisposition::Pass, &changed),
            Err(AclError::InputBindingMismatch)
        ));
    }

    #[test]
    fn continuation_rejects_dynamic_stamp_swap_with_identical_subjects() {
        fn dynamic_identity(stamp: u8) -> IdentityContext {
            let authority = access_identity::AuthorityId::new("aw").unwrap();
            let limits =
                access_identity::DynamicIdentityLimits::new(authority.clone(), 32, 2, 16).unwrap();
            IdentityContext::Authenticated(
                access_identity::AuthenticatedIdentity::dynamic(
                    access_identity::PrincipalRef::new(
                        authority.clone(),
                        access_identity::PrincipalId::new("container-a").unwrap(),
                        access_identity::PrincipalKind::ServiceAccount,
                    ),
                    vec![access_identity::GroupRef::new(
                        authority,
                        access_identity::GroupId::new("git").unwrap(),
                    )],
                    None,
                    access_identity::IdentityStamp::new([stamp; 32]),
                    // A fresh product attachment per mint never affects the
                    // binding; only the stamp does.
                    Some(access_identity::IdentityAttachment::new(Arc::new(stamp))),
                    &limits,
                )
                .unwrap(),
            )
        }

        let snapshot_identity = SnapshotIdentity::new();
        let action = ProductActionRef::new(&snapshot_identity, id("provider"));
        let drops = Arc::new(AtomicUsize::new(0));
        let snapshot = TrafficPolicySnapshot::new(
            PolicyGeneration::new(7).unwrap(),
            snapshot_identity,
            DefaultDecision::Deny,
            vec![],
            vec![Rule::delegate(
                id("delegate"),
                RulePredicates::any(),
                action,
                Effect::new("staged", &drops),
            )],
        )
        .unwrap();
        let facts = facts("GET", "https://example.test/", vec![]);
        let headers = policy_header_facts(&facts, &[]);
        let original_identity = dynamic_identity(0x5a);
        let original = input_with_identity(&facts, 1, &headers, &original_identity);

        // The same principal, groups, and expiry under a different stamp is a
        // different identity: the pending authorization cannot be completed.
        let delegated = delegate_from(snapshot.evaluate(&original).unwrap());
        let changed_identity = dynamic_identity(0x5b);
        let changed = input_with_identity(&facts, 1, &headers, &changed_identity);
        assert!(matches!(
            snapshot.resolve_delegate(delegated, ProviderDisposition::Pass, &changed),
            Err(AclError::InputBindingMismatch)
        ));

        // A resolver-generation identity with the same facts and the same
        // opaque bytes is not interchangeable either.
        let delegated = delegate_from(snapshot.evaluate(&original).unwrap());
        let resolver_identity = access_identity::authenticated_identity_context_fixture();
        let resolver = input_with_identity(&facts, 1, &headers, &resolver_identity);
        assert!(matches!(
            snapshot.resolve_delegate(delegated, ProviderDisposition::Pass, &resolver),
            Err(AclError::InputBindingMismatch)
        ));

        // The same stamp, minted again, completes the pending authorization.
        let delegated = delegate_from(snapshot.evaluate(&original).unwrap());
        let reminted_identity = dynamic_identity(0x5a);
        let reminted = input_with_identity(&facts, 1, &headers, &reminted_identity);
        assert!(
            snapshot
                .resolve_delegate(delegated, ProviderDisposition::Pass, &reminted)
                .is_ok()
        );
    }

    #[test]
    fn evaluate_and_delegate_resolution_reject_wrong_sensitive_partition() {
        let sensitive = HeaderName::new("authorization").unwrap();
        let identity = SnapshotIdentity::new();
        let action = ProductActionRef::new(&identity, id("provider"));
        let drops = Arc::new(AtomicUsize::new(0));
        let snapshot = TrafficPolicySnapshot::new(
            PolicyGeneration::new(17).unwrap(),
            identity,
            DefaultDecision::Allow,
            vec![sensitive.clone()],
            vec![Rule::delegate(
                id("delegate"),
                RulePredicates::any(),
                action,
                Effect::new("staged", &drops),
            )],
        )
        .unwrap();
        let base_facts = facts("GET", "https://example.test/", vec![]);
        let wrong_partition = PolicyHeaderFacts::new(Vec::new(), Vec::new()).unwrap();
        let wrong_input = input(&base_facts, 4, &wrong_partition);
        assert!(matches!(
            snapshot.evaluate(&wrong_input),
            Err(AclError::InvalidPredicate)
        ));

        let leaked_facts = facts(
            "GET",
            "https://example.test/",
            vec![header("authorization", b"must-not-be-visible")],
        );
        let leaked_partition =
            PolicyHeaderFacts::new(leaked_facts.headers().to_vec(), Vec::new()).unwrap();
        let leaked_input = input(&leaked_facts, 4, &leaked_partition);
        assert!(matches!(
            snapshot.evaluate(&leaked_input),
            Err(AclError::InvalidPredicate)
        ));

        let valid_partition = PolicyHeaderFacts::new(Vec::new(), vec![sensitive]).unwrap();
        let valid_input = input(&base_facts, 4, &valid_partition);
        let delegated = delegate_from(snapshot.evaluate(&valid_input).unwrap());
        assert!(matches!(
            snapshot.resolve_delegate(delegated, ProviderDisposition::Allow, &wrong_input),
            Err(AclError::InvalidPredicate)
        ));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn foreign_action_and_sensitive_value_predicate_are_rejected() {
        let identity = SnapshotIdentity::new();
        let foreign = SnapshotIdentity::new();
        let drops = Arc::new(AtomicUsize::new(0));
        let foreign_rule = Rule::delegate(
            id("delegate"),
            RulePredicates::any(),
            ProductActionRef::new(&foreign, id("provider")),
            Effect::new("staged", &drops),
        );
        assert!(matches!(
            TrafficPolicySnapshot::new(
                PolicyGeneration::new(1).unwrap(),
                identity.clone(),
                DefaultDecision::Deny,
                vec![],
                vec![foreign_rule],
            ),
            Err(AclError::ForeignSnapshot)
        ));

        let sensitive = HeaderName::new("authorization").unwrap();
        let predicate = HeaderPredicate::any_value(
            sensitive.clone(),
            vec![HeaderValue::new(b"hidden".to_vec()).unwrap()],
        )
        .unwrap();
        let rule = Rule::allow(
            id("bad-sensitive-rule"),
            RulePredicates::new(vec![], vec![], vec![], vec![predicate], None, None).unwrap(),
            Effect::new("never", &drops),
        );
        assert!(matches!(
            TrafficPolicySnapshot::new(
                PolicyGeneration::new(1).unwrap(),
                identity,
                DefaultDecision::Deny,
                vec![sensitive],
                vec![rule],
            ),
            Err(AclError::InvalidPredicate)
        ));
    }

    #[test]
    fn malformed_sensitive_presence_and_noncanonical_cidrs_are_rejected() {
        assert_eq!(
            PeerCidr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 24),
            Err(AclError::InvalidPredicate)
        );
        assert_eq!(
            PeerCidr::new(
                IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()),
                128,
            ),
            Err(AclError::InvalidPredicate)
        );

        let sensitive = HeaderName::new("authorization").unwrap();
        let snapshot: TrafficPolicySnapshot<Effect> = TrafficPolicySnapshot::new(
            PolicyGeneration::new(1).unwrap(),
            SnapshotIdentity::new(),
            DefaultDecision::Allow,
            vec![sensitive.clone()],
            vec![],
        )
        .unwrap();
        let base_facts = facts("GET", "https://example.test/", vec![]);
        let duplicates = vec![sensitive.clone(), sensitive];
        assert!(matches!(
            PolicyHeaderFacts::new(Vec::new(), duplicates),
            Err(http_access_types::BindingError::InvalidInput)
        ));

        let leaked_facts = facts(
            "GET",
            "https://example.test/",
            vec![header("authorization", b"must-not-be-visible")],
        );
        let partition = PolicyHeaderFacts::new(
            leaked_facts.headers().to_vec(),
            snapshot.sensitive_headers.clone(),
        )
        .unwrap();
        assert!(matches!(
            EvaluationInput::new(
                &leaked_facts,
                "192.0.2.19".parse().unwrap(),
                Some("192.0.2.19".parse().unwrap()),
                &partition,
                7,
                BodyRepresentation::PreservedContentCoded,
                BodyObservation::unobserved(),
                &IdentityContext::Disabled,
                None,
                None,
                false,
            ),
            Err(AclError::InvalidPredicate)
        ));

        let sensitive_facts =
            PolicyHeaderFacts::new(Vec::new(), snapshot.sensitive_headers.clone()).unwrap();
        let mapped_peer = EvaluationInput::new(
            &base_facts,
            IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()),
            Some(IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped())),
            &sensitive_facts,
            7,
            BodyRepresentation::PreservedContentCoded,
            BodyObservation::unobserved(),
            &IdentityContext::Disabled,
            None,
            None,
            false,
        )
        .unwrap();
        let native_peer = EvaluationInput::new(
            &base_facts,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            &sensitive_facts,
            7,
            BodyRepresentation::PreservedContentCoded,
            BodyObservation::unobserved(),
            &IdentityContext::Disabled,
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(mapped_peer.request_binding(), native_peer.request_binding());
        assert_eq!(
            mapped_peer.request_binding_peer_ip(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
        );
        assert_eq!(
            mapped_peer.policy_peer_ip(),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        );
        assert!(matches!(
            snapshot.evaluate(&mapped_peer),
            Ok(PolicyEvaluation::Allow { .. })
        ));
    }

    #[test]
    fn remote_ingress_has_no_peer_authority_but_retains_identity_rules() {
        let authenticated = access_identity::authenticated_identity_context_fixture();
        let drops = Arc::new(AtomicUsize::new(0));
        let snapshot = TrafficPolicySnapshot::new(
            PolicyGeneration::new(17).unwrap(),
            SnapshotIdentity::new(),
            DefaultDecision::Deny,
            vec![],
            vec![
                Rule::deny(
                    id("all-ipv4-peers"),
                    RulePredicates::new(
                        vec![],
                        vec![],
                        vec![PeerCidr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap()],
                        vec![],
                        None,
                        None,
                    )
                    .unwrap(),
                ),
                Rule::deny(
                    id("binding-sentinel"),
                    RulePredicates::new(
                        vec![],
                        vec![],
                        vec![PeerCidr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32).unwrap()],
                        vec![],
                        None,
                        None,
                    )
                    .unwrap(),
                ),
                Rule::allow(
                    id("authenticated"),
                    RulePredicates::new(
                        vec![],
                        vec![],
                        vec![],
                        vec![],
                        Some(
                            IdentityPredicate::new(vec![IdentityState::Authenticated], vec![])
                                .unwrap(),
                        ),
                        None,
                    )
                    .unwrap(),
                    Effect::new("identity", &drops),
                ),
            ],
        )
        .unwrap();
        let request_facts = facts("GET", "https://example.test/", vec![]);
        let header_facts = policy_header_facts(&request_facts, &[]);
        let remote = EvaluationInput::new(
            &request_facts,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            None,
            &header_facts,
            17,
            BodyRepresentation::PreservedContentCoded,
            BodyObservation::unobserved(),
            &authenticated,
            None,
            None,
            false,
        )
        .unwrap();

        let PolicyEvaluation::Allow {
            provenance,
            effects: MatchedEffects::Rule(effect),
        } = snapshot.evaluate(&remote).unwrap()
        else {
            panic!("expected identity rule to match")
        };
        assert_eq!(effect.name, "identity");
        assert_eq!(
            provenance.effective_policy(),
            &EffectivePolicy::Rule {
                id: id("authenticated"),
                ordinal: 2,
            }
        );
        assert_eq!(
            remote.request_binding_peer_ip(),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(remote.policy_peer_ip(), None);
    }

    #[test]
    fn delegate_resume_cannot_acquire_peer_authority() {
        let authenticated = access_identity::authenticated_identity_context_fixture();
        let identity = SnapshotIdentity::new();
        let action = ProductActionRef::new(&identity, id("provider"));
        let drops = Arc::new(AtomicUsize::new(0));
        let snapshot = TrafficPolicySnapshot::new(
            PolicyGeneration::new(18).unwrap(),
            identity,
            DefaultDecision::Deny,
            vec![],
            vec![
                Rule::delegate(
                    id("delegate"),
                    RulePredicates::any(),
                    action,
                    Effect::new("delegate", &drops),
                ),
                Rule::allow(
                    id("peer"),
                    RulePredicates::new(
                        vec![],
                        vec![],
                        vec![PeerCidr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap()],
                        vec![],
                        None,
                        None,
                    )
                    .unwrap(),
                    Effect::new("peer", &drops),
                ),
            ],
        )
        .unwrap();
        let request_facts = facts("GET", "https://example.test/", vec![]);
        let header_facts = policy_header_facts(&request_facts, &[]);
        let remote = EvaluationInput::new(
            &request_facts,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            None,
            &header_facts,
            18,
            BodyRepresentation::PreservedContentCoded,
            BodyObservation::unobserved(),
            &authenticated,
            None,
            None,
            false,
        )
        .unwrap();

        let delegated = delegate_from(snapshot.evaluate(&remote).unwrap());
        let PolicyEvaluation::Deny { provenance } = snapshot
            .resolve_delegate(delegated, ProviderDisposition::Pass, &remote)
            .unwrap()
        else {
            panic!("expected remote peer predicate to remain unavailable")
        };
        assert_eq!(provenance.effective_policy(), &EffectivePolicy::Default);

        assert!(matches!(
            EvaluationInput::new(
                &request_facts,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                &header_facts,
                18,
                BodyRepresentation::PreservedContentCoded,
                BodyObservation::unobserved(),
                &authenticated,
                None,
                None,
                false,
            ),
            Err(AclError::InvalidPredicate)
        ));

        let authoritative = EvaluationInput::new(
            &request_facts,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 19)),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 19))),
            &header_facts,
            18,
            BodyRepresentation::PreservedContentCoded,
            BodyObservation::unobserved(),
            &authenticated,
            None,
            None,
            false,
        )
        .unwrap();
        let delegated = delegate_from(snapshot.evaluate(&remote).unwrap());
        assert!(matches!(
            snapshot.resolve_delegate(delegated, ProviderDisposition::Pass, &authoritative),
            Err(AclError::InputBindingMismatch)
        ));
    }

    #[test]
    fn remote_sentinel_accepts_every_identity_state_and_rejects_projection_mismatches() {
        let request_facts = facts("GET", "https://example.test/", vec![]);
        let header_facts = policy_header_facts(&request_facts, &[]);
        let evaluate = |request_binding_peer_ip, policy_peer_ip| {
            EvaluationInput::new(
                &request_facts,
                request_binding_peer_ip,
                policy_peer_ip,
                &header_facts,
                19,
                BodyRepresentation::PreservedContentCoded,
                BodyObservation::unobserved(),
                &IdentityContext::Disabled,
                None,
                None,
                false,
            )
        };

        for (request_binding_peer_ip, policy_peer_ip) in [
            (
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 19)),
                Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20))),
            ),
            (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 19)), None),
            (
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            ),
            (IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), None),
            (IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()), None),
        ] {
            assert!(matches!(
                evaluate(request_binding_peer_ip, policy_peer_ip),
                Err(AclError::InvalidPredicate)
            ));
        }

        let identities = [
            IdentityContext::Disabled,
            IdentityContext::Anonymous,
            access_identity::authenticated_identity_context_fixture(),
        ];
        for identity in identities {
            let input = EvaluationInput::new(
                &request_facts,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                None,
                &header_facts,
                19,
                BodyRepresentation::PreservedContentCoded,
                BodyObservation::unobserved(),
                &identity,
                None,
                None,
                false,
            )
            .unwrap();
            assert_eq!(
                input.request_binding_peer_ip(),
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            );
            assert_eq!(input.policy_peer_ip(), None);
            assert_eq!(input.identity, &identity);
        }
    }
}
