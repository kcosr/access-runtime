//! Canonical security bindings and bounded managed wire input.

use std::fmt;
use std::net::IpAddr;

use access_execution_context::ExecutionContext;
use access_identity::{AssertedSubjectDisposition, AssertedSubjectEvidence, IdentityBinding};
use serde::Deserialize;
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use sha2::{Digest, Sha256};

use crate::{
    BodyFraming, CanonicalUrl, DecisionProvenance, DecisionReason, DecisionReasonCategory,
    EffectivePolicy, HeaderName, HttpProtocol, HttpScheme, HttpVersion, IngressMode,
    InterceptedRequestFacts, PolicyGeneration, Route, StableId, TlsTrust, TransportSecurity,
    UpgradeIntent, UpgradeProtocol,
};

/// Canonical security-binding schema revision.
pub const BINDING_VERSION: u16 = 1;
const MAX_MANAGED_JSON_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_CANONICAL_BINDING_BYTES: usize = MAX_MANAGED_JSON_BYTES;
const MAX_MANAGED_DEPTH: usize = 32;
const MAX_MANAGED_STRING_BYTES: usize = 4 * 1024;
const MAX_MANAGED_LIST_ITEMS: usize = 256;
const MAX_SENSITIVE_HEADER_NAMES: usize = 4_096;

macro_rules! binding_digest {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Clone, Copy)]
        pub struct $name([u8; 32]);

        impl $name {
            /// Creates a binding from its complete digest bytes.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            /// Returns all digest bytes.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            /// Returns exactly 64 lower-case hexadecimal characters.
            #[must_use]
            pub fn to_wire(&self) -> String {
                lower_hex(&self.0)
            }

            /// Parses exactly 64 lower-case hexadecimal characters.
            ///
            /// # Errors
            ///
            /// Returns [`BindingError::InvalidDigest`] for every other spelling.
            pub fn from_wire(value: &str) -> Result<Self, BindingError> {
                parse_lower_hex_32(value).map(Self)
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                constant_time_eq(&self.0, &other.0)
            }
        }

        impl Eq for $name {}

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter
                    .debug_tuple(stringify!($name))
                    .field(&self.to_wire())
                    .finish()
            }
        }
    };
}

binding_digest!(
    RequestBinding,
    "A canonical binding to one request revision."
);
binding_digest!(
    PlanBinding,
    "A canonical binding to complete forwarding intent."
);
binding_digest!(
    ReleaseHandleBinding,
    "A canonical binding to one managed credential release handle."
);
binding_digest!(
    AuditEventBinding,
    "A canonical binding to a pre-forward audit event."
);
binding_digest!(
    TerminalAuditEventBinding,
    "A canonical binding to one terminal result for a started audit event."
);

/// The byte representation currently owned by a request body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BodyRepresentation {
    /// Original content-coded bytes are preserved.
    PreservedContentCoded,
    /// Mandatory decoding or replacement produced identity-coded bytes.
    CanonicalIdentity,
}

/// Read-only state exposed by a checked body observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BodyObservationState {
    /// No body byte has been consumed and the original stream remains intact.
    Unobserved,
    /// The entire replayable representation was observed and hashed.
    Complete {
        /// Complete byte length.
        length: u64,
        /// SHA-256 over exactly the current representation bytes.
        digest: [u8; 32],
    },
}

/// Checked evidence of whether the complete current body was observed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BodyObservation(BodyObservationState);

impl BodyObservation {
    /// Creates evidence for an untouched intact body stream.
    #[must_use]
    pub const fn unobserved() -> Self {
        Self(BodyObservationState::Unobserved)
    }

    /// Creates a complete observation from bounded body bytes.
    #[must_use]
    pub fn complete(bytes: &[u8]) -> Self {
        Self::complete_fragments(std::iter::once(bytes))
    }

    /// Creates a complete observation by hashing ordered body fragments without
    /// requiring a second contiguous body allocation.
    #[must_use]
    pub fn complete_fragments<'a>(fragments: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut length = 0_u64;
        let mut digest = Sha256::new();
        for fragment in fragments {
            length = length.saturating_add(u64::try_from(fragment.len()).unwrap_or(u64::MAX));
            digest.update(fragment);
        }
        Self(BodyObservationState::Complete {
            length,
            digest: digest.finalize().into(),
        })
    }

    /// Creates a complete observation from an incrementally computed digest.
    ///
    /// This lets a single-pass runtime discard published chunks while retaining
    /// only fixed-size binding evidence.
    #[must_use]
    pub const fn complete_digest(length: u64, digest: [u8; 32]) -> Self {
        Self(BodyObservationState::Complete { length, digest })
    }

    /// Returns the checked observation state.
    #[must_use]
    pub const fn state(self) -> BodyObservationState {
        self.0
    }
}

/// Borrowed, complete inputs for canonical request binding.
#[derive(Clone, Copy)]
pub struct RequestBindingInput<'a> {
    /// Current checked facts, including current ordered headers.
    pub facts: &'a InterceptedRequestFacts,
    /// Canonical peer IP used by policy.
    pub peer_ip: IpAddr,
    /// Sorted, duplicate-free names of present sensitive headers.
    pub sensitive_header_presence: &'a [HeaderName],
    /// Current request header/body revision.
    pub revision: u64,
    /// Current body byte representation.
    pub body_representation: BodyRepresentation,
    /// Complete/unobserved body state.
    pub body_observation: BodyObservation,
    /// Opaque canonical binding for the complete checked identity admitted to
    /// this request.
    pub identity_binding: &'a IdentityBinding,
    /// Optional checked execution context admitted to this request.
    pub execution_context: Option<&'a ExecutionContext>,
    /// Whether the ingress request declared any trailers, including an empty declaration.
    pub request_trailers_declared: bool,
    /// Private checked assertion evidence, bound to the exact effective identity.
    pub asserted_subject: Option<&'a AssertedSubjectEvidence>,
}

/// Atomic result of partitioning complete checked headers at a trusted ingress
/// boundary using one exact sensitive-header set.
#[derive(Clone, Eq, PartialEq)]
pub struct PolicyHeaderFacts {
    ordinary_headers: Vec<crate::HeaderField>,
    sensitive_header_presence: Vec<HeaderName>,
    sensitive_headers: Vec<HeaderName>,
}

impl PolicyHeaderFacts {
    /// Partitions complete ordered headers into policy-visible fields and a
    /// value-omitted sensitive-presence side list.
    ///
    /// # Errors
    ///
    /// Rejects noncanonical header order or a noncanonical/oversized sensitive
    /// set. Callers must invoke this before discarding any ingress header.
    pub fn new(
        headers: Vec<crate::HeaderField>,
        sensitive_headers: Vec<HeaderName>,
    ) -> Result<Self, BindingError> {
        if sensitive_headers.len() > MAX_SENSITIVE_HEADER_NAMES
            || sensitive_headers.windows(2).any(|pair| pair[0] >= pair[1])
            || headers
                .windows(2)
                .any(|pair| pair[0].name() > pair[1].name())
        {
            return Err(BindingError::InvalidInput);
        }
        let mut ordinary_headers = Vec::new();
        ordinary_headers
            .try_reserve_exact(headers.len())
            .map_err(|_| BindingError::ResourceLimit)?;
        let mut sensitive_header_presence = Vec::new();
        sensitive_header_presence
            .try_reserve_exact(sensitive_headers.len())
            .map_err(|_| BindingError::ResourceLimit)?;
        for field in headers {
            if sensitive_headers.binary_search(field.name()).is_ok() {
                if sensitive_header_presence.last() != Some(field.name()) {
                    let (name, _value) = field.into_parts();
                    sensitive_header_presence.push(name);
                }
            } else {
                ordinary_headers.push(field);
            }
        }
        Self::from_partitioned(
            ordinary_headers,
            sensitive_header_presence,
            sensitive_headers,
        )
    }

    /// Accepts a trusted value-free partition of checked request headers.
    ///
    /// This constructor lets an ingress boundary retain sensitive name
    /// presence without first copying sensitive values into generic header
    /// storage.
    ///
    /// # Errors
    ///
    /// Rejects noncanonical ordinary fields, noncanonical or oversized
    /// sensitive sets, presence outside the sensitive set, or a sensitive
    /// field in the ordinary partition.
    pub fn from_partitioned(
        ordinary_headers: Vec<crate::HeaderField>,
        sensitive_header_presence: Vec<HeaderName>,
        sensitive_headers: Vec<HeaderName>,
    ) -> Result<Self, BindingError> {
        if sensitive_headers.len() > MAX_SENSITIVE_HEADER_NAMES
            || sensitive_headers.windows(2).any(|pair| pair[0] >= pair[1])
            || sensitive_header_presence.len() > MAX_SENSITIVE_HEADER_NAMES
            || sensitive_header_presence
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            || ordinary_headers
                .windows(2)
                .any(|pair| pair[0].name() > pair[1].name())
            || sensitive_header_presence
                .iter()
                .any(|name| sensitive_headers.binary_search(name).is_err())
            || ordinary_headers
                .iter()
                .any(|field| sensitive_headers.binary_search(field.name()).is_ok())
        {
            return Err(BindingError::InvalidInput);
        }
        Ok(Self {
            ordinary_headers,
            sensitive_header_presence,
            sensitive_headers,
        })
    }

    /// Returns policy-visible ordinary headers.
    #[must_use]
    pub fn ordinary_headers(&self) -> &[crate::HeaderField] {
        &self.ordinary_headers
    }

    /// Returns every present sensitive name, sorted and duplicate-free.
    #[must_use]
    pub fn sensitive_header_presence(&self) -> &[HeaderName] {
        &self.sensitive_header_presence
    }

    /// Returns the exact sensitive set used by the trusted partition.
    #[must_use]
    pub fn sensitive_headers(&self) -> &[HeaderName] {
        &self.sensitive_headers
    }

    /// Rebinds post-mutation ordinary headers while preserving the trusted
    /// sensitive set and original value-omitted presence evidence.
    ///
    /// # Errors
    ///
    /// Rejects noncanonical headers or any attempt to introduce a configured
    /// sensitive field through an ordinary mutation.
    pub fn with_ordinary_headers(
        &self,
        headers: Vec<crate::HeaderField>,
    ) -> Result<Self, BindingError> {
        if headers
            .windows(2)
            .any(|pair| pair[0].name() > pair[1].name())
            || headers
                .iter()
                .any(|field| self.sensitive_headers.binary_search(field.name()).is_ok())
        {
            return Err(BindingError::InvalidInput);
        }
        Ok(Self {
            ordinary_headers: headers,
            sensitive_header_presence: self.sensitive_header_presence.clone(),
            sensitive_headers: self.sensitive_headers.clone(),
        })
    }

    /// Rebinds headers after complete canonical-identity normalization.
    ///
    /// This removes stale coding, framing, and trailer declarations from both
    /// ordinary facts and value-omitted sensitive-presence evidence while
    /// preserving the configured sensitive-name set.
    ///
    /// # Errors
    ///
    /// Rejects noncanonical headers, configured sensitive fields in the
    /// ordinary partition, or retained canonical-identity metadata.
    pub fn with_canonical_identity_headers(
        &self,
        headers: Vec<crate::HeaderField>,
    ) -> Result<Self, BindingError> {
        let mut rebound = self.with_ordinary_headers(headers)?;
        if rebound
            .ordinary_headers
            .iter()
            .any(|field| canonical_identity_forbidden_header(field.name().as_str()))
        {
            return Err(BindingError::InvalidInput);
        }
        rebound
            .sensitive_header_presence
            .retain(|name| !canonical_identity_forbidden_header(name.as_str()));
        Ok(rebound)
    }
}

impl fmt::Debug for PolicyHeaderFacts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PolicyHeaderFacts")
            .field("ordinary_header_count", &self.ordinary_headers.len())
            .field(
                "sensitive_header_presence_count",
                &self.sensitive_header_presence.len(),
            )
            .field("sensitive_header_count", &self.sensitive_headers.len())
            .finish_non_exhaustive()
    }
}

/// A sanitized binding or managed-wire failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum BindingError {
    /// A length/count overflowed the canonical `u32` representation.
    LengthOverflow,
    /// Input fields were not canonical or were mutually inconsistent.
    InvalidInput,
    /// A wire digest was not exactly lower-case 32-byte hexadecimal.
    InvalidDigest,
    /// Managed JSON exceeded a depth, collection, string, or envelope bound.
    ResourceLimit,
    /// Managed JSON did not match the strict version-1 shape.
    InvalidManagedWire,
}

impl fmt::Display for BindingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::LengthOverflow => "canonical binding length overflow",
            Self::InvalidInput => "invalid canonical binding input",
            Self::InvalidDigest => "invalid binding digest",
            Self::ResourceLimit => "managed input exceeds its resource bound",
            Self::InvalidManagedWire => "invalid managed decision",
        })
    }
}

impl std::error::Error for BindingError {}

impl RequestBinding {
    /// Computes a version-4 request binding.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the sensitive-presence list is not
    /// canonical or a canonical length cannot be represented.
    pub fn compute(input: RequestBindingInput<'_>) -> Result<Self, BindingError> {
        Ok(Self(Sha256::digest(Self::canonical_bytes(input)?).into()))
    }

    /// Returns the complete domain-prefixed version-4 canonical byte string.
    ///
    /// Assertion-bearing bytes contain private subject evidence. Use them only
    /// for binding construction or controlled conformance checks, never logs,
    /// capture, or generic diagnostics.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when the sensitive-presence list is not
    /// canonical or a canonical length cannot be represented.
    pub fn canonical_bytes(input: RequestBindingInput<'_>) -> Result<Vec<u8>, BindingError> {
        if input.asserted_subject.is_some_and(|assertion| {
            assertion.expected_identity_binding() != input.identity_binding
        }) || input
            .sensitive_header_presence
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
            || !body_state_is_coherent(
                input.facts.body().framing(),
                input.body_representation,
                input.body_observation,
            )
            || (input.body_representation == BodyRepresentation::CanonicalIdentity
                && (input
                    .facts
                    .headers()
                    .iter()
                    .any(|field| canonical_identity_forbidden_header(field.name().as_str()))
                    || input
                        .sensitive_header_presence
                        .iter()
                        .any(|name| canonical_identity_forbidden_header(name.as_str()))))
        {
            return Err(BindingError::InvalidInput);
        }
        let mut encoder = CanonicalEncoder::new(b"access-runtime/request-binding/v4\0");
        encoder.u16(BINDING_VERSION);
        encoder.u8(ingress_tag(input.facts.ingress_mode()));
        encoder.u8(http_version_tag(input.facts.version()));
        encoder.bytes(input.facts.method().as_str().as_bytes())?;
        encoder.url(input.facts.url())?;
        encoder.count(input.facts.headers().len())?;
        for field in input.facts.headers() {
            encoder.bytes(field.name().as_str().as_bytes())?;
            encoder.bytes(field.value().as_bytes())?;
        }
        encoder.body_framing(input.facts.body().framing());
        encoder.upgrade(input.facts.upgrade())?;
        encoder.ip(input.peer_ip);
        encoder.count(input.sensitive_header_presence.len())?;
        for name in input.sensitive_header_presence {
            encoder.bytes(name.as_str().as_bytes())?;
        }
        encoder.u64(input.revision);
        encoder.u8(body_representation_tag(input.body_representation));
        encoder.body_observation(input.body_observation);
        encoder.bytes(input.identity_binding.as_bytes())?;
        encoder.optional_bytes(
            input
                .execution_context
                .map(ExecutionContext::as_str)
                .map(str::as_bytes),
        )?;
        encoder.u8(u8::from(input.request_trailers_declared));
        match input.asserted_subject {
            None => encoder.u8(0),
            Some(assertion) => {
                encoder.u8(1);
                encoder.u8(1);
                encoder.bytes(assertion.caller().authority().as_str().as_bytes())?;
                encoder.u8(match assertion.caller().kind() {
                    access_identity::PrincipalKind::User => 1,
                    access_identity::PrincipalKind::ServiceAccount => 2,
                    access_identity::PrincipalKind::System => 3,
                });
                encoder.bytes(assertion.caller().id().as_str().as_bytes())?;
                encoder.bytes(assertion.scope().as_str().as_bytes())?;
                encoder.bytes(assertion.namespace().as_str().as_bytes())?;
                assertion
                    .name()
                    .expose(|name| encoder.bytes(name.as_bytes()))?;
                encoder.u8(match assertion.disposition() {
                    AssertedSubjectDisposition::Subject => 0,
                    AssertedSubjectDisposition::Caller => 1,
                });
                let mut generation = [0; 32];
                assertion.security_generation().write_bytes(&mut generation);
                encoder.fixed(&generation);
            }
        }
        encoder.into_bytes()
    }
}

fn canonical_identity_forbidden_header(name: &str) -> bool {
    matches!(
        name,
        "content-encoding" | "content-length" | "transfer-encoding" | "trailer"
    )
}

fn body_state_is_coherent(
    framing: BodyFraming,
    representation: BodyRepresentation,
    observation: BodyObservation,
) -> bool {
    match observation.state() {
        BodyObservationState::Unobserved => {
            representation == BodyRepresentation::PreservedContentCoded
        }
        BodyObservationState::Complete { length, .. } => match framing {
            BodyFraming::None | BodyFraming::ContentLength(0) => length == 0,
            BodyFraming::ContentLength(expected) => length == expected,
            BodyFraming::Chunked | BodyFraming::Http2Stream => true,
        },
    }
}

/// A bounded checked identifier accepted from managed wire input.
#[derive(Eq, PartialEq)]
pub struct WireId(String);

impl WireId {
    fn new(value: String) -> Result<Self, BindingError> {
        if value.is_empty()
            || value.len() > MAX_MANAGED_STRING_BYTES
            || value.chars().any(char::is_control)
        {
            return Err(BindingError::InvalidManagedWire);
        }
        Ok(Self(value))
    }

    /// Returns the checked wire identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for WireId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireId")
            .field("byte_length", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// One managed credential and corresponding release handle.
#[derive(Debug)]
pub struct ManagedCredentialHandle {
    credential_id: WireId,
    material_version: u64,
    release_handle_id: WireId,
    handle_version: u64,
    release_handle_binding: ReleaseHandleBinding,
}

impl ManagedCredentialHandle {
    /// Returns the managed credential identifier.
    #[must_use]
    pub const fn credential_id(&self) -> &WireId {
        &self.credential_id
    }

    /// Returns the required credential material version.
    #[must_use]
    pub const fn material_version(&self) -> u64 {
        self.material_version
    }

    /// Returns the managed release-handle identifier.
    #[must_use]
    pub const fn release_handle_id(&self) -> &WireId {
        &self.release_handle_id
    }

    /// Returns the managed handle version.
    #[must_use]
    pub const fn handle_version(&self) -> u64 {
        self.handle_version
    }

    /// Returns the asserted release-handle binding.
    #[must_use]
    pub const fn release_handle_binding(&self) -> ReleaseHandleBinding {
        self.release_handle_binding
    }
}

/// Bounded untrusted managed forwarding data.
pub struct ManagedWirePlan {
    request_binding: RequestBinding,
    plan_binding: PlanBinding,
    plan_template_id: WireId,
    deployment_id: WireId,
    workload_id: WireId,
    trusted_enforcer_id: WireId,
    policy_generation: PolicyGeneration,
    nonce: [u8; 32],
    expires_at_unix_ms: u64,
    credential_handles: Vec<ManagedCredentialHandle>,
}

impl fmt::Debug for ManagedWirePlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ManagedWirePlan")
            .field("request_binding", &self.request_binding)
            .field("plan_binding", &self.plan_binding)
            .field("plan_template_id", &self.plan_template_id)
            .field("deployment_id", &self.deployment_id)
            .field("workload_id", &self.workload_id)
            .field("trusted_enforcer_id", &self.trusted_enforcer_id)
            .field("policy_generation", &self.policy_generation)
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .field("credential_handle_count", &self.credential_handles.len())
            .finish_non_exhaustive()
    }
}

impl ManagedWirePlan {
    /// Returns the asserted request binding.
    #[must_use]
    pub const fn request_binding(&self) -> RequestBinding {
        self.request_binding
    }

    /// Returns the asserted complete plan binding.
    #[must_use]
    pub const fn plan_binding(&self) -> PlanBinding {
        self.plan_binding
    }

    /// Returns the local managed-template lookup key.
    #[must_use]
    pub const fn plan_template_id(&self) -> &WireId {
        &self.plan_template_id
    }

    /// Returns the deployment identity.
    #[must_use]
    pub const fn deployment_id(&self) -> &WireId {
        &self.deployment_id
    }

    /// Returns the workload identity.
    #[must_use]
    pub const fn workload_id(&self) -> &WireId {
        &self.workload_id
    }

    /// Returns the trusted-enforcer identity.
    #[must_use]
    pub const fn trusted_enforcer_id(&self) -> &WireId {
        &self.trusted_enforcer_id
    }

    /// Returns the asserted policy generation.
    #[must_use]
    pub const fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }

    /// Returns the replay nonce.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }

    /// Returns the absolute managed expiry in Unix milliseconds.
    #[must_use]
    pub const fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }

    /// Returns handles in exact credential-mutation order.
    #[must_use]
    pub fn credential_handles(&self) -> &[ManagedCredentialHandle] {
        &self.credential_handles
    }
}

/// The only terminal states accepted from managed JSON.
#[derive(Debug)]
pub enum ManagedWireDecisionKind {
    /// Managed policy denied forwarding.
    Deny {
        /// Stable reason repeated by the provenance.
        reason: DecisionReason,
        /// Sanitized managed provenance.
        provenance: DecisionProvenance,
    },
    /// Untrusted managed forwarding data requiring local validation.
    Forward(ManagedWirePlan),
}

/// A bounded strictly decoded managed decision.
#[derive(Debug)]
pub struct ManagedWireDecision(ManagedWireDecisionKind);

impl ManagedWireDecision {
    /// Strictly decodes the version-1 managed JSON envelope.
    ///
    /// # Errors
    ///
    /// Rejects oversized/deep input, `null`, unknown or alternate fields,
    /// unsupported versions/states, invalid identifiers, and malformed digests.
    pub fn decode_json(input: &[u8]) -> Result<Self, BindingError> {
        if input.len() > MAX_MANAGED_JSON_BYTES {
            return Err(BindingError::ResourceLimit);
        }
        validate_json_string_tokens(input)?;
        validate_json_resources(input)?;
        let dto: ManagedEnvelopeDto =
            serde_json::from_slice(input).map_err(|_| BindingError::InvalidManagedWire)?;
        if dto.schema_version != BINDING_VERSION {
            return Err(BindingError::InvalidManagedWire);
        }
        let kind = match dto.decision {
            ManagedDecisionDto::Deny { reason, provenance } => {
                let reason = reason.checked();
                let provenance = provenance.checked()?;
                if reason != provenance.reason() {
                    return Err(BindingError::InvalidManagedWire);
                }
                ManagedWireDecisionKind::Deny { reason, provenance }
            }
            ManagedDecisionDto::Forward {
                request_binding,
                plan_binding,
                plan_template_id,
                deployment_id,
                workload_id,
                trusted_enforcer_id,
                policy_generation,
                nonce,
                expires_at_unix_ms,
                credential_handles,
            } => {
                if credential_handles.len() > MAX_MANAGED_LIST_ITEMS || policy_generation == 0 {
                    return Err(BindingError::InvalidManagedWire);
                }
                let handles = credential_handles
                    .into_iter()
                    .map(ManagedCredentialHandleDto::checked)
                    .collect::<Result<Vec<_>, _>>()?;
                ManagedWireDecisionKind::Forward(ManagedWirePlan {
                    request_binding: RequestBinding::from_wire(&request_binding)?,
                    plan_binding: PlanBinding::from_wire(&plan_binding)?,
                    plan_template_id: WireId::new(plan_template_id)?,
                    deployment_id: WireId::new(deployment_id)?,
                    workload_id: WireId::new(workload_id)?,
                    trusted_enforcer_id: WireId::new(trusted_enforcer_id)?,
                    policy_generation: PolicyGeneration::new(policy_generation)
                        .map_err(|_| BindingError::InvalidManagedWire)?,
                    nonce: parse_lower_hex_32(&nonce)?,
                    expires_at_unix_ms,
                    credential_handles: handles,
                })
            }
        };
        Ok(Self(kind))
    }

    /// Consumes the wrapper into its terminal state.
    #[must_use]
    pub fn into_kind(self) -> ManagedWireDecisionKind {
        self.0
    }
}

/// Inputs to one managed release-handle binding.
#[derive(Clone, Copy)]
pub struct ReleaseHandleBindingInput<'a> {
    /// Exact request binding.
    pub request_binding: RequestBinding,
    /// Exact forwarding-plan binding.
    pub plan_binding: PlanBinding,
    /// Checked deployment identity.
    pub deployment_id: &'a StableId,
    /// Checked workload identity.
    pub workload_id: &'a StableId,
    /// Checked trusted-enforcer identity.
    pub trusted_enforcer_id: &'a StableId,
    /// Policy generation.
    pub policy_generation: PolicyGeneration,
    /// Checked managed credential identifier.
    pub credential_id: &'a StableId,
    /// Credential material version.
    pub material_version: u64,
    /// Checked managed handle identifier.
    pub handle_id: &'a StableId,
    /// Managed handle version.
    pub handle_version: u64,
    /// Origin target.
    pub origin: &'a CanonicalUrl,
    /// Explicit route.
    pub route: &'a Route,
    /// Exact origin transport security.
    pub origin_security: &'a TransportSecurity,
    /// Replay nonce.
    pub nonce: [u8; 32],
    /// Absolute expiry in Unix milliseconds.
    pub expires_at_unix_ms: u64,
}

impl ReleaseHandleBinding {
    /// Computes a managed release-handle binding.
    ///
    /// # Errors
    ///
    /// Returns a sanitized canonical-length failure.
    pub fn compute(input: ReleaseHandleBindingInput<'_>) -> Result<Self, BindingError> {
        Ok(Self(Sha256::digest(Self::canonical_bytes(input)?).into()))
    }

    /// Returns the complete domain-prefixed version-6 canonical byte string.
    ///
    /// # Errors
    ///
    /// Returns a sanitized failure for zero versions or canonical-length overflow.
    pub fn canonical_bytes(input: ReleaseHandleBindingInput<'_>) -> Result<Vec<u8>, BindingError> {
        if input.material_version == 0 || input.handle_version == 0 {
            return Err(BindingError::InvalidInput);
        }
        let mut encoder = CanonicalEncoder::new(b"access-runtime/release-handle-binding/v6\0");
        encoder.u16(BINDING_VERSION);
        encoder.fixed(input.request_binding.as_bytes());
        encoder.fixed(input.plan_binding.as_bytes());
        encoder.bytes(input.deployment_id.as_str().as_bytes())?;
        encoder.bytes(input.workload_id.as_str().as_bytes())?;
        encoder.bytes(input.trusted_enforcer_id.as_str().as_bytes())?;
        encoder.u64(input.policy_generation.get());
        encoder.bytes(input.credential_id.as_str().as_bytes())?;
        encoder.u64(input.material_version);
        encoder.bytes(input.handle_id.as_str().as_bytes())?;
        encoder.u64(input.handle_version);
        encoder.url(input.origin)?;
        encoder.route(input.route)?;
        encoder.transport_security(input.origin_security)?;
        encoder.fixed(&input.nonce);
        encoder.u64(input.expires_at_unix_ms);
        encoder.into_bytes()
    }
}

/// Inputs to a pre-forward durable-audit binding.
#[derive(Clone, Copy)]
pub struct AuditEventBindingInput<'a> {
    /// Stable event identifier.
    pub event_id: &'a StableId,
    /// Exact request binding.
    pub request_binding: RequestBinding,
    /// Exact plan binding.
    pub plan_binding: PlanBinding,
    /// Release handles in credential-mutation order.
    pub release_handle_bindings: &'a [ReleaseHandleBinding],
    /// Policy generation.
    pub policy_generation: PolicyGeneration,
    /// Deployment identity.
    pub deployment_id: &'a StableId,
    /// Workload identity.
    pub workload_id: &'a StableId,
    /// Trusted-enforcer identity.
    pub trusted_enforcer_id: &'a StableId,
    /// Replay nonce.
    pub nonce: [u8; 32],
    /// Origin target.
    pub origin: &'a CanonicalUrl,
    /// Explicit route.
    pub route: &'a Route,
    /// Exact origin transport security.
    pub origin_security: &'a TransportSecurity,
    /// Absolute expiry in Unix milliseconds.
    pub expires_at_unix_ms: u64,
    /// Current request revision.
    pub request_revision: u64,
    /// Current body representation.
    pub body_representation: BodyRepresentation,
}

impl AuditEventBinding {
    /// Computes a pre-forward audit-event binding.
    ///
    /// # Errors
    ///
    /// Returns a sanitized canonical-length failure.
    pub fn compute(input: AuditEventBindingInput<'_>) -> Result<Self, BindingError> {
        Ok(Self(Sha256::digest(Self::canonical_bytes(input)?).into()))
    }

    /// Returns the complete domain-prefixed version-6 canonical byte string.
    ///
    /// # Errors
    ///
    /// Returns a sanitized failure for an oversized handle list or canonical
    /// length overflow.
    pub fn canonical_bytes(input: AuditEventBindingInput<'_>) -> Result<Vec<u8>, BindingError> {
        if input.release_handle_bindings.len() > MAX_MANAGED_LIST_ITEMS {
            return Err(BindingError::InvalidInput);
        }
        let mut encoder = CanonicalEncoder::new(b"access-runtime/audit-event-binding/v6\0");
        encoder.u16(BINDING_VERSION);
        encoder.u8(0);
        encoder.bytes(input.event_id.as_str().as_bytes())?;
        encoder.fixed(input.request_binding.as_bytes());
        encoder.fixed(input.plan_binding.as_bytes());
        encoder.count(input.release_handle_bindings.len())?;
        for binding in input.release_handle_bindings {
            encoder.fixed(binding.as_bytes());
        }
        encoder.u64(input.policy_generation.get());
        encoder.bytes(input.deployment_id.as_str().as_bytes())?;
        encoder.bytes(input.workload_id.as_str().as_bytes())?;
        encoder.bytes(input.trusted_enforcer_id.as_str().as_bytes())?;
        encoder.fixed(&input.nonce);
        encoder.url(input.origin)?;
        encoder.route(input.route)?;
        encoder.transport_security(input.origin_security)?;
        encoder.u64(input.expires_at_unix_ms);
        encoder.u64(input.request_revision);
        encoder.u8(body_representation_tag(input.body_representation));
        encoder.into_bytes()
    }
}

/// The exact neutral result of one managed operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalAuditResult {
    /// The managed operation reached normal completion.
    Completed,
    /// The managed operation failed with one sanitized reason.
    Failed {
        /// Stable product-independent failure reason.
        reason: DecisionReason,
    },
    /// The managed operation was cancelled with one sanitized reason.
    Cancelled {
        /// Stable product-independent cancellation reason.
        reason: DecisionReason,
    },
}

impl TerminalAuditResult {
    /// Returns the sanitized reason for a failed or cancelled result.
    #[must_use]
    pub const fn reason(self) -> Option<DecisionReason> {
        match self {
            Self::Completed => None,
            Self::Failed { reason } | Self::Cancelled { reason } => Some(reason),
        }
    }
}

/// Inputs to the separate terminal-audit binding domain.
#[derive(Clone, Copy)]
pub struct TerminalAuditEventBindingInput {
    /// Exact started-event binding whose pending terminal state is completed.
    pub started_event_binding: AuditEventBinding,
    /// Exact terminal result.
    pub result: TerminalAuditResult,
}

impl TerminalAuditEventBinding {
    /// Computes a terminal audit-event binding.
    ///
    /// # Errors
    ///
    /// Returns a sanitized canonical-length failure.
    pub fn compute(input: TerminalAuditEventBindingInput) -> Result<Self, BindingError> {
        Ok(Self(Sha256::digest(Self::canonical_bytes(input)?).into()))
    }

    /// Returns the frozen domain-prefixed version-1 canonical bytes.
    ///
    /// # Errors
    ///
    /// Returns a sanitized canonical-length failure.
    pub fn canonical_bytes(input: TerminalAuditEventBindingInput) -> Result<Vec<u8>, BindingError> {
        let mut encoder =
            CanonicalEncoder::new(b"access-runtime/terminal-audit-event-binding/v1\0");
        encoder.u16(BINDING_VERSION);
        encoder.fixed(input.started_event_binding.as_bytes());
        match input.result {
            TerminalAuditResult::Completed => encoder.u8(0),
            TerminalAuditResult::Failed { reason } => {
                encoder.u8(1);
                encode_terminal_reason(&mut encoder, reason);
            }
            TerminalAuditResult::Cancelled { reason } => {
                encoder.u8(2);
                encode_terminal_reason(&mut encoder, reason);
            }
        }
        encoder.into_bytes()
    }
}

fn encode_terminal_reason(encoder: &mut CanonicalEncoder, reason: DecisionReason) {
    let category = match reason.category() {
        DecisionReasonCategory::Policy => 0,
        DecisionReasonCategory::Provider => 1,
        DecisionReasonCategory::ProviderFailure => 2,
        DecisionReasonCategory::Loop => 3,
        DecisionReasonCategory::InvalidPlan => 4,
        DecisionReasonCategory::Expired => 5,
        DecisionReasonCategory::Audit => 6,
        DecisionReasonCategory::Transport => 7,
    };
    encoder.u8(category);
    encoder.u16(reason.code());
}

pub(crate) struct CanonicalEncoder {
    bytes: Vec<u8>,
    failure: Option<BindingError>,
    #[cfg(test)]
    reallocations: usize,
}

impl CanonicalEncoder {
    pub(crate) fn new(domain: &[u8]) -> Self {
        let mut value = Self {
            bytes: Vec::new(),
            failure: None,
            #[cfg(test)]
            reallocations: 0,
        };
        value.fixed(domain);
        value
    }

    pub(crate) fn into_bytes(self) -> Result<Vec<u8>, BindingError> {
        match self.failure {
            Some(error) => Err(error),
            None => Ok(self.bytes),
        }
    }

    #[cfg(test)]
    pub(crate) fn into_bytes_with_reallocations(self) -> Result<(Vec<u8>, usize), BindingError> {
        match self.failure {
            Some(error) => Err(error),
            None => Ok((self.bytes, self.reallocations)),
        }
    }

    pub(crate) fn fixed(&mut self, bytes: &[u8]) {
        if self.reserve(bytes.len()) {
            self.bytes.extend_from_slice(bytes);
        }
    }

    pub(crate) fn u8(&mut self, value: u8) {
        if self.reserve(1) {
            self.bytes.push(value);
        }
    }

    pub(crate) fn u16(&mut self, value: u16) {
        self.fixed(&value.to_be_bytes());
    }

    pub(crate) fn u32(&mut self, value: u32) {
        self.fixed(&value.to_be_bytes());
    }

    pub(crate) fn u64(&mut self, value: u64) {
        self.fixed(&value.to_be_bytes());
    }

    pub(crate) fn count(&mut self, value: usize) -> Result<(), BindingError> {
        self.u32(u32::try_from(value).map_err(|_| BindingError::LengthOverflow)?);
        Ok(())
    }

    pub(crate) fn bytes(&mut self, value: &[u8]) -> Result<(), BindingError> {
        self.count(value.len())?;
        self.fixed(value);
        Ok(())
    }

    fn reserve(&mut self, additional: usize) -> bool {
        if self.failure.is_some() {
            return false;
        }
        let Some(projected) = self.bytes.len().checked_add(additional) else {
            self.failure = Some(BindingError::LengthOverflow);
            return false;
        };
        if projected > MAX_CANONICAL_BINDING_BYTES {
            self.failure = Some(BindingError::ResourceLimit);
            return false;
        }
        if projected <= self.bytes.capacity() {
            return true;
        }
        let target_capacity = self
            .bytes
            .capacity()
            .max(1)
            .saturating_mul(2)
            .max(projected)
            .min(MAX_CANONICAL_BINDING_BYTES);
        if self
            .bytes
            .try_reserve_exact(target_capacity - self.bytes.len())
            .is_err()
        {
            self.failure = Some(BindingError::ResourceLimit);
            return false;
        }
        #[cfg(test)]
        {
            self.reallocations = self.reallocations.saturating_add(1);
        }
        true
    }

    pub(crate) fn optional_bytes(&mut self, value: Option<&[u8]>) -> Result<(), BindingError> {
        if let Some(value) = value {
            self.u8(1);
            self.bytes(value)?;
        } else {
            self.u8(0);
        }
        Ok(())
    }

    pub(crate) fn url(&mut self, value: &CanonicalUrl) -> Result<(), BindingError> {
        self.u8(scheme_tag(value.scheme()));
        self.bytes(value.authority().host().as_str().as_bytes())?;
        self.u16(value.authority().effective_port());
        self.bytes(value.path().as_bytes())?;
        self.optional_bytes(value.query().map(str::as_bytes))
    }

    pub(crate) fn http_protocol(&mut self, value: HttpProtocol) {
        self.u8(match value {
            HttpProtocol::Http1 => 0,
            HttpProtocol::Http2 => 1,
        });
    }

    pub(crate) fn transport_security(
        &mut self,
        value: &TransportSecurity,
    ) -> Result<(), BindingError> {
        match value {
            TransportSecurity::Cleartext => self.u8(0),
            TransportSecurity::Tls(tls) => {
                self.u8(1);
                self.bytes(tls.authenticated_name().as_str().as_bytes())?;
                self.tls_trust(tls.trust())?;
            }
        }
        Ok(())
    }

    fn tls_trust(&mut self, value: &TlsTrust) -> Result<(), BindingError> {
        match value {
            TlsTrust::SystemRoots => self.u8(0),
            TlsTrust::CustomRoots(reference) => {
                self.u8(1);
                self.opaque_ref(reference.id(), reference.version())?;
                self.fixed(reference.binding().as_bytes());
            }
            TlsTrust::SystemAndCustomRoots(reference) => {
                self.u8(2);
                self.opaque_ref(reference.id(), reference.version())?;
                self.fixed(reference.binding().as_bytes());
            }
            TlsTrust::Insecure => self.u8(3),
        }
        Ok(())
    }

    pub(crate) fn route(&mut self, value: &Route) -> Result<(), BindingError> {
        match value {
            Route::Direct { target } => {
                self.u8(0);
                match target {
                    crate::DirectConnectTarget::Origin => self.u8(0),
                    crate::DirectConnectTarget::Endpoint(endpoint) => {
                        self.u8(if endpoint.transport_pool_id().is_some() {
                            3
                        } else {
                            1
                        });
                        self.direct_endpoint(endpoint)?;
                    }
                    crate::DirectConnectTarget::SelectedPoolMember(selected) => {
                        self.u8(if selected.endpoint().transport_pool_id().is_some() {
                            4
                        } else {
                            2
                        });
                        self.bytes(selected.pool_id().as_str().as_bytes())?;
                        self.bytes(selected.distribution_policy_id().as_str().as_bytes())?;
                        self.direct_endpoint(selected.endpoint())?;
                    }
                }
            }
            Route::GenericParent { target, security } => {
                self.u8(1);
                self.url(target)?;
                self.transport_security(security)?;
            }
            Route::AclProxyParent { target, security } => {
                self.u8(2);
                self.url(target)?;
                self.transport_security(security)?;
            }
        }
        Ok(())
    }

    fn direct_endpoint(
        &mut self,
        endpoint: &crate::NamedDirectConnectEndpoint,
    ) -> Result<(), BindingError> {
        self.bytes(endpoint.id().as_str().as_bytes())?;
        self.bytes(endpoint.endpoint().host().as_str().as_bytes())?;
        self.u16(endpoint.endpoint().port().get());
        self.u8(match endpoint.transport() {
            crate::DirectEndpointTransport::Http => 0,
            crate::DirectEndpointTransport::Https => 1,
        });
        self.optional_bytes(
            endpoint
                .upstream_authority()
                .map(|authority| authority.host().as_str().as_bytes()),
        )?;
        if let (Some(pool), Some(member)) =
            (endpoint.transport_pool_id(), endpoint.transport_member_id())
        {
            self.bytes(pool.as_str().as_bytes())?;
            self.bytes(member.as_str().as_bytes())?;
        }
        Ok(())
    }

    pub(crate) fn opaque_ref(&mut self, id: &StableId, version: u64) -> Result<(), BindingError> {
        self.bytes(id.as_str().as_bytes())?;
        self.u64(version);
        Ok(())
    }

    pub(crate) fn upgrade_protocol(&mut self, value: &UpgradeProtocol) -> Result<(), BindingError> {
        self.bytes(value.name().as_bytes())?;
        self.optional_bytes(value.version().map(str::as_bytes))
    }

    fn body_framing(&mut self, value: BodyFraming) {
        match value {
            BodyFraming::None => self.u8(0),
            BodyFraming::ContentLength(length) => {
                self.u8(1);
                self.u64(length);
            }
            BodyFraming::Chunked => self.u8(2),
            BodyFraming::Http2Stream => self.u8(3),
        }
    }

    fn upgrade(&mut self, value: Option<&UpgradeIntent>) -> Result<(), BindingError> {
        match value {
            None => self.u8(0),
            Some(UpgradeIntent::WebSocket) => self.u8(1),
            Some(UpgradeIntent::Other(protocol)) => {
                self.u8(2);
                self.upgrade_protocol(protocol)?;
            }
        }
        Ok(())
    }

    fn ip(&mut self, value: IpAddr) {
        let value = match value {
            IpAddr::V6(address) => address
                .to_ipv4_mapped()
                .map_or(IpAddr::V6(address), IpAddr::V4),
            address @ IpAddr::V4(_) => address,
        };
        match value {
            IpAddr::V4(value) => {
                self.u8(0);
                self.fixed(&value.octets());
            }
            IpAddr::V6(value) => {
                self.u8(1);
                self.fixed(&value.octets());
            }
        }
    }

    fn body_observation(&mut self, value: BodyObservation) {
        match value.state() {
            BodyObservationState::Unobserved => self.u8(0),
            BodyObservationState::Complete { length, digest } => {
                self.u8(1);
                self.u64(length);
                self.fixed(&digest);
            }
        }
    }
}

pub(crate) const fn body_representation_tag(value: BodyRepresentation) -> u8 {
    match value {
        BodyRepresentation::PreservedContentCoded => 0,
        BodyRepresentation::CanonicalIdentity => 1,
    }
}

fn scheme_tag(value: HttpScheme) -> u8 {
    match value {
        HttpScheme::Http => 0,
        HttpScheme::Https => 1,
    }
}

fn http_version_tag(value: HttpVersion) -> u8 {
    match value {
        HttpVersion::Http10 => 0,
        HttpVersion::Http11 => 1,
        HttpVersion::Http2 => 2,
    }
}

fn ingress_tag(value: IngressMode) -> u8 {
    match value {
        IngressMode::ExplicitHttp => 0,
        IngressMode::ExplicitHttps => 1,
        IngressMode::TransparentHttp => 2,
        IngressMode::ConnectMitmInner => 3,
        IngressMode::TransparentHttps => 4,
        IngressMode::OriginHttp => 5,
        IngressMode::OriginHttps => 6,
    }
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

fn parse_lower_hex_32(value: &str) -> Result<[u8; 32], BindingError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(BindingError::InvalidDigest);
    }
    let mut output = [0_u8; 32];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        output[index] = (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]);
    }
    Ok(output)
}

fn hex_nibble(value: u8) -> u8 {
    match value {
        b'0'..=b'9' => value - b'0',
        b'a'..=b'f' => value - b'a' + 10,
        _ => 0,
    }
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

fn validate_json_resources(input: &[u8]) -> Result<(), BindingError> {
    let mut deserializer = serde_json::Deserializer::from_slice(input);
    ResourceSeed { depth: 0 }
        .deserialize(&mut deserializer)
        .and_then(|()| deserializer.end())
        .map_err(|error| match error.classify() {
            serde_json::error::Category::Data => BindingError::ResourceLimit,
            serde_json::error::Category::Io
            | serde_json::error::Category::Syntax
            | serde_json::error::Category::Eof => BindingError::InvalidManagedWire,
        })
}

fn validate_json_string_tokens(input: &[u8]) -> Result<(), BindingError> {
    let mut index = 0usize;
    while index < input.len() {
        if input[index] != b'"' {
            index += 1;
            continue;
        }
        index += 1;
        let mut decoded_bytes = 0usize;
        while index < input.len() {
            match input[index] {
                b'"' => {
                    index += 1;
                    break;
                }
                b'\\' if index + 1 < input.len() => {
                    if input[index + 1] == b'u' && index + 6 <= input.len() {
                        let first = parse_json_code_unit(&input[index + 2..index + 6]);
                        if first.is_some_and(|value| (0xd800..=0xdbff).contains(&value))
                            && index + 12 <= input.len()
                            && &input[index + 6..index + 8] == b"\\u"
                            && parse_json_code_unit(&input[index + 8..index + 12])
                                .is_some_and(|value| (0xdc00..=0xdfff).contains(&value))
                        {
                            decoded_bytes = decoded_bytes.saturating_add(4);
                            index += 12;
                        } else {
                            decoded_bytes = decoded_bytes.saturating_add(
                                first
                                    .and_then(|value| char::from_u32(u32::from(value)))
                                    .map_or(4, char::len_utf8),
                            );
                            index += 6;
                        }
                    } else {
                        decoded_bytes = decoded_bytes.saturating_add(1);
                        index += 2;
                    }
                }
                _ => {
                    decoded_bytes = decoded_bytes.saturating_add(1);
                    index += 1;
                }
            }
            if decoded_bytes > MAX_MANAGED_STRING_BYTES {
                return Err(BindingError::ResourceLimit);
            }
        }
    }
    Ok(())
}

fn parse_json_code_unit(bytes: &[u8]) -> Option<u16> {
    bytes.iter().try_fold(0_u16, |value, byte| {
        let nibble = match byte {
            b'0'..=b'9' => u16::from(*byte - b'0'),
            b'a'..=b'f' => u16::from(*byte - b'a' + 10),
            b'A'..=b'F' => u16::from(*byte - b'A' + 10),
            _ => return None,
        };
        value.checked_mul(16)?.checked_add(nibble)
    })
}

struct ResourceSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for ResourceSeed {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.depth > MAX_MANAGED_DEPTH {
            return Err(serde::de::Error::custom("managed JSON depth limit"));
        }
        deserializer.deserialize_any(ResourceVisitor { depth: self.depth })
    }
}

struct ResourceVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for ResourceVisitor {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bounded managed JSON")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        if value.len() > MAX_MANAGED_STRING_BYTES {
            return Err(E::custom("managed JSON string limit"));
        }
        Ok(())
    }

    fn visit_borrowed_str<E>(self, value: &'de str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.visit_str(value)
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.visit_str(&value)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.visit_unit()
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        ResourceSeed { depth: self.depth }.deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut count = 0usize;
        while sequence
            .next_element_seed(ResourceSeed {
                depth: self.depth + 1,
            })?
            .is_some()
        {
            count += 1;
            if count > MAX_MANAGED_LIST_ITEMS {
                return Err(serde::de::Error::custom("managed JSON list limit"));
            }
        }
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut count = 0usize;
        while map.next_key_seed(ResourceKeySeed)?.is_some() {
            count += 1;
            if count > MAX_MANAGED_LIST_ITEMS {
                return Err(serde::de::Error::custom("managed JSON object limit"));
            }
            map.next_value_seed(ResourceSeed {
                depth: self.depth + 1,
            })?;
        }
        Ok(())
    }
}

struct ResourceKeySeed;

impl<'de> DeserializeSeed<'de> for ResourceKeySeed {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_str(ResourceKeyVisitor)
    }
}

struct ResourceKeyVisitor;

impl Visitor<'_> for ResourceKeyVisitor {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bounded managed JSON object key")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        if value.len() > MAX_MANAGED_STRING_BYTES {
            return Err(E::custom("managed JSON key limit"));
        }
        Ok(())
    }

    fn visit_borrowed_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.visit_str(value)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedEnvelopeDto {
    schema_version: u16,
    decision: ManagedDecisionDto,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ManagedDecisionDto {
    Deny {
        reason: DecisionReasonDto,
        provenance: ProvenanceDto,
    },
    Forward {
        request_binding: String,
        plan_binding: String,
        plan_template_id: String,
        deployment_id: String,
        workload_id: String,
        trusted_enforcer_id: String,
        policy_generation: u64,
        nonce: String,
        expires_at_unix_ms: u64,
        credential_handles: Vec<ManagedCredentialHandleDto>,
    },
}

#[derive(Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct DecisionReasonDto {
    category: DecisionReasonCategoryDto,
    code: u16,
}

impl DecisionReasonDto {
    const fn checked(self) -> DecisionReason {
        DecisionReason::new(self.category.checked(), self.code)
    }
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum DecisionReasonCategoryDto {
    Policy,
    Provider,
    ProviderFailure,
    Loop,
    InvalidPlan,
    Expired,
    Audit,
    Transport,
}

impl DecisionReasonCategoryDto {
    const fn checked(self) -> DecisionReasonCategory {
        match self {
            Self::Policy => DecisionReasonCategory::Policy,
            Self::Provider => DecisionReasonCategory::Provider,
            Self::ProviderFailure => DecisionReasonCategory::ProviderFailure,
            Self::Loop => DecisionReasonCategory::Loop,
            Self::InvalidPlan => DecisionReasonCategory::InvalidPlan,
            Self::Expired => DecisionReasonCategory::Expired,
            Self::Audit => DecisionReasonCategory::Audit,
            Self::Transport => DecisionReasonCategory::Transport,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvenanceDto {
    policy_generation: u64,
    effective_policy: EffectivePolicyDto,
    reason: DecisionReasonDto,
    #[serde(default)]
    trace_id: OptionalTraceId,
}

impl ProvenanceDto {
    fn checked(self) -> Result<DecisionProvenance, BindingError> {
        Ok(DecisionProvenance::new(
            PolicyGeneration::new(self.policy_generation)
                .map_err(|_| BindingError::InvalidManagedWire)?,
            self.effective_policy.checked()?,
            self.reason.checked(),
            self.trace_id
                .0
                .map(StableId::new)
                .transpose()
                .map_err(|_| BindingError::InvalidManagedWire)?,
        ))
    }
}

#[derive(Default)]
struct OptionalTraceId(Option<String>);

impl<'de> Deserialize<'de> for OptionalTraceId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer).map(|value| Self(Some(value)))
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum EffectivePolicyDto {
    Default,
    Rule { rule_id: String, ordinal: u32 },
}

impl EffectivePolicyDto {
    fn checked(self) -> Result<EffectivePolicy, BindingError> {
        match self {
            Self::Default => Ok(EffectivePolicy::Default),
            Self::Rule { rule_id, ordinal } => Ok(EffectivePolicy::Rule {
                id: StableId::new(rule_id).map_err(|_| BindingError::InvalidManagedWire)?,
                ordinal,
            }),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedCredentialHandleDto {
    credential_id: String,
    material_version: u64,
    release_handle_id: String,
    handle_version: u64,
    release_handle_binding: String,
}

impl ManagedCredentialHandleDto {
    fn checked(self) -> Result<ManagedCredentialHandle, BindingError> {
        if self.material_version == 0 || self.handle_version == 0 {
            return Err(BindingError::InvalidManagedWire);
        }
        Ok(ManagedCredentialHandle {
            credential_id: WireId::new(self.credential_id)?,
            material_version: self.material_version,
            release_handle_id: WireId::new(self.release_handle_id)?,
            handle_version: self.handle_version,
            release_handle_binding: ReleaseHandleBinding::from_wire(&self.release_handle_binding)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use serde_json::json;

    use super::*;
    use crate::{
        BodyMetadata, CanonicalAuthority, CanonicalHost, HeaderField, HeaderValue, HttpMethod,
    };

    fn facts() -> InterceptedRequestFacts {
        facts_with_framing(BodyFraming::None)
    }

    fn facts_with_framing(framing: BodyFraming) -> InterceptedRequestFacts {
        InterceptedRequestFacts::new(
            IngressMode::ExplicitHttp,
            HttpVersion::Http11,
            HttpMethod::new("GET").unwrap(),
            CanonicalUrl::new(
                HttpScheme::Http,
                CanonicalAuthority::new(
                    HttpScheme::Http,
                    CanonicalHost::new("example.test").unwrap(),
                    80,
                )
                .unwrap(),
                "/",
                None,
            )
            .unwrap(),
            vec![HeaderField::new(
                HeaderName::new("x-test").unwrap(),
                HeaderValue::new(b"value".to_vec()).unwrap(),
            )],
            BodyMetadata::new(framing),
            None,
        )
        .unwrap()
    }

    #[test]
    fn request_binding_changes_for_sensitive_presence_and_body_state() {
        let facts = facts();
        let disabled_identity =
            access_identity::identity_binding(&access_identity::IdentityContext::Disabled).unwrap();
        let empty = RequestBinding::compute(RequestBindingInput {
            facts: &facts,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            sensitive_header_presence: &[],
            revision: 0,
            body_representation: BodyRepresentation::PreservedContentCoded,
            body_observation: BodyObservation::unobserved(),
            identity_binding: &disabled_identity,
            execution_context: None,
            asserted_subject: None,
            request_trailers_declared: false,
        })
        .unwrap();
        let name = HeaderName::new("authorization").unwrap();
        let present = RequestBinding::compute(RequestBindingInput {
            facts: &facts,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            sensitive_header_presence: &[name],
            revision: 0,
            body_representation: BodyRepresentation::PreservedContentCoded,
            body_observation: BodyObservation::unobserved(),
            identity_binding: &disabled_identity,
            execution_context: None,
            asserted_subject: None,
            request_trailers_declared: false,
        })
        .unwrap();
        assert_ne!(empty, present);
        assert_eq!(empty.to_wire().len(), 64);

        let mapped = RequestBinding::compute(RequestBindingInput {
            facts: &facts,
            peer_ip: IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            sensitive_header_presence: &[],
            revision: 0,
            body_representation: BodyRepresentation::PreservedContentCoded,
            body_observation: BodyObservation::unobserved(),
            identity_binding: &disabled_identity,
            execution_context: None,
            asserted_subject: None,
            request_trailers_declared: false,
        })
        .unwrap();
        assert_eq!(empty, mapped);

        let anonymous_identity =
            access_identity::identity_binding(&access_identity::IdentityContext::Anonymous)
                .unwrap();
        let anonymous = RequestBinding::compute(RequestBindingInput {
            facts: &facts,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            sensitive_header_presence: &[],
            revision: 0,
            body_representation: BodyRepresentation::PreservedContentCoded,
            body_observation: BodyObservation::unobserved(),
            identity_binding: &anonymous_identity,
            execution_context: None,
            asserted_subject: None,
            request_trailers_declared: false,
        })
        .unwrap();
        let authenticated_identity = access_identity::authenticated_identity_context_fixture();
        let authenticated_binding =
            access_identity::identity_binding(&authenticated_identity).unwrap();
        let authenticated = RequestBinding::compute(RequestBindingInput {
            facts: &facts,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            sensitive_header_presence: &[],
            revision: 0,
            body_representation: BodyRepresentation::PreservedContentCoded,
            body_observation: BodyObservation::unobserved(),
            identity_binding: &authenticated_binding,
            execution_context: None,
            asserted_subject: None,
            request_trailers_declared: false,
        })
        .unwrap();
        let changed_generation_identity =
            access_identity::authenticated_identity_context_generation_mutation_fixture();
        let changed_generation_binding =
            access_identity::identity_binding(&changed_generation_identity).unwrap();
        let changed_generation = RequestBinding::compute(RequestBindingInput {
            facts: &facts,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            sensitive_header_presence: &[],
            revision: 0,
            body_representation: BodyRepresentation::PreservedContentCoded,
            body_observation: BodyObservation::unobserved(),
            identity_binding: &changed_generation_binding,
            execution_context: None,
            asserted_subject: None,
            request_trailers_declared: false,
        })
        .unwrap();
        assert_ne!(empty, anonymous);
        assert_ne!(empty, authenticated);
        assert_ne!(anonymous, authenticated);
        assert_ne!(authenticated, changed_generation);
    }

    #[test]
    fn request_binding_changes_for_execution_context() {
        let facts = facts();
        let disabled_identity =
            access_identity::identity_binding(&access_identity::IdentityContext::Disabled).unwrap();
        let binding = |execution_context| {
            RequestBinding::compute(RequestBindingInput {
                facts: &facts,
                peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                sensitive_header_presence: &[],
                revision: 0,
                body_representation: BodyRepresentation::PreservedContentCoded,
                body_observation: BodyObservation::unobserved(),
                identity_binding: &disabled_identity,
                execution_context,
                asserted_subject: None,
                request_trailers_declared: false,
            })
            .unwrap()
        };
        let internal = access_execution_context::ExecutionContext::new("internal").unwrap();
        let external = access_execution_context::ExecutionContext::new("external").unwrap();
        assert_ne!(binding(None), binding(Some(&internal)));
        assert_ne!(binding(Some(&internal)), binding(Some(&external)));
    }

    #[test]
    fn request_binding_rejects_incoherent_representation_framing_and_observation() {
        let none = facts();
        let content_length = facts_with_framing(BodyFraming::ContentLength(3));
        let identity_binding =
            access_identity::identity_binding(&access_identity::IdentityContext::Disabled).unwrap();
        let input = |facts, representation, body_observation| RequestBindingInput {
            facts,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            sensitive_header_presence: &[],
            revision: 1,
            body_representation: representation,
            body_observation,
            identity_binding: &identity_binding,
            execution_context: None,
            asserted_subject: None,
            request_trailers_declared: false,
        };

        assert_eq!(
            RequestBinding::compute(input(
                &none,
                BodyRepresentation::CanonicalIdentity,
                BodyObservation::unobserved(),
            )),
            Err(BindingError::InvalidInput)
        );
        assert_eq!(
            RequestBinding::compute(input(
                &none,
                BodyRepresentation::PreservedContentCoded,
                BodyObservation::complete(b"body"),
            )),
            Err(BindingError::InvalidInput)
        );
        assert_eq!(
            RequestBinding::compute(input(
                &content_length,
                BodyRepresentation::PreservedContentCoded,
                BodyObservation::complete(b"wrong"),
            )),
            Err(BindingError::InvalidInput)
        );
        assert!(
            RequestBinding::compute(input(
                &content_length,
                BodyRepresentation::CanonicalIdentity,
                BodyObservation::complete(b"new"),
            ))
            .is_ok()
        );

        let stale_coding = InterceptedRequestFacts::new(
            IngressMode::ExplicitHttp,
            HttpVersion::Http11,
            HttpMethod::new("POST").unwrap(),
            none.url().clone(),
            vec![HeaderField::new(
                HeaderName::new("content-encoding").unwrap(),
                HeaderValue::new(b"gzip".to_vec()).unwrap(),
            )],
            BodyMetadata::new(BodyFraming::ContentLength(3)),
            None,
        )
        .unwrap();
        assert_eq!(
            RequestBinding::compute(input(
                &stale_coding,
                BodyRepresentation::CanonicalIdentity,
                BodyObservation::complete(b"new"),
            )),
            Err(BindingError::InvalidInput)
        );
        let sensitive_stale_coding = HeaderName::new("content-encoding").unwrap();
        assert_eq!(
            RequestBinding::compute(RequestBindingInput {
                facts: &content_length,
                peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                sensitive_header_presence: &[sensitive_stale_coding],
                revision: 1,
                body_representation: BodyRepresentation::CanonicalIdentity,
                body_observation: BodyObservation::complete(b"new"),
                identity_binding: &identity_binding,
                execution_context: None,
                asserted_subject: None,
                request_trailers_declared: false,
            }),
            Err(BindingError::InvalidInput)
        );
    }

    #[test]
    fn policy_header_facts_partition_sensitive_presence_atomically() {
        let authorization = HeaderName::new("authorization").unwrap();
        let ordinary = HeaderName::new("x-test").unwrap();
        let partition = PolicyHeaderFacts::new(
            vec![
                HeaderField::new(
                    authorization.clone(),
                    HeaderValue::new(b"not-retained".to_vec()).unwrap(),
                ),
                HeaderField::new(
                    ordinary.clone(),
                    HeaderValue::new(b"visible".to_vec()).unwrap(),
                ),
            ],
            vec![authorization.clone()],
        )
        .unwrap();
        assert_eq!(partition.sensitive_header_presence(), &[authorization]);
        assert_eq!(partition.ordinary_headers()[0].name(), &ordinary);
        assert!(!format!("{partition:?}").contains("not-retained"));
        assert!(
            partition
                .with_ordinary_headers(vec![HeaderField::new(
                    HeaderName::new("authorization").unwrap(),
                    HeaderValue::new(b"literal".to_vec()).unwrap(),
                )])
                .is_err()
        );

        let content_encoding = HeaderName::new("content-encoding").unwrap();
        let normalized = PolicyHeaderFacts::new(
            vec![HeaderField::new(
                content_encoding.clone(),
                HeaderValue::new(b"not-retained".to_vec()).unwrap(),
            )],
            vec![content_encoding],
        )
        .unwrap()
        .with_canonical_identity_headers(Vec::new())
        .unwrap();
        assert_eq!(normalized.sensitive_header_presence(), []);
    }

    #[test]
    fn policy_header_facts_accept_only_exact_value_free_partitions() {
        let authorization = HeaderName::new("authorization").unwrap();
        let internal = HeaderName::new("x-internal").unwrap();
        let ordinary = HeaderField::new(
            HeaderName::new("x-visible").unwrap(),
            HeaderValue::new(b"ordinary".to_vec()).unwrap(),
        );
        let partition = PolicyHeaderFacts::from_partitioned(
            vec![ordinary.clone()],
            vec![authorization.clone()],
            vec![authorization.clone(), internal.clone()],
        )
        .unwrap();
        assert_eq!(
            partition.ordinary_headers(),
            std::slice::from_ref(&ordinary)
        );
        assert_eq!(
            partition.sensitive_header_presence(),
            std::slice::from_ref(&authorization)
        );

        assert_eq!(
            PolicyHeaderFacts::from_partitioned(
                vec![ordinary.clone()],
                vec![internal.clone(), authorization.clone()],
                vec![authorization.clone(), internal.clone()],
            ),
            Err(BindingError::InvalidInput)
        );
        assert_eq!(
            PolicyHeaderFacts::from_partitioned(
                vec![ordinary.clone()],
                vec![authorization.clone(), authorization.clone()],
                vec![authorization.clone(), internal.clone()],
            ),
            Err(BindingError::InvalidInput)
        );
        assert_eq!(
            PolicyHeaderFacts::from_partitioned(
                vec![ordinary],
                vec![HeaderName::new("x-foreign").unwrap()],
                vec![authorization.clone(), internal],
            ),
            Err(BindingError::InvalidInput)
        );
        assert_eq!(
            PolicyHeaderFacts::from_partitioned(
                vec![HeaderField::new(
                    authorization.clone(),
                    HeaderValue::new(b"must-not-be-ordinary".to_vec()).unwrap(),
                )],
                vec![authorization.clone()],
                vec![authorization],
            ),
            Err(BindingError::InvalidInput)
        );
    }

    #[test]
    fn release_and_audit_bindings_reject_invalid_versions_and_handle_counts() {
        let facts = facts();
        let request_binding = RequestBinding::from_bytes([1; 32]);
        let plan_binding = PlanBinding::from_bytes([2; 32]);
        let deployment = StableId::new("deployment").unwrap();
        let workload = StableId::new("workload").unwrap();
        let enforcer = StableId::new("enforcer").unwrap();
        let credential = StableId::new("credential").unwrap();
        let handle = StableId::new("handle").unwrap();
        let route = Route::direct_origin();
        let security = TransportSecurity::Cleartext;
        let release_input = |material_version, handle_version| ReleaseHandleBindingInput {
            request_binding,
            plan_binding,
            deployment_id: &deployment,
            workload_id: &workload,
            trusted_enforcer_id: &enforcer,
            policy_generation: PolicyGeneration::new(1).unwrap(),
            credential_id: &credential,
            material_version,
            handle_id: &handle,
            handle_version,
            origin: facts.url(),
            route: &route,
            origin_security: &security,
            nonce: [0; 32],
            expires_at_unix_ms: 10,
        };
        assert_eq!(
            ReleaseHandleBinding::compute(release_input(0, 1)),
            Err(BindingError::InvalidInput)
        );
        assert_eq!(
            ReleaseHandleBinding::compute(release_input(1, 0)),
            Err(BindingError::InvalidInput)
        );

        let releases = vec![ReleaseHandleBinding::from_bytes([3; 32]); 257];
        let event = StableId::new("event").unwrap();
        assert_eq!(
            AuditEventBinding::compute(AuditEventBindingInput {
                event_id: &event,
                request_binding,
                plan_binding,
                release_handle_bindings: &releases,
                policy_generation: PolicyGeneration::new(1).unwrap(),
                deployment_id: &deployment,
                workload_id: &workload,
                trusted_enforcer_id: &enforcer,
                nonce: [0; 32],
                origin: facts.url(),
                route: &route,
                origin_security: &security,
                expires_at_unix_ms: 10,
                request_revision: 1,
                body_representation: BodyRepresentation::PreservedContentCoded,
            }),
            Err(BindingError::InvalidInput)
        );
    }

    #[test]
    fn managed_decoder_rejects_nonterminal_and_null_shapes() {
        for malformed in [b"{".as_slice(), b"{} trailing".as_slice(), &[0xff]] {
            assert!(matches!(
                ManagedWireDecision::decode_json(malformed),
                Err(BindingError::InvalidManagedWire)
            ));
        }
        let pass = json!({"schema_version": 1, "decision": {"kind": "pass"}});
        assert!(matches!(
            ManagedWireDecision::decode_json(&serde_json::to_vec(&pass).unwrap()),
            Err(BindingError::InvalidManagedWire)
        ));
        let null_trace = json!({
            "schema_version": 1,
            "decision": {
                "kind": "deny",
                "reason": {"category": "policy", "code": 1},
                "provenance": {
                    "policy_generation": 1,
                    "effective_policy": {"kind": "default"},
                    "reason": {"category": "policy", "code": 1},
                    "trace_id": null
                }
            }
        });
        assert!(matches!(
            ManagedWireDecision::decode_json(&serde_json::to_vec(&null_trace).unwrap()),
            Err(BindingError::InvalidManagedWire)
        ));
        let escaped = format!(
            "{{\"schema_version\":1,\"decision\":{{\"kind\":\"deny\",\"reason\":{{\"category\":\"policy\",\"code\":1}},\"provenance\":{{\"policy_generation\":1,\"effective_policy\":{{\"kind\":\"default\"}},\"reason\":{{\"category\":\"policy\",\"code\":1}},\"trace_id\":\"{}\"}}}}}}",
            "\\u0061".repeat(MAX_MANAGED_STRING_BYTES + 1),
        );
        assert!(matches!(
            ManagedWireDecision::decode_json(escaped.as_bytes()),
            Err(BindingError::ResourceLimit)
        ));
    }

    #[test]
    fn managed_forward_decodes_only_exact_lower_hex() {
        let zero = "00".repeat(32);
        let forward = json!({
            "schema_version": 1,
            "decision": {
                "kind": "forward",
                "request_binding": zero,
                "plan_binding": "00".repeat(32),
                "plan_template_id": "template",
                "deployment_id": "deployment",
                "workload_id": "workload",
                "trusted_enforcer_id": "enforcer",
                "policy_generation": 1,
                "nonce": "00".repeat(32),
                "expires_at_unix_ms": 42,
                "credential_handles": []
            }
        });
        let decision =
            ManagedWireDecision::decode_json(&serde_json::to_vec(&forward).unwrap()).unwrap();
        let debug = format!("{decision:?}");
        assert!(!debug.contains("nonce"));
        assert!(!debug.contains("[0, 0, 0"));
        assert!(matches!(
            decision.into_kind(),
            ManagedWireDecisionKind::Forward(_)
        ));
    }
}
