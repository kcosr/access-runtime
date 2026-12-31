//! Common invocation envelope and payload variants.
//!
//! The header-bearing payloads, the checked destination, the identity
//! projection, and the invocation envelope implement a non-revealing
//! `Debug`: it prints identifiers, discriminants, counts, and lengths, never
//! header or trailer values, canonical URLs, principal identifiers, or the
//! execution-context value.

use std::fmt;
use std::net::IpAddr;

use access_execution_context::ExecutionContext;
use access_identity::{
    AuthorityId, GroupId, GroupRef, PrincipalId, PrincipalKind, ProviderIdentityProjection,
    ProviderPrincipalProjection,
};
use serde::{Deserialize, Serialize};

use crate::attachments::{AttachmentDescriptor, AttachmentKind, AttachmentReferences};
use crate::codec::{Message, Nullable, optional};
use crate::session::{
    AllowedEffects, CoverageRequirement, Direction, Event, ObservationView, Operation,
    Representation, Stage, ViewClass,
};
use crate::{PROCESSING_PROTOCOL_VERSION, ProtocolError, bounds};

/// Original peer origin of a record.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// The client side.
    Downstream,
    /// The provider side.
    Upstream,
    /// Proxy-synthesized.
    Proxy,
}

/// Principal kind projection.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKindProjection {
    /// A human user.
    User,
    /// A non-human workload account.
    ServiceAccount,
    /// A trusted system identity.
    System,
}

impl From<PrincipalKindProjection> for PrincipalKind {
    fn from(kind: PrincipalKindProjection) -> Self {
        match kind {
            PrincipalKindProjection::User => Self::User,
            PrincipalKindProjection::ServiceAccount => Self::ServiceAccount,
            PrincipalKindProjection::System => Self::System,
        }
    }
}

impl From<PrincipalKind> for PrincipalKindProjection {
    fn from(kind: PrincipalKind) -> Self {
        match kind {
            PrincipalKind::User => Self::User,
            PrincipalKind::ServiceAccount => Self::ServiceAccount,
            PrincipalKind::System => Self::System,
        }
    }
}

/// Authenticated principal projection.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalProjection {
    /// Authority namespace.
    pub authority: String,
    /// Authority-local principal identifier.
    pub id: String,
    /// Principal kind.
    pub kind: PrincipalKindProjection,
}

/// Group membership projection.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GroupProjection {
    /// Authority namespace.
    pub authority: String,
    /// Authority-local group identifier.
    pub id: String,
}

/// Checked identity union.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum IdentityProjection {
    /// Identity is disabled.
    Disabled,
    /// No principal was authenticated.
    Anonymous,
    /// An authenticated principal and its complete sorted groups.
    Authenticated {
        /// Principal facts.
        principal: PrincipalProjection,
        /// Complete sorted group membership.
        groups: Vec<GroupProjection>,
    },
}

impl IdentityProjection {
    /// Converts the wire projection into the checked identity projection.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidCheckedValue`] for an invalid
    /// identifier, a group outside the principal's authority, or unsorted or
    /// duplicated groups.
    pub fn checked(&self) -> Result<ProviderIdentityProjection, ProtocolError> {
        match self {
            Self::Disabled => Ok(ProviderIdentityProjection::Disabled),
            Self::Anonymous => Ok(ProviderIdentityProjection::Anonymous),
            Self::Authenticated { principal, groups } => {
                bounds::check_list_len(groups)?;
                let authority = AuthorityId::new(principal.authority.clone())
                    .map_err(|_| ProtocolError::InvalidCheckedValue)?;
                let id = PrincipalId::new(principal.id.clone())
                    .map_err(|_| ProtocolError::InvalidCheckedValue)?;
                let mut checked_groups = Vec::with_capacity(groups.len());
                for group in groups {
                    if group.authority != principal.authority {
                        return Err(ProtocolError::InvalidCheckedValue);
                    }
                    let group_authority = AuthorityId::new(group.authority.clone())
                        .map_err(|_| ProtocolError::InvalidCheckedValue)?;
                    let group_id = GroupId::new(group.id.clone())
                        .map_err(|_| ProtocolError::InvalidCheckedValue)?;
                    checked_groups.push(GroupRef::new(group_authority, group_id));
                }
                if checked_groups.windows(2).any(|pair| pair[0] >= pair[1]) {
                    return Err(ProtocolError::InvalidCheckedValue);
                }
                Ok(ProviderIdentityProjection::Authenticated {
                    principal: ProviderPrincipalProjection {
                        authority,
                        id,
                        kind: principal.kind.into(),
                    },
                    groups: checked_groups.into_boxed_slice(),
                })
            }
        }
    }

    /// Projects a checked identity onto the wire shape.
    #[must_use]
    pub fn from_checked(identity: &ProviderIdentityProjection) -> Self {
        match identity {
            ProviderIdentityProjection::Disabled => Self::Disabled,
            ProviderIdentityProjection::Anonymous => Self::Anonymous,
            ProviderIdentityProjection::Authenticated { principal, groups } => {
                Self::Authenticated {
                    principal: PrincipalProjection {
                        authority: principal.authority.as_str().to_owned(),
                        id: principal.id.as_str().to_owned(),
                        kind: principal.kind.into(),
                    },
                    groups: groups
                        .iter()
                        .map(|group| GroupProjection {
                            authority: group.authority().as_str().to_owned(),
                            id: group.id().as_str().to_owned(),
                        })
                        .collect(),
                }
            }
        }
    }
}

/// Checked peer socket projection.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    /// Textual IP address.
    pub ip: String,
    /// Port.
    pub port: u16,
}

impl Peer {
    fn validate(&self) -> Result<(), ProtocolError> {
        if self.ip.parse::<IpAddr>().is_err() {
            return Err(ProtocolError::InvalidCheckedValue);
        }
        Ok(())
    }
}

/// Destination scheme.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scheme {
    /// Plain HTTP.
    Http,
    /// HTTP over TLS.
    Https,
    /// WebSocket over plain HTTP.
    Ws,
    /// WebSocket over TLS.
    Wss,
}

impl Scheme {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Ws => "ws",
            Self::Wss => "wss",
        }
    }
}

/// Checked canonical destination.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    /// Scheme.
    pub scheme: Scheme,
    /// Canonical host.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Canonical URL.
    pub url: String,
}

impl Destination {
    pub(crate) fn validate(&self) -> Result<(), ProtocolError> {
        let host_ok = !self.host.is_empty()
            && self.host.len() <= bounds::MAX_HOST_LEN
            && self.host.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
            });
        let url_ok = self.url.len() <= bounds::MAX_URL_LEN
            && self.url.bytes().all(|byte| (0x21..=0x7E).contains(&byte))
            && self.matches_url_origin(&self.url);
        if host_ok && self.port != 0 && url_ok {
            Ok(())
        } else {
            Err(ProtocolError::InvalidCheckedValue)
        }
    }

    fn matches_url_origin(&self, url: &str) -> bool {
        let Some((host, port)) = url_origin(url, self.scheme) else {
            return false;
        };
        normalize_host(host).eq_ignore_ascii_case(normalize_host(&self.host)) && port == self.port
    }
}

fn normalize_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

fn url_origin(url: &str, scheme: Scheme) -> Option<(&str, u16)> {
    let rest = url.strip_prefix(scheme.as_str())?.strip_prefix("://")?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let default_port = match scheme {
        Scheme::Http | Scheme::Ws => 80,
        Scheme::Https | Scheme::Wss => 443,
    };
    if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed.find(']')?;
        let host = &authority[..=close + 1];
        let suffix = &authority[close + 2..];
        let port = if suffix.is_empty() {
            default_port
        } else {
            suffix.strip_prefix(':')?.parse().ok()?
        };
        return Some((host, port));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => (host, port.parse().ok()?),
        Some(_) => return None,
        None => (authority, default_port),
    };
    (!host.is_empty()).then_some((host, port))
}

/// Current unit revision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    /// Unit identifier, stable across replacements.
    pub unit_id: String,
    /// Revision number, incremented after every accepted replacement.
    pub number: u64,
    /// Proxy-generated random 128-bit token as lowercase hex.
    pub revision_token: String,
}

impl Revision {
    /// Validates identifier, number, and token grammar.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidIdentifier`] or
    /// [`ProtocolError::InvalidValue`].
    pub fn validate(&self) -> Result<(), ProtocolError> {
        bounds::check_identifier(&self.unit_id)?;
        bounds::check_safe_integer(self.number)?;
        if !bounds::is_revision_token(&self.revision_token) {
            return Err(ProtocolError::InvalidValue);
        }
        Ok(())
    }
}

/// Proxy-derived provenance.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// Origin of the current content.
    pub origin: Origin,
    /// Producer of the current revision (for example `native:redaction` or a
    /// step identifier).
    pub last_producer: String,
    /// Parent revision number, absent for revision zero.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_revision: Option<u64>,
    /// Applied native-profile identities; absent means none.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub applied_native_profiles: Option<Vec<String>>,
}

impl Provenance {
    fn validate(&self) -> Result<(), ProtocolError> {
        bounds::check_identifier(&self.last_producer)?;
        if let Some(parent) = self.parent_revision {
            bounds::check_safe_integer(parent)?;
        }
        if let Some(profiles) = &self.applied_native_profiles {
            bounds::check_list_len(profiles)?;
            bounds::check_unique(profiles)?;
            for profile in profiles {
                bounds::check_identifier(profile)?;
            }
        }
        Ok(())
    }
}

/// Content completeness.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Completeness {
    /// All content is present.
    Complete,
    /// Content was cut at a bound.
    Truncated,
    /// Content was not retained.
    Omitted,
}

/// Content descriptor.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContentDescriptor {
    /// Content attachment identifier; absent with complete completeness
    /// means an empty entity, or a metadata-only delivery.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub attachment: Option<String>,
    /// Admitted media type without parameters.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub media_type: Option<String>,
    /// Representation.
    pub representation: Representation,
    /// Completeness.
    pub completeness: Completeness,
    /// Original ordered content codings; absent means identity.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub content_codings: Option<Vec<String>>,
    /// Opaque configured payload profile.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub payload_profile: Option<String>,
}

impl ContentDescriptor {
    fn validate(&self) -> Result<(), ProtocolError> {
        if let Some(attachment) = &self.attachment {
            bounds::check_identifier(attachment)?;
            if self.completeness == Completeness::Omitted {
                return Err(ProtocolError::InvalidInvocation);
            }
        }
        if let Some(media_type) = &self.media_type
            && !bounds::is_media_type(media_type)
        {
            return Err(ProtocolError::InvalidCheckedValue);
        }
        if let Some(codings) = &self.content_codings {
            bounds::check_list_len(codings)?;
            if !codings.iter().all(|coding| bounds::is_coding(coding)) {
                return Err(ProtocolError::InvalidCheckedValue);
            }
            if self.representation == Representation::LogicalMessage && !codings.is_empty() {
                return Err(ProtocolError::InvalidInvocation);
            }
            if self.representation == Representation::CanonicalIdentity
                && codings.iter().any(|coding| coding != "identity")
            {
                return Err(ProtocolError::InvalidInvocation);
            }
        }
        if let Some(profile) = &self.payload_profile {
            bounds::check_identifier(profile)?;
        }
        Ok(())
    }
}

/// Representation facts of a phased record without its own attachment.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepresentationFacts {
    /// Representation.
    pub representation: Representation,
    /// Admitted media type.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub media_type: Option<String>,
    /// Ordered content codings; absent means identity.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub content_codings: Option<Vec<String>>,
}

impl RepresentationFacts {
    fn validate(&self) -> Result<(), ProtocolError> {
        if let Some(media_type) = &self.media_type
            && !bounds::is_media_type(media_type)
        {
            return Err(ProtocolError::InvalidCheckedValue);
        }
        if let Some(codings) = &self.content_codings {
            bounds::check_list_len(codings)?;
            if !codings.iter().all(|coding| bounds::is_coding(coding)) {
                return Err(ProtocolError::InvalidCheckedValue);
            }
        }
        Ok(())
    }
}

/// HTTP version.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum HttpVersion {
    /// HTTP/1.0.
    #[serde(rename = "1.0")]
    Http10,
    /// HTTP/1.1.
    #[serde(rename = "1.1")]
    Http11,
    /// HTTP/2.
    #[serde(rename = "2")]
    Http2,
    /// HTTP/3.
    #[serde(rename = "3")]
    Http3,
}

/// Checked upgrade fact.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeFact {
    /// Lowercase upgrade protocol token.
    pub protocol: String,
}

/// Ordered header pair.
pub type Header = (String, String);

/// Direction of an HTTP phase record.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpDirection {
    /// Request side.
    Request,
    /// Response side.
    Response,
}

impl HttpDirection {
    /// Returns the traffic direction.
    #[must_use]
    pub const fn direction(self) -> Direction {
        match self {
            Self::Request => Direction::Request,
            Self::Response => Direction::Response,
        }
    }
}

/// Metadata-only access context.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccessContextPayload {
    /// HTTP method.
    pub method: String,
    /// Canonical URL.
    pub url: String,
    /// HTTP version.
    pub http_version: HttpVersion,
    /// Selected ordered headers.
    pub headers: Vec<Header>,
    /// Upgrade fact, if applicable.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub upgrade: Option<UpgradeFact>,
    /// Always `omitted`.
    pub body_availability: Completeness,
}

/// Complete HTTP request entity.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpRequestPayload {
    /// HTTP method.
    pub method: String,
    /// Canonical URL.
    pub url: String,
    /// HTTP version.
    pub http_version: HttpVersion,
    /// Selected ordered headers.
    pub headers: Vec<Header>,
    /// Ordered admitted trailers.
    pub trailers: Vec<Header>,
    /// Entity content descriptor.
    pub content: ContentDescriptor,
}

/// Publication state of a retained unit.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicationState {
    /// The response head has not been published.
    HeadUncommitted,
    /// The stream head is committed; this message is not published.
    MessageUncommitted,
    /// The unit was already published.
    Published,
}

/// Complete retained HTTP response entity.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpResponsePayload {
    /// Status code.
    pub status: u16,
    /// HTTP version.
    pub http_version: HttpVersion,
    /// Selected ordered headers.
    pub headers: Vec<Header>,
    /// Ordered admitted trailers.
    pub trailers: Vec<Header>,
    /// Entity content descriptor.
    pub content: ContentDescriptor,
    /// Always `head_uncommitted`.
    pub publication_state: PublicationState,
}

impl HttpResponsePayload {
    /// Constructs a complete finite response whose head is still unpublished.
    ///
    /// This is the only publication state in which an HTTP response can be an
    /// active `http.response.unit`. The constructor validates the complete
    /// payload before returning it; [`Invocation::new`] still validates the
    /// surrounding event, stage, grant, revision, and attachments.
    ///
    /// # Errors
    ///
    /// Returns the same fixed semantic classification as wire decoding when
    /// the status, headers, trailers, or content descriptor is invalid.
    pub fn unpublished(
        status: u16,
        http_version: HttpVersion,
        headers: Vec<Header>,
        trailers: Vec<Header>,
        content: ContentDescriptor,
    ) -> Result<Self, ProtocolError> {
        let payload = Self {
            status,
            http_version,
            headers,
            trailers,
            content,
            publication_state: PublicationState::HeadUncommitted,
        };
        Payload::HttpResponse(payload.clone()).validate()?;
        Ok(payload)
    }
}

/// Request or response head record.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpHeadPayload {
    /// Record direction.
    pub direction: HttpDirection,
    /// Request method; required for requests, forbidden for responses.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub method: Option<String>,
    /// Canonical URL; required for requests, forbidden for responses.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub url: Option<String>,
    /// Status; required for responses, forbidden for requests.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub status: Option<u16>,
    /// HTTP version.
    pub http_version: HttpVersion,
    /// Selected ordered headers.
    pub headers: Vec<Header>,
    /// Representation facts.
    pub representation: RepresentationFacts,
}

/// Body chunk record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpBodyChunkPayload {
    /// Record direction.
    pub direction: HttpDirection,
    /// Chunk attachment identifier.
    pub attachment: String,
    /// Representation of the chunk bytes.
    pub representation: Representation,
}

/// Trailer projection.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "projection", rename_all = "snake_case", deny_unknown_fields)]
pub enum TrailerProjection {
    /// Selected ordered trailers.
    Selected {
        /// Ordered trailers.
        headers: Vec<Header>,
    },
    /// Trailers were omitted; only their count is projected.
    Omitted {
        /// Omitted trailer count.
        count: u64,
    },
}

/// Trailers record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpTrailersPayload {
    /// Record direction.
    pub direction: HttpDirection,
    /// Trailer projection.
    pub trailers: TrailerProjection,
}

/// Source outcome.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceOutcome {
    /// The source was completely consumed.
    Complete,
    /// The source was cut at a bound.
    Truncated,
    /// The transport failed.
    TransportFailure,
    /// Policy cancelled the source.
    PolicyCancelled,
}

/// Observation integrity.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationIntegrity {
    /// Every record was delivered.
    Complete,
    /// At least one record was dropped.
    Gap,
}

/// HTTP source completion.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCompletePayload {
    /// Record direction.
    pub direction: HttpDirection,
    /// Source outcome.
    pub source_outcome: SourceOutcome,
    /// Observation integrity.
    pub observation_integrity: ObservationIntegrity,
    /// Sequence of the last preceding record, or `null` when none was
    /// emitted.
    pub last_sequence: Nullable<u64>,
    /// Bounded count of locally dropped records.
    pub dropped_count: u64,
}

/// View outcome.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewOutcome {
    /// Later dispatch crossed the publication fence.
    Published,
    /// The unit was never published.
    NotPublished,
}

/// Effective-view completion.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ViewCompletePayload {
    /// Record direction.
    pub direction: HttpDirection,
    /// View outcome.
    pub view_outcome: ViewOutcome,
    /// Observation integrity.
    pub observation_integrity: ObservationIntegrity,
    /// Sequence of the last preceding record, or `null`.
    pub last_sequence: Nullable<u64>,
    /// Final accepted revision.
    pub final_revision: Revision,
}

/// Stream framing profile.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FramingProfile {
    /// WebSocket messages.
    Websocket,
    /// Connect envelopes.
    Connect,
    /// gRPC envelopes.
    Grpc,
    /// Server-sent events.
    Sse,
    /// Configured generic delimiter/length framing.
    LengthDelimited,
}

/// Framing facts of a logical message.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Framing {
    /// Framing profile.
    pub profile: FramingProfile,
    /// Frozen profile contract version.
    pub profile_version: u16,
    /// Message encoding token (for example `identity` or `gzip`).
    pub message_encoding: String,
    /// Whether the message was compressed on the wire.
    pub compressed_on_wire: bool,
}

impl Framing {
    fn validate(&self) -> Result<(), ProtocolError> {
        if self.profile_version == 0 || !bounds::is_coding(&self.message_encoding) {
            return Err(ProtocolError::InvalidCheckedValue);
        }
        if self.compressed_on_wire && self.message_encoding == "identity" {
            return Err(ProtocolError::InvalidInvocation);
        }
        Ok(())
    }
}

/// Envelope kind.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeKind {
    /// A data message.
    Data,
    /// A Connect/gRPC end-stream envelope.
    EndStream,
}

/// WebSocket message type.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageType {
    /// UTF-8 text.
    Text,
    /// Binary.
    Binary,
}

/// Validated end-stream error.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EndStreamError {
    /// Profile error code token.
    pub code: String,
}

/// Validated end-stream metadata.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EndStream {
    /// Ordered trailers.
    pub trailers: Vec<Header>,
    /// Profile error, if any.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub error: Option<EndStreamError>,
}

/// Direction of a logical stream message.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamDirection {
    /// Client-originated.
    Client,
    /// Server-originated.
    Server,
}

impl StreamDirection {
    /// Returns the traffic direction.
    #[must_use]
    pub const fn direction(self) -> Direction {
        match self {
            Self::Client => Direction::Request,
            Self::Server => Direction::Response,
        }
    }
}

/// Complete logical stream message.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LogicalMessagePayload {
    /// Direction matching the event.
    pub direction: StreamDirection,
    /// Framing facts.
    pub framing: Framing,
    /// Envelope kind.
    pub envelope_kind: EnvelopeKind,
    /// WebSocket message type; required for `websocket`, forbidden
    /// otherwise.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub message_type: Option<MessageType>,
    /// Inner logical-message content; required for `data`, optional
    /// terminal body for `end_stream`.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub content: Option<ContentDescriptor>,
    /// Validated end-stream metadata; required for `end_stream`, forbidden
    /// for `data`.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub end_stream: Option<EndStream>,
    /// Publication state.
    pub publication_state: PublicationState,
}

impl LogicalMessagePayload {
    /// Constructs one complete unpublished server-direction data message.
    ///
    /// The constructor is shared by WebSocket text/binary messages,
    /// Connect/gRPC data envelopes after generic framing removal, bounded SSE
    /// events, and configured length-delimited profiles. It fixes the
    /// direction, envelope kind, and publication fence while validating the
    /// profile-specific message-type and complete logical-content rules.
    /// [`Invocation::new`] still validates the surrounding response event,
    /// stage, sequence, grant, revision, and attachments.
    ///
    /// # Errors
    ///
    /// Returns the same fixed semantic classification as wire decoding when
    /// framing, message type, or content facts are invalid.
    pub fn unpublished_server_data(
        framing: Framing,
        message_type: Option<MessageType>,
        content: ContentDescriptor,
    ) -> Result<Self, ProtocolError> {
        let payload = Self {
            direction: StreamDirection::Server,
            framing,
            envelope_kind: EnvelopeKind::Data,
            message_type,
            content: Some(content),
            end_stream: None,
            publication_state: PublicationState::MessageUncommitted,
        };
        validate_logical_message(&payload)?;
        Ok(payload)
    }
}

/// Stream source completion.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamSourceCompletePayload {
    /// Direction matching the event.
    pub direction: StreamDirection,
    /// Source outcome.
    pub source_outcome: SourceOutcome,
    /// Observation integrity.
    pub observation_integrity: ObservationIntegrity,
    /// Sequence of the last preceding record, or `null`.
    pub last_sequence: Nullable<u64>,
    /// Bounded count of locally dropped records.
    pub dropped_count: u64,
}

/// Publication outcome of one selected logical unit.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamViewOutcome {
    /// The complete selected logical unit was delivered downstream.
    Delivered,
    /// Publication began, but the transport observer cannot prove complete
    /// delivery.
    Published,
    /// No byte of the selected logical unit was published.
    NotPublished,
    /// Publication began, but complete delivery failed.
    DeliveryFailed,
}

/// Effective-view completion for one logical stream unit.
///
/// The invocation envelope carries the source-attempt identity, projected
/// observation-stream identity, and this terminal record's sequence. This
/// payload links that terminal to the producing source sequence, framing
/// profile, selected revision, and publication outcome without introducing
/// a transport- or product-specific DTO.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamViewCompletePayload {
    /// Logical direction; must agree with the direction-specific event.
    pub direction: StreamDirection,
    /// Framing facts of the selected logical unit.
    pub framing: Framing,
    /// Sequence of the source unit that produced the selected view.
    pub source_sequence: u64,
    /// Publication outcome at the logical-unit fence.
    pub view_outcome: StreamViewOutcome,
    /// Effective-observation admission integrity.
    pub observation_integrity: ObservationIntegrity,
    /// Sequence of the last preceding effective-view record, or `null` when
    /// no effective-view record was emitted.
    pub last_sequence: Nullable<u64>,
    /// Final selected revision.
    pub final_revision: Revision,
}

impl StreamViewCompletePayload {
    /// Constructs one client logical-unit view completion.
    ///
    /// # Errors
    ///
    /// Returns the same fixed semantic classification as wire decoding when
    /// framing, sequence, revision, or profile-specific outcome is invalid.
    pub fn client(
        framing: Framing,
        source_sequence: u64,
        view_outcome: StreamViewOutcome,
        observation_integrity: ObservationIntegrity,
        last_sequence: Option<u64>,
        final_revision: Revision,
    ) -> Result<Self, ProtocolError> {
        let payload = Self {
            direction: StreamDirection::Client,
            framing,
            source_sequence,
            view_outcome,
            observation_integrity,
            last_sequence: Nullable(last_sequence),
            final_revision,
        };
        validate_stream_view_complete(&payload)?;
        Ok(payload)
    }

    /// Constructs one server logical-unit view completion.
    ///
    /// # Errors
    ///
    /// Returns the same fixed semantic classification as wire decoding when
    /// framing, sequence, revision, or profile-specific outcome is invalid.
    pub fn server(
        framing: Framing,
        source_sequence: u64,
        view_outcome: StreamViewOutcome,
        observation_integrity: ObservationIntegrity,
        last_sequence: Option<u64>,
        final_revision: Revision,
    ) -> Result<Self, ProtocolError> {
        let payload = Self {
            direction: StreamDirection::Server,
            framing,
            source_sequence,
            view_outcome,
            observation_integrity,
            last_sequence: Nullable(last_sequence),
            final_revision,
        };
        validate_stream_view_complete(&payload)?;
        Ok(payload)
    }
}

/// Delivery outcome.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryOutcome {
    /// The selected response was delivered.
    Delivered,
    /// The downstream cancelled.
    DownstreamCancelled,
    /// Delivery failed.
    DeliveryFailed,
}

/// Exchange delivery completion.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryCompletePayload {
    /// Delivery outcome.
    pub delivery_outcome: DeliveryOutcome,
    /// Final selected provenance.
    pub final_provenance: Provenance,
}

/// Event-compatible payload union.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Payload {
    /// `access.request.context`.
    AccessContext(AccessContextPayload),
    /// `http.request.unit`.
    HttpRequest(HttpRequestPayload),
    /// `http.response.unit`.
    HttpResponse(HttpResponsePayload),
    /// `http.*.head`.
    HttpHead(HttpHeadPayload),
    /// `http.*.body_chunk`.
    HttpBodyChunk(HttpBodyChunkPayload),
    /// `http.*.trailers`.
    HttpTrailers(HttpTrailersPayload),
    /// `http.*.source_complete`.
    SourceComplete(SourceCompletePayload),
    /// `http.*.view_complete`.
    ViewComplete(ViewCompletePayload),
    /// `stream.message.*`.
    LogicalMessage(LogicalMessagePayload),
    /// `stream.source_complete.*`.
    StreamSourceComplete(StreamSourceCompletePayload),
    /// `stream.view_complete.*`.
    StreamViewComplete(StreamViewCompletePayload),
    /// `exchange.delivery_complete`.
    DeliveryComplete(DeliveryCompletePayload),
}

impl Payload {
    /// Reports whether this payload variant is the one `event` requires,
    /// including direction agreement.
    #[must_use]
    pub fn matches_event(&self, event: Event) -> bool {
        match self {
            Self::AccessContext(_) => event == Event::AccessRequestContext,
            Self::HttpRequest(_) => event == Event::HttpRequestUnit,
            Self::HttpResponse(_) => event == Event::HttpResponseUnit,
            Self::HttpHead(payload) => match payload.direction {
                HttpDirection::Request => event == Event::HttpRequestHead,
                HttpDirection::Response => event == Event::HttpResponseHead,
            },
            Self::HttpBodyChunk(payload) => match payload.direction {
                HttpDirection::Request => event == Event::HttpRequestBodyChunk,
                HttpDirection::Response => event == Event::HttpResponseBodyChunk,
            },
            Self::HttpTrailers(payload) => match payload.direction {
                HttpDirection::Request => event == Event::HttpRequestTrailers,
                HttpDirection::Response => event == Event::HttpResponseTrailers,
            },
            Self::SourceComplete(payload) => match payload.direction {
                HttpDirection::Request => event == Event::HttpRequestSourceComplete,
                HttpDirection::Response => event == Event::HttpResponseSourceComplete,
            },
            Self::ViewComplete(payload) => match payload.direction {
                HttpDirection::Request => event == Event::HttpRequestViewComplete,
                HttpDirection::Response => event == Event::HttpResponseViewComplete,
            },
            Self::LogicalMessage(payload) => match payload.direction {
                StreamDirection::Client => event == Event::StreamMessageClient,
                StreamDirection::Server => event == Event::StreamMessageServer,
            },
            Self::StreamSourceComplete(payload) => match payload.direction {
                StreamDirection::Client => event == Event::StreamSourceCompleteClient,
                StreamDirection::Server => event == Event::StreamSourceCompleteServer,
            },
            Self::StreamViewComplete(payload) => matches!(
                (payload.direction, event),
                (StreamDirection::Client, Event::StreamViewCompleteClient)
                    | (StreamDirection::Server, Event::StreamViewCompleteServer)
            ),
            Self::DeliveryComplete(_) => event == Event::ExchangeDeliveryComplete,
        }
    }

    /// Returns the content descriptor of a unit or message payload.
    #[must_use]
    pub const fn content(&self) -> Option<&ContentDescriptor> {
        match self {
            Self::HttpRequest(payload) => Some(&payload.content),
            Self::HttpResponse(payload) => Some(&payload.content),
            Self::LogicalMessage(payload) => payload.content.as_ref(),
            _ => None,
        }
    }

    /// Returns the framing profile of a logical message payload.
    #[must_use]
    pub const fn framing_profile(&self) -> Option<FramingProfile> {
        match self {
            Self::LogicalMessage(payload) => Some(payload.framing.profile),
            _ => None,
        }
    }

    /// Records every attachment reference the payload makes.
    pub fn collect_references(&self, references: &mut AttachmentReferences) {
        match self {
            Self::HttpRequest(payload) => {
                references.reference_optional(
                    payload.content.attachment.as_deref(),
                    AttachmentKind::Content,
                );
            }
            Self::HttpResponse(payload) => {
                references.reference_optional(
                    payload.content.attachment.as_deref(),
                    AttachmentKind::Content,
                );
            }
            Self::HttpBodyChunk(payload) => {
                references.reference(&payload.attachment, AttachmentKind::Content);
            }
            Self::LogicalMessage(payload) => {
                if let Some(content) = &payload.content {
                    references
                        .reference_optional(content.attachment.as_deref(), AttachmentKind::Content);
                }
            }
            Self::AccessContext(_)
            | Self::HttpHead(_)
            | Self::HttpTrailers(_)
            | Self::SourceComplete(_)
            | Self::ViewComplete(_)
            | Self::StreamSourceComplete(_)
            | Self::StreamViewComplete(_)
            | Self::DeliveryComplete(_) => {}
        }
    }

    fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::AccessContext(payload) => {
                check_method_url(&payload.method, &payload.url)?;
                bounds::check_headers(&payload.headers)?;
                if let Some(upgrade) = &payload.upgrade
                    && !bounds::is_coding(&upgrade.protocol)
                {
                    return Err(ProtocolError::InvalidCheckedValue);
                }
                if payload.body_availability != Completeness::Omitted {
                    return Err(ProtocolError::InvalidInvocation);
                }
                Ok(())
            }
            Self::HttpRequest(payload) => {
                check_method_url(&payload.method, &payload.url)?;
                bounds::check_headers(&payload.headers)?;
                bounds::check_headers(&payload.trailers)?;
                payload.content.validate()?;
                if payload.content.representation == Representation::LogicalMessage {
                    return Err(ProtocolError::InvalidInvocation);
                }
                Ok(())
            }
            Self::HttpResponse(payload) => {
                check_status(payload.status)?;
                bounds::check_headers(&payload.headers)?;
                bounds::check_headers(&payload.trailers)?;
                payload.content.validate()?;
                if payload.content.representation == Representation::LogicalMessage
                    || payload.content.completeness != Completeness::Complete
                    || payload.publication_state != PublicationState::HeadUncommitted
                {
                    return Err(ProtocolError::InvalidInvocation);
                }
                Ok(())
            }
            Self::HttpHead(payload) => {
                match payload.direction {
                    HttpDirection::Request => {
                        let (Some(method), Some(url), None) =
                            (&payload.method, &payload.url, payload.status)
                        else {
                            return Err(ProtocolError::InvalidInvocation);
                        };
                        check_method_url(method, url)?;
                    }
                    HttpDirection::Response => {
                        let (None, None, Some(status)) =
                            (&payload.method, &payload.url, payload.status)
                        else {
                            return Err(ProtocolError::InvalidInvocation);
                        };
                        check_status(status)?;
                    }
                }
                bounds::check_headers(&payload.headers)?;
                payload.representation.validate()
            }
            Self::HttpBodyChunk(payload) => {
                bounds::check_identifier(&payload.attachment)?;
                if payload.representation == Representation::LogicalMessage {
                    return Err(ProtocolError::InvalidInvocation);
                }
                Ok(())
            }
            Self::HttpTrailers(payload) => match &payload.trailers {
                TrailerProjection::Selected { headers } => bounds::check_headers(headers),
                TrailerProjection::Omitted { count } => bounds::check_safe_integer(*count),
            },
            Self::SourceComplete(payload) => check_completion(
                payload.last_sequence.0,
                payload.dropped_count,
                payload.observation_integrity,
            ),
            Self::StreamSourceComplete(payload) => check_completion(
                payload.last_sequence.0,
                payload.dropped_count,
                payload.observation_integrity,
            ),
            Self::StreamViewComplete(payload) => validate_stream_view_complete(payload),
            Self::ViewComplete(payload) => {
                if let Some(last) = payload.last_sequence.0 {
                    bounds::check_safe_integer(last)?;
                }
                payload.final_revision.validate()
            }
            Self::LogicalMessage(payload) => validate_logical_message(payload),
            Self::DeliveryComplete(payload) => payload.final_provenance.validate(),
        }
    }
}

fn validate_logical_message(payload: &LogicalMessagePayload) -> Result<(), ProtocolError> {
    payload.framing.validate()?;
    if payload.direction == StreamDirection::Client
        && payload.framing.profile == FramingProfile::Sse
    {
        return Err(ProtocolError::InvalidInvocation);
    }
    let websocket = payload.framing.profile == FramingProfile::Websocket;
    if websocket != payload.message_type.is_some() {
        return Err(ProtocolError::InvalidInvocation);
    }
    if let Some(content) = &payload.content {
        content.validate()?;
        if content.representation != Representation::LogicalMessage {
            return Err(ProtocolError::InvalidInvocation);
        }
    }
    match payload.envelope_kind {
        EnvelopeKind::Data => {
            let Some(content) = &payload.content else {
                return Err(ProtocolError::InvalidInvocation);
            };
            if content.completeness != Completeness::Complete || payload.end_stream.is_some() {
                return Err(ProtocolError::InvalidInvocation);
            }
        }
        EnvelopeKind::EndStream => {
            if !matches!(
                payload.framing.profile,
                FramingProfile::Connect | FramingProfile::Grpc
            ) {
                return Err(ProtocolError::InvalidInvocation);
            }
            let Some(end_stream) = &payload.end_stream else {
                return Err(ProtocolError::InvalidInvocation);
            };
            if payload
                .content
                .as_ref()
                .is_some_and(|content| content.completeness != Completeness::Complete)
            {
                return Err(ProtocolError::InvalidInvocation);
            }
            bounds::check_headers(&end_stream.trailers)?;
            if let Some(error) = &end_stream.error
                && !bounds::is_coding(&error.code)
            {
                return Err(ProtocolError::InvalidCheckedValue);
            }
        }
    }
    Ok(())
}

fn validate_stream_view_complete(payload: &StreamViewCompletePayload) -> Result<(), ProtocolError> {
    payload.framing.validate()?;
    if payload.direction == StreamDirection::Client
        && payload.framing.profile == FramingProfile::Sse
    {
        return Err(ProtocolError::InvalidInvocation);
    }
    bounds::check_safe_integer(payload.source_sequence)?;
    if let Some(last) = payload.last_sequence.0 {
        bounds::check_safe_integer(last)?;
    }
    payload.final_revision.validate()?;
    let outcome_matches_direction_and_profile = match payload.direction {
        StreamDirection::Client => matches!(
            payload.view_outcome,
            StreamViewOutcome::Published
                | StreamViewOutcome::NotPublished
                | StreamViewOutcome::DeliveryFailed
        ),
        StreamDirection::Server => match payload.framing.profile {
            FramingProfile::Sse => matches!(
                payload.view_outcome,
                StreamViewOutcome::Published | StreamViewOutcome::NotPublished
            ),
            FramingProfile::Websocket
            | FramingProfile::Connect
            | FramingProfile::Grpc
            | FramingProfile::LengthDelimited => matches!(
                payload.view_outcome,
                StreamViewOutcome::Delivered
                    | StreamViewOutcome::NotPublished
                    | StreamViewOutcome::DeliveryFailed
            ),
        },
    };
    if !outcome_matches_direction_and_profile {
        return Err(ProtocolError::InvalidInvocation);
    }
    Ok(())
}

fn check_method_url(method: &str, url: &str) -> Result<(), ProtocolError> {
    let url_ok = !url.is_empty()
        && url.len() <= bounds::MAX_URL_LEN
        && url.bytes().all(|byte| (0x21..=0x7E).contains(&byte));
    if bounds::is_method(method) && url_ok {
        Ok(())
    } else {
        Err(ProtocolError::InvalidCheckedValue)
    }
}

fn check_status(status: u16) -> Result<(), ProtocolError> {
    if (100..=599).contains(&status) {
        Ok(())
    } else {
        Err(ProtocolError::InvalidCheckedValue)
    }
}

fn check_completion(
    last_sequence: Option<u64>,
    dropped_count: u64,
    integrity: ObservationIntegrity,
) -> Result<(), ProtocolError> {
    if let Some(last) = last_sequence {
        bounds::check_safe_integer(last)?;
    }
    bounds::check_safe_integer(dropped_count)?;
    if (dropped_count > 0) != (integrity == ObservationIntegrity::Gap) {
        return Err(ProtocolError::InvalidInvocation);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum InvokeTag {
    #[serde(rename = "invoke")]
    Invoke,
}

/// Public construction input for one common invocation.
///
/// This contains every semantic invocation field except the fixed wire
/// `type = invoke` tag. Use [`Invocation::new`] to validate it and create the
/// wire DTO. The input intentionally remains operation-neutral so products do
/// not need transport-specific constructors or JSON round trips.
#[derive(Clone)]
pub struct InvocationInput {
    /// Accepted hello binding.
    pub binding_id: String,
    /// Binding operation.
    pub operation: Operation,
    /// Stable logical event identifier.
    pub event_id: String,
    /// Stable attempt-family identifier.
    pub operation_id: String,
    /// Active chain execution identifier; active only.
    pub chain_execution_id: Option<String>,
    /// Parent chain for policy resume or child processing; active only.
    pub parent_chain_execution_id: Option<String>,
    /// Stable exchange or connection identifier.
    pub exchange_id: String,
    /// Compiled active step; active only.
    pub step_id: Option<String>,
    /// Binding event.
    pub event: Event,
    /// Checked runtime stage.
    pub stage: Stage,
    /// Original origin.
    pub origin: Origin,
    /// Source attempt for source-view or source-completion records.
    /// Exchange delivery carries the latest accepted response attempt, even
    /// when the final response is local; an upstream final response requires it.
    pub source_attempt_id: Option<String>,
    /// Projected view sequence identity.
    pub observation_stream_id: Option<String>,
    /// Contiguous per-stream sequence.
    pub sequence: Option<u64>,
    /// Checked immutable policy generation.
    pub policy_generation: u64,
    /// Bounded authored rule identifier.
    pub rule_id: String,
    /// Checked identity.
    pub identity: IdentityProjection,
    /// Checked nullable execution context.
    pub execution_context: Nullable<String>,
    /// Checked peer projection.
    pub source: Peer,
    /// Checked canonical destination.
    pub destination: Destination,
    /// Bounded relative budget; required positive for active.
    pub remaining_budget_ms: Option<u64>,
    /// Current revision; required for content.
    pub current_revision: Option<Revision>,
    /// Proxy-derived provenance.
    pub provenance: Provenance,
    /// Negotiated observation view; observe content events only.
    pub view: Option<ObservationView>,
    /// Linked terminal active operation for metadata-only observation.
    pub related_active_operation_id: Option<String>,
    /// Event-compatible payload.
    pub payload: Payload,
    /// Invocation-specific effects; active only.
    pub allowed: Option<AllowedEffects>,
    /// Caller-created scoped applicability identity for this exact unit.
    pub applicability: Option<crate::ApplicabilityContext>,
    /// Bounded original request-head facts for scoped stream messages and finite responses.
    pub connection_context: Option<crate::ConnectionContext>,
    /// Ordered exact attachment descriptors.
    pub attachments: Vec<AttachmentDescriptor>,
}

impl From<Invocation> for InvocationInput {
    fn from(invocation: Invocation) -> Self {
        Self {
            binding_id: invocation.binding_id,
            operation: invocation.operation,
            event_id: invocation.event_id,
            operation_id: invocation.operation_id,
            chain_execution_id: invocation.chain_execution_id,
            parent_chain_execution_id: invocation.parent_chain_execution_id,
            exchange_id: invocation.exchange_id,
            step_id: invocation.step_id,
            event: invocation.event,
            stage: invocation.stage,
            origin: invocation.origin,
            source_attempt_id: invocation.source_attempt_id,
            observation_stream_id: invocation.observation_stream_id,
            sequence: invocation.sequence,
            policy_generation: invocation.policy_generation,
            rule_id: invocation.rule_id,
            identity: invocation.identity,
            execution_context: invocation.execution_context,
            source: invocation.source,
            destination: invocation.destination,
            remaining_budget_ms: invocation.remaining_budget_ms,
            current_revision: invocation.current_revision,
            provenance: invocation.provenance,
            view: invocation.view,
            related_active_operation_id: invocation.related_active_operation_id,
            payload: invocation.payload,
            allowed: invocation.allowed,
            applicability: invocation.applicability,
            connection_context: invocation.connection_context,
            attachments: invocation.attachments,
        }
    }
}

/// Common invocation envelope for both operation families.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Invocation {
    #[serde(rename = "type")]
    tag: InvokeTag,
    /// Negotiated semantic version.
    pub processing_protocol_version: u16,
    /// Accepted hello binding.
    pub binding_id: String,
    /// Binding operation.
    pub operation: Operation,
    /// Stable logical event identifier.
    pub event_id: String,
    /// Stable attempt-family identifier.
    pub operation_id: String,
    /// Active chain execution identifier; active only.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub chain_execution_id: Option<String>,
    /// Parent chain for `resume_policy` or child processing; active only.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_chain_execution_id: Option<String>,
    /// Stable exchange or connection identifier.
    pub exchange_id: String,
    /// Compiled active step; active only.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub step_id: Option<String>,
    /// Binding event.
    pub event: Event,
    /// Checked runtime stage.
    pub stage: Stage,
    /// Original origin.
    pub origin: Origin,
    /// Source attempt; required for source-view and source
    /// completion events. Exchange delivery carries the latest accepted
    /// response attempt independently of final provenance, and requires it
    /// when the final response is upstream.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub source_attempt_id: Option<String>,
    /// Projected view sequence identity; required for projection views.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub observation_stream_id: Option<String>,
    /// Contiguous per-stream sequence.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub sequence: Option<u64>,
    /// Checked immutable policy generation.
    pub policy_generation: u64,
    /// Bounded authored rule identifier.
    pub rule_id: String,
    /// Checked identity.
    pub identity: IdentityProjection,
    /// Checked nullable execution context.
    pub execution_context: Nullable<String>,
    /// Checked peer projection.
    pub source: Peer,
    /// Checked canonical destination.
    pub destination: Destination,
    /// Bounded relative budget; required positive for active.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub remaining_budget_ms: Option<u64>,
    /// Current revision; required for content.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub current_revision: Option<Revision>,
    /// Proxy-derived provenance.
    pub provenance: Provenance,
    /// Negotiated observation view; observe content events only.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub view: Option<ObservationView>,
    /// Linked terminal active operation for metadata-only observation.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub related_active_operation_id: Option<String>,
    /// Event-compatible payload.
    pub payload: Payload,
    /// Invocation-specific effects; active only.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub allowed: Option<AllowedEffects>,
    /// Caller-created scoped applicability identity for this exact unit.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub applicability: Option<crate::ApplicabilityContext>,
    /// Bounded original request-head facts for scoped stream messages and finite responses.
    #[serde(
        default,
        deserialize_with = "optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub connection_context: Option<crate::ConnectionContext>,
    /// Ordered exact attachment descriptors.
    pub attachments: Vec<AttachmentDescriptor>,
}

impl Invocation {
    /// Validates and constructs one common invocation.
    ///
    /// # Errors
    ///
    /// Returns the same fixed semantic classification as wire decoding when
    /// any identifier, checked value, event/payload combination, active or
    /// observation invariant, grant, or attachment reference is invalid.
    pub fn new(input: InvocationInput) -> Result<Self, ProtocolError> {
        let invocation = Self {
            tag: InvokeTag::Invoke,
            processing_protocol_version: PROCESSING_PROTOCOL_VERSION,
            binding_id: input.binding_id,
            operation: input.operation,
            event_id: input.event_id,
            operation_id: input.operation_id,
            chain_execution_id: input.chain_execution_id,
            parent_chain_execution_id: input.parent_chain_execution_id,
            exchange_id: input.exchange_id,
            step_id: input.step_id,
            event: input.event,
            stage: input.stage,
            origin: input.origin,
            source_attempt_id: input.source_attempt_id,
            observation_stream_id: input.observation_stream_id,
            sequence: input.sequence,
            policy_generation: input.policy_generation,
            rule_id: input.rule_id,
            identity: input.identity,
            execution_context: input.execution_context,
            source: input.source,
            destination: input.destination,
            remaining_budget_ms: input.remaining_budget_ms,
            current_revision: input.current_revision,
            provenance: input.provenance,
            view: input.view,
            related_active_operation_id: input.related_active_operation_id,
            payload: input.payload,
            allowed: input.allowed,
            applicability: input.applicability,
            connection_context: input.connection_context,
            attachments: input.attachments,
        };
        invocation.validate()?;
        Ok(invocation)
    }

    /// Returns the checked execution context.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidCheckedValue`] when the value is
    /// outside the exact grammar.
    pub fn execution_context(&self) -> Result<Option<ExecutionContext>, ProtocolError> {
        self.execution_context
            .0
            .as_deref()
            .map(|value| {
                ExecutionContext::new(value).map_err(|_| ProtocolError::InvalidCheckedValue)
            })
            .transpose()
    }

    /// Reports whether this is an active invocation.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self.operation, Operation::ContentProcess)
    }

    /// Reports whether the invocation delivers content the result must base
    /// its revision on.
    #[must_use]
    pub fn carries_content(&self) -> bool {
        self.current_revision.is_some()
    }

    fn validate_active(&self) -> Result<(), ProtocolError> {
        let event = self.event;
        if !event.is_active_unit() {
            return Err(ProtocolError::InvalidInvocation);
        }
        if self.chain_execution_id.is_none()
            || self.step_id.is_none()
            || self.observation_stream_id.is_some()
            || self.view.is_some()
            || self.related_active_operation_id.is_some()
            || self.origin == Origin::Proxy
        {
            return Err(ProtocolError::InvalidInvocation);
        }
        let Some(allowed) = &self.allowed else {
            return Err(ProtocolError::InvalidInvocation);
        };
        allowed.validate()?;
        if event.direction() == Some(crate::Direction::Response)
            && (!allowed.outputs().is_empty() || allowed.finalization().is_required())
        {
            return Err(ProtocolError::InvalidBinding);
        }
        if event == Event::StreamMessageServer
            && allowed
                .synthetic()
                .contains(&crate::SyntheticKind::StreamServerMessages)
        {
            return Err(ProtocolError::InvalidBinding);
        }
        match self.remaining_budget_ms {
            Some(budget) => bounds::check_positive_safe_integer(budget)?,
            None => return Err(ProtocolError::InvalidInvocation),
        }
        if event.is_stream_message() != self.sequence.is_some() {
            return Err(ProtocolError::InvalidInvocation);
        }
        let metadata_only = event == Event::AccessRequestContext;
        if metadata_only {
            if self.current_revision.is_some()
                || !allowed.metadata_only_unit()
                || allowed.replacement.is_some()
                || allowed.finalization().is_required()
                || allowed.coverage != CoverageRequirement::Forbidden
                || !self.attachments.is_empty()
            {
                return Err(ProtocolError::InvalidInvocation);
            }
        } else {
            if self.current_revision.is_none() || allowed.metadata_only_unit() {
                return Err(ProtocolError::InvalidInvocation);
            }
            let content = self
                .payload
                .content()
                .ok_or(ProtocolError::InvalidInvocation)?;
            if content.completeness != Completeness::Complete {
                return Err(ProtocolError::InvalidInvocation);
            }
            if let Some(replacement) = allowed.replacement {
                let expected = if event.is_stream_message() {
                    Representation::LogicalMessage
                } else {
                    Representation::CanonicalIdentity
                };
                if replacement.representation != expected || content.representation != expected {
                    return Err(ProtocolError::InvalidInvocation);
                }
            }
            if let Payload::LogicalMessage(payload) = &self.payload
                && (payload.publication_state != PublicationState::MessageUncommitted
                    || payload.envelope_kind != EnvelopeKind::Data
                    || content.attachment.is_none())
            {
                return Err(ProtocolError::InvalidInvocation);
            }
        }
        for kind in allowed.synthetic() {
            if !kind.allows_stage(self.stage) {
                return Err(ProtocolError::InvalidStage);
            }
        }
        Ok(())
    }

    fn validate_observe(&self) -> Result<(), ProtocolError> {
        let event = self.event;
        if self.chain_execution_id.is_some()
            || self.parent_chain_execution_id.is_some()
            || self.step_id.is_some()
            || self.allowed.is_some()
        {
            return Err(ProtocolError::InvalidInvocation);
        }
        if let Some(budget) = self.remaining_budget_ms {
            bounds::check_positive_safe_integer(budget)?;
        }
        if (event == Event::ExchangeDeliveryComplete) == self.sequence.is_some() {
            return Err(ProtocolError::InvalidInvocation);
        }
        if event.is_lifecycle() {
            if self.view.is_some()
                || self.observation_stream_id.is_some()
                || self.current_revision.is_some()
                || self.related_active_operation_id.is_some()
            {
                return Err(ProtocolError::InvalidView);
            }
            if event.is_source_complete() && self.source_attempt_id.is_none() {
                return Err(ProtocolError::InvalidInvocation);
            }
            if let Payload::DeliveryComplete(completion) = &self.payload
                && completion.final_provenance.origin == Origin::Upstream
                && self.source_attempt_id.is_none()
            {
                return Err(ProtocolError::InvalidInvocation);
            }
            return Ok(());
        }
        let Some(view) = self.view else {
            return Err(ProtocolError::InvalidView);
        };
        if !view.allows_event(event) {
            return Err(ProtocolError::InvalidView);
        }
        match view.class() {
            ViewClass::Source => {
                if self.source_attempt_id.is_none()
                    || self.observation_stream_id.is_some()
                    || self.current_revision.is_some()
                {
                    return Err(ProtocolError::InvalidInvocation);
                }
            }
            ViewClass::Projection => {
                if self.observation_stream_id.is_none() || self.current_revision.is_none() {
                    return Err(ProtocolError::InvalidInvocation);
                }
            }
        }
        if matches!(
            event,
            Event::StreamViewCompleteClient | Event::StreamViewCompleteServer
        ) {
            let Payload::StreamViewComplete(payload) = &self.payload else {
                return Err(ProtocolError::PayloadEventMismatch);
            };
            let Some(sequence) = self.sequence else {
                return Err(ProtocolError::InvalidInvocation);
            };
            if self.source_attempt_id.is_none()
                || payload.last_sequence.0 != sequence.checked_sub(1)
                || self.current_revision.as_ref() != Some(&payload.final_revision)
            {
                return Err(ProtocolError::InvalidInvocation);
            }
        }
        if let Some(related) = &self.related_active_operation_id
            && (!event.is_content_unit() || related == &self.operation_id)
        {
            return Err(ProtocolError::InvalidInvocation);
        }
        if let Payload::LogicalMessage(payload) = &self.payload
            && payload.envelope_kind == EnvelopeKind::Data
            && payload
                .content
                .as_ref()
                .is_none_or(|content| content.attachment.is_none())
            && self.related_active_operation_id.is_none()
        {
            return Err(ProtocolError::InvalidInvocation);
        }
        Ok(())
    }
}

impl Message for Invocation {
    const TYPE: &'static str = "invoke";

    fn validate(&self) -> Result<(), ProtocolError> {
        if self.processing_protocol_version != PROCESSING_PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        if let Some(context) = &self.applicability {
            context.validate()?;
            if !self.is_active() {
                return Err(ProtocolError::InvalidInvocation);
            }
        }
        if let Some(context) = &self.connection_context {
            context.validate()?;
            if self.applicability.is_none()
                || !matches!(
                    self.event,
                    Event::StreamMessageClient | Event::HttpResponseUnit
                )
            {
                return Err(ProtocolError::InvalidInvocation);
            }
        }
        bounds::check_identifier(&self.binding_id)?;
        bounds::check_identifier(&self.event_id)?;
        bounds::check_identifier(&self.operation_id)?;
        bounds::check_identifier(&self.exchange_id)?;
        bounds::check_identifier(&self.rule_id)?;
        for id in [
            &self.chain_execution_id,
            &self.parent_chain_execution_id,
            &self.step_id,
            &self.source_attempt_id,
            &self.observation_stream_id,
            &self.related_active_operation_id,
        ]
        .into_iter()
        .flatten()
        {
            bounds::check_identifier(id)?;
        }
        if self.parent_chain_execution_id.is_some() && self.chain_execution_id.is_none() {
            return Err(ProtocolError::InvalidInvocation);
        }
        if let Some(sequence) = self.sequence {
            bounds::check_safe_integer(sequence)?;
        }
        bounds::check_safe_integer(self.policy_generation)?;
        self.identity.checked()?;
        self.execution_context()?;
        self.source.validate()?;
        self.destination.validate()?;
        if let Some(revision) = &self.current_revision {
            revision.validate()?;
        }
        self.provenance.validate()?;
        if !self.event.allows_stage(self.stage) {
            return Err(ProtocolError::InvalidStage);
        }
        if !self.payload.matches_event(self.event) {
            return Err(ProtocolError::PayloadEventMismatch);
        }
        self.payload.validate()?;
        let payload_url = match &self.payload {
            Payload::AccessContext(payload) => Some(payload.url.as_str()),
            Payload::HttpRequest(payload) => Some(payload.url.as_str()),
            Payload::HttpHead(payload) => payload.url.as_deref(),
            _ => None,
        };
        if payload_url.is_some_and(|url| !self.destination.matches_url_origin(url)) {
            return Err(ProtocolError::InvalidCheckedValue);
        }
        let origin_ok = match self.event.direction() {
            Some(Direction::Request) => matches!(self.origin, Origin::Downstream | Origin::Proxy),
            Some(Direction::Response) => matches!(self.origin, Origin::Upstream | Origin::Proxy),
            None => self.origin == Origin::Proxy,
        };
        if !origin_ok {
            return Err(ProtocolError::InvalidInvocation);
        }
        match self.operation {
            Operation::ContentProcess => self.validate_active()?,
            Operation::TrafficObserve => self.validate_observe()?,
        }
        crate::attachments::validate_descriptors(
            &self.attachments,
            bounds::MAX_LIST_LEN as u64,
            bounds::MAX_SAFE_INTEGER,
            bounds::MAX_SAFE_INTEGER,
        )?;
        let mut references = AttachmentReferences::new();
        self.payload.collect_references(&mut references);
        references.finish(&self.attachments)?;
        Ok(())
    }
}

// ---- non-revealing Debug

impl fmt::Debug for IdentityProjection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => formatter.write_str("Disabled"),
            Self::Anonymous => formatter.write_str("Anonymous"),
            Self::Authenticated { principal, groups } => formatter
                .debug_struct("Authenticated")
                .field("principal_kind", &principal.kind)
                .field("group_count", &groups.len())
                .finish(),
        }
    }
}

impl fmt::Debug for PrincipalProjection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PrincipalProjection")
            .field("authority_len", &self.authority.len())
            .field("id_len", &self.id.len())
            .field("kind", &self.kind)
            .finish()
    }
}

impl fmt::Debug for GroupProjection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GroupProjection")
            .field("authority_len", &self.authority.len())
            .field("id_len", &self.id.len())
            .finish()
    }
}

impl fmt::Debug for Destination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Destination")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("url_len", &self.url.len())
            .finish()
    }
}

impl fmt::Debug for AccessContextPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccessContextPayload")
            .field("method", &self.method)
            .field("url_len", &self.url.len())
            .field("http_version", &self.http_version)
            .field("header_count", &self.headers.len())
            .field("upgrade", &self.upgrade)
            .field("body_availability", &self.body_availability)
            .finish()
    }
}

impl fmt::Debug for HttpRequestPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpRequestPayload")
            .field("method", &self.method)
            .field("url_len", &self.url.len())
            .field("http_version", &self.http_version)
            .field("header_count", &self.headers.len())
            .field("trailer_count", &self.trailers.len())
            .field("content", &self.content)
            .finish()
    }
}

impl fmt::Debug for HttpResponsePayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpResponsePayload")
            .field("status", &self.status)
            .field("http_version", &self.http_version)
            .field("header_count", &self.headers.len())
            .field("trailer_count", &self.trailers.len())
            .field("content", &self.content)
            .field("publication_state", &self.publication_state)
            .finish()
    }
}

impl fmt::Debug for HttpHeadPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpHeadPayload")
            .field("direction", &self.direction)
            .field("method", &self.method)
            .field("url_len", &self.url.as_ref().map(String::len))
            .field("status", &self.status)
            .field("http_version", &self.http_version)
            .field("header_count", &self.headers.len())
            .field("representation", &self.representation)
            .finish()
    }
}

impl fmt::Debug for TrailerProjection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Selected { headers } => formatter
                .debug_struct("Selected")
                .field("header_count", &headers.len())
                .finish(),
            Self::Omitted { count } => formatter
                .debug_struct("Omitted")
                .field("count", count)
                .finish(),
        }
    }
}

impl fmt::Debug for EndStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EndStream")
            .field("trailer_count", &self.trailers.len())
            .field("error", &self.error)
            .finish()
    }
}

impl fmt::Debug for Payload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessContext(payload) => payload.fmt(formatter),
            Self::HttpRequest(payload) => payload.fmt(formatter),
            Self::HttpResponse(payload) => payload.fmt(formatter),
            Self::HttpHead(payload) => payload.fmt(formatter),
            Self::HttpBodyChunk(payload) => payload.fmt(formatter),
            Self::HttpTrailers(payload) => payload.fmt(formatter),
            Self::SourceComplete(payload) => payload.fmt(formatter),
            Self::ViewComplete(payload) => payload.fmt(formatter),
            Self::LogicalMessage(payload) => payload.fmt(formatter),
            Self::StreamSourceComplete(payload) => payload.fmt(formatter),
            Self::StreamViewComplete(payload) => payload.fmt(formatter),
            Self::DeliveryComplete(payload) => payload.fmt(formatter),
        }
    }
}

impl fmt::Debug for Invocation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Invocation")
            .field("binding_id", &self.binding_id)
            .field("operation", &self.operation)
            .field("event_id", &self.event_id)
            .field("operation_id", &self.operation_id)
            .field("chain_execution_id", &self.chain_execution_id)
            .field("parent_chain_execution_id", &self.parent_chain_execution_id)
            .field("exchange_id", &self.exchange_id)
            .field("step_id", &self.step_id)
            .field("event", &self.event)
            .field("stage", &self.stage)
            .field("origin", &self.origin)
            .field("source_attempt_id", &self.source_attempt_id)
            .field("observation_stream_id", &self.observation_stream_id)
            .field("sequence", &self.sequence)
            .field("policy_generation", &self.policy_generation)
            .field("rule_id", &self.rule_id)
            .field("identity", &self.identity)
            .field(
                "execution_context_present",
                &self.execution_context.0.is_some(),
            )
            .field("destination", &self.destination)
            .field("remaining_budget_ms", &self.remaining_budget_ms)
            .field("current_revision", &self.current_revision)
            .field("provenance", &self.provenance)
            .field("view", &self.view)
            .field(
                "related_active_operation_id",
                &self.related_active_operation_id,
            )
            .field("applicability", &self.applicability)
            .field("connection_context", &self.connection_context)
            .field("payload", &self.payload)
            .field("allowed", &self.allowed)
            .field("attachment_count", &self.attachments.len())
            .finish_non_exhaustive()
    }
}
