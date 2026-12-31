//! Channel-neutral AW Access Flow codec and mandatory admission boundary.
//!
//! Wire versions 1 and 2 carry one checked IPv4 TCP destination and one
//! workload presentation. Version 2 additionally carries an optional checked
//! execution context. Physical channel authentication and application
//! protocols are deliberately outside this crate.

mod forwarding;

pub use forwarding::{
    AccessFlowTcpCloseReason, AccessFlowTcpLimits, AccessFlowTcpLimitsError, AccessFlowTcpOutcome,
    forward_access_flow_tcp, forward_tcp_stream,
};

use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::future::Future;
use std::net::Ipv4Addr;
use std::num::NonZeroU16;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use access_execution_context::{ExecutionContext, MAX_EXECUTION_CONTEXT_LEN};
use access_identity::{IdentityPresentation, MAX_BEARER_LEN, MIN_BEARER_LEN, SensitiveBearer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zeroize::Zeroizing;

/// Exact common header length shared by AW Access Flow wire versions 1 and 2.
pub const ACCESS_FLOW_BASE_HEADER_LEN: usize = 16;
/// Exact version 2 header length before the presentation payload.
pub const ACCESS_FLOW_V2_HEADER_LEN: usize = ACCESS_FLOW_BASE_HEADER_LEN + 1;
/// Largest valid wire preface, including a bearer presentation and context.
pub const MAX_ACCESS_FLOW_PREFACE_LEN: usize =
    ACCESS_FLOW_V2_HEADER_LEN + MAX_BEARER_LEN + MAX_EXECUTION_CONTEXT_LEN;

const MAGIC: [u8; 4] = *b"AWAF";
const TCP_FLOW_KIND: u8 = 0x01;
const IPV4_ADDRESS_FAMILY: u8 = 0x01;
const PRESENTATION_ABSENT: u8 = 0x00;
const PRESENTATION_ANONYMOUS: u8 = 0x01;
const PRESENTATION_BEARER: u8 = 0x02;

/// A supported AW Access Flow wire version.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum AccessFlowWireVersion {
    /// Original destination and identity-presentation preface.
    One,
    /// Preface with an additional optional execution context.
    Two,
}

impl AccessFlowWireVersion {
    const fn from_wire(value: u8) -> Result<Self, AccessFlowDecodeError> {
        match value {
            1 => Ok(Self::One),
            2 => Ok(Self::Two),
            _ => Err(AccessFlowDecodeError::UnsupportedVersion),
        }
    }

    const fn wire(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }
}

/// A structurally checked IPv4 TCP destination.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct AccessFlowDestination {
    address: Ipv4Addr,
    port: NonZeroU16,
}

impl AccessFlowDestination {
    /// Checks an IPv4 address and nonzero TCP port.
    ///
    /// Loopback, private, link-local, and other structurally unicast addresses
    /// are valid. Only unspecified, multicast, and limited broadcast addresses
    /// are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFlowDestinationError`] for a zero port or rejected
    /// address.
    pub fn new(address: Ipv4Addr, port: u16) -> Result<Self, AccessFlowDestinationError> {
        let port = NonZeroU16::new(port).ok_or(AccessFlowDestinationError::ZeroPort)?;
        if address.is_unspecified() || address.is_multicast() || address.is_broadcast() {
            return Err(AccessFlowDestinationError::InvalidAddress);
        }
        Ok(Self { address, port })
    }

    /// Returns the checked IPv4 address.
    #[must_use]
    pub const fn address(self) -> Ipv4Addr {
        self.address
    }

    /// Returns the checked nonzero TCP port.
    #[must_use]
    pub const fn port(self) -> NonZeroU16 {
        self.port
    }
}

/// A structural destination validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessFlowDestinationError {
    /// The TCP destination port was zero.
    ZeroPort,
    /// The IPv4 destination was unspecified, multicast, or limited broadcast.
    InvalidAddress,
}

impl Display for AccessFlowDestinationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ZeroPort => "access flow destination port is zero",
            Self::InvalidAddress => "access flow destination address is invalid",
        })
    }
}

impl Error for AccessFlowDestinationError {}

/// One decoded or encoder-ready AW Access Flow preface.
///
/// The presentation remains move-only and does not gain formatting,
/// serialization, or ambient byte-extraction capabilities through this type.
pub struct AccessFlowPreface {
    wire_version: AccessFlowWireVersion,
    destination: AccessFlowDestination,
    presentation: IdentityPresentation,
    execution_context: Option<ExecutionContext>,
}

impl AccessFlowPreface {
    /// Creates a preface from already checked values.
    #[must_use]
    pub const fn new(
        destination: AccessFlowDestination,
        presentation: IdentityPresentation,
        execution_context: Option<ExecutionContext>,
    ) -> Self {
        Self {
            wire_version: AccessFlowWireVersion::Two,
            destination,
            presentation,
            execution_context,
        }
    }

    /// Decodes one exact complete preface from caller-owned bytes.
    ///
    /// This codec entry point does not consume an established channel.
    /// Stream decoding is private to [`AccessFlowAcceptor`] so application
    /// bytes cannot bypass mandatory admission.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFlowDecodeError`] when any fixed field, destination,
    /// presentation, bound, allowlist check, or exact-length check fails.
    pub fn decode_exact(
        bytes: &[u8],
        allowed_destination_ports: &AccessFlowPortPolicy,
    ) -> Result<Self, AccessFlowDecodeError> {
        let decoded = decode_header(bytes)?;
        validate_presentation_length(decoded.presentation_tag, decoded.presentation_len)?;

        let expected_len = decoded
            .header_len()
            .checked_add(decoded.presentation_len)
            .and_then(|length| length.checked_add(decoded.execution_context_len))
            .ok_or(AccessFlowDecodeError::InvalidPresentationLength)?;
        match bytes.len().cmp(&expected_len) {
            std::cmp::Ordering::Less => return Err(AccessFlowDecodeError::EarlyEof),
            std::cmp::Ordering::Greater => return Err(AccessFlowDecodeError::TrailingData),
            std::cmp::Ordering::Equal => {}
        }

        let destination = validate_destination(&decoded, allowed_destination_ports)?;

        let presentation_end = decoded.header_len() + decoded.presentation_len;
        let payload = &bytes[decoded.header_len()..presentation_end];
        let presentation = match decoded.presentation_tag {
            PRESENTATION_ABSENT => IdentityPresentation::Disabled,
            PRESENTATION_ANONYMOUS => IdentityPresentation::Anonymous,
            PRESENTATION_BEARER => IdentityPresentation::Bearer(
                SensitiveBearer::new(payload)
                    .map_err(|_| AccessFlowDecodeError::InvalidBearerPresentation)?,
            ),
            _ => return Err(AccessFlowDecodeError::UnsupportedPresentation),
        };

        let execution_context = match decoded.wire_version {
            AccessFlowWireVersion::One => None,
            AccessFlowWireVersion::Two if decoded.execution_context_len == 0 => None,
            AccessFlowWireVersion::Two => {
                let value = std::str::from_utf8(&bytes[presentation_end..])
                    .map_err(|_| AccessFlowDecodeError::InvalidExecutionContext)?;
                Some(
                    ExecutionContext::new(value)
                        .map_err(|_| AccessFlowDecodeError::InvalidExecutionContext)?,
                )
            }
        };

        Ok(Self {
            wire_version: decoded.wire_version,
            destination,
            presentation,
            execution_context,
        })
    }

    /// Returns the observed wire version.
    #[must_use]
    pub const fn wire_version(&self) -> AccessFlowWireVersion {
        self.wire_version
    }

    /// Returns the checked destination.
    #[must_use]
    pub const fn destination(&self) -> AccessFlowDestination {
        self.destination
    }

    /// Borrows the move-only presentation.
    #[must_use]
    pub const fn presentation(&self) -> &IdentityPresentation {
        &self.presentation
    }

    /// Borrows the optional checked execution context.
    #[must_use]
    pub const fn execution_context(&self) -> Option<&ExecutionContext> {
        self.execution_context.as_ref()
    }

    /// Returns the exact encoded byte length without exposing bearer bytes.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        (match self.wire_version {
            AccessFlowWireVersion::One => ACCESS_FLOW_BASE_HEADER_LEN,
            AccessFlowWireVersion::Two => ACCESS_FLOW_V2_HEADER_LEN,
        }) + match &self.presentation {
            IdentityPresentation::Bearer(bearer) => bearer.len(),
            IdentityPresentation::Disabled | IdentityPresentation::Anonymous => 0,
        } + self
            .execution_context
            .as_ref()
            .map_or(0, |context| context.as_str().len())
    }

    /// Gives trusted codec code closure-scoped access to exact encoded bytes.
    ///
    /// The temporary encoding is cleared after `operation` returns. A caller
    /// handling a bearer must not retain an unnecessary copy.
    pub fn expose_encoded<T>(&self, operation: impl FnOnce(&[u8]) -> T) -> T {
        let encoded = encode_scratch(
            self.wire_version,
            self.destination,
            &self.presentation,
            self.execution_context.as_ref(),
        );
        operation(encoded.as_slice())
    }

    /// Writes the exact preface to an asynchronous byte stream.
    ///
    /// Temporary bearer-bearing wire bytes are cleared after the write
    /// completes or fails.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFlowWriteError`] without retaining or formatting the
    /// underlying I/O error.
    pub async fn write_to<W>(&self, writer: &mut W) -> Result<(), AccessFlowWriteError>
    where
        W: AsyncWrite + Unpin + Send,
    {
        write_access_flow_preface_version(
            writer,
            self.wire_version,
            self.destination,
            &self.presentation,
            self.execution_context.as_ref(),
        )
        .await
    }
}

/// Writes one preface while borrowing a reusable move-only presentation.
///
/// This is the relay-facing encoder. It permits one activated presentation to
/// be used across concurrent flows without cloning bearer material. Temporary
/// wire bytes are held in clearing storage. The caller independently enforces
/// its client-side setup deadline and cancellation around this future.
///
/// # Errors
///
/// Returns [`AccessFlowWriteError`] without retaining or formatting the
/// underlying I/O error.
pub async fn write_access_flow_preface<W>(
    writer: &mut W,
    destination: AccessFlowDestination,
    presentation: &IdentityPresentation,
    execution_context: Option<&ExecutionContext>,
) -> Result<(), AccessFlowWriteError>
where
    W: AsyncWrite + Unpin + Send,
{
    write_access_flow_preface_version(
        writer,
        AccessFlowWireVersion::Two,
        destination,
        presentation,
        execution_context,
    )
    .await
}

async fn write_access_flow_preface_version<W>(
    writer: &mut W,
    wire_version: AccessFlowWireVersion,
    destination: AccessFlowDestination,
    presentation: &IdentityPresentation,
    execution_context: Option<&ExecutionContext>,
) -> Result<(), AccessFlowWriteError>
where
    W: AsyncWrite + Unpin + Send,
{
    let encoded = encode_scratch(wire_version, destination, presentation, execution_context);
    writer
        .write_all(encoded.as_slice())
        .await
        .map_err(|_| AccessFlowWriteError)
}

fn encode_scratch(
    wire_version: AccessFlowWireVersion,
    destination: AccessFlowDestination,
    presentation: &IdentityPresentation,
    execution_context: Option<&ExecutionContext>,
) -> Zeroizing<Vec<u8>> {
    let presentation_len = match presentation {
        IdentityPresentation::Bearer(bearer) => bearer.len(),
        IdentityPresentation::Disabled | IdentityPresentation::Anonymous => 0,
    };
    let header_len = match wire_version {
        AccessFlowWireVersion::One => ACCESS_FLOW_BASE_HEADER_LEN,
        AccessFlowWireVersion::Two => ACCESS_FLOW_V2_HEADER_LEN,
    };
    let context_len = match wire_version {
        AccessFlowWireVersion::One => 0,
        AccessFlowWireVersion::Two => execution_context.map_or(0, |context| context.as_str().len()),
    };
    let mut encoded = Zeroizing::new(Vec::with_capacity(
        header_len + presentation_len + context_len,
    ));
    encoded.extend_from_slice(&MAGIC);
    encoded.push(wire_version.wire());
    encoded.push(TCP_FLOW_KIND);
    encoded.push(IPV4_ADDRESS_FAMILY);

    match presentation {
        IdentityPresentation::Disabled => encoded.push(PRESENTATION_ABSENT),
        IdentityPresentation::Anonymous => encoded.push(PRESENTATION_ANONYMOUS),
        IdentityPresentation::Bearer(_) => encoded.push(PRESENTATION_BEARER),
    }
    encoded.extend_from_slice(&destination.port().get().to_be_bytes());
    encoded.extend_from_slice(&destination.address().octets());
    encoded.extend_from_slice(
        &u16::try_from(presentation_len)
            .expect("validated bearer length fits u16")
            .to_be_bytes(),
    );
    if wire_version == AccessFlowWireVersion::Two {
        encoded
            .push(u8::try_from(context_len).expect("validated execution context length fits u8"));
    }
    if let IdentityPresentation::Bearer(bearer) = presentation {
        bearer.expose(|bytes| encoded.extend_from_slice(bytes));
    }
    if wire_version == AccessFlowWireVersion::Two
        && let Some(execution_context) = execution_context
    {
        encoded.extend_from_slice(execution_context.as_str().as_bytes());
    }
    encoded
}

/// A sanitized preface write failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessFlowWriteError;

impl Display for AccessFlowWriteError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("failed to write access flow preface")
    }
}

impl Error for AccessFlowWriteError {}

/// A sanitized preface decode failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessFlowDecodeError {
    /// The stream ended before the exact preface was available.
    EarlyEof,
    /// Exact-byte decoding received bytes after the declared preface.
    TrailingData,
    /// The four-byte AWAF magic did not match.
    InvalidMagic,
    /// The wire version was not supported.
    UnsupportedVersion,
    /// The only supported inner flow kind, TCP, was not present.
    UnsupportedFlowKind,
    /// The only supported address family, IPv4, was not present.
    UnsupportedAddressFamily,
    /// The presentation tag was unknown.
    UnsupportedPresentation,
    /// The presentation tag and length were inconsistent or over limit.
    InvalidPresentationLength,
    /// The destination port was zero.
    ZeroPort,
    /// The destination port was not in the accepting listener's allowlist.
    DestinationPortNotAllowed,
    /// The destination address was unspecified, multicast, or broadcast.
    InvalidDestinationAddress,
    /// Bearer bytes did not satisfy the shared identity grammar.
    InvalidBearerPresentation,
    /// Execution-context bytes did not satisfy the shared context grammar.
    InvalidExecutionContext,
    /// An asynchronous stream operation failed.
    Io,
    /// The absolute server admission deadline elapsed during decode.
    DeadlineExceeded,
    /// Caller-owned cancellation became observable during decode.
    Cancelled,
}

impl Display for AccessFlowDecodeError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::EarlyEof => "access flow preface ended early",
            Self::TrailingData => "access flow preface has trailing data",
            Self::InvalidMagic => "invalid access flow magic",
            Self::UnsupportedVersion => "unsupported access flow wire version",
            Self::UnsupportedFlowKind => "unsupported access flow kind",
            Self::UnsupportedAddressFamily => "unsupported access flow address family",
            Self::UnsupportedPresentation => "unsupported access flow presentation",
            Self::InvalidPresentationLength => "invalid access flow presentation length",
            Self::ZeroPort => "access flow destination port is zero",
            Self::DestinationPortNotAllowed => "access flow destination port is not allowed",
            Self::InvalidDestinationAddress => "invalid access flow destination address",
            Self::InvalidBearerPresentation => "invalid access flow bearer presentation",
            Self::InvalidExecutionContext => "invalid access flow execution context",
            Self::Io => "access flow preface I/O failed",
            Self::DeadlineExceeded => "access flow admission deadline elapsed during decode",
            Self::Cancelled => "access flow decode was cancelled",
        })
    }
}

impl Error for AccessFlowDecodeError {}

/// Product-neutral origin classification established by a physical adapter.
///
/// Origin is diagnostic ingress metadata, not workload identity or an
/// authorization input. A physical adapter may retain separate checked peer
/// material for product admission, but callers must not reinterpret this
/// coarse classification as an address or identity source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessFlowIngressOrigin {
    /// A channel originating from the trusted local workstation boundary.
    LocalWorkstation,
    /// A channel originating through a remote Access Flow transport.
    RemoteAccessFlow,
}

/// An adapter-established channel awaiting mandatory Access Flow admission.
///
/// The stream, channel facts, and origin cannot be extracted before admission.
/// Physical adapters construct this value only after establishing their own
/// channel facts and product-neutral origin classification.
///
/// ```compile_fail
/// use access_flow::EstablishedAccessFlowChannel;
///
/// fn omit_origin<S, C>(io: S, channel_peer: C) {
///     let _ = EstablishedAccessFlowChannel::new(io, channel_peer);
/// }
/// ```
pub struct EstablishedAccessFlowChannel<S, C> {
    io: S,
    channel_peer: C,
    ingress_origin: AccessFlowIngressOrigin,
    required_wire_version: Option<AccessFlowWireVersion>,
}

impl<S, C> EstablishedAccessFlowChannel<S, C> {
    /// Wraps one adapter-established channel, peer facts, and mandatory origin.
    #[must_use]
    pub const fn new(io: S, channel_peer: C, ingress_origin: AccessFlowIngressOrigin) -> Self {
        Self {
            io,
            channel_peer,
            ingress_origin,
            required_wire_version: None,
        }
    }

    /// Wraps an adapter-established channel bound to one required wire version.
    ///
    /// Authenticated adapters use this constructor when their outer protocol
    /// negotiates an exact AW Access Flow wire version. Channel-neutral
    /// admission rejects a mismatched inner preface before application work.
    #[must_use]
    pub const fn new_wire_bound(
        io: S,
        channel_peer: C,
        ingress_origin: AccessFlowIngressOrigin,
        required_wire_version: AccessFlowWireVersion,
    ) -> Self {
        Self {
            io,
            channel_peer,
            ingress_origin,
            required_wire_version: Some(required_wire_version),
        }
    }
}

/// Input borrowed by the mandatory application admission operation.
pub struct AccessFlowAdmissionInput<'a, C> {
    /// Structurally checked and listener-allowed destination.
    pub destination: AccessFlowDestination,
    /// Validated presentation retained by the acceptor for this call.
    pub presentation: &'a IdentityPresentation,
    /// Optional checked execution context, independent of identity.
    pub execution_context: Option<&'a ExecutionContext>,
    /// Physical-adapter facts, which are not workload identity.
    pub channel_facts: &'a C,
    /// Original absolute server admission deadline.
    pub deadline: Instant,
    /// Caller-owned cancellation observation.
    pub cancellation: &'a dyn AccessCancellation,
}

/// Mandatory application admission for a decoded Access Flow.
pub trait AccessFlowAdmission<C>: Send + Sync {
    /// Application facts released only after successful admission.
    type Facts;
    /// Application-controlled admission failure.
    type Error;

    /// Checks destination authorization and presentation semantics and selects
    /// the one effective execution context released with the accepted flow.
    fn admit<'a>(
        &'a self,
        input: AccessFlowAdmissionInput<'a, C>,
    ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>>;
}

/// Successful application admission facts and the selected effective context.
pub struct AccessFlowAdmissionOutcome<F> {
    facts: F,
    execution_context: Option<ExecutionContext>,
}

impl<F> AccessFlowAdmissionOutcome<F> {
    /// Creates one admission outcome.
    #[must_use]
    pub const fn new(facts: F, execution_context: Option<ExecutionContext>) -> Self {
        Self {
            facts,
            execution_context,
        }
    }

    /// Returns application admission facts.
    #[must_use]
    pub const fn facts(&self) -> &F {
        &self.facts
    }

    /// Returns the selected effective execution context.
    #[must_use]
    pub const fn execution_context(&self) -> Option<&ExecutionContext> {
        self.execution_context.as_ref()
    }

    /// Releases the owned application facts and effective context.
    #[must_use]
    pub fn into_parts(self) -> (F, Option<ExecutionContext>) {
        (self.facts, self.execution_context)
    }
}

/// Checked set of wire presentations allowed before application admission.
///
/// This policy intentionally says nothing about the final server-owned
/// identity state. Product admission may derive identity from trusted channel
/// material even when the client carries no identity presentation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessFlowAllowedPresentations(u8);

impl AccessFlowAllowedPresentations {
    const DISABLED: u8 = 1;
    const ANONYMOUS: u8 = 1 << 1;
    const BEARER: u8 = 1 << 2;

    /// Builds one nonempty checked presentation set.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFlowAcceptorConfigError::EmptyAllowedPresentations`]
    /// when all three presentation kinds are disallowed.
    pub const fn new(
        disabled: bool,
        anonymous: bool,
        bearer: bool,
    ) -> Result<Self, AccessFlowAcceptorConfigError> {
        let mut bits = 0;
        if disabled {
            bits |= Self::DISABLED;
        }
        if anonymous {
            bits |= Self::ANONYMOUS;
        }
        if bearer {
            bits |= Self::BEARER;
        }
        if bits == 0 {
            Err(AccessFlowAcceptorConfigError::EmptyAllowedPresentations)
        } else {
            Ok(Self(bits))
        }
    }

    /// Reports whether disabled presentation is allowed.
    #[must_use]
    pub const fn allows_disabled(self) -> bool {
        self.0 & Self::DISABLED != 0
    }

    /// Reports whether anonymous presentation is allowed.
    #[must_use]
    pub const fn allows_anonymous(self) -> bool {
        self.0 & Self::ANONYMOUS != 0
    }

    /// Reports whether bearer presentation is allowed.
    #[must_use]
    pub const fn allows_bearer(self) -> bool {
        self.0 & Self::BEARER != 0
    }

    fn validate(
        self,
        presentation: &IdentityPresentation,
    ) -> Result<(), AccessFlowPresentationError> {
        let allowed = match presentation {
            IdentityPresentation::Disabled => self.allows_disabled(),
            IdentityPresentation::Anonymous => self.allows_anonymous(),
            IdentityPresentation::Bearer(_) => self.allows_bearer(),
        };
        if allowed {
            Ok(())
        } else {
            Err(AccessFlowPresentationError)
        }
    }
}

/// A listener presentation-mode rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessFlowPresentationError;

impl Display for AccessFlowPresentationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("access flow presentation is not allowed on this listener")
    }
}

impl Error for AccessFlowPresentationError {}

/// A checked destination-port policy, independent of application authorization.
///
/// `any()` permits every structurally valid nonzero port at the wire boundary.
/// Products must still authorize the admitted destination before dialing it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccessFlowPortPolicy(PortSelection);

#[derive(Clone, Debug, Eq, PartialEq)]
enum PortSelection {
    Any,
    Only(Box<[NonZeroU16]>),
}

impl AccessFlowPortPolicy {
    /// Allows every nonzero destination port.
    #[must_use]
    pub const fn any() -> Self {
        Self(PortSelection::Any)
    }

    /// Checks and normalizes a nonempty explicit set of destination ports.
    ///
    /// # Errors
    ///
    /// Returns an error when the supplied set is empty.
    pub fn only(
        ports: impl IntoIterator<Item = NonZeroU16>,
    ) -> Result<Self, AccessFlowPortPolicyError> {
        let mut ports = ports.into_iter().collect::<Vec<_>>();
        ports.sort_unstable();
        ports.dedup();
        if ports.is_empty() {
            return Err(AccessFlowPortPolicyError);
        }
        Ok(Self(PortSelection::Only(ports.into_boxed_slice())))
    }

    /// Tests a structurally checked destination port.
    #[must_use]
    pub fn allows(&self, port: NonZeroU16) -> bool {
        match &self.0 {
            PortSelection::Any => true,
            PortSelection::Only(ports) => ports.binary_search(&port).is_ok(),
        }
    }

    /// Returns the sorted explicit set, or `None` for all nonzero ports.
    #[must_use]
    pub fn ports(&self) -> Option<&[NonZeroU16]> {
        match &self.0 {
            PortSelection::Any => None,
            PortSelection::Only(ports) => Some(ports),
        }
    }
}

/// An empty explicit destination-port policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessFlowPortPolicyError;

impl Display for AccessFlowPortPolicyError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("access flow destination-port policy is empty")
    }
}

impl Error for AccessFlowPortPolicyError {}

/// A channel-neutral acceptor with presentation policy and port allowlist.
#[derive(Clone, Debug)]
pub struct AccessFlowAcceptor {
    allowed_presentations: AccessFlowAllowedPresentations,
    allowed_destination_ports: AccessFlowPortPolicy,
}

impl AccessFlowAcceptor {
    /// Builds an acceptor from checked presentation and destination-port policies.
    #[must_use]
    pub const fn new(
        allowed_presentations: AccessFlowAllowedPresentations,
        allowed_destination_ports: AccessFlowPortPolicy,
    ) -> Self {
        Self {
            allowed_presentations,
            allowed_destination_ports,
        }
    }

    /// Returns the listener's workload-presentation policy.
    #[must_use]
    pub const fn allowed_presentations(&self) -> AccessFlowAllowedPresentations {
        self.allowed_presentations
    }

    /// Returns the normalized listener destination-port allowlist.
    #[must_use]
    pub const fn allowed_destination_ports(&self) -> &AccessFlowPortPolicy {
        &self.allowed_destination_ports
    }

    /// Decodes and admits one adapter-established channel.
    ///
    /// The same absolute deadline covers both stages. Cancellation and the
    /// deadline are independently enforced around a faulty admission
    /// implementation. On every failure the presentation and stream are
    /// dropped without exposing application bytes.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFlowAcceptError`] for decode, deadline, cancellation, or
    /// application admission failure.
    pub async fn accept<S, C, A>(
        &self,
        channel: EstablishedAccessFlowChannel<S, C>,
        deadline: Instant,
        cancellation: &dyn AccessCancellation,
        admission: &A,
    ) -> Result<AcceptedAccessFlow<PrefixedIo<S>, A::Facts, C>, AccessFlowAcceptError<A::Error>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        A: AccessFlowAdmission<C>,
    {
        let EstablishedAccessFlowChannel {
            mut io,
            channel_peer,
            ingress_origin,
            required_wire_version,
        } = channel;
        let preface = read_preface(
            &mut io,
            &self.allowed_destination_ports,
            required_wire_version,
            deadline,
            cancellation,
        )
        .await
        .map_err(|error| match error {
            PrefaceReadError::Decode(error) => AccessFlowAcceptError::Decode(error),
            PrefaceReadError::WireVersionMismatch => AccessFlowAcceptError::WireVersionMismatch,
        })?;
        let destination = preface.destination;
        self.allowed_presentations
            .validate(&preface.presentation)
            .map_err(AccessFlowAcceptError::Presentation)?;

        let admitted = run_until(
            deadline,
            cancellation,
            admission.admit(AccessFlowAdmissionInput {
                destination,
                presentation: &preface.presentation,
                execution_context: preface.execution_context.as_ref(),
                channel_facts: &channel_peer,
                deadline,
                cancellation,
            }),
        )
        .await;
        let outcome = match admitted {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(error)) => return Err(AccessFlowAcceptError::Admission(error)),
            Err(WaitFailure::DeadlineExceeded) => {
                return Err(AccessFlowAcceptError::AdmissionDeadlineExceeded);
            }
            Err(WaitFailure::Cancelled) => {
                return Err(AccessFlowAcceptError::AdmissionCancelled);
            }
        };

        let (facts, execution_context) = outcome.into_parts();
        drop(preface.presentation);
        Ok(AcceptedAccessFlow {
            io: PrefixedIo::new(io, Box::default()),
            destination,
            execution_context,
            admission: facts,
            channel_peer,
            ingress_origin,
        })
    }
}

/// Invalid Access Flow acceptor configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessFlowAcceptorConfigError {
    /// No wire presentation kind was allowed.
    EmptyAllowedPresentations,
}

impl Display for AccessFlowAcceptorConfigError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::EmptyAllowedPresentations => "access flow allowed-presentation set is empty",
        })
    }
}

impl Error for AccessFlowAcceptorConfigError {}

/// A channel acceptance failure.
#[derive(Debug)]
pub enum AccessFlowAcceptError<E> {
    /// Preface decoding failed.
    Decode(AccessFlowDecodeError),
    /// The decoded presentation did not satisfy the listener mode.
    Presentation(AccessFlowPresentationError),
    /// The outer channel and inner AWAF wire versions disagreed.
    WireVersionMismatch,
    /// The application admission operation rejected the flow.
    Admission(E),
    /// The absolute deadline elapsed during application admission.
    AdmissionDeadlineExceeded,
    /// Caller-owned cancellation became observable during application admission.
    AdmissionCancelled,
}

impl<E> Display for AccessFlowAcceptError<E> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Decode(_) => "access flow preface was rejected",
            Self::Presentation(_) => "access flow presentation was rejected",
            Self::WireVersionMismatch => "access flow wire version did not match the channel",
            Self::Admission(_) => "access flow application admission failed",
            Self::AdmissionDeadlineExceeded => "access flow application admission deadline elapsed",
            Self::AdmissionCancelled => "access flow application admission was cancelled",
        })
    }
}

impl<E> Error for AccessFlowAcceptError<E> where E: Error + 'static {}

/// An admitted Access Flow whose stream is now available to application code.
pub struct AcceptedAccessFlow<S, A, C> {
    io: S,
    destination: AccessFlowDestination,
    execution_context: Option<ExecutionContext>,
    admission: A,
    channel_peer: C,
    ingress_origin: AccessFlowIngressOrigin,
}

impl<S, A, C> AcceptedAccessFlow<S, A, C> {
    /// Returns the checked destination.
    #[must_use]
    pub const fn destination(&self) -> AccessFlowDestination {
        self.destination
    }

    /// Borrows the admitted optional execution context.
    #[must_use]
    pub const fn execution_context(&self) -> Option<&ExecutionContext> {
        self.execution_context.as_ref()
    }

    /// Borrows application admission facts.
    #[must_use]
    pub const fn admission(&self) -> &A {
        &self.admission
    }

    /// Borrows physical-adapter channel facts.
    #[must_use]
    pub const fn channel_peer(&self) -> &C {
        &self.channel_peer
    }

    /// Returns the physical adapter's product-neutral origin classification.
    #[must_use]
    pub const fn ingress_origin(&self) -> AccessFlowIngressOrigin {
        self.ingress_origin
    }

    /// Releases the admitted stream and facts to application code.
    #[must_use]
    pub fn into_parts(self) -> AcceptedAccessFlowParts<S, A, C> {
        AcceptedAccessFlowParts {
            io: self.io,
            destination: self.destination,
            execution_context: self.execution_context,
            admission: self.admission,
            channel_peer: self.channel_peer,
            ingress_origin: self.ingress_origin,
        }
    }
}

/// Owned components of an admitted Access Flow.
pub struct AcceptedAccessFlowParts<S, A, C> {
    /// Stream replaying any retained application prefix before the channel.
    pub io: S,
    /// Checked destination.
    pub destination: AccessFlowDestination,
    /// Optional checked execution context admitted with the flow.
    pub execution_context: Option<ExecutionContext>,
    /// Application admission facts.
    pub admission: A,
    /// Physical-adapter channel facts.
    pub channel_peer: C,
    /// Product-neutral physical ingress origin.
    pub ingress_origin: AccessFlowIngressOrigin,
}

/// A stream that replays a bounded retained prefix exactly once.
///
/// The Access Flow decoder currently performs exact reads, so bytes coalesced
/// by the peer remain in the underlying stream. This type preserves the
/// accepted-flow boundary if a decoder implementation retains such bytes.
pub struct PrefixedIo<S> {
    io: S,
    prefix: Box<[u8]>,
    prefix_offset: usize,
}

impl<S> PrefixedIo<S> {
    fn new(io: S, prefix: Box<[u8]>) -> Self {
        Self {
            io,
            prefix,
            prefix_offset: 0,
        }
    }
}

impl<S> AsyncRead for PrefixedIo<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.prefix_offset < self.prefix.len() {
            if buffer.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let available = &self.prefix[self.prefix_offset..];
            let copied = available.len().min(buffer.remaining());
            buffer.put_slice(&available[..copied]);
            self.prefix_offset += copied;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.io).poll_read(context, buffer)
    }
}

impl<S> AsyncWrite for PrefixedIo<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.io).poll_write(context, buffer)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.io).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.io).poll_shutdown(context)
    }
}

struct DecodedHeader {
    wire_version: AccessFlowWireVersion,
    presentation_tag: u8,
    port: u16,
    address: Ipv4Addr,
    presentation_len: usize,
    execution_context_len: usize,
}

impl DecodedHeader {
    const fn header_len(&self) -> usize {
        match self.wire_version {
            AccessFlowWireVersion::One => ACCESS_FLOW_BASE_HEADER_LEN,
            AccessFlowWireVersion::Two => ACCESS_FLOW_V2_HEADER_LEN,
        }
    }
}

fn decode_header(bytes: &[u8]) -> Result<DecodedHeader, AccessFlowDecodeError> {
    let header = bytes
        .get(..ACCESS_FLOW_BASE_HEADER_LEN)
        .ok_or(AccessFlowDecodeError::EarlyEof)?;
    if header[..4] != MAGIC {
        return Err(AccessFlowDecodeError::InvalidMagic);
    }
    let wire_version = AccessFlowWireVersion::from_wire(header[4])?;
    if header[5] != TCP_FLOW_KIND {
        return Err(AccessFlowDecodeError::UnsupportedFlowKind);
    }
    if header[6] != IPV4_ADDRESS_FAMILY {
        return Err(AccessFlowDecodeError::UnsupportedAddressFamily);
    }
    if !matches!(
        header[7],
        PRESENTATION_ABSENT | PRESENTATION_ANONYMOUS | PRESENTATION_BEARER
    ) {
        return Err(AccessFlowDecodeError::UnsupportedPresentation);
    }

    let execution_context_len = match wire_version {
        AccessFlowWireVersion::One => 0,
        AccessFlowWireVersion::Two => usize::from(
            *bytes
                .get(ACCESS_FLOW_BASE_HEADER_LEN)
                .ok_or(AccessFlowDecodeError::EarlyEof)?,
        ),
    };
    if execution_context_len > MAX_EXECUTION_CONTEXT_LEN {
        return Err(AccessFlowDecodeError::InvalidExecutionContext);
    }

    Ok(DecodedHeader {
        wire_version,
        presentation_tag: header[7],
        port: u16::from_be_bytes([header[8], header[9]]),
        address: Ipv4Addr::new(header[10], header[11], header[12], header[13]),
        presentation_len: usize::from(u16::from_be_bytes([header[14], header[15]])),
        execution_context_len,
    })
}

fn validate_presentation_length(
    presentation_tag: u8,
    presentation_len: usize,
) -> Result<(), AccessFlowDecodeError> {
    let valid = match presentation_tag {
        PRESENTATION_ABSENT | PRESENTATION_ANONYMOUS => presentation_len == 0,
        PRESENTATION_BEARER => (MIN_BEARER_LEN..=MAX_BEARER_LEN).contains(&presentation_len),
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(AccessFlowDecodeError::InvalidPresentationLength)
    }
}

fn validate_destination(
    decoded: &DecodedHeader,
    allowed_destination_ports: &AccessFlowPortPolicy,
) -> Result<AccessFlowDestination, AccessFlowDecodeError> {
    let destination =
        AccessFlowDestination::new(decoded.address, decoded.port).map_err(|error| match error {
            AccessFlowDestinationError::ZeroPort => AccessFlowDecodeError::ZeroPort,
            AccessFlowDestinationError::InvalidAddress => {
                AccessFlowDecodeError::InvalidDestinationAddress
            }
        })?;
    if !allowed_destination_ports.allows(destination.port()) {
        return Err(AccessFlowDecodeError::DestinationPortNotAllowed);
    }
    Ok(destination)
}

async fn read_preface<S>(
    io: &mut S,
    allowed_destination_ports: &AccessFlowPortPolicy,
    required_wire_version: Option<AccessFlowWireVersion>,
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
) -> Result<AccessFlowPreface, PrefaceReadError>
where
    S: AsyncRead + Unpin + Send,
{
    let mut header = [0_u8; ACCESS_FLOW_BASE_HEADER_LEN];
    run_until(deadline, cancellation, io.read_exact(&mut header))
        .await
        .map_err(AccessFlowDecodeError::from)?
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                AccessFlowDecodeError::EarlyEof
            } else {
                AccessFlowDecodeError::Io
            }
        })?;

    if header[..4] != MAGIC {
        return Err(AccessFlowDecodeError::InvalidMagic.into());
    }
    let wire_version = AccessFlowWireVersion::from_wire(header[4])?;
    if required_wire_version.is_some_and(|required| required != wire_version) {
        return Err(PrefaceReadError::WireVersionMismatch);
    }
    let mut exact = Zeroizing::new(Vec::with_capacity(MAX_ACCESS_FLOW_PREFACE_LEN));
    exact.extend_from_slice(&header);
    if wire_version == AccessFlowWireVersion::Two {
        exact.push(0);
        run_until(
            deadline,
            cancellation,
            io.read_exact(&mut exact[ACCESS_FLOW_BASE_HEADER_LEN..ACCESS_FLOW_V2_HEADER_LEN]),
        )
        .await
        .map_err(AccessFlowDecodeError::from)?
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                AccessFlowDecodeError::EarlyEof
            } else {
                AccessFlowDecodeError::Io
            }
        })?;
    }
    let decoded = decode_header(exact.as_slice())?;
    validate_presentation_length(decoded.presentation_tag, decoded.presentation_len)?;
    validate_destination(&decoded, allowed_destination_ports)?;

    let payload_len = decoded
        .presentation_len
        .checked_add(decoded.execution_context_len)
        .ok_or(AccessFlowDecodeError::InvalidPresentationLength)?;
    if payload_len != 0 {
        let payload_start = exact.len();
        exact.resize(payload_start + payload_len, 0);
        run_until(
            deadline,
            cancellation,
            io.read_exact(&mut exact[payload_start..]),
        )
        .await
        .map_err(AccessFlowDecodeError::from)?
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                AccessFlowDecodeError::EarlyEof
            } else {
                AccessFlowDecodeError::Io
            }
        })?;
    }

    AccessFlowPreface::decode_exact(exact.as_slice(), allowed_destination_ports)
        .map_err(PrefaceReadError::Decode)
}

enum PrefaceReadError {
    Decode(AccessFlowDecodeError),
    WireVersionMismatch,
}

impl From<AccessFlowDecodeError> for PrefaceReadError {
    fn from(error: AccessFlowDecodeError) -> Self {
        Self::Decode(error)
    }
}

#[derive(Clone, Copy)]
enum WaitFailure {
    DeadlineExceeded,
    Cancelled,
}

impl From<WaitFailure> for AccessFlowDecodeError {
    fn from(failure: WaitFailure) -> Self {
        match failure {
            WaitFailure::DeadlineExceeded => Self::DeadlineExceeded,
            WaitFailure::Cancelled => Self::Cancelled,
        }
    }
}

async fn run_until<T>(
    deadline: Instant,
    cancellation: &dyn AccessCancellation,
    operation: impl Future<Output = T>,
) -> Result<T, WaitFailure> {
    if cancellation.is_cancelled() {
        return Err(WaitFailure::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(WaitFailure::DeadlineExceeded);
    }

    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(WaitFailure::Cancelled),
        () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
            Err(WaitFailure::DeadlineExceeded)
        }
        output = operation => Ok(output),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Waker};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;

    const DESTINATION_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
    const DESTINATION_PORT: u16 = 443;
    const GOLDEN_ABSENT: [u8; ACCESS_FLOW_BASE_HEADER_LEN] = [
        0x41, 0x57, 0x41, 0x46, 0x01, 0x01, 0x01, 0x00, 0x01, 0xbb, 0xc0, 0x00, 0x02, 0x0a, 0x00,
        0x00,
    ];
    const GOLDEN_ANONYMOUS: [u8; ACCESS_FLOW_BASE_HEADER_LEN] = [
        0x41, 0x57, 0x41, 0x46, 0x01, 0x01, 0x01, 0x01, 0x01, 0xbb, 0xc0, 0x00, 0x02, 0x0a, 0x00,
        0x00,
    ];
    const BEARER_BYTES: &[u8; MIN_BEARER_LEN] = b"abcdefghijklmnopqrstuvwxyzABCDEF";

    fn allowed_ports() -> AccessFlowPortPolicy {
        AccessFlowPortPolicy::only([
            NonZeroU16::new(DESTINATION_PORT).expect("test port is nonzero")
        ])
        .unwrap()
    }

    fn destination() -> AccessFlowDestination {
        AccessFlowDestination::new(DESTINATION_ADDRESS, DESTINATION_PORT)
            .expect("test destination is structurally valid")
    }

    fn encoded(preface: &AccessFlowPreface) -> Vec<u8> {
        preface.expose_encoded(<[u8]>::to_vec)
    }

    fn golden_bearer() -> Vec<u8> {
        let mut bytes = vec![
            0x41, 0x57, 0x41, 0x46, 0x01, 0x01, 0x01, 0x02, 0x01, 0xbb, 0xc0, 0x00, 0x02, 0x0a,
            0x00, 0x20,
        ];
        bytes.extend_from_slice(BEARER_BYTES);
        bytes
    }

    fn golden_v2_internal() -> Vec<u8> {
        let mut bytes = GOLDEN_ABSENT.to_vec();
        bytes[4] = 2;
        bytes.push(8);
        bytes.extend_from_slice(b"internal");
        bytes
    }

    #[test]
    fn golden_absent_anonymous_and_bearer_vectors_are_exact() {
        let absent = AccessFlowPreface::new(destination(), IdentityPresentation::Disabled, None);
        let anonymous =
            AccessFlowPreface::new(destination(), IdentityPresentation::Anonymous, None);
        let bearer = AccessFlowPreface::new(
            destination(),
            IdentityPresentation::Bearer(
                SensitiveBearer::new(BEARER_BYTES).expect("golden bearer is valid"),
            ),
            None,
        );

        assert_eq!(encoded(&absent)[4], 2);
        assert_eq!(encoded(&anonymous)[4], 2);
        assert_eq!(encoded(&bearer)[4], 2);
        let mut golden_v2_absent = [GOLDEN_ABSENT.as_slice(), &[0]].concat();
        golden_v2_absent[4] = 2;
        assert_eq!(encoded(&absent), golden_v2_absent);

        let decoded_absent =
            AccessFlowPreface::decode_exact(&GOLDEN_ABSENT, &allowed_ports()).unwrap();
        assert_eq!(decoded_absent.wire_version(), AccessFlowWireVersion::One);
        assert_eq!(decoded_absent.encoded_len(), GOLDEN_ABSENT.len());
        assert_eq!(encoded(&decoded_absent), GOLDEN_ABSENT);
        assert!(decoded_absent.execution_context().is_none());
        assert!(matches!(
            decoded_absent.presentation(),
            IdentityPresentation::Disabled
        ));
        let decoded_anonymous =
            AccessFlowPreface::decode_exact(&GOLDEN_ANONYMOUS, &allowed_ports()).unwrap();
        assert_eq!(decoded_anonymous.wire_version(), AccessFlowWireVersion::One);
        assert_eq!(encoded(&decoded_anonymous), GOLDEN_ANONYMOUS);
        assert!(matches!(
            decoded_anonymous.presentation(),
            IdentityPresentation::Anonymous
        ));
        let decoded_bearer =
            AccessFlowPreface::decode_exact(&golden_bearer(), &allowed_ports()).unwrap();
        let IdentityPresentation::Bearer(decoded_bearer) = decoded_bearer.presentation() else {
            panic!("golden bearer decoded as another presentation");
        };
        assert!(decoded_bearer.expose(|bytes| bytes == BEARER_BYTES));
    }

    #[tokio::test]
    async fn decoded_version_one_write_to_preserves_the_observed_wire_version() {
        let decoded = AccessFlowPreface::decode_exact(&golden_bearer(), &allowed_ports()).unwrap();
        let mut written = Vec::new();
        decoded.write_to(&mut written).await.unwrap();
        assert_eq!(written, golden_bearer());

        let mut canonical = Vec::new();
        write_access_flow_preface(
            &mut canonical,
            destination(),
            &IdentityPresentation::Disabled,
            None,
        )
        .await
        .unwrap();
        assert_eq!(canonical[4], 2, "new writers must remain version two");
    }

    #[test]
    fn version_two_context_is_exact_checked_and_canonical() {
        let context = ExecutionContext::new("internal").unwrap();
        let preface = AccessFlowPreface::new(
            destination(),
            IdentityPresentation::Disabled,
            Some(context.clone()),
        );
        assert_eq!(encoded(&preface), golden_v2_internal());

        let decoded =
            AccessFlowPreface::decode_exact(&golden_v2_internal(), &allowed_ports()).unwrap();
        assert_eq!(decoded.wire_version(), AccessFlowWireVersion::Two);
        assert_eq!(decoded.execution_context(), Some(&context));

        let mut malformed = golden_v2_internal();
        malformed[ACCESS_FLOW_V2_HEADER_LEN] = b'I';
        assert_eq!(
            AccessFlowPreface::decode_exact(&malformed, &allowed_ports()).err(),
            Some(AccessFlowDecodeError::InvalidExecutionContext)
        );

        let mut too_long = [GOLDEN_ABSENT.as_slice(), &[65]].concat();
        too_long[4] = 2;
        too_long.extend(std::iter::repeat_n(b'a', 65));
        assert_eq!(
            AccessFlowPreface::decode_exact(&too_long, &allowed_ports()).err(),
            Some(AccessFlowDecodeError::InvalidExecutionContext)
        );
    }

    #[test]
    fn fixed_wire_fields_are_strict() {
        for magic_offset in 0..4 {
            let mut bytes = GOLDEN_ABSENT;
            bytes[magic_offset] ^= 0xff;
            assert_eq!(
                AccessFlowPreface::decode_exact(&bytes, &allowed_ports()).err(),
                Some(AccessFlowDecodeError::InvalidMagic)
            );
        }

        for (offset, expected) in [
            (4, AccessFlowDecodeError::UnsupportedVersion),
            (5, AccessFlowDecodeError::UnsupportedFlowKind),
            (6, AccessFlowDecodeError::UnsupportedAddressFamily),
            (7, AccessFlowDecodeError::UnsupportedPresentation),
        ] {
            let mut bytes = GOLDEN_ABSENT;
            bytes[offset] = 0xff;
            assert_eq!(
                AccessFlowPreface::decode_exact(&bytes, &allowed_ports()).err(),
                Some(expected)
            );
        }
    }

    #[test]
    fn presentation_tags_lengths_and_bearer_grammar_are_strict() {
        for tag in [PRESENTATION_ABSENT, PRESENTATION_ANONYMOUS] {
            let mut bytes = GOLDEN_ABSENT.to_vec();
            bytes[7] = tag;
            bytes[15] = 1;
            bytes.push(b'a');
            assert_eq!(
                AccessFlowPreface::decode_exact(&bytes, &allowed_ports()).err(),
                Some(AccessFlowDecodeError::InvalidPresentationLength)
            );
        }

        for invalid_length in [0, MIN_BEARER_LEN - 1, MAX_BEARER_LEN + 1, u16::MAX as usize] {
            let mut bytes = GOLDEN_ABSENT;
            bytes[7] = PRESENTATION_BEARER;
            bytes[14..16].copy_from_slice(
                &u16::try_from(invalid_length)
                    .expect("test length fits wire field")
                    .to_be_bytes(),
            );
            assert_eq!(
                AccessFlowPreface::decode_exact(&bytes, &allowed_ports()).err(),
                Some(AccessFlowDecodeError::InvalidPresentationLength)
            );
        }

        let mut invalid_bearer = golden_bearer();
        invalid_bearer[ACCESS_FLOW_BASE_HEADER_LEN + 7] = b' ';
        assert_eq!(
            AccessFlowPreface::decode_exact(&invalid_bearer, &allowed_ports()).err(),
            Some(AccessFlowDecodeError::InvalidBearerPresentation)
        );

        let maximum = AccessFlowPreface::new(
            destination(),
            IdentityPresentation::Bearer(
                SensitiveBearer::new(&vec![b'~'; MAX_BEARER_LEN]).expect("maximum bearer is valid"),
            ),
            None,
        );
        let maximum_encoded = encoded(&maximum);
        assert_eq!(
            maximum_encoded.len(),
            ACCESS_FLOW_V2_HEADER_LEN + MAX_BEARER_LEN
        );
        assert!(
            AccessFlowPreface::decode_exact(&maximum_encoded, &allowed_ports()).is_ok(),
            "maximum bearer must round-trip"
        );
    }

    #[test]
    fn destination_address_port_and_allowlist_checks_are_exact() {
        let mut zero_port = GOLDEN_ABSENT;
        zero_port[8..10].copy_from_slice(&0_u16.to_be_bytes());
        assert_eq!(
            AccessFlowPreface::decode_exact(&zero_port, &allowed_ports()).err(),
            Some(AccessFlowDecodeError::ZeroPort)
        );

        assert_eq!(
            AccessFlowPreface::decode_exact(
                &GOLDEN_ABSENT,
                &AccessFlowPortPolicy::only([NonZeroU16::new(80).expect("test port is nonzero")])
                    .unwrap()
            )
            .err(),
            Some(AccessFlowDecodeError::DestinationPortNotAllowed)
        );

        for invalid in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(224, 0, 0, 0),
            Ipv4Addr::new(239, 255, 255, 255),
            Ipv4Addr::BROADCAST,
        ] {
            let mut bytes = GOLDEN_ABSENT;
            bytes[10..14].copy_from_slice(&invalid.octets());
            assert_eq!(
                AccessFlowPreface::decode_exact(&bytes, &allowed_ports()).err(),
                Some(AccessFlowDecodeError::InvalidDestinationAddress)
            );
        }

        for valid in [
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(169, 254, 1, 2),
            Ipv4Addr::new(0, 0, 0, 1),
            Ipv4Addr::new(223, 255, 255, 255),
            Ipv4Addr::new(240, 0, 0, 0),
            Ipv4Addr::new(255, 255, 255, 254),
        ] {
            assert!(AccessFlowDestination::new(valid, DESTINATION_PORT).is_ok());
        }
    }

    #[test]
    fn exact_decoder_rejects_every_truncation_and_trailing_data() {
        let golden = golden_bearer();
        for truncated_len in 0..golden.len() {
            assert_eq!(
                AccessFlowPreface::decode_exact(&golden[..truncated_len], &allowed_ports()).err(),
                Some(AccessFlowDecodeError::EarlyEof),
                "accepted truncation at {truncated_len}"
            );
        }

        let mut trailing = GOLDEN_ABSENT.to_vec();
        trailing.push(0);
        assert_eq!(
            AccessFlowPreface::decode_exact(&trailing, &allowed_ports()).err(),
            Some(AccessFlowDecodeError::TrailingData)
        );
    }

    #[test]
    fn any_port_policy_accepts_non_http_ports_without_changing_wire_validation() {
        let policy = AccessFlowPortPolicy::any();
        assert!(policy.ports().is_none());
        for port in [1_u16, 22, 5432, u16::MAX] {
            for mut wire in [GOLDEN_ABSENT.to_vec(), golden_v2_internal()] {
                wire[8..10].copy_from_slice(&port.to_be_bytes());
                let decoded = AccessFlowPreface::decode_exact(&wire, &policy).unwrap();
                assert_eq!(decoded.destination().port().get(), port);
                assert_eq!(encoded(&decoded), wire);
            }
        }
        let mut wire = GOLDEN_ABSENT;
        wire[8..10].copy_from_slice(&0_u16.to_be_bytes());
        assert_eq!(
            AccessFlowPreface::decode_exact(&wire, &policy).err(),
            Some(AccessFlowDecodeError::ZeroPort)
        );
        let mut wire = GOLDEN_ABSENT;
        wire[5] = 2;
        assert_eq!(
            AccessFlowPreface::decode_exact(&wire, &policy).err(),
            Some(AccessFlowDecodeError::UnsupportedFlowKind)
        );
    }

    #[test]
    fn acceptor_configuration_is_nonempty_sorted_and_duplicate_free() {
        assert_eq!(
            AccessFlowAllowedPresentations::new(false, false, false),
            Err(AccessFlowAcceptorConfigError::EmptyAllowedPresentations)
        );
        assert!(AccessFlowPortPolicy::only([]).is_err());
        let acceptor = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(false, false, true).unwrap(),
            AccessFlowPortPolicy::only([
                NonZeroU16::new(443).unwrap(),
                NonZeroU16::new(80).unwrap(),
                NonZeroU16::new(443).unwrap(),
            ])
            .unwrap(),
        );
        assert_eq!(
            acceptor.allowed_presentations(),
            AccessFlowAllowedPresentations::new(false, false, true).unwrap()
        );
        assert_eq!(
            acceptor.allowed_destination_ports().ports().unwrap(),
            [NonZeroU16::new(80).unwrap(), NonZeroU16::new(443).unwrap()]
        );
    }

    #[test]
    fn every_nonempty_allowed_presentation_set_is_exact() {
        for bits in 1_u8..8 {
            let allowed =
                AccessFlowAllowedPresentations::new(bits & 1 != 0, bits & 2 != 0, bits & 4 != 0)
                    .unwrap();
            let presentations = [
                (1, IdentityPresentation::Disabled),
                (2, IdentityPresentation::Anonymous),
                (
                    4,
                    IdentityPresentation::Bearer(SensitiveBearer::new(BEARER_BYTES).unwrap()),
                ),
            ];
            for (presentation_bit, presentation) in presentations {
                assert_eq!(
                    allowed.validate(&presentation).is_ok(),
                    bits & presentation_bit != 0
                );
            }
        }
    }

    struct NeverCancelled;

    impl AccessCancellation for NeverCancelled {
        fn is_cancelled(&self) -> bool {
            false
        }

        fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
            Box::pin(std::future::pending())
        }
    }

    #[derive(Default)]
    struct TriggerCancellation {
        cancelled: AtomicBool,
        notification: Notify,
    }

    impl TriggerCancellation {
        fn cancel(&self) {
            self.cancelled.store(true, Ordering::Release);
            self.notification.notify_waiters();
        }
    }

    impl AccessCancellation for TriggerCancellation {
        fn is_cancelled(&self) -> bool {
            self.cancelled.load(Ordering::Acquire)
        }

        fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
            Box::pin(async move {
                loop {
                    let notified = self.notification.notified();
                    if self.is_cancelled() {
                        return;
                    }
                    notified.await;
                }
            })
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    struct PeerFacts {
        capability: u32,
    }

    struct EchoAdmission {
        expected_deadline: Instant,
    }

    impl AccessFlowAdmission<PeerFacts> for EchoAdmission {
        type Facts = usize;
        type Error = Infallible;

        fn admit<'a>(
            &'a self,
            input: AccessFlowAdmissionInput<'a, PeerFacts>,
        ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>>
        {
            Box::pin(async move {
                assert_eq!(input.destination, destination());
                assert_eq!(input.channel_facts.capability, 7);
                assert_eq!(input.deadline, self.expected_deadline);
                assert!(!input.cancellation.is_cancelled());
                let IdentityPresentation::Bearer(bearer) = input.presentation else {
                    panic!("expected bearer presentation");
                };
                Ok(AccessFlowAdmissionOutcome::new(
                    bearer.expose(<[u8]>::len),
                    input.execution_context.cloned(),
                ))
            })
        }
    }

    #[derive(Clone, Copy)]
    enum TestPresentation {
        Disabled,
        Anonymous,
        Bearer,
    }

    impl TestPresentation {
        fn value(self) -> IdentityPresentation {
            match self {
                Self::Disabled => IdentityPresentation::Disabled,
                Self::Anonymous => IdentityPresentation::Anonymous,
                Self::Bearer => {
                    IdentityPresentation::Bearer(SensitiveBearer::new(BEARER_BYTES).unwrap())
                }
            }
        }
    }

    struct CountAdmission(Arc<AtomicUsize>);

    impl AccessFlowAdmission<()> for CountAdmission {
        type Facts = ();
        type Error = Infallible;

        fn admit<'a>(
            &'a self,
            input: AccessFlowAdmissionInput<'a, ()>,
        ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>>
        {
            self.0.fetch_add(1, Ordering::AcqRel);
            Box::pin(async move {
                Ok(AccessFlowAdmissionOutcome::new(
                    (),
                    input.execution_context.cloned(),
                ))
            })
        }
    }

    struct OverrideContextAdmission;

    impl AccessFlowAdmission<()> for OverrideContextAdmission {
        type Facts = ();
        type Error = Infallible;

        fn admit<'a>(
            &'a self,
            input: AccessFlowAdmissionInput<'a, ()>,
        ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>>
        {
            assert_eq!(
                input.execution_context.map(ExecutionContext::as_str),
                Some("client")
            );
            Box::pin(async {
                Ok(AccessFlowAdmissionOutcome::new(
                    (),
                    Some(ExecutionContext::new("binding").unwrap()),
                ))
            })
        }
    }

    #[tokio::test]
    async fn accepted_flow_uses_admission_selected_effective_context() {
        let (mut client, server) = tokio::io::duplex(1024);
        AccessFlowPreface::new(
            destination(),
            IdentityPresentation::Disabled,
            Some(ExecutionContext::new("client").unwrap()),
        )
        .write_to(&mut client)
        .await
        .unwrap();
        let accepted = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
            allowed_ports(),
        )
        .accept(
            EstablishedAccessFlowChannel::new(
                server,
                (),
                AccessFlowIngressOrigin::RemoteAccessFlow,
            ),
            Instant::now() + Duration::from_secs(1),
            &NeverCancelled,
            &OverrideContextAdmission,
        )
        .await
        .unwrap();
        assert_eq!(
            accepted.execution_context().map(ExecutionContext::as_str),
            Some("binding")
        );
    }

    #[tokio::test]
    async fn presentation_mode_matrix_is_enforced_before_admission() {
        let cases = [
            (
                AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
                TestPresentation::Disabled,
                None,
            ),
            (
                AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
                TestPresentation::Anonymous,
                Some(AccessFlowPresentationError),
            ),
            (
                AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
                TestPresentation::Bearer,
                Some(AccessFlowPresentationError),
            ),
            (
                AccessFlowAllowedPresentations::new(false, true, true).unwrap(),
                TestPresentation::Disabled,
                Some(AccessFlowPresentationError),
            ),
            (
                AccessFlowAllowedPresentations::new(false, true, true).unwrap(),
                TestPresentation::Anonymous,
                None,
            ),
            (
                AccessFlowAllowedPresentations::new(false, true, true).unwrap(),
                TestPresentation::Bearer,
                None,
            ),
            (
                AccessFlowAllowedPresentations::new(false, false, true).unwrap(),
                TestPresentation::Disabled,
                Some(AccessFlowPresentationError),
            ),
            (
                AccessFlowAllowedPresentations::new(false, false, true).unwrap(),
                TestPresentation::Anonymous,
                Some(AccessFlowPresentationError),
            ),
            (
                AccessFlowAllowedPresentations::new(false, false, true).unwrap(),
                TestPresentation::Bearer,
                None,
            ),
        ];

        for (mode, presentation, expected_error) in cases {
            let calls = Arc::new(AtomicUsize::new(0));
            let admission = CountAdmission(Arc::clone(&calls));
            let (mut client, server) = tokio::io::duplex(MAX_ACCESS_FLOW_PREFACE_LEN + 32);
            let preface = AccessFlowPreface::new(destination(), presentation.value(), None);
            preface.write_to(&mut client).await.unwrap();
            client
                .write_all(b"unreleased application bytes")
                .await
                .unwrap();

            let result = AccessFlowAcceptor::new(mode, allowed_ports())
                .accept(
                    EstablishedAccessFlowChannel::new(
                        server,
                        (),
                        AccessFlowIngressOrigin::RemoteAccessFlow,
                    ),
                    Instant::now() + Duration::from_secs(1),
                    &NeverCancelled,
                    &admission,
                )
                .await;

            if let Some(expected_error) = expected_error {
                assert!(matches!(
                    result,
                    Err(AccessFlowAcceptError::Presentation(error)) if error == expected_error
                ));
                assert_eq!(calls.load(Ordering::Acquire), 0);
                let mut byte = [0_u8; 1];
                assert_eq!(client.read(&mut byte).await.unwrap(), 0);
            } else {
                assert!(result.is_ok());
                assert_eq!(calls.load(Ordering::Acquire), 1);
            }
        }
    }

    #[tokio::test]
    async fn coalesced_application_bytes_survive_admission_for_non_http_consumer() {
        let (mut client, server) = tokio::io::duplex(1024);
        let preface = AccessFlowPreface::new(
            destination(),
            IdentityPresentation::Bearer(SensitiveBearer::new(BEARER_BYTES).unwrap()),
            None,
        );
        let mut publication = encoded(&preface);
        publication.extend_from_slice(b"echo payload");
        let writer = tokio::spawn(async move {
            client.write_all(&publication).await.unwrap();
            client.shutdown().await.unwrap();
        });

        let deadline = Instant::now() + Duration::from_secs(1);
        let accepted = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(false, false, true).unwrap(),
            allowed_ports(),
        )
        .accept(
            EstablishedAccessFlowChannel::new(
                server,
                PeerFacts { capability: 7 },
                AccessFlowIngressOrigin::RemoteAccessFlow,
            ),
            deadline,
            &NeverCancelled,
            &EchoAdmission {
                expected_deadline: deadline,
            },
        )
        .await
        .unwrap();
        assert_eq!(accepted.destination(), destination());
        assert_eq!(*accepted.admission(), BEARER_BYTES.len());
        assert_eq!(accepted.channel_peer().capability, 7);
        assert_eq!(
            accepted.ingress_origin(),
            AccessFlowIngressOrigin::RemoteAccessFlow
        );

        let mut parts = accepted.into_parts();
        assert_eq!(
            parts.ingress_origin,
            AccessFlowIngressOrigin::RemoteAccessFlow
        );
        let mut application = Vec::new();
        parts.io.read_to_end(&mut application).await.unwrap();
        assert_eq!(application, b"echo payload");
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn stream_decoder_handles_every_early_eof_and_single_byte_splits() {
        for truncated_len in 0..GOLDEN_ABSENT.len() {
            let (mut client, server) = tokio::io::duplex(64);
            client
                .write_all(&GOLDEN_ABSENT[..truncated_len])
                .await
                .unwrap();
            client.shutdown().await.unwrap();
            let result = AccessFlowAcceptor::new(
                AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
                allowed_ports(),
            )
            .accept(
                EstablishedAccessFlowChannel::new(
                    server,
                    (),
                    AccessFlowIngressOrigin::RemoteAccessFlow,
                ),
                Instant::now() + Duration::from_secs(1),
                &NeverCancelled,
                &CountAdmission(Arc::new(AtomicUsize::new(0))),
            )
            .await;
            assert!(matches!(
                result,
                Err(AccessFlowAcceptError::Decode(
                    AccessFlowDecodeError::EarlyEof
                ))
            ));
            let mut byte = [0_u8; 1];
            assert_eq!(client.read(&mut byte).await.unwrap(), 0);
        }

        let bearer = golden_bearer();
        for truncated_len in ACCESS_FLOW_BASE_HEADER_LEN..bearer.len() {
            let (mut client, server) = tokio::io::duplex(128);
            client.write_all(&bearer[..truncated_len]).await.unwrap();
            client.shutdown().await.unwrap();
            let result = AccessFlowAcceptor::new(
                AccessFlowAllowedPresentations::new(false, false, true).unwrap(),
                allowed_ports(),
            )
            .accept(
                EstablishedAccessFlowChannel::new(
                    server,
                    (),
                    AccessFlowIngressOrigin::RemoteAccessFlow,
                ),
                Instant::now() + Duration::from_secs(1),
                &NeverCancelled,
                &CountAdmission(Arc::new(AtomicUsize::new(0))),
            )
            .await;
            assert!(matches!(
                result,
                Err(AccessFlowAcceptError::Decode(
                    AccessFlowDecodeError::EarlyEof
                ))
            ));
            let mut byte = [0_u8; 1];
            assert_eq!(client.read(&mut byte).await.unwrap(), 0);
        }

        let (mut client, server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            for byte in GOLDEN_ABSENT {
                client.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
            client.write_all(b"application").await.unwrap();
            client.shutdown().await.unwrap();
        });
        let accepted = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
            allowed_ports(),
        )
        .accept(
            EstablishedAccessFlowChannel::new(
                server,
                (),
                AccessFlowIngressOrigin::RemoteAccessFlow,
            ),
            Instant::now() + Duration::from_secs(1),
            &NeverCancelled,
            &CountAdmission(Arc::new(AtomicUsize::new(0))),
        )
        .await
        .unwrap();
        let mut parts = accepted.into_parts();
        let mut application = Vec::new();
        parts.io.read_to_end(&mut application).await.unwrap();
        assert_eq!(application, b"application");
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn stream_decoder_rejects_invalid_header_without_waiting_for_payload() {
        let cases = [
            (
                {
                    let mut header = GOLDEN_ABSENT;
                    header[7] = PRESENTATION_BEARER;
                    header[14..16].copy_from_slice(
                        &u16::try_from(MAX_BEARER_LEN + 1)
                            .expect("maximum plus one fits the wire field")
                            .to_be_bytes(),
                    );
                    header
                },
                allowed_ports(),
                AccessFlowDecodeError::InvalidPresentationLength,
            ),
            (
                GOLDEN_ABSENT,
                AccessFlowPortPolicy::only([NonZeroU16::new(80).expect("test port is nonzero")])
                    .unwrap(),
                AccessFlowDecodeError::DestinationPortNotAllowed,
            ),
        ];

        for (header, ports, expected) in cases {
            let (mut client, server) = tokio::io::duplex(64);
            client.write_all(&header).await.unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let result = tokio::time::timeout(
                Duration::from_secs(1),
                AccessFlowAcceptor::new(
                    AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
                    ports,
                )
                .accept(
                    EstablishedAccessFlowChannel::new(
                        server,
                        (),
                        AccessFlowIngressOrigin::RemoteAccessFlow,
                    ),
                    Instant::now() + Duration::from_secs(2),
                    &NeverCancelled,
                    &CountAdmission(Arc::clone(&calls)),
                ),
            )
            .await
            .expect("header rejection waited for an absent presentation payload");

            assert!(matches!(
                result,
                Err(AccessFlowAcceptError::Decode(error)) if error == expected
            ));
            assert_eq!(calls.load(Ordering::Acquire), 0);
            let mut byte = [0_u8; 1];
            assert_eq!(client.read(&mut byte).await.unwrap(), 0);
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    struct Rejected;

    impl Display for Rejected {
        fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
            formatter.write_str("rejected")
        }
    }

    impl Error for Rejected {}

    struct RejectAdmission;

    impl AccessFlowAdmission<()> for RejectAdmission {
        type Facts = ();
        type Error = Rejected;

        fn admit<'a>(
            &'a self,
            _input: AccessFlowAdmissionInput<'a, ()>,
        ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>>
        {
            Box::pin(async { Err(Rejected) })
        }
    }

    #[tokio::test]
    async fn admission_failure_drops_the_channel_without_releasing_bytes() {
        let (mut client, server) = tokio::io::duplex(1024);
        let mut publication = GOLDEN_ABSENT.to_vec();
        publication.extend_from_slice(b"private application bytes");
        client.write_all(&publication).await.unwrap();

        let result = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
            allowed_ports(),
        )
        .accept(
            EstablishedAccessFlowChannel::new(
                server,
                (),
                AccessFlowIngressOrigin::RemoteAccessFlow,
            ),
            Instant::now() + Duration::from_secs(1),
            &NeverCancelled,
            &RejectAdmission,
        )
        .await;
        assert!(matches!(
            result,
            Err(AccessFlowAcceptError::Admission(Rejected))
        ));

        let mut byte = [0_u8; 1];
        assert_eq!(client.read(&mut byte).await.unwrap(), 0);
    }

    struct PendingAdmission {
        cancellation: Option<Arc<TriggerCancellation>>,
    }

    impl AccessFlowAdmission<()> for PendingAdmission {
        type Facts = ();
        type Error = Infallible;

        fn admit<'a>(
            &'a self,
            _input: AccessFlowAdmissionInput<'a, ()>,
        ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>>
        {
            Box::pin(async move {
                if let Some(cancellation) = &self.cancellation {
                    cancellation.cancel();
                }
                std::future::pending().await
            })
        }
    }

    #[tokio::test]
    async fn decode_and_admission_enforce_cancellation_independently() {
        let already_cancelled = TriggerCancellation::default();
        already_cancelled.cancel();
        let (mut client, server) = tokio::io::duplex(64);
        let decode_result = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
            allowed_ports(),
        )
        .accept(
            EstablishedAccessFlowChannel::new(
                server,
                (),
                AccessFlowIngressOrigin::RemoteAccessFlow,
            ),
            Instant::now() + Duration::from_secs(1),
            &already_cancelled,
            &RejectAdmission,
        )
        .await;
        assert!(matches!(
            decode_result,
            Err(AccessFlowAcceptError::Decode(
                AccessFlowDecodeError::Cancelled
            ))
        ));
        let mut byte = [0_u8; 1];
        assert_eq!(client.read(&mut byte).await.unwrap(), 0);

        let cancellation = Arc::new(TriggerCancellation::default());
        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(&GOLDEN_ABSENT).await.unwrap();
        let admission_result = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
            allowed_ports(),
        )
        .accept(
            EstablishedAccessFlowChannel::new(
                server,
                (),
                AccessFlowIngressOrigin::RemoteAccessFlow,
            ),
            Instant::now() + Duration::from_secs(1),
            cancellation.as_ref(),
            &PendingAdmission {
                cancellation: Some(Arc::clone(&cancellation)),
            },
        )
        .await;
        assert!(matches!(
            admission_result,
            Err(AccessFlowAcceptError::AdmissionCancelled)
        ));
        let mut byte = [0_u8; 1];
        assert_eq!(client.read(&mut byte).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn decode_and_admission_share_one_absolute_deadline() {
        let (mut client, server) = tokio::io::duplex(64);
        let decode_result = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
            allowed_ports(),
        )
        .accept(
            EstablishedAccessFlowChannel::new(
                server,
                (),
                AccessFlowIngressOrigin::RemoteAccessFlow,
            ),
            Instant::now() + Duration::from_millis(5),
            &NeverCancelled,
            &RejectAdmission,
        )
        .await;
        assert!(matches!(
            decode_result,
            Err(AccessFlowAcceptError::Decode(
                AccessFlowDecodeError::DeadlineExceeded
            ))
        ));
        let mut byte = [0_u8; 1];
        assert_eq!(client.read(&mut byte).await.unwrap(), 0);

        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(&GOLDEN_ABSENT).await.unwrap();
        let admission_result = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
            allowed_ports(),
        )
        .accept(
            EstablishedAccessFlowChannel::new(
                server,
                (),
                AccessFlowIngressOrigin::RemoteAccessFlow,
            ),
            Instant::now() + Duration::from_millis(5),
            &NeverCancelled,
            &PendingAdmission { cancellation: None },
        )
        .await;
        assert!(matches!(
            admission_result,
            Err(AccessFlowAcceptError::AdmissionDeadlineExceeded)
        ));
        let mut byte = [0_u8; 1];
        assert_eq!(client.read(&mut byte).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn prefixed_io_replays_retained_bytes_once_then_delegates() {
        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(b"tail").await.unwrap();
        client.shutdown().await.unwrap();
        let mut prefixed = PrefixedIo::new(server, Box::from(&b"head "[..]));
        let mut output = Vec::new();

        prefixed.read_to_end(&mut output).await.unwrap();

        assert_eq!(output, b"head tail");
    }

    struct PendingRead;

    impl AsyncRead for PendingRead {
        fn poll_read(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    #[test]
    fn prefixed_io_zero_capacity_read_does_not_park_on_underlying_stream() {
        let mut prefixed = PrefixedIo::new(PendingRead, Box::from(&b"retained"[..]));
        let mut empty = [];
        let mut buffer = ReadBuf::new(&mut empty);
        let mut context = Context::from_waker(Waker::noop());

        assert!(
            Pin::new(&mut prefixed)
                .poll_read(&mut context, &mut buffer)
                .is_ready()
        );
        assert_eq!(buffer.filled().len(), 0);
        assert_eq!(prefixed.prefix_offset, 0);
    }
}
