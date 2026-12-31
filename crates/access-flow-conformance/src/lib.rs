//! Strict, versioned conformance data for product-neutral Access Flow adapters.
//!
//! This crate is intended for product dev-tests. It embeds the canonical
//! normalized relay-plan fixture and AWAF wire corpus so consumers do not
//! depend on a repository-relative fixture layout.

use std::collections::HashSet;
use std::error::Error;
use std::fmt;
use std::net::SocketAddrV4;
use std::num::{NonZeroU16, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use access_execution_context::ExecutionContext;
use access_flow::{
    AccessFlowDecodeError, AccessFlowDestination, AccessFlowPreface, AccessFlowWireVersion,
};
use access_flow_relay::{AccessFlowRelayPlan, AccessFlowRoute, AccessFlowRouteName};
use access_flow_tls::{
    ACCESS_FLOW_TLS_ALPN_V2, TlsAccessFlowCertificateChain, TlsAccessFlowGeneration,
    TlsAccessFlowPrivateKey, TlsAccessFlowServerIdentity, TlsAccessFlowServerName,
};
use access_flow_unix::{NormalizedUnixSocketPath, UnixAccessFlowEndpoint, UnixExecutionTarget};
use access_identity::{IdentityPresentation, SensitiveBearer};
use access_tls_trust::{
    PreparedTlsClientTrust, TlsClientTrustMode, TlsTrustGeneration,
    prepare_tls_client_trust_from_conformance_der,
};
use base64::Engine as _;
use serde::Deserialize;

/// The only adapter-parity fixture contract accepted by this crate.
pub const ADAPTER_PARITY_CONTRACT_VERSION: u16 = 2;
/// The only deterministic TLS PKI fixture contract accepted by this crate.
pub const TLS_PKI_FIXTURE_CONTRACT_VERSION: u16 = 1;
/// The AWAF wire versions represented by the embedded vectors.
pub const AWAF_WIRE_VERSIONS: [u8; 2] = [1, 2];

const ADAPTER_FIXTURE: &str = include_str!("../data/adapter-parity-v2.json");
const TLS_PKI_FIXTURE: &str = include_str!("../data/tls-pki-v1.json");
const AWAF_FIXTURE: &str = include_str!("../data/vectors.json");
const ADAPTER_FIXTURE_CONTRACT: &str = "AW Access Flow adapter parity";
const TLS_PKI_FIXTURE_CONTRACT: &str = "AW Access Flow TLS PKI";
const AWAF_PROTOCOL: &str = "AW Access Flow";
const MAX_DRAIN_TIMEOUT: Duration = Duration::from_mins(10);

/// A strict fixture loading or projection failure.
#[derive(Debug)]
pub enum FixtureError {
    /// Embedded JSON did not match the strict fixture schema.
    Json(serde_json::Error),
    /// Fixture metadata did not match the supported contract.
    Contract(&'static str),
    /// Checked fixture data was invalid.
    Data(&'static str),
}

impl fmt::Display for FixtureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "invalid Access Flow conformance JSON: {error}"),
            Self::Contract(field) => write!(
                formatter,
                "unsupported Access Flow conformance contract field: {field}"
            ),
            Self::Data(field) => {
                write!(formatter, "invalid Access Flow conformance data: {field}")
            }
        }
    }
}

impl Error for FixtureError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            Self::Contract(_) | Self::Data(_) => None,
        }
    }
}

impl From<serde_json::Error> for FixtureError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

/// Presentation category retained in normalized adapter plans and wire vectors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixturePresentationKind {
    /// No identity presentation is carried.
    Disabled,
    /// Explicit anonymous presentation.
    Anonymous,
    /// A bearer presentation whose bytes remain outside normalized plan data.
    Bearer,
}

/// One normalized connector endpoint in the adapter parity contract.
#[derive(Clone, Eq, PartialEq)]
pub enum NormalizedAccessFlowTransport {
    /// A target-neutral normalized Unix pathname.
    Unix {
        /// Validated pathname retained only in this adapter fixture type.
        path: NormalizedUnixSocketPath,
    },
}

impl fmt::Debug for NormalizedAccessFlowTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unix { path } => formatter
                .debug_struct("Unix")
                .field("path", &path.as_str())
                .finish(),
        }
    }
}

impl NormalizedAccessFlowTransport {
    /// Constructs one checked Unix adapter projection.
    ///
    /// # Errors
    ///
    /// Rejects non-normalized paths and paths that exceed the Linux ABI bound.
    pub fn unix(path: &str) -> Result<Self, FixtureError> {
        let path = NormalizedUnixSocketPath::new(path)
            .map_err(|_| FixtureError::Data("Unix endpoint path"))?;
        UnixAccessFlowEndpoint::new(path.clone())
            .validate_for(UnixExecutionTarget::Linux)
            .map_err(|_| FixtureError::Data("Unix endpoint Linux ABI"))?;
        Ok(Self::Unix { path })
    }
}

/// One normalized route projected from a checked relay plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedAccessFlowRoute {
    name: AccessFlowRouteName,
    listen: SocketAddrV4,
    allowed_destination_ports: access_flow::AccessFlowPortPolicy,
    transport: NormalizedAccessFlowTransport,
}

impl NormalizedAccessFlowRoute {
    /// Returns the checked route name.
    #[must_use]
    pub const fn name(&self) -> &AccessFlowRouteName {
        &self.name
    }

    /// Returns the canonical IPv4 source listener.
    #[must_use]
    pub const fn listen(&self) -> SocketAddrV4 {
        self.listen
    }

    /// Returns the checked destination-port policy.
    #[must_use]
    pub const fn allowed_destination_ports(&self) -> &access_flow::AccessFlowPortPolicy {
        &self.allowed_destination_ports
    }

    /// Returns the normalized connector endpoint projection.
    #[must_use]
    pub const fn transport(&self) -> &NormalizedAccessFlowTransport {
        &self.transport
    }
}

/// Canonical normalized relay plan used for cross-product structural parity.
///
/// The fixture deliberately uses disabled presentation so product adapters can
/// compare transport and relay-plan structure independently of their authored
/// presentation sources. Each adapter must separately assert its shipped
/// authoring source before injecting this canonical activated presentation.
/// The embedded AWAF suite separately proves absent, anonymous, and bearer wire
/// presentations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedAccessFlowRelayPlan {
    copy_buffer_bytes_per_direction: NonZeroUsize,
    drain_timeout: Duration,
    max_connections: NonZeroUsize,
    presentation: FixturePresentationKind,
    execution_context: Option<ExecutionContext>,
    routes: Box<[NormalizedAccessFlowRoute]>,
    setup_timeout: Duration,
}

impl NormalizedAccessFlowRelayPlan {
    /// Returns the directional relay copy-buffer bound.
    #[must_use]
    pub const fn copy_buffer_bytes_per_direction(&self) -> NonZeroUsize {
        self.copy_buffer_bytes_per_direction
    }

    /// Returns the product-owned bounded drain interval captured for parity.
    #[must_use]
    pub const fn drain_timeout(&self) -> Duration {
        self.drain_timeout
    }

    /// Returns the global admitted-flow ceiling.
    #[must_use]
    pub const fn max_connections(&self) -> NonZeroUsize {
        self.max_connections
    }

    /// Returns the presentation category without bearer bytes.
    #[must_use]
    pub const fn presentation(&self) -> FixturePresentationKind {
        self.presentation
    }

    /// Borrows the optional execution context retained by the relay plan.
    #[must_use]
    pub const fn execution_context(&self) -> Option<&ExecutionContext> {
        self.execution_context.as_ref()
    }

    /// Returns ordered normalized routes.
    #[must_use]
    pub const fn routes(&self) -> &[NormalizedAccessFlowRoute] {
        &self.routes
    }

    /// Returns the connector-and-preface setup interval.
    #[must_use]
    pub const fn setup_timeout(&self) -> Duration {
        self.setup_timeout
    }
}

/// Projects one checked generic relay plan into the canonical parity shape.
///
/// The endpoint closure is the only adapter-specific operation. The projection
/// never serializes bearer bytes.
#[must_use]
pub fn project_relay_plan<E>(
    plan: &AccessFlowRelayPlan<E>,
    drain_timeout: Duration,
    mut endpoint: impl FnMut(&E) -> NormalizedAccessFlowTransport,
) -> NormalizedAccessFlowRelayPlan {
    let routes = plan
        .routes()
        .iter()
        .map(|route| NormalizedAccessFlowRoute {
            name: route.name().clone(),
            listen: route.listen(),
            allowed_destination_ports: route.allowed_destination_ports().clone(),
            transport: endpoint(route.endpoint()),
        })
        .collect();
    NormalizedAccessFlowRelayPlan {
        copy_buffer_bytes_per_direction: plan.copy_buffer_bytes_per_direction(),
        drain_timeout,
        max_connections: plan.max_connections(),
        execution_context: plan.execution_context().cloned(),
        presentation: presentation_kind(plan.presentation()),
        routes,
        setup_timeout: plan.setup_timeout(),
    }
}

/// The loaded versioned adapter-parity fixture.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccessFlowAdapterParityFixture {
    contract_version: u16,
    required_awaf_vectors: Box<[Box<str>]>,
    relay_plan: NormalizedAccessFlowRelayPlan,
}

/// Deterministic, move-only TLS PKI inputs for adapter conformance.
///
/// The fixture carries a public test certificate and its test-only private
/// key. The key remains inside the shared clearing contract and is never
/// exposed as bytes by this API.
pub struct TlsPkiFixture {
    contract_version: u16,
    server_name: TlsAccessFlowServerName,
    trust: Arc<PreparedTlsClientTrust>,
    server_identity: TlsAccessFlowServerIdentity,
}

impl TlsPkiFixture {
    /// Returns the accepted fixture contract revision.
    #[must_use]
    pub const fn contract_version(&self) -> u16 {
        self.contract_version
    }

    /// Returns the exact checked verification name.
    #[must_use]
    pub const fn server_name(&self) -> &TlsAccessFlowServerName {
        &self.server_name
    }

    /// Returns the prepared deterministic client trust generation.
    #[must_use]
    pub const fn trust(&self) -> &Arc<PreparedTlsClientTrust> {
        &self.trust
    }

    /// Returns the move-only checked server identity.
    #[must_use]
    pub const fn server_identity(&self) -> &TlsAccessFlowServerIdentity {
        &self.server_identity
    }

    /// Releases the checked fixture inputs for adapter activation.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        TlsAccessFlowServerName,
        Arc<PreparedTlsClientTrust>,
        TlsAccessFlowServerIdentity,
    ) {
        (self.server_name, self.trust, self.server_identity)
    }
}

impl AccessFlowAdapterParityFixture {
    /// Returns the accepted fixture contract revision.
    #[must_use]
    pub const fn contract_version(&self) -> u16 {
        self.contract_version
    }

    /// Returns the required ordered AWAF vector names.
    #[must_use]
    pub const fn required_awaf_vectors(&self) -> &[Box<str>] {
        &self.required_awaf_vectors
    }

    /// Returns the canonical normalized plan.
    #[must_use]
    pub const fn relay_plan(&self) -> &NormalizedAccessFlowRelayPlan {
        &self.relay_plan
    }
}

/// One valid checked AWAF golden vector.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AwafVector {
    name: Box<str>,
    wire: Box<[u8]>,
    allowed_destination_ports: access_flow::AccessFlowPortPolicy,
    destination: AccessFlowDestination,
    wire_version: AccessFlowWireVersion,
    execution_context: Option<ExecutionContext>,
    presentation: FixturePresentationKind,
    presentation_length: usize,
}

impl AwafVector {
    /// Returns the stable vector name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns exact golden wire bytes.
    #[must_use]
    pub const fn wire(&self) -> &[u8] {
        &self.wire
    }

    /// Returns the checked decode port policy.
    #[must_use]
    pub const fn allowed_destination_ports(&self) -> &access_flow::AccessFlowPortPolicy {
        &self.allowed_destination_ports
    }

    /// Returns the expected checked destination.
    #[must_use]
    pub const fn destination(&self) -> AccessFlowDestination {
        self.destination
    }

    /// Returns the expected AWAF wire version.
    #[must_use]
    pub const fn wire_version(&self) -> AccessFlowWireVersion {
        self.wire_version
    }

    /// Borrows the expected optional execution context.
    #[must_use]
    pub const fn execution_context(&self) -> Option<&ExecutionContext> {
        self.execution_context.as_ref()
    }

    /// Returns the expected presentation category.
    #[must_use]
    pub const fn presentation(&self) -> FixturePresentationKind {
        self.presentation
    }

    /// Returns the expected presentation byte length.
    #[must_use]
    pub const fn presentation_length(&self) -> usize {
        self.presentation_length
    }
}

/// One invalid AWAF golden vector and expected closed error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvalidAwafVector {
    name: Box<str>,
    wire: Box<[u8]>,
    allowed_destination_ports: access_flow::AccessFlowPortPolicy,
    expected_error: AccessFlowDecodeError,
}

impl InvalidAwafVector {
    /// Returns the stable vector name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns exact invalid wire bytes.
    #[must_use]
    pub const fn wire(&self) -> &[u8] {
        &self.wire
    }

    /// Returns the checked decode port policy.
    #[must_use]
    pub const fn allowed_destination_ports(&self) -> &access_flow::AccessFlowPortPolicy {
        &self.allowed_destination_ports
    }

    /// Returns the expected closed decode error.
    #[must_use]
    pub const fn expected_error(&self) -> AccessFlowDecodeError {
        self.expected_error
    }
}

/// Strict embedded AWAF wire corpus.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AwafVectorSuite {
    wire_versions: [u8; 2],
    vectors: Box<[AwafVector]>,
    invalid_vectors: Box<[InvalidAwafVector]>,
}

impl AwafVectorSuite {
    /// Returns the AWAF wire revision.
    #[must_use]
    pub const fn wire_versions(&self) -> &[u8; 2] {
        &self.wire_versions
    }

    /// Returns ordered valid vectors.
    #[must_use]
    pub const fn vectors(&self) -> &[AwafVector] {
        &self.vectors
    }

    /// Returns ordered invalid vectors.
    #[must_use]
    pub const fn invalid_vectors(&self) -> &[InvalidAwafVector] {
        &self.invalid_vectors
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdapterFixtureDocument {
    fixture_contract: String,
    fixture_version: u16,
    awaf_vectors: AwafReferenceDocument,
    relay_plan: RelayPlanDocument,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsPkiFixtureDocument {
    fixture_contract: String,
    fixture_version: u16,
    alpn: String,
    server_name: String,
    identity_generation: u64,
    trust_generation: u64,
    certificate_chain_der_base64: Vec<String>,
    private_key_der_base64: String,
    trust_anchors_der_base64: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AwafReferenceDocument {
    fixture: String,
    wire_protocol: String,
    wire_versions: [u8; 2],
    required_valid_vectors: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayPlanDocument {
    copy_buffer_bytes_per_direction: usize,
    drain_timeout: String,
    max_connections: usize,
    execution_context: RequiredNullableString,
    presentation: PresentationDocument,
    routes: Vec<RouteDocument>,
    setup_timeout: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum PresentationDocument {
    Disabled,
    Anonymous,
    Bearer,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteDocument {
    allowed_destination_ports: Vec<u16>,
    listen: String,
    name: String,
    transport: TransportDocument,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum TransportDocument {
    Unix { path: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AwafDocument {
    wire_protocol: String,
    wire_versions: [u8; 2],
    vectors: Vec<AwafVectorDocument>,
    invalid_vectors: Vec<InvalidAwafVectorDocument>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AwafVectorDocument {
    name: String,
    hex: String,
    allowed_destination_ports: Vec<u16>,
    expected: AwafExpectedDocument,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AwafExpectedDocument {
    address: String,
    port: u16,
    wire_version: u8,
    execution_context: RequiredNullableString,
    presentation: String,
    presentation_length: usize,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct RequiredNullableString(Option<String>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvalidAwafVectorDocument {
    name: String,
    hex: String,
    allowed_destination_ports: Vec<u16>,
    expected_error: String,
}

/// Loads and validates the embedded canonical structural adapter-parity fixture.
///
/// # Errors
///
/// Rejects schema drift, metadata drift, or data rejected by the production
/// relay and Unix endpoint contracts.
pub fn load_adapter_parity_fixture() -> Result<AccessFlowAdapterParityFixture, FixtureError> {
    let document: AdapterFixtureDocument = serde_json::from_str(ADAPTER_FIXTURE)?;
    if document.fixture_contract != ADAPTER_FIXTURE_CONTRACT
        || document.fixture_version != ADAPTER_PARITY_CONTRACT_VERSION
    {
        return Err(FixtureError::Contract("adapter parity metadata"));
    }
    if document.awaf_vectors.fixture != "vectors.json"
        || document.awaf_vectors.wire_protocol != AWAF_PROTOCOL
        || document.awaf_vectors.wire_versions != AWAF_WIRE_VERSIONS
    {
        return Err(FixtureError::Contract("AWAF vector reference"));
    }
    let required_awaf_vectors: Box<[Box<str>]> = document
        .awaf_vectors
        .required_valid_vectors
        .into_iter()
        .map(String::into_boxed_str)
        .collect();
    let awaf_vectors = load_awaf_vector_suite()?;
    if required_awaf_vectors.len() != awaf_vectors.vectors().len()
        || !required_awaf_vectors
            .iter()
            .zip(awaf_vectors.vectors())
            .all(|(required, vector)| required.as_ref() == vector.name())
    {
        return Err(FixtureError::Contract("AWAF required vector names"));
    }
    let plan = checked_relay_plan(document.relay_plan)?;
    Ok(AccessFlowAdapterParityFixture {
        contract_version: document.fixture_version,
        required_awaf_vectors,
        relay_plan: plan,
    })
}

/// Loads the strict deterministic TLS PKI conformance fixture.
///
/// The public test key is decoded directly into move-only clearing storage.
/// RT01 validates only strict fixture metadata and bounded material contracts;
/// RT02 validates certificate, name, chain, and key semantics through the
/// private TLS implementation.
///
/// # Errors
///
/// Rejects schema or metadata drift, invalid base64, or material rejected by
/// the checked TLS contracts.
pub fn load_tls_pki_fixture() -> Result<TlsPkiFixture, FixtureError> {
    parse_tls_pki_fixture(TLS_PKI_FIXTURE)
}

fn parse_tls_pki_fixture(source: &str) -> Result<TlsPkiFixture, FixtureError> {
    let document: TlsPkiFixtureDocument = serde_json::from_str(source)?;
    if document.fixture_contract != TLS_PKI_FIXTURE_CONTRACT
        || document.fixture_version != TLS_PKI_FIXTURE_CONTRACT_VERSION
        || document.alpn.as_bytes() != ACCESS_FLOW_TLS_ALPN_V2
    {
        return Err(FixtureError::Contract("TLS PKI metadata"));
    }
    let decode = |value: String| {
        base64::engine::general_purpose::STANDARD
            .decode(value)
            .map_err(|_| FixtureError::Data("TLS PKI base64"))
    };
    let certificate_chain = document
        .certificate_chain_der_base64
        .into_iter()
        .map(&decode)
        .collect::<Result<Vec<_>, _>>()?;
    let trust_anchors = document
        .trust_anchors_der_base64
        .into_iter()
        .map(&decode)
        .collect::<Result<Vec<_>, _>>()?;
    let private_key = decode(document.private_key_der_base64)?;
    let identity_generation = TlsAccessFlowGeneration::new(document.identity_generation)
        .map_err(|_| FixtureError::Data("TLS identity generation"))?;
    let trust_generation = TlsTrustGeneration::new(document.trust_generation)
        .map_err(|_| FixtureError::Data("TLS trust generation"))?;
    let server_name = TlsAccessFlowServerName::parse(&document.server_name)
        .map_err(|_| FixtureError::Data("TLS server name"))?;
    let trust = prepare_tls_client_trust_from_conformance_der(
        TlsClientTrustMode::Custom,
        trust_generation,
        &[],
        &trust_anchors,
    )
    .map_err(|_| FixtureError::Data("TLS trust material"))?;
    let server_identity = TlsAccessFlowServerIdentity::new(
        identity_generation,
        TlsAccessFlowCertificateChain::new(certificate_chain)
            .map_err(|_| FixtureError::Data("TLS certificate chain"))?,
        TlsAccessFlowPrivateKey::new(private_key)
            .map_err(|_| FixtureError::Data("TLS private key"))?,
    );
    Ok(TlsPkiFixture {
        contract_version: document.fixture_version,
        server_name,
        trust,
        server_identity,
    })
}

/// Loads and validates the embedded AWAF valid and invalid wire vectors.
///
/// # Errors
///
/// Rejects strict schema or metadata drift, malformed hex, invalid expected
/// facts, or disagreement with the production AWAF codec.
pub fn load_awaf_vector_suite() -> Result<AwafVectorSuite, FixtureError> {
    let document: AwafDocument = serde_json::from_str(AWAF_FIXTURE)?;
    if document.wire_protocol != AWAF_PROTOCOL || document.wire_versions != AWAF_WIRE_VERSIONS {
        return Err(FixtureError::Contract("AWAF metadata"));
    }
    let vectors = document
        .vectors
        .into_iter()
        .map(checked_awaf_vector)
        .collect::<Result<Vec<_>, _>>()?
        .into_boxed_slice();
    let invalid_vectors = document
        .invalid_vectors
        .into_iter()
        .map(checked_invalid_awaf_vector)
        .collect::<Result<Vec<_>, _>>()?
        .into_boxed_slice();
    let mut names = HashSet::with_capacity(vectors.len() + invalid_vectors.len());
    for vector in &vectors {
        if !names.insert(vector.name()) {
            return Err(FixtureError::Data("AWAF vector names"));
        }
    }
    for vector in &invalid_vectors {
        if !names.insert(vector.name()) {
            return Err(FixtureError::Data("AWAF vector names"));
        }
    }
    Ok(AwafVectorSuite {
        wire_versions: document.wire_versions,
        vectors,
        invalid_vectors,
    })
}

fn checked_relay_plan(
    document: RelayPlanDocument,
) -> Result<NormalizedAccessFlowRelayPlan, FixtureError> {
    let execution_context = document
        .execution_context
        .0
        .map(ExecutionContext::new)
        .transpose()
        .map_err(|_| FixtureError::Data("execution context"))?;
    let presentation = match document.presentation {
        PresentationDocument::Disabled => IdentityPresentation::Disabled,
        PresentationDocument::Anonymous => IdentityPresentation::Anonymous,
        PresentationDocument::Bearer => IdentityPresentation::Bearer(
            SensitiveBearer::new(b"abcdefghijklmnopqrstuvwxyzABCDEF")
                .map_err(|_| FixtureError::Data("bearer fixture"))?,
        ),
    };
    let mut routes = Vec::with_capacity(document.routes.len());
    for route in document.routes {
        let listen = route
            .listen
            .parse::<SocketAddrV4>()
            .map_err(|_| FixtureError::Data("source listener"))?;
        let ports = checked_ports(route.allowed_destination_ports)?;
        let endpoint = match route.transport {
            TransportDocument::Unix { path } => {
                let path = NormalizedUnixSocketPath::new(&path)
                    .map_err(|_| FixtureError::Data("Unix endpoint path"))?;
                let endpoint = UnixAccessFlowEndpoint::new(path);
                endpoint
                    .validate_for(UnixExecutionTarget::Linux)
                    .map_err(|_| FixtureError::Data("Unix endpoint Linux ABI"))?;
                endpoint
            }
        };
        routes.push(
            AccessFlowRoute::new(
                AccessFlowRouteName::new(route.name)
                    .map_err(|_| FixtureError::Data("route name"))?,
                listen,
                access_flow::AccessFlowPortPolicy::only(ports)
                    .map_err(|_| FixtureError::Data("empty ports"))?,
                endpoint,
            )
            .map_err(|_| FixtureError::Data("route"))?,
        );
    }
    let setup_timeout = parse_duration(&document.setup_timeout)?;
    let drain_timeout = parse_duration(&document.drain_timeout)?;
    if drain_timeout > MAX_DRAIN_TIMEOUT {
        return Err(FixtureError::Data("drain timeout"));
    }
    let max_connections = NonZeroUsize::new(document.max_connections)
        .ok_or(FixtureError::Data("connection limit"))?;
    let copy_buffer = NonZeroUsize::new(document.copy_buffer_bytes_per_direction)
        .ok_or(FixtureError::Data("copy buffer"))?;
    let plan = AccessFlowRelayPlan::new(
        routes,
        presentation,
        execution_context,
        setup_timeout,
        max_connections,
        copy_buffer,
    )
    .map_err(|_| FixtureError::Data("relay plan"))?;
    Ok(project_relay_plan(&plan, drain_timeout, |endpoint| {
        NormalizedAccessFlowTransport::Unix {
            path: endpoint.path().clone(),
        }
    }))
}

fn checked_awaf_vector(document: AwafVectorDocument) -> Result<AwafVector, FixtureError> {
    let wire = decode_hex(&document.hex)?;
    let ports =
        access_flow::AccessFlowPortPolicy::only(checked_ports(document.allowed_destination_ports)?)
            .map_err(|_| FixtureError::Data("empty ports"))?;
    let decoded = AccessFlowPreface::decode_exact(&wire, &ports)
        .map_err(|_| FixtureError::Data("valid AWAF vector"))?;
    let expected_wire_version = match document.expected.wire_version {
        1 => AccessFlowWireVersion::One,
        2 => AccessFlowWireVersion::Two,
        _ => return Err(FixtureError::Data("AWAF expected wire version")),
    };
    let expected_execution_context = document
        .expected
        .execution_context
        .0
        .map(ExecutionContext::new)
        .transpose()
        .map_err(|_| FixtureError::Data("AWAF expected execution context"))?;
    decoded.expose_encoded(|encoded| {
        if encoded == wire {
            Ok(())
        } else {
            Err(FixtureError::Data("AWAF round trip"))
        }
    })?;
    let destination = AccessFlowDestination::new(
        document
            .expected
            .address
            .parse()
            .map_err(|_| FixtureError::Data("AWAF expected address"))?,
        document.expected.port,
    )
    .map_err(|_| FixtureError::Data("AWAF expected destination"))?;
    let presentation = presentation_kind(decoded.presentation());
    let expected_presentation = fixture_presentation(&document.expected.presentation)?;
    let expected_wire_len = match expected_wire_version {
        AccessFlowWireVersion::One => 16 + document.expected.presentation_length,
        AccessFlowWireVersion::Two => {
            17 + document.expected.presentation_length
                + expected_execution_context
                    .as_ref()
                    .map_or(0, |context| context.as_str().len())
        }
    };
    if decoded.destination() != destination
        || decoded.wire_version() != expected_wire_version
        || decoded.execution_context() != expected_execution_context.as_ref()
        || presentation != expected_presentation
        || wire.len() != expected_wire_len
        || decoded.encoded_len() != expected_wire_len
    {
        return Err(FixtureError::Data("AWAF expected facts"));
    }
    Ok(AwafVector {
        name: checked_name(document.name)?,
        wire: wire.into_boxed_slice(),
        allowed_destination_ports: ports,
        destination,
        wire_version: expected_wire_version,
        execution_context: expected_execution_context,
        presentation,
        presentation_length: document.expected.presentation_length,
    })
}

fn checked_invalid_awaf_vector(
    document: InvalidAwafVectorDocument,
) -> Result<InvalidAwafVector, FixtureError> {
    let wire = decode_hex(&document.hex)?;
    let ports =
        access_flow::AccessFlowPortPolicy::only(checked_ports(document.allowed_destination_ports)?)
            .map_err(|_| FixtureError::Data("empty ports"))?;
    let expected_error = fixture_decode_error(&document.expected_error)?;
    match AccessFlowPreface::decode_exact(&wire, &ports) {
        Err(error) if error == expected_error => {}
        Err(_) | Ok(_) => return Err(FixtureError::Data("invalid AWAF expected error")),
    }
    Ok(InvalidAwafVector {
        name: checked_name(document.name)?,
        wire: wire.into_boxed_slice(),
        allowed_destination_ports: ports,
        expected_error,
    })
}

fn checked_name(value: String) -> Result<Box<str>, FixtureError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(FixtureError::Data("vector name"));
    }
    Ok(value.into_boxed_str())
}

fn checked_ports(values: Vec<u16>) -> Result<Vec<NonZeroU16>, FixtureError> {
    if values.is_empty() || values.len() > 256 {
        return Err(FixtureError::Data("destination ports"));
    }
    let ports = values
        .into_iter()
        .map(|port| NonZeroU16::new(port).ok_or(FixtureError::Data("destination port")))
        .collect::<Result<Vec<_>, _>>()?;
    if ports.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(FixtureError::Data("destination port order"));
    }
    Ok(ports)
}

fn parse_duration(value: &str) -> Result<Duration, FixtureError> {
    let duration = if let Some(value) = value.strip_suffix("ms") {
        Duration::from_millis(parse_canonical_integer(value).ok_or(FixtureError::Data("duration"))?)
    } else if let Some(value) = value.strip_suffix('s') {
        Duration::from_secs(parse_canonical_integer(value).ok_or(FixtureError::Data("duration"))?)
    } else {
        return Err(FixtureError::Data("duration"));
    };
    if duration.is_zero() {
        return Err(FixtureError::Data("duration"));
    }
    Ok(duration)
}

fn parse_canonical_integer(value: &str) -> Option<u64> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok()
}

fn decode_hex(value: &str) -> Result<Vec<u8>, FixtureError> {
    if value.is_empty()
        || !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(FixtureError::Data("hex"));
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).map_err(|_| FixtureError::Data("hex encoding"))?;
            u8::from_str_radix(text, 16).map_err(|_| FixtureError::Data("hex encoding"))
        })
        .collect()
}

fn presentation_kind(presentation: &IdentityPresentation) -> FixturePresentationKind {
    match presentation {
        IdentityPresentation::Disabled => FixturePresentationKind::Disabled,
        IdentityPresentation::Anonymous => FixturePresentationKind::Anonymous,
        IdentityPresentation::Bearer(_) => FixturePresentationKind::Bearer,
    }
}

fn fixture_presentation(value: &str) -> Result<FixturePresentationKind, FixtureError> {
    match value {
        "absent" => Ok(FixturePresentationKind::Disabled),
        "anonymous" => Ok(FixturePresentationKind::Anonymous),
        "bearer" => Ok(FixturePresentationKind::Bearer),
        _ => Err(FixtureError::Data("AWAF presentation")),
    }
}

fn fixture_decode_error(value: &str) -> Result<AccessFlowDecodeError, FixtureError> {
    Ok(match value {
        "early_eof" => AccessFlowDecodeError::EarlyEof,
        "invalid_magic" => AccessFlowDecodeError::InvalidMagic,
        "unsupported_version" => AccessFlowDecodeError::UnsupportedVersion,
        "unsupported_flow_kind" => AccessFlowDecodeError::UnsupportedFlowKind,
        "unsupported_address_family" => AccessFlowDecodeError::UnsupportedAddressFamily,
        "unsupported_presentation" => AccessFlowDecodeError::UnsupportedPresentation,
        "zero_port" => AccessFlowDecodeError::ZeroPort,
        "invalid_destination_address" => AccessFlowDecodeError::InvalidDestinationAddress,
        "destination_port_not_allowed" => AccessFlowDecodeError::DestinationPortNotAllowed,
        "invalid_presentation_length" => AccessFlowDecodeError::InvalidPresentationLength,
        "invalid_bearer_presentation" => AccessFlowDecodeError::InvalidBearerPresentation,
        "invalid_execution_context" => AccessFlowDecodeError::InvalidExecutionContext,
        "trailing_data" => AccessFlowDecodeError::TrailingData,
        _ => return Err(FixtureError::Data("AWAF expected error")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_adapter_fixture_checks_structural_plan_with_disabled_presentation() {
        let fixture = load_adapter_parity_fixture().unwrap();
        assert_eq!(fixture.contract_version(), ADAPTER_PARITY_CONTRACT_VERSION);
        assert_eq!(
            fixture
                .required_awaf_vectors()
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<_>>(),
            [
                "absent",
                "anonymous",
                "bearer",
                "unicast-before-multicast",
                "reserved-after-multicast",
                "high-unicast-before-broadcast",
                "v2-absent-context",
                "v2-internal-context",
            ]
        );
        assert_eq!(fixture.relay_plan().routes().len(), 2);
        assert_eq!(
            fixture.relay_plan().presentation(),
            FixturePresentationKind::Disabled
        );
        assert_eq!(
            fixture.relay_plan().routes()[0].transport(),
            &NormalizedAccessFlowTransport::unix("/run/access-flow/conformance-http.sock").unwrap()
        );
        assert_eq!(
            fixture.relay_plan().routes()[1].transport(),
            &NormalizedAccessFlowTransport::unix("/run/access-flow/conformance-https.sock")
                .unwrap()
        );
        assert_eq!(
            fixture.relay_plan().drain_timeout(),
            Duration::from_secs(10)
        );
    }

    #[test]
    fn embedded_awaf_vectors_are_checked_by_production_codec() {
        let suite = load_awaf_vector_suite().unwrap();
        assert_eq!(suite.wire_versions(), &AWAF_WIRE_VERSIONS);
        assert_eq!(
            suite
                .vectors()
                .iter()
                .map(AwafVector::name)
                .collect::<Vec<_>>(),
            [
                "absent",
                "anonymous",
                "bearer",
                "unicast-before-multicast",
                "reserved-after-multicast",
                "high-unicast-before-broadcast",
                "v2-absent-context",
                "v2-internal-context",
            ]
        );
        assert_eq!(suite.invalid_vectors().len(), 24);
        let mut names = HashSet::new();
        assert!(
            suite
                .vectors()
                .iter()
                .map(AwafVector::name)
                .chain(suite.invalid_vectors().iter().map(InvalidAwafVector::name))
                .all(|name| !name.is_empty() && names.insert(name))
        );
    }

    #[test]
    fn deterministic_tls_pki_fixture_is_bounded_and_move_only() {
        let fixture = load_tls_pki_fixture().unwrap();
        assert_eq!(fixture.contract_version(), TLS_PKI_FIXTURE_CONTRACT_VERSION);
        assert_eq!(fixture.trust().resource_projection().anchor_count(), 1);
        assert_eq!(
            fixture
                .server_identity()
                .certificate_chain()
                .certificate_count(),
            1
        );
        assert!(fixture.server_identity().private_key_bytes() > 0);
        assert!(!format!("{:?}", fixture.trust()).contains("MIIB"));
        assert!(!format!("{:?}", fixture.server_identity()).contains("MHcC"));
        let (_server_name, _trust, _identity) = fixture.into_parts();
    }

    #[test]
    fn tls_pki_fixture_rejects_schema_metadata_and_material_mutations() {
        for mutated in [
            TLS_PKI_FIXTURE.replacen("\"fixture_version\": 1", "\"fixture_version\": 2", 1),
            TLS_PKI_FIXTURE.replacen("aw-access-flow/2", "aw-access-flow/1", 1),
            TLS_PKI_FIXTURE.replacen(
                "\"fixture_contract\":",
                "\"unexpected\": true, \"fixture_contract\":",
                1,
            ),
            TLS_PKI_FIXTURE.replacen(
                "\"private_key_der_base64\": \"M",
                "\"private_key_der_base64\": \"!",
                1,
            ),
        ] {
            assert!(parse_tls_pki_fixture(&mutated).is_err());
        }
    }
}
