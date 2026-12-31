//! Release-only controlled measurement of live TLS Access Flow channels.

use std::convert::Infallible;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::fs::{self, File, OpenOptions};
use std::future::pending;
use std::io::{BufWriter, Write as _};
use std::net::Ipv4Addr;
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::time::{Duration, Instant};

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use access_flow::{
    AccessFlowAcceptor, AccessFlowAdmission, AccessFlowAdmissionInput, AccessFlowAdmissionOutcome,
    AccessFlowAllowedPresentations, AccessFlowDestination, PrefixedIo, write_access_flow_preface,
};
use access_flow_relay::{AccessFlowConnectContext, AccessFlowConnector};
use access_flow_tls::{
    TlsAccessFlowAdapterSnapshot, TlsAccessFlowAddress, TlsAccessFlowCertificateChain,
    TlsAccessFlowClientEndpoint, TlsAccessFlowClientLimits, TlsAccessFlowConnector,
    TlsAccessFlowGeneration, TlsAccessFlowHandshakeTimeout, TlsAccessFlowPerSourceLimits,
    TlsAccessFlowPreparedClientEndpoint, TlsAccessFlowPrivateKey, TlsAccessFlowResourceProjection,
    TlsAccessFlowServerAdapter, TlsAccessFlowServerChannel, TlsAccessFlowServerHandshake,
    TlsAccessFlowServerIdentity, TlsAccessFlowServerLimits, TlsAccessFlowServerName,
    TlsAccessFlowStream, TlsAccessFlowTcpListener, project_tls_client_resources,
    project_tls_server_resources,
};
use access_identity::IdentityPresentation;
use access_tls_trust::{
    PreparedTlsClientTrust, TlsClientTrustMode, TlsTrustGeneration,
    prepare_tls_client_trust_from_conformance_der,
};
use base64::Engine as _;
use serde::Deserialize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const FIXTURE: &str = include_str!("../data/tls-pki-v1.json");
const SUPPORTED_LOADS: [usize; 3] = [0, 32, 128];
const LANE_COUNT: u32 = 2;
const MAX_CHANNELS: u32 = 128;
const MAX_CHANNELS_PER_LANE: u32 = MAX_CHANNELS / LANE_COUNT;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(300);
const OPERATION_TIMEOUT: Duration = Duration::from_secs(10);
const DESTINATION_PORT: u16 = 80;
const LOGICAL_HEADER: &str = concat!(
    "monotonic_ns\tphase_epoch\tphase\tconnecting_channels\tactive_channels\t",
    "client_connecting_channels\tserver_connecting_channels\t",
    "client_active_channels\tserver_active_channels\t",
    "adapter_owned_tasks\tharness_owned_tasks\tharness_peer_socket_count\t",
    "held_permits\tknown_buffer_bytes\t",
    "client_active_delta_bytes\tserver_active_delta_bytes\t",
    "analytic_active_delta_bytes\tanalytic_fd_delta\t",
    "client_connecting_delta_bytes\tserver_connecting_delta_bytes\t",
    "analytic_connecting_delta_bytes\t",
    "analytic_owned_task_delta\tanalytic_permit_delta\t",
    "analytic_known_buffer_delta_bytes\tprojected_fd_ceiling\t",
    "projected_owned_task_ceiling\tprojected_permit_ceiling\t",
    "projected_analytic_tls_ceiling_bytes\tprojected_known_buffer_ceiling_bytes\n"
);

#[derive(Debug)]
struct HarnessError(&'static str);

impl Display for HarnessError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl Error for HarnessError {}

type HarnessResult<T> = Result<T, HarnessError>;

#[derive(Deserialize)]
struct Fixture {
    server_name: String,
    identity_generation: u64,
    trust_generation: u64,
    certificate_chain_der_base64: Vec<String>,
    private_key_der_base64: String,
    trust_anchors_der_base64: Vec<String>,
}

struct Pki {
    server_name: String,
    identity_generation: TlsAccessFlowGeneration,
    chain: Vec<Vec<u8>>,
    private_key: Vec<u8>,
    trust: Arc<PreparedTlsClientTrust>,
}

#[derive(Clone, Copy)]
struct Projections {
    client_active_delta_bytes: u64,
    server_active_delta_bytes: u64,
    analytic_active_delta_bytes: u64,
    analytic_fd_delta: u64,
    client_connecting_delta_bytes: u64,
    server_connecting_delta_bytes: u64,
    analytic_connecting_delta_bytes: u64,
    analytic_owned_task_delta: u64,
    analytic_permit_delta: u64,
    analytic_known_buffer_delta_bytes: u64,
    projected_fd_ceiling: u64,
    projected_owned_task_ceiling: u64,
    projected_permit_ceiling: u64,
    projected_analytic_tls_ceiling_bytes: u64,
    projected_known_buffer_ceiling_bytes: u64,
}

struct ProjectionDeltas {
    client_active_bytes: u64,
    server_active_bytes: u64,
    client_connecting_bytes: u64,
    server_connecting_bytes: u64,
    descriptors: u64,
    tasks: u64,
    permits: u64,
    known_buffer_bytes: u64,
}

#[derive(Default)]
struct ProjectionCeilings {
    descriptors: u64,
    tasks: u64,
    permits: u64,
    analytic_tls_bytes: u64,
    known_buffer_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LogicalSnapshot {
    connecting_channels: u64,
    active_channels: u64,
    client_connecting_channels: u64,
    server_connecting_channels: u64,
    client_active_channels: u64,
    server_active_channels: u64,
    adapter_owned_tasks: u64,
    harness_owned_tasks: u64,
    harness_peer_socket_count: u64,
    held_permits: u64,
    known_buffer_bytes: u64,
}

struct LogicalEvidence {
    output: BufWriter<File>,
    started: Instant,
    previous_ns: u64,
    next_phase_epoch: u64,
    projections: Projections,
}

impl LogicalEvidence {
    fn create(control_dir: &Path, projections: Projections) -> HarnessResult<Self> {
        let output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(control_dir.join("logical.tsv"))
            .map_err(|_| HarnessError("cannot create logical evidence"))?;
        let mut output = BufWriter::new(output);
        output
            .write_all(LOGICAL_HEADER.as_bytes())
            .map_err(|_| HarnessError("cannot write logical evidence header"))?;
        output
            .flush()
            .map_err(|_| HarnessError("cannot flush logical evidence header"))?;
        Ok(Self {
            output,
            started: Instant::now(),
            previous_ns: 0,
            next_phase_epoch: 1,
            projections,
        })
    }

    fn publish(
        &mut self,
        control_dir: &Path,
        phase: &'static str,
        snapshot: LogicalSnapshot,
    ) -> HarnessResult<()> {
        let phase_epoch = self.next_phase_epoch;
        self.next_phase_epoch = phase_epoch
            .checked_add(1)
            .ok_or(HarnessError("phase epoch overflow"))?;
        let elapsed = u64::try_from(self.started.elapsed().as_nanos())
            .map_err(|_| HarnessError("monotonic timestamp overflow"))?;
        let monotonic_ns = elapsed.max(
            self.previous_ns
                .checked_add(1)
                .ok_or(HarnessError("monotonic timestamp overflow"))?,
        );
        self.previous_ns = monotonic_ns;
        let projections = self.projections;
        writeln!(
            self.output,
            "{monotonic_ns}\t{phase_epoch}\t{phase}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            snapshot.connecting_channels,
            snapshot.active_channels,
            snapshot.client_connecting_channels,
            snapshot.server_connecting_channels,
            snapshot.client_active_channels,
            snapshot.server_active_channels,
            snapshot.adapter_owned_tasks,
            snapshot.harness_owned_tasks,
            snapshot.harness_peer_socket_count,
            snapshot.held_permits,
            snapshot.known_buffer_bytes,
            projections.client_active_delta_bytes,
            projections.server_active_delta_bytes,
            projections.analytic_active_delta_bytes,
            projections.analytic_fd_delta,
            projections.client_connecting_delta_bytes,
            projections.server_connecting_delta_bytes,
            projections.analytic_connecting_delta_bytes,
            projections.analytic_owned_task_delta,
            projections.analytic_permit_delta,
            projections.analytic_known_buffer_delta_bytes,
            projections.projected_fd_ceiling,
            projections.projected_owned_task_ceiling,
            projections.projected_permit_ceiling,
            projections.projected_analytic_tls_ceiling_bytes,
            projections.projected_known_buffer_ceiling_bytes,
        )
        .map_err(|_| HarnessError("cannot write logical evidence"))?;
        self.output
            .flush()
            .map_err(|_| HarnessError("cannot flush logical evidence"))?;
        publish_phase_descriptor(control_dir, phase_epoch, phase, snapshot)
    }
}

#[derive(Default)]
struct NeverCancelled;

impl AccessCancellation for NeverCancelled {
    fn is_cancelled(&self) -> bool {
        false
    }

    fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
        Box::pin(pending())
    }
}

struct AdmitMeasurementFlow;

impl AccessFlowAdmission<TlsAccessFlowServerChannel> for AdmitMeasurementFlow {
    type Facts = ();
    type Error = Infallible;

    fn admit<'a>(
        &'a self,
        input: AccessFlowAdmissionInput<'a, TlsAccessFlowServerChannel>,
    ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>> {
        input.channel_facts.mark_admitted();
        let execution_context = input.execution_context.cloned();
        Box::pin(async move { Ok(AccessFlowAdmissionOutcome::new((), execution_context)) })
    }
}

struct LaneInputs {
    client: TlsAccessFlowClientEndpoint,
    server: TlsAccessFlowServerIdentity,
}

struct Lane {
    address: std::net::SocketAddr,
    listener: tokio::sync::Mutex<TlsAccessFlowTcpListener>,
    endpoint: TlsAccessFlowPreparedClientEndpoint,
    server: TlsAccessFlowServerAdapter,
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("TLS resource measurement failed: {error}");
        process::exit(1);
    }
}

async fn run() -> HarnessResult<()> {
    if cfg!(debug_assertions) {
        return Err(HarnessError(
            "TLS resource measurement requires a release build",
        ));
    }
    let (channels, control_dir) = parse_args()?;
    publish_new(
        &control_dir,
        "pid",
        format!("{}\n", process::id()).as_bytes(),
    )?;

    let pki = load_pki()?;
    let client_hello = capture_client_hello(&pki).await?;
    let limits = lane_server_limits()?;
    let inputs = build_lane_inputs(&pki, &[])?;
    let projections = calculate_projections(&inputs, limits)?;
    let lanes = build_lanes(inputs, &pki, limits)?;

    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    let baseline = snapshot(&connector, &lanes, 0, 0)?;
    require_idle(baseline)?;
    let mut evidence = LogicalEvidence::create(&control_dir, projections)?;
    evidence.publish(&control_dir, "idle", baseline)?;
    publish_new(&control_dir, "idle-ready", b"")?;
    wait_for_control(&control_dir, "start").await?;

    let (clients, servers) = exercise_channels(
        channels,
        &control_dir,
        &connector,
        &lanes,
        &client_hello,
        &mut evidence,
    )
    .await?;
    wait_for_control(&control_dir, "stop").await?;

    let draining = snapshot(&connector, &lanes, 0, 0)?;
    evidence.publish(&control_dir, "draining", draining)?;
    drain_channels(clients, servers).await?;
    let drained = snapshot(&connector, &lanes, 0, 0)?;
    if drained != baseline {
        return Err(HarnessError(
            "adapter counters did not return to idle baseline",
        ));
    }
    evidence.publish(&control_dir, "drained", drained)?;
    publish_new(&control_dir, "drained-ready", b"")?;
    wait_for_control(&control_dir, "finish").await?;
    Ok(())
}

fn build_lanes(
    inputs: Vec<LaneInputs>,
    pki: &Pki,
    limits: TlsAccessFlowServerLimits,
) -> HarnessResult<Vec<Arc<Lane>>> {
    inputs
        .into_iter()
        .map(|input| {
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .map_err(|_| HarnessError("cannot bind measurement listener"))?;
            let address = listener
                .local_addr()
                .map_err(|_| HarnessError("cannot inspect measurement listener"))?;
            let listener = TlsAccessFlowTcpListener::from_std(listener)
                .map_err(|_| HarnessError("cannot activate measurement listener"))?;
            let endpoint = replace_client_address(input.client, address, pki)?
                .activate()
                .map_err(|_| HarnessError("cannot activate client endpoint"))?;
            let server = TlsAccessFlowServerAdapter::new(
                input.server,
                TlsAccessFlowHandshakeTimeout::new(OPERATION_TIMEOUT)
                    .map_err(|_| HarnessError("invalid handshake timeout"))?,
                limits,
            )
            .map_err(|_| HarnessError("cannot activate server adapter"))?;
            Ok(Arc::new(Lane {
                address,
                listener: tokio::sync::Mutex::new(listener),
                endpoint,
                server,
            }))
        })
        .collect()
}

async fn capture_client_hello(pki: &Pki) -> HarnessResult<Vec<u8>> {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|_| HarnessError("cannot bind ClientHello capture listener"))?;
    let address = listener
        .local_addr()
        .map_err(|_| HarnessError("cannot inspect ClientHello capture listener"))?;
    let endpoint = TlsAccessFlowClientEndpoint::new(
        TlsAccessFlowAddress::parse(&address.to_string())
            .map_err(|_| HarnessError("invalid ClientHello capture address"))?,
        TlsAccessFlowServerName::parse(&pki.server_name)
            .map_err(|_| HarnessError("invalid fixture server name"))?,
        Arc::clone(&pki.trust),
    )
    .activate()
    .map_err(|_| HarnessError("cannot activate ClientHello capture endpoint"))?;
    let connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());
    let capture = async {
        let (mut stream, _) = listener
            .accept()
            .await
            .map_err(|_| HarnessError("cannot accept ClientHello capture socket"))?;
        let mut header = [0_u8; 5];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|_| HarnessError("cannot read ClientHello record header"))?;
        let payload_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if header[0] != 22 || payload_len == 0 {
            return Err(HarnessError("captured record is not a TLS handshake"));
        }
        let mut record = header.to_vec();
        record.resize(header.len() + payload_len, 0);
        stream
            .read_exact(&mut record[header.len()..])
            .await
            .map_err(|_| HarnessError("cannot read complete ClientHello record"))?;
        if record[header.len()] != 1 {
            return Err(HarnessError("captured handshake is not a ClientHello"));
        }
        Ok(record)
    };
    let connect = connector.connect(
        &endpoint,
        AccessFlowConnectContext::new(Instant::now() + OPERATION_TIMEOUT, &NeverCancelled),
    );
    let (record, connection) = tokio::join!(capture, connect);
    if connection.is_ok() {
        return Err(HarnessError(
            "ClientHello capture unexpectedly completed TLS",
        ));
    }
    record
}

async fn exercise_channels(
    channels: usize,
    control_dir: &Path,
    connector: &TlsAccessFlowConnector,
    lanes: &[Arc<Lane>],
    client_hello: &[u8],
    evidence: &mut LogicalEvidence,
) -> HarnessResult<(
    Vec<TlsAccessFlowStream>,
    Vec<PrefixedIo<TlsAccessFlowStream>>,
)> {
    exercise_stalled_server_handshakes(
        channels,
        control_dir,
        connector,
        lanes,
        client_hello,
        evidence,
    )
    .await?;
    let acceptor = Arc::new(AccessFlowAcceptor::new(
        AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
        access_flow::AccessFlowPortPolicy::only([
            NonZeroU16::new(DESTINATION_PORT).ok_or(HarnessError("invalid destination port"))?
        ])
        .unwrap(),
    ));

    let mut client_tasks = tokio::task::JoinSet::new();
    for index in 0..channels {
        let lane = Arc::clone(&lanes[index % lanes.len()]);
        let connector = connector.clone();
        client_tasks.spawn(async move { connect_client_channel(connector, lane).await });
    }
    let client_handshaking = wait_for_snapshot(connector, lanes, channels as u64, 0, |snapshot| {
        snapshot.client_connecting_channels == channels as u64
            && snapshot.server_connecting_channels == 0
            && snapshot.active_channels == 0
    })
    .await?;
    evidence.publish(control_dir, "client_handshaking", client_handshaking)?;
    publish_new(control_dir, "client-handshaking-ready", b"")?;
    wait_for_control(control_dir, "continue-active").await?;
    evidence.publish(control_dir, "enter_active", client_handshaking)?;

    let mut server_tasks = tokio::task::JoinSet::new();
    for index in 0..channels {
        let lane = Arc::clone(&lanes[index % lanes.len()]);
        let acceptor = Arc::clone(&acceptor);
        let handshake = accept_server_handshake(&lane, &NeverCancelled).await?;
        server_tasks.spawn(async move { accept_server_channel(handshake, acceptor).await });
    }
    let mut clients = Vec::with_capacity(channels);
    while let Some(result) = client_tasks.join_next().await {
        clients.push(result.map_err(|_| HarnessError("client handshake task failed"))??);
    }
    let mut servers = Vec::with_capacity(channels);
    while let Some(result) = server_tasks.join_next().await {
        servers.push(result.map_err(|_| HarnessError("server handshake task failed"))??);
    }
    let active = snapshot(connector, lanes, 0, 0)?;
    if active.connecting_channels != 0
        || active.client_active_channels != channels as u64
        || active.server_active_channels != channels as u64
    {
        return Err(HarnessError("active adapter counters do not match load"));
    }
    evidence.publish(control_dir, "active", active)?;
    publish_new(control_dir, "ready", b"")?;
    Ok((clients, servers))
}

async fn exercise_stalled_server_handshakes(
    channels: usize,
    control_dir: &Path,
    connector: &TlsAccessFlowConnector,
    lanes: &[Arc<Lane>],
    client_hello: &[u8],
    evidence: &mut LogicalEvidence,
) -> HarnessResult<()> {
    let entering = snapshot(connector, lanes, 0, 0)?;
    evidence.publish(control_dir, "enter_server_handshaking", entering)?;
    let mut raw_clients = Vec::with_capacity(channels);
    for index in 0..channels {
        let lane = &lanes[index % lanes.len()];
        let mut client = tokio::net::TcpStream::connect(lane.address)
            .await
            .map_err(|_| HarnessError("cannot open stalled server handshake"))?;
        client
            .write_all(client_hello)
            .await
            .map_err(|_| HarnessError("cannot publish captured ClientHello"))?;
        raw_clients.push(client);
    }
    let mut server_handshakes = tokio::task::JoinSet::new();
    for index in 0..channels {
        let lane = Arc::clone(&lanes[index % lanes.len()]);
        let handshake = accept_server_handshake(&lane, &NeverCancelled)
            .await
            .map_err(|_| HarnessError("stalled server handshake was not admitted"))?;
        server_handshakes.spawn(async move {
            handshake
                .establish(&NeverCancelled)
                .await
                .map(|_| ())
                .map_err(|_| HarnessError("stalled server handshake ended before release"))
        });
    }
    let server_handshaking = wait_for_snapshot(
        connector,
        lanes,
        channels as u64,
        channels as u64,
        |snapshot| {
            snapshot.client_connecting_channels == 0
                && snapshot.server_connecting_channels == channels as u64
                && snapshot.active_channels == 0
        },
    )
    .await?;
    evidence.publish(control_dir, "server_handshaking", server_handshaking)?;
    publish_new(control_dir, "server-handshaking-ready", b"")?;
    wait_for_control(control_dir, "continue-client-handshaking").await?;
    evidence.publish(control_dir, "enter_client_handshaking", server_handshaking)?;
    drop(raw_clients);
    while let Some(result) = server_handshakes.join_next().await {
        if result
            .map_err(|_| HarnessError("stalled server handshake task failed"))?
            .is_ok()
        {
            return Err(HarnessError(
                "stalled server handshake unexpectedly succeeded",
            ));
        }
    }
    wait_for_snapshot(connector, lanes, 0, 0, |snapshot| {
        snapshot.connecting_channels == 0 && snapshot.active_channels == 0
    })
    .await?;
    Ok(())
}

fn parse_args() -> HarnessResult<(usize, PathBuf)> {
    let mut arguments = std::env::args_os();
    let _program = arguments.next();
    let mut channels = None;
    let mut control_dir = None;
    while let Some(argument) = arguments.next() {
        if argument == "--channels" {
            let value = arguments
                .next()
                .ok_or(HarnessError("missing --channels value"))?;
            let parsed = value
                .to_str()
                .ok_or(HarnessError("invalid --channels value"))?
                .parse::<usize>()
                .map_err(|_| HarnessError("invalid --channels value"))?;
            if channels.replace(parsed).is_some() {
                return Err(HarnessError("duplicate --channels option"));
            }
        } else if argument == "--control-dir" {
            let value = arguments
                .next()
                .ok_or(HarnessError("missing --control-dir value"))?;
            if control_dir.replace(PathBuf::from(value)).is_some() {
                return Err(HarnessError("duplicate --control-dir option"));
            }
        } else {
            return Err(HarnessError("unsupported measurement option"));
        }
    }
    let channels = channels.ok_or(HarnessError("missing --channels option"))?;
    if !SUPPORTED_LOADS.contains(&channels) {
        return Err(HarnessError("unsupported channel load"));
    }
    let control_dir = control_dir.ok_or(HarnessError("missing --control-dir option"))?;
    if !control_dir.is_absolute() {
        return Err(HarnessError("control directory must be absolute"));
    }
    let metadata = fs::symlink_metadata(&control_dir)
        .map_err(|_| HarnessError("cannot inspect control directory"))?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(HarnessError("control directory must be a real directory"));
    }
    Ok((channels, control_dir))
}

fn load_pki() -> HarnessResult<Pki> {
    let fixture: Fixture =
        serde_json::from_str(FIXTURE).map_err(|_| HarnessError("invalid TLS fixture JSON"))?;
    let decode = |value: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(value)
            .map_err(|_| HarnessError("invalid TLS fixture encoding"))
    };
    let trust_generation = TlsTrustGeneration::new(fixture.trust_generation)
        .map_err(|_| HarnessError("invalid trust generation"))?;
    let roots = fixture
        .trust_anchors_der_base64
        .iter()
        .map(|value| decode(value))
        .collect::<HarnessResult<Vec<_>>>()?;
    let trust = prepare_tls_client_trust_from_conformance_der(
        TlsClientTrustMode::Custom,
        trust_generation,
        &[],
        &roots,
    )
    .map_err(|_| HarnessError("invalid fixture trust"))?;
    Ok(Pki {
        server_name: fixture.server_name,
        identity_generation: TlsAccessFlowGeneration::new(fixture.identity_generation)
            .map_err(|_| HarnessError("invalid identity generation"))?,
        chain: fixture
            .certificate_chain_der_base64
            .iter()
            .map(|value| decode(value))
            .collect::<HarnessResult<Vec<_>>>()?,
        private_key: decode(&fixture.private_key_der_base64)?,
        trust,
    })
}

fn build_lane_inputs(pki: &Pki, addresses: &[String]) -> HarnessResult<Vec<LaneInputs>> {
    (0..lane_count())
        .map(|index| {
            let address = addresses
                .get(index)
                .cloned()
                .unwrap_or_else(|| "127.0.0.1:1".to_owned());
            Ok(LaneInputs {
                client: TlsAccessFlowClientEndpoint::new(
                    TlsAccessFlowAddress::parse(&address)
                        .map_err(|_| HarnessError("invalid client address"))?,
                    TlsAccessFlowServerName::parse(&pki.server_name)
                        .map_err(|_| HarnessError("invalid fixture server name"))?,
                    Arc::clone(&pki.trust),
                ),
                server: TlsAccessFlowServerIdentity::new(
                    pki.identity_generation,
                    TlsAccessFlowCertificateChain::new(pki.chain.clone())
                        .map_err(|_| HarnessError("invalid fixture certificate chain"))?,
                    TlsAccessFlowPrivateKey::new(pki.private_key.clone())
                        .map_err(|_| HarnessError("invalid fixture private key"))?,
                ),
            })
        })
        .collect()
}

fn replace_client_address(
    client: TlsAccessFlowClientEndpoint,
    address: std::net::SocketAddr,
    pki: &Pki,
) -> HarnessResult<TlsAccessFlowClientEndpoint> {
    drop(client);
    Ok(TlsAccessFlowClientEndpoint::new(
        TlsAccessFlowAddress::parse(&address.to_string())
            .map_err(|_| HarnessError("invalid listener address"))?,
        TlsAccessFlowServerName::parse(&pki.server_name)
            .map_err(|_| HarnessError("invalid fixture server name"))?,
        Arc::clone(&pki.trust),
    ))
}

fn lane_server_limits() -> HarnessResult<TlsAccessFlowServerLimits> {
    let max_channels = u16::try_from(MAX_CHANNELS_PER_LANE)
        .map_err(|_| HarnessError("channel limit does not fit server contract"))?;
    let per_source = TlsAccessFlowPerSourceLimits::new(max_channels, 100, 200, 1)
        .map_err(|_| HarnessError("invalid measurement per-source limits"))?;
    TlsAccessFlowServerLimits::new(max_channels, Some(per_source))
        .map_err(|_| HarnessError("invalid measurement server limits"))
}

fn calculate_projections(
    inputs: &[LaneInputs],
    lane_limits: TlsAccessFlowServerLimits,
) -> HarnessResult<Projections> {
    let first = inputs
        .first()
        .ok_or(HarnessError("measurement has no lanes"))?;
    let deltas = calculate_projection_deltas(first)?;
    let ceilings = calculate_projection_ceilings(inputs, lane_limits)?;
    let analytic_active_delta_bytes =
        checked_add(deltas.client_active_bytes, deltas.server_active_bytes)?;
    let analytic_connecting_delta_bytes = checked_add(
        deltas.client_connecting_bytes,
        deltas.server_connecting_bytes,
    )?;
    let projections = Projections {
        client_active_delta_bytes: deltas.client_active_bytes,
        server_active_delta_bytes: deltas.server_active_bytes,
        analytic_active_delta_bytes,
        analytic_fd_delta: deltas.descriptors,
        client_connecting_delta_bytes: deltas.client_connecting_bytes,
        server_connecting_delta_bytes: deltas.server_connecting_bytes,
        analytic_connecting_delta_bytes,
        analytic_owned_task_delta: deltas.tasks,
        analytic_permit_delta: deltas.permits,
        analytic_known_buffer_delta_bytes: deltas.known_buffer_bytes,
        projected_fd_ceiling: ceilings.descriptors,
        projected_owned_task_ceiling: ceilings.tasks,
        projected_permit_ceiling: ceilings.permits,
        projected_analytic_tls_ceiling_bytes: ceilings.analytic_tls_bytes,
        projected_known_buffer_ceiling_bytes: ceilings.known_buffer_bytes,
    };
    if [
        projections.client_active_delta_bytes,
        projections.server_active_delta_bytes,
        projections.analytic_active_delta_bytes,
        projections.analytic_fd_delta,
        projections.client_connecting_delta_bytes,
        projections.server_connecting_delta_bytes,
        projections.analytic_connecting_delta_bytes,
        projections.analytic_owned_task_delta,
        projections.analytic_permit_delta,
        projections.projected_fd_ceiling,
        projections.projected_owned_task_ceiling,
        projections.projected_permit_ceiling,
        projections.projected_analytic_tls_ceiling_bytes,
    ]
    .contains(&0)
    {
        return Err(HarnessError("resource projection contains zero"));
    }
    if projections.analytic_known_buffer_delta_bytes != 0
        || projections.projected_known_buffer_ceiling_bytes != 0
    {
        return Err(HarnessError(
            "explicit application buffer projection must remain exact",
        ));
    }
    Ok(projections)
}

fn calculate_projection_deltas(input: &LaneInputs) -> HarnessResult<ProjectionDeltas> {
    let client_one = project_tls_client_resources(&input.client, 1, 1)
        .map_err(|_| HarnessError("client resource projection failed"))?;
    let client_active_two = project_tls_client_resources(&input.client, 1, 2)
        .map_err(|_| HarnessError("client resource projection failed"))?;
    let client_connecting_two = project_tls_client_resources(&input.client, 2, 1)
        .map_err(|_| HarnessError("client resource projection failed"))?;

    let per_source = TlsAccessFlowPerSourceLimits::new(64, 100, 200, 1)
        .map_err(|_| HarnessError("server resource projection limit failed"))?;
    let server_one_limits = TlsAccessFlowServerLimits::new(1, Some(per_source))
        .map_err(|_| HarnessError("server resource projection limit failed"))?;
    let server_two_limits = TlsAccessFlowServerLimits::new(2, Some(per_source))
        .map_err(|_| HarnessError("server resource projection limit failed"))?;
    let server_one = project_tls_server_resources(&input.server, server_one_limits, 1)
        .map_err(|_| HarnessError("server resource projection failed"))?;
    let server_active_two = project_tls_server_resources(&input.server, server_one_limits, 2)
        .map_err(|_| HarnessError("server resource projection failed"))?;
    let server_connecting_two = project_tls_server_resources(&input.server, server_two_limits, 1)
        .map_err(|_| HarnessError("server resource projection failed"))?;
    let server_all_two = project_tls_server_resources(&input.server, server_two_limits, 2)
        .map_err(|_| HarnessError("server resource projection failed"))?;

    let client_active_bytes =
        checked_sub(client_active_two.total_bytes(), client_one.total_bytes())?;
    let server_active_bytes =
        checked_sub(server_active_two.total_bytes(), server_one.total_bytes())?;
    let client_connecting_bytes = checked_sub(
        client_connecting_two.connecting_bytes(),
        client_one.connecting_bytes(),
    )?;
    let server_connecting_bytes = checked_sub(
        server_connecting_two.connecting_bytes(),
        server_one.connecting_bytes(),
    )?;
    let descriptors = checked_add(
        checked_sub(client_active_two.descriptors(), client_one.descriptors())?,
        checked_sub(server_active_two.descriptors(), server_one.descriptors())?,
    )?;
    let tasks = checked_add(
        checked_sub(client_active_two.tasks(), client_one.tasks())?,
        checked_sub(server_active_two.tasks(), server_one.tasks())?,
    )?;
    let permits = checked_sub(server_all_two.permits(), server_one.permits())?;
    Ok(ProjectionDeltas {
        client_active_bytes,
        server_active_bytes,
        client_connecting_bytes,
        server_connecting_bytes,
        descriptors,
        tasks,
        permits,
        known_buffer_bytes: 0,
    })
}

fn calculate_projection_ceilings(
    inputs: &[LaneInputs],
    lane_limits: TlsAccessFlowServerLimits,
) -> HarnessResult<ProjectionCeilings> {
    let mut ceilings = ProjectionCeilings::default();
    for input in inputs {
        let client = project_tls_client_resources(
            &input.client,
            MAX_CHANNELS_PER_LANE,
            MAX_CHANNELS_PER_LANE,
        )
        .map_err(|_| HarnessError("client ceiling projection failed"))?;
        let server =
            project_tls_server_resources(&input.server, lane_limits, MAX_CHANNELS_PER_LANE)
                .map_err(|_| HarnessError("server ceiling projection failed"))?;
        accumulate_ceiling(&mut ceilings, client)?;
        accumulate_ceiling(&mut ceilings, server)?;
    }
    Ok(ceilings)
}

fn accumulate_ceiling(
    ceilings: &mut ProjectionCeilings,
    projection: TlsAccessFlowResourceProjection,
) -> HarnessResult<()> {
    ceilings.descriptors = checked_add(ceilings.descriptors, projection.descriptors())?;
    ceilings.tasks = checked_add(ceilings.tasks, projection.tasks())?;
    ceilings.permits = checked_add(ceilings.permits, projection.permits())?;
    ceilings.analytic_tls_bytes =
        checked_add(ceilings.analytic_tls_bytes, projection.total_bytes())?;
    Ok(())
}

async fn connect_client_channel(
    connector: TlsAccessFlowConnector,
    lane: Arc<Lane>,
) -> HarnessResult<TlsAccessFlowStream> {
    let cancellation = NeverCancelled;
    let mut stream = connector
        .connect(
            &lane.endpoint,
            AccessFlowConnectContext::new(Instant::now() + OPERATION_TIMEOUT, &cancellation),
        )
        .await
        .map_err(|_| HarnessError("client TLS connect failed"))?;
    let destination = AccessFlowDestination::new(Ipv4Addr::new(192, 0, 2, 1), DESTINATION_PORT)
        .map_err(|_| HarnessError("invalid Access Flow destination"))?;
    write_access_flow_preface(
        &mut stream,
        destination,
        &IdentityPresentation::Disabled,
        None,
    )
    .await
    .map_err(|_| HarnessError("client Access Flow preface failed"))?;
    Ok(stream)
}

async fn accept_server_handshake(
    lane: &Lane,
    cancellation: &dyn AccessCancellation,
) -> HarnessResult<TlsAccessFlowServerHandshake> {
    let mut listener = lane.listener.lock().await;
    lane.server
        .accept(&mut listener, cancellation)
        .await
        .map_err(|_| HarnessError("server TLS accept failed"))
}

async fn accept_server_channel(
    handshake: TlsAccessFlowServerHandshake,
    acceptor: Arc<AccessFlowAcceptor>,
) -> HarnessResult<PrefixedIo<TlsAccessFlowStream>> {
    let cancellation = NeverCancelled;
    let established = handshake
        .establish(&cancellation)
        .await
        .map_err(|_| HarnessError("server TLS accept failed"))?;
    Ok(acceptor
        .accept(
            established,
            Instant::now() + OPERATION_TIMEOUT,
            &cancellation,
            &AdmitMeasurementFlow,
        )
        .await
        .map_err(|_| HarnessError("server Access Flow admission failed"))?
        .into_parts()
        .io)
}

async fn drain_channels(
    mut clients: Vec<TlsAccessFlowStream>,
    mut servers: Vec<PrefixedIo<TlsAccessFlowStream>>,
) -> HarnessResult<()> {
    for client in &mut clients {
        client
            .shutdown()
            .await
            .map_err(|_| HarnessError("client TLS shutdown failed"))?;
    }
    for server in &mut servers {
        server
            .shutdown()
            .await
            .map_err(|_| HarnessError("server TLS shutdown failed"))?;
    }
    for client in &mut clients {
        let mut client_tail = Vec::new();
        client
            .read_to_end(&mut client_tail)
            .await
            .map_err(|_| HarnessError("client TLS drain failed"))?;
        if !client_tail.is_empty() {
            return Err(HarnessError("unexpected application bytes during drain"));
        }
    }
    for server in &mut servers {
        let mut server_tail = Vec::new();
        server
            .read_to_end(&mut server_tail)
            .await
            .map_err(|_| HarnessError("server TLS drain failed"))?;
        if !server_tail.is_empty() {
            return Err(HarnessError("unexpected application bytes during drain"));
        }
    }
    Ok(())
}

async fn wait_for_snapshot(
    connector: &TlsAccessFlowConnector,
    lanes: &[Arc<Lane>],
    harness_owned_tasks: u64,
    harness_peer_socket_count: u64,
    predicate: impl Fn(LogicalSnapshot) -> bool,
) -> HarnessResult<LogicalSnapshot> {
    tokio::time::timeout(OPERATION_TIMEOUT, async {
        loop {
            let current = snapshot(
                connector,
                lanes,
                harness_owned_tasks,
                harness_peer_socket_count,
            )?;
            if predicate(current) {
                return Ok(current);
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .map_err(|_| HarnessError("measurement state barrier timed out"))?
}

fn snapshot(
    connector: &TlsAccessFlowConnector,
    lanes: &[Arc<Lane>],
    harness_owned_tasks: u64,
    harness_peer_socket_count: u64,
) -> HarnessResult<LogicalSnapshot> {
    let client = connector.snapshot();
    let servers = lanes
        .iter()
        .map(|lane| lane.server.snapshot())
        .collect::<Vec<_>>();
    let server_connecting = checked_sum(servers.iter().map(|value| value.connecting_channels()))?;
    let server_active = checked_sum(servers.iter().map(|value| value.active_channels()))?;
    let client_connecting = client.connecting_channels();
    let client_active = client.active_channels();
    let adapter_owned_tasks = checked_add(
        client.owned_tasks(),
        checked_sum(servers.iter().map(|value| value.owned_tasks()))?,
    )?;
    let held_permits = checked_add(
        snapshot_held_permits(client)?,
        checked_sum(
            servers
                .iter()
                .copied()
                .map(snapshot_held_permits)
                .collect::<HarnessResult<Vec<_>>>()?,
        )?,
    )?;
    let known_buffer_bytes = checked_add(
        client.known_buffer_bytes(),
        checked_sum(servers.iter().map(|value| value.known_buffer_bytes()))?,
    )?;
    Ok(LogicalSnapshot {
        connecting_channels: client_connecting.max(server_connecting),
        active_channels: client_active.max(server_active),
        client_connecting_channels: client_connecting,
        server_connecting_channels: server_connecting,
        client_active_channels: client_active,
        server_active_channels: server_active,
        adapter_owned_tasks,
        harness_owned_tasks,
        harness_peer_socket_count,
        held_permits,
        known_buffer_bytes,
    })
}

fn snapshot_held_permits(snapshot: TlsAccessFlowAdapterSnapshot) -> HarnessResult<u64> {
    checked_sum([
        snapshot.held_global_permits(),
        snapshot.held_handshake_permits(),
        snapshot.held_preface_permits(),
        snapshot.held_source_permits(),
    ])
}

fn require_idle(snapshot: LogicalSnapshot) -> HarnessResult<()> {
    if snapshot.connecting_channels != 0
        || snapshot.active_channels != 0
        || snapshot.client_connecting_channels != 0
        || snapshot.server_connecting_channels != 0
        || snapshot.client_active_channels != 0
        || snapshot.server_active_channels != 0
        || snapshot.adapter_owned_tasks != 0
        || snapshot.harness_owned_tasks != 0
        || snapshot.harness_peer_socket_count != 0
        || snapshot.held_permits != 0
        || snapshot.known_buffer_bytes != 0
    {
        return Err(HarnessError("adapter did not start at idle baseline"));
    }
    Ok(())
}

fn checked_add(left: u64, right: u64) -> HarnessResult<u64> {
    left.checked_add(right)
        .ok_or(HarnessError("resource projection overflow"))
}

fn checked_sub(high: u64, low: u64) -> HarnessResult<u64> {
    high.checked_sub(low)
        .ok_or(HarnessError("resource projection underflow"))
}

fn checked_sum(values: impl IntoIterator<Item = u64>) -> HarnessResult<u64> {
    values.into_iter().try_fold(0, checked_add)
}

fn lane_count() -> usize {
    usize::try_from(LANE_COUNT).expect("lane count fits usize")
}

fn publish_new(control_dir: &Path, name: &str, content: &[u8]) -> HarnessResult<()> {
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(control_dir.join(name))
        .map_err(|_| HarnessError("cannot publish control file"))?;
    output
        .write_all(content)
        .and_then(|()| output.sync_all())
        .map_err(|_| HarnessError("cannot persist control file"))
}

fn publish_phase_descriptor(
    control_dir: &Path,
    phase_epoch: u64,
    phase: &str,
    snapshot: LogicalSnapshot,
) -> HarnessResult<()> {
    let temporary = control_dir.join("phase.tmp");
    let destination = control_dir.join("phase");
    {
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|_| HarnessError("cannot create phase update"))?;
        writeln!(
            output,
            "{phase_epoch}\t{phase}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            snapshot.connecting_channels,
            snapshot.active_channels,
            snapshot.client_connecting_channels,
            snapshot.server_connecting_channels,
            snapshot.client_active_channels,
            snapshot.server_active_channels,
            snapshot.adapter_owned_tasks,
            snapshot.harness_owned_tasks,
            snapshot.harness_peer_socket_count,
            snapshot.held_permits,
            snapshot.known_buffer_bytes,
        )
        .and_then(|()| output.sync_all())
        .map_err(|_| HarnessError("cannot persist phase update"))?;
    }
    fs::rename(&temporary, &destination).map_err(|_| HarnessError("cannot publish phase update"))
}

async fn wait_for_control(control_dir: &Path, name: &str) -> HarnessResult<()> {
    let deadline = Instant::now() + CONTROL_TIMEOUT;
    let path = control_dir.join(name);
    loop {
        match fs::symlink_metadata(&path) {
            Ok(metadata)
                if metadata.file_type().is_file() && !metadata.file_type().is_symlink() =>
            {
                return Ok(());
            }
            Ok(_) => return Err(HarnessError("control signal is not a regular file")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(HarnessError("cannot inspect control signal")),
        }
        if Instant::now() >= deadline {
            return Err(HarnessError("timed out waiting for control signal"));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
