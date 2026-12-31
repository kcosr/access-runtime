//! Shared harness: fixture corpus access, the three exerciser bindings
//! (embedded duplex, stdio child process, UDS child process), a raw framing
//! peer, and identifier rewrites that keep corpus vectors distinct per
//! session.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use access_processor_conformance::stdio::{
    EXIT_DISCONNECTED, EXIT_FAILED, EXIT_SHUTDOWN, serve_stdio,
};
use access_processor_conformance::{
    ClassPolicy, Diagnostics, Scenario, ScriptedProcessor, ShutdownSignal,
};
use access_processor_protocol::{
    Hello, Invocation, Message, ProtocolError, ProtocolErrorCode, SessionClass, SessionLimits,
    bounds, decode, encode,
};
use access_processor_sdk::{
    CallerConfig, CallerSession, SdkError, SessionEnd, connect, frame_limits, lane_for,
};
use access_rpc_session::{
    CorrelationId, Frame, FrameKind, Lane, SessionLimits as FrameLimits, UnchargedAdmission,
    read_frame, write_frame,
};
use serde_json::Value;
#[cfg(unix)]
use tokio::io::AsyncReadExt;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tokio::time::timeout;

pub const MAX: usize = bounds::MAX_METADATA_BYTES;
pub const STEP: Duration = Duration::from_secs(30);
pub const RECEIVER_ID: &str = "exerciser";
/// Largest filler region synthesized for a declared attachment total.
pub const FILLER_CEILING: u64 = 64 * 1024;

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn unique(prefix: &str) -> String {
    format!(
        "{prefix}_{}_{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::AcqRel)
    )
}

// ---- fixtures

pub fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/access-processor-protocol")
}

pub fn read_json(path: &Path) -> Value {
    let text = fs::read_to_string(path).unwrap_or_else(|_| panic!("read {}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|_| panic!("parse {}", path.display()))
}

pub fn vectors(message: &str) -> Vec<(String, Value)> {
    let directory = fixture_root().join("vectors").join(message);
    let mut files: Vec<PathBuf> = fs::read_dir(&directory)
        .expect("vector directory")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|path| {
            let doc = read_json(&path);
            let name = doc["name"].as_str().expect("name").to_owned();
            (name, doc)
        })
        .collect()
}

pub fn vector(message: &str, name: &str) -> Value {
    read_json(&fixture_root().join(format!("vectors/{message}/{name}.json")))
}

pub fn decode_value<T: Message>(value: &Value) -> Result<T, ProtocolError> {
    decode(&serde_json::to_vec(value).expect("serialize"), MAX)
}

pub fn expect_value<T: Message>(value: &Value) -> T {
    decode_value(value).expect("valid fixture value")
}

pub fn hex_decode(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
        .collect()
}

/// Metadata bytes of a vector: the raw text when present, else the JSON.
pub fn metadata_bytes(doc: &Value) -> Vec<u8> {
    match doc.get("metadata_text") {
        Some(text) => text.as_str().expect("text").as_bytes().to_vec(),
        None => serde_json::to_vec(&doc["metadata"]).expect("serialize"),
    }
}

/// Raw attachment region for an invocation document: the vector's region
/// when present, otherwise filler of the declared total (capped).
pub fn region_for(doc: &Value, metadata: &Value) -> Vec<u8> {
    if let Some(hex) = doc.get("attachments_hex").and_then(Value::as_str) {
        return hex_decode(hex);
    }
    let total: u64 = metadata["attachments"].as_array().map_or(0, |descriptors| {
        descriptors
            .iter()
            .filter_map(|descriptor| descriptor["length"].as_u64())
            .sum()
    });
    if total > FILLER_CEILING {
        return Vec::new();
    }
    vec![b'a'; usize::try_from(total).expect("length")]
}

pub fn filler_for(invocation: &Invocation) -> Vec<u8> {
    let total: u64 = invocation
        .attachments
        .iter()
        .map(|descriptor| descriptor.length)
        .sum();
    vec![b'a'; usize::try_from(total).expect("length")]
}

pub fn corpus_limits() -> SessionLimits {
    expect_value::<Hello>(&vector("hello", "active-full")["metadata"]).limits
}

pub fn active_hello_json() -> Value {
    let mut hello = vector("invoke", "active-http-request-unit")["context"]["hello"].clone();
    let binding = hello["bindings"]
        .as_array_mut()
        .and_then(|bindings| {
            bindings
                .iter_mut()
                .find(|binding| binding["id"] == "usage-policy")
        })
        .expect("active fixture contains usage-policy binding");
    binding["profile_selection"] =
        serde_json::json!({"kind":"exact", "profile":"openai.responses.request@1"});
    binding["selected_headers"] = serde_json::json!(["content-type", "host"]);
    hello
}

pub fn active_hello_for(invocation: &Invocation) -> Value {
    let mut hello = active_hello_json();
    let binding = hello["bindings"]
        .as_array_mut()
        .and_then(|bindings| {
            bindings
                .iter_mut()
                .find(|binding| binding["id"] == invocation.binding_id)
        })
        .expect("active fixture contains invocation binding");
    if let Some(profile) = invocation
        .payload
        .content()
        .and_then(|content| content.payload_profile.as_deref())
    {
        binding["profile_selection"] = serde_json::json!({"kind":"exact", "profile":profile});
    } else {
        binding["profile_selection"] = serde_json::json!({"kind":"unprofiled"});
    }
    let mut headers: Vec<String> = match &invocation.payload {
        access_processor_protocol::Payload::HttpRequest(payload) => payload
            .headers
            .iter()
            .chain(&payload.trailers)
            .map(|(name, _)| name.clone())
            .collect(),
        access_processor_protocol::Payload::HttpResponse(payload) => payload
            .headers
            .iter()
            .chain(&payload.trailers)
            .map(|(name, _)| name.clone())
            .collect(),
        _ => Vec::new(),
    };
    headers.sort_unstable();
    headers.dedup();
    binding["selected_headers"] = serde_json::to_value(headers).expect("header names serialize");
    hello
}

pub fn observe_hello_json() -> Value {
    vector("invoke", "observe-http-request-head")["context"]["hello"].clone()
}

/// Gives a hello a fresh family and physical identifier.
pub fn fresh_hello(mut hello: Value) -> Value {
    hello["session"]["family_id"] = Value::from(unique("fam"));
    hello["session"]["physical_id"] = Value::from(unique("phys"));
    hello
}

/// Gives a hello a fresh physical identifier only (a reconnect).
pub fn reconnect_hello(mut hello: Value) -> Value {
    hello["session"]["physical_id"] = Value::from(unique("phys"));
    hello
}

pub fn set_string(value: &mut Value, field: &str, text: &str) {
    value[field] = Value::from(text);
}

/// Every protocol error class the corpus vocabulary names.
pub fn error_classes() -> BTreeMap<&'static str, ProtocolError> {
    use ProtocolError as E;
    [
        E::MetadataTooLarge,
        E::InvalidJson,
        E::DuplicateKey,
        E::UnknownField,
        E::MissingField,
        E::UnknownDiscriminant,
        E::InvalidValue,
        E::WrongMessageType,
        E::UnsupportedVersion,
        E::InvalidIdentifier,
        E::InvalidCode,
        E::InvalidHeader,
        E::InvalidCheckedValue,
        E::LimitExceeded,
        E::DuplicateEntry,
        E::InvalidLimits,
        E::InvalidBinding,
        E::FeatureMismatch,
        E::InvalidNegotiation,
        E::LimitNotCovered,
        E::ContractMismatch,
        E::InvalidInvocation,
        E::PayloadEventMismatch,
        E::InvalidStage,
        E::InvalidView,
        E::UnknownBinding,
        E::CapabilityElevation,
        E::InvalidAttachment,
        E::AttachmentLengthMismatch,
        E::AttachmentLimitExceeded,
        E::InvalidResult,
        E::IdentityMismatch,
        E::StaleRevision,
        E::WrongResultClass,
        E::InvalidPrepared,
        E::InvalidCoverage,
        E::InvalidSynthetic,
        E::InvalidText,
        E::InvalidFinalization,
        E::EncodingFailed,
    ]
    .into_iter()
    .map(|error| (error.class(), error))
    .collect()
}

pub fn expected_error(doc: &Value) -> ProtocolError {
    let class = doc["expected_error"].as_str().expect("expected_error");
    *error_classes()
        .get(class)
        .unwrap_or_else(|| panic!("unknown error class {class}"))
}

pub fn expected_code(doc: &Value) -> ProtocolErrorCode {
    ProtocolErrorCode::from(expected_error(doc))
}

// ---- private temporary directory

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(unique("apc"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("temp dir");
        }
        #[cfg(not(unix))]
        fs::create_dir(&path).expect("temp dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path.join(name);
        fs::write(&path, bytes).expect("write");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ---- scenario helpers

pub fn base_scenario() -> Scenario {
    Scenario::permissive(RECEIVER_ID, corpus_limits())
}

// ---- streams and raw peer

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub type BoxStream = Box<dyn Stream>;

pub struct RawPeer {
    stream: BoxStream,
    lane: Lane,
    limits: FrameLimits,
}

impl RawPeer {
    pub fn new(stream: BoxStream, lane: Lane, limits: SessionLimits) -> Self {
        Self {
            stream,
            lane,
            limits: frame_limits(&limits).expect("frame limits"),
        }
    }

    pub async fn write(
        &mut self,
        kind: FrameKind,
        correlation: Option<CorrelationId>,
        metadata: Vec<u8>,
        attachments: Vec<u8>,
    ) {
        let frame = Frame::new(
            kind,
            self.lane,
            correlation,
            metadata,
            attachments,
            self.limits,
        )
        .expect("frame");
        write_frame(&mut self.stream, &frame, self.limits)
            .await
            .expect("write");
    }

    /// Reads the next frame; `None` on EOF or framing failure.
    pub async fn read(&mut self) -> Option<Frame> {
        timeout(
            STEP,
            read_frame(
                &mut self.stream,
                self.lane,
                self.limits,
                &mut UnchargedAdmission,
            ),
        )
        .await
        .expect("raw read within budget")
        .ok()
        .flatten()
    }

    /// Reads frames until a `protocol_error`, returning its code.
    pub async fn read_protocol_error(&mut self) -> Option<ProtocolErrorCode> {
        while let Some(frame) = self.read().await {
            if frame.header().kind() == FrameKind::ProtocolError {
                let report: access_processor_protocol::ProtocolErrorMessage = frame
                    .expose_metadata(|metadata| decode(metadata, MAX))
                    .expect("protocol error decodes");
                assert!(report.fatal, "receiver protocol errors are fatal");
                return Some(report.code);
            }
        }
        None
    }

    /// Writes a hello and returns the acknowledgement frame kind.
    pub async fn hello(&mut self, metadata: Vec<u8>) -> Option<Frame> {
        self.write(FrameKind::Hello, None, metadata, Vec::new())
            .await;
        self.read().await
    }
}

pub fn decode_frame<T: Message>(frame: &Frame) -> T {
    frame
        .expose_metadata(|metadata| decode(metadata, MAX))
        .expect("frame metadata")
}

// ---- bindings

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum Binding {
    Embedded,
    Stdio,
    #[cfg(unix)]
    Uds,
}

impl Binding {
    #[cfg(unix)]
    pub const ALL: [Self; 3] = [Self::Embedded, Self::Stdio, Self::Uds];

    #[cfg(not(unix))]
    pub const ALL: [Self; 2] = [Self::Embedded, Self::Stdio];

    pub fn supports(self, class: SessionClass) -> bool {
        self != Self::Stdio || class == SessionClass::Active
    }
}

struct ChildHandle {
    child: Child,
    stderr: Arc<Mutex<Vec<String>>>,
    drain: JoinHandle<std::io::Result<()>>,
    allow_failed_exit: bool,
}

fn spawn_child(binary: &str, arguments: &[&std::ffi::OsStr]) -> (ChildHandle, BoxStream) {
    let mut child = Command::new(binary)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn exerciser");
    let stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let drain = tokio::spawn(async move {
        let mut reader = BufReader::new(stderr).lines();
        while let Some(line) = reader.next_line().await? {
            sink.lock()
                .map_err(|_| std::io::Error::other("stderr sink poisoned"))?
                .push(line);
        }
        Ok(())
    });
    (
        ChildHandle {
            child,
            stderr: lines,
            drain,
            allow_failed_exit: false,
        },
        Box::new(tokio::io::join(stdout, stdin)),
    )
}

/// Every stderr line must be a metadata-only diagnostic record.
pub fn assert_metadata_only(lines: &[String]) {
    for line in lines {
        let mut parts = line.split(' ');
        let category = parts.next().unwrap_or_default();
        let detail = parts.next().unwrap_or_default();
        let count = parts.next();
        let token = |text: &str| {
            !text.is_empty()
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        };
        let count_ok = count.is_none_or(|count| {
            count
                .strip_prefix("count=")
                .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
        });
        assert!(
            token(category) && token(detail) && count_ok && parts.next().is_none(),
            "stderr line is not a metadata-only record: {line:?}"
        );
    }
}

pub struct Exerciser {
    binding: Binding,
    scenario_path: Option<PathBuf>,
    dir: Option<TempDir>,
    processor: Option<Arc<ScriptedProcessor>>,
    signal: ShutdownSignal,
    sessions: Vec<JoinHandle<Result<SessionEnd, SdkError>>>,
    children: Vec<ChildHandle>,
    #[cfg(unix)]
    uds: Option<(ChildHandle, tokio::process::ChildStdin, PathBuf)>,
}

impl Exerciser {
    pub async fn start(binding: Binding, scenario: Scenario) -> Self {
        scenario.validate().expect("scenario");
        let mut exerciser = Self {
            binding,
            scenario_path: None,
            dir: None,
            processor: None,
            signal: ShutdownSignal::new(),
            sessions: Vec::new(),
            children: Vec::new(),
            #[cfg(unix)]
            uds: None,
        };
        match binding {
            Binding::Embedded => {
                exerciser.processor = Some(
                    ScriptedProcessor::new(
                        scenario,
                        ClassPolicy::Any,
                        Arc::new(Diagnostics::disabled()),
                    )
                    .expect("processor"),
                );
            }
            Binding::Stdio => {
                let dir = TempDir::new();
                let path = dir.write(
                    "scenario.json",
                    &serde_json::to_vec(&scenario).expect("scenario json"),
                );
                exerciser.scenario_path = Some(path);
                exerciser.dir = Some(dir);
            }
            #[cfg(unix)]
            Binding::Uds => {
                let dir = TempDir::new();
                let path = dir.write(
                    "scenario.json",
                    &serde_json::to_vec(&scenario).expect("scenario json"),
                );
                let socket_dir = dir.path().join("sock");
                let mut child = Command::new(env!("CARGO_BIN_EXE_processor-exerciser-uds"))
                    .arg("--scenario")
                    .arg(&path)
                    .arg("--socket-dir")
                    .arg(&socket_dir)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                    .expect("spawn uds exerciser");
                let stdin = child.stdin.take().expect("stdin");
                let mut stdout = child.stdout.take().expect("stdout");
                let stderr = child.stderr.take().expect("stderr");
                let lines = Arc::new(Mutex::new(Vec::new()));
                let sink = Arc::clone(&lines);
                let drain = tokio::spawn(async move {
                    let mut reader = BufReader::new(stderr).lines();
                    while let Some(line) = reader.next_line().await? {
                        sink.lock()
                            .map_err(|_| std::io::Error::other("stderr sink poisoned"))?
                            .push(line);
                    }
                    Ok(())
                });
                let mut ready = [0_u8; 6];
                timeout(STEP, stdout.read_exact(&mut ready))
                    .await
                    .expect("ready within budget")
                    .expect("ready line");
                assert_eq!(&ready, b"ready\n");
                let socket = socket_dir.join(access_processor_conformance::uds::SOCKET_NAME);
                exerciser.uds = Some((
                    ChildHandle {
                        child,
                        stderr: lines,
                        drain,
                        allow_failed_exit: false,
                    },
                    stdin,
                    socket,
                ));
                exerciser.scenario_path = Some(path);
                exerciser.dir = Some(dir);
            }
        }
        exerciser
    }

    pub fn binding(&self) -> Binding {
        self.binding
    }

    /// Returns every stderr line collected from child processes so far.
    pub async fn stderr_lines(&mut self) -> Vec<String> {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut lines = Vec::new();
        for child in &self.children {
            lines.extend(child.stderr.lock().unwrap().iter().cloned());
        }
        #[cfg(unix)]
        {
            if let Some((child, _, _)) = &self.uds {
                lines.extend(child.stderr.lock().unwrap().iter().cloned());
            }
        }
        lines
    }

    pub fn processor(&self) -> Option<&Arc<ScriptedProcessor>> {
        self.processor.as_ref()
    }

    /// Marks the most recently spawned stdio child as an intentional fatal
    /// protocol/session case whose documented `EXIT_FAILED` is expected.
    pub fn expect_current_stdio_failure(&mut self) {
        if self.binding == Binding::Stdio {
            self.children
                .last_mut()
                .expect("stdio child was spawned")
                .allow_failed_exit = true;
        }
    }

    #[cfg(unix)]
    pub fn socket_path(&self) -> Option<&Path> {
        self.uds.as_ref().map(|(_, _, path)| path.as_path())
    }

    /// Opens one physical stream to the exerciser (a new child for stdio).
    pub async fn stream(&mut self) -> BoxStream {
        match self.binding {
            Binding::Embedded => {
                let (near, far) = tokio::io::duplex(1 << 20);
                let (reader, writer) = tokio::io::split(far);
                let processor = Arc::clone(self.processor.as_ref().expect("processor"));
                let signal = self.signal.clone();
                self.sessions.push(tokio::spawn(async move {
                    serve_stdio(reader, writer, processor, &signal).await
                }));
                Box::new(near)
            }
            Binding::Stdio => {
                let path = self.scenario_path.clone().expect("scenario path");
                let (child, stream) = spawn_child(
                    env!("CARGO_BIN_EXE_processor-exerciser-stdio"),
                    &[std::ffi::OsStr::new("--scenario"), path.as_os_str()],
                );
                self.children.push(child);
                stream
            }
            #[cfg(unix)]
            Binding::Uds => {
                let path = self.socket_path().expect("socket path").to_path_buf();
                let stream = timeout(STEP, tokio::net::UnixStream::connect(path))
                    .await
                    .expect("connect within budget")
                    .expect("unix connect");
                Box::new(stream)
            }
        }
    }

    /// Connects an SDK caller session.
    pub async fn connect(
        &mut self,
        hello: Hello,
        configure: impl FnOnce(CallerConfig) -> CallerConfig,
    ) -> Result<CallerSession, SdkError> {
        let stream = self.stream().await;
        let config = configure(CallerConfig::new(hello).expect("hello"));
        let outcome = timeout(STEP, connect(stream, config))
            .await
            .expect("handshake within budget");
        if outcome.is_err() && self.binding == Binding::Stdio {
            self.children
                .last_mut()
                .expect("stdio child was spawned")
                .allow_failed_exit = true;
        }
        outcome
    }

    /// Connects, retrying a bounded number of times while the receiver may
    /// still be releasing a just-closed session of the same family.
    pub async fn connect_retry(
        &mut self,
        hello: Hello,
        configure: impl Fn(CallerConfig) -> CallerConfig,
    ) -> Result<CallerSession, SdkError> {
        let mut last = Err(SdkError::Closed);
        for _ in 0..200 {
            last = self.connect(hello.clone(), &configure).await;
            match last {
                Err(SdkError::PeerProtocolError(ProtocolErrorCode::InvalidHandshake)) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                _ => return last,
            }
        }
        last
    }

    /// Opens a raw framing peer on a fresh stream.
    pub async fn raw(&mut self, class: SessionClass, limits: SessionLimits) -> RawPeer {
        let stream = self.stream().await;
        if self.binding == Binding::Stdio {
            // Raw peers intentionally exercise fatal receiver-side vectors;
            // the runner asserts the exact protocol outcome before stop.
            self.children
                .last_mut()
                .expect("stdio child was spawned")
                .allow_failed_exit = true;
        }
        RawPeer::new(stream, lane_for(class), limits)
    }

    /// Stops the exerciser, waiting for children and checking diagnostics.
    pub async fn stop(mut self) {
        self.signal.cancel();
        for session in self.sessions.drain(..) {
            let _session_end = timeout(STEP, session)
                .await
                .expect("embedded session exits within budget")
                .expect("embedded session task completes");
            // Raw negative vectors deliberately terminate embedded sessions
            // with a protocol error; their exact classification is asserted
            // by the vector runner before shutdown. Stop only owns bounded
            // task supervision here.
        }
        for mut child in self.children.drain(..) {
            let status = timeout(STEP, child.child.wait())
                .await
                .expect("stdio exerciser exits within budget")
                .expect("wait for stdio exerciser");
            let code = status
                .code()
                .unwrap_or_else(|| panic!("stdio exerciser terminated by signal: {status}"));
            assert!(
                code == EXIT_SHUTDOWN
                    || code == EXIT_DISCONNECTED
                    || (child.allow_failed_exit && code == EXIT_FAILED),
                "unexpected stdio exerciser exit status {status}"
            );
            timeout(STEP, child.drain)
                .await
                .expect("stdio stderr drain exits within budget")
                .expect("stdio stderr task completes")
                .expect("stdio stderr drains cleanly");
            assert_metadata_only(&child.stderr.lock().unwrap());
        }
        #[cfg(unix)]
        {
            if let Some((mut child, stdin, _)) = self.uds.take() {
                drop(stdin);
                let status = timeout(STEP, child.child.wait())
                    .await
                    .expect("uds exerciser exits after stdin EOF")
                    .expect("wait");
                assert!(status.success(), "uds exerciser exit status {status}");
                timeout(STEP, child.drain)
                    .await
                    .expect("uds stderr drain exits within budget")
                    .expect("uds stderr task completes")
                    .expect("uds stderr drains cleanly");
                assert_metadata_only(&child.stderr.lock().unwrap());
            }
        }
    }
}

/// Encodes a message at the corpus bound.
pub fn encode_max<T: Message>(message: &T) -> Vec<u8> {
    encode(message, MAX).expect("encode")
}

/// Runs `future` within the step budget.
pub async fn within<F: std::future::Future>(future: F) -> F::Output {
    timeout(STEP, future).await.expect("step within budget")
}
