mod capacity;

use capacity::{
    publish_capacity_payload, relay_capacity_control, relay_capacity_message,
    write_capacity_control,
};

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering as AtomicOrdering};
use std::task::{Context, Poll};
use std::time::Duration;

use flate2::{Decompress, FlushDecompress};
use http_access_redaction::{
    BufferFailure, PayloadClass, ProfileRepresentation, RedactionBody, RedactionBufferContext,
    RedactionError, RedactionExactBytes, RedactionMatcherScratch, RedactionOutput,
    RedactionProfile, UnsupportedWebSocketExtensions,
};
use http_access_types::{HeaderField, UpgradeProtocol};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zeroize::Zeroizing;

use crate::publication_fence::{PublicationFence, SharedPublicationFence};
use crate::upgrade_message::PostPublication;
use crate::upgrade_runtime::{
    UpgradeActivity, UpgradeAdmissionDenial, UpgradeAdmissionObserver,
    UpgradeMatcherScratchStorage, UpgradeMessageAccounting, UpgradeRelayPair,
    UpgradeResourceAdmission, UpgradeTerminalCause, UpgradeWireArena, UpgradedStreamSnapshot,
    WEBSOCKET_INFLATE_STATE_BYTES, allocate_initialized,
};
use crate::{
    ForwardingCancellation, UpgradeMessageBinding, UpgradeMessageContent, UpgradeMessageDecision,
    UpgradeMessageDirection, UpgradeMessageFailureAction, UpgradeMessageObservation,
    UpgradeMessageObservationGap, UpgradeMessageObservationGapReason,
    UpgradeMessageObservationView, UpgradeMessageObservations, UpgradeMessageProcessing,
    UpgradeMessageReplacement, UpgradeSyntheticAfter, UpgradeSyntheticMessages,
};

const SEC_WEBSOCKET_EXTENSIONS: &str = "sec-websocket-extensions";
const CLOSE_PROTOCOL_ERROR: u16 = 1002;
const CLOSE_NORMAL: u16 = 1000;
const CLOSE_POLICY_VIOLATION: u16 = 1008;
const CLOSE_MESSAGE_TOO_BIG: u16 = 1009;
const CLOSE_TRY_AGAIN_LATER: u16 = 1013;
const CLOSE_INVALID_PAYLOAD: u16 = 1007;
const CLOSE_INTERNAL_ERROR: u16 = 1011;
const MAX_HELD_SUCCESSOR_FRAMES: usize = 64;
const RESOURCE_CLOSE_GRACE: Duration = Duration::from_millis(100);
const DEFLATE_TAIL: [u8; 4] = [0x00, 0x00, 0xff, 0xff];

/// Direction of one logical WebSocket message offered to capture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpgradeCaptureDirection {
    /// A client message being sent to the upstream server.
    ClientToUpstream,
    /// An upstream-server message being sent to the client.
    UpstreamToClient,
}

/// Capture-safe facts for one logical WebSocket message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UpgradeCaptureMessage {
    direction: UpgradeCaptureDirection,
    class: PayloadClass,
    compressed: bool,
    sequence: u64,
    deflate_context_takeover: bool,
    deflate_window_bits: Option<u8>,
}

/// Terminal state of one admitted logical WebSocket message capture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpgradeCaptureCompletion {
    /// The logical message reached normal relay completion after final-frame processing.
    Complete,
    /// The relay ended or rejected the message before normal logical-message completion.
    Incomplete,
}

impl UpgradeCaptureMessage {
    /// Returns the direction of the message.
    #[must_use]
    pub const fn direction(self) -> UpgradeCaptureDirection {
        self.direction
    }

    /// Returns the checked text/binary payload class.
    #[must_use]
    pub const fn class(self) -> PayloadClass {
        self.class
    }

    /// Reports whether the encoded message uses negotiated per-message deflate.
    #[must_use]
    pub const fn compressed(self) -> bool {
        self.compressed
    }

    /// Zero-based message-start sequence within this direction of the connection.
    ///
    /// Unadmitted messages and invalid framing consume sequence values. A gap
    /// means a stateful capture decoder must treat its compression context as lost.
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    /// Whether this direction negotiated deflate dictionary reuse across messages.
    ///
    /// This is a negotiation fact, including on uncompressed messages. Capture
    /// must not decode a later compressed message from a missing dictionary.
    #[must_use]
    pub const fn deflate_context_takeover(self) -> bool {
        self.deflate_context_takeover
    }

    /// Negotiated deflate window size for this direction, or `None` without deflate.
    #[must_use]
    pub const fn deflate_window_bits(self) -> Option<u8> {
        self.deflate_window_bits
    }
}

/// One capture-owned, nonblocking attempt for a logical WebSocket message.
///
/// Shared relay code supplies encoded, already-unmasked fragments. Returning
/// `false` asks the relay to call `omit_body` exactly once and permanently stop
/// body callbacks without affecting the wire path. The relay retains the
/// attempt until it can report whether the logical message completed, allowing
/// the product to submit metadata even when the body is incomplete or
/// unavailable.
pub trait UpgradeCaptureAttempt: Send {
    /// Permanently omits this message's body while retaining metadata submission.
    fn omit_body(&mut self);

    /// Attempts to begin one logical-message frame with its declared encoded length.
    fn try_begin_frame(&mut self, encoded_payload_bytes: usize) -> bool;

    /// Copies one encoded, already-unmasked fragment into capture-owned storage.
    fn try_push_fragment(&mut self, fragment: &[u8]) -> bool;

    /// Completes and nonblockingly submits the admitted logical message.
    fn finish(self: Box<Self>, completion: UpgradeCaptureCompletion);
}

/// Product adapter that attempts capture admission at message boundaries.
pub trait UpgradeCaptureFactory: Send + Sync {
    /// Attempts synchronous capture admission for one logical message.
    fn try_begin(&self, message: UpgradeCaptureMessage) -> Option<Box<dyn UpgradeCaptureAttempt>>;
}

#[derive(Clone)]
struct UpgradeCaptureContext {
    factory: Arc<dyn UpgradeCaptureFactory>,
}

impl UpgradeCaptureContext {
    fn new(factory: Arc<dyn UpgradeCaptureFactory>) -> Self {
        Self { factory }
    }

    fn begin_message(
        &self,
        direction: WebSocketDirection,
        compressed: bool,
        class: PayloadClass,
        sequence: u64,
        negotiation: WebSocketNegotiation,
    ) -> Option<WebSocketMessageCapture> {
        self.factory
            .try_begin(UpgradeCaptureMessage {
                direction: direction.into(),
                class,
                compressed,
                sequence,
                deflate_context_takeover: negotiation.context_takeover(direction),
                deflate_window_bits: negotiation.window_bits(direction),
            })
            .map(|attempt| WebSocketMessageCapture {
                attempt: Some(attempt),
                body_available: true,
            })
    }
}

struct WebSocketMessageCapture {
    attempt: Option<Box<dyn UpgradeCaptureAttempt>>,
    body_available: bool,
}

#[derive(Clone)]
struct UpgradeMessageContext(Arc<UpgradeMessageProcessing>);

impl UpgradeMessageContext {
    fn new(processing: UpgradeMessageProcessing) -> Self {
        Self(Arc::new(processing))
    }

    fn limits(&self) -> crate::UpgradeMessageLimits {
        self.0.limits()
    }

    fn binding(&self, direction: UpgradeMessageDirection) -> Option<&UpgradeMessageBinding> {
        match self.0.direction(direction) {
            Some(bound) => Some(bound.binding()),
            None => None,
        }
    }

    fn capacity_skipped(
        &self,
        direction: UpgradeMessageDirection,
        sequence: u64,
        revision: u64,
        denial: UpgradeAdmissionDenial,
    ) {
        if let Some(bound) = self.0.direction(direction) {
            bound
                .hook()
                .capacity_skipped(direction, sequence, revision, denial);
        }
    }

    fn observe_peer(
        &self,
        direction: UpgradeMessageDirection,
        class: PayloadClass,
        compressed: bool,
        sequence: u64,
        revision: u64,
        payload: &[u8],
    ) {
        let Some(bound) = self.0.direction(direction) else {
            return;
        };
        bound.hook().try_observe(
            self.0
                .peer_message(direction, class, compressed, sequence, revision, payload),
        );
    }

    fn observe_effective(
        &self,
        direction: UpgradeMessageDirection,
        class: PayloadClass,
        sequence: u64,
        revision: u64,
        payload: &[u8],
    ) -> Option<Box<dyn PublicationFence>> {
        let bound = self.0.direction(direction)?;
        bound.hook().try_observe_effective(
            self.0
                .peer_message(direction, class, false, sequence, revision, payload),
        )
    }

    /// Builds the hook invocation for one complete message.
    ///
    /// The returned future borrows the presented revision and the hold's
    /// cancellation; dropping it cancels the invocation.
    #[allow(clippy::too_many_arguments)]
    fn process<'a>(
        &'a self,
        cancellation: &'a ForwardingCancellation,
        direction: UpgradeMessageDirection,
        class: PayloadClass,
        compressed: bool,
        sequence: u64,
        revision: u64,
        payload: &'a [u8],
        admission: &ProtectedMessageAdmission,
        max_message_bytes: usize,
    ) -> crate::BoxFuture<'a, UpgradeMessageDecision> {
        let bound = self
            .0
            .direction(direction)
            .expect("processing is invoked only for a bound direction");
        let control = self
            .0
            .control(
                direction,
                cancellation,
                Arc::new(UpgradePayloadAccounting(admission.clone())),
                crate::upgrade_message::UpgradeReplacementValidation {
                    revision,
                    class,
                    max_message_bytes,
                    grant: bound.binding().replacement(),
                },
            )
            .expect("bound direction supplies control");
        let message = self
            .0
            .peer_message(direction, class, compressed, sequence, revision, payload);
        bound.hook().process(control, message)
    }

    fn observe_synthetic(
        &self,
        class: PayloadClass,
        parent_sequence: u64,
        delivery_order: u64,
        payload: &[u8],
    ) {
        let Some(bound) = self.0.direction(UpgradeMessageDirection::ClientToUpstream) else {
            return;
        };
        if !bound.binding().observe_synthetic() {
            return;
        }
        bound.hook().try_observe(self.0.synthetic_message(
            class,
            parent_sequence,
            delivery_order,
            payload,
        ));
    }

    fn delivery_complete(
        &self,
        direction: UpgradeMessageDirection,
        sequence: u64,
        final_revision: u64,
        publication_state: crate::UpgradeMessagePublicationState,
        outcome: crate::UpgradeMessageDeliveryOutcome,
    ) {
        let Some(bound) = self.0.direction(direction) else {
            return;
        };
        bound
            .hook()
            .delivery_complete(crate::UpgradeMessageDeliveryCompletion::new(
                direction,
                sequence,
                final_revision,
                publication_state,
                outcome,
            ));
    }

    fn server_source_complete(&self, outcome: crate::ForwardingSourceOutcome) {
        let Some(bound) = self.0.direction(UpgradeMessageDirection::UpstreamToClient) else {
            return;
        };
        bound
            .hook()
            .source_complete(crate::UpgradeMessageSourceCompletion::server(outcome));
    }
}

/// Drop-safe, exactly-once completion of a bound server WebSocket source.
struct ServerMessageSourceCompletion {
    context: Option<UpgradeMessageContext>,
    outcome_override: Arc<AtomicU8>,
    completed: bool,
}

impl ServerMessageSourceCompletion {
    fn new(context: Option<UpgradeMessageContext>, outcome_override: Arc<AtomicU8>) -> Self {
        Self {
            context,
            outcome_override,
            completed: false,
        }
    }

    fn finish(&mut self, cause: UpgradeTerminalCause) {
        if self.completed {
            return;
        }
        let outcome = self.outcome(Some(cause));
        self.completed = true;
        if let Some(context) = self.context.as_ref() {
            context.server_source_complete(outcome);
        }
    }

    fn outcome(&self, cause: Option<UpgradeTerminalCause>) -> crate::ForwardingSourceOutcome {
        match self.outcome_override.load(AtomicOrdering::Acquire) {
            SERVER_SOURCE_POLICY_CANCELLED => crate::ForwardingSourceOutcome::PolicyCancelled,
            SERVER_SOURCE_TRUNCATED => crate::ForwardingSourceOutcome::Truncated,
            SERVER_SOURCE_TRANSPORT_FAILURE => crate::ForwardingSourceOutcome::TransportFailure,
            _ => match cause {
                None => crate::ForwardingSourceOutcome::PolicyCancelled,
                Some(cause) => match cause {
                    UpgradeTerminalCause::PeerClosed => crate::ForwardingSourceOutcome::Complete,
                    UpgradeTerminalCause::Shutdown
                    | UpgradeTerminalCause::Cancelled
                    | UpgradeTerminalCause::DownstreamWriteFailed => {
                        crate::ForwardingSourceOutcome::PolicyCancelled
                    }
                    UpgradeTerminalCause::RelayError
                    | UpgradeTerminalCause::IdleTimeout
                    | UpgradeTerminalCause::LifetimeExpired
                    | UpgradeTerminalCause::SetupFailed => {
                        crate::ForwardingSourceOutcome::TransportFailure
                    }
                },
            },
        }
    }
}

impl Drop for ServerMessageSourceCompletion {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let outcome = self.outcome(None);
        self.completed = true;
        if let Some(context) = self.context.as_ref() {
            context.server_source_complete(outcome);
        }
    }
}

const SERVER_SOURCE_UNSPECIFIED: u8 = 0;
const SERVER_SOURCE_POLICY_CANCELLED: u8 = 1;
const SERVER_SOURCE_TRUNCATED: u8 = 2;
const SERVER_SOURCE_TRANSPORT_FAILURE: u8 = 3;

/// Work serialized through the single server-direction writer.
enum PeerWriterCommand {
    /// Write one preflighted proxy-originated batch produced for the client
    /// message with `parent_sequence`.
    Synthesize {
        batch: PreflightSyntheticBatch,
        parent_sequence: u64,
        completion: tokio::sync::oneshot::Sender<Result<(), RelayProtocolError>>,
    },
    /// Close the client with `code` as one half of a coordinated closure.
    Close {
        code: u16,
        completion: tokio::sync::oneshot::Sender<Result<(), RelayProtocolError>>,
    },
    /// Reports why the opposite read direction ended. A clean byte-stream
    /// half-close leaves this writer direction usable; a WebSocket Close
    /// terminates any held publication without applying hook failure policy.
    DirectionEnded(PeerDirectionEnd),
}

#[derive(Clone, Copy)]
enum PeerDirectionEnd {
    ReadHalfClosed,
    CloseFrame,
}

enum MessageProcessingDirection {
    Client {
        context: UpgradeMessageContext,
        peer_writer: tokio::sync::mpsc::Sender<PeerWriterCommand>,
        incoming: Option<tokio::sync::mpsc::Receiver<PeerWriterCommand>>,
        delivery_order: u64,
    },
    Server {
        context: UpgradeMessageContext,
        peer_writer: tokio::sync::mpsc::Sender<PeerWriterCommand>,
        incoming: Option<tokio::sync::mpsc::Receiver<PeerWriterCommand>>,
        resource_close: Option<tokio::sync::oneshot::Receiver<DownstreamResourceClose>>,
        /// Writer-assigned position of the next message delivered to the client.
        delivery_order: u64,
        source_outcome_override: Arc<AtomicU8>,
    },
}

impl MessageProcessingDirection {
    fn direction(&self) -> UpgradeMessageDirection {
        match self {
            Self::Client { .. } => UpgradeMessageDirection::ClientToUpstream,
            Self::Server { .. } => UpgradeMessageDirection::UpstreamToClient,
        }
    }

    fn context(&self) -> &UpgradeMessageContext {
        match self {
            Self::Client { context, .. } | Self::Server { context, .. } => context,
        }
    }

    fn incoming(&mut self) -> &mut Option<tokio::sync::mpsc::Receiver<PeerWriterCommand>> {
        match self {
            Self::Client { incoming, .. } | Self::Server { incoming, .. } => incoming,
        }
    }

    fn peer_writer(&self) -> &tokio::sync::mpsc::Sender<PeerWriterCommand> {
        match self {
            Self::Client { peer_writer, .. } | Self::Server { peer_writer, .. } => peer_writer,
        }
    }

    fn set_server_source_outcome(&self, outcome: u8) {
        if let Self::Server {
            source_outcome_override,
            ..
        } = self
        {
            source_outcome_override.store(outcome, AtomicOrdering::Release);
        }
    }

    fn note_server_source_error(&self, error: RelayProtocolError) {
        let outcome = match error {
            RelayProtocolError::FrameTooLarge | RelayProtocolError::MessageTooLarge => {
                SERVER_SOURCE_TRUNCATED
            }
            RelayProtocolError::PolicyDenied(_)
            | RelayProtocolError::PolicyClosed
            | RelayProtocolError::DownstreamPublication
            | RelayProtocolError::ResourceAdmission(_)
            | RelayProtocolError::ScreeningCapacity
            | RelayProtocolError::InvalidDecision => SERVER_SOURCE_POLICY_CANCELLED,
            _ => SERVER_SOURCE_TRANSPORT_FAILURE,
        };
        self.set_server_source_outcome(outcome);
    }
}

async fn notify_peer_direction_end(
    processing: Option<&MessageProcessingDirection>,
    end: PeerDirectionEnd,
) {
    if let Some(processing) = processing {
        let _ = processing
            .peer_writer()
            .send(PeerWriterCommand::DirectionEnded(end))
            .await;
    }
}

enum ProcessedBoundary {
    HeaderStart(Result<Option<u8>, RelayProtocolError>),
    Parked(ParkedFrame),
    Command(Option<PeerWriterCommand>),
    ResourceClose(Result<DownstreamResourceClose, tokio::sync::oneshot::error::RecvError>),
}

enum HeaderStart {
    First(u8),
    Parked(ParkedFrame),
    Eof,
}

impl HeaderStart {
    fn from_read(start: Option<u8>) -> Self {
        start.map_or(Self::Eof, Self::First)
    }
}

async fn next_processed_boundary<Reader>(
    reader: &mut Reader,
    downstream: &mut Option<tokio::sync::mpsc::Receiver<PeerWriterCommand>>,
    resource_close: &mut Option<tokio::sync::oneshot::Receiver<DownstreamResourceClose>>,
) -> ProcessedBoundary
where
    Reader: AsyncRead + Unpin,
{
    match (downstream.as_mut(), resource_close.as_mut()) {
        (Some(downstream), Some(resource_close)) => tokio::select! {
            biased;
            command = downstream.recv() => ProcessedBoundary::Command(command),
            close = resource_close => ProcessedBoundary::ResourceClose(close),
            start = read_frame_start(reader) => ProcessedBoundary::HeaderStart(start),
        },
        (Some(downstream), None) => tokio::select! {
            biased;
            command = downstream.recv() => ProcessedBoundary::Command(command),
            start = read_frame_start(reader) => ProcessedBoundary::HeaderStart(start),
        },
        (None, Some(resource_close)) => tokio::select! {
            biased;
            close = resource_close => ProcessedBoundary::ResourceClose(close),
            start = read_frame_start(reader) => ProcessedBoundary::HeaderStart(start),
        },
        (None, None) => ProcessedBoundary::HeaderStart(read_frame_start(reader).await),
    }
}

async fn write_peer_writer_command<Writer>(
    writer: &mut Writer,
    command: PeerWriterCommand,
    context: &UpgradeMessageContext,
    direction: UpgradeMessageDirection,
    delivery_order: &mut u64,
) -> Result<UpgradeSyntheticAfter, RelayProtocolError>
where
    Writer: AsyncWrite + Unpin,
{
    match command {
        PeerWriterCommand::Close { code, completion } => {
            let result = write_close(
                writer,
                direction == UpgradeMessageDirection::ClientToUpstream,
                code,
            )
            .await;
            let _ = completion.send(result);
            Ok(UpgradeSyntheticAfter::Close)
        }
        PeerWriterCommand::Synthesize {
            batch,
            parent_sequence,
            completion,
        } => {
            if direction != UpgradeMessageDirection::UpstreamToClient {
                let error = RelayProtocolError::InvalidDecision;
                let _ = completion.send(Err(error));
                return Err(error);
            }
            let after = batch.messages.after();
            let mut offset = 0_usize;
            for message in batch.messages.messages() {
                let end = offset + message.payload().len();
                let payload = &batch.payload.bytes()[offset..end];
                if let Err(error) =
                    write_unmasked_message_frame(writer, message.class(), payload).await
                {
                    let _ = completion.send(Err(error));
                    return Err(error);
                }
                let order = *delivery_order;
                *delivery_order = order.saturating_add(1);
                context.observe_synthetic(message.class(), parent_sequence, order, payload);
                offset = end;
            }
            if after == UpgradeSyntheticAfter::Close
                && let Err(error) = write_close(writer, false, CLOSE_NORMAL).await
            {
                let _ = completion.send(Err(error));
                return Err(error);
            }
            let _ = completion.send(Ok(()));
            Ok(after)
        }
        PeerWriterCommand::DirectionEnded(_) => Err(RelayProtocolError::PeerDisconnected),
    }
}

/// One synthetic batch whose count and bytes were validated and reserved
/// before any message is written.
struct PreflightSyntheticBatch {
    messages: Arc<UpgradeSyntheticMessages>,
    payload: WireBytes,
}

fn preflight_synthetic_batch(
    messages: Arc<UpgradeSyntheticMessages>,
    limits: crate::UpgradeMessageLimits,
    wire: &Arc<WireBufferPool>,
) -> Result<PreflightSyntheticBatch, RelayProtocolError> {
    let aggregate = messages
        .validate_bounds(limits)
        .map_err(|_| RelayProtocolError::InvalidDecision)?;
    let admission = wire.begin_message()?;
    // Synthetic preflight failures can be survivable under fail-open. Allocate
    // directly so their denial is not published through the redaction error
    // side channel and consumed by a later, unrelated message failure.
    let mut payload = WireBytes::allocate(aggregate, &admission)
        .map_err(RelayProtocolError::ResourceAdmission)?;
    let mut offset = 0_usize;
    for message in messages.messages() {
        let end = offset + message.payload().len();
        payload.bytes_mut()[offset..end].copy_from_slice(message.payload());
        offset = end;
    }
    Ok(PreflightSyntheticBatch { messages, payload })
}

async fn write_unmasked_message_frame<Writer>(
    writer: &mut Writer,
    class: PayloadClass,
    payload: &[u8],
) -> Result<(), RelayProtocolError>
where
    Writer: AsyncWrite + Unpin,
{
    let mut header = [0_u8; 10];
    header[0] = 0x80
        | match class {
            PayloadClass::Text => 0x1,
            PayloadClass::Binary => 0x2,
        };
    let header_len = if payload.len() < 126 {
        header[1] = u8::try_from(payload.len()).expect("short payload length fits u8");
        2
    } else if let Ok(payload_len) = u16::try_from(payload.len()) {
        header[1] = 126;
        header[2..4].copy_from_slice(&payload_len.to_be_bytes());
        4
    } else {
        header[1] = 127;
        header[2..10].copy_from_slice(
            &u64::try_from(payload.len())
                .expect("WebSocket payload length fits u64")
                .to_be_bytes(),
        );
        10
    };
    writer
        .write_all(&header[..header_len])
        .await
        .map_err(|_| RelayProtocolError::Io)?;
    writer
        .write_all(payload)
        .await
        .map_err(|_| RelayProtocolError::Io)?;
    writer.flush().await.map_err(|_| RelayProtocolError::Io)
}

impl WebSocketMessageCapture {
    fn omit_body(&mut self) {
        if self.body_available {
            if let Some(attempt) = self.attempt.as_mut() {
                attempt.omit_body();
            }
            self.body_available = false;
        }
    }

    fn begin_frame(&mut self, bytes: usize) {
        let omitted = self.body_available
            && self
                .attempt
                .as_mut()
                .is_some_and(|attempt| !attempt.try_begin_frame(bytes));
        if omitted {
            self.omit_body();
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        let omitted = self.body_available
            && self
                .attempt
                .as_mut()
                .is_some_and(|attempt| !attempt.try_push_fragment(bytes));
        if omitted {
            self.omit_body();
        }
    }

    fn finish(mut self) {
        if let Some(attempt) = self.attempt.take() {
            attempt.finish(UpgradeCaptureCompletion::Complete);
        }
    }
}

impl Drop for WebSocketMessageCapture {
    fn drop(&mut self) {
        if let Some(attempt) = self.attempt.take() {
            attempt.finish(UpgradeCaptureCompletion::Incomplete);
        }
    }
}

impl From<WebSocketDirection> for UpgradeCaptureDirection {
    fn from(direction: WebSocketDirection) -> Self {
        match direction {
            WebSocketDirection::ClientToUpstream => Self::ClientToUpstream,
            WebSocketDirection::UpstreamToClient => Self::UpstreamToClient,
        }
    }
}

struct WireBufferPool {
    matcher_scratch_bytes: usize,
    matcher_scratch: Mutex<Option<UpgradeMatcherScratchStorage>>,
    codec_bytes: usize,
    codec: Mutex<Option<Decompress>>,
    capacity_codecs: [Mutex<Option<Decompress>>; 2],
    resources: Arc<dyn UpgradeResourceAdmission>,
    observer: Arc<dyn UpgradeAdmissionObserver>,
}

impl WireBufferPool {
    fn from_arena(arena: UpgradeWireArena) -> (Arc<Self>, ControlBuffer, ControlBuffer) {
        let parts = arena.into_parts();
        let matcher_scratch_bytes = parts.matcher_scratch.bytes();
        let matcher_scratch = parts.matcher_scratch.into_storage();
        let codec_bytes = parts.codec.bytes();
        let [codec, client_capacity_codec, server_capacity_codec] = parts.codec.into_decoders();
        let pool = Arc::new(Self {
            matcher_scratch_bytes,
            matcher_scratch: Mutex::new(Some(matcher_scratch)),
            codec_bytes,
            codec: Mutex::new(codec),
            capacity_codecs: [
                Mutex::new(client_capacity_codec),
                Mutex::new(server_capacity_codec),
            ],
            resources: parts.resources,
            observer: parts.observer,
        });
        (
            pool,
            ControlBuffer(parts.client_control),
            ControlBuffer(parts.server_control),
        )
    }

    fn charge_matcher_scratch(
        self: &Arc<Self>,
        bytes: usize,
    ) -> Result<MatcherScratchCharge, BufferFailure> {
        if bytes > self.matcher_scratch_bytes {
            return Err(BufferFailure::CapacityExhausted);
        }
        let interval_bytes = std::mem::size_of::<usize>()
            .checked_mul(2)
            .ok_or(BufferFailure::CapacityExhausted)?;
        let intervals = bytes / interval_bytes;
        if intervals.checked_mul(interval_bytes) != Some(bytes) {
            return Err(BufferFailure::CapacityExhausted);
        }
        let mut storage_guard = self
            .matcher_scratch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let storage = storage_guard
            .take()
            .ok_or(BufferFailure::CapacityExhausted)?;
        drop(storage_guard);
        Ok(MatcherScratchCharge {
            pool: self.clone(),
            storage: Some(storage),
            intervals,
        })
    }

    fn charge_codec(self: &Arc<Self>) -> Result<ChargedDecompress, RelayProtocolError> {
        if self.codec_bytes < WEBSOCKET_INFLATE_STATE_BYTES {
            return Err(RelayProtocolError::Compression);
        }
        let mut decoder_guard = self
            .codec
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let decoder = decoder_guard.take().ok_or(RelayProtocolError::Allocation)?;
        drop(decoder_guard);
        Ok(ChargedDecompress {
            decoder: Some(decoder),
            pool: self.clone(),
            capacity_direction: None,
        })
    }

    fn charged_decompress(self: &Arc<Self>) -> Result<ChargedDecompress, RelayProtocolError> {
        self.charge_codec()
    }

    fn capacity_decompress(
        self: &Arc<Self>,
        direction: WebSocketDirection,
    ) -> Result<ChargedDecompress, RelayProtocolError> {
        if self.codec_bytes < WEBSOCKET_INFLATE_STATE_BYTES * 3 {
            return Err(RelayProtocolError::Compression);
        }
        let index = usize::from(direction == WebSocketDirection::UpstreamToClient);
        let decoder = self.capacity_codecs[index]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or(RelayProtocolError::Allocation)?;
        Ok(ChargedDecompress {
            decoder: Some(decoder),
            pool: self.clone(),
            capacity_direction: Some(direction),
        })
    }

    fn begin_message(self: &Arc<Self>) -> Result<ProtectedMessageAdmission, RelayProtocolError> {
        match self.resources.try_begin_protected_message() {
            Ok(accounting) => Ok(ProtectedMessageAdmission {
                accounting: Arc::from(accounting),
                observer: Arc::clone(&self.observer),
            }),
            Err(denial) => {
                self.observer.admission_denied(denial);
                Err(RelayProtocolError::ResourceAdmission(denial))
            }
        }
    }
}

#[derive(Clone)]
struct ProtectedMessageAdmission {
    accounting: Arc<dyn UpgradeMessageAccounting>,
    observer: Arc<dyn UpgradeAdmissionObserver>,
}

struct UpgradePayloadAccounting(ProtectedMessageAdmission);

impl crate::BodyStorageAccounting for UpgradePayloadAccounting {
    fn try_charge(&self, bytes: usize) -> Result<(), crate::BodyStorageChargeError> {
        self.0.accounting.try_charge(bytes).map_err(|denial| {
            self.0.observer.admission_denied(denial);
            match denial.scope() {
                crate::UpgradeResourceScope::Global => {
                    crate::BodyStorageChargeError::GlobalCapacityExceeded
                }
                crate::UpgradeResourceScope::QuotaSubject => {
                    crate::BodyStorageChargeError::QuotaSubjectCapacityExceeded
                }
            }
        })
    }
    fn allocation_failed(&self, requested_capacity: usize) {
        self.0
            .observer
            .admission_denied(allocation_denial(requested_capacity));
    }
    fn release(&self, bytes: usize) {
        self.0.accounting.release(bytes);
    }
}

struct MatcherScratchCharge {
    pool: Arc<WireBufferPool>,
    storage: Option<UpgradeMatcherScratchStorage>,
    intervals: usize,
}

impl RedactionMatcherScratch for MatcherScratchCharge {
    fn interval_capacity(&self) -> usize {
        self.intervals
    }

    fn interval(&self, index: usize) -> (usize, usize) {
        let storage = self
            .storage
            .as_ref()
            .expect("matcher scratch remains owned");
        (storage.starts[index], storage.ends[index])
    }

    fn set_interval(&mut self, index: usize, start: usize, end: usize) {
        let storage = self
            .storage
            .as_mut()
            .expect("matcher scratch remains owned");
        storage.starts[index] = start;
        storage.ends[index] = end;
    }
}

impl Drop for MatcherScratchCharge {
    fn drop(&mut self) {
        let mut storage = self
            .storage
            .take()
            .expect("matcher scratch is returned once");
        storage.starts.fill(0);
        storage.ends.fill(0);
        *self
            .pool
            .matcher_scratch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(storage);
    }
}

struct ChargedDecompress {
    decoder: Option<Decompress>,
    pool: Arc<WireBufferPool>,
    capacity_direction: Option<WebSocketDirection>,
}

impl std::ops::Deref for ChargedDecompress {
    type Target = Decompress;

    fn deref(&self) -> &Self::Target {
        self.decoder.as_ref().expect("codec remains owned")
    }
}

impl std::ops::DerefMut for ChargedDecompress {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.decoder.as_mut().expect("codec remains owned")
    }
}

impl Drop for ChargedDecompress {
    fn drop(&mut self) {
        let mut decoder = self.decoder.take().expect("codec is returned once");
        decoder.reset(false);
        let slot = self
            .capacity_direction
            .map_or(&self.pool.codec, |direction| {
                &self.pool.capacity_codecs
                    [usize::from(direction == WebSocketDirection::UpstreamToClient)]
            });
        *slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(decoder);
    }
}

struct WireBytes {
    bytes: Option<Zeroizing<Vec<u8>>>,
    accounting: Arc<dyn UpgradeMessageAccounting>,
    observer: Arc<dyn UpgradeAdmissionObserver>,
    charged_bytes: usize,
}

impl WireBytes {
    fn allocate(
        len: usize,
        message: &ProtectedMessageAdmission,
    ) -> Result<Self, UpgradeAdmissionDenial> {
        Self::allocate_with_capacity(len, len, message)
    }

    fn allocate_with_capacity(
        len: usize,
        capacity: usize,
        message: &ProtectedMessageAdmission,
    ) -> Result<Self, UpgradeAdmissionDenial> {
        if len > capacity {
            return Err(allocation_denial(capacity));
        }
        // Payload capacity only; fixed owner metadata is bounded by message slots.
        let charged_bytes = capacity;
        if let Err(denial) = message.accounting.try_charge(charged_bytes) {
            message.observer.admission_denied(denial);
            return Err(denial);
        }
        let mut bytes = allocate_initialized(capacity).map_err(|_| {
            message.accounting.release(charged_bytes);
            let denial = allocation_denial(charged_bytes);
            message.observer.admission_denied(denial);
            denial
        })?;
        bytes.truncate(len);
        Ok(Self {
            bytes: Some(bytes),
            accounting: Arc::clone(&message.accounting),
            observer: Arc::clone(&message.observer),
            charged_bytes,
        })
    }

    fn len(&self) -> usize {
        self.bytes().len()
    }

    fn bytes(&self) -> &[u8] {
        self.bytes.as_deref().expect("wire bytes remain owned")
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        self.bytes.as_deref_mut().expect("wire bytes remain owned")
    }

    fn try_extend_from_slice(
        &mut self,
        source: &[u8],
        maximum_len: usize,
    ) -> Result<(), UpgradeAdmissionDenial> {
        let requested = self.bytes().len().saturating_add(source.len());
        let final_len = self
            .bytes()
            .len()
            .checked_add(source.len())
            .ok_or_else(|| allocation_denial(requested))?;
        if final_len > maximum_len {
            return Err(allocation_denial(requested));
        }
        let predecessor_len = self.len();
        let capacity = self
            .bytes
            .as_ref()
            .expect("wire bytes remain owned")
            .capacity();
        if final_len <= capacity {
            let bytes = self.bytes.as_mut().expect("wire bytes remain owned");
            bytes.resize(final_len, 0);
            bytes[predecessor_len..].copy_from_slice(source);
            return Ok(());
        }
        let successor_capacity = capacity
            .max(1)
            .saturating_mul(2)
            .min(maximum_len)
            .max(final_len);
        let message = ProtectedMessageAdmission {
            accounting: Arc::clone(&self.accounting),
            observer: Arc::clone(&self.observer),
        };
        let mut successor = Self::allocate_with_capacity(final_len, successor_capacity, &message)?;
        successor[..predecessor_len].copy_from_slice(self.bytes());
        successor[predecessor_len..].copy_from_slice(source);
        *self = successor;
        Ok(())
    }

    fn truncate(&mut self, len: usize) {
        self.bytes
            .as_mut()
            .expect("wire bytes remain owned")
            .truncate(len);
    }

    fn grow_zeroed(&mut self, new_len: usize) -> Result<(), UpgradeAdmissionDenial> {
        if new_len <= self.len() {
            return Ok(());
        }
        let message = ProtectedMessageAdmission {
            accounting: Arc::clone(&self.accounting),
            observer: Arc::clone(&self.observer),
        };
        let mut successor = Self::allocate(new_len, &message)?;
        successor[..self.len()].copy_from_slice(self.bytes());
        *self = successor;
        Ok(())
    }
}

impl std::ops::Deref for WireBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.bytes()
    }
}

impl std::ops::DerefMut for WireBytes {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.bytes_mut()
    }
}

impl Drop for WireBytes {
    fn drop(&mut self) {
        if self.bytes.take().is_some() {
            self.accounting.release(self.charged_bytes);
        }
    }
}

fn allocation_denial(requested: usize) -> UpgradeAdmissionDenial {
    UpgradeAdmissionDenial::allocator_unavailable(
        crate::UpgradeAdmissionStage::ProtectedWebSocketMessage,
        requested,
    )
}

struct UpgradeRedactionBody(WireBytes);

impl UpgradeRedactionBody {
    fn into_wire_bytes(self) -> WireBytes {
        self.0
    }
}

impl RedactionBody for UpgradeRedactionBody {
    type Segments<'a> = std::iter::Once<Result<&'a [u8], BufferFailure>>;

    fn len(&self) -> usize {
        self.0.len()
    }

    fn segments(&self) -> Self::Segments<'_> {
        std::iter::once(Ok(self.0.bytes()))
    }
}

struct UpgradeRedactionOutput {
    bytes: WireBytes,
    offset: usize,
}

impl RedactionOutput for UpgradeRedactionOutput {
    type Body = UpgradeRedactionBody;

    fn try_extend(&mut self, bytes: &[u8]) -> Result<(), BufferFailure> {
        let final_len = self
            .offset
            .checked_add(bytes.len())
            .ok_or(BufferFailure::ReservationMismatch)?;
        if final_len > self.bytes.len() {
            return Err(BufferFailure::ReservationMismatch);
        }
        self.bytes.bytes_mut()[self.offset..final_len].copy_from_slice(bytes);
        self.offset = final_len;
        Ok(())
    }

    fn finish(self) -> Result<Self::Body, BufferFailure> {
        if self.offset != self.bytes.len() {
            return Err(BufferFailure::ReservationMismatch);
        }
        Ok(UpgradeRedactionBody(self.bytes))
    }
}

struct UpgradeRedactionExactBytes(WireBytes);

impl RedactionExactBytes for UpgradeRedactionExactBytes {
    fn as_bytes(&self) -> &[u8] {
        self.0.bytes()
    }

    fn as_mut_bytes(&mut self) -> &mut [u8] {
        self.0.bytes_mut()
    }
}

struct UpgradeRedactionContext {
    limit: usize,
    pool: Arc<WireBufferPool>,
    message: ProtectedMessageAdmission,
    last_denial: Mutex<Option<UpgradeAdmissionDenial>>,
}

fn upgrade_buffer_failure(denial: UpgradeAdmissionDenial) -> BufferFailure {
    match denial.scope() {
        crate::UpgradeResourceScope::Global => BufferFailure::GlobalCapacityExceeded,
        crate::UpgradeResourceScope::QuotaSubject => BufferFailure::QuotaSubjectCapacityExceeded,
    }
}

impl UpgradeRedactionContext {
    fn for_profile(
        profile: &RedactionProfile,
        pool: Arc<WireBufferPool>,
        message: ProtectedMessageAdmission,
    ) -> Self {
        Self {
            limit: profile.limits().max_message_bytes(),
            pool,
            message,
            last_denial: Mutex::new(None),
        }
    }

    fn zeroed(&self, len: usize) -> Result<WireBytes, BufferFailure> {
        if len > self.limit {
            return Err(BufferFailure::CapacityExhausted);
        }
        self.acquire(len)
    }

    fn acquire(&self, len: usize) -> Result<WireBytes, BufferFailure> {
        WireBytes::allocate(len, &self.message).map_err(|denial| {
            *self
                .last_denial
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(denial);
            upgrade_buffer_failure(denial)
        })
    }

    fn resource_error_or(&self, fallback: RelayProtocolError) -> RelayProtocolError {
        self.last_denial
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .map_or(fallback, RelayProtocolError::ResourceAdmission)
    }

    fn body(&self, bytes: &[u8]) -> Result<UpgradeRedactionBody, BufferFailure> {
        let mut body = self.acquire(bytes.len())?;
        body.bytes_mut().copy_from_slice(bytes);
        Ok(UpgradeRedactionBody(body))
    }
}

impl RedactionBufferContext for UpgradeRedactionContext {
    type Body = UpgradeRedactionBody;
    type Output = UpgradeRedactionOutput;
    type ExactBytes = UpgradeRedactionExactBytes;
    type ScratchCharge = MatcherScratchCharge;

    fn validate_body(&self, body: &Self::Body) -> Result<(), BufferFailure> {
        (Arc::ptr_eq(&body.0.accounting, &self.message.accounting) && body.len() <= self.limit)
            .then_some(())
            .ok_or(BufferFailure::CapacityExhausted)
    }

    fn reserve_output(&self, len: usize) -> Result<Self::Output, BufferFailure> {
        Ok(UpgradeRedactionOutput {
            bytes: self.zeroed(len)?,
            offset: 0,
        })
    }

    fn allocate_exact_bytes(&self, len: usize) -> Result<Self::ExactBytes, BufferFailure> {
        self.zeroed(len).map(UpgradeRedactionExactBytes)
    }

    fn charge_scratch(&self, bytes: usize) -> Result<Self::ScratchCharge, BufferFailure> {
        self.pool.charge_matcher_scratch(bytes)
    }
}

#[derive(Debug)]
pub(crate) enum EstablishedUpgradeKind {
    Opaque,
    ObservedWebSocket {
        negotiation: Result<WebSocketNegotiation, UpgradeRelayBuildError>,
    },
    WebSocket {
        negotiation: WebSocketNegotiation,
        checked_profile: RedactionProfile,
    },
}

impl EstablishedUpgradeKind {
    pub(crate) fn from_handshake(
        protocol: &UpgradeProtocol,
        request: &[HeaderField],
        switching_protocols: &[HeaderField],
        profile: Option<&RedactionProfile>,
        message_processing: Option<crate::UpgradeMessageLimits>,
    ) -> Result<Self, UpgradeRelayBuildError> {
        let is_websocket = protocol.as_str().eq_ignore_ascii_case("websocket");
        if !is_websocket {
            return Ok(Self::Opaque);
        }
        if profile.is_none() && message_processing.is_none() {
            return Ok(Self::ObservedWebSocket {
                negotiation: WebSocketNegotiation::from_passive_headers(
                    request,
                    switching_protocols,
                ),
            });
        }
        let negotiation = WebSocketNegotiation::from_headers(request, switching_protocols)?;
        if negotiation.permessage_deflate
            && (profile.is_some_and(|profile| !profile.limits().allow_permessage_deflate())
                || message_processing.is_some_and(|limits| !limits.allow_permessage_deflate()))
        {
            return Err(UpgradeRelayBuildError::CompressionNotAllowed);
        }
        Ok(profile.map_or_else(
            || Self::ObservedWebSocket {
                negotiation: Ok(negotiation),
            },
            |profile| Self::WebSocket {
                negotiation,
                checked_profile: profile.clone(),
            },
        ))
    }

    pub(crate) fn prepare(
        self,
        capture: Option<Arc<dyn UpgradeCaptureFactory>>,
    ) -> PreparedUpgradeRelay {
        let capture = capture.map(UpgradeCaptureContext::new);
        let kind = match self {
            Self::Opaque => PreparedUpgradeKind::Opaque,
            Self::ObservedWebSocket { negotiation } => PreparedUpgradeKind::ObservedWebSocket {
                negotiation,
                capture,
            },
            Self::WebSocket {
                negotiation,
                checked_profile,
            } => PreparedUpgradeKind::WebSocket {
                negotiation,
                checked_profile,
                capture,
            },
        };
        PreparedUpgradeRelay { kind }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct WebSocketNegotiation {
    permessage_deflate: bool,
    client_context_takeover: bool,
    server_context_takeover: bool,
    client_window_bits: Option<u8>,
    server_window_bits: Option<u8>,
}

impl WebSocketNegotiation {
    fn from_headers(
        request: &[HeaderField],
        switching_protocols: &[HeaderField],
    ) -> Result<Self, UpgradeRelayBuildError> {
        let negotiation = Self::from_passive_headers(request, switching_protocols)?;
        if negotiation.client_context_takeover || negotiation.server_context_takeover {
            return Err(UpgradeRelayBuildError::UnsupportedResponseExtension);
        }
        Ok(negotiation)
    }

    fn from_passive_headers(
        request: &[HeaderField],
        switching_protocols: &[HeaderField],
    ) -> Result<Self, UpgradeRelayBuildError> {
        parse_response_extensions(switching_protocols, parse_request_extensions(request)?)
    }

    const fn context_takeover(self, direction: WebSocketDirection) -> bool {
        match direction {
            WebSocketDirection::ClientToUpstream => self.client_context_takeover,
            WebSocketDirection::UpstreamToClient => self.server_context_takeover,
        }
    }

    const fn window_bits(self, direction: WebSocketDirection) -> Option<u8> {
        match direction {
            WebSocketDirection::ClientToUpstream => self.client_window_bits,
            WebSocketDirection::UpstreamToClient => self.server_window_bits,
        }
    }
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub(crate) enum UpgradeRelayBuildError {
    #[error("invalid WebSocket extension header")]
    InvalidExtensionHeader,
    #[error("unsupported WebSocket extension in the protected request")]
    UnsupportedRequestExtension,
    #[error("unsupported WebSocket extension negotiated by the upstream")]
    UnsupportedResponseExtension,
    #[error("WebSocket compression is not enabled by the wire redaction profile")]
    CompressionNotAllowed,
    #[error("the established relay does not match its admitted wire reservation")]
    ReservationMismatch,
}

pub(crate) struct PreparedUpgradeRelay {
    kind: PreparedUpgradeKind,
}

struct ActivityIo<T> {
    inner: T,
    activity: Arc<UpgradeActivity>,
}

impl<T> ActivityIo<T> {
    fn new(inner: T, activity: Arc<UpgradeActivity>) -> Self {
        Self { inner, activity }
    }

    fn record(&self, bytes: usize) {
        if bytes != 0 {
            self.activity.record();
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ActivityIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(context, buffer);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.record(buffer.filled().len().saturating_sub(before));
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ActivityIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(context, buffer);
        if let Poll::Ready(Ok(bytes)) = result {
            self.record(bytes);
        }
        result
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

enum PreparedUpgradeKind {
    Opaque,
    ObservedWebSocket {
        negotiation: Result<WebSocketNegotiation, UpgradeRelayBuildError>,
        capture: Option<UpgradeCaptureContext>,
    },
    WebSocket {
        negotiation: WebSocketNegotiation,
        checked_profile: RedactionProfile,
        capture: Option<UpgradeCaptureContext>,
    },
}

impl PreparedUpgradeRelay {
    /// Transfers the established streams and pre-commit state into the two
    /// coordinator-owned relay directions. This step release-checks the private
    /// reservation/profile proof and performs no fallible buffer allocation.
    pub(crate) fn establish<Upstream>(
        self,
        downstream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        upstream: Upstream,
        snapshot: UpgradedStreamSnapshot,
    ) -> Result<UpgradeRelayPair, UpgradeRelayBuildError>
    where
        Upstream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let parts = snapshot.into_parts();
        Ok(build_relay_tasks(
            downstream,
            upstream,
            self.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )?
        .into_pair()
        .with_upgrade_lease(parts.upgrade_lease))
    }
}

type RelayFuture = Pin<Box<dyn Future<Output = UpgradeTerminalCause> + Send + 'static>>;

struct RelayTasks {
    client_to_upstream: RelayFuture,
    upstream_to_client: RelayFuture,
}

impl RelayTasks {
    fn into_pair(self) -> UpgradeRelayPair {
        UpgradeRelayPair::new(self.client_to_upstream, self.upstream_to_client)
    }
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::match_same_arms, clippy::too_many_lines)]
fn build_relay_tasks<Downstream, Upstream>(
    downstream: Downstream,
    upstream: Upstream,
    kind: PreparedUpgradeKind,
    wire_profile: Option<crate::upgrade_runtime::UpgradeWireProfile>,
    message_processing: Option<UpgradeMessageProcessing>,
    message_observations: Option<UpgradeMessageObservations>,
    client_to_upstream: RelayBuffer,
    upstream_to_client: RelayBuffer,
    wire: UpgradeWireArena,
    activity: Arc<UpgradeActivity>,
) -> Result<RelayTasks, UpgradeRelayBuildError>
where
    Downstream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    Upstream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let downstream = ActivityIo::new(downstream, activity.clone());
    let upstream = ActivityIo::new(upstream, activity);
    if let Some(message_processing) = message_processing {
        return build_processed_websocket_tasks(
            downstream,
            upstream,
            kind,
            wire_profile,
            client_to_upstream,
            upstream_to_client,
            wire,
            message_processing,
            message_observations,
        );
    }
    match (kind, wire_profile) {
        (PreparedUpgradeKind::Opaque, None) => {
            let (downstream_read, downstream_write) = tokio::io::split(downstream);
            let (upstream_read, upstream_write) = tokio::io::split(upstream);
            Ok(RelayTasks {
                client_to_upstream: Box::pin(relay_opaque_direction(
                    downstream_read,
                    upstream_write,
                    client_to_upstream,
                    false,
                )),
                upstream_to_client: Box::pin(relay_opaque_direction(
                    upstream_read,
                    downstream_write,
                    upstream_to_client,
                    true,
                )),
            })
        }
        (
            PreparedUpgradeKind::ObservedWebSocket {
                negotiation,
                capture,
            },
            None,
        ) if capture.is_some() || message_observations.is_some() => {
            let negotiation = negotiation.ok();
            let (wire, client_control, server_control) = WireBufferPool::from_arena(wire);
            drop(client_control);
            drop(server_control);
            let (downstream_read, downstream_write) = tokio::io::split(downstream);
            let (upstream_read, upstream_write) = tokio::io::split(upstream);
            let (client_observation, server_observation) = message_observations
                .map_or((None, None), UpgradeMessageObservations::into_directions);
            let client_observation = client_observation.map(|observation| {
                PassiveMessageObservationContext::new(observation, negotiation, Some(wire.clone()))
            });
            let server_observation = server_observation.map(|observation| {
                PassiveMessageObservationContext::new(observation, negotiation, Some(wire))
            });
            let client_to_upstream = Box::pin(relay_passively_observed_direction(
                downstream_read,
                upstream_write,
                client_to_upstream,
                WebSocketDirection::ClientToUpstream,
                negotiation,
                capture.clone(),
                client_observation,
                None,
            ));
            Ok(RelayTasks {
                client_to_upstream,
                upstream_to_client: Box::pin(relay_passively_observed_direction(
                    upstream_read,
                    downstream_write,
                    upstream_to_client,
                    WebSocketDirection::UpstreamToClient,
                    negotiation,
                    capture,
                    server_observation,
                    None,
                )),
            })
        }
        (PreparedUpgradeKind::ObservedWebSocket { .. }, None) => {
            let (downstream_read, downstream_write) = tokio::io::split(downstream);
            let (upstream_read, upstream_write) = tokio::io::split(upstream);
            Ok(RelayTasks {
                client_to_upstream: Box::pin(relay_opaque_direction(
                    downstream_read,
                    upstream_write,
                    client_to_upstream,
                    false,
                )),
                upstream_to_client: Box::pin(relay_opaque_direction(
                    upstream_read,
                    downstream_write,
                    upstream_to_client,
                    true,
                )),
            })
        }
        (
            PreparedUpgradeKind::WebSocket {
                negotiation: extensions,
                checked_profile,
                capture,
            },
            Some(wire_profile),
        ) => {
            let profile = wire_profile.into_profile();
            if !checked_profile.same_profile(&profile) {
                return Err(UpgradeRelayBuildError::ReservationMismatch);
            }
            let (downstream_resource_close, downstream_resource_close_request) =
                tokio::sync::oneshot::channel();
            let (wire, client_control, server_control) = WireBufferPool::from_arena(wire);
            let (downstream_read, downstream_write) = tokio::io::split(downstream);
            let (upstream_read, upstream_write) = tokio::io::split(upstream);
            let (client_observation, server_observation) = message_observations
                .map_or((None, None), UpgradeMessageObservations::into_directions);
            let client_observation = client_observation.map(|observation| {
                PassiveMessageObservationContext::new(
                    observation,
                    Some(extensions),
                    Some(wire.clone()),
                )
            });
            let server_observation = server_observation.map(|observation| {
                PassiveMessageObservationContext::new(
                    observation,
                    Some(extensions),
                    Some(wire.clone()),
                )
            });
            Ok(RelayTasks {
                client_to_upstream: Box::pin(relay_websocket_direction(
                    downstream_read,
                    upstream_write,
                    client_to_upstream,
                    profile.clone(),
                    extensions,
                    WebSocketDirection::ClientToUpstream,
                    capture.clone(),
                    wire.clone(),
                    client_control,
                    Some(downstream_resource_close),
                    client_observation,
                )),
                upstream_to_client: Box::pin(relay_protected_server_websocket_direction(
                    upstream_read,
                    downstream_write,
                    upstream_to_client,
                    profile,
                    extensions,
                    ProtectedServerRelayResources {
                        capture,
                        control: server_control,
                        downstream_resource_close: downstream_resource_close_request,
                    },
                    server_observation,
                )),
            })
        }
        _ => Err(UpgradeRelayBuildError::ReservationMismatch),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn build_processed_websocket_tasks<Downstream, Upstream>(
    downstream: ActivityIo<Downstream>,
    upstream: ActivityIo<Upstream>,
    kind: PreparedUpgradeKind,
    wire_profile: Option<crate::upgrade_runtime::UpgradeWireProfile>,
    client_to_upstream: RelayBuffer,
    upstream_to_client: RelayBuffer,
    wire: UpgradeWireArena,
    message_processing: UpgradeMessageProcessing,
    message_observations: Option<UpgradeMessageObservations>,
) -> Result<RelayTasks, UpgradeRelayBuildError>
where
    Downstream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    Upstream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (negotiation, checked_profile, capture) = match kind {
        PreparedUpgradeKind::WebSocket {
            negotiation,
            checked_profile,
            capture,
        } => (negotiation, Some(checked_profile), capture),
        PreparedUpgradeKind::ObservedWebSocket {
            negotiation: Ok(negotiation),
            capture,
        } => (negotiation, None, capture),
        PreparedUpgradeKind::ObservedWebSocket {
            negotiation: Err(error),
            ..
        } => return Err(error),
        PreparedUpgradeKind::Opaque => {
            return Err(UpgradeRelayBuildError::ReservationMismatch);
        }
    };
    if negotiation.permessage_deflate && !message_processing.limits().allow_permessage_deflate() {
        return Err(UpgradeRelayBuildError::CompressionNotAllowed);
    }
    let profile = match (checked_profile, wire_profile) {
        (Some(checked), Some(wire)) => {
            let profile = wire.into_profile();
            if !checked.same_profile(&profile) {
                return Err(UpgradeRelayBuildError::ReservationMismatch);
            }
            Some(profile)
        }
        (None, None) => None,
        _ => return Err(UpgradeRelayBuildError::ReservationMismatch),
    };
    let context = UpgradeMessageContext::new(message_processing);
    let (downstream_resource_close, downstream_resource_close_request) =
        tokio::sync::oneshot::channel();
    let (server_writer, server_writer_commands) = tokio::sync::mpsc::channel(1);
    let (client_writer, client_writer_commands) = tokio::sync::mpsc::channel(1);
    let (wire, client_control, server_control) = WireBufferPool::from_arena(wire);
    let (downstream_read, downstream_write) = tokio::io::split(downstream);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    let client_limits = message_limits(profile.as_ref(), context.limits());
    // A bound server direction uses its independently configured processing
    // ceiling. An unbound server direction retains the established wire
    // profile ceiling when one exists; otherwise the admitted processing
    // envelope is the transport-safety ceiling for validated framing.
    let server_limits = if context
        .binding(UpgradeMessageDirection::UpstreamToClient)
        .is_some()
    {
        message_limits(None, context.limits())
    } else {
        profile.as_ref().map_or_else(
            || message_limits(None, context.limits()),
            |profile| LogicalMessageLimits {
                frame: profile.limits().max_frame_bytes(),
                message: profile.limits().max_message_bytes(),
            },
        )
    };
    let client_processing = MessageProcessingDirection::Client {
        context: context.clone(),
        peer_writer: server_writer,
        incoming: Some(client_writer_commands),
        delivery_order: 0,
    };
    let server_source_context = context
        .binding(UpgradeMessageDirection::UpstreamToClient)
        .is_some()
        .then(|| context.clone());
    let source_outcome_override = Arc::new(AtomicU8::new(SERVER_SOURCE_UNSPECIFIED));
    let (client_observation, server_observation) =
        message_observations.map_or((None, None), UpgradeMessageObservations::into_directions);
    let client_observation = client_observation.map(|observation| {
        PassiveMessageObservationContext::new(observation, Some(negotiation), Some(wire.clone()))
    });
    let server_observation = server_observation.map(|observation| {
        PassiveMessageObservationContext::new(observation, Some(negotiation), Some(wire.clone()))
    });
    let client_profile = profile.clone();
    let client_capture = capture.clone();
    let client_wire = wire.clone();
    let client_to_upstream: RelayFuture = if context
        .binding(UpgradeMessageDirection::ClientToUpstream)
        .is_none()
        && profile.is_none()
    {
        // A response-only binding grants no authority over client bytes.
        // Preserve masking, fragmentation, extensions, and payload bytes
        // exactly; the response limits must not become request limits.
        drop(client_control);
        drop(downstream_resource_close);
        Box::pin(relay_passively_observed_direction(
            downstream_read,
            upstream_write,
            client_to_upstream,
            WebSocketDirection::ClientToUpstream,
            Some(negotiation),
            capture.clone(),
            client_observation,
            Some(client_processing),
        ))
    } else {
        Box::pin(async move {
            let mut completion = PassiveMessageSourceCompletion::new(client_observation.clone());
            let cause = relay_websocket_direction_with_boundary(
                downstream_read,
                upstream_write,
                client_to_upstream,
                client_profile,
                client_limits,
                negotiation,
                WebSocketDirection::ClientToUpstream,
                client_capture,
                client_wire,
                client_control,
                Some(downstream_resource_close),
                Some(client_processing),
                client_observation,
                || {},
            )
            .await;
            completion.finish(cause);
            cause
        })
    };
    let server_processing = MessageProcessingDirection::Server {
        context,
        peer_writer: client_writer,
        incoming: Some(server_writer_commands),
        resource_close: Some(downstream_resource_close_request),
        delivery_order: 0,
        source_outcome_override: Arc::clone(&source_outcome_override),
    };
    let server_is_bound = server_source_context.is_some();
    let mut source_completion =
        ServerMessageSourceCompletion::new(server_source_context, source_outcome_override);
    let upstream_to_client: RelayFuture = if !server_is_bound && profile.is_none() {
        drop(server_control);
        Box::pin(async move {
            let cause = relay_passively_observed_direction(
                upstream_read,
                downstream_write,
                upstream_to_client,
                WebSocketDirection::UpstreamToClient,
                Some(negotiation),
                capture,
                server_observation,
                Some(server_processing),
            )
            .await;
            source_completion.finish(cause);
            cause
        })
    } else {
        Box::pin(async move {
            let mut passive_source_completion =
                PassiveMessageSourceCompletion::new(server_observation.clone());
            let cause = relay_websocket_direction_with_boundary(
                upstream_read,
                downstream_write,
                upstream_to_client,
                profile,
                server_limits,
                negotiation,
                WebSocketDirection::UpstreamToClient,
                capture,
                wire,
                server_control,
                None,
                Some(server_processing),
                server_observation,
                || {},
            )
            .await;
            source_completion.finish(cause);
            passive_source_completion.finish(cause);
            cause
        })
    };
    Ok(RelayTasks {
        client_to_upstream,
        upstream_to_client,
    })
}

#[derive(Clone, Copy)]
struct LogicalMessageLimits {
    frame: usize,
    message: usize,
}

fn message_limits(
    profile: Option<&RedactionProfile>,
    processing: crate::UpgradeMessageLimits,
) -> LogicalMessageLimits {
    LogicalMessageLimits {
        frame: profile.map_or(processing.max_frame_bytes(), |profile| {
            profile
                .limits()
                .max_frame_bytes()
                .min(processing.max_frame_bytes())
        }),
        message: profile.map_or(processing.max_message_bytes(), |profile| {
            profile
                .limits()
                .max_message_bytes()
                .min(processing.max_message_bytes())
        }),
    }
}

struct RelayBuffer(Zeroizing<Vec<u8>>);

struct ControlBuffer(Zeroizing<Vec<u8>>);

impl ControlBuffer {
    fn payload_mut(&mut self, len: usize) -> Result<&mut [u8], RelayProtocolError> {
        if len > self.0.capacity() {
            return Err(RelayProtocolError::Allocation);
        }
        self.0.resize(len, 0);
        Ok(&mut self.0)
    }

    fn payload(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ControlBuffer {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl Drop for RelayBuffer {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

async fn relay_opaque_direction<Reader, Writer>(
    mut reader: Reader,
    mut writer: Writer,
    mut buffer: RelayBuffer,
    writes_downstream: bool,
) -> UpgradeTerminalCause
where
    Reader: AsyncRead + Unpin,
    Writer: AsyncWrite + Unpin,
{
    loop {
        let read = match reader.read(&mut buffer.0).await {
            Ok(0) => {
                let _ = writer.shutdown().await;
                return UpgradeTerminalCause::PeerClosed;
            }
            Ok(read) => read,
            Err(_) => return UpgradeTerminalCause::RelayError,
        };
        if writer.write_all(&buffer.0[..read]).await.is_err() {
            return write_failure_cause(writes_downstream);
        }
        if writer.flush().await.is_err() {
            return write_failure_cause(writes_downstream);
        }
    }
}

struct ObservedMessage {
    capture: Option<WebSocketMessageCapture>,
    passive: Option<PassiveObservedMessage>,
}

struct PassiveObservedMessage {
    views: [Option<SinglePassiveObservedMessage>; 2],
}

#[derive(Clone)]
struct PassiveMessageObservationContext {
    views: [Option<SinglePassiveMessageObservationContext>; 2],
}

impl PassiveMessageObservationContext {
    fn new(
        observations: crate::upgrade_message::UpgradeDirectionObservations,
        negotiation: Option<WebSocketNegotiation>,
        wire: Option<Arc<WireBufferPool>>,
    ) -> Self {
        let source = observations.source.map(|observation| {
            SinglePassiveMessageObservationContext::new(observation, negotiation, wire.clone())
        });
        let effective = observations.effective.map(|observation| {
            SinglePassiveMessageObservationContext::new(observation, negotiation, wire)
        });
        Self {
            views: [source, effective],
        }
    }
    #[cfg(test)]
    fn for_test(
        observation: UpgradeMessageObservation,
        negotiation: Option<WebSocketNegotiation>,
        wire: Option<Arc<WireBufferPool>>,
    ) -> Self {
        let pair = match observation.view() {
            UpgradeMessageObservationView::Source => {
                crate::upgrade_message::UpgradeDirectionObservations {
                    source: Some(observation),
                    effective: None,
                }
            }
            UpgradeMessageObservationView::Effective => {
                crate::upgrade_message::UpgradeDirectionObservations {
                    source: None,
                    effective: Some(observation),
                }
            }
        };
        Self::new(pair, negotiation, wire)
    }
    fn has_effective(&self) -> bool {
        self.views[1].is_some()
    }
    fn disable(&self, sequence: Option<u64>, reason: UpgradeMessageObservationGapReason) {
        for view in self.views.iter().flatten() {
            view.disable(sequence, reason);
        }
    }
    fn truncate_pending(&self, message: &PassiveObservedMessage) {
        for (view, message) in self.views.iter().zip(&message.views) {
            if let (Some(view), Some(message)) = (view, message) {
                view.truncate_pending(message);
            }
        }
    }
    fn begin_message(
        &self,
        class: PayloadClass,
        compressed: bool,
        sequence: u64,
        first_frame_bytes: usize,
    ) -> Option<PassiveObservedMessage> {
        let views = self.views.each_ref().map(|view| {
            view.as_ref()
                .and_then(|view| view.begin_message(class, compressed, sequence, first_frame_bytes))
        });
        views
            .iter()
            .any(Option::is_some)
            .then_some(PassiveObservedMessage { views })
    }
    fn push(&self, message: &mut PassiveObservedMessage, bytes: &[u8]) -> bool {
        for (view, message) in self.views.iter().zip(&mut message.views) {
            if let (Some(view), Some(pending)) = (view, message.as_mut())
                && !view.push(pending, bytes)
            {
                *message = None;
            }
        }
        message.views.iter().any(Option::is_some)
    }
    fn finish_message(&self, message: PassiveObservedMessage, delivered: bool) {
        for (view, message) in self.views.iter().zip(message.views) {
            if let (Some(view), Some(message)) = (view, message) {
                view.finish_message(message, delivered);
            }
        }
    }
    fn observe_source(&self, class: PayloadClass, compressed: bool, sequence: u64, payload: &[u8]) {
        if let Some(view) = &self.views[0] {
            view.observe_source(class, compressed, sequence, payload);
        }
    }
    fn observe_effective(
        &self,
        class: PayloadClass,
        sequence: u64,
        revision: u64,
        payload: &[u8],
    ) -> bool {
        self.views[1]
            .as_ref()
            .is_some_and(|view| view.observe_effective(class, sequence, revision, payload))
    }
    fn complete_effective(
        &self,
        sequence: u64,
        revision: u64,
        publication_state: crate::UpgradeMessagePublicationState,
        outcome: crate::UpgradeMessageDeliveryOutcome,
    ) {
        if let Some(view) = &self.views[1] {
            view.complete_effective(sequence, revision, publication_state, outcome);
        }
    }
    fn source_complete(&self, outcome: crate::ForwardingSourceOutcome) {
        for view in self.views.iter().flatten() {
            view.source_complete(outcome);
        }
    }
}

struct SinglePassiveObservedMessage {
    class: PayloadClass,
    compressed: bool,
    sequence: u64,
    payload: Zeroizing<Vec<u8>>,
    _normalization_lease: Box<dyn Send>,
}

#[derive(Clone)]
struct SinglePassiveMessageObservationContext {
    observation: Arc<UpgradeMessageObservation>,
    negotiation: Option<WebSocketNegotiation>,
    wire: Option<Arc<WireBufferPool>>,
    source_truncated: Arc<AtomicBool>,
    disabled: Arc<AtomicBool>,
}

impl SinglePassiveMessageObservationContext {
    fn new(
        observation: UpgradeMessageObservation,
        negotiation: Option<WebSocketNegotiation>,
        wire: Option<Arc<WireBufferPool>>,
    ) -> Self {
        Self {
            observation: Arc::new(observation),
            negotiation,
            wire,
            source_truncated: Arc::new(AtomicBool::new(false)),
            disabled: Arc::new(AtomicBool::new(false)),
        }
    }

    fn gap(
        &self,
        view: UpgradeMessageObservationView,
        sequence: Option<u64>,
        reason: UpgradeMessageObservationGapReason,
    ) {
        self.observation
            .observer()
            .observation_gap(UpgradeMessageObservationGap::new(view, sequence, reason));
    }

    fn selected_gap(&self, sequence: Option<u64>, reason: UpgradeMessageObservationGapReason) {
        self.gap(self.observation.view(), sequence, reason);
    }

    fn disable(&self, sequence: Option<u64>, reason: UpgradeMessageObservationGapReason) {
        self.source_truncated.store(true, AtomicOrdering::Release);
        if !self.disabled.swap(true, AtomicOrdering::AcqRel) {
            self.selected_gap(sequence, reason);
        }
    }

    fn truncate_pending(&self, message: &SinglePassiveObservedMessage) {
        self.disable(
            Some(message.sequence),
            UpgradeMessageObservationGapReason::InvalidMessage,
        );
    }

    fn begin_message(
        &self,
        class: PayloadClass,
        compressed: bool,
        sequence: u64,
        first_frame_bytes: usize,
    ) -> Option<SinglePassiveObservedMessage> {
        let limits = self.observation.limits();
        if compressed
            && self
                .negotiation
                .is_some_and(|negotiation| match self.observation.direction() {
                    UpgradeMessageDirection::ClientToUpstream => {
                        negotiation.client_context_takeover
                    }
                    UpgradeMessageDirection::UpstreamToClient => {
                        negotiation.server_context_takeover
                    }
                })
        {
            self.disable(
                Some(sequence),
                UpgradeMessageObservationGapReason::UnsupportedCoding,
            );
            return None;
        }
        if self.disabled.load(AtomicOrdering::Acquire) {
            return None;
        }
        if compressed
            && (!limits.allow_permessage_deflate()
                || !self
                    .negotiation
                    .is_some_and(|negotiation| negotiation.permessage_deflate))
        {
            self.disable(
                Some(sequence),
                UpgradeMessageObservationGapReason::UnsupportedCoding,
            );
            return None;
        }
        if first_frame_bytes > limits.max_message_bytes() {
            self.disable(Some(sequence), UpgradeMessageObservationGapReason::Oversize);
            return None;
        }
        let Some(normalization_lease) = self.observation.try_acquire_normalization() else {
            self.selected_gap(
                Some(sequence),
                UpgradeMessageObservationGapReason::AtCapacity,
            );
            return None;
        };
        let Ok(payload) = crate::upgrade_runtime::allocate_capacity(first_frame_bytes) else {
            self.selected_gap(
                Some(sequence),
                UpgradeMessageObservationGapReason::Allocation,
            );
            return None;
        };
        Some(SinglePassiveObservedMessage {
            class,
            compressed,
            sequence,
            payload,
            _normalization_lease: normalization_lease,
        })
    }

    fn push(&self, message: &mut SinglePassiveObservedMessage, bytes: &[u8]) -> bool {
        let Some(final_len) = message.payload.len().checked_add(bytes.len()) else {
            self.selected_gap(
                Some(message.sequence),
                UpgradeMessageObservationGapReason::Oversize,
            );
            return false;
        };
        if final_len > self.observation.limits().max_message_bytes() {
            self.selected_gap(
                Some(message.sequence),
                UpgradeMessageObservationGapReason::Oversize,
            );
            return false;
        }
        if message.payload.try_reserve_exact(bytes.len()).is_err() {
            self.selected_gap(
                Some(message.sequence),
                UpgradeMessageObservationGapReason::Allocation,
            );
            return false;
        }
        message.payload.extend_from_slice(bytes);
        true
    }

    fn finish_message(&self, message: SinglePassiveObservedMessage, delivered: bool) {
        let payload = if message.compressed {
            let Some(wire) = self.wire.as_ref() else {
                self.disable(
                    Some(message.sequence),
                    UpgradeMessageObservationGapReason::UnsupportedCoding,
                );
                return;
            };
            match decompress_passive_message(
                &message.payload,
                self.observation.limits().max_message_bytes(),
                wire,
            ) {
                Ok(payload) => payload,
                Err(reason) => {
                    self.disable(Some(message.sequence), reason);
                    return;
                }
            }
        } else {
            message.payload
        };
        if message.class == PayloadClass::Text && std::str::from_utf8(&payload).is_err() {
            self.disable(
                Some(message.sequence),
                UpgradeMessageObservationGapReason::InvalidMessage,
            );
            return;
        }
        match self.observation.view() {
            UpgradeMessageObservationView::Source => self.observe_source(
                message.class,
                message.compressed,
                message.sequence,
                &payload,
            ),
            UpgradeMessageObservationView::Effective => {
                let _ = self.observe_effective(message.class, message.sequence, 0, &payload);
                self.complete_effective(
                    message.sequence,
                    0,
                    crate::UpgradeMessagePublicationState::PublicationStarted,
                    if delivered {
                        crate::UpgradeMessageDeliveryOutcome::Delivered
                    } else {
                        crate::UpgradeMessageDeliveryOutcome::Failed
                    },
                );
            }
        }
    }

    fn observe_source(&self, class: PayloadClass, compressed: bool, sequence: u64, payload: &[u8]) {
        if self.observation.view() != UpgradeMessageObservationView::Source {
            return;
        }
        if payload.len() > self.observation.limits().max_message_bytes() {
            self.selected_gap(Some(sequence), UpgradeMessageObservationGapReason::Oversize);
            return;
        }
        if compressed && !self.observation.limits().allow_permessage_deflate() {
            self.selected_gap(
                Some(sequence),
                UpgradeMessageObservationGapReason::UnsupportedCoding,
            );
            return;
        }
        let message = self
            .observation
            .peer_message(class, compressed, sequence, 0, payload);
        if !self.observation.observer().try_observe_source(message) {
            self.selected_gap(
                Some(sequence),
                UpgradeMessageObservationGapReason::AtCapacity,
            );
        }
    }

    fn observe_effective(
        &self,
        class: PayloadClass,
        sequence: u64,
        revision: u64,
        payload: &[u8],
    ) -> bool {
        if self.observation.view() != UpgradeMessageObservationView::Effective {
            return false;
        }
        if payload.len() > self.observation.limits().max_message_bytes() {
            self.selected_gap(Some(sequence), UpgradeMessageObservationGapReason::Oversize);
            return false;
        }
        let message = self
            .observation
            .peer_message(class, false, sequence, revision, payload);
        if self.observation.observer().try_observe_effective(message) {
            true
        } else {
            self.selected_gap(
                Some(sequence),
                UpgradeMessageObservationGapReason::AtCapacity,
            );
            false
        }
    }

    fn complete_effective(
        &self,
        sequence: u64,
        revision: u64,
        publication_state: crate::UpgradeMessagePublicationState,
        outcome: crate::UpgradeMessageDeliveryOutcome,
    ) {
        if self.observation.view() != UpgradeMessageObservationView::Effective {
            return;
        }
        let completion = crate::UpgradeMessageDeliveryCompletion::new(
            self.observation.direction(),
            sequence,
            revision,
            publication_state,
            outcome,
        );
        if !self.observation.observer().try_view_complete(completion) {
            self.selected_gap(
                Some(sequence),
                UpgradeMessageObservationGapReason::AtCapacity,
            );
        }
    }

    fn source_complete(&self, outcome: crate::ForwardingSourceOutcome) {
        let outcome = if self.source_truncated.load(AtomicOrdering::Acquire) {
            crate::ForwardingSourceOutcome::Truncated
        } else {
            outcome
        };
        self.observation
            .observer()
            .source_complete(match self.observation.direction() {
                UpgradeMessageDirection::ClientToUpstream => {
                    crate::UpgradeMessageSourceCompletion::client(outcome)
                }
                UpgradeMessageDirection::UpstreamToClient => {
                    crate::UpgradeMessageSourceCompletion::server(outcome)
                }
            });
    }
}

struct PassiveMessageSourceCompletion {
    context: Option<PassiveMessageObservationContext>,
    completed: bool,
}

impl PassiveMessageSourceCompletion {
    fn new(context: Option<PassiveMessageObservationContext>) -> Self {
        Self {
            context,
            completed: false,
        }
    }

    fn finish(&mut self, cause: UpgradeTerminalCause) {
        if self.completed {
            return;
        }
        self.completed = true;
        if let Some(context) = self.context.as_ref() {
            context.source_complete(source_outcome_from_terminal(cause));
        }
    }
}

impl Drop for PassiveMessageSourceCompletion {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.completed = true;
        if let Some(context) = self.context.as_ref() {
            context.source_complete(crate::ForwardingSourceOutcome::PolicyCancelled);
        }
    }
}

fn source_outcome_from_terminal(cause: UpgradeTerminalCause) -> crate::ForwardingSourceOutcome {
    match cause {
        UpgradeTerminalCause::PeerClosed => crate::ForwardingSourceOutcome::Complete,
        UpgradeTerminalCause::Shutdown
        | UpgradeTerminalCause::Cancelled
        | UpgradeTerminalCause::DownstreamWriteFailed => {
            crate::ForwardingSourceOutcome::PolicyCancelled
        }
        UpgradeTerminalCause::RelayError
        | UpgradeTerminalCause::IdleTimeout
        | UpgradeTerminalCause::LifetimeExpired
        | UpgradeTerminalCause::SetupFailed => crate::ForwardingSourceOutcome::TransportFailure,
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_passively_observed_direction<Reader, Writer>(
    reader: Reader,
    writer: Writer,
    buffer: RelayBuffer,
    direction: WebSocketDirection,
    negotiation: Option<WebSocketNegotiation>,
    capture_context: Option<UpgradeCaptureContext>,
    observation: Option<PassiveMessageObservationContext>,
    processing: Option<MessageProcessingDirection>,
) -> UpgradeTerminalCause
where
    Reader: AsyncRead + Unpin,
    Writer: AsyncWrite + Unpin,
{
    let mut completion = PassiveMessageSourceCompletion::new(observation);
    let cause = relay_observed_websocket_direction(
        reader,
        writer,
        buffer,
        direction,
        negotiation,
        capture_context,
        completion.context.as_ref(),
        processing,
    )
    .await;
    completion.finish(cause);
    cause
}

struct StreamingProtectedMessage {
    encoded_bytes: usize,
    capture: Option<WebSocketMessageCapture>,
    passive: Option<PassiveObservedMessage>,
}

struct DownstreamResourceClose {
    acknowledged: tokio::sync::oneshot::Sender<()>,
}

async fn read_server_frame_start<Reader, Writer>(
    reader: &mut Reader,
    writer: &mut Writer,
    close: &mut Option<tokio::sync::oneshot::Receiver<DownstreamResourceClose>>,
    buffer: &mut [u8],
) -> Result<usize, UpgradeTerminalCause>
where
    Reader: AsyncRead + Unpin,
    Writer: AsyncWrite + Unpin,
{
    loop {
        let Some(receiver) = close.as_mut() else {
            return reader
                .read(buffer)
                .await
                .map_err(|_| UpgradeTerminalCause::RelayError);
        };
        tokio::select! {
            biased;
            request = receiver => {
                *close = None;
                if let Ok(request) = request {
                    let _ = write_close(writer, false, CLOSE_TRY_AGAIN_LATER).await;
                    let _ = request.acknowledged.send(());
                    return Err(UpgradeTerminalCause::RelayError);
                }
            }
            result = reader.read(buffer) => {
                return result.map_err(|_| UpgradeTerminalCause::RelayError);
            }
        }
    }
}

async fn close_client_relay_error<Writer>(
    writer: &mut Writer,
    direction: WebSocketDirection,
    error: RelayProtocolError,
    downstream_close: &mut Option<tokio::sync::oneshot::Sender<DownstreamResourceClose>>,
) where
    Writer: AsyncWrite + Unpin,
{
    match error {
        // The peer's own close was already relayed.
        RelayProtocolError::PolicyDenied(_) | RelayProtocolError::PeerClosed => return,
        RelayProtocolError::PeerDisconnected => {
            let _ = writer.shutdown().await;
            return;
        }
        _ => {}
    }
    if matches!(
        error,
        RelayProtocolError::ResourceAdmission(_) | RelayProtocolError::ScreeningCapacity
    ) {
        if direction.writes_downstream() {
            let _ = write_close(writer, false, CLOSE_TRY_AGAIN_LATER).await;
        } else if let Some(close) = downstream_close.take() {
            let (acknowledged, acknowledgment) = tokio::sync::oneshot::channel();
            if close.send(DownstreamResourceClose { acknowledged }).is_ok() {
                let _ = tokio::time::timeout(RESOURCE_CLOSE_GRACE, acknowledgment).await;
            }
        }
        return;
    }
    let _ = write_close(writer, direction.writes_masked(), close_code(error)).await;
}

#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
async fn relay_observed_websocket_direction<Reader, Writer>(
    mut reader: Reader,
    mut writer: Writer,
    mut buffer: RelayBuffer,
    direction: WebSocketDirection,
    negotiation: Option<WebSocketNegotiation>,
    capture_context: Option<UpgradeCaptureContext>,
    passive_observation: Option<&PassiveMessageObservationContext>,
    mut processing: Option<MessageProcessingDirection>,
) -> UpgradeTerminalCause
where
    Reader: AsyncRead + Unpin,
    Writer: AsyncWrite + Unpin,
{
    let mut no_resource_close = None;
    let mut pending: Option<ObservedMessage> = None;
    let mut sequence = 0_u64;
    let mut capture_sequence = Some(0_u64);
    loop {
        let mut fixed = [0_u8; 2];
        let frame_start = loop {
            let boundary = match processing.as_mut() {
                Some(MessageProcessingDirection::Server {
                    incoming,
                    resource_close,
                    ..
                }) => next_processed_boundary(&mut reader, incoming, resource_close).await,
                Some(processing) => {
                    next_processed_boundary(
                        &mut reader,
                        processing.incoming(),
                        &mut no_resource_close,
                    )
                    .await
                }
                None => ProcessedBoundary::HeaderStart(
                    reader
                        .read(&mut fixed[..1])
                        .await
                        .map(|bytes| (bytes != 0).then_some(fixed[0]))
                        .map_err(|_| RelayProtocolError::Io),
                ),
            };
            match boundary {
                ProcessedBoundary::HeaderStart(start) => break start,
                ProcessedBoundary::Command(Some(PeerWriterCommand::DirectionEnded(_))) => {
                    let processing = processing
                        .as_mut()
                        .expect("command boundary requires processing");
                    *processing.incoming() = None;
                }
                ProcessedBoundary::Command(Some(command)) => {
                    let processing = processing
                        .as_mut()
                        .expect("command boundary requires processing");
                    let command_direction = processing.direction();
                    let (context, delivery_order) = match processing {
                        MessageProcessingDirection::Client {
                            context,
                            delivery_order,
                            ..
                        }
                        | MessageProcessingDirection::Server {
                            context,
                            delivery_order,
                            ..
                        } => (context, delivery_order),
                    };
                    match write_peer_writer_command(
                        &mut writer,
                        command,
                        context,
                        command_direction,
                        delivery_order,
                    )
                    .await
                    {
                        Ok(UpgradeSyntheticAfter::KeepOpen) => {}
                        Ok(UpgradeSyntheticAfter::Close) => {
                            return UpgradeTerminalCause::PeerClosed;
                        }
                        Err(_) => return write_failure_cause(direction.writes_downstream()),
                    }
                }
                ProcessedBoundary::Command(None) => {
                    if let Some(processing) = processing.as_mut() {
                        *processing.incoming() = None;
                    }
                }
                ProcessedBoundary::ResourceClose(Ok(request)) => {
                    let result = write_close(
                        &mut writer,
                        direction.writes_masked(),
                        CLOSE_TRY_AGAIN_LATER,
                    )
                    .await;
                    let _ = request.acknowledged.send(());
                    return if result.is_ok() {
                        UpgradeTerminalCause::RelayError
                    } else {
                        write_failure_cause(direction.writes_downstream())
                    };
                }
                ProcessedBoundary::ResourceClose(Err(_)) => {
                    if let Some(MessageProcessingDirection::Server { resource_close, .. }) =
                        processing.as_mut()
                    {
                        *resource_close = None;
                    }
                }
                ProcessedBoundary::Parked(_) => unreachable!("observed relay does not park frames"),
            }
        };
        match frame_start {
            Ok(Some(first)) => fixed[0] = first,
            Ok(None) => {
                if let Some(message) = pending.as_ref()
                    && let (Some(observation), Some(passive)) =
                        (passive_observation, message.passive.as_ref())
                {
                    observation.truncate_pending(passive);
                }
                notify_peer_direction_end(processing.as_ref(), PeerDirectionEnd::ReadHalfClosed)
                    .await;
                let _ = writer.shutdown().await;
                return UpgradeTerminalCause::PeerClosed;
            }
            Err(_) => return UpgradeTerminalCause::RelayError,
        }
        if reader.read_exact(&mut fixed[1..]).await.is_err() {
            return UpgradeTerminalCause::RelayError;
        }

        let fin = fixed[0] & 0x80 != 0;
        let compressed = fixed[0] & 0x40 != 0;
        let reserved_invalid = fixed[0] & 0x30 != 0;
        let opcode = OpCode::parse(fixed[0] & 0x0f).ok();
        let validate_control = processing.is_some() && opcode.is_some_and(OpCode::is_control);
        if !validate_control && writer.write_all(&fixed).await.is_err() {
            return write_failure_cause(direction.writes_downstream());
        }
        let masked = fixed[1] & 0x80 != 0;
        let mut payload_len = u64::from(fixed[1] & 0x7f);
        let mut canonical_length = true;
        let mut extended = [0_u8; 8];
        let extended_len;
        if payload_len == 126 {
            extended_len = 2;
            if reader
                .read_exact(&mut extended[..extended_len])
                .await
                .is_err()
            {
                return UpgradeTerminalCause::RelayError;
            }
            if !validate_control && writer.write_all(&extended[..extended_len]).await.is_err() {
                return write_failure_cause(direction.writes_downstream());
            }
            payload_len = u64::from(u16::from_be_bytes([extended[0], extended[1]]));
            canonical_length = payload_len >= 126;
        } else if payload_len == 127 {
            extended_len = 8;
            if reader.read_exact(&mut extended).await.is_err() {
                return UpgradeTerminalCause::RelayError;
            }
            if !validate_control && writer.write_all(&extended).await.is_err() {
                return write_failure_cause(direction.writes_downstream());
            }
            payload_len = u64::from_be_bytes(extended);
            canonical_length = payload_len > u64::from(u16::MAX) && payload_len & (1 << 63) == 0;
        } else {
            extended_len = 0;
        }

        let mask = if masked {
            let mut mask = [0_u8; 4];
            if reader.read_exact(&mut mask).await.is_err() {
                return UpgradeTerminalCause::RelayError;
            }
            if !validate_control && writer.write_all(&mask).await.is_err() {
                return write_failure_cause(direction.writes_downstream());
            }
            Some(mask)
        } else {
            None
        };

        let frame_observable = canonical_length
            && masked == direction.reads_masked()
            && !reserved_invalid
            && opcode.is_some();
        if !frame_observable
            || opcode.is_some_and(|opcode| {
                opcode.is_control() && (!fin || compressed || payload_len > 125)
            })
            || (opcode == Some(OpCode::Continuation) && (compressed || pending.is_none()))
        {
            capture_sequence = capture_sequence.and_then(|value| value.checked_add(1));
        }
        let closes_direction =
            frame_observable && fin && payload_len <= 125 && opcode == Some(OpCode::Close);
        if validate_control {
            let valid_header = frame_observable && fin && !compressed && payload_len <= 125;
            let mut wire_payload = [0_u8; 125];
            let payload_len = usize::try_from(payload_len).unwrap_or(usize::MAX);
            let readable_payload_len = payload_len.min(wire_payload.len());
            if !valid_header
                || payload_len > wire_payload.len()
                || reader
                    .read_exact(&mut wire_payload[..readable_payload_len])
                    .await
                    .is_err()
            {
                if let (Some(observation), Some(message)) = (passive_observation, pending.as_ref())
                    && let Some(passive) = message.passive.as_ref()
                {
                    observation.truncate_pending(passive);
                }
                let _ =
                    write_close(&mut writer, direction.writes_masked(), CLOSE_PROTOCOL_ERROR).await;
                return UpgradeTerminalCause::RelayError;
            }
            let wire_payload = &wire_payload[..payload_len];
            let mut semantic_payload = [0_u8; 125];
            semantic_payload[..payload_len].copy_from_slice(wire_payload);
            if let Some(mask) = mask {
                for (index, byte) in semantic_payload[..payload_len].iter_mut().enumerate() {
                    *byte ^= mask[index % mask.len()];
                }
            }
            if validate_close_payload(
                opcode.expect("validated control opcode exists"),
                &semantic_payload[..payload_len],
                direction,
            )
            .is_err()
            {
                if let (Some(observation), Some(message)) = (passive_observation, pending.as_ref())
                    && let Some(passive) = message.passive.as_ref()
                {
                    observation.truncate_pending(passive);
                }
                let _ =
                    write_close(&mut writer, direction.writes_masked(), CLOSE_PROTOCOL_ERROR).await;
                return UpgradeTerminalCause::RelayError;
            }
            let write_result = async {
                writer.write_all(&fixed).await?;
                writer.write_all(&extended[..extended_len]).await?;
                if let Some(mask) = mask {
                    writer.write_all(&mask).await?;
                }
                writer.write_all(wire_payload).await?;
                writer.flush().await
            }
            .await;
            if write_result.is_err() {
                return write_failure_cause(direction.writes_downstream());
            }
            if closes_direction {
                if let (Some(observation), Some(message)) = (passive_observation, pending.as_ref())
                    && let Some(passive) = message.passive.as_ref()
                {
                    observation.truncate_pending(passive);
                }
                notify_peer_direction_end(processing.as_ref(), PeerDirectionEnd::CloseFrame).await;
                return UpgradeTerminalCause::PeerClosed;
            }
            continue;
        }
        let mut completed_capture = None;
        let mut completed_passive = None;
        let mut completed_logical_message = false;
        match opcode {
            Some(opcode) if opcode.is_control() => {
                if !fin || compressed || payload_len > 125 {
                    if let Some(message) = pending.as_ref()
                        && let (Some(observation), Some(passive)) =
                            (passive_observation, message.passive.as_ref())
                    {
                        observation.truncate_pending(passive);
                    }
                    pending = None;
                }
            }
            Some(opcode) if opcode.is_data() => {
                let message_capture_sequence = capture_sequence;
                capture_sequence = capture_sequence.and_then(|value| value.checked_add(1));
                let conflicts_with_pending = pending.is_some();
                if conflicts_with_pending {
                    if let Some(message) = pending.as_ref()
                        && let (Some(observation), Some(passive)) =
                            (passive_observation, message.passive.as_ref())
                    {
                        observation.truncate_pending(passive);
                    }
                    pending = None;
                }
                let class = if opcode == OpCode::Text {
                    PayloadClass::Text
                } else {
                    PayloadClass::Binary
                };
                let compression_valid = negotiation
                    .is_some_and(|negotiation| !compressed || negotiation.permessage_deflate);
                if let Some(observation) = passive_observation {
                    if !frame_observable {
                        observation.disable(
                            Some(sequence),
                            UpgradeMessageObservationGapReason::InvalidMessage,
                        );
                    } else if !compression_valid {
                        observation.disable(
                            Some(sequence),
                            UpgradeMessageObservationGapReason::UnsupportedCoding,
                        );
                    } else if usize::try_from(payload_len).is_err() {
                        observation
                            .disable(Some(sequence), UpgradeMessageObservationGapReason::Oversize);
                    }
                }
                let mut capture =
                    (frame_observable && compression_valid && !conflicts_with_pending)
                        .then(|| {
                            capture_context.as_ref().and_then(|capture| {
                                capture.begin_message(
                                    direction,
                                    compressed,
                                    class,
                                    message_capture_sequence?,
                                    negotiation?,
                                )
                            })
                        })
                        .flatten();
                let passive = (frame_observable && compression_valid && !conflicts_with_pending)
                    .then(|| {
                        passive_observation.and_then(|observation| {
                            usize::try_from(payload_len).ok().and_then(|payload_len| {
                                observation.begin_message(class, compressed, sequence, payload_len)
                            })
                        })
                    })
                    .flatten();
                if let Some(capture) = capture.as_mut() {
                    if let Ok(bytes) = usize::try_from(payload_len) {
                        capture.begin_frame(bytes);
                    } else {
                        capture.omit_body();
                    }
                }
                if fin {
                    completed_capture = capture.take();
                    completed_passive = passive;
                    completed_logical_message = true;
                } else {
                    pending = Some(ObservedMessage { capture, passive });
                }
            }
            Some(OpCode::Continuation) => {
                if compressed || !frame_observable {
                    if let Some(message) = pending.as_ref()
                        && let (Some(observation), Some(passive)) =
                            (passive_observation, message.passive.as_ref())
                    {
                        observation.truncate_pending(passive);
                    }
                    pending = None;
                } else if fin {
                    if let Some(message) = pending.take() {
                        completed_capture = message.capture;
                        completed_passive = message.passive;
                        completed_logical_message = true;
                    } else if let Some(observation) = passive_observation {
                        observation
                            .disable(None, UpgradeMessageObservationGapReason::InvalidMessage);
                    }
                    if let Some(capture) = completed_capture.as_mut() {
                        if let Ok(bytes) = usize::try_from(payload_len) {
                            capture.begin_frame(bytes);
                        } else {
                            capture.omit_body();
                        }
                    }
                } else if let Some(message) = pending.as_mut() {
                    if let Some(capture) = message.capture.as_mut() {
                        if let Ok(bytes) = usize::try_from(payload_len) {
                            capture.begin_frame(bytes);
                        } else {
                            capture.omit_body();
                        }
                    }
                } else if let Some(observation) = passive_observation {
                    observation.disable(None, UpgradeMessageObservationGapReason::InvalidMessage);
                }
            }
            _ => {
                if let Some(message) = pending.as_ref()
                    && let (Some(observation), Some(passive)) =
                        (passive_observation, message.passive.as_ref())
                {
                    observation.truncate_pending(passive);
                }
                pending = None;
            }
        }

        let mut remaining = payload_len;
        let mut offset = 0_u64;
        while remaining != 0 {
            if buffer.0.is_empty() {
                return UpgradeTerminalCause::RelayError;
            }
            let chunk = usize::try_from(remaining.min(buffer.0.len() as u64))
                .expect("relay buffer length fits usize");
            if reader.read_exact(&mut buffer.0[..chunk]).await.is_err() {
                return UpgradeTerminalCause::RelayError;
            }
            if writer.write_all(&buffer.0[..chunk]).await.is_err() {
                return write_failure_cause(direction.writes_downstream());
            }
            if opcode.is_some_and(OpCode::is_control) {
                // Control frames may interrupt a fragmented message but their
                // payload is never part of that message's capture or observer.
                remaining -= chunk as u64;
                offset += chunk as u64;
                continue;
            }
            if (completed_capture.is_some()
                || pending
                    .as_ref()
                    .is_some_and(|message| message.capture.is_some())
                || completed_passive.is_some()
                || pending
                    .as_ref()
                    .is_some_and(|message| message.passive.is_some()))
                && let Some(mask) = mask
            {
                let mask_offset = usize::try_from(offset % mask.len() as u64)
                    .expect("mask-relative offset fits usize");
                for (index, byte) in buffer.0[..chunk].iter_mut().enumerate() {
                    *byte ^= mask[(mask_offset + index) % mask.len()];
                }
            }
            if let Some(capture) = completed_capture.as_mut().or_else(|| {
                pending
                    .as_mut()
                    .and_then(|message| message.capture.as_mut())
            }) {
                capture.push_bytes(&buffer.0[..chunk]);
            }
            if let (Some(observation), Some(passive)) =
                (passive_observation, completed_passive.as_mut())
            {
                if !observation.push(passive, &buffer.0[..chunk]) {
                    completed_passive = None;
                }
            } else if let (Some(observation), Some(passive)) = (
                passive_observation,
                pending
                    .as_mut()
                    .and_then(|message| message.passive.as_mut()),
            ) && !observation.push(passive, &buffer.0[..chunk])
            {
                pending.as_mut().expect("pending message exists").passive = None;
            }
            remaining -= chunk as u64;
            offset += chunk as u64;
        }
        if let Some(capture) = completed_capture {
            capture.finish();
        }
        if writer.flush().await.is_err() {
            if let (Some(observation), Some(message)) = (passive_observation, completed_passive) {
                observation.finish_message(message, false);
            }
            return write_failure_cause(direction.writes_downstream());
        }
        if let (Some(observation), Some(message)) = (passive_observation, completed_passive) {
            observation.finish_message(message, true);
        }
        if completed_logical_message {
            if direction == WebSocketDirection::UpstreamToClient
                && let Some(MessageProcessingDirection::Server { delivery_order, .. }) =
                    processing.as_mut()
            {
                *delivery_order = delivery_order.saturating_add(1);
            }
            sequence = sequence.saturating_add(1);
        }
        if closes_direction {
            if let Some(message) = pending.as_ref()
                && let (Some(observation), Some(passive)) =
                    (passive_observation, message.passive.as_ref())
            {
                observation.truncate_pending(passive);
            }
            notify_peer_direction_end(processing.as_ref(), PeerDirectionEnd::CloseFrame).await;
            return UpgradeTerminalCause::PeerClosed;
        }
    }
}

struct ProtectedServerRelayResources {
    capture: Option<UpgradeCaptureContext>,
    control: ControlBuffer,
    downstream_resource_close: tokio::sync::oneshot::Receiver<DownstreamResourceClose>,
}

#[allow(clippy::too_many_lines)]
async fn relay_protected_server_websocket_direction<Reader, Writer>(
    mut reader: Reader,
    mut writer: Writer,
    mut buffer: RelayBuffer,
    profile: RedactionProfile,
    negotiation: WebSocketNegotiation,
    resources: ProtectedServerRelayResources,
    passive_observation: Option<PassiveMessageObservationContext>,
) -> UpgradeTerminalCause
where
    Reader: AsyncRead + Unpin,
    Writer: AsyncWrite + Unpin,
{
    let mut source_completion = PassiveMessageSourceCompletion::new(passive_observation.clone());
    let cause = relay_protected_server_websocket_direction_inner(
        &mut reader,
        &mut writer,
        &mut buffer,
        &profile,
        negotiation,
        resources,
        passive_observation.as_ref(),
    )
    .await;
    source_completion.finish(cause);
    cause
}

#[allow(clippy::too_many_lines)]
async fn relay_protected_server_websocket_direction_inner<Reader, Writer>(
    reader: &mut Reader,
    writer: &mut Writer,
    buffer: &mut RelayBuffer,
    profile: &RedactionProfile,
    negotiation: WebSocketNegotiation,
    resources: ProtectedServerRelayResources,
    passive_observation: Option<&PassiveMessageObservationContext>,
) -> UpgradeTerminalCause
where
    Reader: AsyncRead + Unpin,
    Writer: AsyncWrite + Unpin,
{
    let ProtectedServerRelayResources {
        capture: capture_context,
        mut control,
        downstream_resource_close,
    } = resources;
    let mut pending: Option<StreamingProtectedMessage> = None;
    let mut downstream_resource_close = Some(downstream_resource_close);
    let mut sequence = 0_u64;
    loop {
        let mut fixed = [0_u8; 2];
        match read_server_frame_start(
            &mut *reader,
            &mut *writer,
            &mut downstream_resource_close,
            &mut fixed[..1],
        )
        .await
        {
            Ok(0) => {
                if let (Some(observation), Some(message)) = (passive_observation, pending.as_ref())
                    && let Some(passive) = message.passive.as_ref()
                {
                    observation.truncate_pending(passive);
                }
                let _ = writer.shutdown().await;
                return UpgradeTerminalCause::PeerClosed;
            }
            Ok(1) => {}
            Ok(_) => unreachable!("one-byte WebSocket read returned more than one byte"),
            Err(_) => return UpgradeTerminalCause::RelayError,
        }
        if reader.read_exact(&mut fixed[1..]).await.is_err() {
            return UpgradeTerminalCause::RelayError;
        }

        let fin = fixed[0] & 0x80 != 0;
        let compressed = fixed[0] & 0x40 != 0;
        let reserved_invalid = fixed[0] & 0x30 != 0;
        let Ok(opcode) = OpCode::parse(fixed[0] & 0x0f) else {
            let _ = write_close(&mut *writer, false, CLOSE_PROTOCOL_ERROR).await;
            return UpgradeTerminalCause::RelayError;
        };
        if fixed[1] & 0x80 != 0 {
            let _ = write_close(&mut *writer, false, CLOSE_PROTOCOL_ERROR).await;
            return UpgradeTerminalCause::RelayError;
        }

        let mut extended = [0_u8; 8];
        let (payload_len, extended_len, canonical_length) = match fixed[1] & 0x7f {
            126 => {
                if reader.read_exact(&mut extended[..2]).await.is_err() {
                    return UpgradeTerminalCause::RelayError;
                }
                let len = u64::from(u16::from_be_bytes([extended[0], extended[1]]));
                (len, 2, len >= 126)
            }
            127 => {
                if reader.read_exact(&mut extended).await.is_err() {
                    return UpgradeTerminalCause::RelayError;
                }
                let len = u64::from_be_bytes(extended);
                (len, 8, len > u64::from(u16::MAX) && len & (1 << 63) == 0)
            }
            len => (u64::from(len), 0, true),
        };
        let Ok(payload_len) = usize::try_from(payload_len) else {
            let _ = write_close(&mut *writer, false, CLOSE_MESSAGE_TOO_BIG).await;
            return UpgradeTerminalCause::RelayError;
        };
        if !canonical_length
            || reserved_invalid
            || profile.validate_websocket_frame(payload_len).is_err()
        {
            let code = if canonical_length && !reserved_invalid {
                CLOSE_MESSAGE_TOO_BIG
            } else {
                CLOSE_PROTOCOL_ERROR
            };
            let _ = write_close(&mut *writer, false, code).await;
            return UpgradeTerminalCause::RelayError;
        }

        if opcode.is_control() {
            if !fin || compressed || payload_len > 125 {
                let _ = write_close(&mut *writer, false, CLOSE_PROTOCOL_ERROR).await;
                return UpgradeTerminalCause::RelayError;
            }
            let Ok(payload) = control.payload_mut(payload_len) else {
                let _ = write_close(&mut *writer, false, CLOSE_PROTOCOL_ERROR).await;
                return UpgradeTerminalCause::RelayError;
            };
            if reader.read_exact(payload).await.is_err() {
                return UpgradeTerminalCause::RelayError;
            }
            if validate_close_payload(opcode, payload, WebSocketDirection::UpstreamToClient)
                .is_err()
            {
                let _ = write_close(&mut *writer, false, CLOSE_PROTOCOL_ERROR).await;
                return UpgradeTerminalCause::RelayError;
            }
            if writer.write_all(&fixed).await.is_err()
                || writer.write_all(&extended[..extended_len]).await.is_err()
                || writer.write_all(payload).await.is_err()
            {
                return UpgradeTerminalCause::DownstreamWriteFailed;
            }
            if writer.flush().await.is_err() {
                return UpgradeTerminalCause::DownstreamWriteFailed;
            }
            if opcode == OpCode::Close {
                return UpgradeTerminalCause::PeerClosed;
            }
            continue;
        }

        let mut completed_capture = None;
        let mut continued_passive = None;
        if opcode.is_data() {
            if pending.is_some() || (compressed && !negotiation.permessage_deflate) {
                let _ = write_close(&mut *writer, false, CLOSE_PROTOCOL_ERROR).await;
                return UpgradeTerminalCause::RelayError;
            }
            if profile
                .validate_encoded_websocket_message(payload_len)
                .is_err()
            {
                let _ = write_close(&mut *writer, false, CLOSE_MESSAGE_TOO_BIG).await;
                return UpgradeTerminalCause::RelayError;
            }
            let class = if opcode == OpCode::Text {
                PayloadClass::Text
            } else {
                PayloadClass::Binary
            };
            let mut capture = capture_context.as_ref().and_then(|context| {
                context.begin_message(
                    WebSocketDirection::UpstreamToClient,
                    compressed,
                    class,
                    sequence,
                    negotiation,
                )
            });
            if let Some(capture) = capture.as_mut() {
                capture.begin_frame(payload_len);
            }
            if fin {
                completed_capture = capture;
            } else {
                let passive = passive_observation.and_then(|observation| {
                    observation.begin_message(class, compressed, sequence, payload_len)
                });
                pending = Some(StreamingProtectedMessage {
                    encoded_bytes: payload_len,
                    capture,
                    passive,
                });
            }
        } else {
            if compressed {
                let _ = write_close(&mut *writer, false, CLOSE_PROTOCOL_ERROR).await;
                return UpgradeTerminalCause::RelayError;
            }
            let Some(message) = pending.as_mut() else {
                let _ = write_close(&mut *writer, false, CLOSE_PROTOCOL_ERROR).await;
                return UpgradeTerminalCause::RelayError;
            };
            let Some(encoded_bytes) = message.encoded_bytes.checked_add(payload_len) else {
                let _ = write_close(&mut *writer, false, CLOSE_MESSAGE_TOO_BIG).await;
                return UpgradeTerminalCause::RelayError;
            };
            if profile
                .validate_encoded_websocket_message(encoded_bytes)
                .is_err()
            {
                let _ = write_close(&mut *writer, false, CLOSE_MESSAGE_TOO_BIG).await;
                return UpgradeTerminalCause::RelayError;
            }
            message.encoded_bytes = encoded_bytes;
            if let Some(capture) = message.capture.as_mut() {
                capture.begin_frame(payload_len);
            }
            if fin && let Some(message) = pending.take() {
                completed_capture = message.capture;
                continued_passive = message.passive;
            }
        }

        let mut completed_passive = if fin && opcode.is_data() {
            passive_observation.and_then(|observation| {
                let class = if opcode == OpCode::Text {
                    PayloadClass::Text
                } else {
                    PayloadClass::Binary
                };
                observation.begin_message(class, compressed, sequence, payload_len)
            })
        } else if fin && opcode == OpCode::Continuation {
            continued_passive
        } else {
            None
        };

        if writer.write_all(&fixed).await.is_err()
            || writer.write_all(&extended[..extended_len]).await.is_err()
        {
            return UpgradeTerminalCause::DownstreamWriteFailed;
        }
        let mut remaining = payload_len;
        while remaining != 0 {
            if buffer.0.is_empty() {
                return UpgradeTerminalCause::RelayError;
            }
            let chunk = remaining.min(buffer.0.len());
            if reader.read_exact(&mut buffer.0[..chunk]).await.is_err() {
                return UpgradeTerminalCause::RelayError;
            }
            if let Some(capture) = completed_capture.as_mut().or_else(|| {
                pending
                    .as_mut()
                    .and_then(|message| message.capture.as_mut())
            }) {
                capture.push_bytes(&buffer.0[..chunk]);
            }
            if writer.write_all(&buffer.0[..chunk]).await.is_err() {
                return UpgradeTerminalCause::DownstreamWriteFailed;
            }
            if let (Some(observation), Some(passive)) =
                (passive_observation, completed_passive.as_mut())
            {
                if !observation.push(passive, &buffer.0[..chunk]) {
                    completed_passive = None;
                }
            } else if let (Some(observation), Some(passive)) = (
                passive_observation,
                pending
                    .as_mut()
                    .and_then(|message| message.passive.as_mut()),
            ) && !observation.push(passive, &buffer.0[..chunk])
            {
                pending.as_mut().expect("pending message exists").passive = None;
            }
            remaining -= chunk;
        }
        if let Some(capture) = completed_capture {
            capture.finish();
        }
        if writer.flush().await.is_err() {
            if let (Some(observation), Some(message)) = (passive_observation, completed_passive) {
                observation.finish_message(message, false);
            }
            return UpgradeTerminalCause::DownstreamWriteFailed;
        }
        if let (Some(observation), Some(message)) = (passive_observation, completed_passive) {
            observation.finish_message(message, true);
        }
        if fin && (opcode.is_data() || opcode == OpCode::Continuation) {
            sequence = sequence.saturating_add(1);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WebSocketDirection {
    ClientToUpstream,
    UpstreamToClient,
}

impl WebSocketDirection {
    fn reads_masked(self) -> bool {
        self == Self::ClientToUpstream
    }

    fn writes_masked(self) -> bool {
        self == Self::ClientToUpstream
    }

    fn writes_downstream(self) -> bool {
        self == Self::UpstreamToClient
    }
}

impl From<WebSocketDirection> for UpgradeMessageDirection {
    fn from(direction: WebSocketDirection) -> Self {
        match direction {
            WebSocketDirection::ClientToUpstream => Self::ClientToUpstream,
            WebSocketDirection::UpstreamToClient => Self::UpstreamToClient,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OpCode {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl OpCode {
    fn parse(value: u8) -> Result<Self, RelayProtocolError> {
        match value {
            0x0 => Ok(Self::Continuation),
            0x1 => Ok(Self::Text),
            0x2 => Ok(Self::Binary),
            0x8 => Ok(Self::Close),
            0x9 => Ok(Self::Ping),
            0xa => Ok(Self::Pong),
            _ => Err(RelayProtocolError::Protocol),
        }
    }

    fn value(self) -> u8 {
        match self {
            Self::Continuation => 0x0,
            Self::Text => 0x1,
            Self::Binary => 0x2,
            Self::Close => 0x8,
            Self::Ping => 0x9,
            Self::Pong => 0xa,
        }
    }

    fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }

    fn is_data(self) -> bool {
        matches!(self, Self::Text | Self::Binary)
    }
}

#[allow(clippy::struct_excessive_bools)]
struct Frame {
    fin: bool,
    compressed: bool,
    rsv2: bool,
    rsv3: bool,
    opcode: OpCode,
    payload: WireBytes,
}

struct PendingMessage {
    opcode: OpCode,
    compressed: bool,
    payload: WireBytes,
    capture: Option<WebSocketMessageCapture>,
    admission: ProtectedMessageAdmission,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RelayProtocolError {
    Io,
    /// Publishing a server message to the downstream client failed.
    DownstreamPublication,
    Protocol,
    /// A text message or close reason was not valid UTF-8.
    InvalidText,
    /// A payload class disagrees with the wire redaction profile representation.
    Representation,
    /// The hook returned a decision the binding does not admit.
    InvalidDecision,
    FrameTooLarge,
    MessageTooLarge,
    Compression,
    Allocation,
    ResourceAdmission(UpgradeAdmissionDenial),
    ScreeningCapacity,
    PolicyDenied(UpgradeTerminalCause),
    PolicyClosed,
    /// The client closed while a decision was held; its close was relayed.
    PeerClosed,
    /// The client disconnected while a decision was held.
    PeerDisconnected,
}

#[allow(clippy::too_many_arguments)]
async fn relay_websocket_direction<Reader, Writer>(
    reader: Reader,
    writer: Writer,
    relay_buffer: RelayBuffer,
    profile: RedactionProfile,
    extensions: WebSocketNegotiation,
    direction: WebSocketDirection,
    capture_context: Option<UpgradeCaptureContext>,
    wire: Arc<WireBufferPool>,
    control: ControlBuffer,
    downstream_resource_close: Option<tokio::sync::oneshot::Sender<DownstreamResourceClose>>,
    passive_observation: Option<PassiveMessageObservationContext>,
) -> UpgradeTerminalCause
where
    Reader: AsyncRead + Unpin,
    Writer: AsyncWrite + Unpin,
{
    let limits = LogicalMessageLimits {
        frame: profile.limits().max_frame_bytes(),
        message: profile.limits().max_message_bytes(),
    };
    let mut completion = PassiveMessageSourceCompletion::new(passive_observation.clone());
    let cause = relay_websocket_direction_with_boundary(
        reader,
        writer,
        relay_buffer,
        Some(profile),
        limits,
        extensions,
        direction,
        capture_context,
        wire,
        control,
        downstream_resource_close,
        None,
        passive_observation,
        || {},
    )
    .await;
    completion.finish(cause);
    cause
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn relay_websocket_direction_with_boundary<Reader, Writer, Boundary>(
    mut reader: Reader,
    mut writer: Writer,
    _relay_buffer: RelayBuffer,
    profile: Option<RedactionProfile>,
    limits: LogicalMessageLimits,
    extensions: WebSocketNegotiation,
    direction: WebSocketDirection,
    capture_context: Option<UpgradeCaptureContext>,
    wire: Arc<WireBufferPool>,
    mut control: ControlBuffer,
    downstream_resource_close: Option<tokio::sync::oneshot::Sender<DownstreamResourceClose>>,
    processing: Option<MessageProcessingDirection>,
    passive_observation: Option<PassiveMessageObservationContext>,
    mut on_message_boundary: Boundary,
) -> UpgradeTerminalCause
where
    Reader: AsyncRead + Unpin,
    Writer: AsyncWrite + Unpin,
    Boundary: FnMut(),
{
    let mut pending: Option<PendingMessage> = None;
    let mut downstream_resource_close = downstream_resource_close;
    let mut processing = processing;
    let mut sequence = 0_u64;
    let mut no_resource_close = None;
    // Client data frames read while a decision was held: at most one bounded
    // successor message was read ahead so control frames behind it stayed
    // live, and the next data frame header (if any) was parked unread, which
    // stops admitting client data without queueing it.
    let mut parked: VecDeque<ParkedFrame> = VecDeque::new();
    let mut deferred_capacity_command = None;
    macro_rules! capacity_fallback {
        ($header:expr, $prefix:expr, $prefetched:expr, $denial:expr) => {{
            if let Some(processing) = processing.as_ref() {
                processing
                    .context()
                    .capacity_skipped(direction.into(), sequence, 0, $denial);
            }
            if let Some(observation) = passive_observation.as_ref() {
                for view in observation.views.iter().flatten() {
                    view.selected_gap(
                        Some(sequence),
                        UpgradeMessageObservationGapReason::AtCapacity,
                    );
                }
            }
            let result = relay_capacity_message(
                &mut reader,
                &mut writer,
                $header,
                $prefix,
                $prefetched,
                &mut parked,
                limits,
                extensions,
                direction,
                &wire,
                &mut control,
                processing.as_mut(),
                &mut deferred_capacity_command,
            )
            .await;
            if let Err(error) = result {
                // The helper already wrote/acknowledged these closes and set
                // the source disposition. Do not emit a second close or turn
                // policy cancellation into a transport failure.
                if matches!(
                    error,
                    RelayProtocolError::PeerClosed | RelayProtocolError::PolicyClosed
                ) {
                    return policy_close_terminal(error);
                }

                if let Some(processing) = processing.as_ref() {
                    processing.note_server_source_error(error);
                }

                close_client_relay_error(
                    &mut writer,
                    direction,
                    error,
                    &mut downstream_resource_close,
                )
                .await;
                return policy_close_terminal(error);
            }
            if let Some(MessageProcessingDirection::Server { delivery_order, .. }) =
                processing.as_mut()
            {
                *delivery_order = delivery_order.saturating_add(1);
            }
            sequence = match sequence.checked_add(1) {
                Some(sequence) => sequence,
                None => return UpgradeTerminalCause::RelayError,
            };
            continue;
        }};
    }
    loop {
        let boundary = if let Some(command) = deferred_capacity_command.take() {
            ProcessedBoundary::Command(Some(command))
        } else if let Some(frame) = parked.pop_front() {
            ProcessedBoundary::Parked(frame)
        } else {
            match processing.as_mut() {
                Some(MessageProcessingDirection::Client { incoming, .. }) => {
                    next_processed_boundary(&mut reader, incoming, &mut no_resource_close).await
                }
                Some(MessageProcessingDirection::Server {
                    incoming,
                    resource_close,
                    ..
                }) => next_processed_boundary(&mut reader, incoming, resource_close).await,
                _ => ProcessedBoundary::HeaderStart(read_frame_start(&mut reader).await),
            }
        };
        let header_start = match boundary {
            ProcessedBoundary::HeaderStart(start) => start.map(HeaderStart::from_read),
            ProcessedBoundary::Parked(frame) => Ok(HeaderStart::Parked(frame)),
            ProcessedBoundary::Command(Some(PeerWriterCommand::DirectionEnded(_))) => {
                let Some(processing) = processing.as_mut() else {
                    return UpgradeTerminalCause::RelayError;
                };
                *processing.incoming() = None;
                continue;
            }
            ProcessedBoundary::Command(Some(command)) => {
                let Some(processing) = processing.as_mut() else {
                    return UpgradeTerminalCause::RelayError;
                };
                let direction = processing.direction();
                let (context, delivery_order) = match processing {
                    MessageProcessingDirection::Client {
                        context,
                        delivery_order,
                        ..
                    }
                    | MessageProcessingDirection::Server {
                        context,
                        delivery_order,
                        ..
                    } => (context, delivery_order),
                };
                match write_peer_writer_command(
                    &mut writer,
                    command,
                    context,
                    direction,
                    delivery_order,
                )
                .await
                {
                    Ok(UpgradeSyntheticAfter::KeepOpen) => continue,
                    Ok(UpgradeSyntheticAfter::Close) => {
                        processing.set_server_source_outcome(SERVER_SOURCE_POLICY_CANCELLED);
                        return UpgradeTerminalCause::PeerClosed;
                    }
                    Err(_) => {
                        processing.set_server_source_outcome(SERVER_SOURCE_POLICY_CANCELLED);
                        return UpgradeTerminalCause::DownstreamWriteFailed;
                    }
                }
            }
            ProcessedBoundary::Command(None) => {
                if let Some(processing) = processing.as_mut() {
                    *processing.incoming() = None;
                }
                continue;
            }
            ProcessedBoundary::ResourceClose(Ok(request)) => {
                if let Some(processing) = processing.as_ref() {
                    processing.set_server_source_outcome(SERVER_SOURCE_POLICY_CANCELLED);
                }
                let _ = write_close(&mut writer, false, CLOSE_TRY_AGAIN_LATER).await;
                let _ = request.acknowledged.send(());
                return UpgradeTerminalCause::RelayError;
            }
            ProcessedBoundary::ResourceClose(Err(_)) => {
                if let Some(MessageProcessingDirection::Server { resource_close, .. }) =
                    processing.as_mut()
                {
                    *resource_close = None;
                }
                continue;
            }
        };
        let mut prefetched: Option<ParkedPayload> = None;
        let header = match header_start {
            Ok(HeaderStart::First(first)) => match read_frame_header_after_start(
                &mut reader,
                first,
                direction.reads_masked(),
                limits.frame,
            )
            .await
            {
                Ok(header) => header,
                Err(error) => {
                    if let Some(processing) = processing.as_ref() {
                        processing.note_server_source_error(error);
                    }
                    close_client_relay_error(
                        &mut writer,
                        direction,
                        error,
                        &mut downstream_resource_close,
                    )
                    .await;
                    return UpgradeTerminalCause::RelayError;
                }
            },
            Ok(HeaderStart::Parked(frame)) => {
                prefetched = frame.payload;
                frame.header
            }
            Ok(HeaderStart::Eof) => {
                if pending.is_some() {
                    if let Some(processing) = processing.as_ref() {
                        processing.set_server_source_outcome(SERVER_SOURCE_TRANSPORT_FAILURE);
                    }
                    return UpgradeTerminalCause::RelayError;
                }
                notify_peer_direction_end(processing.as_ref(), PeerDirectionEnd::ReadHalfClosed)
                    .await;
                let _ = writer.shutdown().await;
                return UpgradeTerminalCause::PeerClosed;
            }
            Err(error) => {
                if let Some(processing) = processing.as_ref() {
                    processing.note_server_source_error(error);
                }
                close_client_relay_error(
                    &mut writer,
                    direction,
                    error,
                    &mut downstream_resource_close,
                )
                .await;
                return UpgradeTerminalCause::RelayError;
            }
        };

        if header.opcode.is_control() {
            let admission = if let Some(message) = pending.as_ref() {
                message.admission.clone()
            } else {
                match wire.begin_message() {
                    Ok(admission) => admission,
                    Err(error) => {
                        if matches!(error, RelayProtocolError::ResourceAdmission(_))
                            && capacity_continues(processing.as_ref(), direction)
                        {
                            if let Some(processing) = processing.as_ref() {
                                processing.context().capacity_skipped(
                                    direction.into(),
                                    sequence,
                                    0,
                                    resource_denial(error),
                                );
                            }
                            let result = relay_capacity_control(
                                &mut reader,
                                &mut writer,
                                header,
                                &mut control,
                                direction,
                            )
                            .await;
                            match result {
                                Ok(ControlRelay::Continue) => continue,
                                Ok(ControlRelay::Closed) => {
                                    notify_peer_direction_end(
                                        processing.as_ref(),
                                        PeerDirectionEnd::CloseFrame,
                                    )
                                    .await;
                                    return UpgradeTerminalCause::PeerClosed;
                                }
                                Err(error) => {
                                    close_client_relay_error(
                                        &mut writer,
                                        direction,
                                        error,
                                        &mut downstream_resource_close,
                                    )
                                    .await;
                                    return policy_close_terminal(error);
                                }
                            }
                        }

                        if let Some(processing) = processing.as_ref() {
                            processing.note_server_source_error(error);
                        }
                        close_client_relay_error(
                            &mut writer,
                            direction,
                            error,
                            &mut downstream_resource_close,
                        )
                        .await;
                        return UpgradeTerminalCause::RelayError;
                    }
                }
            };
            match relay_control_frame(
                &mut reader,
                &mut writer,
                header,
                &mut control,
                direction,
                control_profile(profile.as_ref(), direction),
                &wire,
                &admission,
                capacity_continues(processing.as_ref(), direction),
                processing
                    .as_ref()
                    .map(|processing| (processing.context(), sequence, 0)),
            )
            .await
            {
                Ok(ControlRelay::Continue) => continue,
                Ok(ControlRelay::Closed) => {
                    notify_peer_direction_end(processing.as_ref(), PeerDirectionEnd::CloseFrame)
                        .await;
                    return UpgradeTerminalCause::PeerClosed;
                }
                Err(ControlRelayFailure::Relay(error)) => {
                    if let Some(processing) = processing.as_ref() {
                        processing.note_server_source_error(error);
                    }
                    close_client_relay_error(
                        &mut writer,
                        direction,
                        error,
                        &mut downstream_resource_close,
                    )
                    .await;
                    return UpgradeTerminalCause::RelayError;
                }
                Err(ControlRelayFailure::Write) => {
                    return write_failure_cause(direction.writes_downstream());
                }
            }
        }

        if header.rsv2 || header.rsv3 {
            let _ = write_close(&mut writer, direction.writes_masked(), CLOSE_PROTOCOL_ERROR).await;
            return UpgradeTerminalCause::RelayError;
        }

        if header.opcode.is_data() {
            if pending.is_some() || (header.compressed && !extensions.permessage_deflate) {
                let _ =
                    write_close(&mut writer, direction.writes_masked(), CLOSE_PROTOCOL_ERROR).await;
                return UpgradeTerminalCause::RelayError;
            }
            if header.payload_len > limits.message {
                if let Some(processing) = processing.as_ref() {
                    processing.set_server_source_outcome(SERVER_SOURCE_TRUNCATED);
                }
                let _ = write_close(
                    &mut writer,
                    direction.writes_masked(),
                    CLOSE_MESSAGE_TOO_BIG,
                )
                .await;
                return UpgradeTerminalCause::RelayError;
            }
            let class = if header.opcode == OpCode::Text {
                PayloadClass::Text
            } else {
                PayloadClass::Binary
            };
            let admission = match prefetched.as_ref() {
                Some(payload) => payload.admission.clone(),
                None => match wire.begin_message() {
                    Ok(admission) => admission,
                    Err(error) => {
                        if matches!(error, RelayProtocolError::ResourceAdmission(_))
                            && capacity_continues(processing.as_ref(), direction)
                        {
                            capacity_fallback!(
                                header,
                                None,
                                prefetched.take(),
                                resource_denial(error)
                            );
                        }

                        if let Some(processing) = processing.as_ref() {
                            processing.note_server_source_error(error);
                        }
                        close_client_relay_error(
                            &mut writer,
                            direction,
                            error,
                            &mut downstream_resource_close,
                        )
                        .await;
                        return UpgradeTerminalCause::RelayError;
                    }
                },
            };
            let mut message_capture = capture_context.as_ref().and_then(|capture| {
                capture.begin_message(direction, header.compressed, class, sequence, extensions)
            });
            if let Some(capture) = message_capture.as_mut() {
                capture.begin_frame(header.payload_len);
            }
            on_message_boundary();
            let frame = match read_frame_payload_or_parked(
                &mut reader,
                header,
                prefetched.take(),
                &admission,
            )
            .await
            {
                Ok(frame) => frame,
                Err(error) => {
                    if matches!(error, RelayProtocolError::ResourceAdmission(_))
                        && capacity_continues(processing.as_ref(), direction)
                    {
                        capacity_fallback!(header, None, None, resource_denial(error));
                    }

                    if let Some(processing) = processing.as_ref() {
                        processing.note_server_source_error(error);
                    }
                    close_client_relay_error(
                        &mut writer,
                        direction,
                        error,
                        &mut downstream_resource_close,
                    )
                    .await;
                    return UpgradeTerminalCause::RelayError;
                }
            };
            if let Some(capture) = message_capture.as_mut() {
                capture.push_bytes(&frame.payload);
            }
            if frame.fin {
                match forward_websocket_message(
                    &mut reader,
                    &mut writer,
                    &mut control,
                    frame.opcode,
                    frame.compressed,
                    frame.payload,
                    profile.as_ref(),
                    limits,
                    extensions,
                    direction,
                    &wire,
                    &admission,
                    processing.as_mut(),
                    passive_observation.as_ref(),
                    sequence,
                    parked.is_empty(),
                )
                .await
                {
                    Ok(next) => parked.extend(next),
                    Err(error) => {
                        let terminal = policy_close_terminal(error);
                        if let Some(processing) = processing.as_ref() {
                            processing.note_server_source_error(error);
                        }
                        close_client_relay_error(
                            &mut writer,
                            direction,
                            error,
                            &mut downstream_resource_close,
                        )
                        .await;
                        return terminal;
                    }
                }
                if let Some(capture) = message_capture {
                    capture.finish();
                }
                sequence = match sequence.checked_add(1) {
                    Some(sequence) => sequence,
                    None => return UpgradeTerminalCause::RelayError,
                };
            } else {
                pending = Some(PendingMessage {
                    opcode: frame.opcode,
                    compressed: frame.compressed,
                    payload: frame.payload,
                    capture: message_capture,
                    admission,
                });
            }
            continue;
        }

        let Some(message) = pending.as_ref() else {
            let _ = write_close(&mut writer, direction.writes_masked(), CLOSE_PROTOCOL_ERROR).await;
            return UpgradeTerminalCause::RelayError;
        };
        if header.compressed {
            let _ = write_close(&mut writer, direction.writes_masked(), CLOSE_PROTOCOL_ERROR).await;
            return UpgradeTerminalCause::RelayError;
        }
        let Some(message_len) = message.payload.len().checked_add(header.payload_len) else {
            if let Some(processing) = processing.as_ref() {
                processing.set_server_source_outcome(SERVER_SOURCE_TRUNCATED);
            }
            let _ = write_close(
                &mut writer,
                direction.writes_masked(),
                CLOSE_MESSAGE_TOO_BIG,
            )
            .await;
            return UpgradeTerminalCause::RelayError;
        };
        if message_len > limits.message {
            if let Some(processing) = processing.as_ref() {
                processing.set_server_source_outcome(SERVER_SOURCE_TRUNCATED);
            }
            let _ = write_close(
                &mut writer,
                direction.writes_masked(),
                CLOSE_MESSAGE_TOO_BIG,
            )
            .await;
            return UpgradeTerminalCause::RelayError;
        }
        let message = pending.as_mut().expect("pending WebSocket message exists");
        if let Some(capture) = message.capture.as_mut() {
            capture.begin_frame(header.payload_len);
        }
        let frame = match read_frame_payload_or_parked(
            &mut reader,
            header,
            prefetched.take(),
            &message.admission,
        )
        .await
        {
            Ok(frame) => frame,
            Err(error) => {
                if matches!(error, RelayProtocolError::ResourceAdmission(_))
                    && capacity_continues(processing.as_ref(), direction)
                {
                    capacity_fallback!(header, pending.take(), None, resource_denial(error));
                }

                if let Some(processing) = processing.as_ref() {
                    processing.note_server_source_error(error);
                }
                close_client_relay_error(
                    &mut writer,
                    direction,
                    error,
                    &mut downstream_resource_close,
                )
                .await;
                return UpgradeTerminalCause::RelayError;
            }
        };
        if let Some(capture) = message.capture.as_mut() {
            capture.push_bytes(&frame.payload);
        }
        if let Err(denial) = message
            .payload
            .try_extend_from_slice(&frame.payload, limits.message)
        {
            if capacity_continues(processing.as_ref(), direction) {
                let admission = message.admission.clone();
                let prefetched = ParkedPayload {
                    filled: frame.payload.len(),
                    bytes: frame.payload,
                    mask: None,
                    admission,
                };
                capacity_fallback!(header, pending.take(), Some(prefetched), denial);
            }
            let error = RelayProtocolError::ResourceAdmission(denial);
            if let Some(processing) = processing.as_ref() {
                processing.note_server_source_error(error);
            }
            close_client_relay_error(
                &mut writer,
                direction,
                error,
                &mut downstream_resource_close,
            )
            .await;
            return UpgradeTerminalCause::RelayError;
        }
        if frame.fin {
            let message = pending.take().expect("pending WebSocket message exists");
            let admission = message.admission.clone();
            let message_capture = message.capture;
            drop(frame);
            match forward_websocket_message(
                &mut reader,
                &mut writer,
                &mut control,
                message.opcode,
                message.compressed,
                message.payload,
                profile.as_ref(),
                limits,
                extensions,
                direction,
                &wire,
                &admission,
                processing.as_mut(),
                passive_observation.as_ref(),
                sequence,
                parked.is_empty(),
            )
            .await
            {
                Ok(next) => parked.extend(next),
                Err(error) => {
                    let terminal = policy_close_terminal(error);
                    if let Some(processing) = processing.as_ref() {
                        processing.note_server_source_error(error);
                    }
                    close_client_relay_error(
                        &mut writer,
                        direction,
                        error,
                        &mut downstream_resource_close,
                    )
                    .await;
                    return terminal;
                }
            }
            if let Some(capture) = message_capture {
                capture.finish();
            }
            sequence = match sequence.checked_add(1) {
                Some(sequence) => sequence,
                None => return UpgradeTerminalCause::RelayError,
            };
        }
    }
}

/// Selects the wire profile that scans control-frame application data for a
/// direction; server control frames are relayed verbatim after validation.
fn control_profile(
    profile: Option<&RedactionProfile>,
    direction: WebSocketDirection,
) -> Option<&RedactionProfile> {
    if direction == WebSocketDirection::ClientToUpstream {
        profile
    } else {
        None
    }
}

/// Returns the class a profile can scan control-frame application data as.
///
/// Control application data is neither JSON nor protobuf, so those profiles
/// cannot scan it: nonempty ping and pong data then fails closed and close
/// reasons are stripped.
fn control_payload_class(profile: &RedactionProfile) -> Option<PayloadClass> {
    match profile.representation() {
        ProfileRepresentation::Text => Some(PayloadClass::Text),
        ProfileRepresentation::BinaryWebSocket | ProfileRepresentation::OpaqueBinary { .. } => {
            Some(PayloadClass::Binary)
        }
        ProfileRepresentation::Json(_) | ProfileRepresentation::Protobuf => None,
    }
}

fn redact_client_control_frame(
    opcode: OpCode,
    payload: &[u8],
    direction: WebSocketDirection,
    profile: Option<&RedactionProfile>,
    wire: &Arc<WireBufferPool>,
    admission: &ProtectedMessageAdmission,
) -> Result<Frame, RelayProtocolError> {
    validate_close_payload(opcode, payload, direction)?;
    let payload = match (opcode, profile) {
        (OpCode::Ping | OpCode::Pong, Some(profile)) => match control_payload_class(profile) {
            Some(class) => redact_websocket_payload(profile, payload, class, wire, admission)?.0,
            None if payload.is_empty() => {
                WireBytes::allocate(0, admission).map_err(RelayProtocolError::ResourceAdmission)?
            }
            None => return Err(RelayProtocolError::Representation),
        },
        (OpCode::Close, Some(profile)) => {
            if payload.is_empty() {
                WireBytes::allocate(0, admission).map_err(RelayProtocolError::ResourceAdmission)?
            } else {
                let reason = match control_payload_class(profile) {
                    Some(class) => Some(
                        redact_websocket_payload(profile, &payload[2..], class, wire, admission)?.0,
                    ),
                    None => None,
                };
                // A reason the profile cannot scan, or whose redaction is no
                // longer UTF-8, is stripped; the close code is preserved.
                let reason = reason.filter(|reason| std::str::from_utf8(reason).is_ok());
                let reason_len = reason.as_ref().map_or(0, WireBytes::len);
                let mut output = WireBytes::allocate(2 + reason_len, admission)
                    .map_err(RelayProtocolError::ResourceAdmission)?;
                output[..2].copy_from_slice(&payload[..2]);
                if let Some(reason) = reason {
                    output[2..].copy_from_slice(&reason);
                }
                output
            }
        }
        (OpCode::Ping | OpCode::Pong | OpCode::Close, None) => {
            let mut output = WireBytes::allocate(payload.len(), admission)
                .map_err(RelayProtocolError::ResourceAdmission)?;
            output.copy_from_slice(payload);
            output
        }
        _ => return Err(RelayProtocolError::Protocol),
    };
    if payload.len() > 125 {
        return Err(RelayProtocolError::FrameTooLarge);
    }
    Ok(Frame {
        fin: true,
        compressed: false,
        rsv2: false,
        rsv3: false,
        opcode,
        payload,
    })
}

fn validate_close_payload(
    opcode: OpCode,
    payload: &[u8],
    direction: WebSocketDirection,
) -> Result<(), RelayProtocolError> {
    if opcode != OpCode::Close {
        return Ok(());
    }
    match payload.len() {
        0 => Ok(()),
        1 => Err(RelayProtocolError::Protocol),
        _ => {
            let code = u16::from_be_bytes([payload[0], payload[1]]);
            let registered = matches!(code, 1000..=1003 | 1007..=1009 | 1011..=1014)
                || (code == 1010 && direction == WebSocketDirection::ClientToUpstream);
            if !registered && !(3000..5000).contains(&code) {
                return Err(RelayProtocolError::Protocol);
            }
            std::str::from_utf8(&payload[2..])
                .map(|_| ())
                .map_err(|_| RelayProtocolError::Protocol)
        }
    }
}

/// Only an allocation failure from this native invocation can select capacity
/// policy. Semantic limits and malformed content remain hard failures.
fn redaction_relay_error(
    context: &UpgradeRedactionContext,
    error: RedactionError,
) -> RelayProtocolError {
    match error {
        RedactionError::InvalidText
        | RedactionError::MalformedJson { .. }
        | RedactionError::RepresentationMismatch => RelayProtocolError::Representation,
        RedactionError::PayloadTooLarge { .. } | RedactionError::OutputTooLarge => {
            RelayProtocolError::MessageTooLarge
        }
        RedactionError::Buffer(_) => context.resource_error_or(RelayProtocolError::MessageTooLarge),
        RedactionError::ScratchAllocationFailed => RelayProtocolError::Allocation,
    }
}

/// Runs the native redaction pass over one logical message, reporting
/// whether it changed the bytes.
fn redact_websocket_payload(
    profile: &RedactionProfile,
    payload: &[u8],
    class: PayloadClass,
    wire: &Arc<WireBufferPool>,
    admission: &ProtectedMessageAdmission,
) -> Result<(WireBytes, bool), RelayProtocolError> {
    let context =
        UpgradeRedactionContext::for_profile(profile, Arc::clone(wire), admission.clone());
    let payload = context
        .body(payload)
        .map_err(|_| context.resource_error_or(RelayProtocolError::MessageTooLarge))?;
    redact_websocket_body(profile, payload, class, &context)
}

/// Transfers an already admitted logical-message representation directly into
/// native redaction instead of retaining it while making a duplicate body.
fn redact_owned_websocket_payload(
    profile: &RedactionProfile,
    payload: WireBytes,
    class: PayloadClass,
    wire: &Arc<WireBufferPool>,
    admission: &ProtectedMessageAdmission,
) -> Result<(WireBytes, bool), RelayProtocolError> {
    let context =
        UpgradeRedactionContext::for_profile(profile, Arc::clone(wire), admission.clone());
    redact_websocket_body(profile, UpgradeRedactionBody(payload), class, &context)
}

fn redact_websocket_body(
    profile: &RedactionProfile,
    payload: UpgradeRedactionBody,
    class: PayloadClass,
    context: &UpgradeRedactionContext,
) -> Result<(WireBytes, bool), RelayProtocolError> {
    let redacted = profile
        .redact_websocket_message(context, payload, class)
        .map_err(|error| redaction_relay_error(context, error))?;
    let changed = redacted.replacements() > 0;
    Ok((redacted.into_body().into_wire_bytes(), changed))
}

enum ControlRelay {
    Continue,
    Closed,
}

enum ControlRelayFailure {
    Relay(RelayProtocolError),
    Write,
}

/// Reads, validates, redacts, and relays one control frame whose header was
/// already read. Control frames never reach the hook.
#[allow(clippy::too_many_arguments)]
async fn relay_control_frame<Reader, Writer>(
    reader: &mut Reader,
    writer: &mut Writer,
    header: FrameHeader,
    control: &mut ControlBuffer,
    direction: WebSocketDirection,
    profile: Option<&RedactionProfile>,
    wire: &Arc<WireBufferPool>,
    admission: &ProtectedMessageAdmission,
    capacity_continue: bool,
    capacity_audit: Option<(&UpgradeMessageContext, u64, u64)>,
) -> Result<ControlRelay, ControlRelayFailure>
where
    Reader: AsyncRead + Unpin,
    Writer: AsyncWrite + Unpin,
{
    if !header.fin || header.payload_len > 125 || header.compressed || header.rsv2 || header.rsv3 {
        return Err(ControlRelayFailure::Relay(RelayProtocolError::Protocol));
    }
    let opcode = read_control_frame_payload(reader, header, control)
        .await
        .map_err(ControlRelayFailure::Relay)?;
    let frame = match redact_client_control_frame(
        opcode,
        control.payload(),
        direction,
        profile,
        wire,
        admission,
    ) {
        Ok(frame) => frame,
        Err(RelayProtocolError::ResourceAdmission(denial)) if capacity_continue => {
            if let Some((context, sequence, revision)) = capacity_audit {
                context.capacity_skipped(direction.into(), sequence, revision, denial);
            }
            return write_capacity_control(writer, control.payload(), opcode, direction)
                .await
                .map_err(ControlRelayFailure::Relay);
        }
        Err(error) => return Err(ControlRelayFailure::Relay(error)),
    };
    let closing = frame.opcode == OpCode::Close;
    write_frame(writer, frame, direction.writes_masked())
        .await
        .map_err(|_| ControlRelayFailure::Write)?;
    Ok(if closing {
        ControlRelay::Closed
    } else {
        ControlRelay::Continue
    })
}

fn resource_denial(error: RelayProtocolError) -> UpgradeAdmissionDenial {
    match error {
        RelayProtocolError::ResourceAdmission(denial) => denial,
        _ => unreachable!("capacity branches carry an admission denial"),
    }
}

fn capacity_continues(
    processing: Option<&MessageProcessingDirection>,
    direction: WebSocketDirection,
) -> bool {
    processing
        .and_then(|processing| processing.context().binding(direction.into()))
        .is_some_and(|binding| binding.on_capacity() == crate::CapacityAction::Continue)
}

/// Forwards one complete logical message.
///
/// A direction without a binding is relayed in its validated source
/// representation. A bound message is held for its direction hook while
/// control frames stay live; data frames read during the hold are
/// returned parked so the caller resumes them only after publication order
/// is settled. `wire_is_next` reports that no earlier parked frame is still
/// waiting, so the hold may read ahead from the wire.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
async fn forward_websocket_message<Reader, Writer>(
    reader: &mut Reader,
    writer: &mut Writer,
    control: &mut ControlBuffer,
    opcode: OpCode,
    compressed: bool,
    encoded: WireBytes,
    profile: Option<&RedactionProfile>,
    limits: LogicalMessageLimits,
    extensions: WebSocketNegotiation,
    direction: WebSocketDirection,
    wire: &Arc<WireBufferPool>,
    admission: &ProtectedMessageAdmission,
    mut processing: Option<&mut MessageProcessingDirection>,
    passive_observation: Option<&PassiveMessageObservationContext>,
    sequence: u64,
    wire_is_next: bool,
) -> Result<VecDeque<ParkedFrame>, RelayProtocolError>
where
    Reader: AsyncRead + Unpin,
    Writer: AsyncWrite + Unpin,
{
    let (decoded, original_encoded) = if compressed {
        if !extensions.permessage_deflate {
            return Err(RelayProtocolError::Protocol);
        }
        match decompress_message(&encoded, limits.message, wire, admission) {
            Ok(decoded) => (decoded, Some(encoded)),
            Err(RelayProtocolError::ResourceAdmission(denial))
                if capacity_continues(processing.as_deref(), direction) =>
            {
                if let Some(processing) = processing.as_ref() {
                    processing
                        .context()
                        .capacity_skipped(direction.into(), sequence, 0, denial);
                }
                if let Some(observation) = passive_observation {
                    for view in observation.views.iter().flatten() {
                        view.selected_gap(
                            Some(sequence),
                            UpgradeMessageObservationGapReason::AtCapacity,
                        );
                    }
                }
                publish_capacity_payload(
                    writer, &encoded, opcode, compressed, limits, direction, wire,
                )
                .await?;
                if let Some(MessageProcessingDirection::Server { delivery_order, .. }) =
                    processing.as_deref_mut()
                {
                    *delivery_order = delivery_order.saturating_add(1);
                }
                return Ok(VecDeque::new());
            }
            Err(error) => return Err(error),
        }
    } else {
        (encoded, None)
    };
    if decoded.len() > limits.message {
        return Err(RelayProtocolError::MessageTooLarge);
    }
    let class = match opcode {
        OpCode::Text => {
            std::str::from_utf8(&decoded).map_err(|_| RelayProtocolError::InvalidText)?;
            PayloadClass::Text
        }
        OpCode::Binary => PayloadClass::Binary,
        _ => return Err(RelayProtocolError::Protocol),
    };
    if let Some(observation) = passive_observation {
        observation.observe_source(class, compressed, sequence, &decoded);
    }

    let message_direction = direction.into();
    let is_bound = processing
        .as_ref()
        .is_some_and(|processing| processing.context().binding(message_direction).is_some());
    if !is_bound && direction == WebSocketDirection::UpstreamToClient {
        if let Some(observation) = passive_observation {
            let _ = observation.observe_effective(class, sequence, 0, &decoded);
        }
        let fences = MessagePublicationFences {
            active: None,
            observation: None,
            publication_started: AtomicBool::new(false),
        };
        let result = {
            let mut writer = PublicationWriter {
                writer,
                fences: &fences,
            };
            write_frame(
                &mut writer,
                Frame {
                    fin: true,
                    compressed,
                    rsv2: false,
                    rsv3: false,
                    opcode,
                    payload: original_encoded.unwrap_or(decoded),
                },
                direction.writes_masked(),
            )
            .await
        };
        if let Some(observation) =
            passive_observation.filter(|observation| observation.has_effective())
        {
            observation.complete_effective(
                sequence,
                0,
                fences.publication_state(),
                if result.is_ok() {
                    crate::UpgradeMessageDeliveryOutcome::Delivered
                } else {
                    crate::UpgradeMessageDeliveryOutcome::Failed
                },
            );
        }
        result?;
        if let Some(MessageProcessingDirection::Server { delivery_order, .. }) = processing {
            *delivery_order = delivery_order.saturating_add(1);
        }
        return Ok(VecDeque::new());
    }

    drop(original_encoded);
    // The canonical message is revision 0; a native pass that changed the
    // bytes creates revision 1 before external dispatch.
    let native_profile = if direction == WebSocketDirection::ClientToUpstream {
        profile
    } else {
        None
    };
    let (output, revision) = if let Some(profile) = native_profile {
        if capacity_continues(processing.as_deref(), direction) {
            match redact_websocket_payload(profile, &decoded, class, wire, admission) {
                Ok((redacted, changed)) => (redacted, u64::from(changed)),
                Err(RelayProtocolError::ResourceAdmission(denial)) => {
                    if let Some(processing) = processing.as_ref() {
                        processing.context().capacity_skipped(
                            direction.into(),
                            sequence,
                            0,
                            denial,
                        );
                    }
                    if let Some(observation) = passive_observation {
                        for view in observation.views.iter().flatten() {
                            view.selected_gap(
                                Some(sequence),
                                UpgradeMessageObservationGapReason::AtCapacity,
                            );
                        }
                    }
                    publish_capacity_payload(
                        writer, &decoded, opcode, false, limits, direction, wire,
                    )
                    .await?;
                    return Ok(VecDeque::new());
                }
                Err(error) => return Err(error),
            }
        } else {
            let (redacted, changed) =
                redact_owned_websocket_payload(profile, decoded, class, wire, admission)?;
            (redacted, u64::from(changed))
        }
    } else {
        (decoded, 0)
    };
    let Some(processing) = processing else {
        publish_passively_observed_message(
            writer,
            opcode,
            output,
            direction.writes_masked(),
            class,
            sequence,
            revision,
            passive_observation,
        )
        .await?;
        return Ok(VecDeque::new());
    };
    if !is_bound {
        // Client-native redaction remains active even when only the server
        // direction has an external message hook.
        publish_passively_observed_message(
            writer,
            opcode,
            output,
            direction.writes_masked(),
            class,
            sequence,
            revision,
            passive_observation,
        )
        .await?;
        return Ok(VecDeque::new());
    }
    let (context, peer_writer, incoming, delivery_order) = match processing {
        MessageProcessingDirection::Client {
            context,
            peer_writer,
            incoming,
            delivery_order,
        }
        | MessageProcessingDirection::Server {
            context,
            peer_writer,
            incoming,
            delivery_order,
            ..
        } => (context, peer_writer, incoming, delivery_order),
    };
    let mut unit = MessageUnit {
        context,
        peer_writer,
        incoming,
        delivery_order,
        opcode,
        class,
        compressed,
        sequence,
        revision,
        profile: native_profile,
        limits,
        direction,
        wire,
        admission,
        passive_observation,
    };
    let result = process_message(reader, writer, control, &mut unit, output, wire_is_next).await;
    if result.is_ok() && direction == WebSocketDirection::UpstreamToClient {
        *unit.delivery_order = unit.delivery_order.saturating_add(1);
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn publish_passively_observed_message<Writer>(
    writer: &mut Writer,
    opcode: OpCode,
    payload: WireBytes,
    masked: bool,
    class: PayloadClass,
    sequence: u64,
    revision: u64,
    observation: Option<&PassiveMessageObservationContext>,
) -> Result<(), RelayProtocolError>
where
    Writer: AsyncWrite + Unpin,
{
    if let Some(observation) = observation {
        let _ = observation.observe_effective(class, sequence, revision, &payload);
    }
    let fences = MessagePublicationFences {
        active: None,
        observation: None,
        publication_started: AtomicBool::new(false),
    };
    let result = {
        let mut writer = PublicationWriter {
            writer,
            fences: &fences,
        };
        publish_message(&mut writer, opcode, payload, masked).await
    };
    if let Some(observation) = observation.filter(|observation| observation.has_effective()) {
        observation.complete_effective(
            sequence,
            revision,
            fences.publication_state(),
            if result.is_ok() {
                crate::UpgradeMessageDeliveryOutcome::Delivered
            } else {
                crate::UpgradeMessageDeliveryOutcome::Failed
            },
        );
    }
    result
}

/// Writes one client message upstream as one uncompressed FIN frame.
async fn publish_message<Writer>(
    writer: &mut Writer,
    opcode: OpCode,
    payload: WireBytes,
    masked: bool,
) -> Result<(), RelayProtocolError>
where
    Writer: AsyncWrite + Unpin,
{
    write_frame(
        writer,
        Frame {
            fin: true,
            compressed: false,
            rsv2: false,
            rsv3: false,
            opcode,
            payload,
        },
        masked,
    )
    .await
}

/// Reports a continued message's effective view and publishes it through its
/// optional first-byte fence.
async fn publish_effective_message<Writer>(
    writer: &mut Writer,
    unit: &MessageUnit<'_>,
    payload: WireBytes,
    revision: u64,
    publication_fence: Option<SharedPublicationFence>,
) -> Result<(), RelayProtocolError>
where
    Writer: AsyncWrite + Unpin,
{
    publish_effective_message_bytes(writer, unit, &payload, revision, publication_fence).await
}

async fn publish_effective_message_bytes<Writer>(
    writer: &mut Writer,
    unit: &MessageUnit<'_>,
    payload: &[u8],
    revision: u64,
    publication_fence: Option<SharedPublicationFence>,
) -> Result<(), RelayProtocolError>
where
    Writer: AsyncWrite + Unpin,
{
    if let Some(observation) = unit.passive_observation {
        let _ = observation.observe_effective(unit.class, unit.sequence, revision, payload);
    }
    let observation_fence = unit.context.observe_effective(
        unit.direction.into(),
        unit.class,
        unit.sequence,
        revision,
        payload,
    );
    let mut publication = MessagePublication {
        context: unit.context,
        direction: unit.direction.into(),
        sequence: unit.sequence,
        revision,
        fences: MessagePublicationFences {
            active: publication_fence,
            observation: observation_fence.map(SharedPublicationFence::new),
            publication_started: AtomicBool::new(false),
        },
        completed: false,
    };
    let result = {
        let mut writer = PublicationWriter {
            writer,
            fences: &publication.fences,
        };
        publish_capacity_payload(
            &mut writer,
            payload,
            unit.opcode,
            false,
            unit.limits,
            unit.direction,
            unit.wire,
        )
        .await
    };
    let result = result.map_err(|error| {
        if unit.direction.writes_downstream() && error == RelayProtocolError::Io {
            RelayProtocolError::DownstreamPublication
        } else {
            error
        }
    });
    let passive_publication_state = publication.fences.publication_state();
    publication.finish(result.is_ok());
    if unit
        .passive_observation
        .is_some_and(PassiveMessageObservationContext::has_effective)
    {
        unit.passive_observation
            .expect("effective observation has context")
            .complete_effective(
                unit.sequence,
                revision,
                passive_publication_state,
                if result.is_ok() {
                    crate::UpgradeMessageDeliveryOutcome::Delivered
                } else {
                    crate::UpgradeMessageDeliveryOutcome::Failed
                },
            );
    }
    result
}

/// Drop-completes a logical-message publication. Relay coordination may drop a
/// direction future at any await point; once publication begins, that teardown
/// is still a terminal failed delivery and must release both fences exactly
/// once.
struct MessagePublication<'a> {
    context: &'a UpgradeMessageContext,
    direction: UpgradeMessageDirection,
    sequence: u64,
    revision: u64,
    fences: MessagePublicationFences,
    completed: bool,
}

impl MessagePublication<'_> {
    fn finish(&mut self, delivered: bool) {
        if self.completed {
            return;
        }
        let publication_state = self.fences.publication_state();
        if delivered {
            self.fences.transfer_complete();
        } else {
            self.fences.transfer_failed();
        }
        self.context.delivery_complete(
            self.direction,
            self.sequence,
            self.revision,
            publication_state,
            if delivered {
                crate::UpgradeMessageDeliveryOutcome::Delivered
            } else {
                crate::UpgradeMessageDeliveryOutcome::Failed
            },
        );
        self.completed = true;
    }
}

impl Drop for MessagePublication<'_> {
    fn drop(&mut self) {
        self.finish(false);
    }
}

struct MessagePublicationFences {
    active: Option<SharedPublicationFence>,
    observation: Option<SharedPublicationFence>,
    publication_started: AtomicBool,
}

impl MessagePublicationFences {
    fn for_each(&self, action: impl Fn(&SharedPublicationFence)) {
        if let Some(fence) = self.active.as_ref() {
            action(fence);
        }
        if let Some(fence) = self.observation.as_ref() {
            action(fence);
        }
    }

    fn cross(&self) {
        self.publication_started
            .store(true, AtomicOrdering::Release);
        self.for_each(SharedPublicationFence::cross);
    }

    fn publication_state(&self) -> crate::UpgradeMessagePublicationState {
        if self.publication_started.load(AtomicOrdering::Acquire) {
            crate::UpgradeMessagePublicationState::PublicationStarted
        } else {
            crate::UpgradeMessagePublicationState::NotPublished
        }
    }

    fn transfer_complete(&self) {
        self.for_each(SharedPublicationFence::transfer_complete);
    }

    fn transfer_failed(&self) {
        self.for_each(SharedPublicationFence::transfer_failed);
    }
}

/// Async writer that crosses a logical-message publication fence on the first
/// successful upstream byte write.
struct PublicationWriter<'a, Writer> {
    writer: &'a mut Writer,
    fences: &'a MessagePublicationFences,
}

impl<Writer> AsyncWrite for PublicationWriter<'_, Writer>
where
    Writer: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut *this.writer).poll_write(context, buffer) {
            Poll::Ready(Ok(written)) if written > 0 => {
                this.fences.cross();
                Poll::Ready(Ok(written))
            }
            outcome => outcome,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.get_mut().writer).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.get_mut().writer).poll_shutdown(context)
    }
}

/// Immutable facts about one held logical message.
struct MessageUnit<'a> {
    context: &'a UpgradeMessageContext,
    peer_writer: &'a tokio::sync::mpsc::Sender<PeerWriterCommand>,
    incoming: &'a mut Option<tokio::sync::mpsc::Receiver<PeerWriterCommand>>,
    delivery_order: &'a mut u64,
    opcode: OpCode,
    class: PayloadClass,
    compressed: bool,
    sequence: u64,
    /// Revision of the bytes presented to the hook: 0 canonical, 1 after a
    /// changing native pass.
    revision: u64,
    profile: Option<&'a RedactionProfile>,
    limits: LogicalMessageLimits,
    direction: WebSocketDirection,
    wire: &'a Arc<WireBufferPool>,
    admission: &'a ProtectedMessageAdmission,
    passive_observation: Option<&'a PassiveMessageObservationContext>,
}

/// How a held decision ended.
enum HoldEvent {
    Decided(UpgradeMessageDecision),
    /// The decision budget elapsed.
    Expired,
    /// The client sent a close frame, which was relayed upstream.
    PeerClosed,
    /// The client disconnected.
    PeerGone,
    /// A control frame was invalid or could not be read.
    Failed(RelayProtocolError),
    /// A control frame could not be written upstream.
    WriteFailed,
}

/// Owns the cancellation advertised to one held hook invocation.
///
/// Relay teardown may drop [`process_message`] at any await boundary.
/// Keeping this guard beside the invocation makes that path indistinguishable
/// from an explicit hold failure to the hook: cancellation is sticky before
/// the hook future and its borrowed control are dropped.
struct HeldInvocation<Invocation> {
    invocation: Invocation,
    cancellation: ForwardingCancellation,
    armed: bool,
}

impl<Invocation> HeldInvocation<Invocation> {
    fn new(invocation: Invocation, cancellation: ForwardingCancellation) -> Self {
        Self {
            invocation,
            cancellation,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<Invocation> Future for HeldInvocation<Invocation>
where
    Invocation: Future + Unpin,
{
    type Output = Invocation::Output;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.invocation).poll(context)
    }
}

impl<Invocation> Drop for HeldInvocation<Invocation> {
    fn drop(&mut self) {
        if self.armed {
            self.cancellation.cancel();
        }
    }
}

/// A client data frame read while a decision was held.
///
/// The header is always retained. The payload is read during the hold only
/// while the bounded successor buffer has room for it; a frame whose payload
/// was not read stops all further client reads until the predecessor is
/// decided, and the main loop resumes it from the header.
pub(crate) struct ParkedFrame {
    header: FrameHeader,
    payload: Option<ParkedPayload>,
}

/// A parked payload charged to the successor message's admission.
///
/// `filled` bytes were read so far: the read is resumable, so the hold can
/// keep polling the decision and its deadline between reads and the main
/// loop finishes whatever remains after the hold ends.
pub(crate) struct ParkedPayload {
    bytes: WireBytes,
    filled: usize,
    mask: Option<[u8; 4]>,
    admission: ProtectedMessageAdmission,
}

impl ParkedPayload {
    fn is_filled(&self) -> bool {
        self.filled == self.bytes.len()
    }

    fn finish_fill(&mut self) {
        if let Some(mask) = self.mask {
            apply_mask(&mut self.bytes, mask);
        }
    }
}

/// The bounded read-ahead of one held decision.
///
/// At most one complete successor client message is read while the hold is
/// pending (bounded by the logical-message limit and charged to its own
/// message admission), so ping, pong, and close frames interleaved with it
/// or behind it are relayed and a close still cancels the invocation.
/// A data frame that cannot be buffered (a second
/// message, interleaved data, an unreadable shape, no admission, or no
/// room) is parked unread and reading stops: no later message is published
/// or queued ahead of an undecided predecessor.
#[derive(Default)]
struct HeldSuccessor {
    frames: VecDeque<ParkedFrame>,
    buffered_bytes: usize,
    admission: Option<ProtectedMessageAdmission>,
    /// One complete successor message is buffered; the next data frame
    /// parks unread while control frames keep being relayed.
    complete: bool,
    /// A frame header was parked unread: no further client bytes are read
    /// during this hold.
    stopped: bool,
}

impl HeldSuccessor {
    /// Returns the payload still being filled, if any.
    fn filling(&mut self) -> Option<&mut ParkedPayload> {
        self.frames
            .back_mut()
            .and_then(|frame| frame.payload.as_mut())
            .filter(|payload| !payload.is_filled())
    }

    /// Parks a non-control frame header: its payload is read ahead when the
    /// successor buffer admits it, otherwise it is retained unread and
    /// reading stops.
    fn park(&mut self, header: FrameHeader, unit: &MessageUnit<'_>) {
        if self.stopped {
            return;
        }
        if self.complete || self.frames.len() >= MAX_HELD_SUCCESSOR_FRAMES - 1 {
            self.park_unread(header);
            return;
        }
        let continues = self.frames.back().is_some_and(|frame| !frame.header.fin);
        let shape_ok = !header.rsv2
            && !header.rsv3
            && if continues {
                header.opcode == OpCode::Continuation
            } else {
                header.opcode.is_data()
            };
        let within_limit = self
            .buffered_bytes
            .checked_add(header.payload_len)
            .is_some_and(|total| total <= unit.limits.message);
        if !shape_ok || !within_limit {
            self.park_unread(header);
            return;
        }
        let admission = if let Some(admission) = self.admission.as_ref() {
            admission.clone()
        } else if let Ok(admission) = unit.wire.begin_message() {
            self.admission = Some(admission.clone());
            admission
        } else {
            self.park_unread(header);
            return;
        };
        let Ok(bytes) = WireBytes::allocate(header.payload_len, &admission) else {
            self.park_unread(header);
            return;
        };
        self.buffered_bytes += header.payload_len;
        let payload = ParkedPayload {
            bytes,
            filled: 0,
            mask: header.mask,
            admission,
        };
        if header.fin {
            // One complete successor message is the read-ahead ceiling.
            self.complete = true;
        }
        self.frames.push_back(ParkedFrame {
            header,
            payload: Some(payload),
        });
    }

    fn park_unread(&mut self, header: FrameHeader) {
        self.stopped = true;
        self.frames.push_back(ParkedFrame {
            header,
            payload: None,
        });
    }
}

/// Completes a frame operation without losing partially consumed wire state,
/// while keeping both the hook and its absolute deadline live.
///
/// `read_exact` and `write_all` are not cancel-safe once they have made
/// progress. If the deadline wins, cancellation is therefore published
/// immediately but the in-progress frame operation is driven to a safe frame
/// boundary before the hold reports expiry. A decision observed while the
/// operation is in progress is retained only when that boundary is reached
/// before the deadline.
async fn finish_held_frame_io<Decision, Operation, Output>(
    decision: &mut Decision,
    ready_decision: &mut Option<UpgradeMessageDecision>,
    mut deadline: Pin<&mut tokio::time::Sleep>,
    cancellation: &ForwardingCancellation,
    operation: Operation,
) -> (Output, bool)
where
    Decision: Future<Output = UpgradeMessageDecision> + Unpin,
    Operation: Future<Output = Output>,
{
    tokio::pin!(operation);
    loop {
        if tokio::time::Instant::now() >= deadline.as_ref().deadline() {
            cancellation.cancel();
            return (operation.as_mut().await, true);
        }
        tokio::select! {
            biased;
            () = deadline.as_mut() => {
                cancellation.cancel();
                return (operation.as_mut().await, true);
            }
            decided = &mut *decision, if ready_decision.is_none() => {
                *ready_decision = Some(decided);
            }
            output = operation.as_mut() => {
                let expired = tokio::time::Instant::now() >= deadline.as_ref().deadline();
                if expired {
                    cancellation.cancel();
                }
                return (output, expired);
            }
        }
    }
}

/// Awaits the hook while reading, validating, and relaying client control
/// frames, so ping, pong, and close stay live during a long decision; data
/// frames read meanwhile are parked into `successor` under its bound.
struct HeldDecisionWire<'a, Reader, Writer> {
    reader: &'a mut Reader,
    writer: &'a mut Writer,
    control: &'a mut ControlBuffer,
}

async fn receive_peer_writer_command(
    incoming: &mut Option<tokio::sync::mpsc::Receiver<PeerWriterCommand>>,
) -> Option<PeerWriterCommand> {
    match incoming {
        Some(incoming) => incoming.recv().await,
        None => std::future::pending().await,
    }
}

async fn relay_held_writer_command<Writer>(
    writer: &mut Writer,
    unit: &mut MessageUnit<'_>,
    command: Option<PeerWriterCommand>,
) -> Result<bool, RelayProtocolError>
where
    Writer: AsyncWrite + Unpin,
{
    let Some(command) = command else {
        *unit.incoming = None;
        // The opposite relay direction owns this sender. Its disappearance
        // means the connection can no longer preserve the held message's
        // coordinated publication/closure semantics, so cancel the hook.
        return Err(RelayProtocolError::PeerDisconnected);
    };
    let command = match command {
        PeerWriterCommand::DirectionEnded(end) => {
            *unit.incoming = None;
            return Ok(matches!(end, PeerDirectionEnd::CloseFrame));
        }
        command => command,
    };
    write_peer_writer_command(
        writer,
        command,
        unit.context,
        unit.direction.into(),
        unit.delivery_order,
    )
    .await
    .map(|after| after == UpgradeSyntheticAfter::Close)
}

#[allow(clippy::too_many_lines)]
async fn hold_message_decision<Reader, Writer, Decision>(
    wire: HeldDecisionWire<'_, Reader, Writer>,
    unit: &mut MessageUnit<'_>,
    decision: &mut Decision,
    mut deadline: Pin<&mut tokio::time::Sleep>,
    cancellation: &ForwardingCancellation,
    successor: &mut HeldSuccessor,
) -> HoldEvent
where
    Reader: AsyncRead + Unpin,
    Writer: AsyncWrite + Unpin,
    Decision: Future<Output = UpgradeMessageDecision> + Unpin,
{
    let (reader, writer, control) = (wire.reader, wire.writer, wire.control);
    let mut ready_decision = None;
    loop {
        if tokio::time::Instant::now() >= deadline.as_ref().deadline() {
            return HoldEvent::Expired;
        }
        if let Some(decision) = ready_decision.take() {
            return HoldEvent::Decided(decision);
        }
        if let Some(payload) = successor.filling() {
            // One cancel-safe read at a time keeps the decision and its
            // deadline live while a parked payload is still arriving.
            let read = tokio::select! {
                biased;
                () = &mut deadline => return HoldEvent::Expired,
                decision = &mut *decision => return HoldEvent::Decided(decision),
                command = receive_peer_writer_command(unit.incoming) => {
                    match relay_held_writer_command(writer, unit, command).await {
                        Ok(true) => return HoldEvent::PeerClosed,
                        Ok(false) => continue,
                        Err(error) => return HoldEvent::Failed(error),
                    }
                }
                read = reader.read(&mut payload.bytes[payload.filled..]) => read,
            };
            match read {
                Ok(0) => return HoldEvent::PeerGone,
                Ok(read) => {
                    payload.filled += read;
                    if payload.is_filled() {
                        payload.finish_fill();
                    }
                }
                Err(_) => return HoldEvent::Failed(RelayProtocolError::Io),
            }
            continue;
        }
        if successor.stopped {
            // No further client bytes are read until the predecessor is
            // decided.
            tokio::select! {
                biased;
                () = &mut deadline => return HoldEvent::Expired,
                decision = &mut *decision => return HoldEvent::Decided(decision),
                command = receive_peer_writer_command(unit.incoming) => {
                    match relay_held_writer_command(writer, unit, command).await {
                        Ok(true) => return HoldEvent::PeerClosed,
                        Ok(false) => continue,
                        Err(error) => return HoldEvent::Failed(error),
                    }
                }
            }
        }
        let start = tokio::select! {
            biased;
            () = &mut deadline => return HoldEvent::Expired,
            decision = &mut *decision => return HoldEvent::Decided(decision),
            command = receive_peer_writer_command(unit.incoming) => {
                match relay_held_writer_command(writer, unit, command).await {
                    Ok(true) => return HoldEvent::PeerClosed,
                    Ok(false) => continue,
                    Err(error) => return HoldEvent::Failed(error),
                }
            }
            start = read_frame_start(reader) => start,
        };
        let first = match start {
            Ok(Some(first)) => first,
            Ok(None) => return HoldEvent::PeerGone,
            Err(error) => return HoldEvent::Failed(error),
        };
        let (header, header_expired) = finish_held_frame_io(
            decision,
            &mut ready_decision,
            deadline.as_mut(),
            cancellation,
            read_frame_header_after_start(
                reader,
                first,
                unit.direction.reads_masked(),
                unit.limits.frame,
            ),
        )
        .await;
        let header = match header {
            Ok(header) => header,
            Err(error) => return HoldEvent::Failed(error),
        };
        if !header.opcode.is_control() {
            successor.park(header, unit);
            if header_expired {
                return HoldEvent::Expired;
            }
            continue;
        }
        let (control_result, control_expired) = finish_held_frame_io(
            decision,
            &mut ready_decision,
            deadline.as_mut(),
            cancellation,
            relay_control_frame(
                reader,
                writer,
                header,
                control,
                unit.direction,
                control_profile(unit.profile, unit.direction),
                unit.wire,
                unit.admission,
                unit.context
                    .binding(unit.direction.into())
                    .is_some_and(|binding| {
                        binding.on_capacity() == crate::CapacityAction::Continue
                    }),
                Some((unit.context, unit.sequence, unit.revision)),
            ),
        )
        .await;
        match control_result {
            Ok(ControlRelay::Continue) => {}
            Ok(ControlRelay::Closed) => {
                let _ = unit
                    .peer_writer
                    .send(PeerWriterCommand::DirectionEnded(
                        PeerDirectionEnd::CloseFrame,
                    ))
                    .await;
                return HoldEvent::PeerClosed;
            }
            Err(ControlRelayFailure::Relay(error)) => return HoldEvent::Failed(error),
            Err(ControlRelayFailure::Write) => return HoldEvent::WriteFailed,
        }
        if header_expired || control_expired {
            return HoldEvent::Expired;
        }
    }
}

/// Holds one complete message for its direction hook and applies the result.
#[allow(clippy::too_many_lines)]
async fn process_message<Reader, Writer>(
    reader: &mut Reader,
    writer: &mut Writer,
    control: &mut ControlBuffer,
    unit: &mut MessageUnit<'_>,
    output: WireBytes,
    wire_is_next: bool,
) -> Result<VecDeque<ParkedFrame>, RelayProtocolError>
where
    Reader: AsyncRead + Unpin,
    Writer: AsyncWrite + Unpin,
{
    let direction = unit.direction.into();
    unit.context.observe_peer(
        direction,
        unit.class,
        unit.compressed,
        unit.sequence,
        unit.revision,
        &output,
    );
    let binding = unit
        .context
        .binding(direction)
        .expect("held unit has a direction binding");
    let cancellation = ForwardingCancellation::new();
    // A replayed message whose successor is already parked must not read
    // from the wire: the next wire bytes belong to that parked frame.
    let mut successor = HeldSuccessor {
        stopped: !wire_is_next,
        ..HeldSuccessor::default()
    };
    let held = {
        let mut decision = HeldInvocation::new(
            unit.context.process(
                &cancellation,
                direction,
                unit.class,
                unit.compressed,
                unit.sequence,
                unit.revision,
                &output,
                unit.admission,
                unit.limits.message,
            ),
            cancellation.clone(),
        );
        let deadline = tokio::time::sleep(binding.decision_budget());
        tokio::pin!(deadline);
        let held = hold_message_decision(
            HeldDecisionWire {
                reader,
                writer,
                control,
            },
            unit,
            &mut decision,
            deadline.as_mut(),
            &cancellation,
            &mut successor,
        )
        .await;
        if matches!(held, HoldEvent::Decided(_)) {
            decision.disarm();
        } else {
            // Cancellation is sticky and precedes dropping the invocation.
            cancellation.cancel();
        }
        drop(decision);
        held
    };
    let partial_successor = successor.frames.iter().any(|frame| {
        frame
            .payload
            .as_ref()
            .is_some_and(|payload| !payload.is_filled())
    });
    let parked = successor.frames;
    let decision = match held {
        HoldEvent::Decided(decision) => decision,
        HoldEvent::Expired => {
            if let Some(bound) = unit.context.0.direction(unit.direction.into()) {
                bound.hook().decision_timed_out();
            }
            return apply_failure_action(writer, unit, binding.on_failure(), output, parked).await;
        }
        HoldEvent::PeerClosed => return Err(RelayProtocolError::PeerClosed),
        HoldEvent::PeerGone if partial_successor => return Err(RelayProtocolError::Io),
        HoldEvent::PeerGone | HoldEvent::Failed(RelayProtocolError::PeerDisconnected) => {
            return Err(RelayProtocolError::PeerDisconnected);
        }
        HoldEvent::Failed(error) => return Err(error),
        HoldEvent::WriteFailed if unit.direction.writes_downstream() => {
            return Err(RelayProtocolError::DownstreamPublication);
        }
        HoldEvent::WriteFailed => return Err(RelayProtocolError::Io),
    };
    let on_failure = binding.on_failure();
    match decision {
        UpgradeMessageDecision::Continue(continuation) => {
            let (content, publication_fence) = continuation.into_parts();
            match content {
                UpgradeMessageContent::Retain => {
                    publish_effective_message(
                        writer,
                        unit,
                        output,
                        unit.revision,
                        publication_fence,
                    )
                    .await?;
                    Ok(parked)
                }
                UpgradeMessageContent::Replace(replacement) => {
                    if validate_replacement(unit, &replacement).is_err() {
                        drop(publication_fence);
                        return apply_failure_action(writer, unit, on_failure, output, parked)
                            .await;
                    }
                    let revision = unit
                        .revision
                        .checked_add(1)
                        .ok_or(RelayProtocolError::InvalidDecision)?;
                    drop(output);
                    // Admission precedes acceptance in the hook. Transfer the
                    // existing charged allocation through publication without
                    // copying or charging the same representation a second time.
                    publish_effective_message_bytes(
                        writer,
                        unit,
                        replacement.payload(),
                        revision,
                        publication_fence,
                    )
                    .await?;
                    Ok(parked)
                }
            }
        }
        UpgradeMessageDecision::Deny => {
            drop(output);
            coordinated_close(writer, unit, CLOSE_POLICY_VIOLATION).await
        }
        UpgradeMessageDecision::Synthesize(messages) => {
            if direction == UpgradeMessageDirection::UpstreamToClient {
                drop(messages);
                return apply_failure_action(writer, unit, on_failure, output, parked).await;
            }
            match preflight_synthetic_batch(Arc::new(messages), unit.context.limits(), unit.wire) {
                Ok(batch) => {
                    drop(output);
                    publish_synthetic_batch(unit, batch).await?;
                    Ok(parked)
                }
                // No synthetic bytes have been published during preflight;
                // the retained original remains available to the failure policy.
                Err(RelayProtocolError::ResourceAdmission(denial)) => {
                    unit.context.capacity_skipped(
                        unit.direction.into(),
                        unit.sequence,
                        unit.revision,
                        denial,
                    );
                    apply_failure_action(writer, unit, on_failure, output, parked).await
                }
                Err(_) => apply_failure_action(writer, unit, on_failure, output, parked).await,
            }
        }
        UpgradeMessageDecision::Error(crate::UpgradeMessageHookFailure::ScreeningCapacity(_)) => {
            if binding.on_capacity() == crate::CapacityAction::Continue {
                publish_effective_message(writer, unit, output, unit.revision, None).await?;
                Ok(parked)
            } else {
                Err(RelayProtocolError::ScreeningCapacity)
            }
        }
        UpgradeMessageDecision::Error(_) => {
            apply_failure_action(writer, unit, on_failure, output, parked).await
        }
    }
}

/// Validates a trusted hook replacement against the binding and transport
/// invariants without copying its already charged storage.
fn validate_replacement(
    unit: &MessageUnit<'_>,
    replacement: &UpgradeMessageReplacement,
) -> Result<(), RelayProtocolError> {
    let grant = unit
        .context
        .binding(unit.direction.into())
        .expect("replacement is checked only for a bound direction")
        .replacement();
    crate::upgrade_message::UpgradeReplacementValidation {
        revision: unit.revision,
        class: unit.class,
        max_message_bytes: unit.limits.message,
        grant,
    }
    .validate(replacement.basis_revision(), replacement.payload())
    .map_err(|_| RelayProtocolError::InvalidDecision)
}

/// Applies the binding's failure action to a suppressed or undecided message.
async fn apply_failure_action<Writer>(
    writer: &mut Writer,
    unit: &mut MessageUnit<'_>,
    action: UpgradeMessageFailureAction,
    output: WireBytes,
    parked: VecDeque<ParkedFrame>,
) -> Result<VecDeque<ParkedFrame>, RelayProtocolError>
where
    Writer: AsyncWrite + Unpin,
{
    let code = match action {
        UpgradeMessageFailureAction::Continue => {
            publish_effective_message(writer, unit, output, unit.revision, None).await?;
            return Ok(parked);
        }
        UpgradeMessageFailureAction::Deny => CLOSE_POLICY_VIOLATION,
        UpgradeMessageFailureAction::Error => CLOSE_INTERNAL_ERROR,
    };
    drop(output);
    let binding = unit
        .context
        .binding(unit.direction.into())
        .expect("failure action has a bound direction");
    match binding.post_publication() {
        PostPublication::Close => coordinated_close(writer, unit, code).await,
        PostPublication::DropMessage => Ok(parked),
        PostPublication::Synthesize(messages) => {
            match preflight_synthetic_batch(Arc::clone(messages), unit.context.limits(), unit.wire)
            {
                Ok(batch) => {
                    publish_synthetic_batch(unit, batch).await?;
                    Ok(parked)
                }
                // A static batch that cannot be reserved cannot fail open.
                Err(_) => coordinated_close(writer, unit, code).await,
            }
        }
    }
}

/// Closes both peers with `code`: the client through the server-direction
/// writer and the upstream through this direction's writer.
async fn coordinated_close<Writer>(
    writer: &mut Writer,
    unit: &mut MessageUnit<'_>,
    code: u16,
) -> Result<VecDeque<ParkedFrame>, RelayProtocolError>
where
    Writer: AsyncWrite + Unpin,
{
    let (completion, completed) = tokio::sync::oneshot::channel();
    // The direction that owns the policy decision always writes its close
    // directly. Sending the peer-writer command is independent: the peer read
    // half may already have ended and dropped its command receiver, but that
    // must never prevent (or replace) the configured close sent to this peer.
    let (sent, direct) = tokio::join!(
        unit.peer_writer
            .send(PeerWriterCommand::Close { code, completion }),
        write_close(writer, unit.direction.writes_masked(), code),
    );
    let peer = if sent.is_err() {
        // A completed peer direction has already shut down its writer half.
        Ok(())
    } else {
        tokio::pin!(completed);
        loop {
            tokio::select! {
                completed = &mut completed => {
                    break completed.unwrap_or(Err(RelayProtocolError::Io));
                }
                command = receive_peer_writer_command(unit.incoming) => {
                    match command {
                        Some(PeerWriterCommand::Close { completion, .. }) => {
                            // A simultaneous close already crossed this writer;
                            // acknowledge it so neither direction waits on the
                            // other writer indefinitely.
                            let _ = completion.send(direct);
                        }
                        Some(PeerWriterCommand::Synthesize { completion, .. }) => {
                            let _ = completion.send(Err(RelayProtocolError::PolicyClosed));
                        }
                        Some(PeerWriterCommand::DirectionEnded(_)) => {
                            *unit.incoming = None;
                        }
                        None => *unit.incoming = None,
                    }
                }
            }
        }
    };
    let (upstream, downstream) = match unit.direction {
        WebSocketDirection::ClientToUpstream => (direct, peer),
        WebSocketDirection::UpstreamToClient => (peer, direct),
    };
    Err(RelayProtocolError::PolicyDenied(policy_deny_terminal(
        upstream, downstream,
    )))
}

/// Serializes one preflighted batch through the server-direction writer and
/// applies its disposition.
async fn publish_synthetic_batch(
    unit: &MessageUnit<'_>,
    batch: PreflightSyntheticBatch,
) -> Result<(), RelayProtocolError> {
    let after = batch.messages.after();
    let (completion, completed) = tokio::sync::oneshot::channel();
    unit.peer_writer
        .send(PeerWriterCommand::Synthesize {
            batch,
            parent_sequence: unit.sequence,
            completion,
        })
        .await
        .map_err(|_| RelayProtocolError::Io)?;
    completed.await.map_err(|_| RelayProtocolError::Io)??;
    match after {
        UpgradeSyntheticAfter::KeepOpen => Ok(()),
        UpgradeSyntheticAfter::Close => Err(RelayProtocolError::PolicyClosed),
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy)]
struct FrameHeader {
    fin: bool,
    compressed: bool,
    rsv2: bool,
    rsv3: bool,
    opcode: OpCode,
    payload_len: usize,
    mask: Option<[u8; 4]>,
}

async fn read_frame_start<Reader>(reader: &mut Reader) -> Result<Option<u8>, RelayProtocolError>
where
    Reader: AsyncRead + Unpin,
{
    let mut first = [0_u8; 1];
    match reader.read(&mut first).await {
        Ok(0) => Ok(None),
        Ok(1) => Ok(Some(first[0])),
        Ok(_) => unreachable!("one-byte WebSocket read returned more than one byte"),
        Err(_) => Err(RelayProtocolError::Io),
    }
}

async fn read_frame_header_after_start<Reader>(
    reader: &mut Reader,
    first: u8,
    expect_masked: bool,
    max_frame_bytes: usize,
) -> Result<FrameHeader, RelayProtocolError>
where
    Reader: AsyncRead + Unpin,
{
    let mut header = [first, 0_u8];
    reader
        .read_exact(&mut header[1..])
        .await
        .map_err(|_| RelayProtocolError::Io)?;

    let fin = header[0] & 0x80 != 0;
    let compressed = header[0] & 0x40 != 0;
    let rsv2 = header[0] & 0x20 != 0;
    let rsv3 = header[0] & 0x10 != 0;
    let opcode = OpCode::parse(header[0] & 0x0f)?;
    let masked = header[1] & 0x80 != 0;
    if masked != expect_masked {
        return Err(RelayProtocolError::Protocol);
    }

    let mut len = u64::from(header[1] & 0x7f);
    if len == 126 {
        let mut extended = [0_u8; 2];
        reader
            .read_exact(&mut extended)
            .await
            .map_err(|_| RelayProtocolError::Io)?;
        len = u64::from(u16::from_be_bytes(extended));
        if len < 126 {
            return Err(RelayProtocolError::Protocol);
        }
    } else if len == 127 {
        let mut extended = [0_u8; 8];
        reader
            .read_exact(&mut extended)
            .await
            .map_err(|_| RelayProtocolError::Io)?;
        len = u64::from_be_bytes(extended);
        if u16::try_from(len).is_ok() || len & (1 << 63) != 0 {
            return Err(RelayProtocolError::Protocol);
        }
    }
    let payload_len = usize::try_from(len).map_err(|_| RelayProtocolError::FrameTooLarge)?;
    if payload_len > max_frame_bytes {
        return Err(RelayProtocolError::FrameTooLarge);
    }

    let mask = if masked {
        let mut mask = [0_u8; 4];
        reader
            .read_exact(&mut mask)
            .await
            .map_err(|_| RelayProtocolError::Io)?;
        Some(mask)
    } else {
        None
    };
    Ok(FrameHeader {
        fin,
        compressed,
        rsv2,
        rsv3,
        opcode,
        payload_len,
        mask,
    })
}

async fn read_frame_payload<Reader>(
    reader: &mut Reader,
    header: FrameHeader,
    admission: &ProtectedMessageAdmission,
) -> Result<Frame, RelayProtocolError>
where
    Reader: AsyncRead + Unpin,
{
    let mut payload = WireBytes::allocate(header.payload_len, admission)
        .map_err(RelayProtocolError::ResourceAdmission)?;
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|_| RelayProtocolError::Io)?;
    if let Some(mask) = header.mask {
        apply_mask(&mut payload, mask);
    }
    Ok(Frame {
        fin: header.fin,
        compressed: header.compressed,
        rsv2: header.rsv2,
        rsv3: header.rsv3,
        opcode: header.opcode,
        payload,
    })
}

/// Reads a data frame payload from the wire, or completes and returns one
/// that was read ahead during a held decision.
async fn read_frame_payload_or_parked<Reader>(
    reader: &mut Reader,
    header: FrameHeader,
    parked: Option<ParkedPayload>,
    admission: &ProtectedMessageAdmission,
) -> Result<Frame, RelayProtocolError>
where
    Reader: AsyncRead + Unpin,
{
    let Some(mut parked) = parked else {
        return read_frame_payload(reader, header, admission).await;
    };
    if !parked.is_filled() {
        reader
            .read_exact(&mut parked.bytes[parked.filled..])
            .await
            .map_err(|_| RelayProtocolError::Io)?;
        parked.filled = parked.bytes.len();
        parked.finish_fill();
    }
    Ok(Frame {
        fin: header.fin,
        compressed: header.compressed,
        rsv2: header.rsv2,
        rsv3: header.rsv3,
        opcode: header.opcode,
        payload: parked.bytes,
    })
}

async fn read_control_frame_payload<Reader>(
    reader: &mut Reader,
    header: FrameHeader,
    control: &mut ControlBuffer,
) -> Result<OpCode, RelayProtocolError>
where
    Reader: AsyncRead + Unpin,
{
    let payload = control.payload_mut(header.payload_len)?;
    reader
        .read_exact(payload)
        .await
        .map_err(|_| RelayProtocolError::Io)?;
    if let Some(mask) = header.mask {
        apply_mask(payload, mask);
    }
    Ok(header.opcode)
}

async fn write_frame<Writer>(
    writer: &mut Writer,
    mut frame: Frame,
    masked: bool,
) -> Result<(), RelayProtocolError>
where
    Writer: AsyncWrite + Unpin,
{
    let mut header = [0_u8; 14];
    let mut first = u8::from(frame.fin) << 7 | frame.opcode.value();
    if frame.compressed {
        first |= 0x40;
    }
    if frame.rsv2 {
        first |= 0x20;
    }
    if frame.rsv3 {
        first |= 0x10;
    }
    header[0] = first;
    let mask_bit = if masked { 0x80 } else { 0 };
    let mut header_len = 2;
    let payload_len = frame.payload.len();
    if payload_len < 126 {
        header[1] = mask_bit | u8::try_from(payload_len).expect("short payload length fits u8");
    } else if let Ok(payload_len) = u16::try_from(payload_len) {
        header[1] = mask_bit | 0x7e;
        header[2..4].copy_from_slice(&payload_len.to_be_bytes());
        header_len = 4;
    } else {
        header[1] = mask_bit | 127;
        header[2..10].copy_from_slice(
            &u64::try_from(payload_len)
                .expect("WebSocket payload length fits u64")
                .to_be_bytes(),
        );
        header_len = 10;
    }
    if masked {
        let mask = rand::random::<[u8; 4]>();
        apply_mask(&mut frame.payload, mask);
        header[header_len..header_len + 4].copy_from_slice(&mask);
        header_len += 4;
    }
    writer
        .write_all(&header[..header_len])
        .await
        .map_err(|_| RelayProtocolError::Io)?;
    writer
        .write_all(&frame.payload)
        .await
        .map_err(|_| RelayProtocolError::Io)?;
    writer.flush().await.map_err(|_| RelayProtocolError::Io)
}

async fn write_close<Writer>(
    writer: &mut Writer,
    masked: bool,
    code: u16,
) -> Result<(), RelayProtocolError>
where
    Writer: AsyncWrite + Unpin,
{
    let mut payload = code.to_be_bytes();
    if masked {
        let mask = rand::random::<[u8; 4]>();
        apply_mask(&mut payload, mask);
        let mut frame = [0_u8; 8];
        frame[0] = 0x88;
        frame[1] = 0x82;
        frame[2..6].copy_from_slice(&mask);
        frame[6..].copy_from_slice(&payload);
        writer
            .write_all(&frame)
            .await
            .map_err(|_| RelayProtocolError::Io)?;
    } else {
        let frame = [0x88, 0x02, payload[0], payload[1]];
        writer
            .write_all(&frame)
            .await
            .map_err(|_| RelayProtocolError::Io)?;
    }
    writer.flush().await.map_err(|_| RelayProtocolError::Io)
}

fn close_code(error: RelayProtocolError) -> u16 {
    match error {
        RelayProtocolError::FrameTooLarge | RelayProtocolError::MessageTooLarge => {
            CLOSE_MESSAGE_TOO_BIG
        }
        RelayProtocolError::ResourceAdmission(_) | RelayProtocolError::ScreeningCapacity => {
            CLOSE_TRY_AGAIN_LATER
        }
        RelayProtocolError::PolicyDenied(_)
        | RelayProtocolError::Representation
        | RelayProtocolError::InvalidDecision => CLOSE_POLICY_VIOLATION,
        RelayProtocolError::InvalidText => CLOSE_INVALID_PAYLOAD,
        RelayProtocolError::PolicyClosed
        | RelayProtocolError::PeerClosed
        | RelayProtocolError::PeerDisconnected => CLOSE_NORMAL,
        RelayProtocolError::Io
        | RelayProtocolError::DownstreamPublication
        | RelayProtocolError::Protocol
        | RelayProtocolError::Compression
        | RelayProtocolError::Allocation => CLOSE_PROTOCOL_ERROR,
    }
}

fn policy_close_terminal(error: RelayProtocolError) -> UpgradeTerminalCause {
    match error {
        RelayProtocolError::PolicyDenied(cause) => cause,
        RelayProtocolError::DownstreamPublication => UpgradeTerminalCause::DownstreamWriteFailed,
        RelayProtocolError::PolicyClosed
        | RelayProtocolError::PeerClosed
        | RelayProtocolError::PeerDisconnected => UpgradeTerminalCause::PeerClosed,
        _ => UpgradeTerminalCause::RelayError,
    }
}

fn policy_deny_terminal(
    upstream: Result<(), RelayProtocolError>,
    downstream: Result<(), RelayProtocolError>,
) -> UpgradeTerminalCause {
    if downstream.is_err() {
        UpgradeTerminalCause::DownstreamWriteFailed
    } else if upstream.is_err() {
        UpgradeTerminalCause::RelayError
    } else {
        UpgradeTerminalCause::PeerClosed
    }
}

fn write_failure_cause(writes_downstream: bool) -> UpgradeTerminalCause {
    if writes_downstream {
        UpgradeTerminalCause::DownstreamWriteFailed
    } else {
        UpgradeTerminalCause::RelayError
    }
}

fn apply_mask(payload: &mut [u8], mask: [u8; 4]) {
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[index % mask.len()];
    }
}

fn decompress_message(
    payload: &[u8],
    limit: usize,
    wire: &Arc<WireBufferPool>,
    admission: &ProtectedMessageAdmission,
) -> Result<WireBytes, RelayProtocolError> {
    if limit == 0 {
        return Err(RelayProtocolError::MessageTooLarge);
    }
    let initial = payload.len().saturating_mul(2).max(4_096).min(limit);
    let mut output =
        WireBytes::allocate(initial, admission).map_err(RelayProtocolError::ResourceAdmission)?;
    let mut decoder = wire.charged_decompress()?;
    decompress_incremental(
        &mut decoder,
        payload,
        FlushDecompress::None,
        &mut output,
        limit,
    )?;
    decompress_incremental(
        &mut decoder,
        &DEFLATE_TAIL,
        FlushDecompress::Sync,
        &mut output,
        limit,
    )?;
    let written =
        usize::try_from(decoder.total_out()).map_err(|_| RelayProtocolError::MessageTooLarge)?;
    if written > limit {
        return Err(RelayProtocolError::MessageTooLarge);
    }
    output.truncate(written);
    Ok(output)
}

fn decompress_passive_message(
    payload: &[u8],
    limit: usize,
    wire: &Arc<WireBufferPool>,
) -> Result<Zeroizing<Vec<u8>>, UpgradeMessageObservationGapReason> {
    if limit == 0 {
        return Err(UpgradeMessageObservationGapReason::Oversize);
    }
    let initial = payload.len().saturating_mul(2).max(4_096).min(limit);
    let mut output = crate::upgrade_runtime::allocate_capacity(initial)
        .map_err(|_| UpgradeMessageObservationGapReason::Allocation)?;
    output.resize(initial, 0);
    let mut decoder = wire
        .charged_decompress()
        .map_err(|_| UpgradeMessageObservationGapReason::AtCapacity)?;
    decompress_passive_incremental(
        &mut decoder,
        payload,
        FlushDecompress::None,
        &mut output,
        limit,
    )?;
    decompress_passive_incremental(
        &mut decoder,
        &DEFLATE_TAIL,
        FlushDecompress::Sync,
        &mut output,
        limit,
    )?;
    let written = usize::try_from(decoder.total_out())
        .map_err(|_| UpgradeMessageObservationGapReason::Oversize)?;
    if written > limit {
        return Err(UpgradeMessageObservationGapReason::Oversize);
    }
    output.truncate(written);
    Ok(output)
}

fn decompress_passive_incremental(
    decoder: &mut Decompress,
    input: &[u8],
    flush: FlushDecompress,
    output: &mut Zeroizing<Vec<u8>>,
    limit: usize,
) -> Result<(), UpgradeMessageObservationGapReason> {
    let base_in = decoder.total_in();
    loop {
        let consumed = usize::try_from(decoder.total_in().saturating_sub(base_in))
            .map_err(|_| UpgradeMessageObservationGapReason::Oversize)?;
        if consumed == input.len() {
            return Ok(());
        }
        let written = usize::try_from(decoder.total_out())
            .map_err(|_| UpgradeMessageObservationGapReason::Oversize)?;
        if written == output.len() {
            if written == limit {
                return Err(UpgradeMessageObservationGapReason::Oversize);
            }
            let next = written.saturating_mul(2).max(1).min(limit);
            output
                .try_reserve_exact(next - written)
                .map_err(|_| UpgradeMessageObservationGapReason::Allocation)?;
            output.resize(next, 0);
        }
        let before_in = decoder.total_in();
        let before_out = decoder.total_out();
        decoder
            .decompress(&input[consumed..], &mut output[written..], flush)
            .map_err(|_| UpgradeMessageObservationGapReason::InvalidMessage)?;
        if decoder.total_in() == before_in && decoder.total_out() == before_out {
            return Err(UpgradeMessageObservationGapReason::InvalidMessage);
        }
    }
}

fn decompress_incremental(
    decoder: &mut Decompress,
    input: &[u8],
    flush: FlushDecompress,
    output: &mut WireBytes,
    limit: usize,
) -> Result<(), RelayProtocolError> {
    let base_in = decoder.total_in();
    loop {
        let consumed = usize::try_from(decoder.total_in().saturating_sub(base_in))
            .map_err(|_| RelayProtocolError::MessageTooLarge)?;
        if consumed == input.len() {
            return Ok(());
        }
        let written = usize::try_from(decoder.total_out())
            .map_err(|_| RelayProtocolError::MessageTooLarge)?;
        if written == output.len() {
            if written == limit {
                return Err(RelayProtocolError::MessageTooLarge);
            }
            let next = written.saturating_mul(2).max(1).min(limit);
            output
                .grow_zeroed(next)
                .map_err(RelayProtocolError::ResourceAdmission)?;
        }
        let before_in = decoder.total_in();
        let before_out = decoder.total_out();
        decoder
            .decompress(
                &input[consumed..],
                &mut output.bytes_mut()[written..],
                flush,
            )
            .map_err(|_| RelayProtocolError::Compression)?;
        if decoder.total_in() == before_in && decoder.total_out() == before_out {
            return Err(RelayProtocolError::Compression);
        }
    }
}

#[derive(Clone, Copy, Default)]
struct WebSocketExtensionOffer {
    permessage_deflate: bool,
    client_no_context_takeover: bool,
    server_no_context_takeover: bool,
    client_max_window_bits: Option<u8>,
    server_max_window_bits: Option<u8>,
}

#[cfg(test)]
fn apply_protected_request_extension_policy(
    headers: &mut Vec<HeaderField>,
    profile: &RedactionProfile,
) -> Result<(), UpgradeRelayBuildError> {
    apply_websocket_request_extension_policy(headers, Some(profile), None)
}

pub(crate) fn apply_websocket_request_extension_policy(
    headers: &mut Vec<HeaderField>,
    profile: Option<&RedactionProfile>,
    processing: Option<crate::UpgradeMessageLimits>,
) -> Result<(), UpgradeRelayBuildError> {
    validate_request_extension_syntax(headers)?;
    let offer = match parse_request_extensions(headers) {
        Ok(offer) => offer,
        Err(UpgradeRelayBuildError::UnsupportedRequestExtension) => {
            return if let Some(profile) = profile {
                handle_unsupported_request_extensions(headers, profile)
            } else {
                remove_websocket_extension_headers(headers);
                Ok(())
            };
        }
        Err(error) => return Err(error),
    };
    let compression_allowed = profile
        .is_none_or(|profile| profile.limits().allow_permessage_deflate())
        && processing.is_none_or(crate::UpgradeMessageLimits::allow_permessage_deflate);
    if !offer.permessage_deflate
        || (compression_allowed
            && offer.client_no_context_takeover
            && offer.server_no_context_takeover)
    {
        return Ok(());
    }
    if let Some(profile) = profile {
        handle_unsupported_request_extensions(headers, profile)
    } else {
        remove_websocket_extension_headers(headers);
        Ok(())
    }
}

fn remove_websocket_extension_headers(headers: &mut Vec<HeaderField>) {
    headers.retain(|field| field.name().as_str() != SEC_WEBSOCKET_EXTENSIONS);
}

fn validate_request_extension_syntax(
    headers: &[HeaderField],
) -> Result<(), UpgradeRelayBuildError> {
    for_each_extension(headers, |_, parameters| {
        for_each_extension_parameter(parameters, |_, _| Ok(()))
    })
}

pub(crate) fn websocket_extension_headers_match(
    actual: &[HeaderField],
    published: &[HeaderField],
) -> bool {
    let actual = actual
        .iter()
        .filter(|field| field.name().as_str() == SEC_WEBSOCKET_EXTENSIONS)
        .map(|field| field.value().as_bytes());
    let published = published
        .iter()
        .filter(|field| field.name().as_str() == SEC_WEBSOCKET_EXTENSIONS)
        .map(|field| field.value().as_bytes());
    actual.eq(published)
}

pub(crate) fn websocket_extension_headers_unchanged_or_removed(
    downstream: &[HeaderField],
    effective: &[HeaderField],
) -> bool {
    let downstream = downstream
        .iter()
        .filter(|field| field.name().as_str() == SEC_WEBSOCKET_EXTENSIONS)
        .map(|field| field.value().as_bytes());
    let mut effective = effective
        .iter()
        .filter(|field| field.name().as_str() == SEC_WEBSOCKET_EXTENSIONS)
        .map(|field| field.value().as_bytes())
        .peekable();
    effective.peek().is_none() || downstream.eq(effective)
}

fn handle_unsupported_request_extensions(
    headers: &mut Vec<HeaderField>,
    profile: &RedactionProfile,
) -> Result<(), UpgradeRelayBuildError> {
    match profile.limits().unsupported_websocket_extensions() {
        UnsupportedWebSocketExtensions::Deny => {
            Err(UpgradeRelayBuildError::UnsupportedRequestExtension)
        }
        UnsupportedWebSocketExtensions::Strip => {
            headers.retain(|field| field.name().as_str() != SEC_WEBSOCKET_EXTENSIONS);
            Ok(())
        }
    }
}

fn parse_request_extensions(
    headers: &[HeaderField],
) -> Result<WebSocketExtensionOffer, UpgradeRelayBuildError> {
    let mut offer = WebSocketExtensionOffer::default();
    for_each_extension(headers, |name, parameters| {
        if !name.eq_ignore_ascii_case(b"permessage-deflate") {
            return Err(UpgradeRelayBuildError::UnsupportedRequestExtension);
        }
        if offer.permessage_deflate {
            return Err(UpgradeRelayBuildError::UnsupportedRequestExtension);
        }
        offer.permessage_deflate = true;
        let mut client_no_context_takeover = false;
        let mut server_no_context_takeover = false;
        let mut client_max_window_bits = false;
        let mut server_max_window_bits = false;
        for_each_extension_parameter(parameters, |name, value| {
            let seen = if name.eq_ignore_ascii_case(b"client_no_context_takeover") {
                if value.is_some() {
                    return Err(UpgradeRelayBuildError::UnsupportedRequestExtension);
                }
                &mut client_no_context_takeover
            } else if name.eq_ignore_ascii_case(b"server_no_context_takeover") {
                if value.is_some() {
                    return Err(UpgradeRelayBuildError::UnsupportedRequestExtension);
                }
                &mut server_no_context_takeover
            } else if name.eq_ignore_ascii_case(b"client_max_window_bits") {
                offer.client_max_window_bits = Some(parse_window_bits(value, true)?);
                &mut client_max_window_bits
            } else if name.eq_ignore_ascii_case(b"server_max_window_bits") {
                offer.server_max_window_bits = Some(parse_window_bits(value, false)?);
                &mut server_max_window_bits
            } else {
                return Err(UpgradeRelayBuildError::UnsupportedRequestExtension);
            };
            if *seen {
                return Err(UpgradeRelayBuildError::UnsupportedRequestExtension);
            }
            *seen = true;
            Ok(())
        })?;
        offer.client_no_context_takeover = client_no_context_takeover;
        offer.server_no_context_takeover = server_no_context_takeover;
        Ok(())
    })?;
    Ok(offer)
}

fn parse_window_bits(
    value: Option<ExtensionParameterValue<'_>>,
    allow_absent: bool,
) -> Result<u8, UpgradeRelayBuildError> {
    let Some(value) = value else {
        return allow_absent
            .then_some(15)
            .ok_or(UpgradeRelayBuildError::UnsupportedRequestExtension);
    };
    let ExtensionParameterValue::Token(value) = value else {
        return Err(UpgradeRelayBuildError::UnsupportedRequestExtension);
    };
    std::str::from_utf8(value)
        .ok()
        .and_then(|value| value.parse::<u8>().ok())
        .filter(|bits| (8..=15).contains(bits))
        .ok_or(UpgradeRelayBuildError::UnsupportedRequestExtension)
}

fn parse_response_extensions(
    headers: &[HeaderField],
    offered: WebSocketExtensionOffer,
) -> Result<WebSocketNegotiation, UpgradeRelayBuildError> {
    let mut extension_count = 0_usize;
    let mut negotiated = WebSocketNegotiation::default();
    for_each_extension(headers, |name, parameters| {
        extension_count = extension_count
            .checked_add(1)
            .ok_or(UpgradeRelayBuildError::InvalidExtensionHeader)?;
        if !offered.permessage_deflate
            || extension_count != 1
            || !name.eq_ignore_ascii_case(b"permessage-deflate")
        {
            return Err(UpgradeRelayBuildError::UnsupportedResponseExtension);
        }
        let mut client_no_context_takeover = false;
        let mut server_no_context_takeover = false;
        let mut client_max_window_bits = None;
        let mut server_max_window_bits = None;
        for_each_extension_parameter(parameters, |name, value| {
            if name.eq_ignore_ascii_case(b"client_no_context_takeover")
                && !client_no_context_takeover
            {
                if value.is_some() {
                    return Err(UpgradeRelayBuildError::UnsupportedResponseExtension);
                }
                client_no_context_takeover = true;
            } else if name.eq_ignore_ascii_case(b"server_no_context_takeover")
                && !server_no_context_takeover
            {
                if value.is_some() {
                    return Err(UpgradeRelayBuildError::UnsupportedResponseExtension);
                }
                server_no_context_takeover = true;
            } else if name.eq_ignore_ascii_case(b"client_max_window_bits")
                && client_max_window_bits.is_none()
            {
                client_max_window_bits = Some(parse_response_window_bits(value)?);
            } else if name.eq_ignore_ascii_case(b"server_max_window_bits")
                && server_max_window_bits.is_none()
            {
                server_max_window_bits = Some(parse_response_window_bits(value)?);
            } else {
                return Err(UpgradeRelayBuildError::UnsupportedResponseExtension);
            }
            Ok(())
        })?;
        validate_negotiated_window_bits(offered.client_max_window_bits, client_max_window_bits)?;
        validate_negotiated_window_bits(offered.server_max_window_bits, server_max_window_bits)?;
        negotiated = WebSocketNegotiation {
            permessage_deflate: true,
            client_context_takeover: !client_no_context_takeover,
            server_context_takeover: !server_no_context_takeover,
            client_window_bits: Some(client_max_window_bits.unwrap_or(15)),
            server_window_bits: Some(server_max_window_bits.unwrap_or(15)),
        };
        Ok(())
    })?;
    Ok(negotiated)
}

fn parse_response_window_bits(
    value: Option<ExtensionParameterValue<'_>>,
) -> Result<u8, UpgradeRelayBuildError> {
    let Some(ExtensionParameterValue::Token(value)) = value else {
        return Err(UpgradeRelayBuildError::UnsupportedResponseExtension);
    };
    std::str::from_utf8(value)
        .ok()
        .and_then(|value| value.parse::<u8>().ok())
        .filter(|bits| (8..=15).contains(bits))
        .ok_or(UpgradeRelayBuildError::UnsupportedResponseExtension)
}

fn validate_negotiated_window_bits(
    offered: Option<u8>,
    negotiated: Option<u8>,
) -> Result<(), UpgradeRelayBuildError> {
    if negotiated.is_some() && offered.is_none() {
        return Err(UpgradeRelayBuildError::UnsupportedResponseExtension);
    }
    let offered_limit = offered.unwrap_or(15);
    let negotiated = negotiated.unwrap_or(15);
    (negotiated <= offered_limit)
        .then_some(())
        .ok_or(UpgradeRelayBuildError::UnsupportedResponseExtension)
}

fn for_each_extension(
    headers: &[HeaderField],
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<(), UpgradeRelayBuildError>,
) -> Result<(), UpgradeRelayBuildError> {
    for field in headers
        .iter()
        .filter(|field| field.name().as_str() == SEC_WEBSOCKET_EXTENSIONS)
    {
        for_each_quoted_segment(field.value().as_bytes(), b',', |raw_extension| {
            let (name, parameters) = match split_once_unquoted(raw_extension, b';')? {
                Some((_, parameters)) if trim_ows(parameters).is_empty() => {
                    return Err(UpgradeRelayBuildError::InvalidExtensionHeader);
                }
                Some(parts) => parts,
                None => (raw_extension, &[][..]),
            };
            let name = trim_ows(name);
            if !is_token(name) {
                return Err(UpgradeRelayBuildError::InvalidExtensionHeader);
            }
            visit(name, parameters)
        })?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ExtensionParameterValue<'a> {
    Token(&'a [u8]),
    Quoted,
}

fn for_each_extension_parameter(
    parameters: &[u8],
    mut visit: impl FnMut(
        &[u8],
        Option<ExtensionParameterValue<'_>>,
    ) -> Result<(), UpgradeRelayBuildError>,
) -> Result<(), UpgradeRelayBuildError> {
    if parameters.is_empty() {
        return Ok(());
    }
    for_each_quoted_segment(parameters, b';', |parameter| {
        let parameter = trim_ows(parameter);
        if parameter.is_empty() {
            return Err(UpgradeRelayBuildError::InvalidExtensionHeader);
        }
        let (name, value) = if let Some(index) = parameter.iter().position(|byte| *byte == b'=') {
            let (name, value) = (&parameter[..index], &parameter[index + 1..]);
            let (name, value) = (trim_ows(name), trim_ows(value));
            if !is_token(name) {
                return Err(UpgradeRelayBuildError::InvalidExtensionHeader);
            }
            let value = if is_token(value) {
                ExtensionParameterValue::Token(value)
            } else if validate_quoted_string(value) {
                ExtensionParameterValue::Quoted
            } else {
                return Err(UpgradeRelayBuildError::InvalidExtensionHeader);
            };
            (name, Some(value))
        } else if is_token(parameter) {
            (parameter, None)
        } else {
            return Err(UpgradeRelayBuildError::InvalidExtensionHeader);
        };
        visit(name, value)
    })
}

fn for_each_quoted_segment(
    value: &[u8],
    delimiter: u8,
    mut visit: impl FnMut(&[u8]) -> Result<(), UpgradeRelayBuildError>,
) -> Result<(), UpgradeRelayBuildError> {
    let mut start = 0_usize;
    let mut quoted = false;
    let mut escaped = false;
    for (index, byte) in value.iter().copied().enumerate() {
        if escaped {
            escaped = false;
        } else if quoted && byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            quoted = !quoted;
        } else if !quoted && byte == delimiter {
            visit(&value[start..index])?;
            start = index + 1;
        }
    }
    if quoted || escaped {
        return Err(UpgradeRelayBuildError::InvalidExtensionHeader);
    }
    visit(&value[start..])
}

type ExtensionParts<'a> = (&'a [u8], &'a [u8]);

fn split_once_unquoted(
    value: &[u8],
    delimiter: u8,
) -> Result<Option<ExtensionParts<'_>>, UpgradeRelayBuildError> {
    let mut quoted = false;
    let mut escaped = false;
    for (index, byte) in value.iter().copied().enumerate() {
        if escaped {
            escaped = false;
        } else if quoted && byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            quoted = !quoted;
        } else if !quoted && byte == delimiter {
            return Ok(Some((&value[..index], &value[index + 1..])));
        }
    }
    if quoted || escaped {
        return Err(UpgradeRelayBuildError::InvalidExtensionHeader);
    }
    Ok(None)
}

fn validate_quoted_string(value: &[u8]) -> bool {
    if value.len() < 2 || value.first() != Some(&b'"') || value.last() != Some(&b'"') {
        return false;
    }
    let mut escaped = false;
    for byte in value[1..value.len() - 1].iter().copied() {
        if escaped {
            if !matches!(byte, b'\t' | b' ' | b'!'..=b'~' | 0x80..=0xff) {
                return false;
            }
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"'
            || !matches!(byte, b'\t' | b' ' | b'!' | b'#'..=b'[' | b']'..=b'~' | 0x80..=0xff)
        {
            return false;
        }
    }
    !escaped
}

fn trim_ows(mut value: &[u8]) -> &[u8] {
    while matches!(value.first(), Some(b' ' | b'\t')) {
        value = &value[1..];
    }
    while matches!(value.last(), Some(b' ' | b'\t')) {
        value = &value[..value.len() - 1];
    }
    value
}

fn is_token(value: &[u8]) -> bool {
    !value.is_empty()
        && value.iter().copied().all(|byte| {
            matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
                    | b'0'..=b'9'
                    | b'a'..=b'z'
                    | b'A'..=b'Z'
            )
        })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use flate2::{Compress, Compression, FlushCompress};
    use http_access_redaction::{
        PreparedRedactionSnapshot, RedactionLimits, RedactionProfileSpec, RedactionRuleSpec,
        RedactionSnapshot, RedactionSnapshotSpec, RulePayloads,
    };
    use http_access_types::{
        HeaderName, HeaderValue, PolicyGeneration, RedactionRef, SnapshotIdentity, StableId,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    use super::*;
    use crate::upgrade_runtime::{
        UpgradeAdmissionPlan, UpgradeEntryPlan, UpgradeRuntime, UpgradeRuntimeLimits,
        UpgradeTerminalControl,
    };

    #[test]
    fn dropped_server_source_completion_preserves_recorded_failure_class() {
        for (recorded, expected) in [
            (
                SERVER_SOURCE_TRUNCATED,
                crate::ForwardingSourceOutcome::Truncated,
            ),
            (
                SERVER_SOURCE_TRANSPORT_FAILURE,
                crate::ForwardingSourceOutcome::TransportFailure,
            ),
        ] {
            let outcome = Arc::new(AtomicU8::new(recorded));
            let completion = ServerMessageSourceCompletion::new(None, outcome);
            assert_eq!(completion.outcome(None), expected);
        }
    }

    struct UnmeteredPassiveObservationAdmission;

    impl crate::PassiveObservationAdmission for UnmeteredPassiveObservationAdmission {
        fn try_acquire_slot(&self) -> Option<Box<dyn Send>> {
            Some(Box::new(()))
        }

        fn byte_accounting(&self) -> Arc<dyn crate::BodyStorageAccounting> {
            Arc::new(crate::TestBodyStorageAccounting)
        }
    }

    struct RejectPassiveObservationAdmission;

    impl crate::PassiveObservationAdmission for RejectPassiveObservationAdmission {
        fn try_acquire_slot(&self) -> Option<Box<dyn Send>> {
            None
        }

        fn byte_accounting(&self) -> Arc<dyn crate::BodyStorageAccounting> {
            Arc::new(crate::TestBodyStorageAccounting)
        }
    }

    struct TestPassiveMessageObserver {
        source: Mutex<Vec<Vec<u8>>>,
        source_directions: Mutex<Vec<UpgradeMessageDirection>>,
        effective: Mutex<Vec<Vec<u8>>>,
        effective_directions: Mutex<Vec<UpgradeMessageDirection>>,
        effective_revisions: Mutex<Vec<u64>>,
        completions: Mutex<Vec<crate::UpgradeMessageDeliveryCompletion>>,
        gaps: Mutex<Vec<crate::UpgradeMessageObservationGap>>,
        source_completions: Mutex<Vec<crate::UpgradeMessageSourceCompletion>>,
        accept_effective: AtomicBool,
    }

    impl TestPassiveMessageObserver {
        fn new(accept_effective: bool) -> Self {
            Self {
                source: Mutex::new(Vec::new()),
                source_directions: Mutex::new(Vec::new()),
                effective: Mutex::new(Vec::new()),
                effective_directions: Mutex::new(Vec::new()),
                effective_revisions: Mutex::new(Vec::new()),
                completions: Mutex::new(Vec::new()),
                gaps: Mutex::new(Vec::new()),
                source_completions: Mutex::new(Vec::new()),
                accept_effective: AtomicBool::new(accept_effective),
            }
        }
    }

    impl crate::UpgradeMessageObserver for TestPassiveMessageObserver {
        fn try_observe_source(&self, message: crate::UpgradeLogicalMessage<'_>) -> bool {
            self.source_directions
                .lock()
                .unwrap()
                .push(message.direction());
            self.source.lock().unwrap().push(message.payload().to_vec());
            true
        }

        fn try_observe_effective(&self, message: crate::UpgradeLogicalMessage<'_>) -> bool {
            if !self.accept_effective.load(Ordering::SeqCst) {
                return false;
            }
            self.effective_directions
                .lock()
                .unwrap()
                .push(message.direction());
            self.effective
                .lock()
                .unwrap()
                .push(message.payload().to_vec());
            self.effective_revisions
                .lock()
                .unwrap()
                .push(message.revision());
            true
        }

        fn try_view_complete(&self, completion: crate::UpgradeMessageDeliveryCompletion) -> bool {
            self.completions.lock().unwrap().push(completion);
            true
        }

        fn observation_gap(&self, gap: crate::UpgradeMessageObservationGap) {
            self.gaps.lock().unwrap().push(gap);
        }

        fn source_complete(&self, completion: crate::UpgradeMessageSourceCompletion) {
            self.source_completions.lock().unwrap().push(completion);
        }
    }

    fn passive_context(
        observer: Arc<TestPassiveMessageObserver>,
        view: UpgradeMessageObservationView,
    ) -> PassiveMessageObservationContext {
        PassiveMessageObservationContext::for_test(
            passive_observation(observer, UpgradeMessageDirection::ClientToUpstream, view),
            Some(WebSocketNegotiation {
                permessage_deflate: false,
                ..WebSocketNegotiation::default()
            }),
            None,
        )
    }

    fn passive_observation(
        observer: Arc<TestPassiveMessageObserver>,
        direction: UpgradeMessageDirection,
        view: UpgradeMessageObservationView,
    ) -> crate::UpgradeMessageObservation {
        passive_observation_with(
            observer,
            direction,
            view,
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
            Arc::new(UnmeteredPassiveObservationAdmission),
        )
    }

    fn passive_observation_with(
        observer: Arc<TestPassiveMessageObserver>,
        direction: UpgradeMessageDirection,
        view: UpgradeMessageObservationView,
        limits: crate::UpgradeMessageLimits,
        admission: Arc<dyn crate::PassiveObservationAdmission>,
    ) -> crate::UpgradeMessageObservation {
        crate::UpgradeMessageObservation::new(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            limits,
            direction,
            view,
            observer,
            admission,
        )
    }

    #[tokio::test]
    async fn passive_client_observation_preserves_exact_wire_without_a_decision_wait() {
        let observer = Arc::new(TestPassiveMessageObserver::new(true));
        let context = passive_context(observer.clone(), UpgradeMessageObservationView::Effective);
        let (mut client, relay_reader) = duplex(1024);
        let (mut upstream, relay_writer) = duplex(1024);
        let frame = wire_frame(true, false, 0x1, true, b"hello");
        let expected = frame.clone();
        let relay = tokio::spawn(relay_passively_observed_direction(
            relay_reader,
            relay_writer,
            RelayBuffer(Zeroizing::new(vec![0; 64])),
            WebSocketDirection::ClientToUpstream,
            Some(WebSocketNegotiation {
                permessage_deflate: false,
                ..WebSocketNegotiation::default()
            }),
            None,
            Some(context),
            None,
        ));

        client.write_all(&frame).await.unwrap();
        client.flush().await.unwrap();
        let mut forwarded = vec![0; expected.len()];
        tokio::time::timeout(
            Duration::from_millis(100),
            upstream.read_exact(&mut forwarded),
        )
        .await
        .expect("passive observation does not wait for a processor decision")
        .unwrap();
        assert_eq!(forwarded, expected);
        drop(client);
        assert_eq!(relay.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert!(observer.source.lock().unwrap().is_empty());
        assert_eq!(*observer.effective.lock().unwrap(), vec![b"hello".to_vec()]);
        let completions = observer.completions.lock().unwrap();
        assert_eq!(completions.len(), 1);
        assert_eq!(
            completions[0].publication_state(),
            crate::UpgradeMessagePublicationState::PublicationStarted
        );
        assert_eq!(
            completions[0].outcome(),
            crate::UpgradeMessageDeliveryOutcome::Delivered
        );
    }

    #[tokio::test]
    async fn passive_server_capacity_loss_preserves_exact_wire_and_reports_gap() {
        let observer = Arc::new(TestPassiveMessageObserver::new(true));
        let observation = passive_observation_with(
            Arc::clone(&observer),
            UpgradeMessageDirection::UpstreamToClient,
            UpgradeMessageObservationView::Effective,
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
            Arc::new(RejectPassiveObservationAdmission),
        );
        let context = PassiveMessageObservationContext::for_test(
            observation,
            Some(WebSocketNegotiation {
                permessage_deflate: false,
                ..WebSocketNegotiation::default()
            }),
            None,
        );
        let (mut upstream, relay_reader) = duplex(1024);
        let (mut downstream, relay_writer) = duplex(1024);
        let frame = wire_frame(true, false, 0x2, false, b"server payload");
        let relay = tokio::spawn(relay_passively_observed_direction(
            relay_reader,
            relay_writer,
            RelayBuffer(Zeroizing::new(vec![0; 64])),
            WebSocketDirection::UpstreamToClient,
            Some(WebSocketNegotiation {
                permessage_deflate: false,
                ..WebSocketNegotiation::default()
            }),
            None,
            Some(context),
            None,
        ));

        upstream.write_all(&frame).await.unwrap();
        upstream.flush().await.unwrap();
        let mut forwarded = vec![0; frame.len()];
        downstream.read_exact(&mut forwarded).await.unwrap();
        assert_eq!(forwarded, frame);
        drop(upstream);
        assert_eq!(relay.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        let gaps = observer.gaps.lock().unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(
            gaps[0].reason(),
            UpgradeMessageObservationGapReason::AtCapacity
        );
        let source_completions = observer.source_completions.lock().unwrap();
        assert_eq!(source_completions.len(), 1);
        assert_eq!(
            source_completions[0].direction(),
            UpgradeMessageDirection::UpstreamToClient
        );
        assert_eq!(
            source_completions[0].outcome(),
            crate::ForwardingSourceOutcome::Complete
        );
    }

    #[tokio::test]
    async fn passive_server_oversize_preserves_exact_wire_and_truncates_observation() {
        let observer = Arc::new(TestPassiveMessageObserver::new(true));
        let observation = passive_observation_with(
            Arc::clone(&observer),
            UpgradeMessageDirection::UpstreamToClient,
            UpgradeMessageObservationView::Source,
            crate::UpgradeMessageLimits::new(4, 4, 1, 4, 4, false).unwrap(),
            Arc::new(UnmeteredPassiveObservationAdmission),
        );
        let context = PassiveMessageObservationContext::for_test(
            observation,
            Some(WebSocketNegotiation {
                permessage_deflate: false,
                ..WebSocketNegotiation::default()
            }),
            None,
        );
        let (mut upstream, relay_reader) = duplex(1024);
        let (mut downstream, relay_writer) = duplex(1024);
        let frame = wire_frame(true, false, 0x1, false, b"oversize");
        let relay = tokio::spawn(relay_passively_observed_direction(
            relay_reader,
            relay_writer,
            RelayBuffer(Zeroizing::new(vec![0; 64])),
            WebSocketDirection::UpstreamToClient,
            Some(WebSocketNegotiation {
                permessage_deflate: false,
                ..WebSocketNegotiation::default()
            }),
            None,
            Some(context),
            None,
        ));

        upstream.write_all(&frame).await.unwrap();
        upstream.flush().await.unwrap();
        let mut forwarded = vec![0; frame.len()];
        downstream.read_exact(&mut forwarded).await.unwrap();
        assert_eq!(forwarded, frame);
        drop(upstream);
        let _ = relay.await.unwrap();
        assert_eq!(
            observer.gaps.lock().unwrap()[0].reason(),
            UpgradeMessageObservationGapReason::Oversize
        );
        assert_eq!(
            observer.source_completions.lock().unwrap()[0].outcome(),
            crate::ForwardingSourceOutcome::Truncated
        );
    }

    #[tokio::test]
    async fn passive_server_effective_observation_composes_with_active_replacement() {
        let processor = TestMessageProcessor::new(vec![replace_with(b"replaced")]);
        let processing = server_message_processing(
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
            false,
        );
        let observer = Arc::new(TestPassiveMessageObserver::new(true));
        let observation = passive_observation(
            Arc::clone(&observer),
            UpgradeMessageDirection::UpstreamToClient,
            UpgradeMessageObservationView::Effective,
        );
        let parts = UpgradedStreamSnapshot::for_test_with_processing_and_observation(
            None,
            processing,
            observation,
        )
        .into_parts();
        let prepared = observed_websocket_kind(None, None).prepare(None);
        let (mut downstream, downstream_relay) = duplex(16 * 1024);
        let (mut upstream, upstream_relay) = duplex(16 * 1024);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);

        upstream
            .write_all(&wire_frame(true, false, 0x1, false, b"original"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut downstream, "actively replaced server message").await,
            (true, false, 0x1, b"replaced".to_vec())
        );
        assert_eq!(processor.observations()[0].payload, b"original");
        assert_eq!(*observer.effective.lock().unwrap(), [b"replaced".to_vec()]);
        assert_eq!(
            *observer.effective_directions.lock().unwrap(),
            [UpgradeMessageDirection::UpstreamToClient]
        );
        assert_eq!(
            observer.completions.lock().unwrap()[0].direction(),
            UpgradeMessageDirection::UpstreamToClient
        );
        drop((downstream, upstream));
        client.abort();
        let _ = client.await;
        let _ = server.await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn dual_passive_views_preserve_original_and_published_replacement_in_both_directions() {
        for direction in [
            UpgradeMessageDirection::ClientToUpstream,
            UpgradeMessageDirection::UpstreamToClient,
        ] {
            let processor = TestMessageProcessor::new(vec![replace_with(b"replaced")]);
            let processing = if direction == UpgradeMessageDirection::ClientToUpstream {
                client_message_processing(
                    crate::ReceiverProcessingEpochLease::for_test(
                        PolicyGeneration::new(7).unwrap(),
                    ),
                    crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
                    test_binding(UpgradeMessageFailureAction::Deny),
                    processor.clone(),
                )
                .unwrap()
            } else {
                server_message_processing(
                    processor.clone(),
                    UpgradeMessageFailureAction::Deny,
                    false,
                )
            };
            let source = Arc::new(TestPassiveMessageObserver::new(true));
            let effective = Arc::new(TestPassiveMessageObserver::new(true));
            let source_binding = passive_observation(
                source.clone(),
                direction,
                UpgradeMessageObservationView::Source,
            );
            let effective_binding = passive_observation(
                effective.clone(),
                direction,
                UpgradeMessageObservationView::Effective,
            );
            let mut input = crate::UpgradeMessageObservationsInput {
                client_source: None,
                client_effective: None,
                server_source: None,
                server_effective: None,
            };
            if direction == UpgradeMessageDirection::ClientToUpstream {
                input.client_source = Some(source_binding);
                input.client_effective = Some(effective_binding);
            } else {
                input.server_source = Some(source_binding);
                input.server_effective = Some(effective_binding);
            }
            let mut parts =
                UpgradedStreamSnapshot::for_test_with_processing(None, processing).into_parts();
            parts.message_observations = Some(UpgradeMessageObservations::new(input).unwrap());
            let prepared = observed_websocket_kind(None, None).prepare(None);
            let (mut downstream, downstream_relay) = duplex(16 * 1024);
            let (mut upstream, upstream_relay) = duplex(16 * 1024);
            let tasks = build_relay_tasks(
                downstream_relay,
                upstream_relay,
                prepared.kind,
                parts.wire_profile,
                parts.message_processing,
                parts.message_observations,
                RelayBuffer(parts.client_to_upstream),
                RelayBuffer(parts.upstream_to_client),
                parts.wire,
                parts.activity,
            )
            .unwrap();
            let client = tokio::spawn(tasks.client_to_upstream);
            let server = tokio::spawn(tasks.upstream_to_client);
            if direction == UpgradeMessageDirection::ClientToUpstream {
                downstream
                    .write_all(&wire_frame(true, false, 0x1, true, b"original"))
                    .await
                    .unwrap();
                assert_eq!(
                    read_frame_within(&mut upstream, "client replacement")
                        .await
                        .3,
                    b"replaced"
                );
            } else {
                upstream
                    .write_all(&wire_frame(true, false, 0x1, false, b"original"))
                    .await
                    .unwrap();
                assert_eq!(
                    read_frame_within(&mut downstream, "server replacement")
                        .await
                        .3,
                    b"replaced"
                );
            }
            assert_eq!(*source.source.lock().unwrap(), [b"original".to_vec()]);
            assert_eq!(*effective.effective.lock().unwrap(), [b"replaced".to_vec()]);
            assert!(source.completions.lock().unwrap().is_empty());
            let completion = effective.completions.lock().unwrap()[0];
            assert_eq!(
                completion.outcome(),
                crate::UpgradeMessageDeliveryOutcome::Delivered
            );
            assert_eq!(
                completion.publication_state(),
                crate::UpgradeMessagePublicationState::PublicationStarted
            );
            assert!(source.gaps.lock().unwrap().is_empty());
            assert!(effective.gaps.lock().unwrap().is_empty());
            drop((downstream, upstream));
            client.abort();
            server.abort();
            let _ = client.await;
            let _ = server.await;
        }
    }

    #[test]
    fn dual_passive_view_admission_and_callback_loss_are_independent() {
        for failure_mode in 0..3 {
            let source = Arc::new(TestPassiveMessageObserver::new(true));
            let effective = Arc::new(TestPassiveMessageObserver::new(failure_mode != 2));
            let admission: Arc<dyn crate::PassiveObservationAdmission> = if failure_mode == 0 {
                Arc::new(RejectPassiveObservationAdmission)
            } else {
                Arc::new(UnmeteredPassiveObservationAdmission)
            };
            let context = PassiveMessageObservationContext::new(
                crate::upgrade_message::UpgradeDirectionObservations {
                    source: Some(passive_observation_with(
                        source.clone(),
                        UpgradeMessageDirection::ClientToUpstream,
                        UpgradeMessageObservationView::Source,
                        if failure_mode == 1 {
                            crate::UpgradeMessageLimits::new(3, 3, 1, 3, 3, false).unwrap()
                        } else {
                            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap()
                        },
                        admission,
                    )),
                    effective: Some(passive_observation(
                        effective.clone(),
                        UpgradeMessageDirection::ClientToUpstream,
                        UpgradeMessageObservationView::Effective,
                    )),
                },
                Some(WebSocketNegotiation::default()),
                None,
            );
            let mut message = context
                .begin_message(PayloadClass::Text, false, 0, 4)
                .unwrap();
            assert!(context.push(&mut message, b"body"));
            context.finish_message(message, true);
            context.source_complete(crate::ForwardingSourceOutcome::Complete);
            if failure_mode == 2 {
                assert_eq!(*source.source.lock().unwrap(), [b"body".to_vec()]);
                assert!(source.gaps.lock().unwrap().is_empty());
                assert!(!effective.gaps.lock().unwrap().is_empty());
            } else {
                assert_eq!(*effective.effective.lock().unwrap(), [b"body".to_vec()]);
                assert!(effective.gaps.lock().unwrap().is_empty());
                assert!(!source.gaps.lock().unwrap().is_empty());
            }
            assert_eq!(
                effective.completions.lock().unwrap()[0].outcome(),
                crate::UpgradeMessageDeliveryOutcome::Delivered
            );
            context.complete_effective(
                1,
                0,
                crate::UpgradeMessagePublicationState::NotPublished,
                crate::UpgradeMessageDeliveryOutcome::Failed,
            );
            assert_eq!(
                effective.completions.lock().unwrap()[1].publication_state(),
                crate::UpgradeMessagePublicationState::NotPublished
            );
            assert!(source.completions.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn passive_view_slots_reject_wrong_view_and_direction() {
        for wrong_direction in [false, true] {
            let observer = Arc::new(TestPassiveMessageObserver::new(true));
            let input = crate::UpgradeMessageObservationsInput {
                client_source: Some(passive_observation(
                    observer,
                    if wrong_direction {
                        UpgradeMessageDirection::UpstreamToClient
                    } else {
                        UpgradeMessageDirection::ClientToUpstream
                    },
                    UpgradeMessageObservationView::Effective,
                )),
                client_effective: None,
                server_source: None,
                server_effective: None,
            };
            assert_eq!(
                UpgradeMessageObservations::new(input).unwrap_err(),
                if wrong_direction {
                    crate::UpgradeMessageObservationBindingError::DirectionMismatch
                } else {
                    crate::UpgradeMessageObservationBindingError::ViewMismatch
                }
            );
        }
    }

    #[tokio::test]
    async fn passive_client_and_server_observers_coexist_on_one_session() {
        let client_observer = Arc::new(TestPassiveMessageObserver::new(true));
        let server_observer = Arc::new(TestPassiveMessageObserver::new(true));
        let observations =
            crate::UpgradeMessageObservations::new(crate::UpgradeMessageObservationsInput {
                client_effective: None,
                server_effective: None,
                client_source: Some(passive_observation(
                    Arc::clone(&client_observer),
                    UpgradeMessageDirection::ClientToUpstream,
                    UpgradeMessageObservationView::Source,
                )),
                server_source: Some(passive_observation(
                    Arc::clone(&server_observer),
                    UpgradeMessageDirection::UpstreamToClient,
                    UpgradeMessageObservationView::Source,
                )),
            })
            .unwrap();
        let parts =
            UpgradedStreamSnapshot::for_test_with_observations(None, observations).into_parts();
        let prepared = observed_websocket_kind(None, None).prepare(None);
        let (mut downstream, downstream_relay) = duplex(16 * 1024);
        let (mut upstream, upstream_relay) = duplex(16 * 1024);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);

        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"client"))
            .await
            .unwrap();
        upstream
            .write_all(&wire_frame(true, false, 0x1, false, b"server"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut upstream).await.3, b"client");
        assert_eq!(read_wire_frame(&mut downstream).await.3, b"server");
        assert_eq!(
            *client_observer.source.lock().unwrap(),
            [b"client".to_vec()]
        );
        assert_eq!(
            *server_observer.source.lock().unwrap(),
            [b"server".to_vec()]
        );
        assert_eq!(
            *client_observer.source_directions.lock().unwrap(),
            [UpgradeMessageDirection::ClientToUpstream]
        );
        assert_eq!(
            *server_observer.source_directions.lock().unwrap(),
            [UpgradeMessageDirection::UpstreamToClient]
        );
        drop((downstream, upstream));
        let _ = client.await;
        let _ = server.await;
    }

    #[tokio::test]
    async fn passive_server_observation_stays_byte_exact_with_client_active_processing() {
        let client_processor = TestMessageProcessor::new(Vec::new());
        let processing = client_message_processing(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
            test_binding(UpgradeMessageFailureAction::Deny),
            client_processor,
        )
        .unwrap();
        let observer = Arc::new(TestPassiveMessageObserver::new(true));
        let observation = passive_observation(
            Arc::clone(&observer),
            UpgradeMessageDirection::UpstreamToClient,
            UpgradeMessageObservationView::Source,
        );
        let parts = UpgradedStreamSnapshot::for_test_with_processing_and_observation(
            None,
            processing,
            observation,
        )
        .into_parts();
        let prepared = observed_websocket_kind(None, None).prepare(None);
        let (downstream, downstream_relay) = duplex(16 * 1024);
        let (mut upstream, upstream_relay) = duplex(16 * 1024);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        let first = wire_frame(false, false, 0x1, false, b"ser");
        let last = wire_frame(true, false, 0x0, false, b"ver");
        let mut expected = first.clone();
        expected.extend_from_slice(&last);
        upstream.write_all(&expected).await.unwrap();
        upstream.flush().await.unwrap();
        let mut downstream = downstream;
        let mut forwarded = vec![0; expected.len()];
        downstream.read_exact(&mut forwarded).await.unwrap();
        assert_eq!(forwarded, expected);
        assert_eq!(*observer.source.lock().unwrap(), [b"server".to_vec()]);
        drop((downstream, upstream));
        let _ = client.await;
        let _ = server.await;
    }

    #[tokio::test]
    async fn passive_server_effective_observation_composes_with_client_processing_and_redaction() {
        let profile = profile(128, 256, false);
        let client_processor = TestMessageProcessor::new(Vec::new());
        let processing = client_message_processing(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
            test_binding(UpgradeMessageFailureAction::Deny),
            client_processor,
        )
        .unwrap();
        let observer = Arc::new(TestPassiveMessageObserver::new(true));
        let observation = passive_observation(
            Arc::clone(&observer),
            UpgradeMessageDirection::UpstreamToClient,
            UpgradeMessageObservationView::Effective,
        );
        let parts = UpgradedStreamSnapshot::for_test_with_processing_and_observation(
            Some(profile.clone()),
            processing,
            observation,
        )
        .into_parts();
        let prepared = websocket_kind(&profile, false).prepare(None);
        let (downstream, downstream_relay) = duplex(16 * 1024);
        let (mut upstream, upstream_relay) = duplex(16 * 1024);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        upstream
            .write_all(&wire_frame(true, false, 0x1, false, b"server"))
            .await
            .unwrap();
        upstream.flush().await.unwrap();
        let mut downstream = downstream;
        assert_eq!(
            read_frame_within(&mut downstream, "passively observed server message").await,
            (true, false, 0x1, b"server".to_vec())
        );
        assert_eq!(*observer.effective.lock().unwrap(), [b"server".to_vec()]);
        assert_eq!(*observer.effective_revisions.lock().unwrap(), [0]);
        {
            let completions = observer.completions.lock().unwrap();
            assert_eq!(completions.len(), 1);
            assert_eq!(
                completions[0].direction(),
                UpgradeMessageDirection::UpstreamToClient
            );
            assert_eq!(
                completions[0].publication_state(),
                crate::UpgradeMessagePublicationState::PublicationStarted
            );
            assert_eq!(
                completions[0].outcome(),
                crate::UpgradeMessageDeliveryOutcome::Delivered
            );
        }
        drop((downstream, upstream));
        client.abort();
        server.abort();
        let _ = client.await;
        let _ = server.await;
    }

    #[tokio::test]
    async fn stray_final_continuation_gaps_without_consuming_a_message_sequence() {
        let observer = Arc::new(TestPassiveMessageObserver::new(true));
        let context = passive_context(observer.clone(), UpgradeMessageObservationView::Effective);
        let (mut client, relay_reader) = duplex(1024);
        let (mut upstream, relay_writer) = duplex(1024);
        let frame = wire_frame(true, false, 0x0, true, b"stray");
        let relay = tokio::spawn(relay_passively_observed_direction(
            relay_reader,
            relay_writer,
            RelayBuffer(Zeroizing::new(vec![0; 64])),
            WebSocketDirection::ClientToUpstream,
            Some(WebSocketNegotiation {
                permessage_deflate: false,
                ..WebSocketNegotiation::default()
            }),
            None,
            Some(context),
            None,
        ));
        client.write_all(&frame).await.unwrap();
        client.flush().await.unwrap();
        let mut forwarded = vec![0; frame.len()];
        upstream.read_exact(&mut forwarded).await.unwrap();
        assert_eq!(forwarded, frame);
        drop(client);
        assert_eq!(relay.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        let gaps = observer.gaps.lock().unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(
            gaps[0].reason(),
            UpgradeMessageObservationGapReason::InvalidMessage
        );
        assert_eq!(gaps[0].sequence(), None);
        assert!(observer.effective.lock().unwrap().is_empty());
        assert!(observer.completions.lock().unwrap().is_empty());
        assert_eq!(
            observer.source_completions.lock().unwrap()[0].outcome(),
            crate::ForwardingSourceOutcome::Truncated
        );
    }

    #[tokio::test]
    async fn dropped_effective_message_still_reserves_its_completion_terminal() {
        let observer = Arc::new(TestPassiveMessageObserver::new(false));
        let context = passive_context(observer.clone(), UpgradeMessageObservationView::Effective);
        let (mut client, relay_reader) = duplex(1024);
        let (mut upstream, relay_writer) = duplex(1024);
        let frame = wire_frame(true, false, 0x2, true, b"payload");
        let relay = tokio::spawn(relay_passively_observed_direction(
            relay_reader,
            relay_writer,
            RelayBuffer(Zeroizing::new(vec![0; 64])),
            WebSocketDirection::ClientToUpstream,
            Some(WebSocketNegotiation {
                permessage_deflate: false,
                ..WebSocketNegotiation::default()
            }),
            None,
            Some(context),
            None,
        ));
        client.write_all(&frame).await.unwrap();
        client.flush().await.unwrap();
        let mut forwarded = vec![0; frame.len()];
        upstream.read_exact(&mut forwarded).await.unwrap();
        assert_eq!(forwarded, frame);
        drop(client);
        let _ = relay.await.unwrap();
        assert_eq!(observer.gaps.lock().unwrap().len(), 1);
        assert_eq!(observer.completions.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn unfinished_fragment_then_eof_gaps_and_truncates_passive_source() {
        let observer = Arc::new(TestPassiveMessageObserver::new(true));
        let context = passive_context(observer.clone(), UpgradeMessageObservationView::Source);
        let (mut client, relay_reader) = duplex(1024);
        let (mut upstream, relay_writer) = duplex(1024);
        let fragment = wire_frame(false, false, 0x1, true, b"unfinished");
        let relay = tokio::spawn(relay_passively_observed_direction(
            relay_reader,
            relay_writer,
            RelayBuffer(Zeroizing::new(vec![0; 64])),
            WebSocketDirection::ClientToUpstream,
            Some(WebSocketNegotiation {
                permessage_deflate: false,
                ..WebSocketNegotiation::default()
            }),
            None,
            Some(context),
            None,
        ));
        client.write_all(&fragment).await.unwrap();
        client.flush().await.unwrap();
        let mut forwarded = vec![0; fragment.len()];
        upstream.read_exact(&mut forwarded).await.unwrap();
        drop(client);
        let _ = relay.await.unwrap();
        assert_eq!(observer.gaps.lock().unwrap().len(), 1);
        assert_eq!(
            observer.source_completions.lock().unwrap()[0].outcome(),
            crate::ForwardingSourceOutcome::Truncated
        );
    }

    #[tokio::test]
    async fn invalid_control_inside_fragment_gaps_observation_but_preserves_wire() {
        let observer = Arc::new(TestPassiveMessageObserver::new(true));
        let context = passive_context(observer.clone(), UpgradeMessageObservationView::Source);
        let (mut client, relay_reader) = duplex(1024);
        let (mut upstream, relay_writer) = duplex(1024);
        let first = wire_frame(false, false, 0x1, true, b"fragment");
        let invalid_ping = wire_frame(false, false, 0x9, true, b"ping");
        let mut expected = first.clone();
        expected.extend_from_slice(&invalid_ping);
        let relay = tokio::spawn(relay_passively_observed_direction(
            relay_reader,
            relay_writer,
            RelayBuffer(Zeroizing::new(vec![0; 64])),
            WebSocketDirection::ClientToUpstream,
            Some(WebSocketNegotiation {
                permessage_deflate: false,
                ..WebSocketNegotiation::default()
            }),
            None,
            Some(context),
            None,
        ));
        client.write_all(&expected).await.unwrap();
        client.flush().await.unwrap();
        let mut forwarded = vec![0; expected.len()];
        upstream.read_exact(&mut forwarded).await.unwrap();
        assert_eq!(forwarded, expected);
        drop(client);
        let _ = relay.await.unwrap();
        assert_eq!(observer.gaps.lock().unwrap().len(), 1);
        assert_eq!(
            observer.source_completions.lock().unwrap()[0].outcome(),
            crate::ForwardingSourceOutcome::Truncated
        );
    }

    struct MeteredUpgradeState {
        live_bytes: AtomicUsize,
        message_slots: AtomicUsize,
    }

    #[derive(Clone)]
    struct MeteredUpgradeResources(Arc<MeteredUpgradeState>);

    struct MeteredMessageAccounting(Arc<MeteredUpgradeState>);

    impl UpgradeResourceAdmission for MeteredUpgradeResources {
        fn try_acquire_upgrade(&self) -> Result<Box<dyn Send>, UpgradeAdmissionDenial> {
            Ok(Box::new(()))
        }

        fn try_begin_protected_message(
            &self,
        ) -> Result<Box<dyn UpgradeMessageAccounting>, UpgradeAdmissionDenial> {
            self.0.message_slots.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(MeteredMessageAccounting(Arc::clone(&self.0))))
        }
    }

    impl UpgradeMessageAccounting for MeteredMessageAccounting {
        fn try_charge(&self, bytes: usize) -> Result<(), UpgradeAdmissionDenial> {
            self.0.live_bytes.fetch_add(bytes, Ordering::SeqCst);
            Ok(())
        }

        fn release(&self, bytes: usize) {
            self.0.live_bytes.fetch_sub(bytes, Ordering::SeqCst);
        }
    }

    impl Drop for MeteredMessageAccounting {
        fn drop(&mut self) {
            self.0.message_slots.fetch_sub(1, Ordering::SeqCst);
        }
    }

    struct IgnoreDenials;

    impl UpgradeAdmissionObserver for IgnoreDenials {
        fn admission_denied(&self, _denial: UpgradeAdmissionDenial) {}
    }

    struct DenyProtectedMessages;

    struct NoopMessageAccounting;

    struct DenyMessageByteCharges;

    struct DenyMessageByteAccounting;

    impl UpgradeMessageAccounting for NoopMessageAccounting {
        fn try_charge(&self, _bytes: usize) -> Result<(), UpgradeAdmissionDenial> {
            Ok(())
        }

        fn release(&self, _bytes: usize) {}
    }

    impl UpgradeResourceAdmission for DenyMessageByteCharges {
        fn try_acquire_upgrade(&self) -> Result<Box<dyn Send>, UpgradeAdmissionDenial> {
            Ok(Box::new(()))
        }

        fn try_begin_protected_message(
            &self,
        ) -> Result<Box<dyn UpgradeMessageAccounting>, UpgradeAdmissionDenial> {
            Ok(Box::new(DenyMessageByteAccounting))
        }
    }

    impl UpgradeMessageAccounting for DenyMessageByteAccounting {
        fn try_charge(&self, bytes: usize) -> Result<(), UpgradeAdmissionDenial> {
            Err(UpgradeAdmissionDenial::new(
                crate::UpgradeAdmissionStage::ProtectedWebSocketMessage,
                crate::UpgradeLimitingResource::ProtectedWebSocketMessageBytes,
                crate::UpgradeResourceScope::Global,
                0,
                0,
                bytes,
                crate::UpgradeResourceUnit::Bytes,
            ))
        }

        fn release(&self, _bytes: usize) {}
    }

    struct DenyNthProtectedMessage {
        attempts: AtomicUsize,
        deny_at: usize,
    }

    impl UpgradeResourceAdmission for DenyNthProtectedMessage {
        fn try_acquire_upgrade(&self) -> Result<Box<dyn Send>, UpgradeAdmissionDenial> {
            Ok(Box::new(()))
        }

        fn try_begin_protected_message(
            &self,
        ) -> Result<Box<dyn UpgradeMessageAccounting>, UpgradeAdmissionDenial> {
            let attempt = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
            if attempt == self.deny_at {
                return Err(UpgradeAdmissionDenial::new(
                    crate::UpgradeAdmissionStage::ProtectedWebSocketMessage,
                    crate::UpgradeLimitingResource::ProtectedWebSocketMessages,
                    crate::UpgradeResourceScope::QuotaSubject,
                    1,
                    1,
                    1,
                    crate::UpgradeResourceUnit::Messages,
                ));
            }
            Ok(Box::new(NoopMessageAccounting))
        }
    }

    impl UpgradeResourceAdmission for DenyProtectedMessages {
        fn try_acquire_upgrade(&self) -> Result<Box<dyn Send>, UpgradeAdmissionDenial> {
            Ok(Box::new(()))
        }

        fn try_begin_protected_message(
            &self,
        ) -> Result<Box<dyn UpgradeMessageAccounting>, UpgradeAdmissionDenial> {
            Err(UpgradeAdmissionDenial::new(
                crate::UpgradeAdmissionStage::ProtectedWebSocketMessage,
                crate::UpgradeLimitingResource::ProtectedWebSocketMessages,
                crate::UpgradeResourceScope::QuotaSubject,
                1,
                1,
                1,
                crate::UpgradeResourceUnit::Messages,
            ))
        }
    }

    #[derive(Default)]
    struct RecordingDenials(Mutex<Vec<UpgradeAdmissionDenial>>);

    impl UpgradeAdmissionObserver for RecordingDenials {
        fn admission_denied(&self, denial: UpgradeAdmissionDenial) {
            self.0.lock().unwrap().push(denial);
        }
    }

    fn profile(
        max_frame_bytes: usize,
        max_message_bytes: usize,
        allow_permessage_deflate: bool,
    ) -> RedactionProfile {
        profile_with_literal(
            max_frame_bytes,
            max_message_bytes,
            allow_permessage_deflate,
            b"secret".to_vec(),
        )
    }

    fn profile_with_literal(
        max_frame_bytes: usize,
        max_message_bytes: usize,
        allow_permessage_deflate: bool,
        literal: Vec<u8>,
    ) -> RedactionProfile {
        profile_with_literal_and_extension_policy(
            max_frame_bytes,
            max_message_bytes,
            allow_permessage_deflate,
            UnsupportedWebSocketExtensions::Deny,
            literal,
        )
    }

    fn profile_with_literal_and_extension_policy(
        max_frame_bytes: usize,
        max_message_bytes: usize,
        allow_permessage_deflate: bool,
        unsupported_extensions: UnsupportedWebSocketExtensions,
        literal: Vec<u8>,
    ) -> RedactionProfile {
        profile_with_representation(
            max_frame_bytes,
            max_message_bytes,
            allow_permessage_deflate,
            unsupported_extensions,
            literal,
            ProfileRepresentation::Text,
        )
    }

    fn profile_with_representation(
        max_frame_bytes: usize,
        max_message_bytes: usize,
        allow_permessage_deflate: bool,
        unsupported_extensions: UnsupportedWebSocketExtensions,
        literal: Vec<u8>,
        representation: ProfileRepresentation,
    ) -> RedactionProfile {
        let identity = SnapshotIdentity::new();
        let id = StableId::new("wire").unwrap();
        let reference = RedactionRef::new(identity.clone(), id.clone(), 1).unwrap();
        let prepared = PreparedRedactionSnapshot::prepare(
            RedactionSnapshotSpec::new(vec![RedactionProfileSpec::new(
                id,
                representation,
                b"[MASKED]".to_vec(),
                RedactionLimits::new(
                    max_message_bytes,
                    max_message_bytes,
                    max_frame_bytes,
                    max_message_bytes,
                    allow_permessage_deflate,
                    1,
                    1,
                    1,
                )
                .unwrap()
                .with_unsupported_websocket_extensions(unsupported_extensions),
                vec![RedactionRuleSpec::new(
                    vec![literal],
                    Vec::new(),
                    Vec::new(),
                    RulePayloads::Both,
                )],
            )]),
            || false,
        )
        .unwrap();
        RedactionSnapshot::activate(identity, 1, prepared, Vec::new(), || false)
            .unwrap()
            .profile(&reference)
            .unwrap()
    }

    #[test]
    fn protected_request_extension_policy_is_applied_before_negotiation() {
        let deny = profile(128, 256, true);
        let strip = profile_with_literal_and_extension_policy(
            128,
            256,
            true,
            UnsupportedWebSocketExtensions::Strip,
            b"secret".to_vec(),
        );

        let mut bare = vec![extension_header("permessage-deflate")];
        assert_eq!(
            apply_protected_request_extension_policy(&mut bare, &deny).unwrap_err(),
            UpgradeRelayBuildError::UnsupportedRequestExtension
        );
        assert_eq!(bare.len(), 1);

        for unsupported in [
            "permessage-deflate",
            "x-unknown",
            "x-unknown; note=\"a,b;c\\\"d\"",
            "permessage-deflate; client_max_window_bits=\"15\"",
            "permessage-deflate, permessage-deflate; client_no_context_takeover; server_no_context_takeover",
        ] {
            let mut headers = vec![
                extension_header(unsupported),
                HeaderField::new(
                    HeaderName::new("x-preserved").unwrap(),
                    HeaderValue::new(b"yes".to_vec()).unwrap(),
                ),
            ];
            apply_protected_request_extension_policy(&mut headers, &strip).unwrap();
            assert_eq!(
                headers.len(),
                1,
                "unsupported offer was not stripped: {unsupported}"
            );
            assert_eq!(headers[0].name().as_str(), "x-preserved");
        }

        let safe_value =
            "permessage-deflate; client_no_context_takeover; server_no_context_takeover";
        let mut safe = vec![extension_header(safe_value)];
        apply_protected_request_extension_policy(&mut safe, &strip).unwrap();
        assert_eq!(safe[0].value().as_bytes(), safe_value.as_bytes());

        let disabled_strip = profile_with_literal_and_extension_policy(
            128,
            256,
            false,
            UnsupportedWebSocketExtensions::Strip,
            b"secret".to_vec(),
        );
        apply_protected_request_extension_policy(&mut safe, &disabled_strip).unwrap();
        assert_eq!(safe, [] as [http_access_types::HeaderField; 0]);

        for malformed_value in [
            "permessage-deflate,",
            "permessage-deflate;",
            "x-unknown; \t",
        ] {
            let mut malformed = vec![extension_header(malformed_value)];
            assert_eq!(
                apply_protected_request_extension_policy(&mut malformed, &strip).unwrap_err(),
                UpgradeRelayBuildError::InvalidExtensionHeader,
                "malformed offer must deny: {malformed_value}",
            );
            assert_eq!(malformed.len(), 1);
        }

        let mut mixed_malformed = vec![extension_header("x-unknown,")];
        assert_eq!(
            apply_protected_request_extension_policy(&mut mixed_malformed, &strip).unwrap_err(),
            UpgradeRelayBuildError::InvalidExtensionHeader
        );
        assert_eq!(mixed_malformed.len(), 1);

        let mut malformed_quoted = vec![extension_header("x-unknown; note=\"unterminated")];
        assert_eq!(
            apply_protected_request_extension_policy(&mut malformed_quoted, &strip).unwrap_err(),
            UpgradeRelayBuildError::InvalidExtensionHeader
        );
        assert_eq!(malformed_quoted.len(), 1);
    }

    #[test]
    fn websocket_extension_response_mutations_cannot_hide_negotiation() {
        let actual = vec![extension_header("permessage-deflate")];
        let altered = vec![extension_header(
            "permessage-deflate; client_no_context_takeover; server_no_context_takeover",
        )];
        assert!(!websocket_extension_headers_match(&actual, &[]));
        assert!(websocket_extension_headers_match(&actual, &actual));
        assert!(websocket_extension_headers_unchanged_or_removed(
            &actual, &actual
        ));
        assert!(websocket_extension_headers_unchanged_or_removed(
            &actual,
            &[]
        ));
        assert!(!websocket_extension_headers_unchanged_or_removed(
            &[],
            &actual
        ));
        assert!(!websocket_extension_headers_unchanged_or_removed(
            &actual, &altered
        ));
    }

    #[test]
    fn message_processing_constrains_compression_offer_before_upstream_handshake() {
        let limits =
            |allow| crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, allow).unwrap();
        let mut disallowed = vec![extension_header(
            "permessage-deflate; client_no_context_takeover; server_no_context_takeover",
        )];
        apply_websocket_request_extension_policy(&mut disallowed, None, Some(limits(false)))
            .unwrap();
        assert_eq!(disallowed, [] as [http_access_types::HeaderField; 0]);

        let mut stateful = vec![extension_header("permessage-deflate")];
        apply_websocket_request_extension_policy(&mut stateful, None, Some(limits(true))).unwrap();
        assert_eq!(stateful, [] as [http_access_types::HeaderField; 0]);

        let safe = "permessage-deflate; client_no_context_takeover; server_no_context_takeover";
        let mut retained = vec![extension_header(safe)];
        apply_websocket_request_extension_policy(&mut retained, None, Some(limits(true))).unwrap();
        assert_eq!(retained[0].value().as_bytes(), safe.as_bytes());
    }

    fn extension_header(value: &str) -> HeaderField {
        HeaderField::new(
            HeaderName::new(SEC_WEBSOCKET_EXTENSIONS).unwrap(),
            HeaderValue::new(value.as_bytes().to_vec()).unwrap(),
        )
    }

    fn websocket_kind(profile: &RedactionProfile, compressed: bool) -> EstablishedUpgradeKind {
        let request = compressed
            .then(|| {
                extension_header(
                    "permessage-deflate; client_no_context_takeover; server_no_context_takeover",
                )
            })
            .into_iter()
            .collect::<Vec<_>>();
        let response = compressed
            .then(|| {
                extension_header(
                    "permessage-deflate; client_no_context_takeover; server_no_context_takeover",
                )
            })
            .into_iter()
            .collect::<Vec<_>>();
        EstablishedUpgradeKind::from_handshake(
            &UpgradeProtocol::new("websocket").unwrap(),
            &request,
            &response,
            Some(profile),
            None,
        )
        .unwrap()
    }

    fn observed_websocket_kind(
        request: Option<&str>,
        response: Option<&str>,
    ) -> EstablishedUpgradeKind {
        let request = request
            .map(extension_header)
            .into_iter()
            .collect::<Vec<_>>();
        let response = response
            .map(extension_header)
            .into_iter()
            .collect::<Vec<_>>();
        EstablishedUpgradeKind::from_handshake(
            &UpgradeProtocol::new("websocket").unwrap(),
            &request,
            &response,
            None,
            None,
        )
        .unwrap()
    }

    fn establish_test_streams(
        kind: EstablishedUpgradeKind,
        wire_profile: Option<RedactionProfile>,
        capture: Option<Arc<dyn UpgradeCaptureFactory>>,
    ) -> (DuplexStream, DuplexStream, RelayTasks, Arc<UpgradeActivity>) {
        let prepared = kind.prepare(capture);
        let parts = UpgradedStreamSnapshot::for_test(wire_profile).into_parts();
        let activity = parts.activity.clone();
        let (downstream_peer, downstream_relay) = duplex(16 * 1024);
        let (upstream_peer, upstream_relay) = duplex(16 * 1024);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            None,
            None,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        (downstream_peer, upstream_peer, tasks, activity)
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct RecordedLogicalMessage {
        direction: UpgradeMessageDirection,
        origin: crate::UpgradeMessageOrigin,
        class: PayloadClass,
        compressed: bool,
        sequence: Option<u64>,
        parent_sequence: Option<u64>,
        delivery_order: Option<u64>,
        revision: u64,
        payload: Vec<u8>,
    }

    struct TestMessageProcessor {
        timeouts: AtomicUsize,
        capacity_skips: Mutex<Vec<UpgradeAdmissionDenial>>,
        charged_replacement: Mutex<Option<&'static [u8]>>,
        observations: Mutex<Vec<RecordedLogicalMessage>>,
        effective_observations: Mutex<Vec<RecordedLogicalMessage>>,
        effective_fences: Mutex<VecDeque<Box<dyn crate::PublicationFence>>>,
        deliveries: Mutex<Vec<crate::UpgradeMessageDeliveryCompletion>>,
        source_completions: Mutex<Vec<crate::UpgradeMessageSourceCompletion>>,
        decisions: Mutex<VecDeque<UpgradeMessageDecision>>,
        holds: Mutex<VecDeque<tokio::sync::oneshot::Receiver<()>>>,
        budgets: Mutex<Vec<Duration>>,
        invocations: AtomicUsize,
        cancelled: AtomicUsize,
    }

    struct RecordingPublicationFence(Arc<Mutex<Vec<crate::PublicationFenceOutcome>>>);

    impl crate::PublicationFence for RecordingPublicationFence {
        fn publication_outcome(self: Box<Self>, outcome: crate::PublicationFenceOutcome) {
            self.0.lock().unwrap().push(outcome);
        }
    }

    /// Records, when the hook invocation is dropped, whether the sticky
    /// cancellation was already observable.
    struct CancellationProbe<'a> {
        cancellation: &'a dyn access_async_contracts::AccessCancellation,
        cancelled: &'a AtomicUsize,
    }

    impl Drop for CancellationProbe<'_> {
        fn drop(&mut self) {
            if self.cancellation.is_cancelled() {
                self.cancelled.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    struct FailWritesPendingReads;

    #[derive(Clone, Copy)]
    enum LatePublicationFailure {
        Payload,
        Flush,
    }

    struct FailAfterHeaderBytePendingReads {
        failure: LatePublicationFailure,
        write_calls: usize,
    }

    impl FailAfterHeaderBytePendingReads {
        const fn new(failure: LatePublicationFailure) -> Self {
            Self {
                failure,
                write_calls: 0,
            }
        }
    }

    struct PendingWrites;

    struct WriteOneThenPending {
        wrote: bool,
    }

    impl AsyncWrite for PendingWrites {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            _buffer: &[u8],
        ) -> std::task::Poll<Result<usize, std::io::Error>> {
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Pending
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for WriteOneThenPending {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            _buffer: &[u8],
        ) -> std::task::Poll<Result<usize, std::io::Error>> {
            let this = self.get_mut();
            if this.wrote {
                std::task::Poll::Pending
            } else {
                this.wrote = true;
                std::task::Poll::Ready(Ok(1))
            }
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Pending
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    struct TestIo<Reader, Writer> {
        reader: Reader,
        writer: Writer,
    }

    impl<Reader: AsyncRead + Unpin, Writer: Unpin> AsyncRead for TestIo<Reader, Writer> {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().reader).poll_read(context, buffer)
        }
    }

    impl<Reader: Unpin, Writer: AsyncWrite + Unpin> AsyncWrite for TestIo<Reader, Writer> {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
            buffer: &[u8],
        ) -> std::task::Poll<Result<usize, std::io::Error>> {
            std::pin::Pin::new(&mut self.get_mut().writer).poll_write(context, buffer)
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::pin::Pin::new(&mut self.get_mut().writer).poll_flush(context)
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::pin::Pin::new(&mut self.get_mut().writer).poll_shutdown(context)
        }
    }

    impl AsyncRead for FailWritesPendingReads {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            _buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    impl AsyncWrite for FailWritesPendingReads {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            _buffer: &[u8],
        ) -> std::task::Poll<Result<usize, std::io::Error>> {
            std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "test upstream write failure",
            )))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for FailAfterHeaderBytePendingReads {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            _buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    impl AsyncWrite for FailAfterHeaderBytePendingReads {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
            buffer: &[u8],
        ) -> std::task::Poll<Result<usize, std::io::Error>> {
            let this = self.get_mut();
            let write_call = this.write_calls;
            this.write_calls += 1;
            if write_call == 0 {
                // Cross the publication fence on exactly the first header
                // byte; `write_all` then retries the remaining header byte.
                return std::task::Poll::Ready(Ok(1));
            }
            if matches!(this.failure, LatePublicationFailure::Payload) && write_call >= 2 {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "test upstream payload write failure",
                )));
            }
            std::task::Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            if matches!(self.failure, LatePublicationFailure::Flush) {
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "test upstream flush failure",
                )))
            } else {
                std::task::Poll::Ready(Ok(()))
            }
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl TestMessageProcessor {
        fn new(decisions: Vec<UpgradeMessageDecision>) -> Arc<Self> {
            Arc::new(Self {
                timeouts: AtomicUsize::new(0),
                capacity_skips: Mutex::new(Vec::new()),
                charged_replacement: Mutex::new(None),
                observations: Mutex::new(Vec::new()),
                effective_observations: Mutex::new(Vec::new()),
                effective_fences: Mutex::new(VecDeque::new()),
                deliveries: Mutex::new(Vec::new()),
                source_completions: Mutex::new(Vec::new()),
                decisions: Mutex::new(decisions.into()),
                holds: Mutex::new(VecDeque::new()),
                budgets: Mutex::new(Vec::new()),
                invocations: AtomicUsize::new(0),
                cancelled: AtomicUsize::new(0),
            })
        }

        fn observations(&self) -> Vec<RecordedLogicalMessage> {
            self.observations.lock().unwrap().clone()
        }

        fn effective_observations(&self) -> Vec<RecordedLogicalMessage> {
            self.effective_observations.lock().unwrap().clone()
        }

        fn deliveries(&self) -> Vec<crate::UpgradeMessageDeliveryCompletion> {
            self.deliveries.lock().unwrap().clone()
        }

        fn source_completions(&self) -> Vec<crate::UpgradeMessageSourceCompletion> {
            self.source_completions.lock().unwrap().clone()
        }

        fn fence_next_effective_observation(&self, fence: Box<dyn crate::PublicationFence>) {
            self.effective_fences.lock().unwrap().push_back(fence);
        }

        /// Holds the next invocation until the returned sender fires or the
        /// runtime cancels it.
        fn hold_next(&self) -> tokio::sync::oneshot::Sender<()> {
            let (release, held) = tokio::sync::oneshot::channel();
            self.holds.lock().unwrap().push_back(held);
            release
        }

        fn invocations(&self) -> usize {
            self.invocations.load(Ordering::SeqCst)
        }

        fn cancelled(&self) -> usize {
            self.cancelled.load(Ordering::SeqCst)
        }

        fn budgets(&self) -> Vec<Duration> {
            self.budgets.lock().unwrap().clone()
        }
    }

    impl crate::UpgradeMessageHook for TestMessageProcessor {
        fn decision_timed_out(&self) {
            self.timeouts.fetch_add(1, Ordering::SeqCst);
        }
        fn capacity_skipped(
            &self,
            _direction: UpgradeMessageDirection,
            _sequence: u64,
            _revision: u64,
            denial: UpgradeAdmissionDenial,
        ) {
            self.capacity_skips.lock().unwrap().push(denial);
        }
        fn try_observe(&self, message: crate::UpgradeLogicalMessage<'_>) {
            self.observations
                .lock()
                .unwrap()
                .push(RecordedLogicalMessage {
                    direction: message.direction(),
                    origin: message.origin(),
                    class: message.class(),
                    compressed: message.compressed_on_wire(),
                    sequence: message.sequence(),
                    parent_sequence: message.parent_sequence(),
                    delivery_order: message.delivery_order(),
                    revision: message.revision(),
                    payload: message.payload().to_vec(),
                });
        }

        fn try_observe_effective(
            &self,
            message: crate::UpgradeLogicalMessage<'_>,
        ) -> Option<Box<dyn crate::PublicationFence>> {
            self.effective_observations
                .lock()
                .unwrap()
                .push(RecordedLogicalMessage {
                    direction: message.direction(),
                    origin: message.origin(),
                    class: message.class(),
                    compressed: message.compressed_on_wire(),
                    sequence: message.sequence(),
                    parent_sequence: message.parent_sequence(),
                    delivery_order: message.delivery_order(),
                    revision: message.revision(),
                    payload: message.payload().to_vec(),
                });
            self.effective_fences.lock().unwrap().pop_front()
        }

        fn delivery_complete(&self, completion: crate::UpgradeMessageDeliveryCompletion) {
            self.deliveries.lock().unwrap().push(completion);
        }

        fn source_complete(&self, completion: crate::UpgradeMessageSourceCompletion) {
            self.source_completions.lock().unwrap().push(completion);
        }

        fn process<'a>(
            &'a self,
            control: crate::UpgradeMessageControl<'a>,
            message: crate::UpgradeLogicalMessage<'a>,
        ) -> crate::BoxFuture<'a, UpgradeMessageDecision> {
            self.invocations.fetch_add(1, Ordering::SeqCst);
            self.budgets.lock().unwrap().push(control.budget());
            let decision = self.decisions.lock().unwrap().pop_front().unwrap_or(
                UpgradeMessageDecision::Continue(crate::UpgradeMessageContinuation::new(
                    UpgradeMessageContent::Retain,
                    None,
                )),
            );
            let decision = if let Some(payload) = self.charged_replacement.lock().unwrap().take() {
                match crate::ProcessingPayload::copy_from(payload, control.storage_accounting()) {
                    Ok(payload) => {
                        UpgradeMessageDecision::Continue(crate::UpgradeMessageContinuation::new(
                            UpgradeMessageContent::Replace(UpgradeMessageReplacement::new(
                                message.revision(),
                                payload,
                            )),
                            None,
                        ))
                    }
                    Err(error) => UpgradeMessageDecision::Error(
                        crate::UpgradeMessageHookFailure::ScreeningCapacity(error),
                    ),
                }
            } else {
                decision
            };
            let hold = self.holds.lock().unwrap().pop_front();
            Box::pin(async move {
                let _probe = CancellationProbe {
                    cancellation: control.cancellation(),
                    cancelled: &self.cancelled,
                };
                if let Some(hold) = hold {
                    tokio::select! {
                        biased;
                        () = control.cancellation().cancelled() => {}
                        _ = hold => {}
                    }
                }
                decision
            })
        }
    }

    fn test_binding_input(
        on_failure: UpgradeMessageFailureAction,
    ) -> crate::UpgradeMessageBindingInput {
        crate::UpgradeMessageBindingInput {
            on_capacity: crate::CapacityAction::Error,
            replacement: Some(crate::UpgradeMessageReplacementGrant::new(256).unwrap()),
            on_failure,
            post_publication: crate::UpgradeMessagePostPublication::Close,
            decision_budget: Duration::from_secs(10),
            messages_independently_droppable: false,
            observe_synthetic: false,
        }
    }

    fn test_binding(on_failure: UpgradeMessageFailureAction) -> UpgradeMessageBinding {
        UpgradeMessageBinding::new(test_binding_input(on_failure)).unwrap()
    }

    fn client_message_processing(
        epoch: crate::ReceiverProcessingEpochLease,
        limits: crate::UpgradeMessageLimits,
        binding: UpgradeMessageBinding,
        hook: Arc<dyn crate::UpgradeMessageHook>,
    ) -> Result<UpgradeMessageProcessing, crate::UpgradeMessageBindingError> {
        UpgradeMessageProcessing::new(
            epoch,
            limits,
            crate::UpgradeMessageProcessingInput {
                client: Some(crate::UpgradeMessageDirectionProcessing::new(binding, hook)),
                server: None,
            },
        )
    }

    fn establish_processed_test_streams(
        wire_profile: Option<RedactionProfile>,
        compressed: bool,
        processor: Arc<TestMessageProcessor>,
        on_failure: UpgradeMessageFailureAction,
    ) -> (DuplexStream, DuplexStream, RelayTasks) {
        establish_processed_test_streams_with_binding(
            wire_profile,
            compressed,
            processor,
            test_binding(on_failure),
        )
    }

    fn establish_processed_test_streams_with_binding(
        wire_profile: Option<RedactionProfile>,
        compressed: bool,
        processor: Arc<TestMessageProcessor>,
        binding: UpgradeMessageBinding,
    ) -> (DuplexStream, DuplexStream, RelayTasks) {
        establish_processed_test_streams_with_binding_and_upstream_capacity(
            wire_profile,
            compressed,
            processor,
            binding,
            16 * 1024,
        )
    }

    fn establish_processed_test_streams_with_binding_and_upstream_capacity(
        wire_profile: Option<RedactionProfile>,
        compressed: bool,
        processor: Arc<TestMessageProcessor>,
        binding: UpgradeMessageBinding,
        upstream_capacity: usize,
    ) -> (DuplexStream, DuplexStream, RelayTasks) {
        let safe_extensions =
            "permessage-deflate; client_no_context_takeover; server_no_context_takeover";
        let kind = wire_profile.as_ref().map_or_else(
            || {
                if compressed {
                    observed_websocket_kind(Some(safe_extensions), Some(safe_extensions))
                } else {
                    observed_websocket_kind(None, None)
                }
            },
            |profile| websocket_kind(profile, compressed),
        );
        let prepared = kind.prepare(None);
        let processing = client_message_processing(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, compressed).unwrap(),
            binding,
            processor,
        )
        .unwrap();
        let parts =
            UpgradedStreamSnapshot::for_test_with_processing(wire_profile, processing).into_parts();
        let (downstream_peer, downstream_relay) = duplex(16 * 1024);
        let (upstream_peer, upstream_relay) = duplex(upstream_capacity);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        (downstream_peer, upstream_peer, tasks)
    }

    fn establish_server_processed_test_streams(
        wire_profile: Option<RedactionProfile>,
        compressed: bool,
        processor: Arc<TestMessageProcessor>,
        on_failure: UpgradeMessageFailureAction,
    ) -> (DuplexStream, DuplexStream, RelayTasks) {
        let safe_extensions =
            "permessage-deflate; client_no_context_takeover; server_no_context_takeover";
        let kind = wire_profile.as_ref().map_or_else(
            || {
                if compressed {
                    observed_websocket_kind(Some(safe_extensions), Some(safe_extensions))
                } else {
                    observed_websocket_kind(None, None)
                }
            },
            |profile| websocket_kind(profile, compressed),
        );
        let prepared = kind.prepare(None);
        let processing = server_message_processing(processor, on_failure, compressed);
        let parts =
            UpgradedStreamSnapshot::for_test_with_processing(wire_profile, processing).into_parts();
        let (downstream_peer, downstream_relay) = duplex(16 * 1024);
        let (upstream_peer, upstream_relay) = duplex(16 * 1024);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        (downstream_peer, upstream_peer, tasks)
    }

    fn server_message_processing(
        processor: Arc<TestMessageProcessor>,
        on_failure: UpgradeMessageFailureAction,
        compressed: bool,
    ) -> UpgradeMessageProcessing {
        UpgradeMessageProcessing::new(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, compressed).unwrap(),
            crate::UpgradeMessageProcessingInput {
                client: None,
                server: Some(crate::UpgradeMessageDirectionProcessing::new(
                    test_binding(on_failure),
                    processor,
                )),
            },
        )
        .unwrap()
    }

    fn establish_bidirectional_processed_test_streams(
        client_processor: Arc<TestMessageProcessor>,
        server_processor: Arc<TestMessageProcessor>,
    ) -> (DuplexStream, DuplexStream, RelayTasks) {
        let prepared = observed_websocket_kind(None, None).prepare(None);
        let processing = UpgradeMessageProcessing::new(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
            crate::UpgradeMessageProcessingInput {
                client: Some(crate::UpgradeMessageDirectionProcessing::new(
                    test_binding(UpgradeMessageFailureAction::Deny),
                    client_processor,
                )),
                server: Some(crate::UpgradeMessageDirectionProcessing::new(
                    test_binding(UpgradeMessageFailureAction::Deny),
                    server_processor,
                )),
            },
        )
        .unwrap();
        let parts = UpgradedStreamSnapshot::for_test_with_processing(None, processing).into_parts();
        let (downstream_peer, downstream_relay) = duplex(16 * 1024);
        let (upstream_peer, upstream_relay) = duplex(16 * 1024);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        (downstream_peer, upstream_peer, tasks)
    }

    fn establish_processed_test_streams_with_resources(
        processor: Arc<TestMessageProcessor>,
        on_failure: UpgradeMessageFailureAction,
        resources: Arc<dyn UpgradeResourceAdmission>,
    ) -> (DuplexStream, DuplexStream, RelayTasks) {
        let kind = observed_websocket_kind(None, None);
        let prepared = kind.prepare(None);
        let processing = client_message_processing(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
            test_binding(on_failure),
            processor,
        )
        .unwrap();
        let parts = UpgradedStreamSnapshot::for_test_with_processing_resources(
            None,
            processing,
            resources,
            Arc::new(IgnoreDenials),
        )
        .into_parts();
        let (downstream_peer, downstream_relay) = duplex(16 * 1024);
        let (upstream_peer, upstream_relay) = duplex(16 * 1024);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        (downstream_peer, upstream_peer, tasks)
    }

    fn wire_frame(
        fin: bool,
        compressed: bool,
        opcode: u8,
        masked: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame =
            vec![(if fin { 0x80 } else { 0 }) | (if compressed { 0x40 } else { 0 }) | opcode];
        let mask_bit = if masked { 0x80 } else { 0 };
        if payload.len() < 126 {
            frame.push(
                mask_bit | u8::try_from(payload.len()).expect("short payload length fits u8"),
            );
        } else {
            frame.push(mask_bit | 0x7e);
            frame.extend_from_slice(
                &u16::try_from(payload.len())
                    .expect("test payload length fits u16")
                    .to_be_bytes(),
            );
        }
        if masked {
            let mask = [0x11, 0x22, 0x33, 0x44];
            frame.extend_from_slice(&mask);
            frame.extend(
                payload
                    .iter()
                    .enumerate()
                    .map(|(index, byte)| byte ^ mask[index % mask.len()]),
            );
        } else {
            frame.extend_from_slice(payload);
        }
        frame
    }

    async fn read_wire_frame(stream: &mut DuplexStream) -> (bool, bool, u8, Vec<u8>) {
        let mut header = [0_u8; 2];
        stream.read_exact(&mut header).await.unwrap();
        let mut len = usize::from(header[1] & 0x7f);
        if len == 126 {
            let mut extended = [0_u8; 2];
            stream.read_exact(&mut extended).await.unwrap();
            len = usize::from(u16::from_be_bytes(extended));
        }
        assert_ne!(len, 127);
        let mask = if header[1] & 0x80 != 0 {
            let mut mask = [0_u8; 4];
            stream.read_exact(&mut mask).await.unwrap();
            Some(mask)
        } else {
            None
        };
        let mut payload = vec![0_u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        if let Some(mask) = mask {
            apply_mask(&mut payload, mask);
        }
        (
            header[0] & 0x80 != 0,
            header[0] & 0x40 != 0,
            header[0] & 0x0f,
            payload,
        )
    }

    fn deflate(payload: &[u8]) -> Vec<u8> {
        let mut encoder = Compress::new(Compression::default(), false);
        let mut output = vec![0_u8; payload.len() * 2 + 64];
        encoder
            .compress(payload, &mut output, FlushCompress::Sync)
            .unwrap();
        output.truncate(
            usize::try_from(encoder.total_out()).expect("test output length fits usize")
                - DEFLATE_TAIL.len(),
        );
        output
    }

    fn inflate(payload: &[u8], limit: usize) -> Vec<u8> {
        let mut decoder = Decompress::new(false);
        let mut input = payload.to_vec();
        input.extend_from_slice(&DEFLATE_TAIL);
        let mut output = vec![0_u8; limit];
        decoder
            .decompress(&input, &mut output, FlushDecompress::Sync)
            .unwrap();
        output
            .truncate(usize::try_from(decoder.total_out()).expect("test output length fits usize"));
        output
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    enum CaptureEvent {
        Epoch(usize),
        Begin(UpgradeCaptureMessage),
        Frame(usize),
        Fragment(Vec<u8>),
        BodyOmitted,
        Finish(UpgradeCaptureCompletion),
        Abandon,
    }

    struct TestCaptureFactory {
        events: Arc<Mutex<Vec<CaptureEvent>>>,
        admit: AtomicBool,
        frame_limit: AtomicUsize,
        accept_fragments: AtomicBool,
        epoch: AtomicUsize,
        live: Arc<AtomicUsize>,
        max_live: AtomicUsize,
    }

    impl TestCaptureFactory {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                events: Arc::new(Mutex::new(Vec::new())),
                admit: AtomicBool::new(true),
                frame_limit: AtomicUsize::new(usize::MAX),
                accept_fragments: AtomicBool::new(true),
                epoch: AtomicUsize::new(0),
                live: Arc::new(AtomicUsize::new(0)),
                max_live: AtomicUsize::new(usize::MAX),
            })
        }

        fn events(&self) -> Vec<CaptureEvent> {
            self.events.lock().unwrap().clone()
        }
    }

    impl UpgradeCaptureFactory for TestCaptureFactory {
        fn try_begin(
            &self,
            message: UpgradeCaptureMessage,
        ) -> Option<Box<dyn UpgradeCaptureAttempt>> {
            if !self.admit.load(Ordering::SeqCst) {
                return None;
            }
            let limit = self.max_live.load(Ordering::SeqCst);
            if self
                .live
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |live| {
                    (live < limit).then_some(live + 1)
                })
                .is_err()
            {
                return None;
            }
            let epoch = self.epoch.load(Ordering::SeqCst);
            self.events
                .lock()
                .unwrap()
                .extend([CaptureEvent::Epoch(epoch), CaptureEvent::Begin(message)]);
            Some(Box::new(TestCaptureAttempt {
                events: self.events.clone(),
                frame_limit: self.frame_limit.load(Ordering::SeqCst),
                accept_fragments: self.accept_fragments.load(Ordering::SeqCst),
                finished: false,
                _epoch: epoch,
                live: self.live.clone(),
            }))
        }
    }

    struct TestCaptureAttempt {
        events: Arc<Mutex<Vec<CaptureEvent>>>,
        frame_limit: usize,
        accept_fragments: bool,
        finished: bool,
        _epoch: usize,
        live: Arc<AtomicUsize>,
    }

    impl UpgradeCaptureAttempt for TestCaptureAttempt {
        fn omit_body(&mut self) {
            self.events.lock().unwrap().push(CaptureEvent::BodyOmitted);
        }

        fn try_begin_frame(&mut self, encoded_payload_bytes: usize) -> bool {
            self.events
                .lock()
                .unwrap()
                .push(CaptureEvent::Frame(encoded_payload_bytes));
            encoded_payload_bytes <= self.frame_limit
        }

        fn try_push_fragment(&mut self, fragment: &[u8]) -> bool {
            if !self.accept_fragments {
                return false;
            }
            self.events
                .lock()
                .unwrap()
                .push(CaptureEvent::Fragment(fragment.to_vec()));
            true
        }

        fn finish(mut self: Box<Self>, completion: UpgradeCaptureCompletion) {
            self.events
                .lock()
                .unwrap()
                .push(CaptureEvent::Finish(completion));
            self.finished = true;
        }
    }

    #[test]
    fn capture_body_refusal_omits_once_and_suppresses_later_callbacks() {
        let factory = TestCaptureFactory::new();
        factory.accept_fragments.store(false, Ordering::SeqCst);
        let context = UpgradeCaptureContext::new(factory.clone());
        let mut capture = context
            .begin_message(
                WebSocketDirection::ClientToUpstream,
                false,
                PayloadClass::Text,
                0,
                WebSocketNegotiation::default(),
            )
            .expect("capture admission");

        capture.begin_frame(5);
        capture.push_bytes(b"first");
        capture.begin_frame(6);
        capture.push_bytes(b"second");
        capture.omit_body();
        capture.finish();

        assert_eq!(
            factory.events(),
            [
                CaptureEvent::Epoch(0),
                CaptureEvent::Begin(UpgradeCaptureMessage {
                    direction: UpgradeCaptureDirection::ClientToUpstream,
                    class: PayloadClass::Text,
                    compressed: false,
                    sequence: 0,
                    deflate_context_takeover: false,
                    deflate_window_bits: None,
                }),
                CaptureEvent::Frame(5),
                CaptureEvent::BodyOmitted,
                CaptureEvent::Finish(UpgradeCaptureCompletion::Complete),
            ]
        );
    }

    impl Drop for TestCaptureAttempt {
        fn drop(&mut self) {
            self.live.fetch_sub(1, Ordering::SeqCst);
            if !self.finished {
                self.events.lock().unwrap().push(CaptureEvent::Abandon);
            }
        }
    }

    #[test]
    fn upgrade_scratch_projection_is_independent_of_message_limit() {
        let wire = profile_with_literal(64, 64, false, vec![b'x'; 512]);
        assert!(wire.metrics().matcher_scratch_bytes() > wire.limits().max_message_bytes());
        let parts = UpgradedStreamSnapshot::for_test(Some(wire.clone())).into_parts();
        let (pool, _, _) = WireBufferPool::from_arena(parts.wire);
        let message = pool.begin_message().unwrap();
        let context = UpgradeRedactionContext::for_profile(&wire, pool, message);
        let body = context.body(b"short message").unwrap();
        let output = wire
            .redact_websocket_message(&context, body, PayloadClass::Text)
            .unwrap()
            .into_body()
            .into_wire_bytes();
        assert_eq!(&*output, b"short message");
    }

    #[test]
    fn fixed_upgrade_projection_does_not_reserve_the_semantic_message_limit() {
        let small = profile(64, 64, true);
        let large = profile(64, 1 << 20, true);
        assert_eq!(
            crate::UpgradeFixedBufferProjection::new(4_096, Some(&small), None, None).unwrap(),
            crate::UpgradeFixedBufferProjection::new(4_096, Some(&large), None, None).unwrap()
        );
    }

    #[test]
    fn protected_message_storage_charges_only_live_allocation_capacity() {
        let state = Arc::new(MeteredUpgradeState {
            live_bytes: AtomicUsize::new(0),
            message_slots: AtomicUsize::new(0),
        });
        let resources = Arc::new(MeteredUpgradeResources(Arc::clone(&state)));
        let wire = profile(1 << 20, 1 << 20, false);
        let parts = UpgradedStreamSnapshot::for_test_with_resources(
            Some(wire),
            resources,
            Arc::new(IgnoreDenials),
        )
        .into_parts();
        assert_eq!(state.live_bytes.load(Ordering::SeqCst), 0);
        assert_eq!(state.message_slots.load(Ordering::SeqCst), 0);

        let (pool, _, _) = WireBufferPool::from_arena(parts.wire);
        let message = pool.begin_message().unwrap();
        assert_eq!(state.message_slots.load(Ordering::SeqCst), 1);
        let mut bytes = WireBytes::allocate(17, &message).unwrap();
        assert_eq!(state.live_bytes.load(Ordering::SeqCst), 17);
        bytes.try_extend_from_slice(b"more", 1 << 20).unwrap();
        assert_eq!(state.live_bytes.load(Ordering::SeqCst), 34);
        drop(bytes);
        assert_eq!(state.live_bytes.load(Ordering::SeqCst), 0);
        drop(message);
        assert_eq!(state.message_slots.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn many_fragment_growth_has_logarithmic_reallocation_and_linear_copy_bound() {
        struct GrowthAccounting {
            live: AtomicUsize,
            charges: Mutex<Vec<usize>>,
        }

        impl UpgradeMessageAccounting for GrowthAccounting {
            fn try_charge(&self, bytes: usize) -> Result<(), UpgradeAdmissionDenial> {
                self.charges.lock().unwrap().push(bytes);
                self.live.fetch_add(bytes, Ordering::SeqCst);
                Ok(())
            }

            fn release(&self, bytes: usize) {
                self.live.fetch_sub(bytes, Ordering::SeqCst);
            }
        }

        let accounting = Arc::new(GrowthAccounting {
            live: AtomicUsize::new(0),
            charges: Mutex::new(Vec::new()),
        });
        let message = ProtectedMessageAdmission {
            accounting: accounting.clone(),
            observer: Arc::new(IgnoreDenials),
        };
        let maximum_len = 4_096;
        let mut bytes = WireBytes::allocate(1, &message).unwrap();
        for _ in 1..maximum_len {
            bytes.try_extend_from_slice(b"x", maximum_len).unwrap();
        }

        assert_eq!(bytes.len(), maximum_len);
        assert_eq!(
            bytes
                .bytes
                .as_ref()
                .expect("wire bytes remain owned")
                .capacity(),
            maximum_len
        );
        let charges = accounting.charges.lock().unwrap();
        assert_eq!(charges.len(), 13);
        let allocated_payload_bytes = charges.iter().copied().sum::<usize>();
        // Every successor copies at most its predecessor's charged capacity, so
        // this geometric allocation sum is also an upper bound on copied bytes.
        assert!(allocated_payload_bytes < 2 * maximum_len);
        drop(charges);
        drop(bytes);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn protected_message_capacity_has_no_metadata_headroom_requirement() {
        struct BoundaryAccounting {
            live: AtomicUsize,
            peak: AtomicUsize,
            limit: usize,
        }

        impl UpgradeMessageAccounting for BoundaryAccounting {
            fn try_charge(&self, bytes: usize) -> Result<(), UpgradeAdmissionDenial> {
                self.live
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |live| {
                        live.checked_add(bytes).filter(|next| *next <= self.limit)
                    })
                    .map(|live| {
                        self.peak.fetch_max(live + bytes, Ordering::SeqCst);
                    })
                    .map_err(|live| {
                        UpgradeAdmissionDenial::new(
                            crate::UpgradeAdmissionStage::ProtectedWebSocketMessage,
                            crate::UpgradeLimitingResource::ProtectedWebSocketMessageBytes,
                            crate::UpgradeResourceScope::Global,
                            live,
                            self.limit,
                            bytes,
                            crate::UpgradeResourceUnit::Bytes,
                        )
                    })
            }

            fn release(&self, bytes: usize) {
                self.live.fetch_sub(bytes, Ordering::SeqCst);
            }
        }

        let accounting = Arc::new(BoundaryAccounting {
            live: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            limit: 1024,
        });
        let message = ProtectedMessageAdmission {
            accounting: accounting.clone(),
            observer: Arc::new(IgnoreDenials),
        };
        let bytes = WireBytes::allocate(1024, &message).unwrap();
        assert_eq!(accounting.live.load(Ordering::SeqCst), 1024);
        assert!(WireBytes::allocate(1, &message).is_err());
        assert_eq!(accounting.live.load(Ordering::SeqCst), 1024);
        drop(bytes);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn protected_message_admission_denial_closes_with_1013_and_observes_fact() {
        let profile = profile(1_024, 1_024, false);
        let prepared = websocket_kind(&profile, false).prepare(None);
        let observer = Arc::new(RecordingDenials::default());
        let parts = UpgradedStreamSnapshot::for_test_with_resources(
            Some(profile),
            Arc::new(DenyProtectedMessages),
            observer.clone(),
        )
        .into_parts();
        let (mut downstream, downstream_relay) = duplex(4_096);
        let (mut upstream, upstream_relay) = duplex(4_096);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            None,
            None,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"hello"))
            .await
            .unwrap();
        assert_eq!(
            read_wire_frame(&mut downstream).await,
            (
                true,
                false,
                0x8,
                CLOSE_TRY_AGAIN_LATER.to_be_bytes().to_vec()
            )
        );
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::RelayError);
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::RelayError);
        let mut unexpected_upstream_close = [0_u8; 1];
        assert_eq!(
            upstream.read(&mut unexpected_upstream_close).await.unwrap(),
            0
        );
        let denials = observer.0.lock().unwrap();
        assert_eq!(denials.len(), 1);
        assert_eq!(
            denials[0].resource(),
            crate::UpgradeLimitingResource::ProtectedWebSocketMessages
        );
    }

    #[test]
    fn upgrade_context_accepts_class_specific_scratch_below_profile_maximum() {
        let wire = profile_with_literal(1024, 1024, false, vec![b'x'; 512]);
        let parts = UpgradedStreamSnapshot::for_test(Some(wire.clone())).into_parts();
        let (pool, _, _) = WireBufferPool::from_arena(parts.wire);
        let message = pool.begin_message().unwrap();
        let context = UpgradeRedactionContext::for_profile(&wire, pool, message);
        let charge = context
            .charge_scratch(wire.metrics().matcher_scratch_bytes() / 2)
            .unwrap();
        drop(charge);
        context
            .charge_scratch(wire.metrics().matcher_scratch_bytes())
            .unwrap();
    }

    #[tokio::test]
    async fn opaque_relay_is_bidirectional_and_closes_without_detached_work() {
        let (mut downstream, mut upstream, tasks, _) =
            establish_test_streams(EstablishedUpgradeKind::Opaque, None, None);
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream.write_all(b"client").await.unwrap();
        let mut received = [0_u8; 6];
        upstream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"client");
        upstream.write_all(b"server").await.unwrap();
        downstream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"server");
        downstream.shutdown().await.unwrap();
        upstream.shutdown().await.unwrap();
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
    }

    #[tokio::test]
    async fn opaque_relay_flushes_each_interactive_write() {
        let (mut input, relay_read) = duplex(64);
        let (relay_write, mut output) = duplex(64);
        let relay_write = tokio::io::BufWriter::with_capacity(64, relay_write);
        let relay = tokio::spawn(relay_opaque_direction(
            relay_read,
            relay_write,
            RelayBuffer(Zeroizing::new(vec![0; 64])),
            false,
        ));

        input.write_all(b"complete-frame").await.unwrap();
        let mut received = [0_u8; 14];
        tokio::time::timeout(Duration::from_millis(100), output.read_exact(&mut received))
            .await
            .expect("interactive relay write remained buffered")
            .unwrap();
        assert_eq!(&received, b"complete-frame");

        input.shutdown().await.unwrap();
        assert_eq!(relay.await.unwrap(), UpgradeTerminalCause::PeerClosed);
    }

    #[tokio::test]
    async fn protected_server_control_frames_flush_before_continue_or_return() {
        for (opcode, payload) in [
            (0x9, b"ping".as_slice()),
            (0xa, b"pong".as_slice()),
            (0x8, 1000_u16.to_be_bytes().as_slice()),
        ] {
            let wire = profile(128, 256, false);
            let parts = UpgradedStreamSnapshot::for_test(Some(wire.clone())).into_parts();
            let (_, _, server_control) = WireBufferPool::from_arena(parts.wire);
            let (mut input, relay_read) = duplex(64);
            let (relay_write, mut output) = duplex(64);
            let relay_write = tokio::io::BufWriter::with_capacity(64, relay_write);
            let (resource_close, resource_close_request) = tokio::sync::oneshot::channel();
            let relay = tokio::spawn(relay_protected_server_websocket_direction(
                relay_read,
                relay_write,
                RelayBuffer(parts.upstream_to_client),
                wire,
                WebSocketNegotiation {
                    permessage_deflate: false,
                    ..WebSocketNegotiation::default()
                },
                ProtectedServerRelayResources {
                    capture: None,
                    control: server_control,
                    downstream_resource_close: resource_close_request,
                },
                None,
            ));
            let frame = wire_frame(true, false, opcode, false, payload);

            input.write_all(&frame).await.unwrap();
            let mut received = vec![0_u8; frame.len()];
            tokio::time::timeout(Duration::from_millis(100), output.read_exact(&mut received))
                .await
                .expect("protected server control frame remained buffered")
                .unwrap();
            assert_eq!(received, frame);

            if opcode != 0x8 {
                input.shutdown().await.unwrap();
            }
            assert_eq!(relay.await.unwrap(), UpgradeTerminalCause::PeerClosed);
            drop(resource_close);
        }
    }

    #[tokio::test]
    async fn upgrade_idle_is_shared_across_both_relay_directions() {
        let (mut downstream, mut upstream, tasks, activity) =
            establish_test_streams(EstablishedUpgradeKind::Opaque, None, None);
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream.write_all(b"a").await.unwrap();
        let mut byte = [0_u8; 1];
        upstream.read_exact(&mut byte).await.unwrap();
        let after_client = activity.sequence();
        upstream.write_all(b"b").await.unwrap();
        downstream.read_exact(&mut byte).await.unwrap();
        assert!(activity.sequence() > after_client);
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn upgrade_absolute_deadline_is_not_reset_by_activity() {
        let runtime = UpgradeRuntime::try_new(UpgradeRuntimeLimits::new(
            1,
            8,
            4,
            Duration::from_millis(80),
        ))
        .unwrap();
        let admission = UpgradeAdmissionPlan::from_checked_parts(
            http_access_types::PlanBinding::from_bytes([7; 32]),
            http_access_types::UpgradePolicy::Opaque(UpgradeProtocol::new("raw").unwrap()),
            None,
            Duration::from_secs(1),
        )
        .unwrap();
        let prepared = EstablishedUpgradeKind::Opaque.prepare(None);
        let (mut downstream, downstream_relay) = duplex(1024);
        let (mut upstream, upstream_relay) = duplex(1024);
        let (entry_tx, entry_rx) = tokio::sync::oneshot::channel();
        runtime
            .try_spawn_handshake(
                admission,
                crate::ForwardingCancellation::new(),
                move |handshake| async move {
                    let entry = handshake
                        .commit(UpgradeEntryPlan::new_for_test(
                            UpgradeTerminalControl::new_for_test(|_| async {}, |_| async {}),
                            move |snapshot| async move {
                                prepared
                                    .establish(downstream_relay, upstream_relay, snapshot)
                                    .map_err(|_| UpgradeTerminalCause::RelayError)
                            },
                        ))
                        .unwrap();
                    entry_tx.send(entry).unwrap();
                },
            )
            .unwrap();
        let entry = entry_rx.await.unwrap();
        let traffic = tokio::spawn(async move {
            let mut byte = [0_u8; 1];
            loop {
                if downstream.write_all(b"x").await.is_err()
                    || upstream.read_exact(&mut byte).await.is_err()
                    || upstream.write_all(b"y").await.is_err()
                    || downstream.read_exact(&mut byte).await.is_err()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let started = tokio::time::Instant::now();
        let cause = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Some(cause) = entry.terminal_cause() {
                    break cause;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(cause, UpgradeTerminalCause::LifetimeExpired);
        assert!(started.elapsed() >= Duration::from_millis(70));
        traffic.await.unwrap();
        runtime.shutdown_and_wait(None).await;
    }

    #[tokio::test]
    async fn dropping_unpolled_relay_futures_closes_both_owned_streams() {
        let (mut downstream, mut upstream, tasks, _) =
            establish_test_streams(EstablishedUpgradeKind::Opaque, None, None);
        drop(tasks);
        let mut byte = [0_u8; 1];
        assert_eq!(downstream.read(&mut byte).await.unwrap(), 0);
        assert_eq!(upstream.read(&mut byte).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn opaque_preparation_allocates_two_exact_buffers_and_is_atomic_on_failure() {
        let parts = UpgradedStreamSnapshot::for_test(None).into_parts();
        assert_eq!(parts.client_to_upstream.len(), 4);
        assert_eq!(parts.client_to_upstream.capacity(), 4);
        assert_eq!(parts.upstream_to_client.len(), 4);
        assert_eq!(parts.upstream_to_client.capacity(), 4);
        let wire = parts.wire.into_parts();
        assert_eq!(wire.client_control.capacity(), 0);
        assert_eq!(wire.matcher_scratch.bytes(), 0);
        assert_eq!(wire.codec.bytes(), 0);

        for failed_section in 1..=4 {
            let runtime =
                UpgradeRuntime::try_new(UpgradeRuntimeLimits::new(1, 8, 4, Duration::from_secs(1)))
                    .unwrap();
            let before = runtime.counts();
            let published = Arc::new(AtomicUsize::new(0));
            runtime.fail_allocation_at(Some(failed_section));
            let observed = published.clone();
            let result = runtime.try_spawn_handshake(
                UpgradeAdmissionPlan::from_checked_parts(
                    http_access_types::PlanBinding::from_bytes([3; 32]),
                    http_access_types::UpgradePolicy::Opaque(UpgradeProtocol::new("raw").unwrap()),
                    None,
                    Duration::from_secs(1),
                )
                .unwrap(),
                crate::ForwardingCancellation::new(),
                move |_| async move {
                    observed.fetch_add(1, Ordering::SeqCst);
                },
            );
            assert_eq!(
                result.unwrap_err(),
                crate::upgrade_runtime::UpgradeHandshakeSpawnError::Admission(
                    crate::upgrade_runtime::UpgradeAdmissionError::AllocationFailed,
                )
            );
            assert_eq!(runtime.allocation_section_attempts(), failed_section);
            assert_eq!(runtime.counts(), before);
            assert_eq!(published.load(Ordering::SeqCst), 0);
            runtime.shutdown_and_wait(None).await;
        }
    }

    #[tokio::test]
    async fn protected_websocket_redacts_only_client_to_upstream_messages() {
        let wire = profile(128, 256, true);
        let (mut downstream, mut upstream, tasks, _) =
            establish_test_streams(websocket_kind(&wire, true), Some(wire), None);
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(
                true,
                true,
                0x1,
                true,
                &deflate(b"client secret"),
            ))
            .await
            .unwrap();
        let (_, compressed, opcode, payload) = read_wire_frame(&mut upstream).await;
        assert!(!compressed);
        assert_eq!(opcode, 0x1);
        assert_eq!(payload, b"client [MASKED]");
        upstream
            .write_all(&wire_frame(true, false, 0x1, false, b"server secret"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut downstream).await.3, b"server secret");
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn processed_websocket_client_binding_redacts_and_does_not_observe_server() {
        let wire = profile(128, 256, false);
        let processor = TestMessageProcessor::new(vec![retain()]);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            Some(wire),
            false,
            processor.clone(),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"client secret"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut upstream).await.3, b"client [MASKED]");
        upstream
            .write_all(&wire_frame(false, false, 0x1, false, b"server "))
            .await
            .unwrap();
        upstream
            .write_all(&wire_frame(true, false, 0x0, false, b"secret"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut downstream).await.3, b"server secret");
        assert_eq!(
            processor.observations(),
            vec![RecordedLogicalMessage {
                direction: UpgradeMessageDirection::ClientToUpstream,
                origin: crate::UpgradeMessageOrigin::Peer,
                class: PayloadClass::Text,
                compressed: false,
                sequence: Some(0),
                parent_sequence: None,
                delivery_order: None,
                revision: 1,
                payload: b"client [MASKED]".to_vec(),
            }]
        );
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn processed_compressed_client_without_redaction_forwards_decoded_message() {
        let processor = TestMessageProcessor::new(vec![retain()]);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            true,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(
                true,
                true,
                0x1,
                true,
                &deflate(b"decoded client"),
            ))
            .await
            .unwrap();
        let (_, compressed, opcode, payload) = read_wire_frame(&mut upstream).await;
        assert!(!compressed);
        assert_eq!(opcode, 0x1);
        assert_eq!(payload, b"decoded client");
        assert_eq!(processor.observations()[0].payload, b"decoded client");
        assert!(processor.observations()[0].compressed);
        assert_eq!(
            processor.effective_observations()[0].payload,
            b"decoded client"
        );
        assert!(!processor.effective_observations()[0].compressed);
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn processed_server_disarms_closed_command_channels_and_finishes_peer_half_close() {
        let processor = TestMessageProcessor::new(Vec::new());
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(
                true,
                false,
                0x8,
                true,
                &CLOSE_NORMAL.to_be_bytes(),
            ))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut upstream).await.2, 0x8);
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);

        upstream
            .write_all(&wire_frame(true, false, 0x1, false, b"after half close"))
            .await
            .unwrap();
        assert_eq!(
            read_wire_frame(&mut downstream).await.3,
            b"after half close"
        );
        upstream
            .write_all(&wire_frame(
                true,
                false,
                0x8,
                false,
                &CLOSE_NORMAL.to_be_bytes(),
            ))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut downstream).await.2, 0x8);
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(
            processor.observations(),
            [] as [crate::upgrade_relay::tests::RecordedLogicalMessage; 0]
        );
    }

    #[tokio::test]
    async fn processed_server_header_completion_is_not_cancelled_by_pending_command() {
        let (mut peer, mut reader) = duplex(256);
        let (commands, command_receiver) = tokio::sync::mpsc::channel(1);
        let (_resource_sender, resource_receiver) = tokio::sync::oneshot::channel();
        let mut command_receiver = Some(command_receiver);
        let mut resource_receiver = Some(resource_receiver);
        peer.write_all(&[0x82]).await.unwrap();
        let boundary =
            next_processed_boundary(&mut reader, &mut command_receiver, &mut resource_receiver)
                .await;
        let ProcessedBoundary::HeaderStart(Ok(Some(first))) = boundary else {
            panic!("the first frame byte must establish persistent header ownership");
        };
        let (completion, _completed) = tokio::sync::oneshot::channel();
        commands
            .send(PeerWriterCommand::Close {
                code: CLOSE_POLICY_VIOLATION,
                completion,
            })
            .await
            .unwrap();
        peer.write_all(&[126, 0, 126]).await.unwrap();
        let header = read_frame_header_after_start(&mut reader, first, false, 256)
            .await
            .unwrap();
        assert_eq!(header.opcode, OpCode::Binary);
        assert_eq!(header.payload_len, 126);
        assert!(command_receiver.as_mut().unwrap().try_recv().is_ok());
    }

    #[tokio::test]
    async fn processed_websocket_deny_suppresses_original_and_closes_with_policy_violation() {
        let processor = TestMessageProcessor::new(vec![UpgradeMessageDecision::Deny]);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            processor,
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x2, true, b"blocked"))
            .await
            .unwrap();
        let (_, _, upstream_opcode, upstream_payload) = read_wire_frame(&mut upstream).await;
        let (_, _, downstream_opcode, downstream_payload) = read_wire_frame(&mut downstream).await;
        assert_eq!(upstream_opcode, 0x8);
        assert_eq!(upstream_payload, CLOSE_POLICY_VIOLATION.to_be_bytes());
        assert_eq!(downstream_opcode, 0x8);
        assert_eq!(downstream_payload, CLOSE_POLICY_VIOLATION.to_be_bytes());
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
    }

    #[tokio::test]
    async fn processed_websocket_synthesis_is_ordered_and_keep_open_allows_next_message() {
        let synthetic = crate::UpgradeSyntheticMessages::new(
            vec![
                crate::UpgradeSyntheticMessage::text(b"first".to_vec()).unwrap(),
                crate::UpgradeSyntheticMessage::binary(b"second".to_vec()),
            ],
            UpgradeSyntheticAfter::KeepOpen,
        )
        .unwrap();
        let processor = TestMessageProcessor::new(vec![
            UpgradeMessageDecision::Synthesize(synthetic),
            retain(),
        ]);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            processor,
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"replace"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut downstream).await.2, 0x1);
        assert_eq!(read_wire_frame(&mut downstream).await.3, b"second");
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"next"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut upstream).await.3, b"next");
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn processed_websocket_synthesis_close_writes_messages_before_normal_close() {
        let synthetic = crate::UpgradeSyntheticMessages::new(
            vec![crate::UpgradeSyntheticMessage::text(b"final".to_vec()).unwrap()],
            UpgradeSyntheticAfter::Close,
        )
        .unwrap();
        let processor =
            TestMessageProcessor::new(vec![UpgradeMessageDecision::Synthesize(synthetic)]);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            processor,
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"replace"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut downstream).await.3, b"final");
        let (_, _, downstream_opcode, downstream_payload) = read_wire_frame(&mut downstream).await;
        assert_eq!(downstream_opcode, 0x8);
        assert_eq!(downstream_payload, CLOSE_NORMAL.to_be_bytes());
        let (_, _, upstream_opcode, upstream_payload) = read_wire_frame(&mut upstream).await;
        assert_eq!(upstream_opcode, 0x8);
        assert_eq!(upstream_payload, CLOSE_NORMAL.to_be_bytes());
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
    }

    #[tokio::test]
    async fn processed_websocket_processor_failure_uses_bound_disposition() {
        let allow_processor = TestMessageProcessor::new(vec![UpgradeMessageDecision::Error(
            crate::UpgradeMessageHookFailure::Unavailable,
        )]);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            allow_processor,
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"fail open"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut upstream).await.3, b"fail open");
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();

        let deny_processor = TestMessageProcessor::new(vec![UpgradeMessageDecision::Error(
            crate::UpgradeMessageHookFailure::AtCapacity,
        )]);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            deny_processor,
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"fail closed"))
            .await
            .unwrap();
        assert_eq!(
            read_wire_frame(&mut upstream).await.3,
            CLOSE_POLICY_VIOLATION.to_be_bytes()
        );
        assert_eq!(
            read_wire_frame(&mut downstream).await.3,
            CLOSE_POLICY_VIOLATION.to_be_bytes()
        );
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn processed_websocket_invalid_synthesis_is_atomic_and_honors_failure_disposition() {
        let synthetic = crate::UpgradeSyntheticMessages::new(
            vec![
                crate::UpgradeSyntheticMessage::binary(b"must not publish".to_vec()),
                crate::UpgradeSyntheticMessage::binary(vec![0; 129]),
            ],
            UpgradeSyntheticAfter::KeepOpen,
        )
        .unwrap();
        let processor =
            TestMessageProcessor::new(vec![UpgradeMessageDecision::Synthesize(synthetic)]);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            processor,
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"replace"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut upstream).await.3, b"replace");
        assert!(
            tokio::time::timeout(Duration::from_millis(20), read_wire_frame(&mut downstream))
                .await
                .is_err(),
            "fail-open validation must publish no synthetic prefix"
        );
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();

        let synthetic = crate::UpgradeSyntheticMessages::new(
            vec![
                crate::UpgradeSyntheticMessage::binary(vec![0; 100]),
                crate::UpgradeSyntheticMessage::binary(vec![0; 100]),
                crate::UpgradeSyntheticMessage::binary(vec![0; 100]),
            ],
            UpgradeSyntheticAfter::KeepOpen,
        )
        .unwrap();
        let processor =
            TestMessageProcessor::new(vec![UpgradeMessageDecision::Synthesize(synthetic)]);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            processor,
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"aggregate"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut downstream).await.2, 0x8);
        assert_eq!(
            read_wire_frame(&mut upstream).await.3,
            CLOSE_POLICY_VIOLATION.to_be_bytes()
        );
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn invalid_synthesis_attempts_upstream_1008_while_downstream_close_is_blocked() {
        let synthetic = crate::UpgradeSyntheticMessages::new(
            vec![crate::UpgradeSyntheticMessage::binary(vec![0; 129])],
            UpgradeSyntheticAfter::KeepOpen,
        )
        .unwrap();
        let processor =
            TestMessageProcessor::new(vec![UpgradeMessageDecision::Synthesize(synthetic)]);
        let processing = client_message_processing(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
            test_binding(UpgradeMessageFailureAction::Deny),
            processor,
        )
        .unwrap();
        let parts = UpgradedStreamSnapshot::for_test_with_processing(None, processing).into_parts();
        let prepared = observed_websocket_kind(None, None).prepare(None);
        let (mut downstream_peer, downstream_relay) = duplex(16 * 1024);
        let (downstream_read, _) = tokio::io::split(downstream_relay);
        let downstream_relay = TestIo {
            reader: downstream_read,
            writer: PendingWrites,
        };
        let (mut upstream, upstream_relay) = duplex(16 * 1024);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream_peer
            .write_all(&wire_frame(true, false, 0x1, true, b"invalid synth"))
            .await
            .unwrap();
        let (_, _, opcode, payload) =
            tokio::time::timeout(Duration::from_secs(1), read_wire_frame(&mut upstream))
                .await
                .expect("upstream policy close must not wait for blocked downstream close");
        assert_eq!(opcode, 0x8);
        assert_eq!(payload, CLOSE_POLICY_VIOLATION.to_be_bytes());
        assert!(!client.is_finished());
        assert!(!server.is_finished());
        client.abort();
        server.abort();
        let _ = client.await;
        let _ = server.await;
    }

    #[tokio::test]
    async fn prepublication_failures_preserve_original_and_successor_order() {
        for synthetic_failure in [false, true] {
            let decision = if synthetic_failure {
                UpgradeMessageDecision::Synthesize(
                    crate::UpgradeSyntheticMessages::new(
                        vec![crate::UpgradeSyntheticMessage::binary(
                            b"replacement".to_vec(),
                        )],
                        UpgradeSyntheticAfter::KeepOpen,
                    )
                    .unwrap(),
                )
            } else {
                UpgradeMessageDecision::Error(
                    crate::UpgradeMessageHookFailure::PublicationCapacity(
                        crate::BodyStorageChargeError::GlobalCapacityExceeded,
                    ),
                )
            };
            let processor = TestMessageProcessor::new(vec![decision]);
            let release = (!synthetic_failure).then(|| processor.hold_next());
            let resources = Arc::new(DenyNthProtectedMessage {
                attempts: AtomicUsize::new(0),
                deny_at: if synthetic_failure { 2 } else { usize::MAX },
            });
            let (mut downstream, mut upstream, tasks) =
                establish_processed_test_streams_with_resources(
                    processor,
                    UpgradeMessageFailureAction::Continue,
                    resources,
                );
            let client = tokio::spawn(tasks.client_to_upstream);
            let server = tokio::spawn(tasks.upstream_to_client);
            downstream
                .write_all(&wire_frame(true, false, 1, true, b"original"))
                .await
                .unwrap();
            if let Some(release) = release {
                downstream
                    .write_all(&wire_frame(true, false, 1, true, b"successor"))
                    .await
                    .unwrap();
                downstream
                    .write_all(&wire_frame(true, false, 9, true, b"parked"))
                    .await
                    .unwrap();
                // Reading the ping proves the held loop parked the preceding
                // successor before the hook completed.
                assert_eq!(read_frame_within(&mut upstream, "held ping").await.2, 9);
                release.send(()).unwrap();
            }
            assert_eq!(
                read_frame_within(&mut upstream, "retained original")
                    .await
                    .3,
                b"original"
            );
            if synthetic_failure {
                downstream
                    .write_all(&wire_frame(true, false, 1, true, b"successor"))
                    .await
                    .unwrap();
            }
            assert_eq!(
                read_frame_within(&mut upstream, "ordered successor")
                    .await
                    .3,
                b"successor"
            );
            drop((downstream, upstream));
            client.await.unwrap();
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn synthetic_fail_open_resource_denial_does_not_taint_later_message_error() {
        for action in [
            UpgradeMessageFailureAction::Continue,
            UpgradeMessageFailureAction::Deny,
            UpgradeMessageFailureAction::Error,
        ] {
            let processor = TestMessageProcessor::new(vec![UpgradeMessageDecision::Synthesize(
                crate::UpgradeSyntheticMessages::new(
                    vec![crate::UpgradeSyntheticMessage::binary(
                        b"replacement".to_vec(),
                    )],
                    UpgradeSyntheticAfter::KeepOpen,
                )
                .unwrap(),
            )]);
            let resources = Arc::new(DenyNthProtectedMessage {
                attempts: AtomicUsize::new(0),
                deny_at: 2,
            });
            let (mut downstream, mut upstream, tasks) =
                establish_processed_test_streams_with_resources(
                    processor.clone(),
                    action,
                    resources,
                );
            let client = tokio::spawn(tasks.client_to_upstream);
            let server = tokio::spawn(tasks.upstream_to_client);
            downstream
                .write_all(&wire_frame(true, false, 1, true, b"original"))
                .await
                .unwrap();
            if action == UpgradeMessageFailureAction::Continue {
                assert_eq!(
                    read_frame_within(&mut upstream, "retained original")
                        .await
                        .3,
                    b"original"
                );
            } else {
                let code = if action == UpgradeMessageFailureAction::Deny {
                    CLOSE_POLICY_VIOLATION
                } else {
                    CLOSE_INTERNAL_ERROR
                };
                for peer in [&mut upstream, &mut downstream] {
                    let frame = read_frame_within(peer, "preflight failure close").await;
                    assert_eq!(frame.2, 8);
                    assert_eq!(frame.3, code.to_be_bytes());
                }
            }
            assert_eq!(processor.capacity_skips.lock().unwrap().len(), 1);
            drop((downstream, upstream));
            client.await.unwrap();
            server.await.unwrap();
        }
        assert_synthetic_denial_does_not_taint_native_errors();
    }

    fn assert_synthetic_denial_does_not_taint_native_errors() {
        let limits = crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap();
        let processing = client_message_processing(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            limits,
            test_binding(UpgradeMessageFailureAction::Continue),
            TestMessageProcessor::new(Vec::new()),
        )
        .unwrap();
        let parts = UpgradedStreamSnapshot::for_test_with_processing_resources(
            None,
            processing,
            Arc::new(DenyMessageByteCharges),
            Arc::new(IgnoreDenials),
        )
        .into_parts();
        let (wire, _, _) = WireBufferPool::from_arena(parts.wire);
        let synthetic = Arc::new(
            crate::UpgradeSyntheticMessages::new(
                vec![crate::UpgradeSyntheticMessage::binary(
                    b"replacement".to_vec(),
                )],
                UpgradeSyntheticAfter::KeepOpen,
            )
            .unwrap(),
        );
        assert!(matches!(
            preflight_synthetic_batch(synthetic, limits, &wire),
            Err(RelayProtocolError::ResourceAdmission(_))
        ));

        // A separate native invocation must retain its semantic failure,
        // irrespective of denials from synthetic publication or the peer.
        let native_profile = profile(128, 128, false);
        let admission = wire.begin_message().unwrap();
        assert!(WireBytes::allocate(1, &admission).is_err());
        let context = UpgradeRedactionContext::for_profile(&native_profile, wire, admission);
        assert_eq!(
            close_code(redaction_relay_error(
                &context,
                RedactionError::OutputTooLarge
            )),
            CLOSE_MESSAGE_TOO_BIG
        );
        assert!(matches!(
            redaction_relay_error(&context, RedactionError::ScratchAllocationFailed),
            RelayProtocolError::Allocation
        ));
        assert!(context.acquire(1).is_err());
        assert_eq!(
            close_code(redaction_relay_error(
                &context,
                RedactionError::OutputTooLarge
            )),
            CLOSE_MESSAGE_TOO_BIG
        );
        assert!(matches!(
            redaction_relay_error(
                &context,
                RedactionError::Buffer(BufferFailure::GlobalCapacityExceeded)
            ),
            RelayProtocolError::ResourceAdmission(_)
        ));
    }

    #[tokio::test]
    async fn capacity_control_fallback_reports_count_and_native_buffer_skips() {
        for resources in [
            Arc::new(DenyProtectedMessages) as Arc<dyn UpgradeResourceAdmission>,
            Arc::new(DenyMessageByteCharges) as Arc<dyn UpgradeResourceAdmission>,
        ] {
            let processor = TestMessageProcessor::new(vec![]);
            let (mut downstream, mut upstream, tasks) =
                establish_capacity_test_streams(processor.clone(), false, resources, false);
            let client = tokio::spawn(tasks.client_to_upstream);
            let server = tokio::spawn(tasks.upstream_to_client);
            downstream
                .write_all(&wire_frame(true, false, 9, true, b"ping"))
                .await
                .unwrap();
            assert_eq!(
                read_frame_within(&mut upstream, "capacity ping").await.3,
                b"ping"
            );
            assert_eq!(processor.capacity_skips.lock().unwrap().len(), 1);
            downstream
                .write_all(&wire_frame(
                    true,
                    false,
                    8,
                    true,
                    &CLOSE_NORMAL.to_be_bytes(),
                ))
                .await
                .unwrap();
            assert_eq!(
                read_frame_within(&mut upstream, "capacity close").await.2,
                8
            );
            assert_eq!(processor.capacity_skips.lock().unwrap().len(), 2);
            drop((downstream, upstream));
            client.await.unwrap();
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn server_capacity_errors_write_retry_close_directly() {
        for error in [
            RelayProtocolError::ResourceAdmission(allocation_denial(1)),
            RelayProtocolError::ScreeningCapacity,
        ] {
            let (mut peer, mut writer) = duplex(128);
            close_client_relay_error(
                &mut writer,
                WebSocketDirection::UpstreamToClient,
                error,
                &mut None,
            )
            .await;
            let (_, _, opcode, payload) =
                read_frame_within(&mut peer, "server capacity close").await;
            assert_eq!(opcode, 8);
            assert_eq!(payload, CLOSE_TRY_AGAIN_LATER.to_be_bytes());
        }
    }

    #[tokio::test]
    async fn publication_capacity_respects_closed_failure_action() {
        let processor = TestMessageProcessor::new(vec![UpgradeMessageDecision::Error(
            crate::UpgradeMessageHookFailure::PublicationCapacity(
                crate::BodyStorageChargeError::GlobalCapacityExceeded,
            ),
        )]);
        let resources = Arc::new(MeteredUpgradeResources(Arc::new(MeteredUpgradeState {
            live_bytes: AtomicUsize::new(0),
            message_slots: AtomicUsize::new(0),
        })));
        let (mut downstream, mut upstream, tasks) =
            establish_capacity_test_streams(processor, false, resources, false);
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 1, true, b"suppressed"))
            .await
            .unwrap();
        let (_, _, opcode, payload) =
            read_frame_within(&mut downstream, "publication capacity close").await;
        assert_eq!(opcode, 8);
        assert_eq!(payload, CLOSE_POLICY_VIOLATION.to_be_bytes());
        let (_, _, opcode, payload) =
            read_frame_within(&mut upstream, "upstream policy close").await;
        assert_eq!(opcode, 8);
        assert_eq!(payload, CLOSE_POLICY_VIOLATION.to_be_bytes());
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn processed_websocket_deny_preserves_upstream_1008_when_downstream_close_fails() {
        let processor = TestMessageProcessor::new(vec![UpgradeMessageDecision::Deny]);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            processor,
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"blocked"))
            .await
            .unwrap();
        drop(downstream);
        let (_, _, opcode, payload) = read_wire_frame(&mut upstream).await;
        assert_eq!(opcode, 0x8);
        assert_eq!(payload, CLOSE_POLICY_VIOLATION.to_be_bytes());
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn processed_websocket_deny_completes_downstream_1008_when_upstream_close_fails() {
        let processor = TestMessageProcessor::new(vec![UpgradeMessageDecision::Deny]);
        let processing = client_message_processing(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
            test_binding(UpgradeMessageFailureAction::Continue),
            processor,
        )
        .unwrap();
        let parts = UpgradedStreamSnapshot::for_test_with_processing(None, processing).into_parts();
        let prepared = observed_websocket_kind(None, None).prepare(None);
        let (mut downstream, downstream_relay) = duplex(16 * 1024);
        let tasks = build_relay_tasks(
            downstream_relay,
            FailWritesPendingReads,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"blocked"))
            .await
            .unwrap();
        let (_, _, opcode, payload) = read_wire_frame(&mut downstream).await;
        assert_eq!(opcode, 0x8);
        assert_eq!(payload, CLOSE_POLICY_VIOLATION.to_be_bytes());
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::RelayError);
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
    }

    #[tokio::test]
    async fn protected_websocket_redacts_client_control_frame_application_data() {
        let wire = profile(128, 256, false);
        let (mut downstream, mut upstream, tasks, _) =
            establish_test_streams(websocket_kind(&wire, false), Some(wire), None);
        let client = tokio::spawn(tasks.client_to_upstream);
        downstream
            .write_all(&wire_frame(false, false, 0x1, true, b"client "))
            .await
            .unwrap();
        downstream
            .write_all(&wire_frame(true, false, 0x9, true, b"secret"))
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), read_wire_frame(&mut upstream))
                .await
                .expect("redacted ping did not relay while a fragmented message was pending")
                .3,
            b"[MASKED]"
        );
        downstream
            .write_all(&wire_frame(true, false, 0x0, true, b"secret"))
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), read_wire_frame(&mut upstream))
                .await
                .expect("fragmented message did not complete after the interleaved ping")
                .3,
            b"client [MASKED]"
        );
        let mut close = 1000_u16.to_be_bytes().to_vec();
        close.extend_from_slice(b"secret");
        downstream
            .write_all(&wire_frame(true, false, 0x8, true, &close))
            .await
            .unwrap();
        let (_, _, opcode, payload) =
            tokio::time::timeout(Duration::from_secs(1), read_wire_frame(&mut upstream))
                .await
                .expect("redacted close did not relay");
        assert_eq!(opcode, 0x8);
        assert_eq!(&payload[..2], &1000_u16.to_be_bytes());
        assert_eq!(&payload[2..], b"[MASKED]");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), client)
                .await
                .expect("client relay did not terminate after close")
                .unwrap(),
            UpgradeTerminalCause::PeerClosed
        );
        drop(tasks.upstream_to_client);
    }

    #[tokio::test]
    async fn websocket_frame_and_fragmented_message_limits_fail_closed() {
        let wire = profile(8, 12, false);
        let (mut downstream, mut upstream, tasks, _) =
            establish_test_streams(websocket_kind(&wire, false), Some(wire), None);
        let client = tokio::spawn(tasks.client_to_upstream);
        downstream
            .write_all(&wire_frame(true, false, 0x2, true, b"123456789"))
            .await
            .unwrap();
        let (_, _, opcode, payload) = read_wire_frame(&mut upstream).await;
        assert_eq!(
            (opcode, payload),
            (0x8, CLOSE_MESSAGE_TOO_BIG.to_be_bytes().to_vec())
        );
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::RelayError);
        drop(tasks.upstream_to_client);

        let wire = profile(8, 12, false);
        let (mut downstream, mut upstream, tasks, _) =
            establish_test_streams(websocket_kind(&wire, false), Some(wire), None);
        let client = tokio::spawn(tasks.client_to_upstream);
        downstream
            .write_all(&wire_frame(false, false, 0x1, true, b"1234567"))
            .await
            .unwrap();
        downstream
            .write_all(&wire_frame(true, false, 0x0, true, b"123456"))
            .await
            .unwrap();
        let (_, _, opcode, payload) = read_wire_frame(&mut upstream).await;
        assert_eq!(
            (opcode, payload),
            (0x8, CLOSE_MESSAGE_TOO_BIG.to_be_bytes().to_vec())
        );
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::RelayError);
        drop(tasks.upstream_to_client);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn websocket_handshake_rejects_invalid_extensions_and_disallowed_compression() {
        let enabled = profile(128, 256, true);
        let disabled = profile(128, 256, false);
        let protocol = UpgradeProtocol::new("websocket").unwrap();
        assert_eq!(
            EstablishedUpgradeKind::from_handshake(
                &protocol,
                &[extension_header("x-unknown")],
                &[],
                Some(&enabled),
                None,
            )
            .unwrap_err(),
            UpgradeRelayBuildError::UnsupportedRequestExtension
        );
        assert_eq!(
            EstablishedUpgradeKind::from_handshake(
                &protocol,
                &[extension_header("permessage-deflate")],
                &[extension_header(
                    "permessage-deflate; client_no_context_takeover"
                )],
                Some(&enabled),
                None,
            )
            .unwrap_err(),
            UpgradeRelayBuildError::UnsupportedResponseExtension
        );
        assert_eq!(
            EstablishedUpgradeKind::from_handshake(
                &protocol,
                &[extension_header("permessage-deflate")],
                &[extension_header(
                    "permessage-deflate; client_no_context_takeover; server_no_context_takeover",
                )],
                Some(&disabled),
                None,
            )
            .unwrap_err(),
            UpgradeRelayBuildError::CompressionNotAllowed
        );
        for accepted in [
            "permessage-deflate; client_max_window_bits",
            "permessage-deflate; client_max_window_bits=8; server_max_window_bits=15",
        ] {
            assert!(
                EstablishedUpgradeKind::from_handshake(
                    &protocol,
                    &[extension_header(accepted)],
                    &[],
                    Some(&enabled),
                    None,
                )
                .is_ok()
            );
        }
        for rejected in [
            "permessage-deflate; server_max_window_bits",
            "permessage-deflate; client_max_window_bits=7",
            "permessage-deflate; client_max_window_bits=16",
            "permessage-deflate; server_max_window_bits=bogus",
        ] {
            assert_eq!(
                EstablishedUpgradeKind::from_handshake(
                    &protocol,
                    &[extension_header(rejected)],
                    &[],
                    Some(&enabled),
                    None,
                )
                .unwrap_err(),
                UpgradeRelayBuildError::UnsupportedRequestExtension,
                "unsupported request parameter form must be rejected: {rejected}",
            );
        }
        let takeover = "client_no_context_takeover; server_no_context_takeover";
        for (request, response) in [
            (
                "permessage-deflate; client_max_window_bits=8",
                format!("permessage-deflate; {takeover}"),
            ),
            (
                "permessage-deflate; server_max_window_bits=8",
                format!("permessage-deflate; {takeover}"),
            ),
        ] {
            assert_eq!(
                EstablishedUpgradeKind::from_handshake(
                    &protocol,
                    &[extension_header(request)],
                    &[extension_header(&response)],
                    Some(&enabled),
                    None,
                )
                .unwrap_err(),
                UpgradeRelayBuildError::UnsupportedResponseExtension,
                "a bare response must not widen a constrained offer: {request}",
            );
        }
        assert!(EstablishedUpgradeKind::from_handshake(
            &protocol,
            &[extension_header(
                "permessage-deflate; client_max_window_bits=8; server_max_window_bits=9",
            )],
            &[extension_header(&format!(
                "permessage-deflate; {takeover}; client_max_window_bits=8; server_max_window_bits=9",
            ))],
            Some(&enabled),
            None,
        )
        .is_ok());
    }

    #[test]
    fn processing_rejects_invalid_negotiation_before_relay_preparation() {
        let protocol = UpgradeProtocol::new("websocket").unwrap();
        let limits = crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap();
        assert_eq!(
            EstablishedUpgradeKind::from_handshake(
                &protocol,
                &[extension_header("x-unknown")],
                &[],
                None,
                Some(limits),
            )
            .unwrap_err(),
            UpgradeRelayBuildError::UnsupportedRequestExtension
        );
        assert_eq!(
            EstablishedUpgradeKind::from_handshake(
                &protocol,
                &[extension_header("permessage-deflate")],
                &[extension_header(
                    "permessage-deflate; client_no_context_takeover; server_no_context_takeover",
                )],
                None,
                Some(limits),
            )
            .unwrap_err(),
            UpgradeRelayBuildError::CompressionNotAllowed
        );
    }

    #[tokio::test]
    async fn websocket_close_is_forwarded_and_finishes_the_direction() {
        let wire = profile(128, 256, false);
        let (mut downstream, mut upstream, tasks, _) =
            establish_test_streams(websocket_kind(&wire, false), Some(wire), None);
        let client = tokio::spawn(tasks.client_to_upstream);
        downstream
            .write_all(&wire_frame(true, false, 0x8, true, &4000_u16.to_be_bytes()))
            .await
            .unwrap();
        let (_, _, opcode, payload) = read_wire_frame(&mut upstream).await;
        assert_eq!((opcode, payload), (0x8, 4000_u16.to_be_bytes().to_vec()));
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        drop(tasks.upstream_to_client);

        let mut invalid_utf8 = 1000_u16.to_be_bytes().to_vec();
        invalid_utf8.push(0xff);
        for payload in [
            1005_u16.to_be_bytes().to_vec(),
            2000_u16.to_be_bytes().to_vec(),
            invalid_utf8,
        ] {
            let wire = profile(128, 256, false);
            let (mut downstream, mut upstream, tasks, _) =
                establish_test_streams(websocket_kind(&wire, false), Some(wire), None);
            let client = tokio::spawn(tasks.client_to_upstream);
            downstream
                .write_all(&wire_frame(true, false, 0x8, true, &payload))
                .await
                .unwrap();
            assert_eq!(
                read_wire_frame(&mut upstream).await,
                (
                    true,
                    false,
                    0x8,
                    CLOSE_PROTOCOL_ERROR.to_be_bytes().to_vec()
                )
            );
            assert_eq!(client.await.unwrap(), UpgradeTerminalCause::RelayError);
            drop(tasks.upstream_to_client);
        }

        for code in [1006_u16, 1010, 2999] {
            let wire = profile(128, 256, false);
            let (mut downstream, mut upstream, tasks, _) =
                establish_test_streams(websocket_kind(&wire, false), Some(wire), None);
            let server = tokio::spawn(tasks.upstream_to_client);
            upstream
                .write_all(&wire_frame(true, false, 0x8, false, &code.to_be_bytes()))
                .await
                .unwrap();
            assert_eq!(
                read_wire_frame(&mut downstream).await,
                (
                    true,
                    false,
                    0x8,
                    CLOSE_PROTOCOL_ERROR.to_be_bytes().to_vec()
                )
            );
            assert_eq!(server.await.unwrap(), UpgradeTerminalCause::RelayError);
            drop(tasks.client_to_upstream);
        }
    }

    #[tokio::test]
    async fn processed_server_rejects_client_only_close_code_1010() {
        let processor = TestMessageProcessor::new(Vec::new());
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            processor,
            UpgradeMessageFailureAction::Continue,
        );
        drop(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        upstream
            .write_all(&wire_frame(
                true,
                false,
                0x8,
                false,
                &1010_u16.to_be_bytes(),
            ))
            .await
            .unwrap();
        assert_eq!(
            read_wire_frame(&mut downstream).await,
            (
                true,
                false,
                0x8,
                CLOSE_PROTOCOL_ERROR.to_be_bytes().to_vec()
            )
        );
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::RelayError);
    }

    #[test]
    fn passive_takeover_negotiation_exposes_directional_facts_but_active_rejects_it() {
        let request = [extension_header(
            "permessage-deflate; client_max_window_bits; server_max_window_bits=15",
        )];
        let response = [extension_header(
            "permessage-deflate; client_no_context_takeover; client_max_window_bits=12; server_max_window_bits=13",
        )];
        let negotiation = WebSocketNegotiation::from_passive_headers(&request, &response).unwrap();
        assert!(!negotiation.context_takeover(WebSocketDirection::ClientToUpstream));
        assert!(negotiation.context_takeover(WebSocketDirection::UpstreamToClient));
        assert_eq!(
            negotiation.window_bits(WebSocketDirection::ClientToUpstream),
            Some(12)
        );
        assert_eq!(
            negotiation.window_bits(WebSocketDirection::UpstreamToClient),
            Some(13)
        );
        assert_eq!(
            WebSocketNegotiation::from_headers(&request, &response),
            Err(UpgradeRelayBuildError::UnsupportedResponseExtension)
        );
        let bare = [extension_header("permessage-deflate")];
        let negotiation = WebSocketNegotiation::from_passive_headers(&bare, &bare).unwrap();
        assert!(negotiation.client_context_takeover && negotiation.server_context_takeover);
        assert_eq!(negotiation.client_window_bits, Some(15));
        for response in [
            "permessage-deflate; server_no_context_takeover; server_no_context_takeover",
            "permessage-deflate; client_max_window_bits=16",
            "permessage-deflate; unknown=1",
            "permessage-deflate, permessage-deflate",
        ] {
            assert!(
                WebSocketNegotiation::from_passive_headers(&request, &[extension_header(response)])
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn passive_fragmented_observation_excludes_interleaved_control_payloads() {
        let observer = Arc::new(TestPassiveMessageObserver::new(true));
        let context = passive_context(observer.clone(), UpgradeMessageObservationView::Source);
        let (mut client, relay_reader) = duplex(1024);
        let (mut upstream, relay_writer) = duplex(1024);
        let relay = tokio::spawn(relay_passively_observed_direction(
            relay_reader,
            relay_writer,
            RelayBuffer(Zeroizing::new(vec![0; 4])),
            WebSocketDirection::ClientToUpstream,
            Some(WebSocketNegotiation::default()),
            None,
            Some(context),
            None,
        ));
        for (fin, opcode, payload) in [
            (false, 0x1, b"first".as_slice()),
            (true, 0x9, b"ping".as_slice()),
            (true, 0xa, b"pong".as_slice()),
            (true, 0x0, b"second".as_slice()),
        ] {
            let frame = wire_frame(fin, false, opcode, true, payload);
            client.write_all(&frame).await.unwrap();
            let mut forwarded = vec![0; frame.len()];
            upstream.read_exact(&mut forwarded).await.unwrap();
            assert_eq!(forwarded, frame);
        }
        drop(client);
        assert_eq!(relay.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(*observer.source.lock().unwrap(), [b"firstsecond".to_vec()]);
        assert!(observer.gaps.lock().unwrap().is_empty());
    }

    #[test]
    fn passive_semantic_observation_gaps_takeover_instead_of_using_stateless_decoder() {
        let observer = Arc::new(TestPassiveMessageObserver::new(true));
        let bare = [extension_header("permessage-deflate")];
        let context = PassiveMessageObservationContext::for_test(
            passive_observation_with(
                observer.clone(),
                UpgradeMessageDirection::UpstreamToClient,
                UpgradeMessageObservationView::Source,
                crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, true).unwrap(),
                Arc::new(UnmeteredPassiveObservationAdmission),
            ),
            Some(WebSocketNegotiation::from_passive_headers(&bare, &bare).unwrap()),
            None,
        );
        assert!(
            context
                .begin_message(PayloadClass::Text, true, 0, 5)
                .is_none()
        );
        assert!(
            context
                .begin_message(PayloadClass::Text, true, 1, 5)
                .is_none()
        );
        let gaps = observer.gaps.lock().unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(
            gaps[0].reason(),
            UpgradeMessageObservationGapReason::UnsupportedCoding
        );
        assert!(observer.source.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn takeover_capture_preserves_encoded_fragments_and_reports_lost_message_sequences() {
        let factory = TestCaptureFactory::new();
        let (mut downstream, mut upstream, tasks, _) = establish_test_streams(
            observed_websocket_kind(Some("permessage-deflate"), Some("permessage-deflate")),
            None,
            Some(factory.clone()),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        drop(tasks.upstream_to_client);
        // Runtime owns framing only: the product receives the original deflate
        // representation, including payloads it may subsequently reject.
        for (fin, compressed, opcode, payload) in [
            (false, true, 0x1, b"encoded".as_slice()),
            (true, false, 0x9, b"ping".as_slice()),
            (true, false, 0x0, b"tail".as_slice()),
        ] {
            let frame = wire_frame(fin, compressed, opcode, true, payload);
            downstream.write_all(&frame).await.unwrap();
            let mut forwarded = vec![0; frame.len()];
            upstream.read_exact(&mut forwarded).await.unwrap();
            assert_eq!(forwarded, frame);
        }
        factory.admit.store(false, Ordering::SeqCst);
        downstream
            .write_all(&wire_frame(true, true, 0x1, true, b"omitted"))
            .await
            .unwrap();
        read_wire_frame(&mut upstream).await;
        factory.admit.store(true, Ordering::SeqCst);
        // An orphan continuation is another context discontinuity; it remains
        // byte-exact on the passive wire and cannot masquerade as a new message.
        downstream
            .write_all(&wire_frame(true, false, 0x0, true, b"orphan"))
            .await
            .unwrap();
        read_wire_frame(&mut upstream).await;
        downstream
            .write_all(&wire_frame(true, true, 0x2, true, b"successor"))
            .await
            .unwrap();
        read_wire_frame(&mut upstream).await;
        drop((downstream, upstream));
        client.await.unwrap();
        let events = factory.events();
        let messages = events
            .iter()
            .filter_map(|event| match event {
                CaptureEvent::Begin(message) => Some(*message),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(messages.len(), 2);
        assert_eq!(
            messages
                .iter()
                .map(|message| message.sequence())
                .collect::<Vec<_>>(),
            [0, 3]
        );
        assert!(messages.iter().all(|message| message.compressed()
            && message.deflate_context_takeover()
            && message.deflate_window_bits() == Some(15)));
        let fragments = events
            .iter()
            .filter_map(|event| match event {
                CaptureEvent::Fragment(fragment) => Some(fragment.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect::<Vec<_>>();
        assert_eq!(fragments, b"encodedtailsuccessor");
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(
                    event,
                    CaptureEvent::Finish(UpgradeCaptureCompletion::Complete)
                ))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn websocket_capture_rotates_epochs_only_at_logical_message_boundaries() {
        let factory = TestCaptureFactory::new();
        let (mut downstream, mut upstream, tasks, _) = establish_test_streams(
            observed_websocket_kind(None, None),
            None,
            Some(factory.clone()),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        drop(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(false, false, 0x1, true, b"first"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut upstream).await.3, b"first");
        factory.epoch.store(1, Ordering::SeqCst);
        downstream
            .write_all(&wire_frame(true, false, 0x0, true, b" message"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut upstream).await.3, b" message");
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"second"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut upstream).await.3, b"second");
        drop((downstream, upstream));
        client.await.unwrap();
        let events = factory.events();
        let epochs = events
            .iter()
            .filter_map(|event| match event {
                CaptureEvent::Epoch(epoch) => Some(*epoch),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(epochs, [0, 1]);
        let first_completion = events
            .iter()
            .position(|event| {
                matches!(
                    event,
                    CaptureEvent::Finish(UpgradeCaptureCompletion::Complete)
                )
            })
            .expect("fragmented message completion");
        let successor_epoch = events
            .iter()
            .position(|event| matches!(event, CaptureEvent::Epoch(1)))
            .expect("successor epoch selection");
        assert!(
            first_completion < successor_epoch,
            "the original epoch remains held through final-frame submission"
        );
        let mut fragments = Vec::<Vec<u8>>::new();
        for event in &events {
            match event {
                CaptureEvent::Frame(_) => fragments.push(Vec::new()),
                CaptureEvent::Fragment(fragment) => fragments
                    .last_mut()
                    .expect("capture fragments follow a frame")
                    .extend_from_slice(fragment),
                _ => {}
            }
        }
        assert_eq!(
            fragments,
            [b"first".to_vec(), b" message".to_vec(), b"second".to_vec()]
        );
    }

    #[tokio::test]
    async fn unprotected_websocket_relays_raw_messages_and_captures_both_directions() {
        let factory = TestCaptureFactory::new();
        let (mut downstream, mut upstream, tasks, _) = establish_test_streams(
            observed_websocket_kind(None, None),
            None,
            Some(factory.clone()),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"client secret"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut upstream).await.3, b"client secret");
        upstream
            .write_all(&wire_frame(true, false, 0x2, false, b"server secret"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut downstream).await.3, b"server secret");
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
        let begins = factory
            .events()
            .into_iter()
            .filter_map(|event| match event {
                CaptureEvent::Begin(message) => Some(message.direction()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            begins,
            [
                UpgradeCaptureDirection::ClientToUpstream,
                UpgradeCaptureDirection::UpstreamToClient,
            ]
        );
    }

    #[tokio::test]
    async fn unprotected_websocket_close_finishes_after_forwarding_the_full_frame() {
        let factory = TestCaptureFactory::new();
        let (mut downstream, mut upstream, tasks, _) =
            establish_test_streams(observed_websocket_kind(None, None), None, Some(factory));
        let client = tokio::spawn(tasks.client_to_upstream);
        downstream
            .write_all(&wire_frame(true, false, 0x8, true, &1000_u16.to_be_bytes()))
            .await
            .unwrap();
        let (_, _, opcode, payload) = read_wire_frame(&mut upstream).await;
        assert_eq!((opcode, payload), (0x8, 1000_u16.to_be_bytes().to_vec()));
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        drop(tasks.upstream_to_client);
    }

    #[tokio::test]
    async fn unprotected_websocket_observes_capture_enabled_after_the_upgrade() {
        let factory = TestCaptureFactory::new();
        factory.admit.store(false, Ordering::SeqCst);
        let (mut downstream, mut upstream, tasks, _) = establish_test_streams(
            observed_websocket_kind(None, None),
            None,
            Some(factory.clone()),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        drop(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"before"))
            .await
            .unwrap();
        read_wire_frame(&mut upstream).await;
        factory.admit.store(true, Ordering::SeqCst);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"after"))
            .await
            .unwrap();
        read_wire_frame(&mut upstream).await;
        drop((downstream, upstream));
        client.await.unwrap();
        assert_eq!(
            factory
                .events()
                .into_iter()
                .filter(|event| matches!(event, CaptureEvent::Begin(_)))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn capture_only_scanner_omits_unsupported_malformed_and_oversized_messages() {
        let factory = TestCaptureFactory::new();
        factory.frame_limit.store(4, Ordering::SeqCst);
        let (mut downstream, mut upstream, tasks, _) = establish_test_streams(
            observed_websocket_kind(Some("x-unchecked"), Some("x-unchecked")),
            None,
            Some(factory.clone()),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        drop(tasks.upstream_to_client);
        for raw in [
            wire_frame(true, false, 0x1, true, b"oversized"),
            wire_frame(true, false, 0x1, true, b"good"),
        ] {
            downstream.write_all(&raw).await.unwrap();
            let mut relayed = vec![0; raw.len()];
            upstream.read_exact(&mut relayed).await.unwrap();
            assert_eq!(relayed, raw);
        }
        drop((downstream, upstream));
        client.await.unwrap();

        let (mut downstream, mut upstream, tasks, _) = establish_test_streams(
            observed_websocket_kind(None, None),
            None,
            Some(factory.clone()),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        drop(tasks.upstream_to_client);
        for raw in [
            wire_frame(true, false, 0x1, true, b"oversized"),
            wire_frame(true, false, 0x0, true, b"bad"),
            wire_frame(true, false, 0x1, true, b"good"),
        ] {
            downstream.write_all(&raw).await.unwrap();
            let mut relayed = vec![0; raw.len()];
            upstream.read_exact(&mut relayed).await.unwrap();
            assert_eq!(relayed, raw);
        }
        drop((downstream, upstream));
        client.await.unwrap();
        let events = factory.events();
        assert_eq!(
            events
                .iter()
                .filter(|event| {
                    matches!(
                        event,
                        CaptureEvent::Finish(UpgradeCaptureCompletion::Complete)
                    )
                })
                .count(),
            2,
            "the oversized metadata and valid bounded message are submitted"
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, CaptureEvent::BodyOmitted))
                .count(),
            1,
            "the admitted oversized frame invokes body omission exactly once"
        );
    }

    #[tokio::test]
    async fn capture_saturation_omits_message_without_delaying_websocket_relay() {
        let factory = TestCaptureFactory::new();
        factory.accept_fragments.store(false, Ordering::SeqCst);
        let (mut downstream, mut upstream, tasks, _) = establish_test_streams(
            observed_websocket_kind(None, None),
            None,
            Some(factory.clone()),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        drop(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"fast"))
            .await
            .unwrap();
        let relayed =
            tokio::time::timeout(Duration::from_millis(100), read_wire_frame(&mut upstream))
                .await
                .expect("capture refusal must not delay forwarding");
        assert_eq!(relayed.3, b"fast");
        drop((downstream, upstream));
        client.await.unwrap();
        let events = factory.events();
        assert!(events.contains(&CaptureEvent::BodyOmitted));
        assert!(events.contains(&CaptureEvent::Finish(UpgradeCaptureCompletion::Complete)));
        assert!(!events.contains(&CaptureEvent::Abandon));
    }

    #[tokio::test]
    async fn incomplete_fragmented_capture_submits_metadata_and_releases_budget() {
        let factory = TestCaptureFactory::new();
        factory.max_live.store(1, Ordering::SeqCst);
        let (mut downstream, _upstream, tasks, _) = establish_test_streams(
            observed_websocket_kind(None, None),
            None,
            Some(factory.clone()),
        );
        let mut first = Box::pin(tasks.client_to_upstream);
        drop(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(false, false, 0x1, true, b"partial"))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), first.as_mut())
                .await
                .is_err()
        );
        drop(first);
        assert!(
            factory
                .events()
                .contains(&CaptureEvent::Finish(UpgradeCaptureCompletion::Incomplete))
        );
        assert_eq!(factory.live.load(Ordering::SeqCst), 0);

        let (mut downstream, mut upstream, tasks, _) = establish_test_streams(
            observed_websocket_kind(None, None),
            None,
            Some(factory.clone()),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        drop(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"complete"))
            .await
            .unwrap();
        read_wire_frame(&mut upstream).await;
        drop((downstream, upstream));
        client.await.unwrap();
        assert!(
            factory
                .events()
                .contains(&CaptureEvent::Finish(UpgradeCaptureCompletion::Complete))
        );
        assert_eq!(factory.live.load(Ordering::SeqCst), 0);
        assert_eq!(
            factory
                .events()
                .into_iter()
                .filter(|event| matches!(event, CaptureEvent::Begin(_)))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn protected_protocol_error_submits_incomplete_capture_once() {
        let factory = TestCaptureFactory::new();
        let wire = profile(128, 256, false);
        let (mut downstream, _upstream, tasks, _) = establish_test_streams(
            websocket_kind(&wire, false),
            Some(wire),
            Some(factory.clone()),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        drop(tasks.upstream_to_client);

        downstream
            .write_all(&wire_frame(false, false, 0x1, true, b"partial"))
            .await
            .unwrap();
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"conflict"))
            .await
            .unwrap();

        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::RelayError);
        let completions = factory
            .events()
            .into_iter()
            .filter_map(|event| match event {
                CaptureEvent::Finish(completion) => Some(completion),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(completions, [UpgradeCaptureCompletion::Incomplete]);
        assert_eq!(factory.live.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn protected_server_capture_reports_complete_incomplete_and_omitted_bodies() {
        let factory = TestCaptureFactory::new();
        let wire = profile(128, 256, false);
        let (mut downstream, mut upstream, tasks, _) = establish_test_streams(
            websocket_kind(&wire, false),
            Some(wire),
            Some(factory.clone()),
        );
        drop(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        upstream
            .write_all(&wire_frame(true, false, 0x2, false, b"complete"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut downstream).await.3, b"complete");
        drop((downstream, upstream));
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(
            factory.events(),
            [
                CaptureEvent::Epoch(0),
                CaptureEvent::Begin(UpgradeCaptureMessage {
                    direction: UpgradeCaptureDirection::UpstreamToClient,
                    class: PayloadClass::Binary,
                    compressed: false,
                    sequence: 0,
                    deflate_context_takeover: false,
                    deflate_window_bits: None,
                }),
                CaptureEvent::Frame(8),
                CaptureEvent::Fragment(b"comp".to_vec()),
                CaptureEvent::Fragment(b"lete".to_vec()),
                CaptureEvent::Finish(UpgradeCaptureCompletion::Complete),
            ]
        );

        let factory = TestCaptureFactory::new();
        let wire = profile(128, 256, false);
        let (mut downstream, mut upstream, tasks, _) = establish_test_streams(
            websocket_kind(&wire, false),
            Some(wire),
            Some(factory.clone()),
        );
        drop(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        upstream
            .write_all(&wire_frame(false, false, 0x1, false, b"partial"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut downstream).await.3, b"partial");
        upstream
            .write_all(&wire_frame(true, false, 0x1, false, b"conflict"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut downstream).await.2, 0x8);
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::RelayError);
        assert_eq!(
            factory.events(),
            [
                CaptureEvent::Epoch(0),
                CaptureEvent::Begin(UpgradeCaptureMessage {
                    direction: UpgradeCaptureDirection::UpstreamToClient,
                    class: PayloadClass::Text,
                    compressed: false,
                    sequence: 0,
                    deflate_context_takeover: false,
                    deflate_window_bits: None,
                }),
                CaptureEvent::Frame(7),
                CaptureEvent::Fragment(b"part".to_vec()),
                CaptureEvent::Fragment(b"ial".to_vec()),
                CaptureEvent::Finish(UpgradeCaptureCompletion::Incomplete),
            ]
        );

        let factory = TestCaptureFactory::new();
        factory.frame_limit.store(3, Ordering::SeqCst);
        let wire = profile(128, 256, false);
        let (mut downstream, mut upstream, tasks, _) = establish_test_streams(
            websocket_kind(&wire, false),
            Some(wire),
            Some(factory.clone()),
        );
        drop(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        upstream
            .write_all(&wire_frame(true, false, 0x2, false, b"body"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut downstream).await.3, b"body");
        drop((downstream, upstream));
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(
            factory.events(),
            [
                CaptureEvent::Epoch(0),
                CaptureEvent::Begin(UpgradeCaptureMessage {
                    direction: UpgradeCaptureDirection::UpstreamToClient,
                    class: PayloadClass::Binary,
                    compressed: false,
                    sequence: 0,
                    deflate_context_takeover: false,
                    deflate_window_bits: None,
                }),
                CaptureEvent::Frame(4),
                CaptureEvent::BodyOmitted,
                CaptureEvent::Finish(UpgradeCaptureCompletion::Complete),
            ]
        );
        assert_eq!(factory.live.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn checked_handshake_facts_are_independent_of_observation() {
        let protocol = UpgradeProtocol::new("websocket").unwrap();
        let request = [extension_header("x-unchecked")];
        let response = [extension_header("x-unchecked")];
        assert!(matches!(
            EstablishedUpgradeKind::from_handshake(&protocol, &request, &response, None, None)
                .unwrap(),
            EstablishedUpgradeKind::ObservedWebSocket {
                negotiation: Err(UpgradeRelayBuildError::UnsupportedRequestExtension)
            }
        ));
        let invalid =
            EstablishedUpgradeKind::from_handshake(&protocol, &request, &response, None, None)
                .unwrap()
                .prepare(None);
        let processing = client_message_processing(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
            test_binding(UpgradeMessageFailureAction::Deny),
            TestMessageProcessor::new(Vec::new()),
        )
        .unwrap();
        let parts = UpgradedStreamSnapshot::for_test_with_processing(None, processing).into_parts();
        let (_, downstream_relay) = duplex(256);
        let (_, upstream_relay) = duplex(256);
        let result = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            invalid.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        );
        assert!(matches!(
            result,
            Err(UpgradeRelayBuildError::UnsupportedRequestExtension)
        ));
        let wire = profile(128, 256, false);
        assert_eq!(
            EstablishedUpgradeKind::from_handshake(
                &protocol,
                &request,
                &response,
                Some(&wire),
                None,
            )
            .unwrap_err(),
            UpgradeRelayBuildError::UnsupportedRequestExtension
        );

        let protected = websocket_kind(&wire, false).prepare(None);
        let (_, downstream) = duplex(64);
        let (_, upstream) = duplex(64);
        assert!(matches!(
            protected.establish(downstream, upstream, UpgradedStreamSnapshot::for_test(None),),
            Err(UpgradeRelayBuildError::ReservationMismatch)
        ));
        let protected = websocket_kind(&wire, false).prepare(None);
        let foreign = profile(128, 256, false);
        let (_, downstream) = duplex(64);
        let (_, upstream) = duplex(64);
        assert!(matches!(
            protected.establish(
                downstream,
                upstream,
                UpgradedStreamSnapshot::for_test(Some(foreign)),
            ),
            Err(UpgradeRelayBuildError::ReservationMismatch)
        ));
        let opaque = EstablishedUpgradeKind::Opaque.prepare(None);
        let (_, downstream) = duplex(64);
        let (_, upstream) = duplex(64);
        assert!(matches!(
            opaque.establish(
                downstream,
                upstream,
                UpgradedStreamSnapshot::for_test(Some(wire)),
            ),
            Err(UpgradeRelayBuildError::ReservationMismatch)
        ));
    }

    #[tokio::test]
    async fn capture_attempt_receives_encoded_unmasked_fragments_only_after_admission() {
        let factory = TestCaptureFactory::new();
        let wire = profile(256, 256, true);
        let (mut downstream, mut upstream, tasks, _) = establish_test_streams(
            websocket_kind(&wire, true),
            Some(wire),
            Some(factory.clone()),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        drop(tasks.upstream_to_client);
        let encoded = deflate(b"client secret");
        downstream
            .write_all(&wire_frame(true, true, 0x1, true, &encoded))
            .await
            .unwrap();
        let (_, compressed, _, relayed) = read_wire_frame(&mut upstream).await;
        assert!(!compressed);
        assert_eq!(relayed, b"client [MASKED]");
        drop((downstream, upstream));
        client.await.unwrap();
        let events = factory.events();
        let begin = events
            .iter()
            .position(|event| matches!(event, CaptureEvent::Begin(_)))
            .unwrap();
        let frame = events
            .iter()
            .position(
                |event| matches!(event, CaptureEvent::Frame(bytes) if *bytes == encoded.len()),
            )
            .unwrap();
        let fragment = events
            .iter()
            .position(|event| matches!(event, CaptureEvent::Fragment(bytes) if bytes == &encoded))
            .unwrap();
        assert!(begin < frame && frame < fragment);
        let bytes = events
            .into_iter()
            .filter_map(|event| match event {
                CaptureEvent::Fragment(bytes) => Some(bytes),
                _ => None,
            })
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(bytes, encoded);
        assert_ne!(bytes, b"client secret");
        assert_ne!(bytes, b"client [MASKED]");
        assert_eq!(inflate(&bytes, 256), b"client secret");
        assert!(
            factory
                .events()
                .contains(&CaptureEvent::Finish(UpgradeCaptureCompletion::Complete))
        );
    }

    #[tokio::test]
    async fn capture_refusal_allocates_no_relay_memory_and_never_delays_forwarding() {
        let factory = TestCaptureFactory::new();
        factory.admit.store(false, Ordering::SeqCst);
        let (mut downstream, mut upstream, tasks, _) = establish_test_streams(
            observed_websocket_kind(None, None),
            None,
            Some(factory.clone()),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        drop(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x2, true, b"opaque"))
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_millis(100), read_wire_frame(&mut upstream))
                .await
                .unwrap()
                .3,
            b"opaque"
        );
        assert_eq!(
            factory.events(),
            [] as [crate::upgrade_relay::tests::CaptureEvent; 0]
        );
        drop((downstream, upstream));
        client.await.unwrap();
    }

    #[tokio::test]
    async fn mandatory_relay_allocations_consume_exact_admission_authority() {
        let wire = profile(128, 256, true);
        let scratch = wire.metrics().matcher_scratch_bytes();
        let parts = UpgradedStreamSnapshot::for_test(Some(wire)).into_parts();
        let relay_bytes = parts.client_to_upstream.capacity() + parts.upstream_to_client.capacity();
        let arena = parts.wire.into_parts();
        let control_bytes = arena.client_control.capacity() + arena.server_control.capacity();
        assert_eq!(arena.matcher_scratch.bytes(), scratch);
        assert_eq!(arena.codec.bytes(), WEBSOCKET_INFLATE_STATE_BYTES);
        assert_eq!(relay_bytes, 8);
        assert_eq!(control_bytes, 2 * 125);
        assert_eq!(
            control_bytes + arena.matcher_scratch.bytes() + arena.codec.bytes(),
            2 * 125 + scratch + WEBSOCKET_INFLATE_STATE_BYTES
        );

        let wire = profile(256, 256, false);
        let (mut downstream, mut upstream, tasks, _) =
            establish_test_streams(websocket_kind(&wire, false), Some(wire), None);
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        let server_payload = vec![b's'; 256];
        upstream
            .write_all(&wire_frame(true, false, 0x2, false, &server_payload))
            .await
            .unwrap();
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"client secret"))
            .await
            .unwrap();
        assert_eq!(read_wire_frame(&mut upstream).await.3, b"client [MASKED]");
        assert_eq!(read_wire_frame(&mut downstream).await.3, server_payload);
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    fn retain() -> UpgradeMessageDecision {
        UpgradeMessageDecision::Continue(crate::UpgradeMessageContinuation::new(
            UpgradeMessageContent::Retain,
            None,
        ))
    }

    fn retain_with_fence(
        outcomes: &Arc<Mutex<Vec<crate::PublicationFenceOutcome>>>,
    ) -> UpgradeMessageDecision {
        UpgradeMessageDecision::Continue(crate::UpgradeMessageContinuation::new(
            UpgradeMessageContent::Retain,
            Some(Box::new(RecordingPublicationFence(Arc::clone(outcomes)))),
        ))
    }

    /// A replacement based on revision 0, the canonical message a native pass
    /// left unchanged.
    fn test_processing_payload(payload: &[u8]) -> crate::ProcessingPayload {
        crate::ProcessingPayload::copy_from(
            payload,
            crate::PayloadBudget::new(1024 * 1024).unwrap(),
        )
        .unwrap()
    }

    fn replace_with(payload: &[u8]) -> UpgradeMessageDecision {
        replace_with_basis(0, payload)
    }

    fn replace_with_basis(basis_revision: u64, payload: &[u8]) -> UpgradeMessageDecision {
        UpgradeMessageDecision::Continue(crate::UpgradeMessageContinuation::new(
            UpgradeMessageContent::Replace(UpgradeMessageReplacement::new(
                basis_revision,
                test_processing_payload(payload),
            )),
            None,
        ))
    }

    fn replace_with_fence(
        basis_revision: u64,
        payload: &[u8],
        outcomes: &Arc<Mutex<Vec<crate::PublicationFenceOutcome>>>,
    ) -> UpgradeMessageDecision {
        UpgradeMessageDecision::Continue(crate::UpgradeMessageContinuation::new(
            UpgradeMessageContent::Replace(UpgradeMessageReplacement::new(
                basis_revision,
                test_processing_payload(payload),
            )),
            Some(Box::new(RecordingPublicationFence(Arc::clone(outcomes)))),
        ))
    }

    async fn wait_for_invocation(processor: &TestMessageProcessor, count: usize) {
        for _ in 0..1_000 {
            if processor.invocations() >= count {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("hook invocation {count} did not start");
    }

    async fn read_frame_within(stream: &mut DuplexStream, what: &str) -> (bool, bool, u8, Vec<u8>) {
        tokio::time::timeout(Duration::from_secs(1), read_wire_frame(stream))
            .await
            .unwrap_or_else(|_| panic!("{what} was not relayed"))
    }

    async fn assert_no_frame(stream: &mut DuplexStream, what: &str) {
        let mut first = [0_u8; 1];
        let read = tokio::time::timeout(Duration::from_millis(50), stream.read(&mut first)).await;
        assert!(!matches!(read, Ok(Ok(1))), "{what} must not be published");
    }

    #[tokio::test]
    async fn processed_fragmented_client_message_with_interleaved_ping_reaches_hook_once() {
        let processor = TestMessageProcessor::new(vec![replace_with(b"client [REPLACED]")]);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(false, false, 0x1, true, b"client "))
            .await
            .unwrap();
        downstream
            .write_all(&wire_frame(true, false, 0x9, true, b"alive"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "interleaved ping").await,
            (true, false, 0x9, b"alive".to_vec())
        );
        assert_eq!(processor.invocations(), 0);
        downstream
            .write_all(&wire_frame(false, false, 0x0, true, b"frag"))
            .await
            .unwrap();
        downstream
            .write_all(&wire_frame(true, false, 0x0, true, b"ment"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "reassembled message").await,
            (true, false, 0x1, b"client [REPLACED]".to_vec())
        );
        assert_eq!(processor.invocations(), 1);
        assert_eq!(processor.observations().len(), 1);
        assert_eq!(processor.observations()[0].payload, b"client fragment");
        assert_eq!(processor.observations()[0].sequence, Some(0));
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn processed_fragmented_compressed_server_message_replaces_once_and_keeps_ping_live() {
        let processor = TestMessageProcessor::new(vec![replace_with(b"server [REPLACED]")]);
        let release = processor.hold_next();
        let (mut downstream, mut upstream, tasks) = establish_server_processed_test_streams(
            None,
            true,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        let encoded = deflate(b"server fragmented");
        let split = encoded.len() / 2;
        upstream
            .write_all(&wire_frame(false, true, 0x1, false, &encoded[..split]))
            .await
            .unwrap();
        upstream
            .write_all(&wire_frame(true, false, 0x0, false, &encoded[split..]))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;
        upstream
            .write_all(&wire_frame(true, false, 0x9, false, b"alive"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut downstream, "server ping during hold").await,
            (true, false, 0x9, b"alive".to_vec())
        );
        upstream
            .write_all(&wire_frame(true, false, 0xa, false, b"still alive"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut downstream, "server pong during hold").await,
            (true, false, 0xa, b"still alive".to_vec())
        );
        release.send(()).unwrap();
        assert_eq!(
            read_frame_within(&mut downstream, "replaced server message").await,
            (true, false, 0x1, b"server [REPLACED]".to_vec())
        );
        assert_eq!(processor.invocations(), 1);
        let source = processor.observations();
        assert_eq!(source.len(), 1);
        assert_eq!(
            source[0].direction,
            UpgradeMessageDirection::UpstreamToClient
        );
        assert!(source[0].compressed);
        assert_eq!(source[0].payload, b"server fragmented");
        let effective = processor.effective_observations();
        assert_eq!(effective.len(), 1);
        assert_eq!(
            effective[0].direction,
            UpgradeMessageDirection::UpstreamToClient
        );
        assert!(!effective[0].compressed);
        assert_eq!(effective[0].revision, 1);
        assert_eq!(effective[0].payload, b"server [REPLACED]");
        assert_eq!(
            processor.deliveries(),
            vec![crate::UpgradeMessageDeliveryCompletion::new(
                UpgradeMessageDirection::UpstreamToClient,
                0,
                1,
                crate::UpgradeMessagePublicationState::PublicationStarted,
                crate::UpgradeMessageDeliveryOutcome::Delivered,
            )]
        );
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn server_only_processing_preserves_unbound_client_wire_frames_beyond_active_limits() {
        let processor = TestMessageProcessor::new(Vec::new());
        let (mut downstream, mut upstream, tasks) = establish_server_processed_test_streams(
            None,
            true,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        let first = wire_frame(false, true, 0x2, true, &[0xa5; 200]);
        let second = wire_frame(true, false, 0x0, true, &[0x5a; 200]);
        let mut expected = first.clone();
        expected.extend_from_slice(&second);

        downstream.write_all(&expected).await.unwrap();
        let mut relayed = vec![0_u8; expected.len()];
        tokio::time::timeout(Duration::from_secs(1), upstream.read_exact(&mut relayed))
            .await
            .expect("unbound client frames were not relayed")
            .unwrap();
        assert_eq!(relayed, expected);
        assert_eq!(
            processor.observations(),
            [] as [crate::upgrade_relay::tests::RecordedLogicalMessage; 0]
        );

        downstream.shutdown().await.unwrap();
        upstream.shutdown().await.unwrap();
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(
            processor.source_completions(),
            [crate::UpgradeMessageSourceCompletion::server(
                crate::ForwardingSourceOutcome::Complete,
            )]
        );
    }

    #[tokio::test]
    async fn server_denial_after_client_half_close_still_writes_downstream_1008() {
        let processor = TestMessageProcessor::new(vec![UpgradeMessageDecision::Deny]);
        let release = processor.hold_next();
        let (mut downstream, mut upstream, tasks) = establish_server_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        upstream
            .write_all(&wire_frame(true, false, 0x2, false, b"denied"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;

        downstream.shutdown().await.unwrap();
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        let _ = release.send(());
        let (_, _, opcode, payload) =
            read_frame_within(&mut downstream, "policy close after client half-close").await;
        assert_eq!(
            (opcode, payload),
            (0x8, CLOSE_POLICY_VIOLATION.to_be_bytes().to_vec())
        );
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
    }

    #[tokio::test]
    async fn coordinated_server_denial_writes_direct_when_peer_writer_is_gone() {
        let processor = TestMessageProcessor::new(Vec::new());
        let processing =
            server_message_processing(processor, UpgradeMessageFailureAction::Deny, false);
        let parts = UpgradedStreamSnapshot::for_test_with_processing(None, processing).into_parts();
        let context = UpgradeMessageContext::new(
            parts
                .message_processing
                .expect("test snapshot carries message processing"),
        );
        let (wire, _, _) = WireBufferPool::from_arena(parts.wire);
        let admission = wire.begin_message().unwrap();
        let (peer_writer, peer_commands) = tokio::sync::mpsc::channel(1);
        drop(peer_commands);
        let mut incoming = None;
        let mut delivery_order = 0;
        let mut unit = MessageUnit {
            context: &context,
            peer_writer: &peer_writer,
            incoming: &mut incoming,
            delivery_order: &mut delivery_order,
            opcode: OpCode::Binary,
            class: PayloadClass::Binary,
            compressed: false,
            sequence: 0,
            revision: 0,
            profile: None,
            limits: LogicalMessageLimits {
                frame: 128,
                message: 256,
            },
            direction: WebSocketDirection::UpstreamToClient,
            wire: &wire,
            admission: &admission,
            passive_observation: None,
        };
        let (mut downstream, mut relay_writer) = duplex(64);

        let result = coordinated_close(&mut relay_writer, &mut unit, CLOSE_POLICY_VIOLATION).await;
        assert!(matches!(
            result,
            Err(RelayProtocolError::PolicyDenied(
                UpgradeTerminalCause::PeerClosed
            ))
        ));
        assert_eq!(
            read_frame_within(&mut downstream, "direct policy close").await,
            (
                true,
                false,
                0x8,
                CLOSE_POLICY_VIOLATION.to_be_bytes().to_vec()
            )
        );
    }

    #[tokio::test]
    async fn client_close_cancels_a_held_server_hook() {
        let processor = TestMessageProcessor::new(vec![retain()]);
        let _release = processor.hold_next();
        let (mut downstream, mut upstream, tasks) = establish_server_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        upstream
            .write_all(&wire_frame(true, false, 0x1, false, b"held"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;

        let close = wire_frame(true, false, 0x8, true, &CLOSE_NORMAL.to_be_bytes());
        downstream.write_all(&close).await.unwrap();
        let mut relayed = vec![0_u8; close.len()];
        upstream.read_exact(&mut relayed).await.unwrap();
        assert_eq!(relayed, close);
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_no_frame(&mut downstream, "the held server message").await;
        assert_eq!(processor.cancelled(), 1);
        assert_eq!(
            processor.effective_observations(),
            [] as [crate::upgrade_relay::tests::RecordedLogicalMessage; 0]
        );
        assert_eq!(
            processor.deliveries(),
            [] as [crate::upgrade_message::UpgradeMessageDeliveryCompletion; 0]
        );
    }

    #[tokio::test]
    async fn upstream_close_cancels_held_client_without_applying_deny_failure_action() {
        let processor = TestMessageProcessor::new(vec![retain()]);
        let _release = processor.hold_next();
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"held"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;

        let mut close_payload = CLOSE_NORMAL.to_be_bytes().to_vec();
        close_payload.extend_from_slice(b"finished");
        upstream
            .write_all(&wire_frame(true, false, 0x8, false, &close_payload))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut downstream, "upstream close").await,
            (true, false, 0x8, close_payload)
        );
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_no_frame(&mut upstream, "the held client message or a policy close").await;
        assert_eq!(processor.cancelled(), 1);
        assert_eq!(
            processor.effective_observations(),
            [] as [crate::upgrade_relay::tests::RecordedLogicalMessage; 0]
        );
        assert_eq!(
            processor.deliveries(),
            [] as [crate::upgrade_message::UpgradeMessageDeliveryCompletion; 0]
        );
    }

    #[tokio::test]
    async fn server_synthesize_decision_uses_server_continue_failure_action() {
        let synthetic = crate::UpgradeSyntheticMessages::new(
            vec![crate::UpgradeSyntheticMessage::text(b"not permitted".to_vec()).unwrap()],
            UpgradeSyntheticAfter::KeepOpen,
        )
        .unwrap();
        let processor =
            TestMessageProcessor::new(vec![UpgradeMessageDecision::Synthesize(synthetic)]);
        let (mut downstream, mut upstream, tasks) = establish_server_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        upstream
            .write_all(&wire_frame(true, false, 0x1, false, b"original"))
            .await
            .unwrap();

        assert_eq!(
            read_frame_within(&mut downstream, "server failure-action continuation").await,
            (true, false, 0x1, b"original".to_vec())
        );
        assert_eq!(processor.invocations(), 1);
        assert_eq!(processor.effective_observations()[0].payload, b"original");
        assert_eq!(processor.deliveries().len(), 1);
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn server_decision_budget_expiry_uses_server_deny_failure_action() {
        let processor = TestMessageProcessor::new(vec![retain()]);
        let _release = processor.hold_next();
        let (mut downstream, mut upstream, tasks) = establish_server_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        upstream
            .write_all(&wire_frame(true, false, 0x1, false, b"expired"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;

        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(
            read_frame_within(&mut downstream, "downstream policy close").await,
            (
                true,
                false,
                0x8,
                CLOSE_POLICY_VIOLATION.to_be_bytes().to_vec()
            )
        );
        assert_eq!(
            read_frame_within(&mut upstream, "upstream policy close")
                .await
                .3,
            CLOSE_POLICY_VIOLATION.to_be_bytes()
        );
        assert_eq!(processor.cancelled(), 1);
        assert_eq!(
            processor.effective_observations(),
            [] as [crate::upgrade_relay::tests::RecordedLogicalMessage; 0]
        );
        assert_eq!(
            processor.deliveries(),
            [] as [crate::upgrade_message::UpgradeMessageDeliveryCompletion; 0]
        );
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
    }

    #[tokio::test]
    async fn dropping_server_relay_mid_publication_reports_one_failed_delivery() {
        let active_outcomes = Arc::new(Mutex::new(Vec::new()));
        let observation_outcomes = Arc::new(Mutex::new(Vec::new()));
        let processor = TestMessageProcessor::new(vec![retain_with_fence(&active_outcomes)]);
        processor.fence_next_effective_observation(Box::new(RecordingPublicationFence(
            Arc::clone(&observation_outcomes),
        )));
        let processing = server_message_processing(
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
            false,
        );
        let parts = UpgradedStreamSnapshot::for_test_with_processing(None, processing).into_parts();
        let prepared = observed_websocket_kind(None, None).prepare(None);
        let (_client_peer, client_reader) = duplex(256);
        let downstream_relay = TestIo {
            reader: client_reader,
            writer: WriteOneThenPending { wrote: false },
        };
        let (mut upstream, upstream_relay) = duplex(256);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        // Keep the opposite direction and its command receiver alive while the
        // server writer is deliberately dropped in the middle of a frame.
        let _client_direction = tasks.client_to_upstream;
        let server = tokio::spawn(tasks.upstream_to_client);
        upstream
            .write_all(&wire_frame(true, false, 0x1, false, b"partially published"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            processor.deliveries(),
            [] as [crate::upgrade_message::UpgradeMessageDeliveryCompletion; 0]
        );

        server.abort();
        let _ = server.await;
        assert_eq!(
            *active_outcomes.lock().unwrap(),
            [crate::PublicationFenceOutcome::PublicationStarted]
        );
        assert_eq!(
            *observation_outcomes.lock().unwrap(),
            [crate::PublicationFenceOutcome::PublicationStarted]
        );
        assert_eq!(
            processor.deliveries(),
            vec![crate::UpgradeMessageDeliveryCompletion::new(
                UpgradeMessageDirection::UpstreamToClient,
                0,
                0,
                crate::UpgradeMessagePublicationState::PublicationStarted,
                crate::UpgradeMessageDeliveryOutcome::Failed,
            )]
        );
        assert_eq!(
            processor.source_completions(),
            [crate::UpgradeMessageSourceCompletion::server(
                crate::ForwardingSourceOutcome::PolicyCancelled,
            )]
        );
    }

    #[tokio::test]
    async fn server_publication_failure_policy_cancels_the_source() {
        let processor = TestMessageProcessor::new(vec![retain()]);
        let processing = server_message_processing(
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
            false,
        );
        let parts = UpgradedStreamSnapshot::for_test_with_processing(None, processing).into_parts();
        let prepared = observed_websocket_kind(None, None).prepare(None);
        let (mut upstream, upstream_relay) = duplex(256);
        let tasks = build_relay_tasks(
            FailWritesPendingReads,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);

        upstream
            .write_all(&wire_frame(true, false, 0x1, false, b"publish"))
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), server)
                .await
                .expect("downstream publication failure must end the server relay")
                .unwrap(),
            UpgradeTerminalCause::DownstreamWriteFailed
        );
        assert_eq!(
            processor.source_completions(),
            [crate::UpgradeMessageSourceCompletion::server(
                crate::ForwardingSourceOutcome::PolicyCancelled,
            )]
        );

        client.abort();
        let _ = client.await;
    }

    #[tokio::test]
    async fn server_denial_after_upgrade_coordinates_policy_close_without_http_synthesis() {
        let processor = TestMessageProcessor::new(vec![UpgradeMessageDecision::Deny]);
        let (mut downstream, mut upstream, tasks) = establish_server_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        upstream
            .write_all(&wire_frame(true, false, 0x2, false, b"denied"))
            .await
            .unwrap();
        let (_, _, downstream_opcode, downstream_payload) =
            read_frame_within(&mut downstream, "downstream policy close").await;
        assert_eq!(downstream_opcode, 0x8);
        assert_eq!(downstream_payload, CLOSE_POLICY_VIOLATION.to_be_bytes());
        let (_, _, upstream_opcode, upstream_payload) =
            read_frame_within(&mut upstream, "upstream policy close").await;
        assert_eq!(upstream_opcode, 0x8);
        assert_eq!(upstream_payload, CLOSE_POLICY_VIOLATION.to_be_bytes());
        assert_eq!(processor.effective_observations().len(), 0);
        assert_eq!(
            processor.deliveries(),
            [] as [crate::upgrade_message::UpgradeMessageDeliveryCompletion; 0]
        );
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(
            processor.source_completions(),
            [crate::UpgradeMessageSourceCompletion::server(
                crate::ForwardingSourceOutcome::PolicyCancelled,
            )]
        );
    }

    #[tokio::test]
    async fn malformed_server_frame_completes_source_once_as_transport_failure() {
        let processor = TestMessageProcessor::new(Vec::new());
        let (downstream, mut upstream, tasks) = establish_server_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);

        // A server frame must be unmasked. This complete malformed frame is a
        // framing/source failure, not a policy cancellation or delivery fact.
        upstream
            .write_all(&wire_frame(true, false, 0x2, true, b"invalid"))
            .await
            .unwrap();
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::RelayError);
        assert_eq!(
            processor.source_completions(),
            [crate::UpgradeMessageSourceCompletion::server(
                crate::ForwardingSourceOutcome::TransportFailure,
            )]
        );
        assert_eq!(
            processor.deliveries(),
            [] as [crate::upgrade_message::UpgradeMessageDeliveryCompletion; 0]
        );

        drop((downstream, upstream));
        client.await.unwrap();
    }

    #[tokio::test]
    async fn partial_server_message_eof_is_a_transport_failure() {
        let processor = TestMessageProcessor::new(Vec::new());
        let (downstream, mut upstream, tasks) = establish_server_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);

        upstream
            .write_all(&wire_frame(false, false, 0x2, false, b"partial"))
            .await
            .unwrap();
        upstream.shutdown().await.unwrap();
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::RelayError);
        assert_eq!(
            processor.source_completions(),
            [crate::UpgradeMessageSourceCompletion::server(
                crate::ForwardingSourceOutcome::TransportFailure,
            )]
        );

        drop((downstream, upstream));
        client.await.unwrap();
    }

    #[tokio::test]
    async fn oversized_server_message_completes_source_as_truncated() {
        let processor = TestMessageProcessor::new(Vec::new());
        let (downstream, mut upstream, tasks) = establish_server_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);

        upstream
            .write_all(&wire_frame(true, false, 0x2, false, &[b'x'; 300]))
            .await
            .unwrap();
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::RelayError);
        assert_eq!(
            processor.source_completions(),
            [crate::UpgradeMessageSourceCompletion::server(
                crate::ForwardingSourceOutcome::Truncated,
            )]
        );

        drop((downstream, upstream));
        client.await.unwrap();
    }

    #[tokio::test]
    async fn simultaneous_direction_denials_coordinate_without_writer_deadlock() {
        let client_processor = TestMessageProcessor::new(vec![UpgradeMessageDecision::Deny]);
        let server_processor = TestMessageProcessor::new(vec![UpgradeMessageDecision::Deny]);
        let release_client = client_processor.hold_next();
        let release_server = server_processor.hold_next();
        let (mut downstream, mut upstream, tasks) = establish_bidirectional_processed_test_streams(
            Arc::clone(&client_processor),
            Arc::clone(&server_processor),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x2, true, b"client denied"))
            .await
            .unwrap();
        upstream
            .write_all(&wire_frame(true, false, 0x2, false, b"server denied"))
            .await
            .unwrap();
        wait_for_invocation(&client_processor, 1).await;
        wait_for_invocation(&server_processor, 1).await;
        release_client.send(()).unwrap();
        release_server.send(()).unwrap();
        assert_eq!(read_wire_frame(&mut downstream).await.2, 0x8);
        assert_eq!(read_wire_frame(&mut upstream).await.2, 0x8);
        let (client_cause, server_cause) = tokio::time::timeout(Duration::from_secs(1), async {
            (client.await.unwrap(), server.await.unwrap())
        })
        .await
        .expect("simultaneous coordinated closes must not deadlock");
        assert!(matches!(
            client_cause,
            UpgradeTerminalCause::PeerClosed | UpgradeTerminalCause::RelayError
        ));
        assert!(matches!(
            server_cause,
            UpgradeTerminalCause::PeerClosed | UpgradeTerminalCause::RelayError
        ));
    }

    #[tokio::test]
    async fn invalid_server_text_replacement_fails_open_before_message_publication() {
        let processor = TestMessageProcessor::new(vec![replace_with(&[b'x', 0xff])]);
        let (mut downstream, mut upstream, tasks) = establish_server_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        upstream
            .write_all(&wire_frame(true, false, 0x1, false, b"original"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut downstream, "fail-open server message").await,
            (true, false, 0x1, b"original".to_vec())
        );
        assert_eq!(processor.effective_observations()[0].revision, 0);
        assert_eq!(
            processor.deliveries(),
            vec![crate::UpgradeMessageDeliveryCompletion::new(
                UpgradeMessageDirection::UpstreamToClient,
                0,
                0,
                crate::UpgradeMessagePublicationState::PublicationStarted,
                crate::UpgradeMessageDeliveryOutcome::Delivered,
            )]
        );
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn server_only_processing_keeps_client_native_redaction() {
        let processor = TestMessageProcessor::new(Vec::new());
        let wire = profile(128, 256, false);
        let (mut downstream, mut upstream, tasks) = establish_server_processed_test_streams(
            Some(wire),
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"client secret"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "native-redacted client message").await,
            (true, false, 0x1, b"client [MASKED]".to_vec())
        );
        assert_eq!(
            processor.observations(),
            [] as [crate::upgrade_relay::tests::RecordedLogicalMessage; 0]
        );
        assert_eq!(processor.invocations(), 0);
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn processed_client_replacement_is_emitted_as_one_uncompressed_fin_frame() {
        let processor = TestMessageProcessor::new(vec![replace_with(b"replaced text"), retain()]);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            true,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(
                true,
                true,
                0x1,
                true,
                &deflate(b"compressed original"),
            ))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "replacement").await,
            (true, false, 0x1, b"replaced text".to_vec())
        );
        let observed = processor.observations();
        assert_eq!(observed[0].payload, b"compressed original");
        assert!(observed[0].compressed);
        // A retained compressed message is also republished uncompressed.
        downstream
            .write_all(&wire_frame(true, true, 0x1, true, &deflate(b"retained")))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "retained message").await,
            (true, false, 0x1, b"retained".to_vec())
        );
        // Server messages stay verbatim, compression flag included.
        upstream
            .write_all(&wire_frame(true, true, 0x1, false, &deflate(b"server")))
            .await
            .unwrap();
        let (fin, compressed, opcode, payload) =
            read_frame_within(&mut downstream, "server message").await;
        assert!(fin && compressed);
        assert_eq!(opcode, 0x1);
        assert_eq!(inflate(&payload, 64), b"server");
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn effective_replacement_observation_precedes_first_byte_publication() {
        let active_outcomes = Arc::new(Mutex::new(Vec::new()));
        let observation_outcomes = Arc::new(Mutex::new(Vec::new()));
        let processor = TestMessageProcessor::new(vec![replace_with_fence(
            0,
            b"effective secret [MASKED]",
            &active_outcomes,
        )]);
        processor.fence_next_effective_observation(Box::new(RecordingPublicationFence(
            Arc::clone(&observation_outcomes),
        )));
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            Some(profile(128, 256, false)),
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"original"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "effective replacement").await,
            (true, false, 0x1, b"effective secret [MASKED]".to_vec())
        );
        assert_eq!(
            processor.effective_observations(),
            vec![RecordedLogicalMessage {
                direction: UpgradeMessageDirection::ClientToUpstream,
                origin: crate::UpgradeMessageOrigin::Peer,
                class: PayloadClass::Text,
                compressed: false,
                sequence: Some(0),
                parent_sequence: None,
                delivery_order: None,
                revision: 1,
                payload: b"effective secret [MASKED]".to_vec(),
            }]
        );
        assert_eq!(
            *active_outcomes.lock().unwrap(),
            [crate::PublicationFenceOutcome::PublicationStarted]
        );
        assert_eq!(
            *observation_outcomes.lock().unwrap(),
            [crate::PublicationFenceOutcome::PublicationStarted]
        );
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn retained_message_active_fence_reports_publication_started() {
        let active_outcomes = Arc::new(Mutex::new(Vec::new()));
        let processor = TestMessageProcessor::new(vec![retain_with_fence(&active_outcomes)]);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            processor,
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"retained"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "retained fenced message").await,
            (true, false, 0x1, b"retained".to_vec())
        );
        assert_eq!(
            *active_outcomes.lock().unwrap(),
            [crate::PublicationFenceOutcome::PublicationStarted]
        );
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn effective_message_fence_reports_not_published_on_first_write_failure() {
        let active_outcomes = Arc::new(Mutex::new(Vec::new()));
        let observation_outcomes = Arc::new(Mutex::new(Vec::new()));
        let processor = TestMessageProcessor::new(vec![replace_with_fence(
            0,
            b"never published",
            &active_outcomes,
        )]);
        processor.fence_next_effective_observation(Box::new(RecordingPublicationFence(
            Arc::clone(&observation_outcomes),
        )));
        let processing = client_message_processing(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
            test_binding(UpgradeMessageFailureAction::Deny),
            processor.clone(),
        )
        .unwrap();
        let passive = Arc::new(TestPassiveMessageObserver::new(true));
        let parts = UpgradedStreamSnapshot::for_test_with_processing_and_observation(
            None,
            processing,
            passive_observation(
                Arc::clone(&passive),
                UpgradeMessageDirection::ClientToUpstream,
                UpgradeMessageObservationView::Effective,
            ),
        )
        .into_parts();
        let prepared = observed_websocket_kind(None, None).prepare(None);
        let (mut downstream, downstream_relay) = duplex(16 * 1024);
        let tasks = build_relay_tasks(
            downstream_relay,
            FailWritesPendingReads,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"original"))
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), client)
                .await
                .expect("failed publication must end the client relay")
                .unwrap(),
            UpgradeTerminalCause::RelayError
        );
        assert_eq!(
            *active_outcomes.lock().unwrap(),
            [crate::PublicationFenceOutcome::NotPublished]
        );
        assert_eq!(
            *observation_outcomes.lock().unwrap(),
            [crate::PublicationFenceOutcome::NotPublished]
        );
        assert_eq!(
            processor.effective_observations()[0].payload,
            b"never published"
        );
        assert_eq!(
            processor.deliveries(),
            vec![crate::UpgradeMessageDeliveryCompletion::new(
                UpgradeMessageDirection::ClientToUpstream,
                0,
                1,
                crate::UpgradeMessagePublicationState::NotPublished,
                crate::UpgradeMessageDeliveryOutcome::Failed,
            )]
        );
        assert_eq!(*passive.effective_revisions.lock().unwrap(), [1]);
        assert_eq!(
            passive.completions.lock().unwrap().as_slice(),
            [crate::UpgradeMessageDeliveryCompletion::new(
                UpgradeMessageDirection::ClientToUpstream,
                0,
                1,
                crate::UpgradeMessagePublicationState::NotPublished,
                crate::UpgradeMessageDeliveryOutcome::Failed,
            )]
        );
        drop(downstream);
        server.abort();
        let _ = server.await;
    }

    async fn assert_late_publication_failure_commits(failure: LatePublicationFailure) {
        let active_outcomes = Arc::new(Mutex::new(Vec::new()));
        let observation_outcomes = Arc::new(Mutex::new(Vec::new()));
        let processor = TestMessageProcessor::new(vec![replace_with_fence(
            0,
            b"published then failed",
            &active_outcomes,
        )]);
        processor.fence_next_effective_observation(Box::new(RecordingPublicationFence(
            Arc::clone(&observation_outcomes),
        )));
        let processing = client_message_processing(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
            test_binding(UpgradeMessageFailureAction::Deny),
            processor.clone(),
        )
        .unwrap();
        let passive = Arc::new(TestPassiveMessageObserver::new(true));
        let parts = UpgradedStreamSnapshot::for_test_with_processing_and_observation(
            None,
            processing,
            passive_observation(
                Arc::clone(&passive),
                UpgradeMessageDirection::ClientToUpstream,
                UpgradeMessageObservationView::Effective,
            ),
        )
        .into_parts();
        let prepared = observed_websocket_kind(None, None).prepare(None);
        let (mut downstream, downstream_relay) = duplex(16 * 1024);
        let tasks = build_relay_tasks(
            downstream_relay,
            FailAfterHeaderBytePendingReads::new(failure),
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"original"))
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), client)
                .await
                .expect("late publication failure must end the client relay")
                .unwrap(),
            UpgradeTerminalCause::RelayError
        );
        assert_eq!(
            *active_outcomes.lock().unwrap(),
            [crate::PublicationFenceOutcome::PublicationStarted]
        );
        assert_eq!(
            *observation_outcomes.lock().unwrap(),
            [crate::PublicationFenceOutcome::PublicationStarted]
        );
        assert_eq!(
            processor.deliveries(),
            vec![crate::UpgradeMessageDeliveryCompletion::new(
                UpgradeMessageDirection::ClientToUpstream,
                0,
                1,
                crate::UpgradeMessagePublicationState::PublicationStarted,
                crate::UpgradeMessageDeliveryOutcome::Failed,
            )]
        );
        assert_eq!(*passive.effective_revisions.lock().unwrap(), [1]);
        assert_eq!(
            passive.completions.lock().unwrap().as_slice(),
            [crate::UpgradeMessageDeliveryCompletion::new(
                UpgradeMessageDirection::ClientToUpstream,
                0,
                1,
                crate::UpgradeMessagePublicationState::PublicationStarted,
                crate::UpgradeMessageDeliveryOutcome::Failed,
            )]
        );
        drop(downstream);
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn effective_fences_commit_after_header_byte_when_payload_write_fails() {
        assert_late_publication_failure_commits(LatePublicationFailure::Payload).await;
    }

    #[tokio::test]
    async fn effective_fences_commit_after_header_byte_when_flush_fails() {
        assert_late_publication_failure_commits(LatePublicationFailure::Flush).await;
    }

    #[tokio::test]
    async fn invalid_replacement_aborts_active_fence_but_fences_fail_open_effective_view() {
        let active_outcomes = Arc::new(Mutex::new(Vec::new()));
        let observation_outcomes = Arc::new(Mutex::new(Vec::new()));
        let processor =
            TestMessageProcessor::new(vec![replace_with_fence(0, &[b'x', 0xff], &active_outcomes)]);
        processor.fence_next_effective_observation(Box::new(RecordingPublicationFence(
            Arc::clone(&observation_outcomes),
        )));
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"original"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "fail-open effective message").await,
            (true, false, 0x1, b"original".to_vec())
        );
        assert_eq!(
            *active_outcomes.lock().unwrap(),
            [crate::PublicationFenceOutcome::NotPublished]
        );
        assert_eq!(
            *observation_outcomes.lock().unwrap(),
            [crate::PublicationFenceOutcome::PublicationStarted]
        );
        assert_eq!(processor.effective_observations()[0].revision, 0);
        assert_eq!(processor.effective_observations()[0].payload, b"original");
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn processed_binary_client_replacement_keeps_binary_class() {
        // The binary profile redacts the 8-byte pattern, so the hook is
        // handed revision 1 and the replacement names that basis.
        let processor = TestMessageProcessor::new(vec![replace_with_basis(1, &[0xff, 0x00, 0xfe])]);
        let wire = profile_with_representation(
            128,
            256,
            false,
            UnsupportedWebSocketExtensions::Deny,
            vec![0x01; 8],
            ProfileRepresentation::BinaryWebSocket,
        );
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            Some(wire),
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x2, true, &[0x01; 9]))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "binary replacement").await,
            (true, false, 0x2, vec![0xff, 0x00, 0xfe])
        );
        assert_eq!(processor.observations()[0].class, PayloadClass::Binary);
        assert_eq!(processor.observations()[0].revision, 1);
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn unchanged_native_pass_presents_revision_zero_and_changed_pass_rejects_a_stale_basis() {
        // A message the profile leaves untouched is revision 0; a message the
        // profile changes is revision 1, so a replacement still naming 0 is a
        // stale basis and is refused under the binding's failure action.
        let processor =
            TestMessageProcessor::new(vec![replace_with(&[0xaa]), replace_with(&[0xbb])]);
        let wire = profile_with_representation(
            128,
            256,
            false,
            UnsupportedWebSocketExtensions::Deny,
            vec![0x01; 8],
            ProfileRepresentation::BinaryWebSocket,
        );
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            Some(wire),
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x2, true, &[0x02; 9]))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "replacement of an unchanged message").await,
            (true, false, 0x2, vec![0xaa])
        );
        assert_eq!(processor.observations()[0].revision, 0);
        downstream
            .write_all(&wire_frame(true, false, 0x2, true, &[0x01; 9]))
            .await
            .unwrap();
        assert_eq!(
            read_wire_frame(&mut upstream).await.3,
            CLOSE_POLICY_VIOLATION.to_be_bytes()
        );
        assert_eq!(
            read_wire_frame(&mut downstream).await.3,
            CLOSE_POLICY_VIOLATION.to_be_bytes()
        );
        assert_eq!(processor.observations()[1].revision, 1);
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn processed_text_client_message_utf8_is_validated_before_the_hook() {
        let processor = TestMessageProcessor::new(Vec::new());
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, "válido".as_bytes()))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "valid text").await.3,
            "válido".as_bytes()
        );
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, &[0x61, 0xff, 0xfe]))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "close").await,
            (
                true,
                false,
                0x8,
                CLOSE_INVALID_PAYLOAD.to_be_bytes().to_vec()
            )
        );
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::RelayError);
        assert_eq!(processor.invocations(), 1);
        drop((downstream, upstream));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn processed_invalid_replacement_applies_failure_action() {
        let invalid = || {
            vec![
                replace_with(&[0x61, 0xff]),
                UpgradeMessageDecision::Continue(crate::UpgradeMessageContinuation::new(
                    UpgradeMessageContent::Replace(UpgradeMessageReplacement::new(
                        1,
                        test_processing_payload(b"stale basis"),
                    )),
                    None,
                )),
                replace_with(&[b'x'; 257]),
            ]
        };
        let processor = TestMessageProcessor::new(invalid());
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        for original in [&b"utf8"[..], b"basis", b"size"] {
            downstream
                .write_all(&wire_frame(true, false, 0x1, true, original))
                .await
                .unwrap();
            assert_eq!(
                read_frame_within(&mut upstream, "fail-open original")
                    .await
                    .3,
                original,
                "continue keeps the presented revision"
            );
        }
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();

        // Without a replacement grant the same decision is invalid.
        let processor = TestMessageProcessor::new(vec![replace_with(b"ungranted")]);
        let mut input = test_binding_input(UpgradeMessageFailureAction::Continue);
        input.replacement = None;
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams_with_binding(
            None,
            false,
            processor,
            UpgradeMessageBinding::new(input).unwrap(),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"granted?"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "fail-open original")
                .await
                .3,
            b"granted?"
        );
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();

        let processor = TestMessageProcessor::new(vec![replace_with(&[0x61, 0xff])]);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            processor,
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"denied"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "upstream close").await.3,
            CLOSE_POLICY_VIOLATION.to_be_bytes()
        );
        assert_eq!(
            read_frame_within(&mut downstream, "downstream close")
                .await
                .3,
            CLOSE_POLICY_VIOLATION.to_be_bytes()
        );
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
    }

    #[tokio::test(start_paused = true)]
    async fn client_ping_and_pong_relay_during_a_held_decision() {
        let processor = TestMessageProcessor::new(vec![retain()]);
        let release = processor.hold_next();
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"held"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;
        assert_eq!(processor.budgets(), vec![Duration::from_secs(10)]);
        tokio::time::advance(Duration::from_millis(6_500)).await;
        downstream
            .write_all(&wire_frame(true, false, 0x9, true, b"liveness"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "client ping during hold").await,
            (true, false, 0x9, b"liveness".to_vec())
        );
        upstream
            .write_all(&wire_frame(true, false, 0x9, false, b"server ping"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut downstream, "server ping during hold").await,
            (true, false, 0x9, b"server ping".to_vec())
        );
        downstream
            .write_all(&wire_frame(true, false, 0xa, true, b"server ping"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "client pong during hold").await,
            (true, false, 0xa, b"server ping".to_vec())
        );
        assert_no_frame(&mut upstream, "the held message").await;
        release.send(()).unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "decided message").await,
            (true, false, 0x1, b"held".to_vec())
        );
        assert_eq!(processor.cancelled(), 0);
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn client_close_during_a_held_decision_cancels_the_hook_and_closes() {
        let processor = TestMessageProcessor::new(vec![retain()]);
        let _release = processor.hold_next();
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"never published"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;
        tokio::time::advance(Duration::from_millis(6_500)).await;
        downstream
            .write_all(&wire_frame(true, false, 0x8, true, &1000_u16.to_be_bytes()))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "relayed close").await,
            (true, false, 0x8, 1000_u16.to_be_bytes().to_vec())
        );
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(processor.cancelled(), 1);
        // The upstream's close reply completes the coordinated closure.
        upstream
            .write_all(&wire_frame(
                true,
                false,
                0x8,
                false,
                &1000_u16.to_be_bytes(),
            ))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut downstream, "close reply").await.2,
            0x8
        );
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_no_frame(&mut upstream, "the cancelled message").await;
    }

    #[tokio::test(start_paused = true)]
    async fn processed_client_messages_are_published_in_sequence_behind_a_held_decision() {
        let processor = TestMessageProcessor::new(vec![replace_with(b"first'"), retain()]);
        let release = processor.hold_next();
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"first"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"second"))
            .await
            .unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_no_frame(&mut upstream, "a successor of an undecided message").await;
        assert_eq!(processor.invocations(), 1);
        release.send(()).unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "first message").await.3,
            b"first'"
        );
        assert_eq!(
            read_frame_within(&mut upstream, "second message").await.3,
            b"second"
        );
        let observed = processor.observations();
        assert_eq!(
            observed.iter().map(|m| m.sequence).collect::<Vec<_>>(),
            vec![Some(0), Some(1)]
        );
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn client_control_frames_stay_live_behind_a_buffered_successor_during_a_hold() {
        // A second data message arrives while the first is held. It is read
        // ahead under the successor bound instead of stopping the reader, so
        // the ping behind it is relayed and the close behind that still
        // cancels the invocation; the successor is never published.
        let processor = TestMessageProcessor::new(vec![retain(), retain()]);
        let _release = processor.hold_next();
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"held"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"successor"))
            .await
            .unwrap();
        tokio::time::advance(Duration::from_millis(6_500)).await;
        downstream
            .write_all(&wire_frame(true, false, 0x9, true, b"liveness"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "ping behind a buffered successor").await,
            (true, false, 0x9, b"liveness".to_vec())
        );
        assert_no_frame(&mut upstream, "the held message or its successor").await;
        assert_eq!(processor.invocations(), 1);
        downstream
            .write_all(&wire_frame(true, false, 0x8, true, &1000_u16.to_be_bytes()))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "close behind a buffered successor").await,
            (true, false, 0x8, 1000_u16.to_be_bytes().to_vec())
        );
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(processor.cancelled(), 1);
        assert_eq!(processor.invocations(), 1);
        upstream
            .write_all(&wire_frame(
                true,
                false,
                0x8,
                false,
                &1000_u16.to_be_bytes(),
            ))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut downstream, "close reply").await.2,
            0x8
        );
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_no_frame(&mut upstream, "the cancelled message or its successor").await;
    }

    #[tokio::test(start_paused = true)]
    async fn fragmented_successor_with_interleaved_ping_is_buffered_and_published_in_order() {
        let processor = TestMessageProcessor::new(vec![replace_with(b"first'"), retain()]);
        let release = processor.hold_next();
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"first"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;
        downstream
            .write_all(&wire_frame(false, false, 0x1, true, b"sec"))
            .await
            .unwrap();
        downstream
            .write_all(&wire_frame(true, false, 0x9, true, b"between fragments"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "ping between successor fragments").await,
            (true, false, 0x9, b"between fragments".to_vec())
        );
        downstream
            .write_all(&wire_frame(true, false, 0x0, true, b"ond"))
            .await
            .unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_no_frame(&mut upstream, "a successor of an undecided message").await;
        assert_eq!(processor.invocations(), 1);
        release.send(()).unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "first message").await.3,
            b"first'"
        );
        assert_eq!(
            read_frame_within(&mut upstream, "reassembled successor").await,
            (true, false, 0x1, b"second".to_vec())
        );
        let observed = processor.observations();
        assert_eq!(
            observed
                .iter()
                .map(|message| (message.sequence, message.payload.clone()))
                .collect::<Vec<_>>(),
            vec![(Some(0), b"first".to_vec()), (Some(1), b"second".to_vec())]
        );
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn read_ahead_stops_after_one_complete_successor_message() {
        // One complete successor is the read-ahead ceiling: the third data
        // frame's header is parked unread, so a ping behind it waits for the
        // decision, and every message is still published in order.
        let processor = TestMessageProcessor::new(vec![retain(), retain(), retain()]);
        let release = processor.hold_next();
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Deny,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        for payload in [&b"first"[..], b"second", b"third"] {
            downstream
                .write_all(&wire_frame(true, false, 0x1, true, payload))
                .await
                .unwrap();
        }
        wait_for_invocation(&processor, 1).await;
        downstream
            .write_all(&wire_frame(true, false, 0x9, true, b"behind the ceiling"))
            .await
            .unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_no_frame(&mut upstream, "anything behind the read-ahead ceiling").await;
        assert_eq!(processor.invocations(), 1);
        release.send(()).unwrap();
        for expected in [&b"first"[..], b"second", b"third"] {
            assert_eq!(
                read_frame_within(&mut upstream, "ordered message").await,
                (true, false, 0x1, expected.to_vec())
            );
        }
        assert_eq!(
            read_frame_within(&mut upstream, "ping after the parked frame").await,
            (true, false, 0x9, b"behind the ceiling".to_vec())
        );
        assert_eq!(
            processor
                .observations()
                .iter()
                .map(|message| message.sequence)
                .collect::<Vec<_>>(),
            vec![Some(0), Some(1), Some(2)]
        );
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn held_client_decisions_do_not_block_other_connections_or_server_messages() {
        let held_processor = TestMessageProcessor::new(vec![retain()]);
        let release = held_processor.hold_next();
        let (mut held_downstream, mut held_upstream, held_tasks) = establish_processed_test_streams(
            None,
            false,
            Arc::clone(&held_processor),
            UpgradeMessageFailureAction::Deny,
        );
        let free_processor = TestMessageProcessor::new(vec![retain()]);
        let (mut free_downstream, mut free_upstream, free_tasks) = establish_processed_test_streams(
            None,
            false,
            Arc::clone(&free_processor),
            UpgradeMessageFailureAction::Deny,
        );
        let held_client = tokio::spawn(held_tasks.client_to_upstream);
        let held_server = tokio::spawn(held_tasks.upstream_to_client);
        let free_client = tokio::spawn(free_tasks.client_to_upstream);
        let free_server = tokio::spawn(free_tasks.upstream_to_client);
        held_downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"held"))
            .await
            .unwrap();
        wait_for_invocation(&held_processor, 1).await;
        free_downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"free"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut free_upstream, "unrelated connection")
                .await
                .3,
            b"free"
        );
        held_upstream
            .write_all(&wire_frame(true, false, 0x1, false, b"server while held"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut held_downstream, "server message during hold")
                .await
                .3,
            b"server while held"
        );
        assert_no_frame(&mut held_upstream, "the held message").await;
        release.send(()).unwrap();
        assert_eq!(
            read_frame_within(&mut held_upstream, "released message")
                .await
                .3,
            b"held"
        );
        assert_eq!(
            held_processor
                .observations()
                .iter()
                .map(|m| (m.direction, m.sequence))
                .collect::<Vec<_>>(),
            vec![(UpgradeMessageDirection::ClientToUpstream, Some(0))]
        );
        drop((
            held_downstream,
            held_upstream,
            free_downstream,
            free_upstream,
        ));
        held_client.await.unwrap();
        held_server.await.unwrap();
        free_client.await.unwrap();
        free_server.await.unwrap();
    }

    #[tokio::test]
    async fn synthetic_server_messages_are_observed_only_with_include_synthetic() {
        for observe_synthetic in [false, true] {
            let synthetic = crate::UpgradeSyntheticMessages::new(
                vec![
                    crate::UpgradeSyntheticMessage::text(b"one".to_vec()).unwrap(),
                    crate::UpgradeSyntheticMessage::binary(b"two".to_vec()),
                ],
                UpgradeSyntheticAfter::KeepOpen,
            )
            .unwrap();
            let processor = TestMessageProcessor::new(vec![
                retain(),
                UpgradeMessageDecision::Synthesize(synthetic),
            ]);
            let mut input = test_binding_input(UpgradeMessageFailureAction::Deny);
            input.observe_synthetic = observe_synthetic;
            let (mut downstream, mut upstream, tasks) =
                establish_processed_test_streams_with_binding(
                    None,
                    false,
                    Arc::clone(&processor),
                    UpgradeMessageBinding::new(input).unwrap(),
                );
            let client = tokio::spawn(tasks.client_to_upstream);
            let server = tokio::spawn(tasks.upstream_to_client);
            // A real server message takes delivery position zero.
            upstream
                .write_all(&wire_frame(true, false, 0x1, false, b"server"))
                .await
                .unwrap();
            assert_eq!(
                read_frame_within(&mut downstream, "server").await.3,
                b"server"
            );
            downstream
                .write_all(&wire_frame(true, false, 0x1, true, b"zero"))
                .await
                .unwrap();
            assert_eq!(read_frame_within(&mut upstream, "zero").await.3, b"zero");
            downstream
                .write_all(&wire_frame(true, false, 0x1, true, b"one"))
                .await
                .unwrap();
            assert_eq!(
                read_frame_within(&mut downstream, "synthetic one").await,
                (true, false, 0x1, b"one".to_vec())
            );
            assert_eq!(
                read_frame_within(&mut downstream, "synthetic two").await,
                (true, false, 0x2, b"two".to_vec())
            );
            assert_no_frame(&mut upstream, "the synthesized-away message").await;
            let synthetic_observations = processor
                .observations()
                .into_iter()
                .filter(|m| m.origin == crate::UpgradeMessageOrigin::Proxy)
                .collect::<Vec<_>>();
            if observe_synthetic {
                assert_eq!(
                    synthetic_observations,
                    vec![
                        RecordedLogicalMessage {
                            direction: UpgradeMessageDirection::UpstreamToClient,
                            origin: crate::UpgradeMessageOrigin::Proxy,
                            class: PayloadClass::Text,
                            compressed: false,
                            sequence: None,
                            parent_sequence: Some(1),
                            delivery_order: Some(1),
                            revision: 0,
                            payload: b"one".to_vec(),
                        },
                        RecordedLogicalMessage {
                            direction: UpgradeMessageDirection::UpstreamToClient,
                            origin: crate::UpgradeMessageOrigin::Proxy,
                            class: PayloadClass::Binary,
                            compressed: false,
                            sequence: None,
                            parent_sequence: Some(1),
                            delivery_order: Some(2),
                            revision: 0,
                            payload: b"two".to_vec(),
                        },
                    ]
                );
            } else {
                assert_eq!(
                    synthetic_observations,
                    [] as [crate::upgrade_relay::tests::RecordedLogicalMessage; 0]
                );
            }
            drop((downstream, upstream));
            client.await.unwrap();
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn failure_post_publication_drop_message_keeps_the_stream_open() {
        let mut input = test_binding_input(UpgradeMessageFailureAction::Deny);
        input.post_publication = crate::UpgradeMessagePostPublication::DropMessage;
        assert_eq!(
            UpgradeMessageBinding::new(input).unwrap_err(),
            crate::UpgradeMessageBindingError::MessagesNotDroppable
        );

        let processor = TestMessageProcessor::new(vec![
            UpgradeMessageDecision::Error(crate::UpgradeMessageHookFailure::Failed),
            retain(),
        ]);
        let mut input = test_binding_input(UpgradeMessageFailureAction::Deny);
        input.post_publication = crate::UpgradeMessagePostPublication::DropMessage;
        input.messages_independently_droppable = true;
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams_with_binding(
            None,
            false,
            processor,
            UpgradeMessageBinding::new(input).unwrap(),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"dropped"))
            .await
            .unwrap();
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"next"))
            .await
            .unwrap();
        assert_eq!(read_frame_within(&mut upstream, "next").await.3, b"next");
        assert_no_frame(&mut downstream, "any close").await;
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn failure_post_publication_static_synthesis_and_close_map_failures() {
        let processor = TestMessageProcessor::new(vec![
            UpgradeMessageDecision::Error(crate::UpgradeMessageHookFailure::Unavailable),
            retain(),
        ]);
        let mut input = test_binding_input(UpgradeMessageFailureAction::Error);
        input.post_publication = crate::UpgradeMessagePostPublication::Synthesize(
            crate::UpgradeSyntheticMessages::new(
                vec![
                    crate::UpgradeSyntheticMessage::text(b"{\"error\":\"unavailable\"}".to_vec())
                        .unwrap(),
                ],
                UpgradeSyntheticAfter::KeepOpen,
            )
            .unwrap(),
        );
        input.observe_synthetic = true;
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams_with_binding(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageBinding::new(input).unwrap(),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"failed"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut downstream, "static synthetic").await,
            (true, false, 0x1, b"{\"error\":\"unavailable\"}".to_vec())
        );
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"next"))
            .await
            .unwrap();
        assert_eq!(read_frame_within(&mut upstream, "next").await.3, b"next");
        let observed = processor.observations();
        assert_eq!(observed[1].origin, crate::UpgradeMessageOrigin::Proxy);
        assert_eq!(observed[1].parent_sequence, Some(0));
        assert_eq!(observed[1].delivery_order, Some(0));
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();

        // Close maps an integration failure to 1011 on both peers.
        let processor = TestMessageProcessor::new(vec![UpgradeMessageDecision::Error(
            crate::UpgradeMessageHookFailure::Failed,
        )]);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            processor,
            UpgradeMessageFailureAction::Error,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"failed"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "upstream close").await.3,
            CLOSE_INTERNAL_ERROR.to_be_bytes()
        );
        assert_eq!(
            read_frame_within(&mut downstream, "downstream close")
                .await
                .3,
            CLOSE_INTERNAL_ERROR.to_be_bytes()
        );
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        assert_eq!(server.await.unwrap(), UpgradeTerminalCause::PeerClosed);
    }

    #[tokio::test(start_paused = true)]
    async fn decision_budget_expiry_cancels_the_hook_and_applies_failure_action() {
        let processor = TestMessageProcessor::new(vec![replace_with(b"late")]);
        let _release = processor.hold_next();
        let mut input = test_binding_input(UpgradeMessageFailureAction::Continue);
        input.decision_budget = Duration::from_millis(6_500);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams_with_binding(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageBinding::new(input).unwrap(),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"original"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;
        tokio::time::advance(Duration::from_millis(6_400)).await;
        assert_no_frame(&mut upstream, "an undecided message").await;
        tokio::time::advance(Duration::from_millis(100)).await;
        assert_eq!(
            read_frame_within(&mut upstream, "fail-open original")
                .await
                .3,
            b"original"
        );
        assert_eq!(processor.cancelled(), 1);
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();

        let processor = TestMessageProcessor::new(vec![retain()]);
        let _release = processor.hold_next();
        let mut input = test_binding_input(UpgradeMessageFailureAction::Error);
        input.decision_budget = Duration::from_secs(5);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams_with_binding(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageBinding::new(input).unwrap(),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"original"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(
            read_frame_within(&mut upstream, "upstream close").await.3,
            CLOSE_INTERNAL_ERROR.to_be_bytes()
        );
        assert_eq!(
            read_frame_within(&mut downstream, "downstream close")
                .await
                .3,
            CLOSE_INTERNAL_ERROR.to_be_bytes()
        );
        assert_eq!(processor.cancelled(), 1);
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn decision_ready_after_deadline_during_partial_header_cannot_be_applied() {
        let processor = TestMessageProcessor::new(vec![replace_with(b"late")]);
        let _release = processor.hold_next();
        let mut input = test_binding_input(UpgradeMessageFailureAction::Continue);
        input.decision_budget = Duration::from_secs(5);
        let (mut downstream, mut upstream, tasks) = establish_processed_test_streams_with_binding(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageBinding::new(input).unwrap(),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"original"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;

        let ping = wire_frame(true, false, 0x9, true, b"partial header");
        downstream.write_all(&ping[..1]).await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(5)).await;
        downstream.write_all(&ping[1..]).await.unwrap();

        assert_eq!(
            read_frame_within(&mut upstream, "completed control frame").await,
            (true, false, 0x9, b"partial header".to_vec())
        );
        assert_eq!(
            read_frame_within(&mut upstream, "deadline failure action").await,
            (true, false, 0x1, b"original".to_vec()),
            "a decision that becomes observable after the deadline must not replace the message"
        );
        assert_eq!(processor.timeouts.load(Ordering::SeqCst), 1);
        assert_eq!(processor.cancelled(), 1);
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_control_write_cannot_extend_a_client_decision_past_its_deadline() {
        let processor = TestMessageProcessor::new(vec![replace_with(b"late")]);
        let _release = processor.hold_next();
        let mut input = test_binding_input(UpgradeMessageFailureAction::Continue);
        input.decision_budget = Duration::from_secs(5);
        let (mut downstream, mut upstream, tasks) =
            establish_processed_test_streams_with_binding_and_upstream_capacity(
                None,
                false,
                Arc::clone(&processor),
                UpgradeMessageBinding::new(input).unwrap(),
                1,
            );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"original"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;
        let ping_payload = b"blocked write";
        downstream
            .write_all(&wire_frame(true, false, 0x9, true, ping_payload))
            .await
            .unwrap();

        // Reading the first byte proves the control write started; a one-byte
        // duplex capacity keeps the remainder of write_all blocked.
        let mut first = [0_u8; 1];
        upstream.read_exact(&mut first).await.unwrap();
        assert_eq!(first[0], 0x89);
        tokio::time::advance(Duration::from_secs(5)).await;

        let mut rest = vec![0_u8; 1 + 4 + ping_payload.len()];
        upstream.read_exact(&mut rest).await.unwrap();
        assert_eq!(rest[0], 0x80 | u8::try_from(ping_payload.len()).unwrap());
        let mask: [u8; 4] = rest[1..5].try_into().unwrap();
        let mut relayed_ping = rest[5..].to_vec();
        apply_mask(&mut relayed_ping, mask);
        assert_eq!(relayed_ping, ping_payload);

        assert_eq!(
            read_frame_within(&mut upstream, "deadline failure action").await,
            (true, false, 0x1, b"original".to_vec())
        );
        assert_eq!(processor.cancelled(), 1);
        drop((downstream, upstream));
        client.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn dropping_a_held_client_relay_publishes_sticky_hook_cancellation() {
        let processor = TestMessageProcessor::new(vec![retain()]);
        let _release = processor.hold_next();
        let (mut downstream, upstream, tasks) = establish_processed_test_streams(
            None,
            false,
            Arc::clone(&processor),
            UpgradeMessageFailureAction::Continue,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 0x1, true, b"held"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;

        client.abort();
        assert!(client.await.unwrap_err().is_cancelled());
        assert_eq!(processor.cancelled(), 1);

        drop((downstream, upstream));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn control_frame_application_data_follows_profile_representation() {
        // A text profile scans ping data as text.
        let wire = profile(128, 256, false);
        let (mut downstream, mut upstream, tasks, _) =
            establish_test_streams(websocket_kind(&wire, false), Some(wire), None);
        let client = tokio::spawn(tasks.client_to_upstream);
        downstream
            .write_all(&wire_frame(true, false, 0x9, true, b"my secret"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "text ping").await,
            (true, false, 0x9, b"my [MASKED]".to_vec())
        );
        drop(downstream);
        client.await.unwrap();
        drop(tasks.upstream_to_client);

        // A JSON profile cannot scan control application data: empty pings
        // pass, nonempty pings fail closed, and close reasons are stripped.
        let json = |literal: &[u8]| {
            profile_with_representation(
                128,
                256,
                false,
                UnsupportedWebSocketExtensions::Deny,
                literal.to_vec(),
                ProfileRepresentation::Json(http_access_redaction::JsonBounds::new(8, 64).unwrap()),
            )
        };
        let wire = json(b"secret");
        let (mut downstream, mut upstream, tasks, _) =
            establish_test_streams(websocket_kind(&wire, false), Some(wire), None);
        let client = tokio::spawn(tasks.client_to_upstream);
        downstream
            .write_all(&wire_frame(true, false, 0x9, true, b""))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "empty ping").await,
            (true, false, 0x9, Vec::new())
        );
        let mut close = 1000_u16.to_be_bytes().to_vec();
        close.extend_from_slice(b"secret reason");
        downstream
            .write_all(&wire_frame(true, false, 0x8, true, &close))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "stripped close").await,
            (true, false, 0x8, 1000_u16.to_be_bytes().to_vec())
        );
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::PeerClosed);
        drop(tasks.upstream_to_client);

        let wire = json(b"secret");
        let (mut downstream, mut upstream, tasks, _) =
            establish_test_streams(websocket_kind(&wire, false), Some(wire), None);
        let client = tokio::spawn(tasks.client_to_upstream);
        downstream
            .write_all(&wire_frame(true, false, 0x9, true, b"x"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "policy close").await,
            (
                true,
                false,
                0x8,
                CLOSE_POLICY_VIOLATION.to_be_bytes().to_vec()
            )
        );
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::RelayError);
        drop(tasks.upstream_to_client);

        // A binary data message under a text profile is a representation
        // mismatch and fails closed.
        let wire = profile(128, 256, false);
        let (mut downstream, mut upstream, tasks, _) =
            establish_test_streams(websocket_kind(&wire, false), Some(wire), None);
        let client = tokio::spawn(tasks.client_to_upstream);
        downstream
            .write_all(&wire_frame(true, false, 0x2, true, &[0xff]))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "policy close").await,
            (
                true,
                false,
                0x8,
                CLOSE_POLICY_VIOLATION.to_be_bytes().to_vec()
            )
        );
        assert_eq!(client.await.unwrap(), UpgradeTerminalCause::RelayError);
        drop(tasks.upstream_to_client);
    }

    #[test]
    fn message_binding_rejects_invalid_configuration() {
        let limits = crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap();
        assert_eq!(
            UpgradeMessageProcessing::new(
                crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
                limits,
                crate::UpgradeMessageProcessingInput {
                    client: None,
                    server: None,
                },
            )
            .unwrap_err(),
            crate::UpgradeMessageBindingError::NoDirectionBindings
        );
        let mut input = test_binding_input(UpgradeMessageFailureAction::Deny);
        input.decision_budget = Duration::ZERO;
        assert_eq!(
            UpgradeMessageBinding::new(input).unwrap_err(),
            crate::UpgradeMessageBindingError::ZeroDecisionBudget
        );
        assert_eq!(
            crate::UpgradeMessageReplacementGrant::new(0).unwrap_err(),
            crate::UpgradeMessageBindingError::InvalidReplacementBound
        );
        let mut input = test_binding_input(UpgradeMessageFailureAction::Deny);
        input.observe_synthetic = true;
        assert_eq!(
            UpgradeMessageProcessing::new(
                crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
                limits,
                crate::UpgradeMessageProcessingInput {
                    client: None,
                    server: Some(crate::UpgradeMessageDirectionProcessing::new(
                        UpgradeMessageBinding::new(input).unwrap(),
                        TestMessageProcessor::new(Vec::new()),
                    )),
                },
            )
            .unwrap_err(),
            crate::UpgradeMessageBindingError::InvalidServerBinding
        );
        let mut input = test_binding_input(UpgradeMessageFailureAction::Deny);
        input.replacement = Some(crate::UpgradeMessageReplacementGrant::new(257).unwrap());
        assert_eq!(
            client_message_processing(
                crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
                crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
                UpgradeMessageBinding::new(input).unwrap(),
                TestMessageProcessor::new(Vec::new()),
            )
            .unwrap_err(),
            crate::UpgradeMessageBindingError::InvalidReplacementBound
        );
    }

    #[test]
    fn message_processing_keeps_direction_bindings_independent() {
        let mut client_input = test_binding_input(UpgradeMessageFailureAction::Continue);
        client_input.replacement = Some(crate::UpgradeMessageReplacementGrant::new(64).unwrap());
        let mut server_input = test_binding_input(UpgradeMessageFailureAction::Deny);
        server_input.replacement = Some(crate::UpgradeMessageReplacementGrant::new(32).unwrap());
        let processing = UpgradeMessageProcessing::new(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
            crate::UpgradeMessageProcessingInput {
                client: Some(crate::UpgradeMessageDirectionProcessing::new(
                    UpgradeMessageBinding::new(client_input).unwrap(),
                    TestMessageProcessor::new(Vec::new()),
                )),
                server: Some(crate::UpgradeMessageDirectionProcessing::new(
                    UpgradeMessageBinding::new(server_input).unwrap(),
                    TestMessageProcessor::new(Vec::new()),
                )),
            },
        )
        .unwrap();
        assert_eq!(
            processing
                .client_binding()
                .unwrap()
                .replacement()
                .unwrap()
                .max_bytes(),
            64
        );
        assert_eq!(
            processing
                .server_binding()
                .unwrap()
                .replacement()
                .unwrap()
                .max_bytes(),
            32
        );
        assert_eq!(
            processing.client_binding().unwrap().on_failure(),
            UpgradeMessageFailureAction::Continue
        );
        assert_eq!(
            processing.server_binding().unwrap().on_failure(),
            UpgradeMessageFailureAction::Deny
        );
    }
    struct BoundedCapacityResources {
        budget: Arc<crate::PayloadBudget>,
        slots: Arc<AtomicUsize>,
    }
    struct BoundedCapacityAccounting {
        budget: Arc<crate::PayloadBudget>,
        slots: Arc<AtomicUsize>,
    }
    impl UpgradeResourceAdmission for BoundedCapacityResources {
        fn try_acquire_upgrade(&self) -> Result<Box<dyn Send>, UpgradeAdmissionDenial> {
            Ok(Box::new(()))
        }
        fn try_begin_protected_message(
            &self,
        ) -> Result<Box<dyn UpgradeMessageAccounting>, UpgradeAdmissionDenial> {
            self.slots.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(BoundedCapacityAccounting {
                budget: self.budget.clone(),
                slots: self.slots.clone(),
            }))
        }
    }
    impl UpgradeMessageAccounting for BoundedCapacityAccounting {
        fn try_charge(&self, bytes: usize) -> Result<(), UpgradeAdmissionDenial> {
            crate::BodyStorageAccounting::try_charge(self.budget.as_ref(), bytes).map_err(|_| {
                UpgradeAdmissionDenial::new(
                    crate::UpgradeAdmissionStage::ProtectedWebSocketMessage,
                    crate::UpgradeLimitingResource::ProtectedWebSocketMessageBytes,
                    crate::UpgradeResourceScope::Global,
                    self.budget.maximum_bytes(),
                    self.budget.used_bytes(),
                    bytes,
                    crate::UpgradeResourceUnit::Bytes,
                )
            })
        }
        fn release(&self, bytes: usize) {
            crate::BodyStorageAccounting::release(self.budget.as_ref(), bytes);
        }
    }
    impl Drop for BoundedCapacityAccounting {
        fn drop(&mut self) {
            self.slots.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn capacity_continue_growth_and_accepted_replacement_release_storage_both_directions() {
        for server_direction in [false, true] {
            for replacement in [false, true] {
                let budget = crate::PayloadBudget::new(16).unwrap();
                let slots = Arc::new(AtomicUsize::new(0));
                let processor = TestMessageProcessor::new(if replacement {
                    vec![replace_with(b"accepted replacement larger than pool")]
                } else {
                    vec![]
                });
                let (mut downstream, mut upstream, tasks) = establish_capacity_test_streams(
                    processor.clone(),
                    server_direction,
                    Arc::new(BoundedCapacityResources {
                        budget: budget.clone(),
                        slots: slots.clone(),
                    }),
                    false,
                );
                let client_task = tokio::spawn(tasks.client_to_upstream);
                let server_task = tokio::spawn(tasks.upstream_to_client);
                let (source, destination) = if server_direction {
                    (&mut upstream, &mut downstream)
                } else {
                    (&mut downstream, &mut upstream)
                };
                let expected: &[u8] = if replacement {
                    b"accepted replacement larger than pool"
                } else {
                    b"0123456789abcdef"
                };
                if replacement {
                    source
                        .write_all(&wire_frame(true, false, 1, !server_direction, b"original"))
                        .await
                        .unwrap();
                } else {
                    source
                        .write_all(&wire_frame(false, false, 1, !server_direction, b"01234567"))
                        .await
                        .unwrap();
                    source
                        .write_all(&wire_frame(true, false, 0, !server_direction, b"89abcdef"))
                        .await
                        .unwrap();
                }
                let mut payload = Vec::new();
                loop {
                    let (fin, compressed, opcode, bytes) =
                        read_frame_within(destination, "growth fallback").await;
                    assert!(!compressed);
                    assert!(opcode == 0 || opcode == 1);
                    payload.extend(bytes);
                    if fin {
                        break;
                    }
                }
                assert_eq!(payload, expected);
                assert_eq!(processor.invocations(), usize::from(replacement));
                drop((downstream, upstream));
                client_task.await.unwrap();
                server_task.await.unwrap();
                assert_eq!(budget.used_bytes(), 0);
                assert_eq!(slots.load(Ordering::SeqCst), 0);
            }
        }
    }

    #[tokio::test]
    async fn capacity_continue_does_not_override_deny_or_receiver_local_capacity() {
        for decision in [
            UpgradeMessageDecision::Deny,
            UpgradeMessageDecision::Error(crate::UpgradeMessageHookFailure::AtCapacity),
        ] {
            let processor = TestMessageProcessor::new(vec![decision]);
            let resources = Arc::new(MeteredUpgradeResources(Arc::new(MeteredUpgradeState {
                live_bytes: AtomicUsize::new(0),
                message_slots: AtomicUsize::new(0),
            })));
            let (mut downstream, mut upstream, tasks) =
                establish_capacity_test_streams(processor, false, resources, false);
            let client_task = tokio::spawn(tasks.client_to_upstream);
            let server_task = tokio::spawn(tasks.upstream_to_client);
            downstream
                .write_all(&wire_frame(true, false, 1, true, b"denied"))
                .await
                .unwrap();
            let (_, _, opcode, payload) =
                read_frame_within(&mut upstream, "must remain deny").await;
            assert_eq!(opcode, 8);
            assert_eq!(payload, CLOSE_POLICY_VIOLATION.to_be_bytes());
            let (_, _, opcode, _) = read_frame_within(&mut downstream, "peer denial").await;
            assert_eq!(opcode, 8);
            drop((downstream, upstream));
            client_task.await.unwrap();
            server_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn capacity_continue_native_hook_capacity_preserves_current_revision() {
        let processor = TestMessageProcessor::new(vec![UpgradeMessageDecision::Error(
            crate::UpgradeMessageHookFailure::ScreeningCapacity(
                crate::BodyStorageChargeError::GlobalCapacityExceeded,
            ),
        )]);
        let resources = Arc::new(MeteredUpgradeResources(Arc::new(MeteredUpgradeState {
            live_bytes: AtomicUsize::new(0),
            message_slots: AtomicUsize::new(0),
        })));
        let (mut downstream, mut upstream, tasks) =
            establish_capacity_test_streams(processor, false, resources, false);
        let client_task = tokio::spawn(tasks.client_to_upstream);
        let server_task = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 1, true, b"current revision"))
            .await
            .unwrap();
        let (_, _, opcode, payload) =
            read_frame_within(&mut upstream, "native capacity continue").await;
        assert_eq!(opcode, 1);
        assert_eq!(payload, b"current revision");
        drop((downstream, upstream));
        client_task.await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn capacity_continue_compressed_directions_progress_independently() {
        let processor = TestMessageProcessor::new(vec![]);
        let make_direction = || {
            let mut input = test_binding_input(UpgradeMessageFailureAction::Deny);
            input.on_capacity = crate::CapacityAction::Continue;
            crate::UpgradeMessageDirectionProcessing::new(
                UpgradeMessageBinding::new(input).unwrap(),
                processor.clone(),
            )
        };
        let processing = UpgradeMessageProcessing::new(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, true).unwrap(),
            crate::UpgradeMessageProcessingInput {
                client: Some(make_direction()),
                server: Some(make_direction()),
            },
        )
        .unwrap();
        let safe = "permessage-deflate; client_no_context_takeover; server_no_context_takeover";
        let prepared = observed_websocket_kind(Some(safe), Some(safe)).prepare(None);
        let parts = UpgradedStreamSnapshot::for_test_with_processing_resources(
            None,
            processing,
            Arc::new(DenyProtectedMessages),
            Arc::new(IgnoreDenials),
        )
        .into_parts();
        let (mut downstream, downstream_relay) = duplex(16384);
        let (mut upstream, upstream_relay) = duplex(16384);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        let client_task = tokio::spawn(tasks.client_to_upstream);
        let server_task = tokio::spawn(tasks.upstream_to_client);
        let client_bytes = deflate(b"client waits for remainder");
        let split = client_bytes.len() / 2;
        downstream
            .write_all(&wire_frame(false, true, 1, true, &client_bytes[..split]))
            .await
            .unwrap();
        let (fin, compressed, opcode, mut received) =
            read_frame_within(&mut upstream, "client prefix").await;
        assert!(!fin);
        assert!(compressed);
        assert_eq!(opcode, 1);
        let server_bytes = deflate(b"server can finish independently");
        upstream
            .write_all(&wire_frame(true, true, 1, false, &server_bytes))
            .await
            .unwrap();
        let (fin, compressed, opcode, payload) =
            read_frame_within(&mut downstream, "independent server codec").await;
        assert!(fin);
        assert!(compressed);
        assert_eq!(opcode, 1);
        assert_eq!(payload, server_bytes);
        downstream
            .write_all(&wire_frame(true, false, 0, true, &client_bytes[split..]))
            .await
            .unwrap();
        let (fin, compressed, opcode, tail) =
            read_frame_within(&mut upstream, "client completes").await;
        assert!(fin);
        assert!(!compressed);
        assert_eq!(opcode, 0);
        received.extend(tail);
        assert_eq!(received, client_bytes);
        assert_eq!(processor.invocations(), 0);
        drop((downstream, upstream));
        client_task.await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn held_successor_fragment_metadata_is_bounded_and_replays_zero_and_small_frames() {
        for bytes in [&b""[..], &b"x"[..]] {
            let processor = TestMessageProcessor::new(vec![retain(), retain()]);
            let release = processor.hold_next();
            let (mut downstream, mut upstream, tasks) = establish_processed_test_streams(
                None,
                false,
                processor.clone(),
                UpgradeMessageFailureAction::Continue,
            );
            let client = tokio::spawn(tasks.client_to_upstream);
            let server = tokio::spawn(tasks.upstream_to_client);
            downstream
                .write_all(&wire_frame(true, false, 1, true, b"held"))
                .await
                .unwrap();
            wait_for_invocation(&processor, 1).await;
            let count = MAX_HELD_SUCCESSOR_FRAMES + 5;
            for index in 0..count {
                downstream
                    .write_all(&wire_frame(false, false, u8::from(index == 0), true, bytes))
                    .await
                    .unwrap();
            }
            downstream
                .write_all(&wire_frame(true, false, 9, true, b"beyond metadata cap"))
                .await
                .unwrap();
            downstream
                .write_all(&wire_frame(true, false, 0, true, b""))
                .await
                .unwrap();
            // The ping is beyond the fixed number of parked headers. Byte-only
            // accounting would keep reading and incorrectly expose it now.
            assert_no_frame(&mut upstream, "control beyond bounded read ahead").await;
            release.send(()).unwrap();
            assert_eq!(
                read_frame_within(&mut upstream, "predecessor").await.3,
                b"held"
            );
            assert_eq!(
                read_frame_within(&mut upstream, "replayed control").await.2,
                9
            );
            assert_eq!(
                read_frame_within(&mut upstream, "replayed successor")
                    .await
                    .3,
                bytes.repeat(count)
            );
            assert_eq!(processor.invocations(), 2);
            drop((downstream, upstream));
            client.await.unwrap();
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn held_successor_fragment_cap_releases_all_storage_on_cancellation() {
        let state = Arc::new(MeteredUpgradeState {
            live_bytes: AtomicUsize::new(0),
            message_slots: AtomicUsize::new(0),
        });
        let processor = TestMessageProcessor::new(vec![retain()]);
        let _release = processor.hold_next();
        let (mut downstream, upstream, tasks) = establish_processed_test_streams_with_resources(
            processor.clone(),
            UpgradeMessageFailureAction::Continue,
            Arc::new(MeteredUpgradeResources(state.clone())),
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 1, true, b"held"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;
        for index in 0..MAX_HELD_SUCCESSOR_FRAMES + 5 {
            downstream
                .write_all(&wire_frame(false, false, u8::from(index == 0), true, b"x"))
                .await
                .unwrap();
        }
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        assert!(state.live_bytes.load(Ordering::SeqCst) < 4 + MAX_HELD_SUCCESSOR_FRAMES);
        client.abort();
        server.abort();
        let _ = client.await;
        let _ = server.await;
        drop((downstream, upstream));
        assert_eq!(state.live_bytes.load(Ordering::SeqCst), 0);
        assert_eq!(state.message_slots.load(Ordering::SeqCst), 0);
        assert_eq!(processor.cancelled(), 1);
    }

    #[tokio::test]
    async fn capacity_peer_close_cancels_opposite_held_hook() {
        let processor = TestMessageProcessor::new(vec![retain()]);
        let _release = processor.hold_next();
        let make_direction = || {
            let mut input = test_binding_input(UpgradeMessageFailureAction::Deny);
            input.on_capacity = crate::CapacityAction::Continue;
            crate::UpgradeMessageDirectionProcessing::new(
                UpgradeMessageBinding::new(input).unwrap(),
                processor.clone(),
            )
        };
        let processing = UpgradeMessageProcessing::new(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
            crate::UpgradeMessageProcessingInput {
                client: Some(make_direction()),
                server: Some(make_direction()),
            },
        )
        .unwrap();
        let prepared = observed_websocket_kind(None, None).prepare(None);
        let budget = crate::PayloadBudget::new(8).unwrap();
        let slots = Arc::new(AtomicUsize::new(0));
        let parts = UpgradedStreamSnapshot::for_test_with_processing_resources(
            None,
            processing,
            Arc::new(BoundedCapacityResources {
                budget: budget.clone(),
                slots: slots.clone(),
            }),
            Arc::new(IgnoreDenials),
        )
        .into_parts();
        let (mut downstream, downstream_relay) = duplex(16384);
        let (mut upstream, upstream_relay) = duplex(16384);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        downstream
            .write_all(&wire_frame(true, false, 1, true, b"held"))
            .await
            .unwrap();
        wait_for_invocation(&processor, 1).await;
        upstream
            .write_all(&wire_frame(
                false,
                false,
                1,
                false,
                b"server exceeds remaining pool",
            ))
            .await
            .unwrap();
        assert!(!read_frame_within(&mut downstream, "bypass prefix").await.0);
        upstream
            .write_all(&wire_frame(
                true,
                false,
                8,
                false,
                &CLOSE_NORMAL.to_be_bytes(),
            ))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut downstream, "peer capacity close")
                .await
                .2,
            8
        );
        tokio::time::timeout(Duration::from_secs(1), client)
            .await
            .expect("peer close must cancel held hook before its deadline")
            .unwrap();
        assert_eq!(processor.cancelled(), 1);
        server.await.unwrap();
        drop((downstream, upstream));
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(slots.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn client_deny_closes_unfinished_server_capacity_bypass_without_continuation() {
        let processor = TestMessageProcessor::new(vec![UpgradeMessageDecision::Deny]);
        let make_direction = || {
            let mut input = test_binding_input(UpgradeMessageFailureAction::Deny);
            input.on_capacity = crate::CapacityAction::Continue;
            crate::UpgradeMessageDirectionProcessing::new(
                UpgradeMessageBinding::new(input).unwrap(),
                processor.clone(),
            )
        };
        let processing = UpgradeMessageProcessing::new(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, false).unwrap(),
            crate::UpgradeMessageProcessingInput {
                client: Some(make_direction()),
                server: Some(make_direction()),
            },
        )
        .unwrap();
        let prepared = observed_websocket_kind(None, None).prepare(None);
        let budget = crate::PayloadBudget::new(8).unwrap();
        let slots = Arc::new(AtomicUsize::new(0));
        let parts = UpgradedStreamSnapshot::for_test_with_processing_resources(
            None,
            processing,
            Arc::new(BoundedCapacityResources {
                budget: budget.clone(),
                slots: slots.clone(),
            }),
            Arc::new(IgnoreDenials),
        )
        .into_parts();
        let (mut downstream, downstream_relay) = duplex(16384);
        let (mut upstream, upstream_relay) = duplex(16384);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        upstream
            .write_all(&wire_frame(
                false,
                false,
                1,
                false,
                b"server fragment exceeds pool",
            ))
            .await
            .unwrap();
        assert!(
            !read_frame_within(&mut downstream, "unfinished server fragment")
                .await
                .0
        );
        downstream
            .write_all(&wire_frame(true, false, 1, true, b"deny"))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut upstream, "upstream deny close")
                .await
                .3,
            CLOSE_POLICY_VIOLATION.to_be_bytes()
        );
        assert_eq!(
            read_frame_within(&mut downstream, "downstream deny close")
                .await
                .3,
            CLOSE_POLICY_VIOLATION.to_be_bytes()
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            client.await.unwrap();
            server.await.unwrap();
        })
        .await
        .unwrap();
        assert!(
            processor
                .source_completions()
                .iter()
                .any(|completion| completion.outcome()
                    == crate::ForwardingSourceOutcome::PolicyCancelled)
        );
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(slots.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn replacement_candidate_uses_shared_message_owner_without_a_second_wire_charge() {
        for (replacement, expected) in [
            (&b"replaced"[..], &b"replaced"[..]),
            (&b"too large"[..], &b"original"[..]),
        ] {
            let budget = crate::PayloadBudget::new(16).unwrap();
            let slots = Arc::new(AtomicUsize::new(0));
            let processor = TestMessageProcessor::new(vec![]);
            *processor.charged_replacement.lock().unwrap() = Some(replacement);
            let release = processor.hold_next();
            let resources = Arc::new(BoundedCapacityResources {
                budget: budget.clone(),
                slots: slots.clone(),
            });
            let (mut downstream, mut upstream, tasks) = if replacement.len() == 8 {
                establish_processed_test_streams_with_resources(
                    processor.clone(),
                    UpgradeMessageFailureAction::Deny,
                    resources,
                )
            } else {
                establish_capacity_test_streams(processor.clone(), false, resources, false)
            };
            let client = tokio::spawn(tasks.client_to_upstream);
            let server = tokio::spawn(tasks.upstream_to_client);
            downstream
                .write_all(&wire_frame(true, false, 1, true, b"original"))
                .await
                .unwrap();
            wait_for_invocation(&processor, 1).await;
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                budget.used_bytes(),
                if replacement.len() == 8 { 16 } else { 8 }
            );
            release.send(()).unwrap();
            assert_eq!(
                read_frame_within(&mut upstream, "charged candidate or preceding revision")
                    .await
                    .3,
                expected
            );
            drop((downstream, upstream));
            client.await.unwrap();
            server.await.unwrap();
            assert_eq!(budget.used_bytes(), 0);
            assert_eq!(slots.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn peer_close_during_unfinished_capacity_bypass_reports_truncated_source() {
        let processor = TestMessageProcessor::new(vec![]);
        let (mut downstream, mut upstream, tasks) = establish_capacity_test_streams(
            processor.clone(),
            true,
            Arc::new(DenyProtectedMessages),
            false,
        );
        let client = tokio::spawn(tasks.client_to_upstream);
        let server = tokio::spawn(tasks.upstream_to_client);
        upstream
            .write_all(&wire_frame(false, false, 1, false, b"unfinished"))
            .await
            .unwrap();
        assert!(!read_frame_within(&mut downstream, "source prefix").await.0);
        upstream
            .write_all(&wire_frame(
                true,
                false,
                8,
                false,
                &CLOSE_NORMAL.to_be_bytes(),
            ))
            .await
            .unwrap();
        assert_eq!(
            read_frame_within(&mut downstream, "source close").await.3,
            CLOSE_NORMAL.to_be_bytes()
        );
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        assert!(processor.source_completions().iter().any(|completion|
            completion.outcome() == crate::ForwardingSourceOutcome::Truncated));
        drop((downstream, upstream));
        client.await.unwrap();
    }

    fn establish_capacity_test_streams(
        processor: Arc<TestMessageProcessor>,
        server_direction: bool,
        resources: Arc<dyn UpgradeResourceAdmission>,
        compressed: bool,
    ) -> (DuplexStream, DuplexStream, RelayTasks) {
        let safe = "permessage-deflate; client_no_context_takeover; server_no_context_takeover";
        let kind = observed_websocket_kind(compressed.then_some(safe), compressed.then_some(safe));
        let prepared = kind.prepare(None);
        let mut input = test_binding_input(UpgradeMessageFailureAction::Deny);
        input.on_capacity = crate::CapacityAction::Continue;
        let direction = crate::UpgradeMessageDirectionProcessing::new(
            UpgradeMessageBinding::new(input).unwrap(),
            processor,
        );
        let (client, server) = if server_direction {
            (None, Some(direction))
        } else {
            (Some(direction), None)
        };
        let processing = UpgradeMessageProcessing::new(
            crate::ReceiverProcessingEpochLease::for_test(PolicyGeneration::new(7).unwrap()),
            crate::UpgradeMessageLimits::new(128, 256, 8, 128, 256, compressed).unwrap(),
            crate::UpgradeMessageProcessingInput { client, server },
        )
        .unwrap();
        let parts = UpgradedStreamSnapshot::for_test_with_processing_resources(
            None,
            processing,
            resources,
            Arc::new(IgnoreDenials),
        )
        .into_parts();
        let (downstream_peer, downstream_relay) = duplex(16 * 1024);
        let (upstream_peer, upstream_relay) = duplex(16 * 1024);
        let tasks = build_relay_tasks(
            downstream_relay,
            upstream_relay,
            prepared.kind,
            parts.wire_profile,
            parts.message_processing,
            parts.message_observations,
            RelayBuffer(parts.client_to_upstream),
            RelayBuffer(parts.upstream_to_client),
            parts.wire,
            parts.activity,
        )
        .unwrap();
        (downstream_peer, upstream_peer, tasks)
    }

    #[tokio::test]
    async fn capacity_continue_initial_count_and_bytes_preserve_fragmented_messages_both_directions()
     {
        for server_direction in [false, true] {
            for resources in [
                Arc::new(DenyProtectedMessages) as Arc<dyn UpgradeResourceAdmission>,
                Arc::new(DenyMessageByteCharges) as Arc<dyn UpgradeResourceAdmission>,
            ] {
                let processor = TestMessageProcessor::new(vec![]);
                let (mut downstream, mut upstream, tasks) = establish_capacity_test_streams(
                    processor.clone(),
                    server_direction,
                    resources,
                    false,
                );
                let client_task = tokio::spawn(tasks.client_to_upstream);
                let server_task = tokio::spawn(tasks.upstream_to_client);
                let (source, destination) = if server_direction {
                    (&mut upstream, &mut downstream)
                } else {
                    (&mut downstream, &mut upstream)
                };
                let masked = !server_direction;
                source
                    .write_all(&wire_frame(false, false, 1, masked, b"first-"))
                    .await
                    .unwrap();
                source
                    .write_all(&wire_frame(true, false, 9, masked, b"ping"))
                    .await
                    .unwrap();
                source
                    .write_all(&wire_frame(true, false, 0, masked, b"last"))
                    .await
                    .unwrap();
                let mut payload = Vec::new();
                let mut ping = false;
                loop {
                    let (fin, compressed, opcode, bytes) =
                        read_frame_within(destination, "capacity fallback").await;
                    assert!(!compressed);
                    if opcode == 9 {
                        ping = true;
                        assert_eq!(bytes, b"ping");
                        continue;
                    }
                    payload.extend(bytes);
                    if fin {
                        break;
                    }
                }
                assert_eq!(payload, b"first-last");
                assert!(ping);
                assert_eq!(processor.invocations(), 0);
                drop((downstream, upstream));
                client_task.await.unwrap();
                server_task.await.unwrap();
            }
        }
    }
}
