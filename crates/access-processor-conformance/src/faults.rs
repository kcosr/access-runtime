//! Wire-level fault injection below the SDK.
//!
//! [`FaultStream`] wraps the transport a receiver session runs over. It
//! reassembles every outgoing framing v2 frame, applies the static faults of
//! the scenario plus one-shot faults armed by the scripted processor, and
//! only then hands bytes to the real transport. Faults are the only way a
//! conforming SDK receiver can put a malformed frame, an invalid result, a
//! stale revision, or a capability elevation on the wire, which is what the
//! caller's conformance tests need.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use access_rpc_session::{FRAME_HEADER_LEN, FRAME_MAGIC, FrameKind};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};
use zeroize::Zeroizing;

use crate::scenario::{Literal, WireEffect, WireFault, WireFrameKind, decode_hex};

const KIND_OFFSET: usize = 5;
const METADATA_LEN_OFFSET: usize = 16;
const ATTACHMENT_LEN_OFFSET: usize = 20;
/// Delayed fault frames remain bounded even when a caller repeatedly cancels
/// and reuses invocation admission during a long hold interval.
const MAX_HELD_FRAMES: usize = 4_096;

fn kind_byte(kind: WireFrameKind) -> u8 {
    match kind {
        WireFrameKind::HelloAck => FrameKind::HelloAck as u8,
        WireFrameKind::Result => FrameKind::Result as u8,
        WireFrameKind::FinalizeAck => FrameKind::FinalizeAck as u8,
        WireFrameKind::ShutdownAck => FrameKind::ShutdownAck as u8,
        WireFrameKind::ProtocolError => FrameKind::ProtocolError as u8,
        WireFrameKind::Pong => FrameKind::Pong as u8,
    }
}

/// A frame the fault layer has reassembled.
#[derive(Clone)]
struct OutgoingFrame {
    header: [u8; FRAME_HEADER_LEN],
    metadata: Zeroizing<Vec<u8>>,
    attachments: Zeroizing<Vec<u8>>,
}

impl OutgoingFrame {
    fn kind(&self) -> u8 {
        self.header[KIND_OFFSET]
    }

    fn set_body(&mut self, metadata: Vec<u8>, attachments: Vec<u8>) {
        self.set_sensitive_body(Zeroizing::new(metadata), Zeroizing::new(attachments));
    }

    fn set_sensitive_body(
        &mut self,
        metadata: Zeroizing<Vec<u8>>,
        attachments: Zeroizing<Vec<u8>>,
    ) {
        let metadata_len = u32::try_from(metadata.len()).unwrap_or(u32::MAX);
        let attachment_len = u32::try_from(attachments.len()).unwrap_or(u32::MAX);
        self.header[METADATA_LEN_OFFSET..METADATA_LEN_OFFSET + 4]
            .copy_from_slice(&metadata_len.to_be_bytes());
        self.header[ATTACHMENT_LEN_OFFSET..ATTACHMENT_LEN_OFFSET + 4]
            .copy_from_slice(&attachment_len.to_be_bytes());
        self.metadata = metadata;
        self.attachments = attachments;
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            FRAME_HEADER_LEN + self.metadata.len() + self.attachments.len(),
        ));
        bytes.extend_from_slice(&self.header);
        bytes.extend_from_slice(&self.metadata);
        bytes.extend_from_slice(&self.attachments);
        bytes
    }

    fn top_level_fields(&self) -> Option<Value> {
        serde_json::from_slice(&self.metadata).ok()
    }
}

/// One-shot fault armed by the scripted processor against the next outgoing
/// `result` frame whose `reason_code` carries `marker`.
#[derive(Clone)]
pub enum ArmedMutation {
    /// Replace the body verbatim.
    Replace {
        /// Metadata bytes.
        metadata: Vec<u8>,
        /// Attachment region.
        attachments: Vec<u8>,
    },
    /// Corrupt the frame magic.
    CorruptHeader,
    /// Replace the metadata with a document that is not a message.
    MalformedMetadata,
    /// Rewrite `basis_revision.revision_token` and bump the number.
    StaleRevision,
    /// Rewrite `flow` to `allow_terminal`.
    ElevateFlow,
    /// Hold the frame for the duration.
    Hold(Duration),
    /// Drop the frame and sever the stream it would have used.
    Sever,
}

impl std::fmt::Debug for ArmedMutation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Replace {
                metadata,
                attachments,
            } => formatter
                .debug_struct("Replace")
                .field("metadata_bytes", &metadata.len())
                .field("attachment_bytes", &attachments.len())
                .finish(),
            Self::CorruptHeader => formatter.write_str("CorruptHeader"),
            Self::MalformedMetadata => formatter.write_str("MalformedMetadata"),
            Self::StaleRevision => formatter.write_str("StaleRevision"),
            Self::ElevateFlow => formatter.write_str("ElevateFlow"),
            Self::Hold(duration) => formatter.debug_tuple("Hold").field(duration).finish(),
            Self::Sever => formatter.write_str("Sever"),
        }
    }
}

enum StoredMutation {
    Replace {
        metadata: Zeroizing<Vec<u8>>,
        attachments: Zeroizing<Vec<u8>>,
    },
    CorruptHeader,
    MalformedMetadata,
    StaleRevision,
    ElevateFlow,
    Hold(Duration),
    Sever,
}

impl From<ArmedMutation> for StoredMutation {
    fn from(mutation: ArmedMutation) -> Self {
        match mutation {
            ArmedMutation::Replace {
                metadata,
                attachments,
            } => Self::Replace {
                metadata: Zeroizing::new(metadata),
                attachments: Zeroizing::new(attachments),
            },
            ArmedMutation::CorruptHeader => Self::CorruptHeader,
            ArmedMutation::MalformedMetadata => Self::MalformedMetadata,
            ArmedMutation::StaleRevision => Self::StaleRevision,
            ArmedMutation::ElevateFlow => Self::ElevateFlow,
            ArmedMutation::Hold(duration) => Self::Hold(duration),
            ArmedMutation::Sever => Self::Sever,
        }
    }
}

struct Armed {
    marker: String,
    mutation: StoredMutation,
}

struct State {
    faults: Vec<(WireFault, bool)>,
    armed: Vec<Armed>,
}

/// Shared controller that arms faults on a [`FaultStream`].
#[derive(Clone)]
pub struct FaultController {
    state: Arc<Mutex<State>>,
}

impl std::fmt::Debug for FaultController {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("FaultController { .. }")
    }
}

impl FaultController {
    /// Creates a controller with the scenario's static faults.
    #[must_use]
    pub fn new(faults: Vec<WireFault>) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                faults: faults.into_iter().map(|fault| (fault, false)).collect(),
                armed: Vec::new(),
            })),
        }
    }

    /// Arms a one-shot mutation for the next `result` frame whose
    /// `reason_code` equals `marker`.
    pub fn arm(&self, marker: impl Into<String>, mutation: ArmedMutation) {
        if let Ok(mut state) = self.state.lock() {
            state.armed.push(Armed {
                marker: marker.into(),
                mutation: mutation.into(),
            });
        }
    }

    fn take_armed(&self, frame: &OutgoingFrame, fields: Option<&Value>) -> Option<StoredMutation> {
        if frame.kind() != FrameKind::Result as u8 {
            return None;
        }
        let marker = fields?.get("reason_code")?.as_str()?;
        let mut state = self.state.lock().ok()?;
        let index = state
            .armed
            .iter()
            .position(|armed| armed.marker == marker)?;
        Some(state.armed.swap_remove(index).mutation)
    }

    fn take_static(&self, frame: &OutgoingFrame, fields: Option<&Value>) -> Option<WireEffect> {
        let mut state = self.state.lock().ok()?;
        for (fault, spent) in &mut state.faults {
            if *spent || kind_byte(fault.on.kind) != frame.kind() {
                continue;
            }
            let matches = fault.on.fields.iter().all(|(name, expected)| {
                fields
                    .and_then(|fields| fields.get(name))
                    .and_then(Value::as_str)
                    .is_some_and(|actual| actual == expected)
            });
            if matches {
                if fault.once {
                    *spent = true;
                }
                return Some(fault.effect.clone());
            }
        }
        None
    }
}

enum Applied {
    Frames(Vec<Zeroizing<Vec<u8>>>),
    Hold(Zeroizing<Vec<u8>>, Duration),
    Sever(Zeroizing<Vec<u8>>),
}

fn literal_frame(
    template: &OutgoingFrame,
    kind: WireFrameKind,
    metadata: &Literal,
) -> Zeroizing<Vec<u8>> {
    let mut frame = template.clone();
    frame.header[KIND_OFFSET] = kind_byte(kind);
    frame.header[8..16].copy_from_slice(&0_u64.to_be_bytes());
    frame.set_body(metadata.bytes(), Vec::new());
    frame.encode()
}

fn apply_static(frame: &mut OutgoingFrame, effect: WireEffect) -> Applied {
    match effect {
        WireEffect::Replace {
            metadata,
            attachments_hex,
        } => {
            let attachments = attachments_hex
                .as_deref()
                .map(decode_hex)
                .transpose()
                .ok()
                .flatten()
                .unwrap_or_default();
            frame.set_body(metadata.bytes(), attachments);
            Applied::Frames(vec![frame.encode()])
        }
        WireEffect::CorruptHeader => {
            frame.header[..4].copy_from_slice(b"XXXX");
            Applied::Frames(vec![frame.encode()])
        }
        WireEffect::Truncate { keep } => {
            let mut bytes = frame.encode();
            bytes.truncate(usize::try_from(keep).unwrap_or(usize::MAX));
            Applied::Sever(bytes)
        }
        WireEffect::Drop => Applied::Frames(Vec::new()),
        WireEffect::Hold { hold_ms } => {
            Applied::Hold(frame.encode(), Duration::from_millis(hold_ms))
        }
        WireEffect::InjectAfter { kind, metadata } => {
            let injected = literal_frame(frame, kind, &metadata);
            Applied::Frames(vec![frame.encode(), injected])
        }
    }
}

fn apply_armed(
    frame: &mut OutgoingFrame,
    fields: Option<Value>,
    mutation: StoredMutation,
) -> Applied {
    match mutation {
        StoredMutation::Replace {
            metadata,
            attachments,
        } => {
            frame.set_sensitive_body(metadata, attachments);
            Applied::Frames(vec![frame.encode()])
        }
        StoredMutation::CorruptHeader => {
            let mut header = frame.header;
            header[..4].copy_from_slice(b"XXXX");
            debug_assert_ne!(header[..4], FRAME_MAGIC);
            frame.header = header;
            Applied::Frames(vec![frame.encode()])
        }
        StoredMutation::MalformedMetadata => {
            frame.set_body(b"{\"type\":\"result\"}".to_vec(), Vec::new());
            Applied::Frames(vec![frame.encode()])
        }
        StoredMutation::StaleRevision => {
            let mut fields = fields.unwrap_or(Value::Null);
            if let Some(revision) = fields.get_mut("basis_revision") {
                if let Some(number) = revision.get("number").and_then(Value::as_u64) {
                    revision["number"] = Value::from(number.saturating_add(1));
                }
                revision["revision_token"] =
                    Value::from("00000000000000000000000000000000".to_owned());
            }
            let attachments = Zeroizing::new(std::mem::take(&mut *frame.attachments));
            frame.set_sensitive_body(
                Zeroizing::new(serde_json::to_vec(&fields).unwrap_or_default()),
                attachments,
            );
            Applied::Frames(vec![frame.encode()])
        }
        StoredMutation::ElevateFlow => {
            let mut fields = fields.unwrap_or(Value::Null);
            if fields.get("flow").is_some() {
                fields["flow"] = Value::from("allow_terminal");
            }
            let attachments = Zeroizing::new(std::mem::take(&mut *frame.attachments));
            frame.set_sensitive_body(
                Zeroizing::new(serde_json::to_vec(&fields).unwrap_or_default()),
                attachments,
            );
            Applied::Frames(vec![frame.encode()])
        }
        StoredMutation::Hold(duration) => Applied::Hold(frame.encode(), duration),
        StoredMutation::Sever => Applied::Sever(Zeroizing::new(Vec::new())),
    }
}

struct QueuedFrame {
    bytes: Zeroizing<Vec<u8>>,
    written: usize,
}

impl QueuedFrame {
    fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self { bytes, written: 0 }
    }

    fn remaining(&self) -> &[u8] {
        &self.bytes[self.written..]
    }

    fn consume(&mut self, amount: usize) {
        let end = self.written.saturating_add(amount).min(self.bytes.len());
        self.bytes[self.written..end].fill(0);
        self.written = end;
    }

    fn is_complete(&self) -> bool {
        self.written == self.bytes.len()
    }
}

struct HeldFrame {
    bytes: Zeroizing<Vec<u8>>,
    sleep: Pin<Box<Sleep>>,
}

/// Transport wrapper that applies wire faults to outgoing frames.
pub struct FaultStream<S> {
    inner: S,
    controller: FaultController,
    assembly: Zeroizing<Vec<u8>>,
    out: VecDeque<QueuedFrame>,
    held: Vec<HeldFrame>,
    sever_after_flush: bool,
    severed: bool,
    read_waker: Option<Waker>,
}

impl<S> FaultStream<S> {
    /// Wraps `inner`.
    pub fn new(inner: S, controller: FaultController) -> Self {
        Self {
            inner,
            controller,
            assembly: Zeroizing::new(Vec::new()),
            out: VecDeque::new(),
            held: Vec::new(),
            sever_after_flush: false,
            severed: false,
            read_waker: None,
        }
    }

    /// Reports whether a fault severed this stream.
    #[must_use]
    pub const fn is_severed(&self) -> bool {
        self.severed
    }

    fn sever(&mut self) {
        self.severed = true;
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
    }

    /// Returns the controller.
    #[must_use]
    pub fn controller(&self) -> &FaultController {
        &self.controller
    }

    fn frame_len(bytes: &[u8]) -> Option<usize> {
        if bytes.len() < FRAME_HEADER_LEN || bytes[..4] != FRAME_MAGIC {
            return None;
        }
        let metadata = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
        let attachments = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]) as usize;
        Some(FRAME_HEADER_LEN + metadata + attachments)
    }

    fn process_assembly(&mut self) {
        loop {
            if self.assembly.len() >= FRAME_HEADER_LEN && self.assembly[..4] != FRAME_MAGIC {
                // Not a frame boundary we recognize; pass the bytes through.
                let bytes = std::mem::take(&mut *self.assembly);
                self.out.push_back(QueuedFrame::new(Zeroizing::new(bytes)));
                return;
            }
            let Some(total) = Self::frame_len(&self.assembly) else {
                return;
            };
            if self.assembly.len() < total {
                return;
            }
            let remainder = self.assembly.split_off(total);
            let bytes = Zeroizing::new(std::mem::replace(&mut *self.assembly, remainder));
            let mut header = [0_u8; FRAME_HEADER_LEN];
            header.copy_from_slice(&bytes[..FRAME_HEADER_LEN]);
            let metadata_len =
                u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
            let mut frame = OutgoingFrame {
                header,
                metadata: Zeroizing::new(
                    bytes[FRAME_HEADER_LEN..FRAME_HEADER_LEN + metadata_len].to_vec(),
                ),
                attachments: Zeroizing::new(bytes[FRAME_HEADER_LEN + metadata_len..].to_vec()),
            };
            let fields = frame.top_level_fields();
            let applied =
                if let Some(mutation) = self.controller.take_armed(&frame, fields.as_ref()) {
                    apply_armed(&mut frame, fields, mutation)
                } else if let Some(effect) = self.controller.take_static(&frame, fields.as_ref()) {
                    apply_static(&mut frame, effect)
                } else {
                    Applied::Frames(vec![frame.encode()])
                };
            match applied {
                Applied::Frames(frames) => {
                    for frame in frames {
                        self.out.push_back(QueuedFrame::new(frame));
                    }
                }
                Applied::Hold(bytes, duration) => {
                    if self.held.len() >= MAX_HELD_FRAMES {
                        self.sever_after_flush = true;
                        return;
                    }
                    let deadline = Instant::now()
                        .checked_add(duration)
                        .unwrap_or_else(Instant::now);
                    self.held.push(HeldFrame {
                        bytes,
                        sleep: Box::pin(tokio::time::sleep_until(deadline)),
                    });
                }
                Applied::Sever(bytes) => {
                    self.out.push_back(QueuedFrame::new(bytes));
                    self.sever_after_flush = true;
                    return;
                }
            }
        }
    }
}

impl<S> FaultStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_drain(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let mut index = 0;
            while index < self.held.len() {
                if self.held[index].sleep.as_mut().poll(context).is_ready() {
                    let held = self.held.swap_remove(index);
                    self.out.push_back(QueuedFrame::new(held.bytes));
                } else {
                    index += 1;
                }
            }
            if self.out.is_empty() {
                if self.sever_after_flush {
                    self.sever_after_flush = false;
                    self.sever();
                }
                return Poll::Ready(Ok(()));
            }
            let Some(front) = self.out.front_mut() else {
                continue;
            };
            match Pin::new(&mut self.inner).poll_write(context, front.remaining()) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(written)) => {
                    front.consume(written);
                    if front.is_complete() {
                        self.out.pop_front();
                    }
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S> AsyncRead for FaultStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.severed {
            return Poll::Ready(Ok(()));
        }
        if let Poll::Ready(Err(error)) = self.poll_drain(context) {
            return Poll::Ready(Err(error));
        }
        self.read_waker = Some(context.waker().clone());
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<S> AsyncWrite for FaultStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.severed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        self.assembly.extend_from_slice(buffer);
        self.process_assembly();
        match self.poll_drain(context) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(buffer.len())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.severed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        match self.poll_drain(context) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(context),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.severed {
            match self.poll_drain(context) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}
