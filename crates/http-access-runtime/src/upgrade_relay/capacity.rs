//! Bounded forwarding after an explicit capacity skip.

use flate2::FlushDecompress;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use super::{
    CLOSE_TRY_AGAIN_LATER, ChargedDecompress, ControlBuffer, ControlRelay, DEFLATE_TAIL,
    DownstreamResourceClose, FrameHeader, LogicalMessageLimits, MessageProcessingDirection, OpCode,
    ParkedFrame, ParkedPayload, PeerDirectionEnd, PeerWriterCommand, PendingMessage,
    ProcessedBoundary, RelayProtocolError, SERVER_SOURCE_POLICY_CANCELLED, SERVER_SOURCE_TRUNCATED,
    WebSocketDirection, WebSocketNegotiation, WireBufferPool, next_processed_boundary,
    notify_peer_direction_end, read_control_frame_payload, read_frame_header_after_start,
    read_frame_start, validate_close_payload, write_close,
};

#[cfg(test)]
use super::{
    CLOSE_POLICY_VIOLATION, PreflightSyntheticBatch, ProtectedMessageAdmission,
    UpgradeAdmissionDenial, UpgradeAdmissionObserver, UpgradeMessageAccounting,
    UpgradeResourceAdmission, UpgradeSyntheticAfter, WEBSOCKET_INFLATE_STATE_BYTES, WireBytes,
    apply_mask,
};
#[cfg(test)]
use flate2::Decompress;
#[cfg(test)]
use std::{sync::Mutex, time::Duration};

#[allow(clippy::too_many_arguments)]
async fn write_capacity_frame<Writer: AsyncWrite + Unpin>(
    writer: &mut Writer,
    payload: &[u8],
    fin: bool,
    compressed: bool,
    opcode: OpCode,
    masked: bool,
) -> Result<(), RelayProtocolError> {
    let mut header = [0_u8; 14];
    header[0] = (u8::from(fin) << 7) | (u8::from(compressed) << 6) | opcode.value();
    let mask_bit = if masked { 0x80 } else { 0 };
    let mut len = if payload.len() < 126 {
        header[1] = mask_bit | u8::try_from(payload.len()).expect("short length");
        2
    } else if let Ok(length) = u16::try_from(payload.len()) {
        header[1] = mask_bit | 0x7e;
        header[2..4].copy_from_slice(&length.to_be_bytes());
        4
    } else {
        header[1] = mask_bit | 0x7f;
        header[2..10].copy_from_slice(
            &u64::try_from(payload.len())
                .expect("payload length")
                .to_be_bytes(),
        );
        10
    };
    let mask = rand::random::<[u8; 4]>();
    if masked {
        header[len..len + 4].copy_from_slice(&mask);
        len += 4;
    }
    writer.write_all(&header[..len]).await.map_err(|_| {
        if masked {
            RelayProtocolError::Io
        } else {
            RelayProtocolError::DownstreamPublication
        }
    })?;
    let mut scratch = Zeroizing::new([0_u8; 4096]);
    for (chunk_index, chunk) in payload.chunks(scratch.len()).enumerate() {
        scratch[..chunk.len()].copy_from_slice(chunk);
        if masked {
            for (index, byte) in scratch[..chunk.len()].iter_mut().enumerate() {
                *byte ^= mask[(chunk_index * 4096 + index) % 4];
            }
        }
        writer
            .write_all(&scratch[..chunk.len()])
            .await
            .map_err(|_| {
                if masked {
                    RelayProtocolError::Io
                } else {
                    RelayProtocolError::DownstreamPublication
                }
            })?;
    }
    writer.flush().await.map_err(|_| {
        if masked {
            RelayProtocolError::Io
        } else {
            RelayProtocolError::DownstreamPublication
        }
    })
}

#[derive(Default)]
struct CapacityUtf8 {
    pending: [u8; 4],
    len: usize,
}

impl CapacityUtf8 {
    fn push(&mut self, mut bytes: &[u8]) -> Result<(), RelayProtocolError> {
        while self.len > 0 && !bytes.is_empty() {
            self.pending[self.len] = bytes[0];
            self.len += 1;
            bytes = &bytes[1..];
            match std::str::from_utf8(&self.pending[..self.len]) {
                Ok(_) => self.len = 0,
                Err(error) if error.error_len().is_none() && self.len < 4 => {}
                Err(_) => return Err(RelayProtocolError::InvalidText),
            }
        }
        if self.len == 0 {
            match std::str::from_utf8(bytes) {
                Ok(_) => {}
                Err(error) if error.error_len().is_none() => {
                    let tail = &bytes[error.valid_up_to()..];
                    self.pending[..tail.len()].copy_from_slice(tail);
                    self.len = tail.len();
                }
                Err(_) => return Err(RelayProtocolError::InvalidText),
            }
        }
        Ok(())
    }

    fn finish(&self) -> Result<(), RelayProtocolError> {
        if self.len == 0 {
            Ok(())
        } else {
            Err(RelayProtocolError::InvalidText)
        }
    }
}

struct CapacityMessageValidator {
    decoder: Option<ChargedDecompress>,
    utf8: Option<CapacityUtf8>,
    decoded: usize,
    limit: usize,
}

impl CapacityMessageValidator {
    fn push(&mut self, mut bytes: &[u8], flush: FlushDecompress) -> Result<(), RelayProtocolError> {
        let Some(decoder) = self.decoder.as_mut() else {
            self.decoded = self
                .decoded
                .checked_add(bytes.len())
                .ok_or(RelayProtocolError::MessageTooLarge)?;
            if self.decoded > self.limit {
                return Err(RelayProtocolError::MessageTooLarge);
            }
            if let Some(utf8) = self.utf8.as_mut() {
                utf8.push(bytes)?;
            }
            return Ok(());
        };
        let mut output = Zeroizing::new([0_u8; 8192]);
        loop {
            let input_before = decoder.total_in();
            let output_before = decoder.total_out();
            decoder
                .decompress(bytes, &mut output[..], flush)
                .map_err(|_| RelayProtocolError::Compression)?;
            let consumed = usize::try_from(decoder.total_in() - input_before)
                .map_err(|_| RelayProtocolError::Compression)?;
            let produced = usize::try_from(decoder.total_out() - output_before)
                .map_err(|_| RelayProtocolError::Compression)?;
            self.decoded = self
                .decoded
                .checked_add(produced)
                .ok_or(RelayProtocolError::MessageTooLarge)?;
            if self.decoded > self.limit {
                return Err(RelayProtocolError::MessageTooLarge);
            }
            if let Some(utf8) = self.utf8.as_mut() {
                utf8.push(&output[..produced])?;
            }
            bytes = &bytes[consumed..];
            if consumed == 0 && produced == 0 {
                return if bytes.is_empty() {
                    Ok(())
                } else {
                    Err(RelayProtocolError::Compression)
                };
            }
            if bytes.is_empty() && produced < output.len() {
                return Ok(());
            }
        }
    }

    fn finish(&mut self) -> Result<(), RelayProtocolError> {
        if self.decoder.is_some() {
            self.push(&DEFLATE_TAIL, FlushDecompress::Sync)?;
        }
        if let Some(utf8) = self.utf8.as_ref() {
            utf8.finish()?;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) async fn relay_capacity_message<
    Reader: AsyncRead + Unpin,
    Writer: AsyncWrite + Unpin,
>(
    reader: &mut Reader,
    writer: &mut Writer,
    mut header: FrameHeader,
    prefix: Option<PendingMessage>,
    mut prefetched: Option<ParkedPayload>,
    parked: &mut VecDeque<ParkedFrame>,
    limits: LogicalMessageLimits,
    extensions: WebSocketNegotiation,
    direction: WebSocketDirection,
    wire: &Arc<WireBufferPool>,
    control: &mut ControlBuffer,
    mut processing: Option<&mut MessageProcessingDirection>,
    deferred: &mut Option<PeerWriterCommand>,
) -> Result<(), RelayProtocolError> {
    if header.rsv2 || header.rsv3 {
        return Err(RelayProtocolError::Protocol);
    }
    if header.payload_len > limits.frame {
        return Err(RelayProtocolError::FrameTooLarge);
    }
    let (opcode, compressed, mut encoded) = if let Some(prefix) = prefix.as_ref() {
        if header.opcode != OpCode::Continuation || header.compressed {
            return Err(RelayProtocolError::Protocol);
        }
        (prefix.opcode, prefix.compressed, prefix.payload.len())
    } else {
        if !header.opcode.is_data() {
            return Err(RelayProtocolError::Protocol);
        }
        (header.opcode, header.compressed, 0)
    };
    if compressed && (!extensions.permessage_deflate || extensions.context_takeover(direction)) {
        return Err(RelayProtocolError::Compression);
    }
    let mut validator = CapacityMessageValidator {
        decoder: if compressed {
            Some(wire.capacity_decompress(direction)?)
        } else {
            None
        },
        utf8: (opcode == OpCode::Text).then(CapacityUtf8::default),
        decoded: 0,
        limit: limits.message,
    };
    let mut first = true;
    if let Some(prefix) = prefix {
        if encoded > limits.message {
            return Err(RelayProtocolError::MessageTooLarge);
        }
        for chunk in prefix.payload.chunks(limits.frame.clamp(1, 8192)) {
            validator.push(chunk, FlushDecompress::None)?;
            write_capacity_frame(
                writer,
                chunk,
                false,
                first && compressed,
                if first { opcode } else { OpCode::Continuation },
                direction.writes_masked(),
            )
            .await?;
            first = false;
        }
        // Dropping prefix releases its existing screening allocation before reading more.
    }
    let mut scratch = Zeroizing::new([0_u8; 8192]);
    loop {
        if header.rsv2 || header.rsv3 || header.payload_len > limits.frame {
            return Err(RelayProtocolError::Protocol);
        }
        encoded = encoded
            .checked_add(header.payload_len)
            .ok_or(RelayProtocolError::MessageTooLarge)?;
        if encoded > limits.message {
            return Err(RelayProtocolError::MessageTooLarge);
        }
        let parked_unmasked = prefetched.as_ref().is_some_and(ParkedPayload::is_filled);
        if let Some(parked) = prefetched.as_ref()
            && (parked.bytes.len() != header.payload_len || parked.filled > header.payload_len)
        {
            return Err(RelayProtocolError::Protocol);
        }
        let mut offset = 0;
        while offset < header.payload_len {
            let len = (header.payload_len - offset).min(scratch.len());
            let copied = prefetched
                .as_ref()
                .map_or(0, |parked| parked.filled.saturating_sub(offset).min(len));
            if let Some(parked) = prefetched.as_ref() {
                scratch[..copied].copy_from_slice(&parked.bytes[offset..offset + copied]);
            }
            reader
                .read_exact(&mut scratch[copied..len])
                .await
                .map_err(|_| RelayProtocolError::Io)?;
            if !parked_unmasked && let Some(mask) = header.mask {
                for (index, byte) in scratch[..len].iter_mut().enumerate() {
                    *byte ^= mask[(offset + index) % 4];
                }
            }
            validator.push(&scratch[..len], FlushDecompress::None)?;
            offset += len;
            let final_chunk = header.fin && offset == header.payload_len;
            if final_chunk {
                validator.finish()?;
            }
            write_capacity_frame(
                writer,
                &scratch[..len],
                final_chunk,
                first && compressed,
                if first { opcode } else { OpCode::Continuation },
                direction.writes_masked(),
            )
            .await?;
            first = false;
        }
        if header.payload_len == 0 && header.fin {
            validator.finish()?;
            write_capacity_frame(
                writer,
                &[],
                true,
                first && compressed,
                if first { opcode } else { OpCode::Continuation },
                direction.writes_masked(),
            )
            .await?;
        }
        prefetched = None;
        if header.fin {
            return Ok(());
        }
        loop {
            if let Some(next) = parked.pop_front() {
                header = next.header;
                prefetched = next.payload;
            } else {
                let start = match processing.as_deref_mut() {
                    Some(MessageProcessingDirection::Client { incoming, .. }) => {
                        capacity_next_frame_start(
                            reader, writer, incoming, &mut None, deferred, direction,
                        )
                        .await
                    }
                    Some(MessageProcessingDirection::Server {
                        incoming,
                        resource_close,
                        ..
                    }) => {
                        capacity_next_frame_start(
                            reader,
                            writer,
                            incoming,
                            resource_close,
                            deferred,
                            direction,
                        )
                        .await
                    }
                    None => read_frame_start(reader).await,
                };
                if let Err(error) = start
                    && let Some(processing) = processing.as_ref()
                {
                    if matches!(
                        error,
                        RelayProtocolError::PeerClosed | RelayProtocolError::PolicyClosed
                    ) {
                        processing.set_server_source_outcome(SERVER_SOURCE_POLICY_CANCELLED);
                    } else {
                        processing.note_server_source_error(error);
                    }
                }
                let start = start?.ok_or(RelayProtocolError::Io)?;
                header = read_frame_header_after_start(
                    reader,
                    start,
                    direction.reads_masked(),
                    limits.frame,
                )
                .await?;
            }
            if header.rsv2 || header.rsv3 || header.compressed {
                return Err(RelayProtocolError::Protocol);
            }
            if header.opcode.is_control() {
                if !header.fin || header.payload_len > 125 {
                    return Err(RelayProtocolError::Protocol);
                }
                let control_opcode = read_control_frame_payload(reader, header, control).await?;
                validate_close_payload(control_opcode, control.payload(), direction)?;
                write_capacity_frame(
                    writer,
                    control.payload(),
                    true,
                    false,
                    control_opcode,
                    direction.writes_masked(),
                )
                .await?;
                if control_opcode == OpCode::Close {
                    if let Some(processing) = processing.as_ref() {
                        processing.set_server_source_outcome(SERVER_SOURCE_TRUNCATED);
                    }
                    notify_peer_direction_end(processing.as_deref(), PeerDirectionEnd::CloseFrame)
                        .await;
                    return Err(RelayProtocolError::PeerClosed);
                }
            } else {
                if header.opcode != OpCode::Continuation {
                    return Err(RelayProtocolError::Protocol);
                }
                break;
            }
        }
    }
}

pub(super) async fn relay_capacity_control<
    Reader: AsyncRead + Unpin,
    Writer: AsyncWrite + Unpin,
>(
    reader: &mut Reader,
    writer: &mut Writer,
    header: FrameHeader,
    control: &mut ControlBuffer,
    direction: WebSocketDirection,
) -> Result<ControlRelay, RelayProtocolError> {
    if !header.fin
        || header.compressed
        || header.rsv2
        || header.rsv3
        || !header.opcode.is_control()
        || header.payload_len > 125
    {
        return Err(RelayProtocolError::Protocol);
    }
    let opcode = read_control_frame_payload(reader, header, control).await?;
    write_capacity_control(writer, control.payload(), opcode, direction).await
}

pub(super) async fn write_capacity_control<Writer: AsyncWrite + Unpin>(
    writer: &mut Writer,
    payload: &[u8],
    opcode: OpCode,
    direction: WebSocketDirection,
) -> Result<ControlRelay, RelayProtocolError> {
    if !opcode.is_control() || payload.len() > 125 {
        return Err(RelayProtocolError::Protocol);
    }
    validate_close_payload(opcode, payload, direction)?;
    write_capacity_frame(
        writer,
        payload,
        true,
        false,
        opcode,
        direction.writes_masked(),
    )
    .await?;
    Ok(if opcode == OpCode::Close {
        ControlRelay::Closed
    } else {
        ControlRelay::Continue
    })
}

#[cfg(test)]
mod capacity_helper_tests {
    use super::*;

    #[test]
    fn utf8_accepts_split_codepoints_and_rejects_invalid_or_truncated_text() {
        let text = "hello 🦀 é".as_bytes();
        for split in 0..=text.len() {
            let mut validator = CapacityUtf8::default();
            validator.push(&text[..split]).unwrap();
            validator.push(&text[split..]).unwrap();
            validator.finish().unwrap();
        }
        let mut validator = CapacityUtf8::default();
        validator.push(&[0xf0, 0x9f]).unwrap();
        assert_eq!(validator.finish(), Err(RelayProtocolError::InvalidText));
        assert_eq!(validator.push(b"x"), Err(RelayProtocolError::InvalidText));
    }

    #[test]
    fn decoded_limit_is_cumulative_without_storing_payload() {
        let mut validator = CapacityMessageValidator {
            decoder: None,
            utf8: Some(CapacityUtf8::default()),
            decoded: 0,
            limit: 5,
        };
        validator.push(b"hello", FlushDecompress::None).unwrap();
        assert_eq!(
            validator.push(b"!", FlushDecompress::None),
            Err(RelayProtocolError::MessageTooLarge)
        );
    }

    #[tokio::test]
    async fn bounded_writer_preserves_masking_across_chunk_boundaries() {
        let payload = vec![0x5a; 20001];
        let mut output = Vec::new();
        write_capacity_frame(&mut output, &payload, true, true, OpCode::Binary, true)
            .await
            .unwrap();
        assert_eq!(output[0], 0xc2);
        assert_eq!(output[1], 0xfe);
        assert_eq!(u16::from_be_bytes([output[2], output[3]]), 20001);
        let mask: [u8; 4] = output[4..8].try_into().unwrap();
        apply_mask(&mut output[8..], mask);
        assert_eq!(&output[8..], payload);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn publish_capacity_payload<Writer: AsyncWrite + Unpin>(
    writer: &mut Writer,
    payload: &[u8],
    opcode: OpCode,
    compressed: bool,
    limits: LogicalMessageLimits,
    direction: WebSocketDirection,
    wire: &Arc<WireBufferPool>,
) -> Result<(), RelayProtocolError> {
    if !opcode.is_data() {
        return Err(RelayProtocolError::Protocol);
    }
    if payload.len() > limits.message {
        return Err(RelayProtocolError::MessageTooLarge);
    }
    let mut validator = CapacityMessageValidator {
        decoder: if compressed {
            Some(wire.capacity_decompress(direction)?)
        } else {
            None
        },
        utf8: (opcode == OpCode::Text).then(CapacityUtf8::default),
        decoded: 0,
        limit: limits.message,
    };
    validator.push(payload, FlushDecompress::None)?;
    validator.finish()?;
    drop(validator);
    if payload.is_empty() {
        return write_capacity_frame(
            writer,
            payload,
            true,
            compressed,
            opcode,
            direction.writes_masked(),
        )
        .await;
    }
    let mut consumed = 0;
    for chunk in payload.chunks(limits.frame.clamp(1, 8192)) {
        let first = consumed == 0;
        consumed += chunk.len();
        write_capacity_frame(
            writer,
            chunk,
            consumed == payload.len(),
            first && compressed,
            if first { opcode } else { OpCode::Continuation },
            direction.writes_masked(),
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod capacity_relay_tests {
    use super::*;

    struct NoScreeningAllocation;
    impl UpgradeResourceAdmission for NoScreeningAllocation {
        fn try_acquire_upgrade(&self) -> Result<Box<dyn Send>, UpgradeAdmissionDenial> {
            panic!("fallback must reuse connection authority")
        }
        fn try_begin_protected_message(
            &self,
        ) -> Result<Box<dyn UpgradeMessageAccounting>, UpgradeAdmissionDenial> {
            panic!("fallback must not reacquire screening capacity")
        }
    }
    impl UpgradeAdmissionObserver for NoScreeningAllocation {
        fn admission_denied(&self, _: UpgradeAdmissionDenial) {}
    }
    fn pool() -> Arc<WireBufferPool> {
        Arc::new(WireBufferPool {
            matcher_scratch_bytes: 0,
            matcher_scratch: Mutex::new(None),
            codec_bytes: WEBSOCKET_INFLATE_STATE_BYTES * 3,
            codec: Mutex::new(Some(Decompress::new(false))),
            capacity_codecs: std::array::from_fn(|_| Mutex::new(Some(Decompress::new(false)))),
            resources: Arc::new(NoScreeningAllocation),
            observer: Arc::new(NoScreeningAllocation),
        })
    }

    #[test]
    fn both_directions_keep_independent_fixed_codecs_and_release_on_cancellation() {
        let wire = pool();
        let client = wire
            .capacity_decompress(WebSocketDirection::ClientToUpstream)
            .unwrap();
        let server = wire
            .capacity_decompress(WebSocketDirection::UpstreamToClient)
            .unwrap();
        let ordinary = wire.charged_decompress().unwrap();
        assert!(
            wire.capacity_decompress(WebSocketDirection::ClientToUpstream)
                .is_err()
        );
        assert!(
            wire.capacity_decompress(WebSocketDirection::UpstreamToClient)
                .is_err()
        );
        drop((client, server, ordinary));
        let client = wire
            .capacity_decompress(WebSocketDirection::ClientToUpstream)
            .unwrap();
        let server = wire
            .capacity_decompress(WebSocketDirection::UpstreamToClient)
            .unwrap();
        assert_eq!(client.total_in(), 0);
        assert_eq!(server.total_out(), 0);
        assert!(wire.charged_decompress().is_ok());
    }

    async fn bypass(
        input: &[u8],
        limit: usize,
        compressed: bool,
    ) -> (Result<(), RelayProtocolError>, Vec<u8>) {
        let mut reader = input;
        let first = read_frame_start(&mut reader).await.unwrap().unwrap();
        let header = read_frame_header_after_start(&mut reader, first, false, limit)
            .await
            .unwrap();
        let mut output = Vec::new();
        let result = relay_capacity_message(
            &mut reader,
            &mut output,
            header,
            None,
            None,
            &mut VecDeque::new(),
            LogicalMessageLimits {
                frame: limit,
                message: limit,
            },
            WebSocketNegotiation {
                permessage_deflate: compressed,
                ..WebSocketNegotiation::default()
            },
            WebSocketDirection::UpstreamToClient,
            &pool(),
            &mut ControlBuffer(Zeroizing::new(Vec::with_capacity(125))),
            None,
            &mut None,
        )
        .await;
        (result, output)
    }

    async fn frames(mut bytes: &[u8]) -> Vec<(bool, bool, OpCode, Vec<u8>)> {
        let mut frames = Vec::new();
        while let Some(first) = read_frame_start(&mut bytes).await.unwrap() {
            let header = read_frame_header_after_start(&mut bytes, first, false, usize::MAX)
                .await
                .unwrap();
            let mut payload = vec![0; header.payload_len];
            bytes.read_exact(&mut payload).await.unwrap();
            frames.push((header.fin, header.compressed, header.opcode, payload));
        }
        frames
    }

    #[tokio::test]
    async fn capacity_relay_validates_fragmented_text_and_relays_interleaved_ping() {
        let mut input = Vec::new();
        write_capacity_frame(&mut input, b"hel", false, false, OpCode::Text, false)
            .await
            .unwrap();
        write_capacity_frame(&mut input, b"ping", true, false, OpCode::Ping, false)
            .await
            .unwrap();
        write_capacity_frame(&mut input, b"lo", true, false, OpCode::Continuation, false)
            .await
            .unwrap();
        let (result, output) = bypass(&input, 32, false).await;
        result.unwrap();
        assert_eq!(output, input);
        let mut invalid = Vec::new();
        write_capacity_frame(&mut invalid, &[0xf0], false, false, OpCode::Text, false)
            .await
            .unwrap();
        write_capacity_frame(
            &mut invalid,
            b"bad",
            true,
            false,
            OpCode::Continuation,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            bypass(&invalid, 32, false).await.0,
            Err(RelayProtocolError::InvalidText)
        );
    }

    #[tokio::test]
    async fn capacity_relay_bounds_inflated_text_without_screening_allocations() {
        let payload = vec![b'a'; 20000];
        let mut compressor = flate2::Compress::new(flate2::Compression::fast(), false);
        let mut compressed = vec![0; 21000];
        compressor
            .compress(&payload, &mut compressed, flate2::FlushCompress::Sync)
            .unwrap();
        compressed.truncate(usize::try_from(compressor.total_out()).unwrap() - DEFLATE_TAIL.len());
        let mut input = Vec::new();
        let split = compressed.len() / 2;
        write_capacity_frame(
            &mut input,
            &compressed[..split],
            false,
            true,
            OpCode::Text,
            false,
        )
        .await
        .unwrap();
        write_capacity_frame(
            &mut input,
            &compressed[split..],
            true,
            false,
            OpCode::Continuation,
            false,
        )
        .await
        .unwrap();
        let (result, output) = bypass(&input, 20000, true).await;
        result.unwrap();
        let frames = frames(&output).await;
        assert!(frames[0].1);
        assert_eq!(
            frames
                .iter()
                .flat_map(|frame| frame.3.clone())
                .collect::<Vec<_>>(),
            compressed
        );
        assert_eq!(
            bypass(&input, 19999, true).await.0,
            Err(RelayProtocolError::MessageTooLarge)
        );
    }

    #[tokio::test]
    async fn retained_payload_is_checked_before_publication_and_reframed() {
        let mut output = Vec::new();
        let limits = LogicalMessageLimits {
            frame: 4,
            message: 100,
        };
        publish_capacity_payload(
            &mut output,
            b"hello world",
            OpCode::Text,
            false,
            limits,
            WebSocketDirection::UpstreamToClient,
            &pool(),
        )
        .await
        .unwrap();
        let frames = frames(&output).await;
        assert_eq!(frames.len(), 3);
        assert!(frames.iter().all(|frame| frame.3.len() <= 4));
        assert_eq!(frames[0].2, OpCode::Text);
        assert_eq!(frames[2].2, OpCode::Continuation);
        assert!(frames[2].0);
        output.clear();
        assert_eq!(
            publish_capacity_payload(
                &mut output,
                &[0xff],
                OpCode::Text,
                false,
                limits,
                WebSocketDirection::UpstreamToClient,
                &pool()
            )
            .await,
            Err(RelayProtocolError::InvalidText)
        );
        assert_eq!(output, [] as [u8; 0]);
    }
}

#[cfg(test)]
mod capacity_parked_tests {
    use super::*;

    struct ExistingAllocation;
    impl UpgradeMessageAccounting for ExistingAllocation {
        fn try_charge(&self, _: usize) -> Result<(), UpgradeAdmissionDenial> {
            Ok(())
        }
        fn release(&self, _: usize) {}
    }
    impl UpgradeAdmissionObserver for ExistingAllocation {
        fn admission_denied(&self, _: UpgradeAdmissionDenial) {}
    }
    impl UpgradeResourceAdmission for ExistingAllocation {
        fn try_acquire_upgrade(&self) -> Result<Box<dyn Send>, UpgradeAdmissionDenial> {
            panic!("unexpected upgrade admission")
        }
        fn try_begin_protected_message(
            &self,
        ) -> Result<Box<dyn UpgradeMessageAccounting>, UpgradeAdmissionDenial> {
            panic!("unexpected screening admission")
        }
    }
    fn pool() -> Arc<WireBufferPool> {
        Arc::new(WireBufferPool {
            matcher_scratch_bytes: 0,
            matcher_scratch: Mutex::new(None),
            codec_bytes: 0,
            codec: Mutex::new(None),
            capacity_codecs: std::array::from_fn(|_| Mutex::new(None)),
            resources: Arc::new(ExistingAllocation),
            observer: Arc::new(ExistingAllocation),
        })
    }
    pub(super) fn parked(
        payload: &[u8],
        filled: usize,
        mask: [u8; 4],
        opcode: OpCode,
        fin: bool,
    ) -> ParkedFrame {
        let admission = ProtectedMessageAdmission {
            accounting: Arc::new(ExistingAllocation),
            observer: Arc::new(ExistingAllocation),
        };
        let mut bytes = WireBytes::allocate(payload.len(), &admission).unwrap();
        bytes[..filled].copy_from_slice(&payload[..filled]);
        if filled != payload.len() {
            apply_mask(&mut bytes[..filled], mask);
        }
        ParkedFrame {
            header: FrameHeader {
                fin,
                compressed: false,
                rsv2: false,
                rsv3: false,
                opcode,
                payload_len: payload.len(),
                mask: Some(mask),
            },
            payload: Some(ParkedPayload {
                bytes,
                filled,
                mask: Some(mask),
                admission,
            }),
        }
    }

    #[tokio::test]
    async fn partial_parked_payload_resumes_mask_at_original_offset() {
        let mask = [1, 3, 5, 7];
        let payload = b"hello world";
        let mut remaining = payload.to_vec();
        apply_mask(&mut remaining, mask);
        let mut reader = &remaining[3..];
        let first = parked(payload, 3, mask, OpCode::Text, true);
        let mut output = Vec::new();
        relay_capacity_message(
            &mut reader,
            &mut output,
            first.header,
            None,
            first.payload,
            &mut VecDeque::new(),
            LogicalMessageLimits {
                frame: 32,
                message: 32,
            },
            WebSocketNegotiation::default(),
            WebSocketDirection::ClientToUpstream,
            &pool(),
            &mut ControlBuffer(Zeroizing::new(Vec::with_capacity(125))),
            None,
            &mut None,
        )
        .await
        .unwrap();
        assert_eq!(reader, b"");
        let output_mask: [u8; 4] = output[2..6].try_into().unwrap();
        apply_mask(&mut output[6..], output_mask);
        assert_eq!(&output[6..], payload);
    }

    #[tokio::test]
    async fn completed_parked_continuations_are_not_read_again_and_next_message_remains_queued() {
        let first = parked(b"hel", 3, [1, 2, 3, 4], OpCode::Text, false);
        let continuation = parked(b"lo", 2, [5, 6, 7, 8], OpCode::Continuation, true);
        let next = parked(b"next", 4, [1, 2, 3, 4], OpCode::Text, true);
        let mut queue = VecDeque::from([continuation, next]);
        let mut reader = &[][..];
        let mut output = Vec::new();
        relay_capacity_message(
            &mut reader,
            &mut output,
            first.header,
            None,
            first.payload,
            &mut queue,
            LogicalMessageLimits {
                frame: 32,
                message: 32,
            },
            WebSocketNegotiation::default(),
            WebSocketDirection::ClientToUpstream,
            &pool(),
            &mut ControlBuffer(Zeroizing::new(Vec::with_capacity(125))),
            None,
            &mut None,
        )
        .await
        .unwrap();
        assert_eq!(queue.len(), 1);
        assert_eq!(
            &*queue.front().unwrap().payload.as_ref().unwrap().bytes,
            b"next"
        );
        let mut reader = output.as_slice();
        let mut actual = Vec::new();
        while let Some(first) = read_frame_start(&mut reader).await.unwrap() {
            let header = read_frame_header_after_start(&mut reader, first, true, 32)
                .await
                .unwrap();
            let mut payload = vec![0; header.payload_len];
            reader.read_exact(&mut payload).await.unwrap();
            apply_mask(&mut payload, header.mask.unwrap());
            actual.extend_from_slice(&payload);
        }
        assert_eq!(actual, b"hello");
    }
}

/// Waits for a continuation without preventing coordinated close delivery.
/// Synthetic data remains deferred until the current logical message ends.
#[allow(clippy::too_many_arguments)]
async fn capacity_next_frame_start<Reader: AsyncRead + Unpin, Writer: AsyncWrite + Unpin>(
    reader: &mut Reader,
    writer: &mut Writer,
    incoming: &mut Option<tokio::sync::mpsc::Receiver<PeerWriterCommand>>,
    resource_close: &mut Option<tokio::sync::oneshot::Receiver<DownstreamResourceClose>>,
    deferred: &mut Option<PeerWriterCommand>,
    direction: WebSocketDirection,
) -> Result<Option<u8>, RelayProtocolError> {
    loop {
        match next_processed_boundary(reader, incoming, resource_close).await {
            ProcessedBoundary::HeaderStart(start) => return start,
            ProcessedBoundary::Command(Some(PeerWriterCommand::Close { code, completion })) => {
                let result = write_close(writer, direction.writes_masked(), code).await;
                let _ = completion.send(result);
                result?;
                return Err(RelayProtocolError::PeerClosed);
            }
            ProcessedBoundary::Command(Some(command @ PeerWriterCommand::Synthesize { .. })) => {
                if deferred.is_some() {
                    // The normal producer waits for completion of one batch before
                    // issuing another. Never turn a broken producer into a queue.
                    if let PeerWriterCommand::Synthesize { completion, .. } = command {
                        let _ = completion.send(Err(RelayProtocolError::InvalidDecision));
                    }
                    return Err(RelayProtocolError::InvalidDecision);
                }
                *deferred = Some(command);
            }
            ProcessedBoundary::Command(Some(PeerWriterCommand::DirectionEnded(_)) | None) => {
                *incoming = None;
            }
            ProcessedBoundary::ResourceClose(Ok(request)) => {
                let result =
                    write_close(writer, direction.writes_masked(), CLOSE_TRY_AGAIN_LATER).await;
                let _ = request.acknowledged.send(());
                result?;
                return Err(RelayProtocolError::PolicyClosed);
            }
            ProcessedBoundary::ResourceClose(Err(_)) => *resource_close = None,
            ProcessedBoundary::Parked(_) => return Err(RelayProtocolError::Protocol),
        }
    }
}

#[cfg(test)]
mod capacity_close_tests {
    use super::*;

    #[tokio::test]
    async fn stalled_fragment_boundary_services_peer_close_and_acknowledges_it() {
        let (mut reader, _source) = tokio::io::duplex(64);
        let (commands, incoming) = tokio::sync::mpsc::channel(1);
        let (completion, acknowledged) = tokio::sync::oneshot::channel();
        let mut incoming = Some(incoming);
        let mut resource_close = None;
        let mut output = Vec::new();
        let mut deferred = None;
        let wait = capacity_next_frame_start(
            &mut reader,
            &mut output,
            &mut incoming,
            &mut resource_close,
            &mut deferred,
            WebSocketDirection::UpstreamToClient,
        );
        let send = async {
            tokio::task::yield_now().await;
            commands
                .send(PeerWriterCommand::Close {
                    code: CLOSE_POLICY_VIOLATION,
                    completion,
                })
                .await
                .unwrap();
            acknowledged.await.unwrap().unwrap();
        };
        let (result, ()) =
            tokio::time::timeout(Duration::from_secs(1), async { tokio::join!(wait, send) })
                .await
                .unwrap();
        assert_eq!(result, Err(RelayProtocolError::PeerClosed));
        assert_eq!(output, [0x88, 2, 0x03, 0xf0]);
    }

    #[tokio::test]
    async fn stalled_fragment_boundary_services_resource_close_after_peer_half_close() {
        let (mut reader, _source) = tokio::io::duplex(64);
        let (commands, incoming) = tokio::sync::mpsc::channel(1);
        let (close, close_receiver) = tokio::sync::oneshot::channel();
        let (acknowledged, ack_receiver) = tokio::sync::oneshot::channel();
        commands
            .send(PeerWriterCommand::DirectionEnded(
                PeerDirectionEnd::ReadHalfClosed,
            ))
            .await
            .unwrap();
        let mut incoming = Some(incoming);
        let mut resource_close = Some(close_receiver);
        let mut output = Vec::new();
        let mut deferred = None;
        let wait = capacity_next_frame_start(
            &mut reader,
            &mut output,
            &mut incoming,
            &mut resource_close,
            &mut deferred,
            WebSocketDirection::UpstreamToClient,
        );
        let send = async {
            tokio::task::yield_now().await;
            assert!(close.send(DownstreamResourceClose { acknowledged }).is_ok());
            ack_receiver.await.unwrap();
        };
        let (result, ()) =
            tokio::time::timeout(Duration::from_secs(1), async { tokio::join!(wait, send) })
                .await
                .unwrap();
        assert_eq!(result, Err(RelayProtocolError::PolicyClosed));
        assert!(incoming.is_none());
        assert_eq!(output, [0x88, 2, 0x03, 0xf5]);
    }
    #[tokio::test]
    async fn synthetic_batch_is_deferred_but_does_not_hide_close_behind_it() {
        let messages = crate::UpgradeSyntheticMessages::new(
            vec![crate::UpgradeSyntheticMessage::text(b"synth".to_vec()).unwrap()],
            UpgradeSyntheticAfter::KeepOpen,
        )
        .unwrap();
        let payload = super::capacity_parked_tests::parked(b"synth", 5, [0; 4], OpCode::Text, true)
            .payload
            .unwrap()
            .bytes;
        let (synthetic_completion, mut synthetic_ack) = tokio::sync::oneshot::channel();
        let (close_completion, close_ack) = tokio::sync::oneshot::channel();
        let (commands, incoming) = tokio::sync::mpsc::channel(2);
        commands
            .send(PeerWriterCommand::Synthesize {
                batch: PreflightSyntheticBatch {
                    messages: Arc::new(messages),
                    payload,
                },
                parent_sequence: 0,
                completion: synthetic_completion,
            })
            .await
            .unwrap();
        commands
            .send(PeerWriterCommand::Close {
                code: CLOSE_POLICY_VIOLATION,
                completion: close_completion,
            })
            .await
            .unwrap();
        let (mut reader, _source) = tokio::io::duplex(64);
        let mut output = Vec::new();
        let mut deferred = None;
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            capacity_next_frame_start(
                &mut reader,
                &mut output,
                &mut Some(incoming),
                &mut None,
                &mut deferred,
                WebSocketDirection::UpstreamToClient,
            ),
        )
        .await
        .unwrap();
        assert_eq!(result, Err(RelayProtocolError::PeerClosed));
        close_ack.await.unwrap().unwrap();
        assert!(matches!(
            deferred,
            Some(PeerWriterCommand::Synthesize { .. })
        ));
        assert!(matches!(
            synthetic_ack.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(output, [0x88, 2, 0x03, 0xf0]);
    }
}
