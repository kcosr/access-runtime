use super::*;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, duplex};

const GOLDEN_VECTORS: &str = include_str!("../../../fixtures/access-rpc-session/vectors.json");

fn limits() -> SessionLimits {
    SessionLimits::new(64, 128, 160, 32).unwrap()
}

#[allow(clippy::unnecessary_wraps)]
fn id(value: u64) -> Option<CorrelationId> {
    Some(CorrelationId::new(value).unwrap())
}

fn invoke(metadata: &[u8], attachments: &[u8]) -> Frame {
    Frame::new(
        FrameKind::Invoke,
        Lane::Authorize,
        id(0x0102_0304_0506_0708),
        metadata.to_vec(),
        attachments.to_vec(),
        limits(),
    )
    .unwrap()
}

fn encode_frame(frame: &Frame) -> Vec<u8> {
    let mut bytes = frame.header().encode().to_vec();
    frame.expose_metadata(|metadata| bytes.extend_from_slice(metadata));
    frame.expose_attachments(|attachments| bytes.extend_from_slice(attachments));
    bytes
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut output, byte| {
        let _ = write!(output, "{byte:02x}");
        output
    })
}

/// Admission that counts calls, holds live permits, and can deny.
#[derive(Default)]
struct CountingAdmission {
    calls: Vec<FrameHeader>,
    live: Arc<AtomicUsize>,
    deny: Option<AdmissionDenied>,
}

struct Permit(Arc<AtomicUsize>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl FrameAdmission for CountingAdmission {
    type Permit = Permit;

    fn admit(&mut self, header: FrameHeader) -> Result<Permit, AdmissionDenied> {
        self.calls.push(header);
        if let Some(denied) = self.deny {
            return Err(denied);
        }
        self.live.fetch_add(1, Ordering::SeqCst);
        Ok(Permit(Arc::clone(&self.live)))
    }
}

struct GoldenVector {
    name: &'static str,
    kind: FrameKind,
    lane: Lane,
    correlation: u64,
    metadata: &'static [u8],
    attachments: &'static [u8],
    header: [u8; FRAME_HEADER_LEN],
}

const GOLDEN: [GoldenVector; 12] = [
    GoldenVector {
        name: "hello",
        kind: FrameKind::Hello,
        lane: Lane::Authorize,
        correlation: 0,
        metadata: b"{}",
        attachments: b"",
        header: [
            b'A', b'R', b'P', b'S', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0,
        ],
    },
    GoldenVector {
        name: "hello_ack",
        kind: FrameKind::HelloAck,
        lane: Lane::Observe,
        correlation: 0,
        metadata: b"{}",
        attachments: b"",
        header: [
            b'A', b'R', b'P', b'S', 2, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0,
        ],
    },
    GoldenVector {
        name: "invoke",
        kind: FrameKind::Invoke,
        lane: Lane::Authorize,
        correlation: 0x0102_0304_0506_0708,
        metadata: b"{}",
        attachments: b"abc",
        header: [
            b'A', b'R', b'P', b'S', 2, 3, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 2, 0, 0, 0, 3,
        ],
    },
    GoldenVector {
        name: "result",
        kind: FrameKind::Result,
        lane: Lane::Authorize,
        correlation: 0x0102_0304_0506_0708,
        metadata: b"{}",
        attachments: b"",
        header: [
            b'A', b'R', b'P', b'S', 2, 4, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 2, 0, 0, 0, 0,
        ],
    },
    GoldenVector {
        name: "cancel",
        kind: FrameKind::Cancel,
        lane: Lane::Authorize,
        correlation: 0x0102_0304_0506_0708,
        metadata: b"{}",
        attachments: b"",
        header: [
            b'A', b'R', b'P', b'S', 2, 5, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 2, 0, 0, 0, 0,
        ],
    },
    GoldenVector {
        name: "shutdown",
        kind: FrameKind::Shutdown,
        lane: Lane::Authorize,
        correlation: 0,
        metadata: b"{}",
        attachments: b"",
        header: [
            b'A', b'R', b'P', b'S', 2, 6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0,
        ],
    },
    GoldenVector {
        name: "ping",
        kind: FrameKind::Ping,
        lane: Lane::Observe,
        correlation: 0,
        metadata: b"",
        attachments: b"",
        header: [
            b'A', b'R', b'P', b'S', 2, 7, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    },
    GoldenVector {
        name: "pong",
        kind: FrameKind::Pong,
        lane: Lane::Observe,
        correlation: 0,
        metadata: b"",
        attachments: b"",
        header: [
            b'A', b'R', b'P', b'S', 2, 8, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    },
    GoldenVector {
        name: "finalize",
        kind: FrameKind::Finalize,
        lane: Lane::Authorize,
        correlation: 0xffff_ffff_ffff_ffff,
        metadata: b"{}",
        attachments: b"",
        header: [
            b'A', b'R', b'P', b'S', 2, 9, 1, 0, 255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 2,
            0, 0, 0, 0,
        ],
    },
    GoldenVector {
        name: "finalize_ack",
        kind: FrameKind::FinalizeAck,
        lane: Lane::Authorize,
        correlation: 0xffff_ffff_ffff_ffff,
        metadata: b"{}",
        attachments: b"",
        header: [
            b'A', b'R', b'P', b'S', 2, 10, 1, 0, 255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0,
            2, 0, 0, 0, 0,
        ],
    },
    GoldenVector {
        name: "shutdown_ack",
        kind: FrameKind::ShutdownAck,
        lane: Lane::Authorize,
        correlation: 0,
        metadata: b"{}",
        attachments: b"",
        header: [
            b'A', b'R', b'P', b'S', 2, 11, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0,
        ],
    },
    GoldenVector {
        name: "protocol_error",
        kind: FrameKind::ProtocolError,
        lane: Lane::Observe,
        correlation: 0,
        metadata: b"{}",
        attachments: b"",
        header: [
            b'A', b'R', b'P', b'S', 2, 12, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0,
        ],
    },
];

#[tokio::test]
async fn golden_v2_vectors_are_byte_exact_for_every_kind() {
    let vectors = &GOLDEN;
    assert_eq!(vectors.len(), FrameKind::ALL.len());
    for (vector, kind) in vectors.iter().zip(FrameKind::ALL) {
        assert_eq!(vector.kind, kind, "{}", vector.name);
        let correlation = CorrelationId::new(vector.correlation).ok();
        let frame = Frame::new(
            vector.kind,
            vector.lane,
            correlation,
            vector.metadata.to_vec(),
            vector.attachments.to_vec(),
            limits(),
        )
        .unwrap();
        assert_eq!(frame.header().encode(), vector.header, "{}", vector.name);
        assert_eq!(
            FrameHeader::decode(vector.header, vector.lane, limits()).unwrap(),
            frame.header(),
            "{}",
            vector.name
        );
        let wire = encode_frame(&frame);
        let mut admission = CountingAdmission::default();
        let decoded = read_frame(&mut wire.as_slice(), vector.lane, limits(), &mut admission)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(decoded.header(), frame.header());
        decoded.expose_metadata(|metadata| assert_eq!(metadata, vector.metadata));
        decoded.expose_attachments(|attachments| assert_eq!(attachments, vector.attachments));
        assert_eq!(admission.calls, vec![frame.header()]);

        let entry = format!(
            "\"name\": \"{}\",\n      \"hex\": \"{}\"",
            vector.name,
            hex(&wire)
        );
        assert!(
            GOLDEN_VECTORS.contains(&entry),
            "fixture vector {} is not byte-identical: {}",
            vector.name,
            hex(&wire)
        );
    }
    assert!(GOLDEN_VECTORS.contains("\"framing_version\": 2"));
    assert!(!GOLDEN_VECTORS.contains("\"framing_version\": 1"));
}

#[test]
fn v1_to_v2_numeric_delta_is_explicit() {
    const V1_VERSION: u8 = 1;
    const V1_KINDS: [(u8, bool, bool); 8] = [
        // (kind byte, requires nonzero correlation, requires empty body)
        (1, false, false),
        (2, false, false),
        (3, true, false),
        (4, true, false),
        (5, true, true),
        (6, false, true),
        (7, false, true),
        (8, false, true),
    ];
    assert_eq!(FRAMING_VERSION, V1_VERSION + 1);
    assert_eq!(FRAME_HEADER_LEN, 24);
    assert_eq!(FRAME_MAGIC, *b"ARPS");
    assert_eq!(Lane::Authorize as u8, 1);
    assert_eq!(Lane::Observe as u8, 2);

    for (kind_byte, v1_correlated, v1_empty_body) in V1_KINDS {
        let kind = FrameKind::ALL[usize::from(kind_byte) - 1];
        assert_eq!(kind as u8, kind_byte, "v1 kind values are preserved");
        assert_eq!(
            kind.requires_correlation(),
            v1_correlated,
            "v1 correlation rules are preserved for {kind:?}"
        );
        let v2_empty_body = !kind.requires_metadata();
        match kind {
            FrameKind::Cancel | FrameKind::Shutdown => {
                assert!(
                    v1_empty_body && !v2_empty_body,
                    "v2 adds metadata to {kind:?}"
                );
            }
            _ => assert_eq!(v1_empty_body, v2_empty_body, "{kind:?}"),
        }
    }
    let added: Vec<u8> = FrameKind::ALL[8..].iter().map(|kind| *kind as u8).collect();
    assert_eq!(added, [9, 10, 11, 12]);
    assert_eq!(
        FrameKind::ALL[8..]
            .iter()
            .map(|kind| kind.requires_correlation())
            .collect::<Vec<_>>(),
        [true, true, false, false]
    );
    assert!(
        FrameKind::ALL[8..]
            .iter()
            .all(|kind| kind.requires_metadata() && !kind.allows_attachments())
    );

    let mut v1_header = invoke(b"{}", b"").header().encode();
    v1_header[4] = V1_VERSION;
    assert_eq!(
        FrameHeader::decode(v1_header, Lane::Authorize, limits()),
        Err(SessionError::WrongVersion)
    );
    for kind_byte in [9, 10, 11, 12] {
        let mut header = invoke(b"{}", b"").header().encode();
        header[4] = V1_VERSION;
        header[5] = kind_byte;
        assert_eq!(
            FrameHeader::decode(header, Lane::Authorize, limits()),
            Err(SessionError::WrongVersion)
        );
    }
}

#[test]
fn correlation_rules_are_fixed_for_every_kind() {
    for kind in FrameKind::ALL {
        let metadata = usize::from(kind.requires_metadata());
        let with = FrameHeader::new(kind, Lane::Observe, id(1), metadata, 0, limits());
        let without = FrameHeader::new(kind, Lane::Observe, None, metadata, 0, limits());
        if kind.requires_correlation() {
            assert!(with.is_ok(), "{kind:?}");
            assert_eq!(without, Err(SessionError::InvalidCorrelation), "{kind:?}");
        } else {
            assert_eq!(with, Err(SessionError::InvalidCorrelation), "{kind:?}");
            assert!(without.is_ok(), "{kind:?}");
        }
        let mut encoded = with.or(without).unwrap().encode();
        encoded[8..16].copy_from_slice(&u64::from(!kind.requires_correlation()).to_be_bytes());
        assert_eq!(
            FrameHeader::decode(encoded, Lane::Observe, limits()),
            Err(SessionError::InvalidCorrelation),
            "{kind:?}"
        );
    }
    assert_eq!(
        [
            FrameKind::Invoke,
            FrameKind::Result,
            FrameKind::Cancel,
            FrameKind::Finalize,
            FrameKind::FinalizeAck
        ]
        .map(FrameKind::requires_correlation),
        [true; 5]
    );
}

#[test]
fn body_shapes_are_enforced_for_every_kind_before_io() {
    for kind in FrameKind::ALL {
        let correlation = kind
            .requires_correlation()
            .then(|| CorrelationId::new(7).unwrap());
        let build = |metadata: usize, attachments: usize| {
            FrameHeader::new(
                kind,
                Lane::Authorize,
                correlation,
                metadata,
                attachments,
                limits(),
            )
        };
        if kind.requires_metadata() {
            assert!(build(1, 0).is_ok(), "{kind:?}");
            assert_eq!(build(0, 0), Err(SessionError::InvalidBodyShape), "{kind:?}");
        } else {
            assert!(build(0, 0).is_ok(), "{kind:?}");
            assert_eq!(build(1, 0), Err(SessionError::InvalidBodyShape), "{kind:?}");
        }
        if kind.allows_attachments() {
            assert!(build(1, 1).is_ok(), "{kind:?}");
            assert_eq!(build(0, 1), Err(SessionError::InvalidBodyShape), "{kind:?}");
        } else {
            let metadata = usize::from(kind.requires_metadata());
            assert_eq!(
                build(metadata, 1),
                Err(SessionError::InvalidBodyShape),
                "{kind:?}"
            );
        }
    }

    let mut illegal_hello = FrameHeader::new(FrameKind::Hello, Lane::Observe, None, 1, 0, limits())
        .unwrap()
        .encode();
    illegal_hello[20..24].copy_from_slice(&1_u32.to_be_bytes());
    assert_eq!(
        FrameHeader::decode(illegal_hello, Lane::Observe, limits()),
        Err(SessionError::InvalidBodyShape)
    );
    let mut empty_cancel =
        FrameHeader::new(FrameKind::Cancel, Lane::Observe, id(1), 1, 0, limits())
            .unwrap()
            .encode();
    empty_cancel[16..20].fill(0);
    assert_eq!(
        FrameHeader::decode(empty_cancel, Lane::Observe, limits()),
        Err(SessionError::InvalidBodyShape)
    );
}

#[test]
fn limits_control_ceiling_and_checked_aggregate_are_enforced() {
    assert_eq!(
        SessionLimits::new(1, 1, 0, 1),
        Err(SessionError::InvalidLimits)
    );
    assert_eq!(
        SessionLimits::new(2, 1, 1, 1),
        Err(SessionError::InvalidLimits)
    );
    assert_eq!(
        SessionLimits::new(1, 1, 1, 0),
        Err(SessionError::InvalidLimits)
    );
    assert_eq!(
        SessionLimits::new(1, 1, 1, 2),
        Err(SessionError::InvalidLimits)
    );
    let small = SessionLimits::new(4, 5, 6, 3).unwrap();
    assert_eq!(small.metadata_bytes(), 4);
    assert_eq!(small.attachment_bytes(), 5);
    assert_eq!(small.frame_body_bytes(), 6);
    assert_eq!(small.control_metadata_bytes(), 3);

    assert!(FrameHeader::new(FrameKind::Hello, Lane::Authorize, None, 3, 0, small).is_ok());
    assert_eq!(
        FrameHeader::new(FrameKind::Hello, Lane::Authorize, None, 4, 0, small),
        Err(SessionError::ControlFrameTooLarge)
    );
    assert_eq!(
        FrameHeader::new(FrameKind::Finalize, Lane::Authorize, id(1), 4, 0, small),
        Err(SessionError::ControlFrameTooLarge)
    );
    assert!(FrameHeader::new(FrameKind::Invoke, Lane::Authorize, id(1), 4, 0, small).is_ok());
    assert_eq!(
        FrameHeader::new(FrameKind::Invoke, Lane::Authorize, id(1), 5, 0, small),
        Err(SessionError::MetadataTooLarge)
    );
    assert_eq!(
        FrameHeader::new(FrameKind::Invoke, Lane::Authorize, id(1), 2, 6, small),
        Err(SessionError::AttachmentsTooLarge)
    );
    assert_eq!(
        FrameHeader::new(FrameKind::Invoke, Lane::Authorize, id(1), 2, 5, small),
        Err(SessionError::FrameTooLarge)
    );

    let mut overflow = invoke(b"{}", b"").header().encode();
    overflow[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
    overflow[20..24].copy_from_slice(&1_u32.to_be_bytes());
    let permissive = SessionLimits::new(u32::MAX, u32::MAX, u32::MAX, u32::MAX).unwrap();
    assert_eq!(
        FrameHeader::decode(overflow, Lane::Authorize, permissive),
        Err(SessionError::LengthOverflow)
    );
}

#[tokio::test]
async fn zero_and_maximum_metadata_and_attachments_round_trip() {
    let limits = SessionLimits::new(8, 8, 16, 4).unwrap();
    let ping = Frame::new(
        FrameKind::Ping,
        Lane::Observe,
        None,
        Vec::new(),
        Vec::new(),
        limits,
    )
    .unwrap();
    assert_eq!(ping.header().body_len(), 0);
    let full = Frame::new(
        FrameKind::Invoke,
        Lane::Observe,
        id(1),
        vec![b'm'; 8],
        vec![b'a'; 8],
        limits,
    )
    .unwrap();
    assert_eq!(full.header().body_len(), 16);
    let control = Frame::new(
        FrameKind::Hello,
        Lane::Observe,
        None,
        vec![b'h'; 4],
        Vec::new(),
        limits,
    )
    .unwrap();

    let mut wire = encode_frame(&ping);
    wire.extend(encode_frame(&full));
    wire.extend(encode_frame(&control));
    let mut input = wire.as_slice();
    let mut admission = CountingAdmission::default();
    for expected in [&ping, &full, &control] {
        let frame = read_frame(&mut input, Lane::Observe, limits, &mut admission)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.header(), expected.header());
        expected.expose_metadata(|left| frame.expose_metadata(|right| assert_eq!(left, right)));
        expected.expose_attachments(|left| {
            frame.expose_attachments(|right| assert_eq!(left, right));
        });
    }
    assert_eq!(input, []);

    assert_eq!(
        Frame::new(
            FrameKind::Invoke,
            Lane::Observe,
            id(1),
            vec![0; 9],
            Vec::new(),
            limits
        )
        .map(|_| ()),
        Err(SessionError::MetadataTooLarge)
    );
    assert_eq!(
        Frame::new(
            FrameKind::Invoke,
            Lane::Observe,
            id(1),
            vec![0; 1],
            vec![0; 9],
            limits
        )
        .map(|_| ()),
        Err(SessionError::AttachmentsTooLarge)
    );
    assert_eq!(
        Frame::new(
            FrameKind::Hello,
            Lane::Observe,
            None,
            vec![0; 5],
            Vec::new(),
            limits
        )
        .map(|_| ()),
        Err(SessionError::ControlFrameTooLarge)
    );
}

#[test]
fn malformed_header_fields_are_rejected_strictly() {
    let valid = invoke(b"{}", b"").header().encode();
    let cases = [
        (0, 0, SessionError::WrongMagic),
        (3, b'T', SessionError::WrongMagic),
        (4, 0, SessionError::WrongVersion),
        (4, 1, SessionError::WrongVersion),
        (4, 3, SessionError::WrongVersion),
        (5, 0, SessionError::UnknownFrameKind),
        (5, 13, SessionError::UnknownFrameKind),
        (5, 99, SessionError::UnknownFrameKind),
        (6, 0, SessionError::UnknownLane),
        (6, 3, SessionError::UnknownLane),
        (7, 1, SessionError::UnsupportedFlags),
        (7, 0x80, SessionError::UnsupportedFlags),
    ];
    for (index, replacement, expected) in cases {
        let mut bytes = valid;
        bytes[index] = replacement;
        assert_eq!(
            FrameHeader::decode(bytes, Lane::Authorize, limits()),
            Err(expected),
            "byte {index} = {replacement}"
        );
    }
    assert_eq!(
        FrameHeader::decode(valid, Lane::Observe, limits()),
        Err(SessionError::WrongLane)
    );
}

#[tokio::test]
async fn oversized_and_malformed_declarations_are_rejected_before_admission() {
    let mut oversized = invoke(b"{}", b"").header().encode();
    oversized[16..20].copy_from_slice(&65_u32.to_be_bytes());
    let mut unknown_kind = invoke(b"{}", b"").header().encode();
    unknown_kind[5] = 13;
    for (bytes, expected) in [
        (oversized, SessionError::MetadataTooLarge),
        (unknown_kind, SessionError::UnknownFrameKind),
    ] {
        let mut input = &bytes[..];
        let mut admission = CountingAdmission::default();
        assert_eq!(
            read_frame(&mut input, Lane::Authorize, limits(), &mut admission)
                .await
                .map(|_| ()),
            Err(expected)
        );
        assert!(
            admission.calls.is_empty(),
            "no admission before header validation"
        );
    }
}

#[tokio::test]
async fn denied_admission_is_typed_and_leaves_the_body_unread() {
    let frame = invoke(b"{\"n\":1}", b"payload");
    let wire = encode_frame(&frame);
    for denied in [
        AdmissionDenied::CountExhausted,
        AdmissionDenied::BytesExhausted,
        AdmissionDenied::Refused,
    ] {
        let mut input = wire.as_slice();
        let mut admission = CountingAdmission {
            deny: Some(denied),
            ..CountingAdmission::default()
        };
        assert_eq!(
            read_frame(&mut input, Lane::Authorize, limits(), &mut admission)
                .await
                .map(|_| ()),
            Err(SessionError::AdmissionDenied(denied))
        );
        assert_eq!(admission.calls, vec![frame.header()]);
        assert_eq!(admission.calls[0].body_len(), 7 + 7);
        assert_eq!(
            input.len(),
            wire.len() - FRAME_HEADER_LEN,
            "body bytes stay unread"
        );
        assert_eq!(admission.live.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn permits_are_charged_after_the_header_and_released_on_every_exit() {
    let frame = invoke(b"{}", b"abc");
    let wire = encode_frame(&frame);
    let mut admission = CountingAdmission::default();

    let decoded = read_frame(
        &mut wire.as_slice(),
        Lane::Authorize,
        limits(),
        &mut admission,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(decoded.is_charged());
    assert_eq!(admission.live.load(Ordering::SeqCst), 1);
    drop(decoded);
    assert_eq!(admission.live.load(Ordering::SeqCst), 0);

    let mut truncated = &wire[..wire.len() - 1];
    assert_eq!(
        read_frame(&mut truncated, Lane::Authorize, limits(), &mut admission)
            .await
            .map(|_| ()),
        Err(SessionError::EarlyEof(SessionIoOperation::ReadBody))
    );
    assert_eq!(admission.calls.len(), 2);
    assert_eq!(
        admission.live.load(Ordering::SeqCst),
        0,
        "failed reads release"
    );

    let ping = Frame::new(
        FrameKind::Ping,
        Lane::Authorize,
        None,
        Vec::new(),
        Vec::new(),
        limits(),
    )
    .unwrap();
    let decoded = read_frame(
        &mut encode_frame(&ping).as_slice(),
        Lane::Authorize,
        limits(),
        &mut admission,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(admission.calls[2].body_len(), 0);
    assert!(decoded.is_charged());
    assert!(!ping.is_charged(), "locally built frames are uncharged");
}

#[tokio::test]
async fn initial_hello_discovers_and_binds_the_lane() {
    for lane in [Lane::Authorize, Lane::Observe] {
        let hello = Frame::new(
            FrameKind::Hello,
            lane,
            None,
            b"hello".to_vec(),
            Vec::new(),
            limits(),
        )
        .unwrap();
        let wire = encode_frame(&hello);
        let mut admission = CountingAdmission::default();
        let received = read_hello_frame(&mut wire.as_slice(), limits(), &mut admission)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.header().lane(), lane);
        received.expose_metadata(|metadata| assert_eq!(metadata, b"hello"));
        assert_eq!(admission.calls, vec![hello.header()]);
    }

    let invoke = invoke(b"{}", b"");
    let wire = encode_frame(&invoke);
    let mut admission = CountingAdmission::default();
    assert_eq!(
        read_hello_frame(&mut wire.as_slice(), limits(), &mut admission)
            .await
            .map(|_| ()),
        Err(SessionError::ExpectedHello)
    );
    assert_eq!(admission.calls, [] as [FrameHeader; 0]);
    assert!(
        read_hello_frame(&mut &[][..], limits(), &mut admission)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn clean_eof_truncation_and_trailing_bytes_are_distinct() {
    let mut empty = &[][..];
    assert!(
        read_frame(
            &mut empty,
            Lane::Authorize,
            limits(),
            &mut UnchargedAdmission
        )
        .await
        .unwrap()
        .is_none()
    );

    let frame = invoke(b"{}", b"abc");
    let wire = encode_frame(&frame);
    for split in 1..FRAME_HEADER_LEN {
        let mut short_header = &wire[..split];
        assert_eq!(
            read_frame(
                &mut short_header,
                Lane::Authorize,
                limits(),
                &mut UnchargedAdmission
            )
            .await
            .map(|_| ()),
            Err(SessionError::EarlyEof(SessionIoOperation::ReadHeader)),
            "split {split}"
        );
    }
    for split in FRAME_HEADER_LEN..wire.len() {
        let mut short_body = &wire[..split];
        assert_eq!(
            read_frame(
                &mut short_body,
                Lane::Authorize,
                limits(),
                &mut UnchargedAdmission
            )
            .await
            .map(|_| ()),
            Err(SessionError::EarlyEof(SessionIoOperation::ReadBody)),
            "split {split}"
        );
    }

    let mut trailing = wire.clone();
    trailing.extend_from_slice(b"junk");
    let mut input = trailing.as_slice();
    let first = read_frame(
        &mut input,
        Lane::Authorize,
        limits(),
        &mut UnchargedAdmission,
    )
    .await
    .unwrap()
    .unwrap();
    first.expose_attachments(|attachments| assert_eq!(attachments, b"abc"));
    assert_eq!(
        read_frame(
            &mut input,
            Lane::Authorize,
            limits(),
            &mut UnchargedAdmission
        )
        .await
        .map(|_| ()),
        Err(SessionError::EarlyEof(SessionIoOperation::ReadHeader))
    );

    let mut garbage_header = wire.clone();
    garbage_header.extend_from_slice(&[0; FRAME_HEADER_LEN]);
    let mut input = garbage_header.as_slice();
    read_frame(
        &mut input,
        Lane::Authorize,
        limits(),
        &mut UnchargedAdmission,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        read_frame(
            &mut input,
            Lane::Authorize,
            limits(),
            &mut UnchargedAdmission
        )
        .await
        .map(|_| ()),
        Err(SessionError::WrongMagic)
    );
}

/// Reader that yields the stream in two pieces split at a fixed point.
struct SplitReader {
    parts: Vec<Vec<u8>>,
}

impl AsyncRead for SplitReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while let Some(part) = this.parts.first_mut() {
            if part.is_empty() {
                this.parts.remove(0);
                continue;
            }
            let len = part.len().min(buffer.remaining());
            buffer.put_slice(&part[..len]);
            part.drain(..len);
            return Poll::Ready(Ok(()));
        }
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn every_split_point_decodes_consecutive_frames_identically() {
    let first = invoke(b"{\"n\":1}", b"first");
    let second = Frame::new(
        FrameKind::Finalize,
        Lane::Authorize,
        id(2),
        b"{\"n\":2}".to_vec(),
        Vec::new(),
        limits(),
    )
    .unwrap();
    let mut wire = encode_frame(&first);
    wire.extend(encode_frame(&second));

    for split in 0..=wire.len() {
        let mut reader = SplitReader {
            parts: vec![wire[..split].to_vec(), wire[split..].to_vec()],
        };
        let mut admission = CountingAdmission::default();
        let received = read_frame(&mut reader, Lane::Authorize, limits(), &mut admission)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.header(), first.header(), "split {split}");
        received.expose_metadata(|bytes| assert_eq!(bytes, b"{\"n\":1}"));
        received.expose_attachments(|bytes| assert_eq!(bytes, b"first"));
        let received = read_frame(&mut reader, Lane::Authorize, limits(), &mut admission)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.header(), second.header(), "split {split}");
        received.expose_metadata(|bytes| assert_eq!(bytes, b"{\"n\":2}"));
        received.expose_attachments(|bytes| assert_eq!(bytes, []));
        assert!(
            read_frame(&mut reader, Lane::Authorize, limits(), &mut admission)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(admission.calls.len(), 2);
    }
}

struct ShortIo<S> {
    inner: S,
    limit: usize,
}

impl<S> AsyncRead for ShortIo<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let len = this.limit.min(buffer.remaining());
        let destination = buffer.initialize_unfilled_to(len);
        let mut limited = ReadBuf::new(destination);
        match Pin::new(&mut this.inner).poll_read(context, &mut limited) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let read = limited.filled().len();
                buffer.advance(read);
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<S> AsyncWrite for ShortIo<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let len = this.limit.min(input.len());
        Pin::new(&mut this.inner).poll_write(context, &input[..len])
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(context)
    }
}

#[tokio::test]
async fn persistent_codec_handles_short_writes_and_short_reads() {
    for (write_limit, read_limit) in [(1, 1), (2, 3), (7, 5), (64, 64)] {
        let (left, right) = duplex(64);
        let mut writer = ShortIo {
            inner: left,
            limit: write_limit,
        };
        let mut reader = ShortIo {
            inner: right,
            limit: read_limit,
        };
        let first = invoke(b"{\"n\":1}", b"first");
        let second = Frame::new(
            FrameKind::Cancel,
            Lane::Authorize,
            id(0x0102_0304_0506_0708),
            b"{\"reason_code\":\"deadline\"}".to_vec(),
            Vec::new(),
            limits(),
        )
        .unwrap();

        let send = tokio::spawn(async move {
            write_frame(&mut writer, &first, limits()).await.unwrap();
            write_frame(&mut writer, &second, limits()).await.unwrap();
            writer.shutdown().await.unwrap();
        });

        let mut admission = CountingAdmission::default();
        let received = read_frame(&mut reader, Lane::Authorize, limits(), &mut admission)
            .await
            .unwrap()
            .unwrap();
        received.expose_metadata(|bytes| assert_eq!(bytes, b"{\"n\":1}"));
        received.expose_attachments(|bytes| assert_eq!(bytes, b"first"));
        let received = read_frame(&mut reader, Lane::Authorize, limits(), &mut admission)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.header().kind(), FrameKind::Cancel);
        received.expose_metadata(|bytes| assert_eq!(bytes, b"{\"reason_code\":\"deadline\"}"));
        assert!(
            read_frame(&mut reader, Lane::Authorize, limits(), &mut admission)
                .await
                .unwrap()
                .is_none()
        );
        send.await.unwrap();
    }
}

#[tokio::test]
async fn write_revalidates_under_the_writer_limits() {
    let frame = invoke(b"{}", b"abc");
    let tighter = SessionLimits::new(64, 2, 160, 32).unwrap();
    let mut sink = Vec::new();
    assert_eq!(
        write_frame(&mut sink, &frame, tighter).await,
        Err(SessionError::AttachmentsTooLarge)
    );
    assert_eq!(sink, [] as [u8; 0]);
}

#[test]
fn frame_debug_is_nonrevealing_and_bodies_are_zeroizing() {
    let frame = invoke(b"{\"secret\":\"hunter2\"}", b"attachment-bytes");
    let rendered = format!("{frame:?}");
    assert!(rendered.contains("Frame"));
    assert!(rendered.contains("Invoke"));
    assert!(rendered.contains("charged: false"));
    assert!(!rendered.contains("hunter2"));
    assert!(!rendered.contains("attachment-bytes"));
    assert!(!rendered.contains("secret"));
    let _: &Zeroizing<Vec<u8>> = &frame.body;

    let error = SessionError::AdmissionDenied(AdmissionDenied::BytesExhausted);
    assert_eq!(
        error.to_string(),
        "session frame admission denied: bytes exhausted"
    );
    assert_eq!(
        SessionError::ControlFrameTooLarge.to_string(),
        "session control frame exceeds its limit"
    );
}

#[test]
fn issued_invocations_ignore_late_and_duplicate_results_and_fail_unknown_ones() {
    assert_eq!(
        CorrelationRegistry::new(0, 1, 1).map(|_| ()),
        Err(CorrelationError::InvalidLimit)
    );
    assert_eq!(
        CorrelationRegistry::new(1, 1, 0).map(|_| ()),
        Err(CorrelationError::InvalidLimit)
    );
    let mut registry = CorrelationRegistry::new(2, 0, 4).unwrap();
    let completed = registry.begin().unwrap();
    let cancelled = registry.begin().unwrap();
    assert_eq!(registry.begin(), Err(CorrelationError::AtCapacity));
    assert_eq!(
        registry.begin_finalize(),
        Err(CorrelationError::FinalizeAtCapacity)
    );

    assert_eq!(registry.complete(completed), Ok(ReplyDisposition::Accepted));
    assert_eq!(
        registry.complete(completed),
        Ok(ReplyDisposition::Ignored(RetiredCorrelation::Completed))
    );
    assert_eq!(registry.ignored_results(), 1);

    assert_eq!(registry.cancel(cancelled), Ok(true));
    assert_eq!(registry.cancel(cancelled), Ok(false));
    assert_eq!(
        registry.complete(cancelled),
        Ok(ReplyDisposition::Ignored(RetiredCorrelation::Cancelled))
    );
    assert_eq!(registry.ignored_results(), 2);

    let disconnected = registry.begin().unwrap();
    assert_eq!(registry.disconnect(), 1);
    assert_eq!(registry.in_flight(), 0);
    assert_eq!(
        registry.complete(disconnected),
        Ok(ReplyDisposition::Ignored(RetiredCorrelation::Disconnected))
    );

    assert_eq!(
        registry.complete(CorrelationId::new(100).unwrap()),
        Err(CorrelationError::Unknown)
    );
    assert_eq!(
        registry.complete(CorrelationId::new(4).unwrap()),
        Err(CorrelationError::Unknown),
        "the next unissued identifier is fatal"
    );
    assert_eq!(registry.ignored_results(), 3);
    assert_eq!(registry.ignored_finalize_acks(), 0);
}

#[test]
fn peer_correlations_arrive_out_of_order_and_reuse_is_fatal() {
    assert!(matches!(
        CorrelationRegistry::new(usize::MAX, 1, 1),
        Err(CorrelationError::AllocationFailed)
    ));
    // The out-of-order window is the invoke plus finalize budgets (3 + 1):
    // after 900 arrives first, 897..899 may still be filled late, while
    // anything older is unknown because the registry has no exact proof that
    // the peer issued it.
    let mut registry = CorrelationRegistry::new(3, 1, 3).unwrap();
    let high = CorrelationId::new(900).unwrap();
    let low = CorrelationId::new(897).unwrap();
    let middle = CorrelationId::new(899).unwrap();

    registry.admit(high).unwrap();
    registry.admit(low).unwrap();
    registry.admit(middle).unwrap();
    assert_eq!(
        registry.admit(CorrelationId::new(2).unwrap()),
        Err(CorrelationError::Unknown),
        "an identifier below the out-of-order window is unknown"
    );
    assert_eq!(
        registry.cancel(CorrelationId::new(2).unwrap()),
        Err(CorrelationError::Unknown),
        "a cancel without exact issuance history is fatal"
    );
    assert_eq!(
        registry.cancel(CorrelationId::new(898).unwrap()),
        Err(CorrelationError::Unknown),
        "a cancel for a hole the peer never filled is fatal"
    );
    assert_eq!(registry.admit(low), Err(CorrelationError::LiveReuse));
    assert_eq!(
        registry.admit_finalize(low),
        Err(CorrelationError::LiveReuse)
    );
    assert_eq!(
        registry.admit(CorrelationId::new(901).unwrap()),
        Err(CorrelationError::AtCapacity)
    );

    assert_eq!(registry.complete(high), Ok(ReplyDisposition::Accepted));
    assert_eq!(
        registry.admit(high),
        Err(CorrelationError::RetiredReuse(
            RetiredCorrelation::Completed
        ))
    );
    assert_eq!(
        registry.admit_finalize(high),
        Err(CorrelationError::RetiredReuse(
            RetiredCorrelation::Completed
        ))
    );
    assert_eq!(registry.cancel(low), Ok(true));
    assert_eq!(
        registry.admit(low),
        Err(CorrelationError::RetiredReuse(
            RetiredCorrelation::Cancelled
        ))
    );

    assert_eq!(registry.disconnect(), 1);
    assert_eq!(registry.in_flight(), 0);
    assert_eq!(
        registry.admit(middle),
        Err(CorrelationError::RetiredReuse(
            RetiredCorrelation::Disconnected
        ))
    );
    assert_eq!(
        registry.complete(CorrelationId::new(7).unwrap()),
        Err(CorrelationError::Unknown),
        "a reply without exact issuance history is fatal"
    );
    assert_eq!(
        registry.complete(CorrelationId::new(1_000).unwrap()),
        Err(CorrelationError::Unknown),
        "peer identifiers above the high-water mark were never admitted and are fatal"
    );
}

#[test]
fn finalize_budget_is_separate_and_never_cancelled() {
    let mut registry = CorrelationRegistry::new(1, 2, 8).unwrap();
    let invoke = registry.begin().unwrap();
    assert_eq!(registry.begin(), Err(CorrelationError::AtCapacity));

    let first = registry.begin_finalize().unwrap();
    let second = registry.begin_finalize().unwrap();
    assert_ne!(first, invoke);
    assert_ne!(second, first);
    assert_eq!(
        registry.begin_finalize(),
        Err(CorrelationError::FinalizeAtCapacity)
    );
    assert_eq!(registry.in_flight(), 1, "finalize consumed no invoke slot");
    assert_eq!(registry.finalize_in_flight(), 2);
    assert_eq!(
        registry.begin(),
        Err(CorrelationError::AtCapacity),
        "invoke budget is untouched by finalize"
    );

    assert_eq!(
        registry.cancel(first),
        Err(CorrelationError::WrongFamily),
        "cancel never refers to a finalization"
    );
    assert_eq!(registry.finalize_in_flight(), 2);
    assert_eq!(registry.complete(first), Err(CorrelationError::WrongFamily));
    assert_eq!(
        registry.complete_finalize(invoke),
        Err(CorrelationError::WrongFamily)
    );

    assert_eq!(
        registry.complete_finalize(first),
        Ok(ReplyDisposition::Accepted)
    );
    assert_eq!(registry.finalize_in_flight(), 1);
    assert_eq!(
        registry.complete_finalize(first),
        Ok(ReplyDisposition::Ignored(RetiredCorrelation::Completed))
    );
    assert_eq!(registry.ignored_finalize_acks(), 1);
    assert_eq!(registry.ignored_results(), 0);
    assert_eq!(
        registry.complete(first),
        Err(CorrelationError::WrongFamily),
        "a result naming a retired finalization is malformed"
    );
    assert_eq!(
        registry.complete_finalize(CorrelationId::new(50).unwrap()),
        Err(CorrelationError::Unknown)
    );
    assert_eq!(
        registry.begin_finalize().map(|_| ()),
        Ok(()),
        "completing a finalization releases its slot"
    );

    assert_eq!(registry.disconnect(), 3);
    assert_eq!(registry.in_flight(), 0);
    assert_eq!(registry.finalize_in_flight(), 0);
    assert_eq!(
        registry.complete_finalize(second),
        Ok(ReplyDisposition::Ignored(RetiredCorrelation::Disconnected))
    );

    let mut peer = CorrelationRegistry::new(1, 1, 2).unwrap();
    let finalize = CorrelationId::new(9).unwrap();
    peer.admit_finalize(finalize).unwrap();
    assert_eq!(
        peer.admit_finalize(CorrelationId::new(10).unwrap()),
        Err(CorrelationError::FinalizeAtCapacity)
    );
    peer.admit(CorrelationId::new(10).unwrap()).unwrap();
    assert_eq!(peer.finalize_in_flight(), 1);
    assert_eq!(peer.in_flight(), 1);
}

#[test]
fn cancel_result_race_retires_locally_and_ignores_the_late_result() {
    let mut registry = CorrelationRegistry::new(2, 1, 2).unwrap();
    let racing = registry.begin().unwrap();
    let other = registry.begin().unwrap();
    assert_eq!(registry.cancel(racing), Ok(true));
    assert_eq!(registry.in_flight(), 1, "cancel retires immediately");
    assert_eq!(
        registry.complete(racing),
        Ok(ReplyDisposition::Ignored(RetiredCorrelation::Cancelled)),
        "the racing result cannot affect the retired correlation"
    );
    assert_eq!(registry.complete(other), Ok(ReplyDisposition::Accepted));
    assert_eq!(
        registry.cancel(other),
        Ok(false),
        "cancel after result is a no-op"
    );
    assert_eq!(
        registry.cancel(CorrelationId::new(99).unwrap()),
        Err(CorrelationError::Unknown),
        "cancel of a never-issued correlation is fatal"
    );
    assert_eq!(registry.ignored_results(), 1);

    let reissued = registry.begin().unwrap();
    assert!(reissued > other, "issued identifiers are never reused");
}

#[test]
fn retirement_eviction_makes_late_traffic_unknown() {
    let mut registry = CorrelationRegistry::new(1, 0, 1).unwrap();
    let first = registry.begin().unwrap();
    registry.complete(first).unwrap();
    let second = registry.begin().unwrap();
    registry.complete(second).unwrap();
    assert_eq!(registry.complete(first), Err(CorrelationError::Unknown));
    assert_eq!(registry.ignored_results(), 0);

    let mut peer = CorrelationRegistry::new(1, 0, 1).unwrap();
    let first = CorrelationId::new(5).unwrap();
    let second = CorrelationId::new(6).unwrap();
    peer.admit(first).unwrap();
    peer.complete(first).unwrap();
    peer.admit(second).unwrap();
    peer.complete(second).unwrap();
    assert_eq!(
        peer.complete(first),
        Err(CorrelationError::Unknown),
        "a late reply beyond exact retirement history is unknown"
    );
    assert_eq!(
        peer.admit(first),
        Err(CorrelationError::Unknown),
        "reuse beyond exact retirement history stays fatal"
    );
    assert_eq!(peer.admit_finalize(first), Err(CorrelationError::Unknown));
    assert_eq!(
        peer.complete(CorrelationId::new(7).unwrap()),
        Err(CorrelationError::Unknown),
        "a future identifier is never evicted"
    );
}

#[test]
fn peer_out_of_order_window_is_bounded_by_the_budgets() {
    let mut peer = CorrelationRegistry::new(2, 1, 4).unwrap();
    // Budget 3: admitting 10 first leaves holes 7, 8, and 9.
    peer.admit(CorrelationId::new(10).unwrap()).unwrap();
    peer.admit(CorrelationId::new(8).unwrap()).unwrap();
    assert_eq!(
        peer.admit(CorrelationId::new(6).unwrap()),
        Err(CorrelationError::Unknown)
    );
    peer.complete(CorrelationId::new(8).unwrap()).unwrap();
    peer.complete(CorrelationId::new(10).unwrap()).unwrap();
    // Skipping far ahead keeps only the highest holes of the budget; the
    // hole 7 that the peer never filled becomes unknown rather than being
    // guessed to be an evicted retirement.
    peer.admit(CorrelationId::new(100).unwrap()).unwrap();
    assert_eq!(
        peer.admit(CorrelationId::new(7).unwrap()),
        Err(CorrelationError::Unknown)
    );
    assert_eq!(
        peer.admit(CorrelationId::new(96).unwrap()),
        Err(CorrelationError::Unknown)
    );
    peer.admit_finalize(CorrelationId::new(99).unwrap())
        .unwrap();
    peer.complete(CorrelationId::new(100).unwrap()).unwrap();
    peer.admit(CorrelationId::new(98).unwrap()).unwrap();
    assert_eq!(
        peer.complete(CorrelationId::new(97).unwrap()),
        Err(CorrelationError::Unknown),
        "a reply for an unfilled hole is fatal"
    );
    assert_eq!(
        peer.cancel(CorrelationId::new(99).unwrap()),
        Err(CorrelationError::WrongFamily)
    );
}
