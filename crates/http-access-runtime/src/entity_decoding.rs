//! Bounded HTTP entity decoders that normalize preserved content codings to
//! canonical identity bytes.
//!
//! A pipeline that grants complete-entity replacement over a
//! `preserved_content_coded` unit must enable these decoders; the runtime then
//! decodes the retained entity under an explicit decoded-size ceiling and the
//! request's aggregate body budget before the unit hook runs. Unknown,
//! ambiguous, malformed, and not-linked codings are typed rejections rather
//! than silent pass-through.

use std::ops::Deref;

use flate2::{Crc, Decompress, FlushDecompress, Status};
use http_access_types::HeaderField;

use crate::{BodyBudget, BodyStorageChargeError, BodyWorkspaceReservation, RuntimeError};

const GZIP_ID1: u8 = 0x1f;
const GZIP_ID2: u8 = 0x8b;
const GZIP_CM_DEFLATE: u8 = 8;
const GZIP_FLG_FHCRC: u8 = 0b0000_0010;
const GZIP_FLG_FEXTRA: u8 = 0b0000_0100;
const GZIP_FLG_FNAME: u8 = 0b0000_1000;
const GZIP_FLG_FCOMMENT: u8 = 0b0001_0000;
const GZIP_FLG_RESERVED: u8 = 0b1110_0000;
const GZIP_FIXED_HEADER_BYTES: usize = 10;
const GZIP_TRAILER_BYTES: usize = 8;
const MAX_GZIP_OPTIONAL_FIELD_BYTES: usize = 64 * 1024;
const INITIAL_WORKSPACE_BYTES: usize = 4 * 1024;
const DECODE_COOPERATIVE_BYTES: usize = 64 * 1024;
// Bound attacker-controlled frame windows before decoding. The extra MiB is a
// conservative operational allowance for the codec context and block buffers,
// not an allocator-layout estimate or a process RSS guarantee.
const ZSTD_WINDOW_LOG_MAX: u32 = 23;
const ZSTD_WORKSPACE_BYTES: usize = (1 << ZSTD_WINDOW_LOG_MAX) + (1 << 20);
/// Maximum number of `Content-Encoding` tokens accepted on one entity.
pub const MAX_ENTITY_CONTENT_CODINGS: usize = 8;

/// One HTTP content coding token recognized by the runtime.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum EntityCoding {
    /// `identity`: no transformation.
    Identity,
    /// `gzip` or its `x-gzip` alias (RFC 1952 member over DEFLATE).
    Gzip,
    /// `deflate` (RFC 1950 zlib wrapper over DEFLATE).
    Deflate,
    /// `br` (Brotli). Recognized but not linked; see [`EntityCoding::is_linked`].
    Brotli,
    /// `zstd` (Zstandard), with a bounded 8 MiB decoding window.
    Zstd,
}

impl EntityCoding {
    /// Every coding token the runtime recognizes.
    pub const ALL: [Self; 5] = [
        Self::Identity,
        Self::Gzip,
        Self::Deflate,
        Self::Brotli,
        Self::Zstd,
    ];

    /// Returns the canonical registry token.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Brotli => "br",
            Self::Zstd => "zstd",
        }
    }

    /// Reports whether this repository links a decoder for the coding.
    ///
    /// `br` is recognized but has no linked decoder and is explicitly rejected
    /// with [`EntityDecodeError::UnsupportedCoding`].
    #[must_use]
    pub const fn is_linked(self) -> bool {
        matches!(
            self,
            Self::Identity | Self::Gzip | Self::Deflate | Self::Zstd
        )
    }

    fn parse(token: &[u8]) -> Option<Self> {
        if token.eq_ignore_ascii_case(b"identity") {
            Some(Self::Identity)
        } else if token.eq_ignore_ascii_case(b"gzip") || token.eq_ignore_ascii_case(b"x-gzip") {
            Some(Self::Gzip)
        } else if token.eq_ignore_ascii_case(b"deflate") {
            Some(Self::Deflate)
        } else if token.eq_ignore_ascii_case(b"br") {
            Some(Self::Brotli)
        } else if token.eq_ignore_ascii_case(b"zstd") {
            Some(Self::Zstd)
        } else {
            None
        }
    }
}

/// Sanitized entity-decoder configuration failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum EntityDecoderConfigError {
    /// The decoded-size ceiling was zero or not addressable by this process.
    #[error("invalid decoded entity ceiling")]
    InvalidCeiling,
    /// The configuration named a coding with no linked decoder.
    #[error("no decoder is linked for content coding {0:?}")]
    UnsupportedCoding(EntityCoding),
    /// The configuration enabled no transforming coding.
    #[error("entity decoders require at least one transforming coding")]
    Empty,
}

/// Sanitized entity-decoding failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum EntityDecodeError {
    /// A `Content-Encoding` token is not a recognized coding.
    #[error("unknown content coding")]
    UnknownCoding,
    /// A recognized coding has no linked decoder in this repository.
    #[error("no decoder is linked for content coding {0:?}")]
    UnsupportedCoding(EntityCoding),
    /// A linked coding is not enabled for this pipeline.
    #[error("content coding {0:?} is not enabled for this pipeline")]
    DecoderDisabled(EntityCoding),
    /// The coding list is syntactically or semantically ambiguous.
    #[error("ambiguous content coding declaration")]
    AmbiguousCoding,
    /// The entity is malformed or exceeds the codec frame/window constraints.
    #[error("malformed content-coded entity")]
    Malformed,
    /// The decoded entity exceeds the decoded-size ceiling.
    #[error("decoded entity exceeds the configured ceiling")]
    DecodedTooLarge,
    /// The decoder workspace could not be charged.
    #[error("decoder workspace unavailable: {0}")]
    Workspace(RuntimeError),
    /// The request owner cancelled decoding.
    #[error("entity decoding cancelled")]
    Cancelled,
    /// The absolute decision deadline elapsed during decoding.
    #[error("entity decoding deadline exceeded")]
    DeadlineExceeded,
}

/// Bounded entity decoders enabled for one pipeline.
///
/// Zstandard decoding caps frame windows at 8 MiB and reserves a conservative
/// 9 MiB codec-workspace allowance against the body budget, independently of
/// the decoded-size ceiling. This operational allowance is not process RSS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpEntityDecoders {
    gzip: bool,
    deflate: bool,
    zstd: bool,
    max_decoded_bytes: u64,
}

impl HttpEntityDecoders {
    /// Enables the named transforming codings under one decoded-size ceiling.
    ///
    /// `identity` is implied and may be listed; every other listed coding must
    /// be linked (see [`EntityCoding::is_linked`]).
    ///
    /// # Errors
    ///
    /// Rejects a zero or non-addressable decoded size, a coding without a linked
    /// decoder, or a list that enables no transforming coding.
    pub fn new(
        codings: &[EntityCoding],
        max_decoded_bytes: u64,
    ) -> Result<Self, EntityDecoderConfigError> {
        if max_decoded_bytes == 0 || usize::try_from(max_decoded_bytes).is_err() {
            return Err(EntityDecoderConfigError::InvalidCeiling);
        }
        let mut decoders = Self {
            gzip: false,
            deflate: false,
            zstd: false,
            max_decoded_bytes,
        };
        for coding in codings {
            match coding {
                EntityCoding::Identity => {}
                EntityCoding::Gzip => decoders.gzip = true,
                EntityCoding::Deflate => decoders.deflate = true,
                EntityCoding::Zstd => decoders.zstd = true,
                EntityCoding::Brotli => {
                    return Err(EntityDecoderConfigError::UnsupportedCoding(*coding));
                }
            }
        }
        if !decoders.gzip && !decoders.deflate && !decoders.zstd {
            return Err(EntityDecoderConfigError::Empty);
        }
        Ok(decoders)
    }

    /// Returns the decoded-size ceiling.
    #[must_use]
    pub const fn max_decoded_bytes(&self) -> u64 {
        self.max_decoded_bytes
    }

    /// Reports whether one coding can be applied by this configuration.
    #[must_use]
    pub const fn supports(&self, coding: EntityCoding) -> bool {
        match coding {
            EntityCoding::Identity => true,
            EntityCoding::Gzip => self.gzip,
            EntityCoding::Deflate => self.deflate,
            EntityCoding::Zstd => self.zstd,
            EntityCoding::Brotli => false,
        }
    }

    /// Validates that every declared coding can be decoded here.
    ///
    /// # Errors
    ///
    /// Returns the first coding rejection in declaration order.
    pub fn require(&self, codings: &[EntityCoding]) -> Result<(), EntityDecodeError> {
        for coding in codings {
            if !coding.is_linked() {
                return Err(EntityDecodeError::UnsupportedCoding(*coding));
            }
            if !self.supports(*coding) {
                return Err(EntityDecodeError::DecoderDisabled(*coding));
            }
        }
        Ok(())
    }
}

/// Parses the ordered content codings declared by checked headers.
///
/// Every `content-encoding` field contributes comma-separated tokens in wire
/// order. `identity` is accepted only as the sole token; empty elements,
/// parameters, and non-token bytes are ambiguous and rejected. An absent
/// declaration yields an empty list.
///
/// # Errors
///
/// Rejects unknown, ambiguous, or too many codings.
pub fn parse_content_codings(
    headers: &[HeaderField],
) -> Result<Vec<EntityCoding>, EntityDecodeError> {
    let mut codings = Vec::new();
    let mut saw_identity = false;
    let mut token_count = 0usize;
    for field in headers
        .iter()
        .filter(|field| field.name().as_str() == "content-encoding")
    {
        for element in field.value().as_bytes().split(|byte| *byte == b',') {
            let token = trim_ows(element);
            if token.is_empty()
                || !token
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            {
                return Err(EntityDecodeError::AmbiguousCoding);
            }
            let coding = EntityCoding::parse(token).ok_or(EntityDecodeError::UnknownCoding)?;
            token_count = token_count
                .checked_add(1)
                .ok_or(EntityDecodeError::AmbiguousCoding)?;
            if token_count > MAX_ENTITY_CONTENT_CODINGS {
                return Err(EntityDecodeError::AmbiguousCoding);
            }
            if coding == EntityCoding::Identity {
                if token_count != 1 {
                    return Err(EntityDecodeError::AmbiguousCoding);
                }
                saw_identity = true;
            } else {
                if saw_identity {
                    return Err(EntityDecodeError::AmbiguousCoding);
                }
                codings.push(coding);
            }
        }
    }
    Ok(codings)
}

fn trim_ows(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(start, |index| index + 1);
    &bytes[start..end.max(start)]
}

/// Bounded output buffer charged against the request body budget.
struct ChargedOutput {
    bytes: Vec<u8>,
    reservation: BodyWorkspaceReservation,
    ceiling: usize,
}

impl ChargedOutput {
    fn new(budget: &BodyBudget, ceiling: usize, hint: usize) -> Result<Self, EntityDecodeError> {
        let initial = hint.max(INITIAL_WORKSPACE_BYTES).min(ceiling).max(1);
        Self::with_capacity(budget, ceiling, initial)
    }

    fn with_capacity(
        budget: &BodyBudget,
        ceiling: usize,
        capacity: usize,
    ) -> Result<Self, EntityDecodeError> {
        let reservation = budget
            .reserve_workspace(capacity)
            .map_err(EntityDecodeError::Workspace)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(capacity).map_err(|_| {
            EntityDecodeError::Workspace(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::Unavailable,
            ))
        })?;
        if bytes.capacity() != capacity {
            return Err(EntityDecodeError::Workspace(
                RuntimeError::BodyStorageCharge(BodyStorageChargeError::Unavailable),
            ));
        }
        Ok(Self {
            bytes,
            reservation,
            ceiling,
        })
    }

    fn at_ceiling(&self) -> bool {
        self.bytes.len() >= self.ceiling
    }

    /// Guarantees spare capacity below the ceiling, growing the charged
    /// workspace geometrically.
    fn ensure_spare(&mut self) -> Result<(), EntityDecodeError> {
        if self.bytes.len() < self.bytes.capacity() {
            return Ok(());
        }
        if self.at_ceiling() {
            return Err(EntityDecodeError::DecodedTooLarge);
        }
        let next = self
            .bytes
            .capacity()
            .saturating_mul(2)
            .max(1)
            .min(self.ceiling);
        self.reservation
            .resize(next)
            .map_err(EntityDecodeError::Workspace)?;
        let additional = next - self.bytes.len();
        self.bytes.try_reserve_exact(additional).map_err(|_| {
            EntityDecodeError::Workspace(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::Unavailable,
            ))
        })?;
        if self.bytes.capacity() != next {
            return Err(EntityDecodeError::Workspace(
                RuntimeError::BodyStorageCharge(BodyStorageChargeError::Unavailable),
            ));
        }
        Ok(())
    }

    /// Runs one decompression step into the spare capacity.
    fn inflate(
        &mut self,
        decoder: &mut Decompress,
        input: &[u8],
        flush: FlushDecompress,
    ) -> Result<(Status, usize, usize), EntityDecodeError> {
        self.ensure_spare()?;
        let before_in = decoder.total_in();
        let before_out = decoder.total_out();
        let start = self.bytes.len();
        let capacity = self
            .bytes
            .capacity()
            .min(start.saturating_add(DECODE_COOPERATIVE_BYTES));
        self.bytes.resize(capacity, 0);
        let status = decoder.decompress(input, &mut self.bytes[start..], flush);
        let produced = usize::try_from(decoder.total_out() - before_out)
            .map_err(|_| EntityDecodeError::DecodedTooLarge)?;
        let consumed = usize::try_from(decoder.total_in() - before_in)
            .map_err(|_| EntityDecodeError::Malformed)?;
        self.bytes.truncate(start + produced);
        let status = status.map_err(|_| EntityDecodeError::Malformed)?;
        Ok((status, consumed, produced))
    }

    /// Probes a full-at-ceiling decoder for stream end without accepting
    /// further output.
    fn probe_end(
        decoder: &mut Decompress,
        input: &[u8],
        flush: FlushDecompress,
    ) -> Result<(Status, usize, usize), EntityDecodeError> {
        let before_in = decoder.total_in();
        let before_out = decoder.total_out();
        let mut scratch = [0_u8; 1];
        let status = decoder
            .decompress(input, &mut scratch, flush)
            .map_err(|_| EntityDecodeError::Malformed)?;
        let produced = usize::try_from(decoder.total_out() - before_out)
            .map_err(|_| EntityDecodeError::DecodedTooLarge)?;
        let consumed = usize::try_from(decoder.total_in() - before_in)
            .map_err(|_| EntityDecodeError::Malformed)?;
        Ok((status, consumed, produced))
    }

    fn into_decoded(self) -> DecodedEntity {
        let Self {
            bytes, reservation, ..
        } = self;
        DecodedEntity {
            bytes,
            _reservation: reservation,
        }
    }
}

/// Decoded bytes whose workspace charge remains live through their consumer's
/// copy or transfer.
pub(crate) struct DecodedEntity {
    bytes: Vec<u8>,
    _reservation: BodyWorkspaceReservation,
}

#[cfg(test)]
impl std::fmt::Debug for DecodedEntity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DecodedEntity")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
impl PartialEq for DecodedEntity {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Deref for DecodedEntity {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

/// Sequential reader over borrowed entity fragments.
#[derive(Clone)]
struct FragmentCursor<'a> {
    fragments: &'a [&'a [u8]],
    index: usize,
    offset: usize,
    remaining: usize,
}

impl<'a> FragmentCursor<'a> {
    fn new(fragments: &'a [&'a [u8]]) -> Self {
        let mut cursor = Self {
            fragments,
            index: 0,
            offset: 0,
            remaining: fragments.iter().fold(0usize, |total, fragment| {
                total.saturating_add(fragment.len())
            }),
        };
        cursor.normalize();
        cursor
    }

    /// Skips exhausted or empty fragments so `current` is nonempty unless the
    /// cursor is at the end.
    fn normalize(&mut self) {
        while self.index < self.fragments.len() && self.offset >= self.fragments[self.index].len() {
            self.index += 1;
            self.offset = 0;
        }
    }

    fn remaining(&self) -> usize {
        self.remaining
    }

    fn current(&self) -> &'a [u8] {
        self.fragments
            .get(self.index)
            .map_or(&[], |fragment| &fragment[self.offset..])
    }

    fn advance(&mut self, count: usize) {
        let mut remaining = count;
        while remaining != 0 && self.index < self.fragments.len() {
            let available = self.fragments[self.index].len() - self.offset;
            let step = remaining.min(available);
            self.offset += step;
            remaining -= step;
            self.remaining -= step;
            self.normalize();
        }
    }

    fn read_byte(&mut self) -> Result<u8, EntityDecodeError> {
        let byte = *self.current().first().ok_or(EntityDecodeError::Malformed)?;
        self.advance(1);
        Ok(byte)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], EntityDecodeError> {
        let mut out = [0; N];
        for slot in &mut out {
            *slot = self.read_byte()?;
        }
        Ok(out)
    }

    fn read_array_with_crc<const N: usize>(
        &mut self,
        crc: &mut Crc,
    ) -> Result<[u8; N], EntityDecodeError> {
        let bytes = self.read_array()?;
        crc.update(&bytes);
        Ok(bytes)
    }

    fn skip_with_crc(&mut self, count: usize, crc: &mut Crc) -> Result<(), EntityDecodeError> {
        for _ in 0..count {
            let byte = self.read_byte()?;
            crc.update(&[byte]);
        }
        Ok(())
    }

    fn skip_zero_terminated_with_crc(&mut self, crc: &mut Crc) -> Result<(), EntityDecodeError> {
        for _ in 0..MAX_GZIP_OPTIONAL_FIELD_BYTES {
            let byte = self.read_byte()?;
            crc.update(&[byte]);
            if byte == 0 {
                return Ok(());
            }
        }
        Err(EntityDecodeError::Malformed)
    }
}

/// Decodes one complete content-coded entity to identity bytes.
///
/// `codings` are the declared codings in application order; decoding applies
/// them in reverse. `ceiling` bounds every intermediate and the final decoded
/// size, and every workspace allocation is charged against `budget`. `control`
/// is polled between bounded work quanta and returns a typed cancellation or
/// deadline error when decoding must stop.
pub(crate) fn decode_entity(
    decoders: &HttpEntityDecoders,
    codings: &[EntityCoding],
    fragments: &[&[u8]],
    ceiling: usize,
    budget: &BodyBudget,
    control: &mut dyn FnMut() -> Result<(), EntityDecodeError>,
) -> Result<DecodedEntity, EntityDecodeError> {
    control()?;
    decoders.require(codings)?;
    if ceiling == 0 {
        return Err(EntityDecodeError::DecodedTooLarge);
    }
    let mut current: Option<DecodedEntity> = None;
    for coding in codings.iter().rev() {
        control()?;
        if *coding == EntityCoding::Identity {
            continue;
        }
        let decoded = if let Some(bytes) = current.as_deref() {
            let stage_input = [bytes];
            decode_stage(*coding, &stage_input, ceiling, budget, bytes.len(), control)?
        } else {
            let encoded_len = fragments.iter().try_fold(0usize, |total, fragment| {
                total
                    .checked_add(fragment.len())
                    .ok_or(EntityDecodeError::DecodedTooLarge)
            })?;
            decode_stage(*coding, fragments, ceiling, budget, encoded_len, control)?
        };
        current = Some(decoded);
        control()?;
    }
    if let Some(bytes) = current {
        return Ok(bytes);
    }
    let total = fragments.iter().try_fold(0usize, |total, fragment| {
        total
            .checked_add(fragment.len())
            .ok_or(EntityDecodeError::DecodedTooLarge)
    })?;
    if total > ceiling {
        return Err(EntityDecodeError::DecodedTooLarge);
    }
    let mut output = ChargedOutput::with_capacity(budget, ceiling, total.max(1))?;
    for fragment in fragments {
        for block in fragment.chunks(DECODE_COOPERATIVE_BYTES) {
            control()?;
            output.bytes.extend_from_slice(block);
        }
    }
    control()?;
    Ok(output.into_decoded())
}

fn decode_stage(
    coding: EntityCoding,
    fragments: &[&[u8]],
    ceiling: usize,
    budget: &BodyBudget,
    encoded_len: usize,
    control: &mut dyn FnMut() -> Result<(), EntityDecodeError>,
) -> Result<DecodedEntity, EntityDecodeError> {
    match coding {
        EntityCoding::Identity => unreachable!("identity is not retained as a decoder stage"),
        EntityCoding::Gzip => decode_gzip(fragments, ceiling, budget, encoded_len, control),
        EntityCoding::Deflate => decode_zlib(fragments, ceiling, budget, encoded_len, control),
        EntityCoding::Zstd => decode_zstd(fragments, ceiling, budget, encoded_len, control),
        EntityCoding::Brotli => Err(EntityDecodeError::UnsupportedCoding(coding)),
    }
}

fn require_zstd_frame_magic(cursor: &FragmentCursor<'_>) -> Result<(), EntityDecodeError> {
    let magic = u32::from_le_bytes(cursor.clone().read_array()?);
    // Legacy Zstandard formats use separate decoder paths that do not enforce
    // the modern window limit. Reject them even if a sibling enables the
    // dependency's legacy feature through Cargo feature unification.
    if magic == 0xfd2f_b528 || magic & 0xffff_fff0 == 0x184d_2a50 {
        Ok(())
    } else {
        Err(EntityDecodeError::Malformed)
    }
}

fn decode_zstd(
    fragments: &[&[u8]],
    ceiling: usize,
    budget: &BodyBudget,
    encoded_len: usize,
    control: &mut dyn FnMut() -> Result<(), EntityDecodeError>,
) -> Result<DecodedEntity, EntityDecodeError> {
    use zstd::zstd_safe::{DCtx, DParameter, InBuffer, OutBuffer};

    let mut cursor = FragmentCursor::new(fragments);
    require_zstd_frame_magic(&cursor)?;
    // Declared before the context so workspace remains charged until it drops.
    let _workspace = budget
        .reserve_workspace(ZSTD_WORKSPACE_BYTES)
        .map_err(EntityDecodeError::Workspace)?;
    let mut decoder = DCtx::try_create().ok_or(EntityDecodeError::Workspace(
        RuntimeError::BodyStorageCharge(BodyStorageChargeError::Unavailable),
    ))?;
    decoder
        .set_parameter(DParameter::WindowLogMax(ZSTD_WINDOW_LOG_MAX))
        .map_err(|_| EntityDecodeError::Malformed)?;
    let mut output = ChargedOutput::new(budget, ceiling, encoded_len.saturating_mul(2))?;
    loop {
        control()?;
        let current = cursor.current();
        let mut input = InBuffer::around(&current[..current.len().min(DECODE_COOPERATIVE_BYTES)]);
        let (remaining, produced) = if output.at_ceiling() {
            let mut scratch = [0_u8; 1];
            let mut destination = OutBuffer::around(&mut scratch[..]);
            let remaining = decoder
                .decompress_stream(&mut destination, &mut input)
                .map_err(|_| EntityDecodeError::Malformed)?;
            if destination.pos() != 0 {
                return Err(EntityDecodeError::DecodedTooLarge);
            }
            (remaining, 0)
        } else {
            output.ensure_spare()?;
            let start = output.bytes.len();
            let end = output
                .bytes
                .capacity()
                .min(start.saturating_add(DECODE_COOPERATIVE_BYTES));
            output.bytes.resize(end, 0);
            let mut destination = OutBuffer::around(&mut output.bytes[start..]);
            let remaining = decoder
                .decompress_stream(&mut destination, &mut input)
                .map_err(|_| EntityDecodeError::Malformed)?;
            let produced = destination.pos();
            output.bytes.truncate(start + produced);
            (remaining, produced)
        };
        let consumed = input.pos();
        cursor.advance(consumed);
        if remaining == 0 && cursor.remaining() == 0 {
            control()?;
            return Ok(output.into_decoded());
        }
        if remaining == 0 {
            require_zstd_frame_magic(&cursor)?;
        }
        // A zero remainder ends one frame; any remaining bytes must decode as
        // subsequent complete frames. EOF without frame end is truncation.
        if consumed == 0 && produced == 0 {
            return Err(EntityDecodeError::Malformed);
        }
    }
}

fn decode_zlib(
    fragments: &[&[u8]],
    ceiling: usize,
    budget: &BodyBudget,
    encoded_len: usize,
    control: &mut dyn FnMut() -> Result<(), EntityDecodeError>,
) -> Result<DecodedEntity, EntityDecodeError> {
    let mut cursor = FragmentCursor::new(fragments);
    let mut decoder = Decompress::new(true);
    let mut output = ChargedOutput::new(budget, ceiling, encoded_len.saturating_mul(2))?;
    inflate_stream(&mut decoder, &mut cursor, &mut output, control)?;
    if cursor.remaining() != 0 {
        return Err(EntityDecodeError::Malformed);
    }
    Ok(output.into_decoded())
}

fn decode_gzip(
    fragments: &[&[u8]],
    ceiling: usize,
    budget: &BodyBudget,
    encoded_len: usize,
    control: &mut dyn FnMut() -> Result<(), EntityDecodeError>,
) -> Result<DecodedEntity, EntityDecodeError> {
    let mut cursor = FragmentCursor::new(fragments);
    if cursor.remaining() == 0 {
        return Err(EntityDecodeError::Malformed);
    }
    let mut output = ChargedOutput::new(budget, ceiling, encoded_len.saturating_mul(2))?;
    while cursor.remaining() != 0 {
        control()?;
        if cursor.remaining() < GZIP_FIXED_HEADER_BYTES + GZIP_TRAILER_BYTES {
            return Err(EntityDecodeError::Malformed);
        }
        let header: [u8; GZIP_FIXED_HEADER_BYTES] = cursor.read_array()?;
        if header[0] != GZIP_ID1 || header[1] != GZIP_ID2 || header[2] != GZIP_CM_DEFLATE {
            return Err(EntityDecodeError::Malformed);
        }
        let flags = header[3];
        if flags & GZIP_FLG_RESERVED != 0 {
            return Err(EntityDecodeError::Malformed);
        }
        let mut header_crc = Crc::new();
        header_crc.update(&header);
        if flags & GZIP_FLG_FEXTRA != 0 {
            let length: [u8; 2] = cursor.read_array_with_crc(&mut header_crc)?;
            cursor.skip_with_crc(usize::from(u16::from_le_bytes(length)), &mut header_crc)?;
        }
        if flags & GZIP_FLG_FNAME != 0 {
            cursor.skip_zero_terminated_with_crc(&mut header_crc)?;
        }
        if flags & GZIP_FLG_FCOMMENT != 0 {
            cursor.skip_zero_terminated_with_crc(&mut header_crc)?;
        }
        if flags & GZIP_FLG_FHCRC != 0 {
            let expected: [u8; 2] = cursor.read_array()?;
            let checksum = header_crc.sum().to_le_bytes();
            if expected != [checksum[0], checksum[1]] {
                return Err(EntityDecodeError::Malformed);
            }
        }
        let member_start = output.bytes.len();
        let mut decoder = Decompress::new(false);
        inflate_stream(&mut decoder, &mut cursor, &mut output, control)?;
        if cursor.remaining() < GZIP_TRAILER_BYTES {
            return Err(EntityDecodeError::Malformed);
        }
        let crc: [u8; 4] = cursor.read_array()?;
        let size: [u8; 4] = cursor.read_array()?;
        let mut checksum = Crc::new();
        for block in output.bytes[member_start..].chunks(DECODE_COOPERATIVE_BYTES) {
            control()?;
            checksum.update(block);
        }
        let member_len = output.bytes.len() - member_start;
        let expected_size = u32::try_from(member_len % (1_usize << 32))
            .map_err(|_| EntityDecodeError::Malformed)?;
        if u32::from_le_bytes(crc) != checksum.sum() || u32::from_le_bytes(size) != expected_size {
            return Err(EntityDecodeError::Malformed);
        }
    }
    Ok(output.into_decoded())
}

/// Inflates one DEFLATE stream until its end marker, bounded by the output
/// ceiling and by strict progress checks.
fn inflate_stream(
    decoder: &mut Decompress,
    cursor: &mut FragmentCursor<'_>,
    output: &mut ChargedOutput,
    control: &mut dyn FnMut() -> Result<(), EntityDecodeError>,
) -> Result<(), EntityDecodeError> {
    loop {
        control()?;
        let input = cursor.current();
        let flush = if cursor.remaining() == 0 {
            FlushDecompress::Finish
        } else {
            FlushDecompress::None
        };
        let probing = output.at_ceiling();
        let (status, consumed, produced) = if probing {
            ChargedOutput::probe_end(decoder, input, flush)?
        } else {
            output.inflate(decoder, input, flush)?
        };
        cursor.advance(consumed);
        if probing && produced != 0 {
            // The stream still carries data beyond the exact ceiling.
            return Err(EntityDecodeError::DecodedTooLarge);
        }
        if status == Status::StreamEnd {
            return Ok(());
        }
        if consumed == 0 && produced == 0 {
            return Err(if probing {
                EntityDecodeError::DecodedTooLarge
            } else {
                EntityDecodeError::Malformed
            });
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use flate2::{Compress, Compression, FlushCompress};
    use http_access_types::{HeaderName, HeaderValue};

    use super::*;
    use crate::{BodyRetention, TestBodyStorageAccounting};

    fn budget(capacity: u64) -> BodyBudget {
        BodyBudget::new(
            capacity,
            Arc::new(TestBodyStorageAccounting),
            BodyRetention::Replayable,
        )
        .unwrap()
    }

    fn field(name: &str, value: &[u8]) -> HeaderField {
        HeaderField::new(
            HeaderName::new(name.to_owned()).unwrap(),
            HeaderValue::new(value.to_vec()).unwrap(),
        )
    }

    pub(crate) fn raw_deflate(input: &[u8]) -> Vec<u8> {
        let mut compressor = Compress::new(Compression::default(), false);
        let mut output = vec![0; input.len() + 64];
        compressor
            .compress(input, &mut output, FlushCompress::Finish)
            .unwrap();
        output.truncate(usize::try_from(compressor.total_out()).unwrap());
        output
    }

    pub(crate) fn zlib(input: &[u8]) -> Vec<u8> {
        let mut compressor = Compress::new(Compression::default(), true);
        let mut output = vec![0; input.len() + 64];
        compressor
            .compress(input, &mut output, FlushCompress::Finish)
            .unwrap();
        output.truncate(usize::try_from(compressor.total_out()).unwrap());
        output
    }

    pub(crate) fn gzip(input: &[u8]) -> Vec<u8> {
        let mut member = vec![GZIP_ID1, GZIP_ID2, GZIP_CM_DEFLATE, 0, 0, 0, 0, 0, 0, 255];
        member.extend_from_slice(&raw_deflate(input));
        let mut checksum = Crc::new();
        checksum.update(input);
        member.extend_from_slice(&checksum.sum().to_le_bytes());
        member.extend_from_slice(&u32::try_from(input.len()).unwrap().to_le_bytes());
        member
    }

    fn decoders() -> HttpEntityDecoders {
        HttpEntityDecoders::new(
            &[
                EntityCoding::Gzip,
                EntityCoding::Deflate,
                EntityCoding::Zstd,
            ],
            1 << 20,
        )
        .unwrap()
    }

    fn decode_entity(
        decoders: &HttpEntityDecoders,
        codings: &[EntityCoding],
        fragments: &[&[u8]],
        ceiling: usize,
        budget: &BodyBudget,
    ) -> Result<DecodedEntity, EntityDecodeError> {
        super::decode_entity(
            decoders,
            codings,
            fragments,
            ceiling,
            budget,
            &mut || Ok(()),
        )
    }

    #[test]
    fn parses_ordered_codings_across_fields_and_rejects_ambiguity() {
        assert_eq!(parse_content_codings(&[]).unwrap(), Vec::new());
        assert_eq!(
            parse_content_codings(&[
                field("content-encoding", b"GZIP , deflate"),
                field("content-encoding", b"x-gzip"),
            ])
            .unwrap(),
            vec![
                EntityCoding::Gzip,
                EntityCoding::Deflate,
                EntityCoding::Gzip
            ]
        );
        assert_eq!(
            parse_content_codings(&[field("content-encoding", b"identity")]).unwrap(),
            Vec::new()
        );
        assert_eq!(
            parse_content_codings(&[field("content-encoding", b"identity, gzip")]),
            Err(EntityDecodeError::AmbiguousCoding)
        );
        assert_eq!(
            parse_content_codings(&[field("content-encoding", b"identity, identity")]),
            Err(EntityDecodeError::AmbiguousCoding)
        );
        assert_eq!(
            parse_content_codings(&[field("content-encoding", b"gzip, identity")]),
            Err(EntityDecodeError::AmbiguousCoding)
        );
        assert_eq!(
            parse_content_codings(&[field("content-encoding", b"gzip,")]),
            Err(EntityDecodeError::AmbiguousCoding)
        );
        assert_eq!(
            parse_content_codings(&[field("content-encoding", b"gzip;q=1")]),
            Err(EntityDecodeError::AmbiguousCoding)
        );
        assert_eq!(
            parse_content_codings(&[field("content-encoding", b"compress")]),
            Err(EntityDecodeError::UnknownCoding)
        );
        let too_many = vec![field(
            "content-encoding",
            b"gzip,gzip,gzip,gzip,gzip,gzip,gzip,gzip,gzip",
        )];
        assert_eq!(
            parse_content_codings(&too_many),
            Err(EntityDecodeError::AmbiguousCoding)
        );
    }

    #[test]
    fn configuration_rejects_unlinked_codings_and_invalid_ceilings() {
        assert_eq!(
            HttpEntityDecoders::new(&[EntityCoding::Brotli], 1024),
            Err(EntityDecoderConfigError::UnsupportedCoding(
                EntityCoding::Brotli
            ))
        );
        assert!(
            HttpEntityDecoders::new(&[EntityCoding::Zstd], 1024)
                .unwrap()
                .supports(EntityCoding::Zstd)
        );
        assert_eq!(
            HttpEntityDecoders::new(&[EntityCoding::Gzip], 0),
            Err(EntityDecoderConfigError::InvalidCeiling)
        );
        assert_eq!(
            HttpEntityDecoders::new(&[EntityCoding::Identity], 1),
            Err(EntityDecoderConfigError::Empty)
        );
        let gzip_only = HttpEntityDecoders::new(&[EntityCoding::Gzip], 1024).unwrap();
        assert!(gzip_only.supports(EntityCoding::Gzip));
        assert!(!gzip_only.supports(EntityCoding::Deflate));
        assert_eq!(
            gzip_only.require(&[EntityCoding::Deflate]),
            Err(EntityDecodeError::DecoderDisabled(EntityCoding::Deflate))
        );
        assert_eq!(
            gzip_only.require(&[EntityCoding::Brotli]),
            Err(EntityDecodeError::UnsupportedCoding(EntityCoding::Brotli))
        );
        assert!(!EntityCoding::Brotli.is_linked());
        assert!(EntityCoding::Zstd.is_linked());
    }

    pub(crate) fn zstd_frame(payload: &[u8]) -> Vec<u8> {
        zstd::stream::encode_all(payload, 1).unwrap()
    }

    #[test]
    fn zstd_decodes_fragmented_empty_concatenated_and_chained_frames() {
        for payload in [b"".as_slice(), b"bounded zstd request".as_slice()] {
            let encoded = zstd_frame(payload);
            let fragments = encoded.chunks(1).collect::<Vec<_>>();
            let decoded = decode_entity(
                &decoders(),
                &[EntityCoding::Zstd],
                &fragments,
                payload.len().max(1),
                &budget(1 << 25),
            )
            .unwrap();
            assert_eq!(&*decoded, payload);
        }
        let mut joined = zstd_frame(b"first-");
        // A standard skippable frame between independently complete frames.
        joined.extend_from_slice(&[0x50, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 1, 2, 3]);
        joined.extend_from_slice(&zstd_frame(b"second"));
        let fragments = joined.chunks(3).collect::<Vec<_>>();
        assert_eq!(
            &*decode_entity(
                &decoders(),
                &[EntityCoding::Zstd],
                &fragments,
                12,
                &budget(1 << 25)
            )
            .unwrap(),
            b"first-second"
        );
        let chained = zstd_frame(&gzip(b"chained entity"));
        assert_eq!(
            &*decode_entity(
                &decoders(),
                &[EntityCoding::Gzip, EntityCoding::Zstd],
                &[&chained],
                1024,
                &budget(1 << 25)
            )
            .unwrap(),
            b"chained entity"
        );
    }

    #[test]
    fn zstd_rejects_truncation_trailing_bytes_and_excessive_frame_window() {
        let frame = zstd_frame(b"complete entity");
        for length in 0..frame.len() {
            assert_eq!(
                decode_entity(
                    &decoders(),
                    &[EntityCoding::Zstd],
                    &[&frame[..length]],
                    1024,
                    &budget(1 << 25)
                ),
                Err(EntityDecodeError::Malformed)
            );
        }
        let mut legacy = frame.clone();
        legacy[0] = 0x27;
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Zstd],
                &[&legacy],
                1024,
                &budget(1 << 25)
            ),
            Err(EntityDecodeError::Malformed)
        );
        let mut after_modern = frame.clone();
        after_modern.extend_from_slice(&legacy);
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Zstd],
                &[&after_modern],
                1024,
                &budget(1 << 25)
            ),
            Err(EntityDecodeError::Malformed)
        );
        let mut trailing = frame;
        trailing.extend_from_slice(b"junk");
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Zstd],
                &[&trailing],
                1024,
                &budget(1 << 25)
            ),
            Err(EntityDecodeError::Malformed)
        );
        // A modern frame with an empty final raw block and a declared 16 MiB
        // window, exceeding the decoder's 8 MiB limit despite no output.
        let large_window = [0x28, 0xb5, 0x2f, 0xfd, 0, 0x70, 1, 0, 0];
        let mut allowed_window = large_window;
        allowed_window[5] = 0x68; // Same empty frame with the permitted 8 MiB window.
        assert!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Zstd],
                &[&allowed_window],
                1024,
                &budget(1 << 25)
            )
            .unwrap()
            .is_empty()
        );
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Zstd],
                &[&large_window],
                1024,
                &budget(1 << 25)
            ),
            Err(EntityDecodeError::Malformed)
        );
    }

    #[test]
    fn zstd_enforces_exact_decoded_ceiling_and_releases_workspace_on_rejection() {
        let payload = vec![b'x'; 100_000];
        let frame = zstd_frame(&payload);
        let budget = budget(1 << 25);
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Zstd],
                &[&frame],
                payload.len() - 1,
                &budget
            ),
            Err(EntityDecodeError::DecodedTooLarge)
        );
        assert_eq!(
            &*decode_entity(
                &decoders(),
                &[EntityCoding::Zstd],
                &[&frame],
                payload.len(),
                &budget
            )
            .unwrap(),
            &payload
        );
        let tiny = self::budget(u64::try_from(ZSTD_WORKSPACE_BYTES - 1).unwrap());
        assert!(matches!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Zstd],
                &[&frame],
                payload.len(),
                &tiny
            ),
            Err(EntityDecodeError::Workspace(_))
        ));
        // Failed codec admission cannot retain even its fixed allowance.
        assert!(tiny.reserve_workspace(ZSTD_WORKSPACE_BYTES - 1).is_ok());
    }

    #[test]
    fn zstd_polls_controls_while_skipping_large_zero_output_frames() {
        let skipped = 4 * DECODE_COOPERATIVE_BYTES;
        let mut frame = vec![0x50, 0x2a, 0x4d, 0x18];
        frame.extend_from_slice(&u32::try_from(skipped).unwrap().to_le_bytes());
        frame.resize(frame.len() + skipped, 0);
        frame.extend_from_slice(&zstd_frame(b""));
        for failure in [
            EntityDecodeError::Cancelled,
            EntityDecodeError::DeadlineExceeded,
        ] {
            let budget = budget(1 << 25);
            let mut calls = 0;
            let result = super::decode_entity(
                &decoders(),
                &[EntityCoding::Zstd],
                &[&frame],
                1,
                &budget,
                &mut || {
                    calls += 1;
                    if calls == 4 { Err(failure) } else { Ok(()) }
                },
            );
            assert_eq!(result, Err(failure));
            assert_eq!(calls, 4);
            assert!(budget.reserve_workspace(1 << 25).is_ok());
        }
    }

    #[test]
    fn decodes_gzip_and_deflate_across_fragments() {
        let payload = b"{\"message\":\"hello bounded world\"}".repeat(40);
        let encoded = gzip(&payload);
        let (head, tail) = encoded.split_at(7);
        let (mid, tail) = tail.split_at(tail.len() / 2);
        let decoded = decode_entity(
            &decoders(),
            &[EntityCoding::Gzip],
            &[head, mid, tail],
            1 << 20,
            &budget(1 << 24),
        )
        .unwrap();
        assert_eq!(&*decoded, &payload);

        let encoded = zlib(&payload);
        let decoded = decode_entity(
            &decoders(),
            &[EntityCoding::Deflate],
            &[&encoded[..3], &encoded[3..]],
            1 << 20,
            &budget(1 << 24),
        )
        .unwrap();
        assert_eq!(&*decoded, &payload);

        let chained = gzip(&zlib(&payload));
        let decoded = decode_entity(
            &decoders(),
            &[EntityCoding::Deflate, EntityCoding::Gzip],
            &[&chained],
            1 << 20,
            &budget(1 << 24),
        )
        .unwrap();
        assert_eq!(&*decoded, &payload);
    }

    #[test]
    fn gzip_optional_header_fields_and_trailer_checks_are_enforced() {
        let payload = b"optional-fields";
        let deflated = raw_deflate(payload);
        let mut member = vec![
            GZIP_ID1,
            GZIP_ID2,
            GZIP_CM_DEFLATE,
            GZIP_FLG_FEXTRA | GZIP_FLG_FNAME | GZIP_FLG_FCOMMENT | GZIP_FLG_FHCRC,
            0,
            0,
            0,
            0,
            0,
            3,
        ];
        member.extend_from_slice(&[2, 0, b'x', b'y']);
        member.extend_from_slice(b"name\0");
        member.extend_from_slice(b"comment\0");
        let mut header_checksum = Crc::new();
        header_checksum.update(&member);
        member.extend_from_slice(&header_checksum.sum().to_le_bytes()[..2]);
        member.extend_from_slice(&deflated);
        let mut checksum = Crc::new();
        checksum.update(payload);
        member.extend_from_slice(&checksum.sum().to_le_bytes());
        member.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
        let decoded = decode_entity(
            &decoders(),
            &[EntityCoding::Gzip],
            &[&member],
            1024,
            &budget(1 << 20),
        )
        .unwrap();
        assert_eq!(&*decoded, payload);

        let mut bad_header_crc = member.clone();
        let header_crc_offset = GZIP_FIXED_HEADER_BYTES + 4 + 5 + 8;
        bad_header_crc[header_crc_offset] ^= 0xff;
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Gzip],
                &[&bad_header_crc],
                1024,
                &budget(1 << 20)
            ),
            Err(EntityDecodeError::Malformed)
        );

        let mut bad_crc = gzip(payload);
        let len = bad_crc.len();
        bad_crc[len - 8] ^= 0xff;
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Gzip],
                &[&bad_crc],
                1024,
                &budget(1 << 20)
            ),
            Err(EntityDecodeError::Malformed)
        );
        let mut trailing = gzip(payload);
        trailing.push(0);
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Gzip],
                &[&trailing],
                1024,
                &budget(1 << 20)
            ),
            Err(EntityDecodeError::Malformed)
        );
        let truncated = &gzip(payload)[..12];
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Gzip],
                &[truncated],
                1024,
                &budget(1 << 20)
            ),
            Err(EntityDecodeError::Malformed)
        );
        let mut reserved = gzip(payload);
        reserved[3] |= GZIP_FLG_RESERVED;
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Gzip],
                &[&reserved],
                1024,
                &budget(1 << 20)
            ),
            Err(EntityDecodeError::Malformed)
        );
    }

    #[test]
    fn concatenated_gzip_members_decode_and_validate_independently() {
        let first = gzip(b"first-");
        let second = gzip(b"second");
        let mut concatenated = first.clone();
        concatenated.extend_from_slice(&second);
        let fragments = concatenated.chunks(3).collect::<Vec<_>>();
        let decoded = decode_entity(
            &decoders(),
            &[EntityCoding::Gzip],
            &fragments,
            1024,
            &budget(1 << 20),
        )
        .unwrap();
        assert_eq!(&*decoded, b"first-second");

        let mut bad_second_member = concatenated;
        let second_crc = first.len() + second.len() - GZIP_TRAILER_BYTES;
        bad_second_member[second_crc] ^= 0xff;
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Gzip],
                &[&bad_second_member],
                1024,
                &budget(1 << 20),
            ),
            Err(EntityDecodeError::Malformed)
        );
    }

    #[test]
    fn raw_deflate_without_zlib_wrapper_is_malformed_not_guessed() {
        let raw = raw_deflate(b"raw stream");
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Deflate],
                &[&raw],
                1024,
                &budget(1 << 20)
            ),
            Err(EntityDecodeError::Malformed)
        );
        let mut trailing = zlib(b"zlib stream");
        trailing.extend_from_slice(b"junk");
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Deflate],
                &[&trailing],
                1024,
                &budget(1 << 20)
            ),
            Err(EntityDecodeError::Malformed)
        );
    }

    #[test]
    fn decoded_ceiling_is_exact_and_bombs_fail_closed() {
        let payload = vec![b'a'; 10_000];
        let encoded = gzip(&payload);
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Gzip],
                &[&encoded],
                10_000,
                &budget(1 << 24)
            )
            .unwrap()
            .len(),
            10_000
        );
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Gzip],
                &[&encoded],
                9_999,
                &budget(1 << 24)
            ),
            Err(EntityDecodeError::DecodedTooLarge)
        );
        let bomb = zlib(&vec![0; 4 << 20]);
        assert!(bomb.len() < 8 << 10);
        assert_eq!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Deflate],
                &[&bomb],
                64 << 10,
                &budget(1 << 24)
            ),
            Err(EntityDecodeError::DecodedTooLarge)
        );
    }

    #[test]
    fn workspace_is_charged_and_released_against_the_budget() {
        let payload = vec![b'z'; 3_000];
        let encoded = gzip(&payload);
        let budget = budget(2_048);
        assert!(matches!(
            decode_entity(
                &decoders(),
                &[EntityCoding::Gzip],
                &[&encoded],
                1 << 20,
                &budget
            ),
            Err(EntityDecodeError::Workspace(
                RuntimeError::BodyStorageCharge(BodyStorageChargeError::RequestCapacityExceeded)
            ))
        ));
        assert_eq!(budget.used_bytes_for_test(), 0);
        let budget = crate::test_body_budget(1 << 20).unwrap();
        let decoded = decode_entity(
            &decoders(),
            &[EntityCoding::Gzip],
            &[&encoded],
            1 << 20,
            &budget,
        )
        .unwrap();
        assert_eq!(&*decoded, &payload);
        assert!(budget.used_bytes_for_test() >= payload.len());
        drop(decoded);
        assert_eq!(budget.used_bytes_for_test(), 0);
    }

    #[test]
    fn fragment_cursor_remaining_work_is_linear() {
        let bytes = vec![b'x'; 65_536];
        let fragments = bytes.chunks(1).collect::<Vec<_>>();
        let mut cursor = FragmentCursor::new(&fragments);
        for expected in (1..=fragments.len()).rev() {
            assert_eq!(cursor.remaining(), expected);
            cursor.advance(1);
        }
        assert_eq!(cursor.remaining(), 0);
    }

    #[test]
    fn decoding_observes_cooperative_interruption_and_releases_workspace() {
        let payload = vec![b'z'; DECODE_COOPERATIVE_BYTES * 4];
        let encoded = zlib(&payload);
        let budget = budget(1 << 20);
        let mut checks = 0;
        let result = super::decode_entity(
            &decoders(),
            &[EntityCoding::Deflate],
            &[&encoded],
            1 << 20,
            &budget,
            &mut || {
                checks += 1;
                if checks >= 5 {
                    Err(EntityDecodeError::DeadlineExceeded)
                } else {
                    Ok(())
                }
            },
        );
        assert!(matches!(result, Err(EntityDecodeError::DeadlineExceeded)));
        assert_eq!(budget.used_bytes_for_test(), 0);
    }

    #[test]
    fn conformance_corpus_matches_the_bounded_decoder() {
        use http_access_conformance::{EntityDecodingOutcome, FixtureEntityDecodeError};

        fn token(value: &str) -> EntityCoding {
            EntityCoding::ALL
                .into_iter()
                .find(|coding| coding.token() == value)
                .expect("fixture names a recognized coding")
        }

        let suite = http_access_conformance::load_entity_decoding_suite().unwrap();
        for case in suite.cases() {
            let enabled = case
                .enabled_codings
                .iter()
                .map(|value| token(value))
                .collect::<Vec<_>>();
            let decoders = HttpEntityDecoders::new(&enabled, case.decoded_limit).unwrap();
            let headers = case
                .content_encoding
                .iter()
                .map(|value| field("content-encoding", value.as_bytes()))
                .collect::<Vec<_>>();
            let ceiling = usize::try_from(case.decoded_limit).unwrap();
            let result = parse_content_codings(&headers).and_then(|codings| {
                decode_entity(
                    &decoders,
                    &codings,
                    &[case.input.as_bytes()],
                    ceiling,
                    &budget(1 << 24),
                )
            });
            match &case.expected {
                EntityDecodingOutcome::Decoded { bytes } => {
                    assert_eq!(result.as_deref(), Ok(bytes.as_bytes()), "{}", case.id);
                }
                EntityDecodingOutcome::Rejected { error } => {
                    let actual = match result {
                        Ok(_) => panic!("{} unexpectedly decoded", case.id),
                        Err(EntityDecodeError::UnknownCoding) => {
                            FixtureEntityDecodeError::UnknownCoding
                        }
                        Err(EntityDecodeError::UnsupportedCoding(_)) => {
                            FixtureEntityDecodeError::UnsupportedCoding
                        }
                        Err(EntityDecodeError::DecoderDisabled(_)) => {
                            FixtureEntityDecodeError::DecoderDisabled
                        }
                        Err(EntityDecodeError::AmbiguousCoding) => {
                            FixtureEntityDecodeError::AmbiguousCoding
                        }
                        Err(EntityDecodeError::Malformed) => FixtureEntityDecodeError::Malformed,
                        Err(EntityDecodeError::DecodedTooLarge) => {
                            FixtureEntityDecodeError::DecodedTooLarge
                        }
                        Err(EntityDecodeError::Workspace(error)) => {
                            panic!("{} hit workspace failure {error:?}", case.id)
                        }
                        Err(EntityDecodeError::Cancelled | EntityDecodeError::DeadlineExceeded) => {
                            panic!("{} was unexpectedly interrupted", case.id)
                        }
                    };
                    assert_eq!(actual, *error, "{}", case.id);
                }
            }
        }
    }

    #[test]
    fn empty_coding_list_copies_identity_bytes_under_the_ceiling() {
        let decoded =
            decode_entity(&decoders(), &[], &[b"ab", b"cd"], 4, &budget(1 << 20)).unwrap();
        assert_eq!(&*decoded, b"abcd");
        assert_eq!(
            decode_entity(&decoders(), &[], &[b"ab", b"cd"], 3, &budget(1 << 20)),
            Err(EntityDecodeError::DecodedTooLarge)
        );
    }
}
