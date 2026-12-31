//! Constant-workspace transport validation when optional screening is skipped.

use flate2::{Decompress, FlushDecompress, Status};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ValidationError {
    DecodedTooLarge,
    MalformedCompressed,
}

pub(crate) struct PayloadValidator {
    gzip: Option<GzipValidator>,
    decoded: usize,
    maximum: usize,
}

impl PayloadValidator {
    pub(crate) fn new(compressed: bool, max_decoded: usize) -> Self {
        Self {
            gzip: compressed.then(GzipValidator::new),
            decoded: 0,
            maximum: max_decoded,
        }
    }

    #[cfg(test)]
    pub(crate) fn feed(&mut self, bytes: &[u8]) -> Result<(), ValidationError> {
        self.feed_checked(bytes, || true).map(|_| ())
    }

    /// Returns false when the caller's cancellation/deadline check stops the
    /// decoder. Check runs between every bounded inflation output block.
    pub(crate) fn feed_checked(
        &mut self,
        bytes: &[u8],
        mut keep_going: impl FnMut() -> bool,
    ) -> Result<bool, ValidationError> {
        if !keep_going() {
            return Ok(false);
        }
        if let Some(gzip) = &mut self.gzip {
            gzip.feed(bytes, &mut self.decoded, self.maximum, &mut keep_going)
        } else {
            charge_decoded(&mut self.decoded, bytes.len(), self.maximum)?;
            Ok(true)
        }
    }

    pub(crate) fn finish(&mut self) -> Result<(), ValidationError> {
        if self.gzip.as_ref().is_some_and(|gzip| {
            gzip.stage != GzipStage::Header || gzip.used != 0 || gzip.members == 0
        }) {
            Err(ValidationError::MalformedCompressed)
        } else {
            Ok(())
        }
    }
}

fn charge_decoded(
    decoded: &mut usize,
    additional: usize,
    maximum: usize,
) -> Result<(), ValidationError> {
    *decoded = decoded
        .checked_add(additional)
        .filter(|value| *value <= maximum)
        .ok_or(ValidationError::DecodedTooLarge)?;
    Ok(())
}

// Gzip's optional filename/comment/extra fields are skipped incrementally;
// unlike the high-level decoder, this parser never collects those fields.
#[derive(Clone, Copy, Eq, PartialEq)]
enum GzipStage {
    Header,
    ExtraLength,
    Extra,
    Filename,
    Comment,
    HeaderCrc,
    Deflate,
    Trailer,
}

struct GzipValidator {
    stage: GzipStage,
    flags: u8,
    fixed: [u8; 10],
    used: usize,
    extra: usize,
    header_crc: crc32fast::Hasher,
    data_crc: crc32fast::Hasher,
    member_size: u32,
    members: usize,
    inflater: Decompress,
}

impl GzipValidator {
    fn new() -> Self {
        Self {
            stage: GzipStage::Header,
            flags: 0,
            fixed: [0; 10],
            used: 0,
            extra: 0,
            header_crc: crc32fast::Hasher::new(),
            data_crc: crc32fast::Hasher::new(),
            member_size: 0,
            members: 0,
            inflater: Decompress::new(false),
        }
    }

    fn next_header_field(&mut self) {
        self.used = 0;
        self.stage = if self.flags & 4 != 0 {
            self.flags &= !4;
            GzipStage::ExtraLength
        } else if self.flags & 8 != 0 {
            self.flags &= !8;
            GzipStage::Filename
        } else if self.flags & 16 != 0 {
            self.flags &= !16;
            GzipStage::Comment
        } else if self.flags & 2 != 0 {
            self.flags &= !2;
            GzipStage::HeaderCrc
        } else {
            GzipStage::Deflate
        };
    }

    #[allow(clippy::too_many_lines)]
    fn feed(
        &mut self,
        mut bytes: &[u8],
        decoded: &mut usize,
        maximum: usize,
        keep_going: &mut dyn FnMut() -> bool,
    ) -> Result<bool, ValidationError> {
        while !bytes.is_empty() {
            if !keep_going() {
                return Ok(false);
            }
            match self.stage {
                GzipStage::Header => {
                    let byte = bytes[0];
                    bytes = &bytes[1..];
                    self.fixed[self.used] = byte;
                    self.used += 1;
                    self.header_crc.update(&[byte]);
                    if self.used == 10 {
                        if self.fixed[..3] != [0x1f, 0x8b, 8] || self.fixed[3] & 0xe0 != 0 {
                            return Err(ValidationError::MalformedCompressed);
                        }
                        self.flags = self.fixed[3];
                        self.next_header_field();
                    }
                }
                GzipStage::ExtraLength => {
                    let byte = bytes[0];
                    bytes = &bytes[1..];
                    self.fixed[self.used] = byte;
                    self.used += 1;
                    self.header_crc.update(&[byte]);
                    if self.used == 2 {
                        self.extra =
                            usize::from(u16::from_le_bytes([self.fixed[0], self.fixed[1]]));
                        self.stage = GzipStage::Extra;
                        if self.extra == 0 {
                            self.next_header_field();
                        }
                    }
                }
                GzipStage::Extra => {
                    let take = self.extra.min(bytes.len());
                    self.header_crc.update(&bytes[..take]);
                    bytes = &bytes[take..];
                    self.extra -= take;
                    if self.extra == 0 {
                        self.next_header_field();
                    }
                }
                GzipStage::Filename | GzipStage::Comment => {
                    let take = bytes
                        .iter()
                        .position(|byte| *byte == 0)
                        .map_or(bytes.len(), |pos| pos + 1);
                    let ended = bytes[take - 1] == 0;
                    self.header_crc.update(&bytes[..take]);
                    bytes = &bytes[take..];
                    if ended {
                        self.next_header_field();
                    }
                }
                GzipStage::HeaderCrc => {
                    self.fixed[self.used] = bytes[0];
                    self.used += 1;
                    bytes = &bytes[1..];
                    if self.used == 2 {
                        if u16::from_le_bytes([self.fixed[0], self.fixed[1]])
                            != (self.header_crc.clone().finalize() & 0xffff) as u16
                        {
                            return Err(ValidationError::MalformedCompressed);
                        }
                        self.next_header_field();
                    }
                }
                GzipStage::Deflate => {
                    let mut output = zeroize::Zeroizing::new([0_u8; 8192]);
                    let before_in = self.inflater.total_in();
                    let before_out = self.inflater.total_out();
                    let status = self
                        .inflater
                        .decompress(bytes, &mut output[..], FlushDecompress::None)
                        .map_err(|_| ValidationError::MalformedCompressed)?;
                    let read = usize::try_from(self.inflater.total_in() - before_in)
                        .map_err(|_| ValidationError::MalformedCompressed)?;
                    let written = usize::try_from(self.inflater.total_out() - before_out)
                        .map_err(|_| ValidationError::DecodedTooLarge)?;
                    charge_decoded(decoded, written, maximum)?;
                    self.data_crc.update(&output[..written]);
                    self.member_size = self
                        .member_size
                        .wrapping_add(u32::try_from(written).expect("bounded output block"));
                    bytes = &bytes[read..];
                    if status == Status::StreamEnd {
                        self.stage = GzipStage::Trailer;
                        self.used = 0;
                    } else if read == 0 && written == 0 {
                        return Err(ValidationError::MalformedCompressed);
                    }
                }
                GzipStage::Trailer => {
                    self.fixed[self.used] = bytes[0];
                    self.used += 1;
                    bytes = &bytes[1..];
                    if self.used == 8 {
                        let expected_crc =
                            u32::from_le_bytes(self.fixed[..4].try_into().expect("four bytes"));
                        let expected_size =
                            u32::from_le_bytes(self.fixed[4..8].try_into().expect("four bytes"));
                        if expected_crc != self.data_crc.clone().finalize()
                            || expected_size != self.member_size
                        {
                            return Err(ValidationError::MalformedCompressed);
                        }
                        self.members = self.members.saturating_add(1);
                        self.stage = GzipStage::Header;
                        self.used = 0;
                        self.header_crc.reset();
                        self.data_crc.reset();
                        self.member_size = 0;
                        self.inflater.reset(false);
                    }
                }
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn validate(data: &[u8], maximum: usize, chunk: usize) -> Result<(), ValidationError> {
        let mut validator = PayloadValidator::new(true, maximum);
        for bytes in data.chunks(chunk) {
            validator.feed(bytes)?;
        }
        validator.finish()
    }

    #[test]
    fn gzip_member_boundaries_optional_headers_and_header_crc() {
        let body = gzip(b"first member");
        let mut bytes = body[..10].to_vec();
        bytes[3] = 4 | 8 | 16 | 2;
        bytes.extend_from_slice(&3_u16.to_le_bytes());
        bytes.extend_from_slice(b"ext");
        bytes.extend_from_slice(b"filename\0comment\0");
        let header_crc = u16::try_from(crc32fast::hash(&bytes) & 0xffff).unwrap();
        bytes.extend_from_slice(&header_crc.to_le_bytes());
        let header_end = bytes.len();
        bytes.extend_from_slice(&body[10..]);
        bytes.extend_from_slice(&gzip(b"second"));
        for chunk in [1, 2, 7, 8192] {
            assert_eq!(validate(&bytes, 18, chunk), Ok(()));
            assert_eq!(
                validate(&bytes, 17, chunk),
                Err(ValidationError::DecodedTooLarge)
            );
        }
        bytes[header_end - 1] ^= 1;
        assert_eq!(
            validate(&bytes, 100, 1),
            Err(ValidationError::MalformedCompressed)
        );
    }

    #[test]
    fn gzip_rejects_crc_size_truncation_trailing_junk_and_reserved_flags() {
        let data = gzip(b"sensitive text");
        for end in 0..data.len() {
            assert_eq!(
                validate(&data[..end], 100, 1),
                Err(ValidationError::MalformedCompressed),
                "truncated at {end}"
            );
        }
        for index in [0, 2, 3, data.len() - 8, data.len() - 4] {
            let mut corrupt = data.clone();
            corrupt[index] ^= 0x80;
            assert_eq!(
                validate(&corrupt, 100, 3),
                Err(ValidationError::MalformedCompressed),
                "corrupt index {index}"
            );
        }
        let mut trailing = data.clone();
        trailing.extend_from_slice(b"junk");
        assert_eq!(
            validate(&trailing, 100, 3),
            Err(ValidationError::MalformedCompressed)
        );
        assert_eq!(validate(&gzip(b""), 0, 1), Ok(()));
    }

    #[test]
    fn long_gzip_metadata_is_skipped_without_retaining_it() {
        let body = gzip(b"payload");
        let mut header = body[..10].to_vec();
        header[3] = 8 | 16;
        let mut validator = PayloadValidator::new(true, 7);
        validator.feed(&header).unwrap();
        let metadata = [b'x'; 8192];
        for _ in 0..128 {
            validator.feed(&metadata).unwrap();
        }
        validator.feed(&[0]).unwrap();
        for _ in 0..128 {
            validator.feed(&metadata).unwrap();
        }
        validator.feed(&[0]).unwrap();
        validator.feed(&body[10..]).unwrap();
        validator.finish().unwrap();
        assert_eq!(validator.decoded, 7);
    }

    #[test]
    fn gzip_expansion_and_identity_have_the_same_decoded_ceiling() {
        let data = vec![b'x'; 1024 * 1024];
        let encoded = gzip(&data);
        assert_eq!(validate(&encoded, data.len(), 17), Ok(()));
        assert_eq!(
            validate(&encoded, data.len() - 1, 17),
            Err(ValidationError::DecodedTooLarge)
        );
        let mut identity = PayloadValidator::new(false, 3);
        identity.feed(b"123").unwrap();
        assert_eq!(identity.feed(b"4"), Err(ValidationError::DecodedTooLarge));
    }
    #[test]
    fn compressed_expansion_checks_interruption_between_output_blocks() {
        let encoded = gzip(&vec![b'x'; 1024 * 1024]);
        let mut validator = PayloadValidator::new(true, 1024 * 1024);
        let mut checks = 0;
        let completed = validator
            .feed_checked(&encoded, || {
                checks += 1;
                checks <= 20
            })
            .unwrap();
        assert!(!completed);
        assert!(validator.decoded < 1024 * 1024);
        assert!(validator.decoded <= 20 * 8192);
    }
    #[test]
    fn valid_gzip_matches_full_decoder_across_payload_and_chunk_sizes() {
        use std::io::Read;
        for length in [0, 1, 255, 8191, 8192, 8193, 32_000] {
            let data: Vec<u8> = (0..length)
                .map(|index| u8::try_from((index * 37 + index / 3) % 251).unwrap())
                .collect();
            let encoded = gzip(&data);
            let mut expected = Vec::new();
            flate2::read::MultiGzDecoder::new(encoded.as_slice())
                .read_to_end(&mut expected)
                .unwrap();
            assert_eq!(expected, data);
            for chunk in [1, 3, 8, 64, 8192] {
                assert_eq!(
                    validate(&encoded, length, chunk),
                    Ok(()),
                    "length {length}, chunk {chunk}"
                );
            }
        }
    }
}
