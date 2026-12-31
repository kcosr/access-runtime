//! Bounded, passive-only HTTP content decoding before SSE framing.

use std::io::{self, Write};

use super::storage::{Charge, ChargedBytes, bounded_growth, reserve_vec};
use flate2::write::MultiGzDecoder;
use http_access_types::HeaderField;
use std::sync::Arc;

use super::SseResponseLimits;

// The pinned pure-Rust flate2 decoder bounds each extra/name/comment field at
// 65,535 bytes (rounded up for vector capacity). Member transitions construct
// the next DEFLATE state/zio buffer before dropping the previous pair.
const GZIP_HEADER_STORAGE: usize = 3 * 65_536;
const GZIP_OUTPUT_BUFFER: usize = 32 * 1024;

#[derive(Clone, Copy)]
pub(super) enum PassiveSseCoding {
    Identity,
    Gzip,
}

impl PassiveSseCoding {
    pub(super) fn from_headers(headers: &[HeaderField]) -> Option<Self> {
        match crate::parse_content_codings(headers).ok()?.as_slice() {
            [] | [crate::EntityCoding::Identity] => Some(Self::Identity),
            [crate::EntityCoding::Gzip] => Some(Self::Gzip),
            _ => None,
        }
    }

    pub(super) fn fixed_workspace(self) -> Option<usize> {
        match self {
            Self::Identity => Some(0),
            Self::Gzip => GZIP_HEADER_STORAGE.checked_add(
                2 * (GZIP_OUTPUT_BUFFER + crate::upgrade_runtime::WEBSOCKET_INFLATE_STATE_BYTES),
            ),
        }
    }
}

pub(super) enum PassiveSseContentDecoder {
    Identity,
    Gzip {
        decoder: Box<MultiGzDecoder<BoundedOutput>>,
        _workspace: Charge,
    },
}

impl PassiveSseContentDecoder {
    pub(super) fn new(
        coding: PassiveSseCoding,
        limits: SseResponseLimits,
        accounting: Arc<dyn crate::BodyStorageAccounting>,
    ) -> Result<Self, ()> {
        match coding {
            PassiveSseCoding::Identity => Ok(Self::Identity),
            PassiveSseCoding::Gzip => {
                let workspace = Charge::new(
                    Some(Arc::clone(&accounting)),
                    coding.fixed_workspace().ok_or(())?,
                )?;
                let output = BoundedOutput {
                    bytes: Vec::new(),
                    charge: Charge::empty(Some(accounting)),
                    limit: limits
                        .max_event_bytes()
                        .checked_add(limits.max_source_chunk_bytes())
                        .ok_or(())?,
                };
                Ok(Self::Gzip {
                    decoder: Box::new(MultiGzDecoder::new(output)),
                    _workspace: workspace,
                })
            }
        }
    }

    /// `None` preserves the original identity chunk without another copy.
    pub(super) fn decode(&mut self, bytes: &[u8]) -> io::Result<Option<ChargedBytes>> {
        match self {
            Self::Identity => Ok(None),
            Self::Gzip { decoder, .. } => {
                decoder.write_all(bytes)?;
                decoder.flush()?;
                let output = decoder.get_mut();
                let accounting = output.charge.accounting();
                Ok(Some(ChargedBytes::new(
                    std::mem::take(&mut output.bytes),
                    std::mem::replace(&mut output.charge, Charge::empty(accounting)),
                )))
            }
        }
    }

    pub(super) fn finish(&mut self) -> io::Result<()> {
        match self {
            Self::Identity => Ok(()),
            Self::Gzip { decoder, .. } => {
                decoder.try_finish()?;
                // Every input write was flushed before its decoded bytes were
                // exposed. A successful end must not hide additional content.
                if decoder.get_ref().bytes.is_empty() {
                    Ok(())
                } else {
                    Err(io::Error::other("unconsumed decoded SSE tail"))
                }
            }
        }
    }
}

pub(super) struct BoundedOutput {
    bytes: Vec<u8>,
    charge: Charge,
    limit: usize,
}

impl Write for BoundedOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.bytes.len());
        if bytes.len() > remaining {
            return Err(io::Error::other("decoded SSE chunk exceeds admitted limit"));
        }
        let required = self
            .bytes
            .len()
            .checked_add(bytes.len())
            .ok_or_else(|| io::Error::other("decoded SSE length overflow"))?;
        let capacity = bounded_growth(self.bytes.capacity(), required, self.limit)
            .ok_or_else(|| io::Error::other("decoded SSE capacity exceeds admitted limit"))?;
        reserve_vec(&mut self.bytes, &mut self.charge, capacity)
            .map_err(|()| io::Error::other("decoded SSE allocation unavailable"))?;
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for BoundedOutput {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bytes.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BodyStorageAccounting, BodyStorageChargeError};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Accounting {
        attempts: AtomicUsize,
        live: AtomicUsize,
        peak: AtomicUsize,
    }

    impl BodyStorageAccounting for Accounting {
        fn try_charge(&self, bytes: usize) -> Result<(), BodyStorageChargeError> {
            self.attempts.fetch_add(1, Ordering::Relaxed);
            let live = self.live.fetch_add(bytes, Ordering::Relaxed) + bytes;
            self.peak.fetch_max(live, Ordering::Relaxed);
            Ok(())
        }

        fn allocation_failed(&self, _: usize) {
            panic!("unexpected allocator failure");
        }

        fn release(&self, bytes: usize) {
            let previous = self.live.fetch_sub(bytes, Ordering::Relaxed);
            assert!(previous >= bytes);
        }
    }

    #[test]
    fn fragmented_gzip_output_grows_logarithmically_with_charged_overlap() {
        let accounting = Arc::new(Accounting::default());
        let mut output = BoundedOutput {
            bytes: Vec::new(),
            charge: Charge::empty(Some(accounting.clone())),
            limit: 4099,
        };
        for _ in 0..4099 {
            output.write_all(b"x").unwrap();
            assert!(output.bytes.capacity() <= output.limit);
        }
        assert_eq!(accounting.attempts.load(Ordering::Relaxed), 14);
        assert_eq!(output.bytes, vec![b'x'; 4099]);
        assert_eq!(accounting.peak.load(Ordering::Relaxed), 4096 + 4099);
        let live = accounting.live.load(Ordering::Relaxed);
        assert!(output.write_all(b"x").is_err());
        assert_eq!(accounting.attempts.load(Ordering::Relaxed), 14);
        assert_eq!(accounting.live.load(Ordering::Relaxed), live);
        drop(output);
        assert_eq!(accounting.live.load(Ordering::Relaxed), 0);
    }
}
