//! Exact-capacity allocations charged before allocation, including growth overlap.
use std::sync::Arc;

use crate::BodyStorageAccounting;

pub(super) struct Charge {
    accounting: Option<Arc<dyn BodyStorageAccounting>>,
    bytes: usize,
}

impl Charge {
    pub(super) fn empty(accounting: Option<Arc<dyn BodyStorageAccounting>>) -> Self {
        Self {
            accounting,
            bytes: 0,
        }
    }

    pub(super) fn new(
        accounting: Option<Arc<dyn BodyStorageAccounting>>,
        capacity: usize,
    ) -> Result<Self, ()> {
        let bytes = capacity;
        if let Some(accounting) = &accounting {
            accounting.try_charge(bytes).map_err(|_| ())?;
        }
        Ok(Self { accounting, bytes })
    }

    pub(super) fn accounting(&self) -> Option<Arc<dyn BodyStorageAccounting>> {
        self.accounting.clone()
    }

    pub(super) fn take(&mut self) -> Self {
        let empty = Self::empty(self.accounting());
        std::mem::replace(self, empty)
    }

    fn absorb(&mut self, mut other: Self) -> Result<(), ()> {
        self.bytes = self.bytes.checked_add(other.bytes).ok_or(())?;
        other.bytes = 0;
        Ok(())
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        if self.bytes != 0
            && let Some(accounting) = &self.accounting
        {
            accounting.release(self.bytes);
        }
    }
}

/// Geometric growth without reserving beyond the caller's semantic ceiling.
pub(super) fn bounded_growth(capacity: usize, required: usize, limit: usize) -> Option<usize> {
    if required > limit {
        return None;
    }
    if required <= capacity {
        return Some(capacity);
    }
    Some(
        capacity
            .checked_mul(2)
            .unwrap_or(limit)
            .min(limit)
            .max(required),
    )
}

/// Reallocate rather than realloc so the old and new capacities coexist under charge.
pub(super) fn reserve_vec<T>(
    value: &mut Vec<T>,
    charge: &mut Charge,
    required: usize,
) -> Result<(), ()> {
    if required <= value.capacity() {
        return Ok(());
    }
    let bytes = required.checked_mul(std::mem::size_of::<T>()).ok_or(())?;
    let new_charge = Charge::new(charge.accounting(), bytes)?;
    let mut replacement = Vec::new();
    if replacement.try_reserve_exact(required).is_err() || replacement.capacity() != required {
        drop(replacement);
        let accounting = new_charge.accounting();
        drop(new_charge);
        if let Some(accounting) = accounting {
            accounting.allocation_failed(bytes);
        }
        return Err(());
    }
    replacement.append(value);
    // Free the old allocation before its lease is released.
    drop(std::mem::replace(value, replacement));
    *charge = new_charge;
    Ok(())
}

pub(super) fn copy_string(
    value: &str,
    accounting: Option<Arc<dyn BodyStorageAccounting>>,
) -> Result<(String, Charge), ()> {
    let mut bytes = Vec::new();
    let mut charge = Charge::empty(accounting);
    reserve_vec(&mut bytes, &mut charge, value.len())?;
    bytes.extend_from_slice(value.as_bytes());
    Ok((
        String::from_utf8(bytes).expect("copied valid UTF-8"),
        charge,
    ))
}

pub(super) fn append_string(
    value: &mut String,
    charge: &mut Charge,
    suffix: &str,
    newline: bool,
) -> Result<(), ()> {
    let required = value
        .len()
        .checked_add(suffix.len())
        .and_then(|n| n.checked_add(usize::from(newline)))
        .ok_or(())?;
    if required > value.capacity() {
        let mut replacement = Vec::new();
        let mut replacement_charge = Charge::empty(charge.accounting());
        let growth = value
            .capacity()
            .checked_mul(2)
            .unwrap_or(required)
            .max(required);
        reserve_vec(&mut replacement, &mut replacement_charge, growth)?;
        replacement.extend_from_slice(value.as_bytes());
        drop(std::mem::replace(
            value,
            String::from_utf8(replacement).expect("copied valid UTF-8"),
        ));
        *charge = replacement_charge;
    }
    value.push_str(suffix);
    if newline {
        value.push('\n');
    }
    Ok(())
}

pub(super) fn append_comment(
    comments: &mut Vec<String>,
    metadata: &mut Charge,
    text: &mut Charge,
    value: &str,
) -> Result<(), ()> {
    let required = comments.len().checked_add(1).ok_or(())?;
    let growth = if required > comments.capacity() {
        comments
            .capacity()
            .checked_mul(2)
            .unwrap_or(required)
            .max(required)
    } else {
        required
    };
    reserve_vec(comments, metadata, growth)?;
    let (value, charge) = copy_string(value, text.accounting())?;
    text.absorb(charge)?;
    comments.push(value);
    Ok(())
}

pub(super) struct ChargedBytes {
    bytes: Vec<u8>,
    _charge: Charge,
}
impl ChargedBytes {
    pub(super) fn new(bytes: Vec<u8>, charge: Charge) -> Self {
        Self {
            bytes,
            _charge: charge,
        }
    }
}
impl Drop for ChargedBytes {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bytes.zeroize();
    }
}
impl AsRef<[u8]> for ChargedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

pub(super) fn copy_bytes(
    value: &[u8],
    accounting: Option<Arc<dyn BodyStorageAccounting>>,
) -> Result<ChargedBytes, ()> {
    let mut bytes = Vec::new();
    let mut charge = Charge::empty(accounting);
    reserve_vec(&mut bytes, &mut charge, value.len())?;
    bytes.extend_from_slice(value);
    Ok(ChargedBytes {
        bytes,
        _charge: charge,
    })
}

impl std::ops::Deref for ChargedBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Decoder, SseResponseLimits, SseResponseRelayErrorKind};
    use super::*;
    use crate::BodyStorageChargeError;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Accounting {
        state: Mutex<(usize, usize)>,
        limit: usize,
        attempts: AtomicUsize,
    }
    impl Accounting {
        fn new(limit: usize) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new((0, 0)),
                limit,
                attempts: AtomicUsize::new(0),
            })
        }
        fn live(&self) -> usize {
            self.state.lock().unwrap().0
        }
        fn peak(&self) -> usize {
            self.state.lock().unwrap().1
        }
    }
    impl BodyStorageAccounting for Accounting {
        fn try_charge(&self, bytes: usize) -> Result<(), BodyStorageChargeError> {
            self.attempts.fetch_add(1, Ordering::Relaxed);
            let mut state = self.state.lock().unwrap();
            let next = state
                .0
                .checked_add(bytes)
                .ok_or(BodyStorageChargeError::Unavailable)?;
            if next > self.limit {
                return Err(BodyStorageChargeError::QuotaSubjectCapacityExceeded);
            }
            state.0 = next;
            state.1 = state.1.max(next);
            Ok(())
        }
        fn allocation_failed(&self, _: usize) {
            panic!("allocator unexpectedly failed");
        }
        fn release(&self, bytes: usize) {
            let mut state = self.state.lock().unwrap();
            state.0 = state.0.checked_sub(bytes).expect("balanced release");
        }
    }

    #[test]
    fn charged_storage_fragmented_parser_buffer_grows_logarithmically_within_limit() {
        let accounting = Accounting::new(usize::MAX);
        let limits = SseResponseLimits::new(1, 4096, 4098).unwrap();
        let mut decoder = Decoder::new_passive(limits, accounting.clone());
        let initial = accounting.attempts.load(Ordering::Relaxed);
        for _ in 0..4099 {
            decoder.append(b"x").unwrap();
            assert!(decoder.buffer.capacity() <= 4099);
        }
        // Capacities 1, 2, 4, ... 4096, then the exact semantic ceiling 4099.
        assert_eq!(accounting.attempts.load(Ordering::Relaxed) - initial, 14);
        assert_eq!(decoder.buffer.as_slice(), vec![b'x'; 4099]);
        let attempts = accounting.attempts.load(Ordering::Relaxed);
        assert!(matches!(
            decoder.append(b"x"),
            Err(SseResponseRelayErrorKind::EventTooLarge)
        ));
        assert_eq!(accounting.attempts.load(Ordering::Relaxed), attempts);
        drop(decoder);
        assert_eq!(accounting.live(), 0);
    }

    #[test]
    fn charged_storage_growth_accounts_old_and_new_and_preserves_rejected_contents() {
        let accounting = Accounting::new(usize::MAX);
        let mut charge = Charge::empty(Some(accounting.clone()));
        let mut bytes = Vec::new();
        reserve_vec(&mut bytes, &mut charge, 128).unwrap();
        bytes.extend_from_slice(b"retained");
        reserve_vec(&mut bytes, &mut charge, 256).unwrap();
        assert_eq!(accounting.peak(), 128 + 256);
        assert_eq!(bytes, b"retained");
        drop(bytes);
        drop(charge);
        assert_eq!(accounting.live(), 0);

        let accounting = Accounting::new(200);
        let mut charge = Charge::empty(Some(accounting.clone()));
        let mut bytes = Vec::new();
        reserve_vec(&mut bytes, &mut charge, 128).unwrap();
        bytes.extend_from_slice(b"retained");
        let before = accounting.live();
        assert!(reserve_vec(&mut bytes, &mut charge, 256).is_err());
        assert_eq!(bytes, b"retained");
        assert_eq!(accounting.live(), before);
        drop(bytes);
        drop(charge);
        assert_eq!(accounting.live(), 0);
    }

    #[test]
    fn charged_storage_string_growth_keeps_old_text_until_new_storage_is_admitted() {
        let accounting = Accounting::new(160);
        let (mut text, mut charge) =
            copy_string(&"a".repeat(64), Some(accounting.clone())).unwrap();
        let live = accounting.live();
        assert!(append_string(&mut text, &mut charge, &"b".repeat(64), false).is_err());
        assert_eq!(text, "a".repeat(64));
        assert_eq!(accounting.live(), live);
        drop(text);
        drop(charge);
        assert_eq!(accounting.live(), 0);

        let accounting = Accounting::new(4096);
        let (mut text, mut charge) = copy_string("original", Some(accounting.clone())).unwrap();
        append_string(&mut text, &mut charge, " appended", true).unwrap();
        assert_eq!(text, "original appended\n");
        assert_eq!(accounting.peak(), 8 + 18);
        drop(text);
        drop(charge);
        assert_eq!(accounting.live(), 0);
    }

    #[test]
    fn charged_storage_bytes_release_only_after_last_clone() {
        let accounting = Accounting::new(4096);
        let bytes =
            bytes::Bytes::from_owner(copy_bytes(b"payload", Some(accounting.clone())).unwrap());
        let clone = bytes.clone();
        let live = accounting.live();
        assert_eq!(live, bytes.len());
        drop(bytes);
        assert_eq!(accounting.live(), live);
        assert_eq!(clone.as_ref(), b"payload");
        drop(clone);
        assert_eq!(accounting.live(), 0);
    }

    #[test]
    fn charged_storage_passive_parser_retains_event_charge_but_no_wire_copy() {
        let accounting = Accounting::new(16384);
        let limits = SseResponseLimits::new(4096, 1024, 4096).unwrap();
        let mut decoder = Decoder::new_passive(limits, accounting.clone());
        decoder.append(b"\xef\xbb\xbfdata: hello\nevent: original\nevent: replacement\nid: x\nretry: 1\n:comment\n\n").unwrap();
        let block = decoder.next_block(false).unwrap().unwrap();
        assert_eq!(block.data, "hello");
        assert_eq!(block.event_type.as_deref(), Some("replacement"));
        assert_eq!(block.comments, ["comment"]);
        assert_eq!(decoder.unpublished_wire.capacity(), 0);
        drop(decoder);
        assert!(
            accounting.live()
                >= block.data.capacity()
                    + block.comments.capacity() * std::mem::size_of::<String>()
        );
        drop(block);
        assert_eq!(accounting.live(), 0);
    }

    #[test]
    fn charged_storage_many_empty_comments_are_bounded_by_metadata_capacity() {
        let accounting = Accounting::new(4096);
        let limits = SseResponseLimits::new(4096, 1024, 4096).unwrap();
        let mut decoder = Decoder::new_passive(limits, accounting.clone());
        let mut rejected = false;
        for _ in 0..1024 {
            decoder.append(b":\n").unwrap();
            match decoder.next_block(false) {
                Err(SseResponseRelayErrorKind::AtCapacity) => {
                    rejected = true;
                    break;
                }
                Ok(None) => {}
                _ => panic!("unexpected parser outcome"),
            }
        }
        assert!(rejected, "empty strings still consume Vec<String> metadata");
        assert!(accounting.peak() <= 4096);
        assert!(decoder.event.block.comments.len() < 128);
        drop(decoder);
        assert_eq!(accounting.live(), 0);
    }
}
