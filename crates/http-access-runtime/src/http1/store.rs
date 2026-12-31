use std::fmt;

use allocator_api2::{boxed::Box as FallibleBox, vec::Vec as FallibleVec};
use zeroize::Zeroize;

/// Minimum storage and maximum accepted HTTP/1 head size.
pub const PARSER_STORE_BYTES: usize = 64 * 1024;

/// A fixed-capacity, zeroizing store for incremental HTTP/1 parsing.
pub struct ParserStore {
    bytes: FallibleBox<[u8]>,
    start: usize,
    end: usize,
    head_scan_cursor: usize,
    head_scan_pending_cr: bool,
    head_scan_crlf_pairs: u8,
    #[cfg(test)]
    head_scan_inspected: usize,
    #[cfg(any(test, feature = "dev-harness"))]
    zeroized_bytes: usize,
    #[cfg(any(test, feature = "dev-harness"))]
    moved_bytes: usize,
}

impl ParserStore {
    /// Allocates a store with [`PARSER_STORE_BYTES`] of capacity.
    ///
    /// # Errors
    ///
    /// Returns [`ParserStoreAllocationError`] when allocation fails.
    pub fn try_new() -> Result<Self, ParserStoreAllocationError> {
        Self::try_with_capacity(PARSER_STORE_BYTES)
    }

    /// Allocates a store with at least the protocol minimum capacity.
    ///
    /// # Errors
    ///
    /// Returns [`ParserStoreAllocationError`] when `capacity` is below
    /// [`PARSER_STORE_BYTES`] or allocation fails.
    pub fn try_with_capacity(capacity: usize) -> Result<Self, ParserStoreAllocationError> {
        if capacity < PARSER_STORE_BYTES {
            return Err(ParserStoreAllocationError);
        }
        let mut bytes = FallibleVec::new();
        bytes
            .try_reserve_exact(capacity)
            .map_err(|_| ParserStoreAllocationError)?;
        bytes.resize(capacity, 0);
        let bytes: FallibleBox<[u8]> = bytes.into_boxed_slice();
        Ok(Self {
            bytes,
            start: 0,
            end: 0,
            head_scan_cursor: 0,
            head_scan_pending_cr: false,
            head_scan_crlf_pairs: 0,
            #[cfg(test)]
            head_scan_inspected: 0,
            #[cfg(any(test, feature = "dev-harness"))]
            zeroized_bytes: 0,
            #[cfg(any(test, feature = "dev-harness"))]
            moved_bytes: 0,
        })
    }

    /// Returns the allocated capacity.
    #[cfg(any(test, feature = "dev-harness"))]
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.bytes.len()
    }

    /// Returns the number of initialized bytes available for parsing.
    #[must_use]
    pub fn initialized_len(&self) -> usize {
        self.end - self.start
    }

    /// Returns the initialized bytes available for parsing.
    #[must_use]
    pub fn initialized(&self) -> &[u8] {
        &self.bytes[self.start..self.end]
    }

    /// Returns the uninitialized logical suffix as zero-initialized writable storage.
    pub fn writable(&mut self) -> &mut [u8] {
        if self.end == self.bytes.len() && self.start != 0 {
            self.compact();
        }
        &mut self.bytes[self.end..]
    }

    /// Commits `count` bytes previously written through [`Self::writable`].
    ///
    /// # Errors
    ///
    /// Returns [`ParserStoreError::CapacityExceeded`] when the committed region
    /// would exceed the fixed capacity.
    pub fn commit_written(&mut self, count: usize) -> Result<(), ParserStoreError> {
        self.end = self
            .end
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(ParserStoreError::CapacityExceeded)?;
        Ok(())
    }

    /// Appends bytes to the initialized region for development and conformance harnesses.
    ///
    /// # Errors
    ///
    /// Returns [`ParserStoreError::CapacityExceeded`] when the bytes do not fit.
    #[cfg(any(test, feature = "dev-harness"))]
    pub fn append(&mut self, input: &[u8]) -> Result<(), ParserStoreError> {
        if input.len() > self.bytes.len() - self.end && self.start != 0 {
            self.compact();
        }
        let end = self
            .end
            .checked_add(input.len())
            .ok_or(ParserStoreError::CapacityExceeded)?;
        if end > self.bytes.len() {
            return Err(ParserStoreError::CapacityExceeded);
        }
        self.bytes[self.end..end].copy_from_slice(input);
        self.end = end;
        Ok(())
    }

    pub(crate) fn consume_prefix(&mut self, count: usize) -> Result<(), ParserStoreError> {
        if count > self.initialized_len() {
            return Err(ParserStoreError::InvalidReclamation);
        }
        let consumed_end = self.start + count;
        self.bytes[self.start..consumed_end].zeroize();
        #[cfg(any(test, feature = "dev-harness"))]
        {
            self.zeroized_bytes += count;
        }
        self.start = consumed_end;
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
        self.reset_head_scan();
        Ok(())
    }

    /// Zeroizes all storage and resets the parser state.
    pub fn wipe(&mut self) {
        self.bytes.zeroize();
        #[cfg(any(test, feature = "dev-harness"))]
        {
            self.zeroized_bytes += self.bytes.len();
        }
        self.start = 0;
        self.end = 0;
        self.reset_head_scan();
    }

    pub(super) fn scan_head_end(&mut self) -> Result<Option<usize>, HeadScanError> {
        while self.head_scan_cursor < self.initialized_len() {
            let byte = self.bytes[self.start + self.head_scan_cursor];
            self.head_scan_cursor += 1;
            #[cfg(test)]
            {
                self.head_scan_inspected += 1;
            }

            if self.head_scan_pending_cr {
                if byte != b'\n' {
                    return Err(HeadScanError::NonCanonicalLineEnding);
                }
                self.head_scan_pending_cr = false;
                self.head_scan_crlf_pairs += 1;
                if self.head_scan_crlf_pairs == 2 {
                    return Ok(Some(self.head_scan_cursor));
                }
            } else {
                match byte {
                    b'\r' => self.head_scan_pending_cr = true,
                    b'\n' => return Err(HeadScanError::NonCanonicalLineEnding),
                    _ => self.head_scan_crlf_pairs = 0,
                }
            }
        }
        Ok(None)
    }

    fn reset_head_scan(&mut self) {
        self.head_scan_cursor = 0;
        self.head_scan_pending_cr = false;
        self.head_scan_crlf_pairs = 0;
    }

    fn compact(&mut self) {
        if self.start == 0 {
            return;
        }
        let retained = self.initialized_len();
        self.bytes.copy_within(self.start..self.end, 0);
        self.bytes[retained..self.end].zeroize();
        #[cfg(any(test, feature = "dev-harness"))]
        {
            self.moved_bytes += retained;
            self.zeroized_bytes += self.end - retained;
        }
        self.start = 0;
        self.end = retained;
    }

    #[cfg(test)]
    pub(crate) fn inspected_head_bytes_for_test(&self) -> usize {
        self.head_scan_inspected
    }

    /// Returns the cumulative number of bytes zeroized by this store.
    #[cfg(any(test, feature = "dev-harness"))]
    #[must_use]
    pub fn zeroized_bytes(&self) -> usize {
        self.zeroized_bytes
    }

    /// Returns the cumulative number of retained bytes moved during compaction.
    #[cfg(any(test, feature = "dev-harness"))]
    #[must_use]
    pub fn moved_bytes(&self) -> usize {
        self.moved_bytes
    }

    /// Reports whether every byte in the backing storage is zero.
    #[cfg(any(test, feature = "dev-harness"))]
    #[must_use]
    pub fn storage_is_zeroed(&self) -> bool {
        self.bytes.iter().all(|byte| *byte == 0)
    }

    #[cfg(test)]
    pub(crate) fn inactive_storage_is_zeroed_for_test(&self) -> bool {
        self.bytes[..self.start].iter().all(|byte| *byte == 0)
            && self.bytes[self.end..].iter().all(|byte| *byte == 0)
    }
}

impl Drop for ParserStore {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Failure to allocate a requested parser store.
pub struct ParserStoreAllocationError;

impl fmt::Display for ParserStoreAllocationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "could not allocate the requested HTTP/1 parser store"
        )
    }
}

impl std::error::Error for ParserStoreAllocationError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Parser store capacity and reclamation failures.
pub enum ParserStoreError {
    /// Committing or appending bytes would exceed the fixed capacity.
    CapacityExceeded,
    /// Reclamation exceeded the initialized byte count.
    InvalidReclamation,
}

impl fmt::Display for ParserStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapacityExceeded => formatter.write_str("HTTP/1 parser store capacity exceeded"),
            Self::InvalidReclamation => {
                formatter.write_str("HTTP/1 parser store reclamation exceeded initialized bytes")
            }
        }
    }
}

impl std::error::Error for ParserStoreError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HeadScanError {
    NonCanonicalLineEnding,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_store_allocation_capacity_and_complete_wipe_are_exact() {
        let mut store = ParserStore::try_new().unwrap();
        assert_eq!(store.capacity(), PARSER_STORE_BYTES);
        store.writable().fill(0xa5);
        store.commit_written(PARSER_STORE_BYTES).unwrap();

        store.wipe();

        assert_eq!(store.initialized_len(), 0);
        assert!(store.storage_is_zeroed());
    }

    #[test]
    fn caller_selected_capacity_preserves_minimum_protocol_head_space() {
        assert!(ParserStore::try_with_capacity(PARSER_STORE_BYTES - 1).is_err());

        let capacity = PARSER_STORE_BYTES + 4096;
        let mut store = ParserStore::try_with_capacity(capacity).unwrap();
        assert_eq!(store.capacity(), capacity);
        store.writable().fill(0xa5);
        store.commit_written(capacity).unwrap();
        store.wipe();
        assert!(store.storage_is_zeroed());
    }

    #[test]
    fn parser_store_reclamation_wipes_every_nonretained_byte() {
        let mut store = ParserStore::try_new().unwrap();
        store.append(b"secret-headbody").unwrap();

        store.consume_prefix(b"secret-head".len()).unwrap();

        assert_eq!(store.initialized(), b"body");
        assert!(store.inactive_storage_is_zeroed_for_test());
        assert_eq!(store.zeroized_bytes(), b"secret-head".len());
        assert_eq!(store.moved_bytes(), 0);
    }

    #[test]
    fn parser_store_rejects_capacity_and_reclamation_overflow() {
        let mut store = ParserStore::try_new().unwrap();
        assert_eq!(
            store.commit_written(PARSER_STORE_BYTES + 1),
            Err(ParserStoreError::CapacityExceeded)
        );
        assert_eq!(
            store.consume_prefix(1),
            Err(ParserStoreError::InvalidReclamation)
        );
    }

    #[test]
    fn bytewise_reclamation_zeroization_work_is_linear() {
        let mut store = ParserStore::try_new().unwrap();
        for _ in 0..4096 {
            store.append(b"x").unwrap();
            store.consume_prefix(1).unwrap();
        }
        assert_eq!(store.zeroized_bytes(), 4096);

        store.append(b"sensitive").unwrap();
        let before_wipe = store.zeroized_bytes();
        store.wipe();
        assert_eq!(store.zeroized_bytes() - before_wipe, PARSER_STORE_BYTES);
        assert!(store.storage_is_zeroed());
    }
}
