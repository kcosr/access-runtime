//! Fallible retained payload storage. Charges follow allocations, including
//! coexistence during growth; aliases share the owning buffer rather than charge.
use crate::{BodyStorageAccounting, RuntimeError};
use std::{ops::Deref, sync::Arc};
use zeroize::Zeroizing;

pub(crate) struct StorageCharge {
    accounting: Arc<dyn BodyStorageAccounting>,
    bytes: usize,
}
impl StorageCharge {
    pub(crate) fn new(
        accounting: Arc<dyn BodyStorageAccounting>,
        bytes: usize,
    ) -> Result<Self, RuntimeError> {
        accounting
            .try_charge(bytes)
            .map_err(RuntimeError::BodyStorageCharge)?;
        Ok(Self { accounting, bytes })
    }
}
impl Drop for StorageCharge {
    fn drop(&mut self) {
        self.accounting.release(self.bytes);
    }
}

pub(crate) struct PayloadBuffer {
    // Allocation must be dropped before the associated charge.
    bytes: Zeroizing<Vec<u8>>,
    charge: StorageCharge,
    ceiling: usize,
}
impl PayloadBuffer {
    pub(crate) fn new(accounting: Arc<dyn BodyStorageAccounting>, ceiling: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::new()),
            charge: StorageCharge {
                accounting,
                bytes: 0,
            },
            ceiling,
        }
    }
    pub(crate) fn accounting(&self) -> Arc<dyn BodyStorageAccounting> {
        Arc::clone(&self.charge.accounting)
    }
    pub(crate) fn capacity(&self) -> usize {
        self.bytes.capacity()
    }
    pub(crate) fn reserve(&mut self, required: usize) -> Result<(), RuntimeError> {
        if required > self.ceiling {
            return Err(RuntimeError::LimitExceeded);
        }
        if required <= self.capacity() {
            return Ok(());
        }
        let target = self
            .capacity()
            .saturating_mul(2)
            .max(required)
            .min(self.ceiling);
        let mut charge = StorageCharge::new(self.accounting(), target)?;
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.try_reserve_exact(target).map_err(|_| {
            self.charge.accounting.allocation_failed(target);
            RuntimeError::BodyStorageCharge(crate::BodyStorageChargeError::Unavailable)
        })?;
        // Vec may expose a larger capacity than requested. Account that capacity
        // before copying any payload; failure preserves the original allocation.
        if bytes.capacity() > target {
            self.charge
                .accounting
                .try_charge(bytes.capacity() - target)
                .map_err(RuntimeError::BodyStorageCharge)?;
            charge.bytes = bytes.capacity();
        }
        bytes.extend_from_slice(&self.bytes);
        self.bytes = bytes;
        self.charge = charge;
        Ok(())
    }
    pub(crate) fn extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), RuntimeError> {
        let required = self
            .len()
            .checked_add(bytes.len())
            .ok_or(RuntimeError::LimitExceeded)?;
        self.reserve(required)?;
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
    pub(crate) fn discard_prefix(&mut self, length: usize) {
        self.bytes.drain(..length);
    }
}
impl Deref for PayloadBuffer {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PayloadBudget;
    #[test]
    fn capacity_is_retained_and_aliases_do_not_duplicate_charges() {
        let budget = PayloadBudget::new(128).unwrap();
        let mut buffer = PayloadBuffer::new(budget.clone(), 64);
        buffer.extend_from_slice(b"abcd").unwrap();
        assert_eq!(budget.used_bytes(), buffer.capacity());
        buffer.discard_prefix(4);
        assert_eq!(budget.used_bytes(), buffer.capacity());
        let buffer = Arc::new(buffer);
        let alias = Arc::clone(&buffer);
        drop(buffer);
        assert_eq!(budget.used_bytes(), alias.capacity());
        drop(alias);
        assert_eq!(budget.used_bytes(), 0);
    }
    #[test]
    fn failed_growth_preserves_original_and_releases_attempted_charge() {
        let budget = PayloadBudget::new(10).unwrap();
        let mut buffer = PayloadBuffer::new(budget.clone(), 20);
        buffer.extend_from_slice(b"abcd").unwrap();
        // Growing to eight bytes temporarily coexists with the original four.
        assert!(buffer.extend_from_slice(b"efgh").is_err());
        assert_eq!(&*buffer, b"abcd");
        assert_eq!(budget.used_bytes(), 4);
        assert!(buffer.extend_from_slice(&[0; 20]).is_err());
        assert_eq!(&*buffer, b"abcd");
        drop(buffer);
        assert_eq!(budget.used_bytes(), 0);
    }
    #[test]
    fn growing_and_copying_charge_distinct_allocations() {
        let budget = PayloadBudget::new(64).unwrap();
        let mut source = PayloadBuffer::new(budget.clone(), 32);
        source.extend_from_slice(b"abcd").unwrap();
        source.extend_from_slice(b"efgh").unwrap();
        assert_eq!(budget.used_bytes(), source.capacity());
        let mut copy = PayloadBuffer::new(source.accounting(), 32);
        copy.extend_from_slice(&source).unwrap();
        assert_eq!(budget.used_bytes(), source.capacity() + copy.capacity());
        drop(source);
        assert_eq!(&*copy, b"abcdefgh");
        drop(copy);
        assert_eq!(budget.used_bytes(), 0);
    }
}
