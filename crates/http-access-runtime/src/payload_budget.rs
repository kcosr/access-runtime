//! Shared operational retained-storage accounting, independent of count admission.
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::{BodyStorageAccounting, BodyStorageChargeError, RuntimeError};

/// Policy for exhaustion of a shared screening count or payload-byte budget.
///
/// This is separate from hook failure and never overrides an accepted denial,
/// a required output, or a hard transport limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapacityAction {
    /// Fail the affected operation with a capacity error.
    Error,
    /// Continue forwarding through the bounded capacity fallback path.
    Continue,
}

/// Process-shared operational byte budget for retained payload storage.
///
/// Owners attach charges to retained allocations and release them when those
/// allocations are discarded. This is not a process RSS or allocator-overhead
/// estimate. Byte admission is nonblocking and independent of operation counts.
#[derive(Debug)]
pub struct PayloadBudget {
    used: AtomicUsize,
    pub(crate) maximum: usize,
}

impl PayloadBudget {
    /// Creates a positive addressable byte budget, without a semaphore/u32 cap.
    ///
    /// # Errors
    /// Rejects a zero capacity.
    pub fn new(maximum: usize) -> Result<Arc<Self>, RuntimeError> {
        if maximum == 0 {
            return Err(RuntimeError::InvalidInput);
        }
        Ok(Arc::new(Self {
            used: AtomicUsize::new(0),
            maximum,
        }))
    }

    /// Returns the configured operational byte capacity.
    #[must_use]
    pub const fn maximum_bytes(&self) -> usize {
        self.maximum
    }

    /// Returns a concurrent snapshot of currently charged storage.
    #[must_use]
    pub fn used_bytes(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    pub(crate) fn charge(self: &Arc<Self>, bytes: usize) -> Result<PayloadCharge, RuntimeError> {
        self.try_charge(bytes)
            .map_err(RuntimeError::BodyStorageCharge)?;
        Ok(PayloadCharge {
            admission: Arc::clone(self),
            bytes,
        })
    }
}

impl BodyStorageAccounting for PayloadBudget {
    fn try_charge(&self, bytes: usize) -> Result<(), BodyStorageChargeError> {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|next| *next <= self.maximum)
            })
            .map(|_| ())
            .map_err(|_| BodyStorageChargeError::GlobalCapacityExceeded)
    }
    fn allocation_failed(&self, _requested_capacity: usize) {}
    fn release(&self, bytes: usize) {
        self.used.fetch_sub(bytes, Ordering::AcqRel);
    }
}

pub(crate) struct PayloadCharge {
    admission: Arc<PayloadBudget>,
    bytes: usize,
}
impl Drop for PayloadCharge {
    fn drop(&mut self) {
        self.admission.release(self.bytes);
    }
}
impl PayloadCharge {
    pub(crate) fn merge(&mut self, mut addition: Self) {
        assert!(
            Arc::ptr_eq(&self.admission, &addition.admission),
            "payload charges must share an owner"
        );
        self.bytes = self
            .bytes
            .checked_add(addition.bytes)
            .expect("admitted charges are addressable");
        addition.bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_and_merged_charges_release_exactly_once() {
        let budget = PayloadBudget::new(100).unwrap();
        let mut first = budget.charge(60).unwrap();
        assert!(matches!(
            budget.charge(41),
            Err(RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::GlobalCapacityExceeded
            ))
        ));
        assert_eq!(budget.used_bytes(), 60);
        first.merge(budget.charge(40).unwrap());
        assert_eq!(budget.used_bytes(), 100);
        drop(first);
        assert_eq!(budget.used_bytes(), 0);
    }
    #[test]
    fn concurrent_owners_cannot_exceed_shared_capacity() {
        let budget = PayloadBudget::new(32).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(16));
        std::thread::scope(|scope| {
            for _ in 0..16 {
                let budget = Arc::clone(&budget);
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    let held = budget.charge(4);
                    barrier.wait();
                    assert!(budget.used_bytes() <= 32);
                    barrier.wait();
                    drop(held);
                });
            }
        });
        assert_eq!(budget.used_bytes(), 0);
    }
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn every_admission_accepts_a_budget_above_four_gib() {
        let bytes = 8 * 1024 * 1024 * 1024;
        assert!(crate::StreamRequestAdmission::new(1, bytes).is_ok());
        assert!(crate::StreamRequestObservationAdmission::new(1, bytes).is_ok());
        assert!(crate::StreamResponseAdmission::new(1, bytes).is_ok());
        assert!(crate::SseResponseAdmission::new(1, bytes).is_ok());
        assert!(crate::HttpResponseAdmission::new(1, bytes).is_ok());
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn supports_large_budgets_and_checked_overflow_without_allocations() {
        let budget = PayloadBudget::new(usize::MAX).unwrap();
        let held = budget.charge(usize::MAX - 1).unwrap();
        assert!(budget.charge(2).is_err());
        assert_eq!(budget.used_bytes(), usize::MAX - 1);
        drop(held);
        assert_eq!(budget.used_bytes(), 0);
        assert!(PayloadBudget::new(8 * 1024 * 1024 * 1024).is_ok());
    }
}
