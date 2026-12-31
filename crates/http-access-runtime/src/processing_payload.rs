//! Charge-owning payload transferred between processing hooks and relays.
use crate::{BodyStorageAccounting, BodyStorageChargeError};
use std::{ops::Deref, sync::Arc};
use zeroize::Zeroizing;

/// Retained processing payload whose allocation remains charged through handoff.
///
/// A candidate is admitted before it becomes an accepted revision. Moving this
/// value transfers allocation and charge together; borrowing does not charge again.
pub struct ProcessingPayload {
    bytes: Zeroizing<Vec<u8>>,
    charge: PayloadStorageCharge,
}
struct PayloadStorageCharge {
    accounting: Arc<dyn BodyStorageAccounting>,
    capacity: usize,
}
impl Drop for PayloadStorageCharge {
    fn drop(&mut self) {
        self.accounting.release(self.capacity);
    }
}
impl ProcessingPayload {
    /// Admits an existing allocation without copying it.
    ///
    /// # Errors
    /// Returns the accounting failure; an unadmitted candidate is discarded.
    pub fn from_owned(
        bytes: Zeroizing<Vec<u8>>,
        accounting: Arc<dyn BodyStorageAccounting>,
    ) -> Result<Self, BodyStorageChargeError> {
        let capacity = bytes.capacity();
        accounting.try_charge(capacity)?;
        Ok(Self {
            bytes,
            charge: PayloadStorageCharge {
                accounting,
                capacity,
            },
        })
    }
    /// Copies borrowed content into a fallibly allocated, admitted payload.
    ///
    /// # Errors
    /// Returns capacity or allocator unavailability without changing the source.
    pub fn copy_from(
        source: &[u8],
        accounting: Arc<dyn BodyStorageAccounting>,
    ) -> Result<Self, BodyStorageChargeError> {
        Self::copy_segments(source.len(), std::iter::once(source), accounting)
    }
    /// Copies bounded segments into one admitted allocation.
    ///
    /// # Errors
    /// Returns capacity or allocator unavailability, or rejects inconsistent lengths.
    pub fn copy_segments<'a>(
        length: usize,
        segments: impl IntoIterator<Item = &'a [u8]>,
        accounting: Arc<dyn BodyStorageAccounting>,
    ) -> Result<Self, BodyStorageChargeError> {
        Self::copy_visited(length, accounting, |visit| {
            for segment in segments {
                visit(segment);
            }
        })
    }
    /// Copies callback-delivered segments into one admitted allocation.
    ///
    /// # Errors
    /// Returns capacity or allocator unavailability, or inconsistent lengths.
    pub fn copy_visited(
        length: usize,
        accounting: Arc<dyn BodyStorageAccounting>,
        visit: impl FnOnce(&mut dyn FnMut(&[u8])),
    ) -> Result<Self, BodyStorageChargeError> {
        accounting.try_charge(length)?;
        let mut charge = PayloadStorageCharge {
            accounting,
            capacity: length,
        };
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.try_reserve_exact(length).map_err(|_| {
            charge.accounting.allocation_failed(length);
            BodyStorageChargeError::Unavailable
        })?;
        if bytes.capacity() > length {
            charge.accounting.try_charge(bytes.capacity() - length)?;
            charge.capacity = bytes.capacity();
        }
        let mut invalid = false;
        visit(&mut |segment| {
            if segment.len() > length.saturating_sub(bytes.len()) {
                invalid = true;
            } else if !invalid {
                bytes.extend_from_slice(segment);
            }
        });
        if invalid || bytes.len() != length {
            return Err(BodyStorageChargeError::Unavailable);
        }
        Ok(Self { bytes, charge })
    }
    /// Transfers an admitted payload into a bounded body source without copying it.
    ///
    /// The source keeps its original charge until consumed. Each emitted chunk
    /// receives the body's independent storage charge before the source is released.
    ///
    /// # Errors
    /// Returns invalid body bounds, budget, or deadline errors from `RuntimeBody`.
    pub fn into_body(
        self,
        bounds: crate::BodyBounds,
        clock: Arc<dyn crate::Clock>,
        budget: crate::BodyBudget,
        deadline_millis: u64,
    ) -> Result<crate::RuntimeBody, crate::RuntimeError> {
        let chunk_bytes = usize::try_from(bounds.chunk_bytes())
            .unwrap_or(usize::MAX)
            .min(8192);
        crate::RuntimeBody::new(
            Box::pin(PayloadBodySource {
                payload: Some(self),
                offset: 0,
                progress_reported: false,
                chunk_bytes,
            }),
            bounds,
            clock,
            budget,
            deadline_millis,
        )
    }
    /// Returns the retained payload capacity charged to its owner.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.charge.capacity
    }
    /// Returns the shared accounting owner without changing its charge.
    #[must_use]
    pub fn storage_accounting(&self) -> Arc<dyn BodyStorageAccounting> {
        Arc::clone(&self.charge.accounting)
    }
}
impl Deref for ProcessingPayload {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}
impl std::fmt::Debug for ProcessingPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessingPayload")
            .field("length", &self.len())
            .field("capacity", &self.capacity())
            .finish_non_exhaustive()
    }
}
struct PayloadBodySource {
    payload: Option<ProcessingPayload>,
    offset: usize,
    progress_reported: bool,
    chunk_bytes: usize,
}
impl crate::BodySource for PayloadBodySource {
    fn resume_after_capacity(self: std::pin::Pin<&mut Self>) -> bool {
        self.payload.is_some()
    }
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
        budget: &crate::BodyBudget,
    ) -> std::task::Poll<Result<crate::BodySourceEvent, crate::RuntimeError>> {
        use crate::BodySourceEvent;
        use std::task::Poll;
        let Some(payload) = self.payload.as_ref() else {
            return Poll::Ready(Ok(BodySourceEvent::End));
        };
        if payload.is_empty() {
            self.payload = None;
            return Poll::Ready(Ok(BodySourceEvent::End));
        }
        if !self.progress_reported {
            self.progress_reported = true;
            return Poll::Ready(Ok(BodySourceEvent::Progress));
        }
        let end = self
            .offset
            .saturating_add(self.chunk_bytes)
            .min(payload.len());
        let chunk = match budget.copy_chunk(&payload[self.offset..end]) {
            Ok(chunk) => chunk,
            Err(error) => return Poll::Ready(Err(error)),
        };
        if end == payload.len() {
            self.payload = None;
        }
        self.offset = end;
        self.progress_reported = false;
        Poll::Ready(Ok(BodySourceEvent::Chunk(chunk)))
    }
    fn poll_trailers(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
        _budget: &crate::BodyBudget,
    ) -> std::task::Poll<Result<Option<crate::RuntimeTrailers>, crate::RuntimeError>> {
        std::task::Poll::Ready(Ok(None))
    }
}

#[cfg(test)]
pub(crate) fn test_payload(bytes: Vec<u8>) -> ProcessingPayload {
    let budget = crate::PayloadBudget::new(bytes.capacity().max(1)).unwrap();
    ProcessingPayload::from_owned(Zeroizing::new(bytes), budget).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PayloadBudget;
    #[test]
    fn body_handoff_charges_source_until_consumed_and_releases_on_cancel() {
        use crate::{BodyBudget, BodyRetention, BodySource, BodySourceEvent};
        use std::{
            pin::Pin,
            task::{Context, Poll, Waker},
        };
        let source_owner = PayloadBudget::new(16_384).unwrap();
        let output_owner = PayloadBudget::new(65_536).unwrap();
        let budget =
            BodyBudget::new(65_536, output_owner.clone(), BodyRetention::SinglePass).unwrap();
        let payload = ProcessingPayload::copy_from(&[1; 16_384], source_owner.clone()).unwrap();
        let mut source = PayloadBodySource {
            payload: Some(payload),
            offset: 0,
            progress_reported: false,
            chunk_bytes: 8192,
        };
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut source).poll_next(&mut cx, &budget),
            Poll::Ready(Ok(BodySourceEvent::Progress))
        ));
        let unavailable = BodyBudget::new(
            65_536,
            PayloadBudget::new(1).unwrap(),
            BodyRetention::SinglePass,
        )
        .unwrap();
        assert!(matches!(
            Pin::new(&mut source).poll_next(&mut cx, &unavailable),
            Poll::Ready(Err(crate::RuntimeError::BodyStorageCharge(
                BodyStorageChargeError::GlobalCapacityExceeded
            )))
        ));
        assert_eq!(source_owner.used_bytes(), 16_384);
        assert_eq!(source.offset, 0);
        assert!(Pin::new(&mut source).resume_after_capacity());
        let Poll::Ready(Ok(BodySourceEvent::Chunk(first))) =
            Pin::new(&mut source).poll_next(&mut cx, &budget)
        else {
            panic!("first bounded chunk");
        };
        assert_eq!(first.as_bytes().len(), 8192);
        assert_eq!(source_owner.used_bytes(), 16_384);
        assert!(output_owner.used_bytes() >= 8192);
        drop(first);
        assert!(matches!(
            Pin::new(&mut source).poll_next(&mut cx, &budget),
            Poll::Ready(Ok(BodySourceEvent::Progress))
        ));
        let Poll::Ready(Ok(BodySourceEvent::Chunk(last))) =
            Pin::new(&mut source).poll_next(&mut cx, &budget)
        else {
            panic!("last bounded chunk");
        };
        assert_eq!(last.as_bytes().len(), 8192);
        assert_eq!(source_owner.used_bytes(), 0);
        drop(last);
        assert_eq!(output_owner.used_bytes(), 0);
        let payload = ProcessingPayload::copy_from(b"cancel", source_owner.clone()).unwrap();
        let source = PayloadBodySource {
            payload: Some(payload),
            offset: 0,
            progress_reported: false,
            chunk_bytes: 8192,
        };
        drop(source);
        assert_eq!(source_owner.used_bytes(), 0);
    }
    #[test]
    fn inconsistent_segment_lengths_release_admission_without_growing() {
        let owner = PayloadBudget::new(8).unwrap();
        assert!(
            ProcessingPayload::copy_visited(4, owner.clone(), |visit| visit(b"too long")).is_err()
        );
        assert_eq!(owner.used_bytes(), 0);
        assert!(ProcessingPayload::copy_segments(4, [b"a".as_slice()], owner.clone()).is_err());
        assert_eq!(owner.used_bytes(), 0);
        let payload = ProcessingPayload::copy_segments(
            4,
            [b"ab".as_slice(), b"cd".as_slice()],
            owner.clone(),
        )
        .unwrap();
        assert_eq!(&*payload, b"abcd");
        assert_eq!(owner.used_bytes(), 4);
        drop(payload);
        assert_eq!(owner.used_bytes(), 0);
    }
    #[test]
    fn ownership_transfer_and_failed_candidate_preserve_accepted_revision() {
        let owner = PayloadBudget::new(8).unwrap();
        let accepted = ProcessingPayload::copy_from(b"original", owner.clone()).unwrap();
        assert!(ProcessingPayload::copy_from(b"candidate", owner.clone()).is_err());
        assert_eq!(&*accepted, b"original");
        assert_eq!(owner.used_bytes(), 8);
        let handed_off = accepted;
        assert_eq!(owner.used_bytes(), 8);
        drop(handed_off);
        assert_eq!(owner.used_bytes(), 0);
    }
    #[test]
    fn adopting_retained_capacity_does_not_copy_or_charge_length_only() {
        let owner = PayloadBudget::new(32).unwrap();
        let mut bytes = Zeroizing::new(Vec::with_capacity(32));
        bytes.extend_from_slice(b"hi");
        let pointer = bytes.as_ptr();
        let payload = ProcessingPayload::from_owned(bytes, owner.clone()).unwrap();
        assert_eq!(payload.as_ptr(), pointer);
        assert_eq!(owner.used_bytes(), 32);
        drop(payload);
        assert_eq!(owner.used_bytes(), 0);
    }
}
