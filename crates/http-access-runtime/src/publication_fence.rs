//! Publication-fence reporting for one processed HTTP request or logical
//! stream-message unit.
//!
//! The fence is the first irreversible publication of the selected unit in its
//! forwarding direction. For an ordinary HTTP request this is the upstream
//! head/body handoff; for an active HTTP/2 request message it is h2 DATA
//! acceptance unless message zero publishes processor-produced credentials in
//! the held request head, in which case it is that earlier HEAD acceptance;
//! for a server stream message it is the first successfully written downstream
//! envelope/frame byte. Products bind one callback per unit
//! and receive exactly one outcome so operation-keyed provisional state can be
//! committed or aborted.

use std::sync::{Arc, Mutex};

/// The exactly-once fence outcome for one processed unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicationFenceOutcome {
    /// The first transport publication boundary crossed; forwarding became
    /// irreversible or ambiguous and must be committed.
    PublicationStarted,
    /// The unit never crossed the fence: denial, synthesis, hook or plan
    /// validation failure, cancellation, or a forwarding failure before the
    /// direction-specific publication boundary.
    NotPublished,
    /// The first irreversible handoff was already known to be a partial
    /// transfer failure; abort is forbidden and the product must commit.
    PartialTransferFailure,
}

/// Product-supplied exactly-once fence callback for one unit.
pub trait PublicationFence: Send {
    /// Receives the single fence outcome for the bound unit.
    ///
    /// Implementations must be bounded and nonblocking; the callback runs
    /// inline with forwarding or during resource release.
    fn publication_outcome(self: Box<Self>, outcome: PublicationFenceOutcome);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TransferState {
    Pending,
    Complete,
    Failed,
}

struct FenceState {
    fence: Option<Box<dyn PublicationFence>>,
    crossed: bool,
    transfer: TransferState,
}

impl FenceState {
    fn report(&mut self, outcome: PublicationFenceOutcome) {
        if let Some(fence) = self.fence.take() {
            fence.publication_outcome(outcome);
        }
    }
}

impl Drop for FenceState {
    fn drop(&mut self) {
        self.report(PublicationFenceOutcome::NotPublished);
    }
}

/// Runtime-owned fence state shared by the unit owner and transport writer.
#[derive(Clone)]
pub(crate) struct SharedPublicationFence(Arc<Mutex<FenceState>>);

impl SharedPublicationFence {
    pub(crate) fn new(fence: Box<dyn PublicationFence>) -> Self {
        Self(Arc::new(Mutex::new(FenceState {
            fence: Some(fence),
            crossed: false,
            transfer: TransferState::Pending,
        })))
    }

    /// Combines the independently bounded unit and ordinary-request callbacks.
    pub(crate) fn combine(first: Self, second: Self) -> Self {
        Self::new(Box::new(CombinedPublicationFence { first, second }))
    }

    fn with_state(&self, update: impl FnOnce(&mut FenceState)) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        update(&mut state);
    }

    /// Marks the direction-specific publication boundary and immediately
    /// reports its commit-bearing outcome.
    pub(crate) fn cross(&self) {
        self.with_state(|state| {
            if state.crossed {
                return;
            }
            state.crossed = true;
            let outcome = if state.transfer == TransferState::Failed {
                PublicationFenceOutcome::PartialTransferFailure
            } else {
                PublicationFenceOutcome::PublicationStarted
            };
            state.report(outcome);
        });
    }

    /// Records that the complete request transfer finished.
    pub(crate) fn transfer_complete(&self) {
        self.with_state(|state| {
            if state.transfer == TransferState::Pending {
                state.transfer = TransferState::Complete;
            }
        });
    }

    /// Records that the request transfer failed or was abandoned.
    pub(crate) fn transfer_failed(&self) {
        self.with_state(|state| {
            if state.transfer == TransferState::Pending {
                state.transfer = TransferState::Failed;
            }
        });
    }
}

struct CombinedPublicationFence {
    first: SharedPublicationFence,
    second: SharedPublicationFence,
}

impl PublicationFence for CombinedPublicationFence {
    fn publication_outcome(self: Box<Self>, outcome: PublicationFenceOutcome) {
        match outcome {
            PublicationFenceOutcome::NotPublished => {}
            PublicationFenceOutcome::PublicationStarted => {
                self.first.cross();
                self.second.cross();
            }
            PublicationFenceOutcome::PartialTransferFailure => {
                self.first.transfer_failed();
                self.second.transfer_failed();
                self.first.cross();
                self.second.cross();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    struct RecordingFence(Arc<Mutex<Vec<PublicationFenceOutcome>>>);

    impl PublicationFence for RecordingFence {
        fn publication_outcome(self: Box<Self>, outcome: PublicationFenceOutcome) {
            self.0.lock().unwrap().push(outcome);
        }
    }

    fn fence() -> (
        SharedPublicationFence,
        Arc<Mutex<Vec<PublicationFenceOutcome>>>,
    ) {
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        (
            SharedPublicationFence::new(Box::new(RecordingFence(Arc::clone(&outcomes)))),
            outcomes,
        )
    }

    #[test]
    fn combined_fences_report_each_outcome_exactly_once() {
        for expected in [
            PublicationFenceOutcome::NotPublished,
            PublicationFenceOutcome::PublicationStarted,
            PublicationFenceOutcome::PartialTransferFailure,
        ] {
            let (first, first_outcomes) = fence();
            let (second, second_outcomes) = fence();
            let combined = SharedPublicationFence::combine(first, second);
            if expected == PublicationFenceOutcome::PartialTransferFailure {
                combined.transfer_failed();
            }
            if expected != PublicationFenceOutcome::NotPublished {
                combined.cross();
                combined.cross();
            }
            drop(combined);
            assert_eq!(*first_outcomes.lock().unwrap(), [expected]);
            assert_eq!(*second_outcomes.lock().unwrap(), [expected]);
        }
    }

    #[test]
    fn dropped_uncrossed_fence_reports_not_published_once() {
        let (shared, outcomes) = fence();
        let clone = shared.clone();
        drop(shared);
        assert!(outcomes.lock().unwrap().is_empty());
        drop(clone);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [PublicationFenceOutcome::NotPublished]
        );
    }

    #[test]
    fn crossing_after_complete_transfer_reports_publication_started() {
        let (shared, outcomes) = fence();
        shared.transfer_complete();
        assert!(outcomes.lock().unwrap().is_empty());
        shared.cross();
        shared.transfer_failed();
        drop(shared);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [PublicationFenceOutcome::PublicationStarted]
        );
    }

    #[test]
    fn crossing_reports_commit_immediately_and_only_once() {
        let (shared, outcomes) = fence();
        shared.cross();
        assert_eq!(
            *outcomes.lock().unwrap(),
            [PublicationFenceOutcome::PublicationStarted]
        );
        shared.transfer_complete();
        assert_eq!(
            *outcomes.lock().unwrap(),
            [PublicationFenceOutcome::PublicationStarted]
        );

        let (shared, outcomes) = fence();
        shared.cross();
        shared.transfer_failed();
        assert_eq!(
            *outcomes.lock().unwrap(),
            [PublicationFenceOutcome::PublicationStarted]
        );

        let (shared, outcomes) = fence();
        shared.cross();
        drop(shared);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [PublicationFenceOutcome::PublicationStarted]
        );
    }

    #[test]
    fn transfer_failure_before_crossing_is_not_published() {
        let (shared, outcomes) = fence();
        shared.transfer_failed();
        assert!(outcomes.lock().unwrap().is_empty());
        drop(shared);
        assert_eq!(
            *outcomes.lock().unwrap(),
            [PublicationFenceOutcome::NotPublished]
        );
    }
}
