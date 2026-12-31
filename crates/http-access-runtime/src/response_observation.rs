//! Shared private mechanics for passive server-response observation.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use tokio::sync::watch;

use crate::ForwardingCancellation;
use crate::cancellation::until_cancelled;

const PENDING: u8 = 0;
const STARTED: u8 = 1;
const DELIVERED: u8 = 2;
const FAILED_BEFORE: u8 = 3;
const FAILED_AFTER: u8 = 4;

#[derive(Clone)]
pub(crate) struct PassiveResponsePublicationSignal {
    state: Arc<AtomicU8>,
    changed: watch::Sender<()>,
}

#[derive(Clone)]
pub(crate) struct PassiveResponsePublication {
    state: Arc<AtomicU8>,
    changed: watch::Receiver<()>,
}

pub(crate) fn passive_response_publication()
-> (PassiveResponsePublicationSignal, PassiveResponsePublication) {
    let state = Arc::new(AtomicU8::new(PENDING));
    let (changed, receiver) = watch::channel(());
    (
        PassiveResponsePublicationSignal {
            state: Arc::clone(&state),
            changed,
        },
        PassiveResponsePublication {
            state,
            changed: receiver,
        },
    )
}

impl PassiveResponsePublicationSignal {
    pub(crate) fn downstream_first_byte(
        &self,
    ) -> crate::downstream_publication::DownstreamFirstByte {
        let signal = self.clone();
        crate::downstream_publication::DownstreamFirstByte::new(Arc::new(move || {
            signal.started();
        }))
    }

    fn started(&self) {
        let _ = self
            .state
            .compare_exchange(PENDING, STARTED, Ordering::AcqRel, Ordering::Acquire);
        self.changed.send_replace(());
    }

    pub(crate) fn finish(&self, delivered: bool) {
        let previous = self.state.load(Ordering::Acquire);
        let terminal = match (previous, delivered) {
            (_, true) => DELIVERED,
            (STARTED | DELIVERED | FAILED_AFTER, false) => FAILED_AFTER,
            _ => FAILED_BEFORE,
        };
        self.state.store(terminal, Ordering::Release);
        self.changed.send_replace(());
    }
}

impl PassiveResponsePublication {
    /// Waits for the publication's outcome while `cancellation` is live.
    ///
    /// A settled outcome is always preferred. When cancellation ends the wait,
    /// or the signal is dropped, the outcome is the state reached so far: a
    /// publication whose first-byte signal has been recorded is reported as a
    /// failed delivery, however late its delivery report arrives. In a narrow
    /// race at cancellation, a segment whose first byte has only just reached
    /// the transport can still be reported as not published.
    pub(crate) async fn outcome_until_cancelled(
        mut self,
        cancellation: &ForwardingCancellation,
    ) -> PassiveResponsePublicationOutcome {
        loop {
            let state = self.state.load(Ordering::Acquire);
            if !matches!(state, PENDING | STARTED) {
                return PassiveResponsePublicationOutcome::reached(state);
            }
            let changed = until_cancelled(cancellation, self.changed.changed()).await;
            if !matches!(changed, Some(Ok(()))) {
                return PassiveResponsePublicationOutcome::reached(
                    self.state.load(Ordering::Acquire),
                );
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PassiveResponsePublicationOutcome {
    Delivered,
    NotPublished,
    DeliveryFailed,
}

impl PassiveResponsePublicationOutcome {
    /// The outcome a publication has reached when no further report is
    /// awaited.
    const fn reached(state: u8) -> Self {
        match state {
            DELIVERED => Self::Delivered,
            STARTED | FAILED_AFTER => Self::DeliveryFailed,
            _ => Self::NotPublished,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    use super::*;

    #[derive(Clone, Copy, Debug)]
    enum Reached {
        Pending,
        Started,
        Delivered,
        FailedBeforePublication,
        FailedAfterPublication,
    }

    impl Reached {
        const EVERY: [Self; 5] = [
            Self::Pending,
            Self::Started,
            Self::Delivered,
            Self::FailedBeforePublication,
            Self::FailedAfterPublication,
        ];

        fn publication(self) -> (PassiveResponsePublicationSignal, PassiveResponsePublication) {
            let (signal, publication) = passive_response_publication();
            match self {
                Self::Pending => {}
                Self::Started => signal.started(),
                Self::Delivered => {
                    signal.started();
                    signal.finish(true);
                }
                Self::FailedBeforePublication => signal.finish(false),
                Self::FailedAfterPublication => {
                    signal.started();
                    signal.finish(false);
                }
            }
            (signal, publication)
        }

        const fn outcome(self) -> PassiveResponsePublicationOutcome {
            match self {
                Self::Pending | Self::FailedBeforePublication => {
                    PassiveResponsePublicationOutcome::NotPublished
                }
                Self::Started | Self::FailedAfterPublication => {
                    PassiveResponsePublicationOutcome::DeliveryFailed
                }
                Self::Delivered => PassiveResponsePublicationOutcome::Delivered,
            }
        }
    }

    #[tokio::test]
    async fn an_abandoned_publication_wait_reports_the_state_already_reached() {
        for reached in Reached::EVERY {
            // Cancelled before the wait begins.
            let cancellation = ForwardingCancellation::new();
            cancellation.cancel();
            let (_signal, publication) = reached.publication();
            assert_eq!(
                publication.outcome_until_cancelled(&cancellation).await,
                reached.outcome(),
                "{reached:?}: cancelled before the wait"
            );

            // The signal is dropped without a delivery report.
            let (signal, publication) = reached.publication();
            drop(signal);
            assert_eq!(
                publication
                    .outcome_until_cancelled(&ForwardingCancellation::new())
                    .await,
                reached.outcome(),
                "{reached:?}: signal dropped"
            );
        }
    }

    #[tokio::test]
    async fn a_pending_publication_wait_ends_on_cancellation_and_identity_retirement() {
        for retire in [false, true] {
            let exchange = ForwardingCancellation::new();
            let retirement = ForwardingCancellation::new();
            exchange
                .link_identity_lifetime(crate::HttpIdentityLifetime::from_retirement_for_test(
                    Arc::new(retirement.clone()),
                ))
                .unwrap();
            let response = exchange.response_scope();
            let (signal, publication) = passive_response_publication();
            let mut waiting = Box::pin(publication.outcome_until_cancelled(&response));
            let mut context = Context::from_waker(Waker::noop());
            assert!(waiting.as_mut().poll(&mut context).is_pending());

            // The first byte reaches the transport; the wait continues.
            signal.started();
            assert!(waiting.as_mut().poll(&mut context).is_pending());

            if retire {
                retirement.cancel();
            } else {
                response.cancel();
            }
            assert_eq!(
                waiting.as_mut().poll(&mut context),
                Poll::Ready(PassiveResponsePublicationOutcome::DeliveryFailed),
                "retire={retire}: a started publication stays published"
            );
            // The delivery task reports only now; nothing is waiting for it.
            signal.finish(false);
        }
    }

    #[tokio::test]
    async fn a_delivery_report_is_preferred_over_cancellation_seen_in_the_same_poll() {
        let cancellation = ForwardingCancellation::new();
        let (signal, publication) = passive_response_publication();
        let mut waiting = Box::pin(publication.outcome_until_cancelled(&cancellation));
        let mut context = Context::from_waker(Waker::noop());
        signal.started();
        assert!(waiting.as_mut().poll(&mut context).is_pending());
        signal.finish(true);
        cancellation.cancel();
        assert_eq!(
            waiting.as_mut().poll(&mut context),
            Poll::Ready(PassiveResponsePublicationOutcome::Delivered)
        );
    }
}
