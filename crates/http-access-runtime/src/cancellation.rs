use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};

use tokio::sync::{mpsc, watch};

use crate::BoxFuture;
use crate::HttpIdentityLifetime;

/// Lets ready observation work finish; stops pending waits when its scope ends.
///
/// The work is polled first: a passive observer must not discard a message it
/// has already received just because cancellation became visible in the same
/// poll. Passive response pumps use the opposite priority (see
/// `downstream_response::until_response_cancelled`).
pub(crate) async fn until_cancelled<F: Future>(
    cancellation: &ForwardingCancellation,
    future: F,
) -> Option<F::Output> {
    tokio::select! {
        biased;
        output = future => Some(output),
        () = cancellation.cancelled() => None,
    }
}

/// Receives the next item of a passive observation feed.
///
/// A buffered item is always returned. When cancellation ends an empty wait
/// the feed is closed before it is read again: items already buffered are
/// still returned, and a producer that feeds later is refused, and so counts
/// the item as dropped, instead of queueing it behind an observer that has
/// stopped waiting.
pub(crate) async fn recv_until_cancelled<T>(
    cancellation: &ForwardingCancellation,
    feed: &mut mpsc::Receiver<T>,
) -> Option<T> {
    if let Some(item) = until_cancelled(cancellation, feed.recv()).await {
        item
    } else {
        feed.close();
        feed.recv().await
    }
}

struct CancellationState {
    cancelled: AtomicBool,
    waiters: Mutex<Vec<Weak<CancellationWaiter>>>,
    identity_lifetime: watch::Sender<Option<HttpIdentityLifetime>>,
}

struct CancellationWaiter(Mutex<Option<Waker>>);

/// Cancels detached work when the invocation that owns its token is dropped.
pub(crate) struct CancelOnDrop(Option<ForwardingCancellation>);

impl CancelOnDrop {
    pub(crate) fn new(cancellation: ForwardingCancellation) -> Self {
        Self(Some(cancellation))
    }

    pub(crate) fn disarm(mut self) {
        self.0.take();
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(cancellation) = self.0.take() {
            cancellation.cancel();
        }
    }
}

/// Cloneable transport-neutral cancellation shared by one forwarding exchange.
#[derive(Clone)]
pub struct ForwardingCancellation(Arc<CancellationState>);

impl ForwardingCancellation {
    /// Creates a live cancellation capability.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(CancellationState {
            cancelled: AtomicBool::new(false),
            waiters: Mutex::new(Vec::new()),
            identity_lifetime: watch::channel(None).0,
        }))
    }

    /// Cancels the exchange and wakes every registered asynchronous boundary.
    pub fn cancel(&self) {
        let mut waiters_guard = match self.0.waiters.lock() {
            Ok(waiters) => waiters,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.0.cancelled.swap(true, Ordering::AcqRel) {
            return;
        }
        let waiters = std::mem::take(&mut *waiters_guard);
        drop(waiters_guard);
        for waiter in waiters {
            if let Some(waiter) = waiter.upgrade() {
                let waker = match waiter.0.lock() {
                    Ok(mut waker) => waker.take(),
                    Err(poisoned) => poisoned.into_inner().take(),
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
            }
        }
    }

    /// Reports whether cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.cancelled.load(Ordering::Acquire)
            || self
                .0
                .identity_lifetime
                .borrow()
                .as_ref()
                .is_some_and(access_async_contracts::AccessCancellation::is_cancelled)
    }

    /// Waits until cancellation is requested.
    pub fn cancelled(&self) -> BoxFuture<'_, ()> {
        let local = Cancelled {
            cancellation: self,
            waiter: Arc::new(CancellationWaiter(Mutex::new(None))),
            registered: false,
        };
        let mut identity_lifetime = self.0.identity_lifetime.subscribe();
        Box::pin(async move {
            tokio::pin!(local);
            loop {
                let linked = identity_lifetime.borrow_and_update().clone();
                match linked {
                    Some(linked) => {
                        tokio::select! {
                            biased;
                            () = &mut local => return,
                            () = linked.cancelled_owned() => return,
                            changed = identity_lifetime.changed() => {
                                if changed.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                    None => {
                        tokio::select! {
                            biased;
                            () = &mut local => return,
                            changed = identity_lifetime.changed() => {
                                if changed.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        })
    }

    pub(crate) fn cancelled_owned(&self) -> BoxFuture<'static, ()> {
        let cancellation = self.clone();
        Box::pin(async move { cancellation.cancelled().await })
    }

    pub(crate) fn same_capability(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Creates an independently cancellable response scope that preserves the
    /// exchange's linked identity lifetime.
    pub(crate) fn response_scope(&self) -> Self {
        Self(Arc::new(CancellationState {
            cancelled: AtomicBool::new(false),
            waiters: Mutex::new(Vec::new()),
            identity_lifetime: self.0.identity_lifetime.clone(),
        }))
    }

    pub(crate) fn link_identity_lifetime(&self, lifetime: HttpIdentityLifetime) -> Result<(), ()> {
        let mut lifetime = Some(lifetime);
        if self.0.identity_lifetime.send_if_modified(|current| {
            if current.is_some() {
                false
            } else {
                *current = lifetime.take();
                true
            }
        }) {
            Ok(())
        } else {
            Err(())
        }
    }
}

impl Default for ForwardingCancellation {
    fn default() -> Self {
        Self::new()
    }
}

impl access_async_contracts::AccessCancellation for ForwardingCancellation {
    fn is_cancelled(&self) -> bool {
        ForwardingCancellation::is_cancelled(self)
    }

    fn cancelled(&self) -> access_async_contracts::BoxAccessFuture<'_, ()> {
        ForwardingCancellation::cancelled(self)
    }
}

impl credential_core::CredentialCancellation for ForwardingCancellation {
    fn is_cancelled(&self) -> bool {
        self.is_cancelled()
    }
}

struct Cancelled<'a> {
    cancellation: &'a ForwardingCancellation,
    waiter: Arc<CancellationWaiter>,
    registered: bool,
}

impl Future for Cancelled<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let state = Arc::clone(&self.cancellation.0);
        let mut waiters = match state.waiters.lock() {
            Ok(waiters) => waiters,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.cancelled.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        match self.waiter.0.lock() {
            Ok(mut waker) => *waker = Some(context.waker().clone()),
            Err(poisoned) => *poisoned.into_inner() = Some(context.waker().clone()),
        }
        if !self.registered {
            waiters.retain(|waiter| waiter.strong_count() != 0);
            waiters.push(Arc::downgrade(&self.waiter));
            self.registered = true;
        }
        if state.cancelled.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Wake, Waker};

    struct WakeCount(AtomicUsize);

    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[test]
    fn cancellation_is_idempotent_and_wakes_registered_waiters() {
        let cancellation = ForwardingCancellation::new();
        let first_wake_count = Arc::new(WakeCount(AtomicUsize::new(0)));
        let first_waker = Waker::from(Arc::clone(&first_wake_count));
        let mut context = Context::from_waker(&first_waker);
        let mut waiting = cancellation.cancelled();
        assert!(waiting.as_mut().poll(&mut context).is_pending());

        let final_wake_count = Arc::new(WakeCount(AtomicUsize::new(0)));
        let final_waker = Waker::from(Arc::clone(&final_wake_count));
        context = Context::from_waker(&final_waker);
        assert!(waiting.as_mut().poll(&mut context).is_pending());
        cancellation.cancel();
        cancellation.cancel();
        assert_eq!(first_wake_count.0.load(Ordering::Acquire), 0);
        assert_eq!(final_wake_count.0.load(Ordering::Acquire), 1);
        assert!(waiting.as_mut().poll(&mut context).is_ready());
        assert!(cancellation.is_cancelled());
    }

    #[test]
    fn shared_access_cancellation_adapter_preserves_wake_contract() {
        let cancellation = ForwardingCancellation::new();
        let observation: &dyn access_async_contracts::AccessCancellation = &cancellation;
        assert!(!observation.is_cancelled());

        let wake_count = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wake_count));
        let mut context = Context::from_waker(&waker);
        let mut waiting = observation.cancelled();
        assert!(waiting.as_mut().poll(&mut context).is_pending());

        cancellation.cancel();
        assert_eq!(wake_count.0.load(Ordering::Acquire), 1);
        assert!(waiting.as_mut().poll(&mut context).is_ready());
        assert!(observation.is_cancelled());
    }

    #[test]
    fn dropped_waiters_are_pruned_before_new_registration() {
        let cancellation = ForwardingCancellation::new();
        let wake_count = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wake_count));
        let mut context = Context::from_waker(&waker);
        for _ in 0..128 {
            let mut waiting = cancellation.cancelled();
            assert!(waiting.as_mut().poll(&mut context).is_pending());
        }
        assert_eq!(cancellation.0.waiters.lock().unwrap().len(), 1);
        cancellation.cancel();
        assert_eq!(wake_count.0.load(Ordering::Acquire), 0);
    }

    #[test]
    fn concurrent_changed_waker_is_ready_or_woken() {
        for _ in 0..32 {
            let cancellation = ForwardingCancellation::new();
            let barrier = Arc::new(Barrier::new(2));
            let poll_cancellation = cancellation.clone();
            let poll_barrier = Arc::clone(&barrier);
            let poller = std::thread::spawn(move || {
                let first_wake_count = Arc::new(WakeCount(AtomicUsize::new(0)));
                let first_waker = Waker::from(Arc::clone(&first_wake_count));
                let mut context = Context::from_waker(&first_waker);
                let mut waiting = poll_cancellation.cancelled();
                assert!(waiting.as_mut().poll(&mut context).is_pending());

                let final_wake_count = Arc::new(WakeCount(AtomicUsize::new(0)));
                let final_waker = Waker::from(Arc::clone(&final_wake_count));
                context = Context::from_waker(&final_waker);
                poll_barrier.wait();
                let poll = waiting.as_mut().poll(&mut context);
                poll_barrier.wait();
                (
                    poll,
                    final_wake_count.0.load(Ordering::Acquire),
                    first_wake_count.0.load(Ordering::Acquire),
                )
            });
            barrier.wait();
            cancellation.cancel();
            barrier.wait();
            let (poll, final_wakes, _first_wakes) = poller.join().unwrap();
            assert!(poll.is_ready() || final_wakes == 1);
        }
    }

    #[test]
    fn identity_lifetime_link_is_synchronous_sticky_and_wakes_existing_waiters() {
        let cancellation = ForwardingCancellation::new();
        let first_wake_count = Arc::new(WakeCount(AtomicUsize::new(0)));
        let first_waker = Waker::from(Arc::clone(&first_wake_count));
        let mut first_context = Context::from_waker(&first_waker);
        let mut first = cancellation.cancelled();
        assert!(first.as_mut().poll(&mut first_context).is_pending());

        let second_wake_count = Arc::new(WakeCount(AtomicUsize::new(0)));
        let second_waker = Waker::from(Arc::clone(&second_wake_count));
        let mut second_context = Context::from_waker(&second_waker);
        let mut second = cancellation.cancelled();
        assert!(second.as_mut().poll(&mut second_context).is_pending());

        let retirement = ForwardingCancellation::new();
        retirement.cancel();
        cancellation
            .link_identity_lifetime(HttpIdentityLifetime::from_retirement_for_test(Arc::new(
                retirement,
            )))
            .unwrap();

        assert!(
            cancellation.is_cancelled(),
            "an already-retired identity must cancel synchronously"
        );
        assert_eq!(first_wake_count.0.load(Ordering::Acquire), 1);
        assert_eq!(second_wake_count.0.load(Ordering::Acquire), 1);
        assert!(first.as_mut().poll(&mut first_context).is_ready());
        assert!(second.as_mut().poll(&mut second_context).is_ready());
        assert!(
            cancellation
                .cancelled()
                .as_mut()
                .poll(&mut first_context)
                .is_ready()
        );
    }

    #[tokio::test]
    async fn a_cancelled_feed_wait_closes_the_feed_before_it_ends() {
        let cancellation = ForwardingCancellation::new();
        let (feed, mut receiver) = mpsc::channel::<u8>(4);
        let mut waiting = Box::pin(recv_until_cancelled(&cancellation, &mut receiver));
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);
        assert!(waiting.as_mut().poll(&mut context).is_pending());
        assert!(!feed.is_closed());

        cancellation.cancel();
        assert_eq!(waiting.as_mut().poll(&mut context), Poll::Ready(None));
        drop(waiting);
        // A producer that feeds later is refused, so it can count the item as
        // dropped; nothing queues behind the observer that stopped waiting.
        assert!(feed.is_closed());
        assert!(matches!(
            feed.try_send(1),
            Err(mpsc::error::TrySendError::Closed(1))
        ));
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_cancelled_feed_still_returns_every_buffered_item() {
        let cancellation = ForwardingCancellation::new();
        let (feed, mut receiver) = mpsc::channel::<u8>(4);
        feed.try_send(1).unwrap();
        feed.try_send(2).unwrap();
        cancellation.cancel();
        // Buffered items are preferred over cancellation and leave the feed
        // open until an empty wait is cancelled.
        assert_eq!(
            recv_until_cancelled(&cancellation, &mut receiver).await,
            Some(1)
        );
        assert!(!feed.is_closed());
        assert_eq!(
            recv_until_cancelled(&cancellation, &mut receiver).await,
            Some(2)
        );
        assert_eq!(
            recv_until_cancelled(&cancellation, &mut receiver).await,
            None
        );
        assert!(feed.is_closed());
    }

    #[test]
    fn response_scope_separates_source_retirement_but_preserves_identity_retirement() {
        let source = ForwardingCancellation::new();
        let response = source.response_scope();
        assert!(!source.same_capability(&response));

        source.cancel();
        assert!(source.is_cancelled());
        assert!(!response.is_cancelled());

        let source = ForwardingCancellation::new();
        let response = source.response_scope();
        let retirement = ForwardingCancellation::new();
        source
            .link_identity_lifetime(HttpIdentityLifetime::from_retirement_for_test(Arc::new(
                retirement.clone(),
            )))
            .unwrap();
        retirement.cancel();
        assert!(source.is_cancelled());
        assert!(response.is_cancelled());
    }
}
