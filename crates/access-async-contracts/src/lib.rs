//! Executor-neutral asynchronous contracts for shared access components.
//!
//! This crate deliberately owns no executor, timer, cancellation source, signal
//! handler, process lifecycle, or application policy.

use std::future::Future;
use std::pin::Pin;

/// A sendable, heap-allocated future borrowing data for `'a`.
pub type BoxAccessFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// An application-owned, object-safe cancellation observation.
///
/// Cancellation is sticky and irreversible. [`Self::cancelled`] must resolve
/// immediately after cancellation becomes observable, register wakeups without
/// a lost-wake interval, wake all concurrent waiters, and permit an individual
/// waiting future to be dropped safely.
///
/// This observation does not replace an operation's independent absolute
/// deadline. Components using this contract must race both signals themselves.
pub trait AccessCancellation: Send + Sync {
    /// Reports whether cancellation has become observable.
    fn is_cancelled(&self) -> bool;

    /// Resolves when cancellation becomes observable.
    fn cancelled(&self) -> BoxAccessFuture<'_, ()>;
}

#[cfg(test)]
mod tests {
    use super::{AccessCancellation, BoxAccessFuture};
    use std::collections::HashMap;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier, Mutex};
    use std::task::{Context, Poll, Wake, Waker};
    use std::thread;

    #[derive(Default)]
    struct TestState {
        cancelled: bool,
        next_waiter: u64,
        waiters: HashMap<u64, Waker>,
    }

    #[derive(Clone, Default)]
    struct TestCancellation {
        state: Arc<Mutex<TestState>>,
    }

    impl TestCancellation {
        fn cancel(&self) {
            let waiters = {
                let mut state = self.state.lock().expect("test cancellation lock poisoned");
                state.cancelled = true;
                state
                    .waiters
                    .drain()
                    .map(|(_, waker)| waker)
                    .collect::<Vec<_>>()
            };

            for waker in waiters {
                waker.wake();
            }
        }

        fn waiter_count(&self) -> usize {
            self.state
                .lock()
                .expect("test cancellation lock poisoned")
                .waiters
                .len()
        }
    }

    impl AccessCancellation for TestCancellation {
        fn is_cancelled(&self) -> bool {
            self.state
                .lock()
                .expect("test cancellation lock poisoned")
                .cancelled
        }

        fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
            Box::pin(Cancelled {
                state: &self.state,
                waiter: None,
            })
        }
    }

    struct Cancelled<'a> {
        state: &'a Mutex<TestState>,
        waiter: Option<u64>,
    }

    impl Future for Cancelled<'_> {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
            let mut state = self.state.lock().expect("test cancellation lock poisoned");

            if state.cancelled {
                if let Some(waiter) = self.waiter.take() {
                    state.waiters.remove(&waiter);
                }
                return Poll::Ready(());
            }

            if let Some(waiter) = self.waiter {
                let registered = state
                    .waiters
                    .get_mut(&waiter)
                    .expect("polled cancellation waiter remains registered");
                if !registered.will_wake(context.waker()) {
                    registered.clone_from(context.waker());
                }
            } else {
                let waiter = state.next_waiter;
                state.next_waiter = state
                    .next_waiter
                    .checked_add(1)
                    .expect("test waiter identifier exhausted");
                state.waiters.insert(waiter, context.waker().clone());
                self.waiter = Some(waiter);
            }

            Poll::Pending
        }
    }

    impl Drop for Cancelled<'_> {
        fn drop(&mut self) {
            if let Some(waiter) = self.waiter {
                self.state
                    .lock()
                    .expect("test cancellation lock poisoned")
                    .waiters
                    .remove(&waiter);
            }
        }
    }

    #[derive(Default)]
    struct WakeFlag(AtomicBool);

    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    fn poll_once<T>(
        future: Pin<&mut (dyn Future<Output = T> + Send)>,
        wake_flag: &Arc<WakeFlag>,
    ) -> Poll<T> {
        let waker = Waker::from(Arc::clone(wake_flag));
        future.poll(&mut Context::from_waker(&waker))
    }

    fn assert_object_safe(cancellation: &dyn AccessCancellation) {
        let _ = cancellation.is_cancelled();
        drop(cancellation.cancelled());
    }

    #[test]
    fn cancellation_is_sticky_idempotent_and_object_safe() {
        let cancellation = TestCancellation::default();
        assert_object_safe(&cancellation);
        assert!(!cancellation.is_cancelled());

        cancellation.cancel();
        cancellation.cancel();

        assert!(cancellation.is_cancelled());
        let wake_flag = Arc::new(WakeFlag::default());
        let mut wait = cancellation.cancelled();
        assert!(poll_once(wait.as_mut(), &wake_flag).is_ready());
        assert_eq!(cancellation.waiter_count(), 0);
    }

    #[test]
    fn already_cancelled_wait_resolves_on_its_first_poll() {
        let cancellation = TestCancellation::default();
        cancellation.cancel();

        let wake_flag = Arc::new(WakeFlag::default());
        let mut wait = cancellation.cancelled();

        assert!(poll_once(wait.as_mut(), &wake_flag).is_ready());
        assert!(!wake_flag.0.load(Ordering::Acquire));
    }

    #[test]
    fn cancellation_after_registration_has_no_missed_wake() {
        const RACES: usize = 1_000;

        for _ in 0..RACES {
            let cancellation = TestCancellation::default();
            let barrier = Arc::new(Barrier::new(2));
            let cancelling = cancellation.clone();
            let cancellation_barrier = Arc::clone(&barrier);
            let canceller = thread::spawn(move || {
                cancellation_barrier.wait();
                cancelling.cancel();
            });

            let wake_flag = Arc::new(WakeFlag::default());
            let mut wait = cancellation.cancelled();
            barrier.wait();
            let initial_poll = poll_once(wait.as_mut(), &wake_flag);
            canceller.join().expect("canceller thread panicked");

            if initial_poll.is_pending() {
                assert!(wake_flag.0.load(Ordering::Acquire));
                assert!(poll_once(wait.as_mut(), &wake_flag).is_ready());
            }
            assert!(cancellation.is_cancelled());
        }
    }

    #[test]
    fn cancellation_wakes_all_concurrent_waiters() {
        const WAITER_COUNT: usize = 16;

        let cancellation = TestCancellation::default();
        let wake_flags = (0..WAITER_COUNT)
            .map(|_| Arc::new(WakeFlag::default()))
            .collect::<Vec<_>>();
        let mut waits = (0..WAITER_COUNT)
            .map(|_| cancellation.cancelled())
            .collect::<Vec<_>>();

        for (wait, wake_flag) in waits.iter_mut().zip(&wake_flags) {
            assert!(poll_once(wait.as_mut(), wake_flag).is_pending());
        }
        assert_eq!(cancellation.waiter_count(), WAITER_COUNT);

        cancellation.cancel();

        for (wait, wake_flag) in waits.iter_mut().zip(&wake_flags) {
            assert!(wake_flag.0.load(Ordering::Acquire));
            assert!(poll_once(wait.as_mut(), wake_flag).is_ready());
        }
        assert_eq!(cancellation.waiter_count(), 0);
    }

    #[test]
    fn dropping_one_wait_does_not_affect_other_waiters() {
        let cancellation = TestCancellation::default();
        let first_flag = Arc::new(WakeFlag::default());
        let dropped_flag = Arc::new(WakeFlag::default());
        let third_flag = Arc::new(WakeFlag::default());
        let mut first = cancellation.cancelled();
        let mut dropped = cancellation.cancelled();
        let mut third = cancellation.cancelled();

        assert!(poll_once(first.as_mut(), &first_flag).is_pending());
        assert!(poll_once(dropped.as_mut(), &dropped_flag).is_pending());
        assert!(poll_once(third.as_mut(), &third_flag).is_pending());
        assert_eq!(cancellation.waiter_count(), 3);

        drop(dropped);
        assert_eq!(cancellation.waiter_count(), 2);
        cancellation.cancel();

        assert!(first_flag.0.load(Ordering::Acquire));
        assert!(!dropped_flag.0.load(Ordering::Acquire));
        assert!(third_flag.0.load(Ordering::Acquire));
        assert!(poll_once(first.as_mut(), &first_flag).is_ready());
        assert!(poll_once(third.as_mut(), &third_flag).is_ready());
    }
}
