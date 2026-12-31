//! Owned cancellation signal shared between an exerciser and its sessions.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use tokio::sync::Notify;

/// Sticky, cloneable cancellation signal.
#[derive(Clone, Debug, Default)]
pub struct ShutdownSignal {
    inner: Arc<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    cancelled: AtomicBool,
    notify: Notify,
}

impl ShutdownSignal {
    /// Creates an untriggered signal.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Triggers the signal; later calls are no-ops.
    pub fn cancel(&self) {
        if !self.inner.cancelled.swap(true, Ordering::AcqRel) {
            self.inner.notify.notify_waiters();
        }
    }
}

impl AccessCancellation for ShutdownSignal {
    fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
        Box::pin(async move {
            loop {
                let notified = self.inner.notify.notified();
                if self.is_cancelled() {
                    return;
                }
                notified.await;
            }
        })
    }
}
