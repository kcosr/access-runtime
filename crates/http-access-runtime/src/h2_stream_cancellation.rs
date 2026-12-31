use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use hyper::rt::Executor;
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::ForwardingDownstreamAbort;

tokio::task_local! {
    static CURRENT_H2_STREAM: H2StreamCancellation;
}

struct H2StreamCancellationState {
    cancelled: watch::Sender<bool>,
}

/// Cancels only the Hyper H2 stream task active in the current task scope.
#[derive(Clone)]
pub(crate) struct H2StreamCancellation(Arc<H2StreamCancellationState>);

impl H2StreamCancellation {
    fn new() -> Self {
        Self(Arc::new(H2StreamCancellationState {
            cancelled: watch::channel(false).0,
        }))
    }

    pub(crate) fn current() -> Option<Self> {
        CURRENT_H2_STREAM.try_with(Clone::clone).ok()
    }

    pub(crate) fn cancel(&self) {
        self.0.cancelled.send_replace(true);
    }

    pub(crate) async fn cancelled(&self) {
        let mut cancelled = self.0.cancelled.subscribe();
        loop {
            if *cancelled.borrow_and_update() {
                return;
            }
            if cancelled.changed().await.is_err() {
                return;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn test() -> Self {
        Self::new()
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        *self.0.cancelled.borrow()
    }

    #[cfg(test)]
    pub(crate) async fn scope<T>(&self, future: impl Future<Output = T>) -> T {
        CURRENT_H2_STREAM.scope(self.clone(), future).await
    }
}

impl ForwardingDownstreamAbort for H2StreamCancellation {
    fn abort(self: Box<Self>) {
        self.cancel();
    }
}

type H2StreamFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// Hyper executor whose spawned stream tasks are owned by [`H2StreamTaskSet`].
#[derive(Clone)]
pub(crate) struct H2StreamExecutor {
    tasks: mpsc::UnboundedSender<H2StreamFuture>,
    scope_stream_cancellation: bool,
    local_service: bool,
}

impl H2StreamExecutor {
    pub(crate) fn new() -> (Self, H2StreamTaskSet) {
        Self::new_with_scope(true)
    }

    pub(crate) fn for_listener(local_service: bool) -> (Self, H2StreamTaskSet) {
        let (mut executor, tasks) = Self::new();
        executor.local_service = local_service;
        (executor, tasks)
    }

    pub(crate) fn new_unscoped() -> (Self, H2StreamTaskSet) {
        Self::new_with_scope(false)
    }

    fn new_with_scope(scope_stream_cancellation: bool) -> (Self, H2StreamTaskSet) {
        let (tasks, receiver) = mpsc::unbounded_channel();
        let (shutdown, shutdown_receiver) = tokio::sync::oneshot::channel();
        let coordinator = tokio::spawn(run_coordinator(receiver, shutdown_receiver));

        (
            Self {
                tasks: tasks.clone(),
                scope_stream_cancellation,
                local_service: false,
            },
            H2StreamTaskSet {
                tasks: Some(tasks),
                shutdown: Some(shutdown),
                coordinator: Some(coordinator),
            },
        )
    }
}

impl<F> Executor<F> for H2StreamExecutor
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, future: F) {
        // Executor has no failure channel. If the owner has shut down, dropping
        // the unscheduled future is the only valid outcome.
        let future: H2StreamFuture = if self.scope_stream_cancellation {
            let local_service = self.local_service;
            let future = async move {
                if local_service {
                    let _ = crate::origin_service::with_write_timeout(future).await;
                } else {
                    future.await;
                }
            };
            let cancellation = H2StreamCancellation::new();
            let scoped_cancellation = cancellation.clone();
            Box::pin(CURRENT_H2_STREAM.scope(scoped_cancellation, async move {
                tokio::select! {
                    biased;
                    () = cancellation.cancelled() => {}
                    () = future => {}
                }
            }))
        } else {
            Box::pin(future)
        };
        let _ = self.tasks.send(future);
    }
}

/// Owns and joins every H2 stream task spawned through its paired executor.
pub(crate) struct H2StreamTaskSet {
    tasks: Option<mpsc::UnboundedSender<H2StreamFuture>>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    coordinator: Option<JoinHandle<Result<(), H2StreamTaskError>>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum H2StreamTaskError {
    Panic,
}

impl H2StreamTaskSet {
    pub(crate) async fn joined(&mut self) -> Result<(), H2StreamTaskError> {
        std::future::poll_fn(|context| self.poll_joined(context)).await
    }

    pub(crate) fn close_spawn_input(&mut self) {
        self.tasks.take();
    }

    pub(crate) fn begin_shutdown(&mut self) {
        self.close_spawn_input();
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }

    pub(crate) async fn shutdown_and_join(&mut self) -> Result<(), H2StreamTaskError> {
        self.begin_shutdown();
        self.joined().await
    }

    pub(crate) fn poll_joined(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), H2StreamTaskError>> {
        let Some(coordinator) = self.coordinator.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(coordinator).poll(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                self.coordinator.take();
                Poll::Ready(result.unwrap_or(Err(H2StreamTaskError::Panic)))
            }
        }
    }
}

impl Drop for H2StreamTaskSet {
    fn drop(&mut self) {
        if let Some(coordinator) = self.coordinator.take() {
            coordinator.abort();
        }
    }
}

async fn run_coordinator(
    mut receiver: mpsc::UnboundedReceiver<H2StreamFuture>,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) -> Result<(), H2StreamTaskError> {
    let mut tasks = JoinSet::new();
    let mut input_closed = false;

    loop {
        if tasks.is_empty() && input_closed {
            return Ok(());
        }

        if tasks.is_empty() {
            let task = tokio::select! {
                biased;
                _ = &mut shutdown => return Ok(()),
                task = receiver.recv() => task,
            };
            match task {
                Some(future) => spawn_task(&mut tasks, future),
                None => input_closed = true,
            }
            continue;
        }

        if input_closed {
            tokio::select! {
                biased;
                _ = &mut shutdown => {
                    return abort_and_join_tasks(&mut tasks).await;
                }
                result = tasks.join_next() => {
                    if result.is_some_and(|result| result.is_err_and(|error| error.is_panic())) {
                        let _ = abort_and_join_tasks(&mut tasks).await;
                        return Err(H2StreamTaskError::Panic);
                    }
                }
            }
            continue;
        }

        tokio::select! {
            biased;
            _ = &mut shutdown => {
                return abort_and_join_tasks(&mut tasks).await;
            }
            result = tasks.join_next() => {
                if result.is_some_and(|result| result.is_err_and(|error| error.is_panic())) {
                    let _ = abort_and_join_tasks(&mut tasks).await;
                    return Err(H2StreamTaskError::Panic);
                }
            }
            task = receiver.recv() => {
                match task {
                    Some(future) => spawn_task(&mut tasks, future),
                    None => input_closed = true,
                }
            }
        }
    }
}

async fn abort_and_join_tasks(tasks: &mut JoinSet<()>) -> Result<(), H2StreamTaskError> {
    tasks.abort_all();
    let mut panicked = false;
    while let Some(result) = tasks.join_next().await {
        panicked |= result.is_err_and(|error| error.is_panic());
    }
    if panicked {
        Err(H2StreamTaskError::Panic)
    } else {
        Ok(())
    }
}

fn spawn_task(tasks: &mut JoinSet<()>, future: H2StreamFuture) {
    tasks.spawn(future);
}

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Poll;

    use tokio::sync::oneshot;

    use super::*;
    use crate::ForwardingDownstreamAbort;

    struct CompletionSignal(Option<oneshot::Sender<()>>);

    impl Drop for CompletionSignal {
        fn drop(&mut self) {
            if let Some(sender) = self.0.take() {
                let _ = sender.send(());
            }
        }
    }

    struct PanicSignal(Arc<AtomicBool>);

    impl Drop for PanicSignal {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.store(true, Ordering::Release);
            }
        }
    }

    #[tokio::test]
    async fn h2_stream_cancellation_is_stream_local_and_joined() {
        let (executor, mut task_set) = H2StreamExecutor::new();
        let (first_token_tx, first_token_rx) = oneshot::channel();
        let (first_done_tx, first_done_rx) = oneshot::channel();
        let (second_token_tx, second_token_rx) = oneshot::channel();
        let (second_done_tx, mut second_done_rx) = oneshot::channel();

        executor.execute(async move {
            let _completion = CompletionSignal(Some(first_done_tx));
            assert!(
                first_token_tx
                    .send(H2StreamCancellation::current().expect("first stream scope"))
                    .is_ok(),
                "first token receiver remains live"
            );
            pending::<()>().await;
        });
        executor.execute(async move {
            let _completion = CompletionSignal(Some(second_done_tx));
            assert!(
                second_token_tx
                    .send(H2StreamCancellation::current().expect("second stream scope"))
                    .is_ok(),
                "second token receiver remains live"
            );
            pending::<()>().await;
        });

        let first = first_token_rx.await.expect("first stream starts");
        let second = second_token_rx.await.expect("second stream starts");
        first.cancel();
        first.cancel();

        first_done_rx.await.expect("cancelled stream is reaped");
        assert!(first.is_cancelled());
        assert!(!second.is_cancelled());
        assert!(second_done_rx.try_recv().is_err());

        task_set
            .shutdown_and_join()
            .await
            .expect("coordinator joins cleanly");
        second_done_rx
            .await
            .expect("shutdown reaps the remaining sibling stream");
    }

    #[tokio::test]
    async fn sticky_h2_stream_cancellation_covers_prepoll_race_and_every_waiter() {
        let cancellation = H2StreamCancellation::test();
        let unpolled = cancellation.cancelled();
        let first = cancellation.cancelled();
        let second = cancellation.cancelled();
        tokio::pin!(first);
        tokio::pin!(second);

        assert!(matches!(
            std::future::poll_fn(|context| Poll::Ready(first.as_mut().poll(context))).await,
            Poll::Pending
        ));
        assert!(matches!(
            std::future::poll_fn(|context| Poll::Ready(second.as_mut().poll(context))).await,
            Poll::Pending
        ));

        cancellation.cancel();

        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            tokio::join!(unpolled, first, second);
        })
        .await
        .expect("unpolled and registered waiters all observe cancellation");
        cancellation.cancelled().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_h2_shutdown_retains_coordinator_join_owner_until_retry() {
        let (executor, mut task_set) = H2StreamExecutor::new();
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        executor.execute(async move {
            let _ = started_tx.send(());
            release_rx
                .recv()
                .expect("test releases the noncooperative stream");
        });
        started_rx.await.expect("noncooperative stream starts");

        let mut shutdown = Box::pin(task_set.shutdown_and_join());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut shutdown)
                .await
                .is_err(),
            "shutdown unexpectedly joined a noncooperative stream"
        );
        drop(shutdown);
        assert!(
            task_set.coordinator.is_some(),
            "cancelled shutdown lost the coordinator join owner"
        );

        release_tx
            .send(())
            .expect("noncooperative stream remains owned until retry");
        task_set
            .shutdown_and_join()
            .await
            .expect("retry joins the retained coordinator");
        assert!(task_set.coordinator.is_none());
    }

    #[tokio::test]
    async fn closed_spawn_input_still_honors_forced_shutdown() {
        let (executor, mut task_set) = H2StreamExecutor::new_unscoped();
        let (started_tx, started_rx) = oneshot::channel();
        let (dropped_tx, dropped_rx) = oneshot::channel();
        executor.execute(async move {
            let _completion = CompletionSignal(Some(dropped_tx));
            let _ = started_tx.send(());
            pending::<()>().await;
        });
        started_rx.await.expect("owned task starts");
        drop(executor);
        task_set.close_spawn_input();

        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            task_set.shutdown_and_join(),
        )
        .await
        .expect("shutdown remains actionable during natural drain")
        .expect("coordinator joins cleanly");
        dropped_rx
            .await
            .expect("forced shutdown drops the naturally draining child");
    }

    #[tokio::test]
    async fn forced_join_preserves_an_already_completed_child_panic() {
        let panicked = Arc::new(AtomicBool::new(false));
        let panic_signal = PanicSignal(Arc::clone(&panicked));
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let _panic_signal = panic_signal;
            panic!("injected child panic before forced join");
        });
        while !panicked.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            abort_and_join_tasks(&mut tasks).await,
            Err(H2StreamTaskError::Panic)
        );
    }

    #[tokio::test]
    async fn unscoped_executor_does_not_publish_downstream_stream_cancellation() {
        let (executor, mut task_set) = H2StreamExecutor::new_unscoped();
        let (observed_tx, observed_rx) = oneshot::channel();
        executor.execute(async move {
            let _ = observed_tx.send(H2StreamCancellation::current().is_none());
        });
        drop(executor);
        task_set.close_spawn_input();
        task_set
            .joined()
            .await
            .expect("unscoped task joins cleanly");
        assert!(
            observed_rx
                .await
                .expect("unscoped task reports its context"),
            "origin task must not inherit downstream stream cancellation"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forced_h2_task_set_drop_aborts_coordinator_and_children() {
        let (executor, mut task_set) = H2StreamExecutor::new();
        let (started_tx, started_rx) = oneshot::channel();
        let (dropped_tx, dropped_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        executor.execute(async move {
            let _completion = CompletionSignal(Some(dropped_tx));
            let _ = started_tx.send(());
            release_rx
                .recv()
                .expect("test releases the noncooperative stream");
            pending::<()>().await;
        });
        started_rx.await.expect("noncooperative stream starts");

        let mut shutdown = Box::pin(task_set.shutdown_and_join());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut shutdown)
                .await
                .is_err(),
            "forced drain unexpectedly joined a noncooperative stream"
        );
        drop(shutdown);
        drop(task_set);
        release_tx
            .send(())
            .expect("aborted worker remains blocked until test release");
        tokio::time::timeout(std::time::Duration::from_secs(1), dropped_rx)
            .await
            .expect("dropping the owner did not abort the coordinator child")
            .expect("child completion signal sender dropped normally");
    }

    #[tokio::test]
    async fn h2_stream_task_panic_is_reported_by_the_owner() {
        let (executor, mut task_set) = H2StreamExecutor::new();
        executor.execute(async { panic!("injected H2 stream panic") });

        assert_eq!(task_set.joined().await, Err(H2StreamTaskError::Panic));
    }

    #[test]
    fn h2_stream_token_is_the_forwarding_downstream_abort_capability() {
        let cancellation = H2StreamCancellation::test();
        let abort: Box<dyn ForwardingDownstreamAbort> = Box::new(cancellation.clone());
        abort.abort();
        assert!(cancellation.is_cancelled());
    }
}
