//! Private live-session lease enforcement for managed forwarding.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use credential_core::{ManagedLeaseAuthority, ManagedLeaseRenewal, ManagedStreamLeaseGrant};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::Clock;

/// Sanitized reason a managed live session lost its stream lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ManagedLeaseFailure {
    /// The initial claim returned evidence for another lease.
    InvalidClaim,
    /// The current local monotonic authorization deadline was reached.
    Expired,
    /// The lease authority revoked this exact stream.
    Revoked,
    /// A renewal was stale, conflicting, or arithmetically invalid.
    InvalidRenewal,
    /// The authority rejected or failed the claim or renewal operation.
    AuthorityFailure,
    /// The bounded authority call did not finish before its deadline.
    AuthorityTimeout,
}

/// Private capability that closes only the exact managed origin session.
pub(crate) trait ManagedSessionAbort: Send + Sync {
    /// Closes the bound live session without blocking.
    fn abort(&self);
}

struct AbortOnce {
    aborted: AtomicBool,
    inner: Box<dyn ManagedSessionAbort>,
}

impl AbortOnce {
    fn new(inner: Box<dyn ManagedSessionAbort>) -> Self {
        Self {
            aborted: AtomicBool::new(false),
            inner,
        }
    }

    fn abort(&self) {
        if !self.aborted.swap(true, Ordering::AcqRel) {
            self.inner.abort();
        }
    }
}

struct ManagedLeaseState {
    live: AtomicBool,
    failure: Mutex<Option<ManagedLeaseFailure>>,
    abort: AbortOnce,
    immutable_cap_millis: AtomicU64,
    current_deadline_millis: AtomicU64,
    renewal_revision: AtomicU64,
}

impl ManagedLeaseState {
    fn new(abort: Box<dyn ManagedSessionAbort>) -> Self {
        Self {
            live: AtomicBool::new(true),
            failure: Mutex::new(None),
            abort: AbortOnce::new(abort),
            immutable_cap_millis: AtomicU64::new(0),
            current_deadline_millis: AtomicU64::new(0),
            renewal_revision: AtomicU64::new(0),
        }
    }

    fn failure(&self) -> Option<ManagedLeaseFailure> {
        *self
            .failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn fail(&self, failure: ManagedLeaseFailure) {
        let mut current = self
            .failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if current.is_none() {
            *current = Some(failure);
        }
        drop(current);
        if self.live.swap(false, Ordering::AcqRel) {
            self.abort.abort();
        }
    }

    fn finish_cleanly(&self) {
        self.live.store(false, Ordering::Release);
    }

    fn abort_if_live(&self) {
        if self.live.swap(false, Ordering::AcqRel) {
            self.abort.abort();
        }
    }
}

struct ClaimAbortGuard {
    state: Arc<ManagedLeaseState>,
    armed: bool,
}

impl ClaimAbortGuard {
    fn new(state: Arc<ManagedLeaseState>) -> Self {
        Self { state, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ClaimAbortGuard {
    fn drop(&mut self) {
        if self.armed {
            self.state.abort_if_live();
        }
    }
}

/// Non-cloneable owner of one exact managed session lease monitor.
pub(crate) struct ManagedLeaseMonitor {
    _authority: Arc<dyn ManagedLeaseAuthority>,
    _clock: Arc<dyn Clock>,
    state: Arc<ManagedLeaseState>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl ManagedLeaseMonitor {
    /// Atomically claims the initial grant within its exact bounded deadline,
    /// then starts renewal monitoring for the same live session.
    pub(crate) async fn claim_and_start(
        initial: ManagedStreamLeaseGrant,
        authority: Arc<dyn ManagedLeaseAuthority>,
        clock: Arc<dyn Clock>,
        abort: Box<dyn ManagedSessionAbort>,
    ) -> Result<Self, ManagedLeaseFailure> {
        let state = Arc::new(ManagedLeaseState::new(abort));
        let mut abort_guard = ClaimAbortGuard::new(Arc::clone(&state));
        let started = clock.monotonic_millis();
        let call_deadline = bounded_call_deadline(
            started,
            initial.check_interval_millis(),
            initial.remaining_lifetime_millis(),
        )
        .ok_or(ManagedLeaseFailure::InvalidClaim)?;
        if started >= call_deadline {
            state.fail(ManagedLeaseFailure::AuthorityTimeout);
            return Err(ManagedLeaseFailure::AuthorityTimeout);
        }

        let claimed = {
            let mut claim = authority.claim(&initial);
            let mut timer = clock.sleep_until(call_deadline);
            tokio::select! {
                biased;
                () = &mut timer => Err(ManagedLeaseFailure::AuthorityTimeout),
                result = &mut claim => result.map_err(|_| ManagedLeaseFailure::AuthorityFailure),
            }
        };
        let claimed = match claimed {
            Ok(claimed) if clock.monotonic_millis() < call_deadline => claimed,
            Ok(_) => {
                state.fail(ManagedLeaseFailure::AuthorityTimeout);
                return Err(ManagedLeaseFailure::AuthorityTimeout);
            }
            Err(failure) => {
                state.fail(failure);
                return Err(failure);
            }
        };
        if initial.validate_claim(&claimed).is_err() {
            state.fail(ManagedLeaseFailure::InvalidClaim);
            return Err(ManagedLeaseFailure::InvalidClaim);
        }

        let completion = clock.monotonic_millis();
        let immutable_cap_millis = completion
            .checked_add(claimed.remaining_lifetime_millis())
            .ok_or(ManagedLeaseFailure::InvalidClaim)?;
        if completion >= immutable_cap_millis {
            state.fail(ManagedLeaseFailure::Expired);
            return Err(ManagedLeaseFailure::Expired);
        }
        state
            .immutable_cap_millis
            .store(immutable_cap_millis, Ordering::Release);
        state
            .current_deadline_millis
            .store(immutable_cap_millis, Ordering::Release);
        state
            .renewal_revision
            .store(claimed.renewal_revision(), Ordering::Release);

        let (stop, stopped) = oneshot::channel();
        let task_authority = Arc::clone(&authority);
        let task_clock = Arc::clone(&clock);
        let task_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            run_monitor(
                claimed,
                immutable_cap_millis,
                completion,
                task_authority,
                task_clock,
                task_state,
                stopped,
            )
            .await;
        });
        abort_guard.disarm();
        Ok(Self {
            _authority: authority,
            _clock: clock,
            state,
            stop: Some(stop),
            task: Some(task),
        })
    }

    /// Returns the immutable local monotonic cap established by the claim.
    #[cfg(test)]
    pub(crate) fn immutable_cap_millis(&self) -> u64 {
        self.state.immutable_cap_millis.load(Ordering::Acquire)
    }

    /// Returns the current accepted local monotonic deadline.
    #[cfg(test)]
    pub(crate) fn current_deadline_millis(&self) -> u64 {
        self.state.current_deadline_millis.load(Ordering::Acquire)
    }

    /// Returns the current accepted authority renewal revision.
    #[cfg(test)]
    pub(crate) fn renewal_revision(&self) -> u64 {
        self.state.renewal_revision.load(Ordering::Acquire)
    }

    /// Returns the first sanitized lease failure, if monitoring failed.
    #[cfg(test)]
    pub(crate) fn failure(&self) -> Option<ManagedLeaseFailure> {
        self.state.failure()
    }

    /// Closes the exact session, stops monitoring, and joins the task.
    ///
    /// A previously detected lease failure wins and is returned to the caller.
    pub(crate) async fn terminate_and_join(mut self) -> Result<(), ManagedLeaseFailure> {
        self.state.abort_if_live();
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take()
            && task.await.is_err()
        {
            self.state.fail(ManagedLeaseFailure::AuthorityFailure);
        }
        self.state.failure().map_or(Ok(()), Err)
    }
}

impl Drop for ManagedLeaseMonitor {
    fn drop(&mut self) {
        self.state.abort_if_live();
        self.stop.take();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

fn bounded_call_deadline(started: u64, interval: u64, remaining: u64) -> Option<u64> {
    Some(
        started
            .checked_add(interval)?
            .min(started.checked_add(remaining)?),
    )
}

fn next_renewal_check_millis(
    last_success_millis: u64,
    current_deadline_millis: u64,
    check_interval_millis: u64,
    termination_grace_millis: u64,
    has_completed_renewal: bool,
) -> u64 {
    let interval_check = last_success_millis
        .checked_add(check_interval_millis)
        .unwrap_or(current_deadline_millis)
        .min(current_deadline_millis);
    let grace_boundary = current_deadline_millis.saturating_sub(termination_grace_millis);
    if has_completed_renewal && last_success_millis >= grace_boundary {
        interval_check
    } else {
        grace_boundary.min(interval_check)
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_monitor(
    mut current: ManagedStreamLeaseGrant,
    immutable_cap_millis: u64,
    mut last_success_millis: u64,
    authority: Arc<dyn ManagedLeaseAuthority>,
    clock: Arc<dyn Clock>,
    state: Arc<ManagedLeaseState>,
    mut stop: oneshot::Receiver<()>,
) {
    let mut has_completed_renewal = false;
    loop {
        let current_deadline_millis = state.current_deadline_millis.load(Ordering::Acquire);
        let next_check_millis = next_renewal_check_millis(
            last_success_millis,
            current_deadline_millis,
            current.check_interval_millis(),
            current.termination_grace_millis(),
            has_completed_renewal,
        );
        if clock.monotonic_millis() < next_check_millis {
            let mut timer = clock.sleep_until(next_check_millis);
            let stopped = tokio::select! {
                biased;
                _ = &mut stop => true,
                () = &mut timer => false,
            };
            if stopped {
                finish_stop(&clock, &state, current_deadline_millis);
                return;
            }
        }

        let started = clock.monotonic_millis();
        if started >= current_deadline_millis {
            state.fail(ManagedLeaseFailure::Expired);
            return;
        }
        let call_deadline = started
            .checked_add(current.check_interval_millis())
            .map_or(current_deadline_millis, |deadline| {
                deadline.min(current_deadline_millis)
            });
        if started >= call_deadline {
            state.fail(ManagedLeaseFailure::AuthorityTimeout);
            return;
        }

        let renewed = {
            let mut renewal = authority.renew(&current);
            let mut timer = clock.sleep_until(call_deadline);
            tokio::select! {
                biased;
                _ = &mut stop => {
                    finish_stop(&clock, &state, current_deadline_millis);
                    return;
                }
                () = &mut timer => Err(ManagedLeaseFailure::AuthorityTimeout),
                result = &mut renewal => result.map_err(|_| ManagedLeaseFailure::AuthorityFailure),
            }
        };
        let completion = clock.monotonic_millis();
        if completion >= call_deadline {
            state.fail(ManagedLeaseFailure::AuthorityTimeout);
            return;
        }
        let renewed = match renewed {
            Ok(ManagedLeaseRenewal::Renewed(renewed)) => renewed,
            Ok(ManagedLeaseRenewal::Revoked) => {
                state.fail(ManagedLeaseFailure::Revoked);
                return;
            }
            Err(failure) => {
                state.fail(failure);
                return;
            }
        };
        if current.validate_renewal(&renewed).is_err() {
            state.fail(ManagedLeaseFailure::InvalidRenewal);
            return;
        }
        let Some(candidate_deadline) = completion.checked_add(renewed.remaining_lifetime_millis())
        else {
            state.fail(ManagedLeaseFailure::InvalidRenewal);
            return;
        };
        let renewed_deadline = current_deadline_millis
            .min(immutable_cap_millis)
            .min(candidate_deadline);
        if completion >= renewed_deadline {
            state.fail(ManagedLeaseFailure::Expired);
            return;
        }
        state
            .current_deadline_millis
            .store(renewed_deadline, Ordering::Release);
        state
            .renewal_revision
            .store(renewed.renewal_revision(), Ordering::Release);
        current = renewed;
        last_success_millis = completion;
        has_completed_renewal = true;
    }
}

fn finish_stop(clock: &Arc<dyn Clock>, state: &ManagedLeaseState, current_deadline_millis: u64) {
    if clock.monotonic_millis() >= current_deadline_millis {
        state.fail(ManagedLeaseFailure::Expired);
    } else {
        state.finish_cleanly();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use credential_core::{
        BoxCredentialFuture, CredentialError, ManagedLeaseRenewal, ManagedStreamLeaseGrant,
    };
    use http_access_types::StableId;
    use tokio::sync::Notify;

    use super::*;
    use crate::BoxFuture;

    const EXPIRY: u64 = 100_000;

    struct TestAbort(Arc<AtomicUsize>);

    impl ManagedSessionAbort for TestAbort {
        fn abort(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct TestClockState {
        now: AtomicU64,
        notify: Notify,
    }

    #[derive(Clone)]
    struct TestClock(Arc<TestClockState>);

    impl TestClock {
        fn new(now: u64) -> Self {
            Self(Arc::new(TestClockState {
                now: AtomicU64::new(now),
                notify: Notify::new(),
            }))
        }

        fn set(&self, now: u64) {
            self.0.now.store(now, Ordering::SeqCst);
            self.0.notify.notify_waiters();
        }
    }

    impl Clock for TestClock {
        fn monotonic_millis(&self) -> u64 {
            self.0.now.load(Ordering::SeqCst)
        }

        fn unix_millis(&self) -> u64 {
            EXPIRY - 10_000 + self.monotonic_millis()
        }

        fn sleep_until(&self, deadline_millis: u64) -> BoxFuture<'static, ()> {
            let state = Arc::clone(&self.0);
            Box::pin(async move {
                loop {
                    let notified = state.notify.notified();
                    if state.now.load(Ordering::SeqCst) >= deadline_millis {
                        return;
                    }
                    notified.await;
                }
            })
        }
    }

    enum RenewalAction {
        Grant { revision: u64, remaining: u64 },
        Revoked,
        InvalidRevision,
        Failure,
        Pending,
    }

    struct ScriptedAuthority {
        claim_remaining: Option<u64>,
        claim_pending: bool,
        renewals: Mutex<VecDeque<RenewalAction>>,
        renewal_calls: AtomicUsize,
    }

    struct AbortReleasedAuthority {
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    impl ManagedLeaseAuthority for AbortReleasedAuthority {
        fn claim<'a>(
            &'a self,
            initial: &'a ManagedStreamLeaseGrant,
        ) -> BoxCredentialFuture<'a, Result<ManagedStreamLeaseGrant, CredentialError>> {
            Box::pin(std::future::ready(grant_like(
                initial,
                initial.renewal_revision(),
                initial.remaining_lifetime_millis(),
            )))
        }

        fn renew<'a>(
            &'a self,
            _current: &'a ManagedStreamLeaseGrant,
        ) -> BoxCredentialFuture<'a, Result<ManagedLeaseRenewal, CredentialError>> {
            self.entered.notify_one();
            Box::pin(async move {
                self.release.notified().await;
                Ok(ManagedLeaseRenewal::Revoked)
            })
        }
    }

    struct NotifyingAbort {
        aborts: Arc<AtomicUsize>,
        release: Arc<Notify>,
    }

    impl ManagedSessionAbort for NotifyingAbort {
        fn abort(&self) {
            self.aborts.fetch_add(1, Ordering::SeqCst);
            self.release.notify_one();
        }
    }

    impl ManagedLeaseAuthority for ScriptedAuthority {
        fn claim<'a>(
            &'a self,
            initial: &'a ManagedStreamLeaseGrant,
        ) -> BoxCredentialFuture<'a, Result<ManagedStreamLeaseGrant, CredentialError>> {
            if self.claim_pending {
                return Box::pin(std::future::pending());
            }
            Box::pin(std::future::ready(grant_like(
                initial,
                initial.renewal_revision(),
                self.claim_remaining
                    .unwrap_or(initial.remaining_lifetime_millis()),
            )))
        }

        fn renew<'a>(
            &'a self,
            current: &'a ManagedStreamLeaseGrant,
        ) -> BoxCredentialFuture<'a, Result<ManagedLeaseRenewal, CredentialError>> {
            self.renewal_calls.fetch_add(1, Ordering::SeqCst);
            let action = self
                .renewals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pop_front()
                .unwrap_or(RenewalAction::Pending);
            match action {
                RenewalAction::Grant {
                    revision,
                    remaining,
                } => Box::pin(std::future::ready(
                    grant_like(current, revision, remaining).map(ManagedLeaseRenewal::Renewed),
                )),
                RenewalAction::Revoked => {
                    Box::pin(std::future::ready(Ok(ManagedLeaseRenewal::Revoked)))
                }
                RenewalAction::InvalidRevision => Box::pin(std::future::ready(
                    grant_like(
                        current,
                        current.renewal_revision(),
                        current.remaining_lifetime_millis(),
                    )
                    .map(ManagedLeaseRenewal::Renewed),
                )),
                RenewalAction::Failure => {
                    Box::pin(std::future::ready(Err(CredentialError::AuthorityRejected)))
                }
                RenewalAction::Pending => Box::pin(std::future::pending()),
            }
        }
    }

    fn grant(revision: u64, remaining: u64, interval: u64, grace: u64) -> ManagedStreamLeaseGrant {
        ManagedStreamLeaseGrant::new(
            StableId::new("managed-session").unwrap(),
            1,
            revision,
            EXPIRY,
            remaining,
            interval,
            grace,
        )
        .unwrap()
    }

    fn grant_like(
        current: &ManagedStreamLeaseGrant,
        revision: u64,
        remaining: u64,
    ) -> Result<ManagedStreamLeaseGrant, CredentialError> {
        ManagedStreamLeaseGrant::new(
            current.lease_id().clone(),
            current.lease_version(),
            revision,
            current.expires_at_unix_millis(),
            remaining,
            current.check_interval_millis(),
            current.termination_grace_millis(),
        )
    }

    fn authority(
        claim_remaining: Option<u64>,
        renewals: Vec<RenewalAction>,
    ) -> Arc<ScriptedAuthority> {
        Arc::new(ScriptedAuthority {
            claim_remaining,
            claim_pending: false,
            renewals: Mutex::new(renewals.into()),
            renewal_calls: AtomicUsize::new(0),
        })
    }

    async fn wait_until(mut predicate: impl FnMut() -> bool) {
        for _ in 0..100 {
            if predicate() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("condition did not become true");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn initial_claim_obeys_exact_deadline_and_aborts_once() {
        let clock = Arc::new(TestClock::new(0));
        let aborts = Arc::new(AtomicUsize::new(0));
        let authority: Arc<dyn ManagedLeaseAuthority> = Arc::new(ScriptedAuthority {
            claim_remaining: None,
            claim_pending: true,
            renewals: Mutex::new(VecDeque::new()),
            renewal_calls: AtomicUsize::new(0),
        });
        let pending = tokio::spawn(ManagedLeaseMonitor::claim_and_start(
            grant(0, 10_000, 1_000, 5_000),
            authority,
            clock.clone(),
            Box::new(TestAbort(Arc::clone(&aborts))),
        ));
        tokio::task::yield_now().await;
        clock.set(1_000);
        assert!(matches!(
            pending.await.unwrap(),
            Err(ManagedLeaseFailure::AuthorityTimeout)
        ));
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn renewal_never_extends_the_claim_cap() {
        let clock = Arc::new(TestClock::new(0));
        let aborts = Arc::new(AtomicUsize::new(0));
        let scripted = authority(
            Some(5_000),
            vec![RenewalAction::Grant {
                revision: 1,
                remaining: 5_000,
            }],
        );
        let monitor = ManagedLeaseMonitor::claim_and_start(
            grant(0, 10_000, 1_000, 0),
            scripted.clone(),
            clock.clone(),
            Box::new(TestAbort(Arc::clone(&aborts))),
        )
        .await
        .unwrap();
        assert_eq!(monitor.immutable_cap_millis(), 5_000);
        clock.set(1_000);
        wait_until(|| monitor.renewal_revision() == 1).await;
        assert_eq!(monitor.current_deadline_millis(), 5_000);
        assert_eq!(scripted.renewal_calls.load(Ordering::SeqCst), 1);
        assert_eq!(monitor.terminate_and_join().await, Ok(()));
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn renewal_inside_termination_grace_remains_paced_and_stop_wins() {
        let clock = Arc::new(TestClock::new(0));
        let aborts = Arc::new(AtomicUsize::new(0));
        let scripted = authority(
            Some(5_000),
            (1..=8)
                .map(|revision| RenewalAction::Grant {
                    revision,
                    remaining: 5_000,
                })
                .collect(),
        );
        let monitor = ManagedLeaseMonitor::claim_and_start(
            grant(0, 5_000, 1_000, 5_000),
            scripted.clone(),
            clock.clone(),
            Box::new(TestAbort(Arc::clone(&aborts))),
        )
        .await
        .unwrap();

        wait_until(|| monitor.renewal_revision() == 1).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert_eq!(scripted.renewal_calls.load(Ordering::SeqCst), 1);

        clock.set(1_000);
        wait_until(|| monitor.renewal_revision() == 2).await;
        assert_eq!(scripted.renewal_calls.load(Ordering::SeqCst), 2);

        assert_eq!(monitor.terminate_and_join().await, Ok(()));
        assert_eq!(scripted.renewal_calls.load(Ordering::SeqCst), 2);
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn terminal_stop_wins_when_socket_abort_releases_ready_renewal() {
        let clock = Arc::new(TestClock::new(0));
        let aborts = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let authority: Arc<dyn ManagedLeaseAuthority> = Arc::new(AbortReleasedAuthority {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        });
        let monitor = ManagedLeaseMonitor::claim_and_start(
            grant(0, 10_000, 1_000, 0),
            authority,
            clock.clone(),
            Box::new(NotifyingAbort {
                aborts: Arc::clone(&aborts),
                release,
            }),
        )
        .await
        .unwrap();

        let renewal_entered = entered.notified();
        clock.set(1_000);
        renewal_entered.await;
        assert_eq!(monitor.terminate_and_join().await, Ok(()));
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn revoke_timeout_and_invalid_renewal_abort_the_exact_session() {
        for (action, advance_to, expected) in [
            (RenewalAction::Revoked, 1_000, ManagedLeaseFailure::Revoked),
            (
                RenewalAction::Pending,
                2_000,
                ManagedLeaseFailure::AuthorityTimeout,
            ),
            (
                RenewalAction::InvalidRevision,
                1_000,
                ManagedLeaseFailure::InvalidRenewal,
            ),
            (
                RenewalAction::Failure,
                1_000,
                ManagedLeaseFailure::AuthorityFailure,
            ),
        ] {
            let clock = Arc::new(TestClock::new(0));
            let aborts = Arc::new(AtomicUsize::new(0));
            let scripted = authority(None, vec![action]);
            let monitor = ManagedLeaseMonitor::claim_and_start(
                grant(0, 10_000, 1_000, 0),
                scripted.clone(),
                clock.clone(),
                Box::new(TestAbort(Arc::clone(&aborts))),
            )
            .await
            .unwrap();
            clock.set(1_000);
            wait_until(|| scripted.renewal_calls.load(Ordering::SeqCst) == 1).await;
            if advance_to > 1_000 {
                clock.set(advance_to);
            }
            wait_until(|| monitor.failure().is_some()).await;
            assert_eq!(monitor.failure(), Some(expected));
            assert_eq!(aborts.load(Ordering::SeqCst), 1);
            assert_eq!(monitor.terminate_and_join().await, Err(expected));
            assert_eq!(aborts.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn drop_aborts_live_session_and_task_once() {
        let clock = Arc::new(TestClock::new(0));
        let aborts = Arc::new(AtomicUsize::new(0));
        let monitor = ManagedLeaseMonitor::claim_and_start(
            grant(0, 10_000, 1_000, 0),
            authority(None, Vec::new()),
            clock,
            Box::new(TestAbort(Arc::clone(&aborts))),
        )
        .await
        .unwrap();
        drop(monitor);
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn terminal_completion_closes_and_joins_the_exact_session() {
        let clock = Arc::new(TestClock::new(0));
        let aborts = Arc::new(AtomicUsize::new(0));
        let monitor = ManagedLeaseMonitor::claim_and_start(
            grant(0, 10_000, 1_000, 0),
            authority(None, Vec::new()),
            clock,
            Box::new(TestAbort(Arc::clone(&aborts))),
        )
        .await
        .unwrap();
        assert_eq!(monitor.terminate_and_join().await, Ok(()));
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
    }
}
