use super::*;

fn single_pass(clock: Arc<dyn Clock>, budget: BodyBudget) -> RuntimeRequest {
    request_with_chunks(
        clock,
        budget,
        vec![b"bodydata".to_vec()],
        BodyBounds::new(
            MAX_RUNTIME_STREAMING_BODY_BYTES,
            MAX_RUNTIME_STREAMING_BODY_BYTES,
            512,
            0,
            0,
            100,
        )
        .unwrap(),
    )
}

#[test]
fn fresh_promotion_preserves_charging_deadlines_revision_and_replays_exact_bytes() {
    for deferred in [false, true] {
        let accounting = Arc::new(ExactBodyAccounting::new(4096));
        let (budget, activation) = if deferred {
            let (budget, activation) = BodyBudget::unarmed(BodyRetention::SinglePass);
            (budget, Some(activation))
        } else {
            (
                BodyBudget::new(4096, accounting.clone(), BodyRetention::SinglePass).unwrap(),
                None,
            )
        };
        let mut request = single_pass(Arc::new(FakeClock::new(1, 10)), budget.clone());
        let revision = request.revision();
        let idle = request.body.idle_deadline_millis;
        let absolute = request.absolute_deadline_millis();
        if let Some(activation) = activation {
            activation
                .activate(&budget, 4096, accounting.clone())
                .unwrap();
        }
        request.promote_body_to_replayable(8, 16, 4096).unwrap();
        assert_eq!(request.body_retention(), BodyRetention::Replayable);
        assert_eq!(budget.retention(), Some(BodyRetention::Replayable));
        assert_eq!(request.body_bounds().current_source_bytes(), 8);
        assert_eq!(request.body_bounds().canonical_bytes(), 16);
        assert_eq!(request.body_bounds().chunk_bytes(), 8);
        assert_eq!(request.revision(), revision);
        assert_eq!(request.body.idle_deadline_millis, idle);
        assert_eq!(request.absolute_deadline_millis(), absolute);
        assert!(!request.body.source_polled);
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);

        complete_request(&mut request);
        assert_eq!(next_replay_bytes(&mut request.body), b"bodydata");
        assert!(accounting.live.load(Ordering::SeqCst) > 0);
        drop(request);
        assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
        assert_eq!(accounting.underflows.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn promotion_rejects_invalid_limits_without_changing_body_or_budget() {
    for (source, canonical) in [
        (0, 8),
        (8, 0),
        (1025, 8),
        (8, 1025),
        (MAX_RUNTIME_STREAMING_BODY_BYTES + 1, 8),
    ] {
        let budget = BodyBudget::new(
            4096,
            Arc::new(TestBodyStorageAccounting),
            BodyRetention::SinglePass,
        )
        .unwrap();
        let mut request = request_with_chunks(
            Arc::new(FakeClock::new(1, 10)),
            budget.clone(),
            Vec::new(),
            BodyBounds::new(1024, 1024, 512, 0, 0, 100).unwrap(),
        );
        let bounds = request.body_bounds();
        assert_eq!(
            request.promote_body_to_replayable(source, canonical, 4096),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(request.body_retention(), BodyRetention::SinglePass);
        assert_eq!(budget.retention(), Some(BodyRetention::SinglePass));
        assert_eq!(request.body_bounds(), bounds);
        assert_eq!(budget.used_bytes(), 0);
    }
}

struct PendingSource {
    polls: Arc<AtomicUsize>,
    progress_first: bool,
}

impl BodySource for PendingSource {
    fn poll_next(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &BodyBudget,
    ) -> Poll<Result<BodySourceEvent, RuntimeError>> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        if std::mem::take(&mut self.progress_first) {
            Poll::Ready(Ok(BodySourceEvent::Progress))
        } else {
            Poll::Pending
        }
    }
    fn poll_trailers(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &BodyBudget,
    ) -> Poll<Result<Option<RuntimeTrailers>, RuntimeError>> {
        Poll::Ready(Ok(None))
    }
}

#[test]
fn promotion_rejects_pending_progress_partial_and_complete_source_observation() {
    for progress_first in [false, true] {
        let budget = BodyBudget::new(
            4096,
            Arc::new(TestBodyStorageAccounting),
            BodyRetention::SinglePass,
        )
        .unwrap();
        let polls = Arc::new(AtomicUsize::new(0));
        let mut request = single_pass(Arc::new(FakeClock::new(1, 10)), budget.clone());
        request.body.source = Box::pin(PendingSource {
            polls: polls.clone(),
            progress_first,
        });
        assert_eq!(poll_body(&mut request.body), Poll::Pending);
        let before = polls.load(Ordering::SeqCst);
        assert_eq!(
            request.promote_body_to_replayable(8, 16, 4096),
            Err(RuntimeError::InvalidInput)
        );
        assert_eq!(polls.load(Ordering::SeqCst), before);
        assert_eq!(budget.retention(), Some(BodyRetention::SinglePass));
    }
    let budget = BodyBudget::new(
        4096,
        Arc::new(TestBodyStorageAccounting),
        BodyRetention::SinglePass,
    )
    .unwrap();
    let mut request = single_pass(Arc::new(FakeClock::new(1, 10)), budget);
    assert!(matches!(
        poll_body(&mut request.body),
        Poll::Ready(Ok(Some(_)))
    ));
    assert_eq!(
        request.promote_body_to_replayable(8, 16, 4096),
        Err(RuntimeError::InvalidInput)
    );
    complete_request(&mut request);
    assert_eq!(
        request.promote_body_to_replayable(8, 16, 4096),
        Err(RuntimeError::InvalidInput)
    );
}

#[test]
fn promotion_rejects_allocation_history_and_other_live_body_owners() {
    let clock = Arc::new(FakeClock::new(1, 10));
    let budget = BodyBudget::new(
        4096,
        Arc::new(TestBodyStorageAccounting),
        BodyRetention::SinglePass,
    )
    .unwrap();
    let mut first = single_pass(clock.clone(), budget.clone());
    let second = single_pass(clock.clone(), budget.clone());
    assert_eq!(
        first.promote_body_to_replayable(8, 16, 4096),
        Err(RuntimeError::InvalidInput)
    );
    drop(second);
    first.promote_body_to_replayable(8, 16, 4096).unwrap();
    assert_eq!(
        first.promote_body_to_replayable(8, 16, 4096),
        Err(RuntimeError::InvalidInput)
    );
    let budget = BodyBudget::new(
        4096,
        Arc::new(TestBodyStorageAccounting),
        BodyRetention::SinglePass,
    )
    .unwrap();
    let mut request = single_pass(clock, budget.clone());
    drop(budget.copy_chunk(b"previous allocation").unwrap());
    assert_eq!(budget.used_bytes(), 0);
    assert_eq!(
        request.promote_body_to_replayable(8, 16, 4096),
        Err(RuntimeError::InvalidInput)
    );
    assert_eq!(budget.retention(), Some(BodyRetention::SinglePass));
}

#[test]
fn promotion_does_not_extend_deadlines_or_preexisting_capacity() {
    for (now, expected) in [
        (101, RuntimeError::RequestBodyIdleDeadlineExceeded),
        (1000, RuntimeError::DeadlineExceeded),
    ] {
        let clock = Arc::new(FakeClock::new(1, 10));
        let budget = BodyBudget::new(
            4096,
            Arc::new(TestBodyStorageAccounting),
            BodyRetention::SinglePass,
        )
        .unwrap();
        let mut request = single_pass(clock.clone(), budget.clone());
        clock.monotonic.store(now, Ordering::SeqCst);
        assert_eq!(
            request.promote_body_to_replayable(8, 16, 4096),
            Err(expected)
        );
        assert_eq!(budget.retention(), Some(BodyRetention::SinglePass));
    }
    let accounting = Arc::new(ExactBodyAccounting::new(4096));
    let budget = BodyBudget::new(1, accounting.clone(), BodyRetention::SinglePass).unwrap();
    let mut request = single_pass(Arc::new(FakeClock::new(1, 10)), budget);
    request.promote_body_to_replayable(8, 16, 1).unwrap();
    assert_eq!(
        poll_body(&mut request.body),
        Poll::Ready(Err(RuntimeError::BodyStorageCharge(
            BodyStorageChargeError::RequestCapacityExceeded
        )))
    );
    assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
}

#[test]
fn promotion_does_not_poll_a_source_that_would_remain_pending() {
    let budget = BodyBudget::new(
        4096,
        Arc::new(TestBodyStorageAccounting),
        BodyRetention::SinglePass,
    )
    .unwrap();
    let mut request = single_pass(Arc::new(FakeClock::new(1, 10)), budget);
    let polls = Arc::new(AtomicUsize::new(0));
    request.body.source = Box::pin(PendingSource {
        polls: polls.clone(),
        progress_first: false,
    });
    request.promote_body_to_replayable(8, 16, 4096).unwrap();
    assert_eq!(polls.load(Ordering::SeqCst), 0);
}

#[test]
fn promotion_uses_operational_gigabyte_budget_without_reserving_it() {
    let accounting = Arc::new(ExactBodyAccounting::new(8 * 1024 * 1024 * 1024));
    let budget = BodyBudget::new(1, accounting.clone(), BodyRetention::SinglePass).unwrap();
    let mut request = single_pass(Arc::new(FakeClock::new(1, 10)), budget.clone());
    request
        .promote_body_to_replayable(
            16 * 1024 * 1024 * 1024,
            16 * 1024 * 1024 * 1024,
            8 * 1024 * 1024 * 1024,
        )
        .unwrap();
    assert_eq!(budget.used_bytes(), 0);
    assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
    complete_request(&mut request);
    assert_eq!(next_replay_bytes(&mut request.body), b"bodydata");
    assert!(accounting.live.load(Ordering::SeqCst) < 4096);
    drop(request);
    assert_eq!(accounting.live.load(Ordering::SeqCst), 0);
}
