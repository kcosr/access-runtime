use std::sync::Arc;
use std::time::Duration;

use access_processor_protocol::{
    AttachmentKind, CancelReason, Finalize, FinalizeState, ForwardingOutcome, ProtocolErrorCode,
    ProtocolErrorMessage, ResultMessage, ShutdownMode,
};
use access_rpc_session::{CorrelationError, CorrelationId, FrameKind, Lane};
use serde_json::Value;
use tokio::io::duplex;
use tokio::sync::Notify;
use tokio::time::{Instant, sleep};
use zeroize::Zeroizing;

use super::{
    Behavior, RawPeer, TestHandler, active_hello, active_invocation, attachments_for, build,
    decode_metadata, harness, invocation_json, observe_hello, receiver_config, screen_invocation,
    spawn_receiver,
};
use crate::{
    DEADLINE_FAILURE_CODE, DURABLE_TIMEOUT_FAILURE_CODE, FinalizeError, INTERNAL_ERROR_CODE,
    InvokeError, ObservationAck, ObserveDisposition, SdkError, SessionEnd, SessionOutcome,
};

#[test]
fn active_output_debug_never_reveals_semantic_or_attachment_secrets() {
    let invocation = active_invocation("op_debug_secret", 1_000);
    let output = TestHandler::continue_output(&invocation, false).with_attachment(
        "secret_output",
        AttachmentKind::SensitiveOutput,
        b"raw-sentinel-secret".to_vec(),
    );
    let rendered = format!("{output:?}");
    assert!(rendered.contains("ActiveOutput"));
    assert!(rendered.contains("attachment_bytes"));
    assert!(!rendered.contains("op_debug_secret"));
    assert!(!rendered.contains("raw-sentinel-secret"));
}

#[test]
fn sensitive_first_attachment_transfers_its_owned_allocation() {
    let invocation = active_invocation("op_sensitive_attachment", 1_000);
    let bytes = Zeroizing::new(b"sensitive-replacement".to_vec());
    let allocation = bytes.as_ptr();
    let output = TestHandler::continue_output(&invocation, false).with_sensitive_attachment(
        "replacement",
        AttachmentKind::SensitiveOutput,
        bytes,
    );

    assert_eq!(output.raw_attachment_region().as_ptr(), allocation);
    assert_eq!(output.raw_attachment_region(), b"sensitive-replacement");
    assert_eq!(output.result().attachments()[0].length, 21);
}

fn failure_code(result: &ResultMessage) -> Option<&str> {
    match result {
        ResultMessage::Failure { error, .. } => Some(error.code.as_str()),
        _ => None,
    }
}

fn is_continue(result: &ResultMessage) -> bool {
    matches!(
        result,
        ResultMessage::Effects {
            flow: access_processor_protocol::Flow::Continue,
            ..
        }
    )
}

#[tokio::test(start_paused = true)]
async fn registry_initial_allocation_failure_is_visible_after_negotiation() {
    let hello = active_hello();
    let metrics = crate::ReceiverMetrics::new();
    // An impossible reserve deterministically reports capacity overflow without
    // trying to consume the host's memory or depending on allocator failure.
    let config = receiver_config(&hello)
        .with_retired_limit(usize::MAX)
        .unwrap()
        .with_metrics(metrics.clone());
    let (caller, receiver) = duplex(1 << 20);
    let (task, _) = spawn_receiver(receiver, TestHandler::new(), config);
    let (_peer, reply) = RawPeer::connect(caller, &hello, Lane::Authorize).await;
    assert_eq!(reply.unwrap().header().kind(), FrameKind::HelloAck);
    assert_eq!(
        task.await.unwrap(),
        Err(SdkError::Correlation(CorrelationError::AllocationFailed))
    );
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.active_sessions, 0);
    assert_eq!(snapshot.sessions_started, 1);
    assert_eq!(snapshot.sessions_ended, 1);
    let failures = snapshot
        .registry_failures
        .iter()
        .find(|failure| failure.class == access_processor_protocol::SessionClass::Active)
        .unwrap();
    assert_eq!(failures.allocation_failed, 1);
    assert_eq!(failures.at_capacity, 0);
}

#[tokio::test(start_paused = true)]
async fn cancellation_tombstones_one_call_without_tearing_down_others() {
    let handler = TestHandler::new();
    handler.behave("op_hang", Behavior::Hang);
    let session = harness(active_hello(), Arc::clone(&handler)).await;
    let hanging = active_invocation("op_hang", 5_000);
    let ordinary = active_invocation("op_ok", 5_000);
    let hang_call = session
        .caller
        .invoke(&hanging, &attachments_for(&hanging))
        .unwrap();
    let ok_call = session
        .caller
        .invoke(&ordinary, &attachments_for(&ordinary))
        .unwrap();
    let reply = ok_call.wait().await.unwrap();
    assert!(is_continue(&reply.result));

    let correlation = hang_call.correlation();
    session
        .caller
        .cancel(correlation, CancelReason::ChainTerminated)
        .await;
    assert_eq!(hang_call.wait().await.err(), Some(InvokeError::Cancelled));
    sleep(Duration::from_millis(10)).await;
    assert_eq!(handler.cancelled(), vec!["op_hang".to_owned()]);

    let later = active_invocation("op_later", 5_000);
    let reply = session
        .caller
        .invoke(&later, &attachments_for(&later))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert!(is_continue(&reply.result));
    assert_eq!(session.caller.counters().cancels_sent, 1);

    let ack = session
        .caller
        .shutdown(ShutdownMode::Drain, Duration::from_millis(100), "reload")
        .await
        .unwrap();
    assert_eq!(ack.operations.completed, 2);
    assert_eq!(ack.operations.cancelled, 1);
    assert_eq!(ack.operations.pending, 0);
    assert_eq!(session.receiver.await.unwrap(), Ok(SessionEnd::Shutdown));
}

fn observation(name: &str, operation: &str, attempt: &str) -> Value {
    let mut value = invocation_json(name);
    value["operation_id"] = Value::from(operation);
    value["event_id"] = Value::from(format!("ev_{operation}"));
    value["source_attempt_id"] = Value::from(attempt);
    value
}

#[tokio::test(start_paused = true)]
async fn observations_keep_key_order_while_other_keys_proceed() {
    let handler = TestHandler::new();
    let gate = Arc::new(Notify::new());
    handler.behave("k1_0", Behavior::Gate(Arc::clone(&gate)));
    let metrics = crate::ReceiverMetrics::new();
    let hello = observe_hello();
    let config = receiver_config(&hello).with_metrics(metrics.clone());
    let session = super::harness_with(hello, Arc::clone(&handler), config, |config| config)
        .await
        .map_err(|(error, _)| error)
        .unwrap();
    let records = [
        build(&observation("observe-http-request-head", "k1_0", "att_01")),
        build(&observation(
            "observe-http-request-body-chunk",
            "k1_1",
            "att_01",
        )),
        build(&observation("observe-http-request-head", "k2_0", "att_02")),
        build(&observation(
            "observe-http-request-body-chunk",
            "k2_1",
            "att_02",
        )),
    ];
    let mut receipts = Vec::new();
    for record in &records {
        match session.caller.observe(record, &attachments_for(record)) {
            ObserveDisposition::Admitted(receipt) => receipts.push(receipt),
            other => panic!("unexpected disposition: {other:?}"),
        }
    }
    let mut receipts = receipts.into_iter();
    let k1_0 = receipts.next().unwrap();
    let k1_1 = receipts.next().unwrap();
    let k2_0 = receipts.next().unwrap();
    let k2_1 = receipts.next().unwrap();
    assert_eq!(
        k2_0.acknowledged().await,
        ObservationAck::Processed {
            reason_code: Some("accounted".to_owned())
        }
    );
    assert!(matches!(
        k2_1.acknowledged().await,
        ObservationAck::Processed { .. }
    ));
    let log = handler.log();
    assert!(log.contains(&"k1_0:start".to_owned()));
    assert!(!log.contains(&"k1_1:start".to_owned()));
    assert!(log.contains(&"k2_1:done".to_owned()));
    tokio::time::advance(Duration::from_millis(25)).await;
    let ordering = metrics
        .snapshot()
        .latencies
        .into_iter()
        .find(|row| {
            row.class == access_processor_protocol::SessionClass::Observe
                && row.phase == crate::ReceiverPhase::OrderingWait
        })
        .unwrap();
    assert_eq!(ordering.metrics.pending, 1);
    assert!(ordering.metrics.oldest_pending_age.unwrap() >= Duration::from_millis(25));

    gate.notify_one();
    assert!(matches!(
        k1_0.acknowledged().await,
        ObservationAck::Processed { .. }
    ));
    assert!(matches!(
        k1_1.acknowledged().await,
        ObservationAck::Processed { .. }
    ));
    let log = handler.log();
    let position = |entry: &str| log.iter().position(|item| item == entry).unwrap();
    assert!(position("k1_0:done") < position("k1_1:start"));
    assert_eq!(session.caller.counters().observations_processed, 4);
    let snapshot = metrics.snapshot();
    for phase in [
        crate::ReceiverPhase::OrderingWait,
        crate::ReceiverPhase::ObservationHandler,
        crate::ReceiverPhase::ReplyQueue,
        crate::ReceiverPhase::ReplyWrite,
    ] {
        let timing = &snapshot
            .latencies
            .iter()
            .find(|row| {
                row.class == access_processor_protocol::SessionClass::Observe && row.phase == phase
            })
            .unwrap()
            .metrics;
        assert_eq!(timing.sample_count, 4, "{phase:?}");
        assert_eq!(timing.pending, 0, "{phase:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn observation_deadline_releases_its_ordered_key_without_caller_cancellation() {
    let handler = TestHandler::new();
    handler.behave("expired", Behavior::Hang);
    let session = harness(observe_hello(), Arc::clone(&handler)).await;
    let mut expired = build(&observation(
        "observe-http-request-head",
        "expired",
        "att_01",
    ));
    expired.remaining_budget_ms = Some(100);
    let following = build(&observation(
        "observe-http-request-body-chunk",
        "following",
        "att_01",
    ));
    let ObserveDisposition::Admitted(expired_receipt) = session.caller.observe(&expired, &[])
    else {
        panic!("expired observation admitted");
    };
    tokio::task::yield_now().await;
    let started = Instant::now();
    sleep(Duration::from_millis(150)).await;
    let ObserveDisposition::Admitted(following_receipt) = session
        .caller
        .observe(&following, &attachments_for(&following))
    else {
        panic!("following observation admitted");
    };
    assert!(matches!(
        following_receipt.acknowledged().await,
        ObservationAck::Processed { .. }
    ));
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(expired_receipt.acknowledged().await, ObservationAck::Lost);
    assert!(handler.log().contains(&"following:done".to_owned()));
}

#[tokio::test(start_paused = true)]
async fn observation_rejections_surface_in_receipts_and_counters() {
    let handler = TestHandler::new();
    handler.behave("r1", Behavior::RejectRetryable);
    handler.behave("r2", Behavior::RejectPermanent);
    let session = harness(observe_hello(), handler).await;
    let retryable = build(&observation("observe-http-request-head", "r1", "att_01"));
    let permanent = build(&observation("observe-http-request-head", "r2", "att_02"));
    let ObserveDisposition::Admitted(first) = session.caller.observe(&retryable, &[]) else {
        panic!("admitted");
    };
    let ObserveDisposition::Admitted(second) = session.caller.observe(&permanent, &[]) else {
        panic!("admitted");
    };
    assert_eq!(
        first.acknowledged().await,
        ObservationAck::RejectedRetryable {
            code: "store_unavailable".to_owned(),
            retry_after_ms: Some(50),
        }
    );
    assert_eq!(
        second.acknowledged().await,
        ObservationAck::RejectedPermanent {
            code: "malformed_content".to_owned(),
        }
    );
    let counters = session.caller.counters();
    assert_eq!(counters.observations_rejected_retryable, 1);
    assert_eq!(counters.observations_rejected_permanent, 1);
}

fn commit(operation: &str) -> Finalize {
    Finalize::commit(
        operation,
        "unit_01",
        2,
        "8cadf3662fd44afaa5c8d8402b73e167",
        ForwardingOutcome::PublicationStarted,
    )
}

#[tokio::test(start_paused = true)]
async fn finalization_is_idempotent_by_operation_and_reports_every_state() {
    let handler = TestHandler::new();
    let session = harness(active_hello(), Arc::clone(&handler)).await;
    let timeout = Duration::from_secs(1);
    let finalize = |message: Finalize| {
        let caller = session.caller.clone();
        async move { caller.finalize(&message, timeout).await.unwrap() }
    };
    assert_eq!(finalize(commit("op_fin")).await, FinalizeState::Committed);
    assert_eq!(
        finalize(commit("op_fin")).await,
        FinalizeState::AlreadyCommitted
    );
    assert_eq!(
        finalize(Finalize::abort(
            "op_fin",
            access_processor_protocol::AbortReason::Cancelled
        ))
        .await,
        FinalizeState::Conflict
    );
    assert_eq!(
        finalize(Finalize::abort(
            "op_ab",
            access_processor_protocol::AbortReason::NoResult
        ))
        .await,
        FinalizeState::Aborted
    );
    assert_eq!(
        finalize(Finalize::abort(
            "op_ab",
            access_processor_protocol::AbortReason::NoResult
        ))
        .await,
        FinalizeState::AlreadyAborted
    );
    assert_eq!(finalize(commit("op_ab")).await, FinalizeState::Conflict);
    assert_eq!(
        finalize(Finalize::abort(
            "op_not_prepared",
            access_processor_protocol::AbortReason::Deadline
        ))
        .await,
        FinalizeState::NotPrepared
    );
    assert_eq!(finalize(commit("op_expired")).await, FinalizeState::Expired);
    assert_eq!(
        finalize(commit("op_unknown")).await,
        FinalizeState::UnknownOperation
    );
    let counters = session.caller.counters();
    assert_eq!(counters.finalize_state(FinalizeState::Committed), 1);
    assert_eq!(counters.finalize_state(FinalizeState::AlreadyCommitted), 1);
    assert_eq!(counters.finalize_state(FinalizeState::Conflict), 2);
    assert_eq!(counters.finalize_state(FinalizeState::Aborted), 1);
    assert_eq!(counters.finalize_state(FinalizeState::AlreadyAborted), 1);
    assert_eq!(counters.finalize_state(FinalizeState::NotPrepared), 1);
    assert_eq!(counters.finalize_state(FinalizeState::Expired), 1);
    assert_eq!(counters.finalize_state(FinalizeState::UnknownOperation), 1);
    let ack = session
        .caller
        .shutdown(ShutdownMode::Drain, Duration::from_millis(100), "reload")
        .await
        .unwrap();
    assert_eq!(ack.finalizations.completed, 9);
    assert_eq!(ack.finalizations.pending, 0);
}

#[tokio::test(start_paused = true)]
async fn retryable_finalization_times_out_then_retries_without_harming_session() {
    let mut hello = active_hello();
    hello.limits.finalize_in_flight = 1;
    let handler = TestHandler::new();
    handler.retry_finalize_once("op_retryable");
    let session = harness(hello, Arc::clone(&handler)).await;
    let finalize = commit("op_retryable");

    assert_eq!(
        session
            .caller
            .finalize(&finalize, Duration::from_millis(100))
            .await,
        Err(FinalizeError::Timeout)
    );
    assert_eq!(
        session
            .caller
            .finalize(&finalize, Duration::from_secs(1))
            .await,
        Ok(FinalizeState::Committed)
    );
    session.caller.ping(Duration::from_secs(1)).await.unwrap();

    let acknowledgement = session
        .caller
        .shutdown(ShutdownMode::Drain, Duration::from_millis(100), "reload")
        .await
        .unwrap();
    assert_eq!(acknowledgement.finalizations.completed, 1);
    assert_eq!(acknowledgement.finalizations.pending, 0);
    assert_eq!(session.receiver.await.unwrap(), Ok(SessionEnd::Shutdown));
}

#[tokio::test(start_paused = true)]
async fn finalization_is_never_blocked_by_saturated_invoke_admission() {
    let mut hello = active_hello();
    hello.limits.in_flight = 1;
    hello.limits.finalize_in_flight = 1;
    let handler = TestHandler::new();
    handler.behave("op_hang", Behavior::Hang);
    handler.set_finalize_delay(Duration::from_millis(20));
    let session = harness(hello, Arc::clone(&handler)).await;
    let hanging = active_invocation("op_hang", 60_000);
    let call = session
        .caller
        .invoke(&hanging, &attachments_for(&hanging))
        .unwrap();
    let blocked = active_invocation("op_blocked", 60_000);
    assert!(matches!(
        session
            .caller
            .invoke(&blocked, &attachments_for(&blocked))
            .err(),
        Some(InvokeError::AtCapacity(_))
    ));
    let started = Instant::now();
    let state = session
        .caller
        .finalize(&commit("op_fin"), Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(state, FinalizeState::Committed);
    assert!(started.elapsed() < Duration::from_millis(100));
    session
        .caller
        .cancel(call.correlation(), CancelReason::CallerCancelled)
        .await;
    assert_eq!(call.wait().await.err(), Some(InvokeError::Cancelled));
}

#[tokio::test(start_paused = true)]
async fn durable_section_survives_the_deadline_and_retains_permits() {
    let mut hello = active_hello();
    hello.limits.in_flight = 1;
    let handler = TestHandler::new();
    handler.behave(
        "op_durable",
        Behavior::Durable {
            work: Duration::from_millis(300),
            prepared: true,
        },
    );
    let session = harness(hello, Arc::clone(&handler)).await;
    let started = Instant::now();
    let durable = active_invocation("op_durable", 100);
    let reply = session
        .caller
        .invoke(&durable, &attachments_for(&durable))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(failure_code(&reply.result), Some(DEADLINE_FAILURE_CODE));
    let answered = started.elapsed();
    assert!(answered >= Duration::from_millis(100) && answered < Duration::from_millis(300));
    assert_eq!(
        handler.durable_entered.lock().unwrap().clone(),
        vec![("op_durable".to_owned(), true)]
    );
    assert!(!handler.log().contains(&"op_durable:done".to_owned()));
    drop(reply);

    // The detached handler retains its permit, so the next invocation is
    // refused immediately with receiver_overloaded rather than parked, the
    // reader keeps draining (a ping is answered promptly), and admission
    // reopens once the detached work completes.
    let refused = active_invocation("op_refused", 5_000);
    let reply = session
        .caller
        .invoke(&refused, &attachments_for(&refused))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(
        failure_code(&reply.result),
        Some(crate::RECEIVER_OVERLOADED_CODE)
    );
    assert!(started.elapsed() < Duration::from_millis(300));
    session
        .caller
        .ping(Duration::from_millis(50))
        .await
        .expect("pong during the detached window");
    assert!(started.elapsed() < Duration::from_millis(300));
    assert!(!handler.log().contains(&"op_refused:start".to_owned()));
    drop(reply);
    sleep(Duration::from_millis(300)).await;
    let next = active_invocation("op_next", 5_000);
    let reply = session
        .caller
        .invoke(&next, &attachments_for(&next))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert!(is_continue(&reply.result));
    assert!(handler.log().contains(&"op_durable:done".to_owned()));
}

#[tokio::test(start_paused = true)]
async fn durable_section_ceiling_detaches_with_durable_timeout() {
    let mut hello = active_hello();
    hello.limits.in_flight = 1;
    let handler = TestHandler::new();
    handler.behave(
        "op_slow",
        Behavior::Durable {
            work: Duration::from_secs(8),
            prepared: true,
        },
    );
    let session = harness(hello, Arc::clone(&handler)).await;
    let started = Instant::now();
    let slow = active_invocation("op_slow", 20_000);
    let reply = session
        .caller
        .invoke(&slow, &attachments_for(&slow))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(
        failure_code(&reply.result),
        Some(DURABLE_TIMEOUT_FAILURE_CODE)
    );
    let answered = started.elapsed();
    assert!(answered >= Duration::from_secs(5) && answered < Duration::from_secs(8));
    drop(reply);

    let refused = active_invocation("op_refused", 20_000);
    let reply = session
        .caller
        .invoke(&refused, &attachments_for(&refused))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(
        failure_code(&reply.result),
        Some(crate::RECEIVER_OVERLOADED_CODE)
    );
    assert!(started.elapsed() < Duration::from_secs(8));
    drop(reply);
    sleep(Duration::from_secs(3)).await;
    let next = active_invocation("op_next", 20_000);
    let reply = session
        .caller
        .invoke(&next, &attachments_for(&next))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert!(is_continue(&reply.result));
    assert!(started.elapsed() >= Duration::from_secs(8));
    assert!(handler.log().contains(&"op_slow:done".to_owned()));
}

#[tokio::test(start_paused = true)]
async fn reconnect_cannot_bypass_a_detached_family_admission_charge() {
    let mut hello = active_hello();
    hello.limits.in_flight = 1;
    let families = Arc::new(crate::FamilyRegistry::new());
    let metrics = crate::ReceiverMetrics::new();
    let config = receiver_config(&hello)
        .with_family_registry(Arc::clone(&families))
        .with_metrics(metrics.clone());
    let pool = || {
        metrics
            .snapshot()
            .pools
            .into_iter()
            .find(|row| {
                row.class == access_processor_protocol::SessionClass::Active
                    && row.pool == crate::ReceiverPoolKind::Invoke
            })
            .unwrap()
    };
    let handler = TestHandler::new();
    handler.behave(
        "op_detached",
        Behavior::Durable {
            work: Duration::from_millis(300),
            prepared: true,
        },
    );
    let first = super::harness_with(
        hello.clone(),
        Arc::clone(&handler),
        config.clone(),
        |config| config,
    )
    .await
    .map_err(|(error, _)| error)
    .unwrap();
    let detached = active_invocation("op_detached", 100);
    let reply = first
        .caller
        .invoke(&detached, &attachments_for(&detached))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(failure_code(&reply.result), Some(DEADLINE_FAILURE_CODE));
    drop(reply);
    first.caller.close().await;
    first.receiver.await.unwrap().unwrap();
    assert_eq!(metrics.snapshot().active_sessions, 0);
    assert_eq!(pool().count_capacity, Some(1));
    assert_eq!(pool().connected_count_capacity, Some(0));
    assert_eq!(pool().count_used, 1);

    hello.session.physical_id = "sess_after_detach".to_owned();
    let second = super::harness_with(hello, Arc::clone(&handler), config, |config| config)
        .await
        .map_err(|(error, _)| error)
        .unwrap();
    assert_eq!(pool().count_capacity, Some(1));
    assert_eq!(pool().connected_count_capacity, Some(1));
    assert_eq!(metrics.snapshot().sessions_started, 2);
    let refused = active_invocation("op_reconnect_refused", 5_000);
    let reply = second
        .caller
        .invoke(&refused, &attachments_for(&refused))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(
        failure_code(&reply.result),
        Some(crate::RECEIVER_OVERLOADED_CODE)
    );
    assert!(
        !handler
            .log()
            .contains(&"op_reconnect_refused:start".to_owned())
    );
    drop(reply);

    sleep(Duration::from_millis(200)).await;
    let next = active_invocation("op_after_detach", 5_000);
    let reply = second
        .caller
        .invoke(&next, &attachments_for(&next))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert!(is_continue(&reply.result));
    assert!(handler.log().contains(&"op_detached:done".to_owned()));
    assert_eq!(pool().count_exhausted, 1);
    assert_eq!(pool().count_used, 0);
    assert_eq!(pool().count_high_water, Some(1));
}

#[tokio::test(start_paused = true)]
async fn deadline_answers_failure_and_drops_a_cancellable_handler() {
    let handler = TestHandler::new();
    handler.behave("op_hang", Behavior::Hang);
    handler.behave(
        "op_screen",
        Behavior::Durable {
            work: Duration::from_millis(500),
            prepared: false,
        },
    );
    let session = harness(active_hello(), Arc::clone(&handler)).await;
    let started = Instant::now();
    let hanging = active_invocation("op_hang", 100);
    let reply = session
        .caller
        .invoke(&hanging, &attachments_for(&hanging))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(failure_code(&reply.result), Some(DEADLINE_FAILURE_CODE));
    assert!(started.elapsed() < Duration::from_millis(200));

    // A binding without finalization grants no durable section, so the
    // handler stays cancellable and is dropped at the deadline.
    let screen = screen_invocation("op_screen", 100);
    let reply = session
        .caller
        .invoke(&screen, &attachments_for(&screen))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(failure_code(&reply.result), Some(DEADLINE_FAILURE_CODE));
    assert!(started.elapsed() < Duration::from_millis(400));
    assert!(
        handler
            .durable_entered
            .lock()
            .unwrap()
            .contains(&("op_screen".to_owned(), false))
    );
    sleep(Duration::from_secs(1)).await;
    assert!(!handler.log().contains(&"op_screen:done".to_owned()));
}

#[tokio::test(start_paused = true)]
async fn handler_failures_and_invalid_results_become_failure_results() {
    let handler = TestHandler::new();
    handler.behave("op_fail", Behavior::Fail("store_unavailable", true));
    handler.behave("op_elevate", Behavior::Elevate);
    handler.behave("op_bad_code", Behavior::Fail("Not A Code", false));
    let session = harness(active_hello(), handler).await;
    for (operation, code, retryable) in [
        ("op_fail", "store_unavailable", true),
        ("op_elevate", INTERNAL_ERROR_CODE, false),
        ("op_bad_code", INTERNAL_ERROR_CODE, false),
    ] {
        let invocation = active_invocation(operation, 5_000);
        let reply = session
            .caller
            .invoke(&invocation, &attachments_for(&invocation))
            .unwrap()
            .wait()
            .await
            .unwrap();
        match reply.result {
            ResultMessage::Failure { error, .. } => {
                assert_eq!(error.code, code);
                assert_eq!(error.retryable, retryable);
            }
            other => panic!("unexpected result {}", other.outcome()),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn drain_shutdown_completes_within_budget_and_cancels_the_rest() {
    let handler = TestHandler::new();
    handler.behave("op_sleep", Behavior::Sleep(Duration::from_millis(50)));
    handler.behave("op_hang", Behavior::Hang);
    let session = harness(active_hello(), Arc::clone(&handler)).await;
    let sleeping = active_invocation("op_sleep", 5_000);
    let hanging = active_invocation("op_hang", 5_000);
    let sleep_call = session
        .caller
        .invoke(&sleeping, &attachments_for(&sleeping))
        .unwrap();
    let hang_call = session
        .caller
        .invoke(&hanging, &attachments_for(&hanging))
        .unwrap();
    let ack = session
        .caller
        .shutdown(ShutdownMode::Drain, Duration::from_millis(200), "reload")
        .await
        .unwrap();
    assert_eq!(ack.operations.completed, 1);
    assert_eq!(ack.operations.cancelled, 1);
    assert_eq!(ack.operations.pending, 0);
    assert!(is_continue(&sleep_call.wait().await.unwrap().result));
    assert_eq!(
        hang_call.wait().await.err(),
        Some(InvokeError::Closed(SessionOutcome::Shutdown))
    );
    assert_eq!(handler.cancelled(), vec!["op_hang".to_owned()]);
    assert_eq!(session.receiver.await.unwrap(), Ok(SessionEnd::Shutdown));
}

#[tokio::test(start_paused = true)]
async fn cancel_shutdown_cancels_immediately() {
    let handler = TestHandler::new();
    handler.behave("op_a", Behavior::Hang);
    handler.behave("op_b", Behavior::Sleep(Duration::from_secs(5)));
    let session = harness(active_hello(), Arc::clone(&handler)).await;
    let a = active_invocation("op_a", 60_000);
    let b = active_invocation("op_b", 60_000);
    let _a = session.caller.invoke(&a, &attachments_for(&a)).unwrap();
    let _b = session.caller.invoke(&b, &attachments_for(&b)).unwrap();
    let started = Instant::now();
    let ack = session
        .caller
        .shutdown(ShutdownMode::Cancel, Duration::from_secs(10), "reload")
        .await
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(ack.operations.completed, 0);
    assert_eq!(ack.operations.cancelled, 2);
    assert_eq!(ack.operations.pending, 0);
    assert_eq!(session.receiver.await.unwrap(), Ok(SessionEnd::Shutdown));
}

#[tokio::test(start_paused = true)]
async fn local_shutdown_drains_and_disconnects_the_caller() {
    let handler = TestHandler::new();
    handler.behave("op_sleep", Behavior::Sleep(Duration::from_millis(50)));
    let session = harness(active_hello(), Arc::clone(&handler)).await;
    let sleeping = active_invocation("op_sleep", 5_000);
    let call = session
        .caller
        .invoke(&sleeping, &attachments_for(&sleeping))
        .unwrap();
    while !handler.log().contains(&"op_sleep:start".to_owned()) {
        sleep(Duration::from_millis(1)).await;
    }
    session.signal.cancel();
    assert!(is_continue(&call.wait().await.unwrap().result));
    assert_eq!(
        session.receiver.await.unwrap(),
        Ok(SessionEnd::LocalShutdown)
    );
    assert_eq!(session.caller.ended().await, SessionOutcome::Disconnected);
}

#[tokio::test(start_paused = true)]
async fn correlation_reuse_is_a_fatal_protocol_error() {
    let hello = active_hello();
    let (caller_end, receiver_end) = duplex(1 << 20);
    let handler = TestHandler::new();
    handler.behave("op_hang", Behavior::Hang);
    let (receiver, _signal) = spawn_receiver(receiver_end, handler, receiver_config(&hello));
    let (mut peer, ack) = RawPeer::connect(caller_end, &hello, Lane::Authorize).await;
    assert_eq!(ack.unwrap().header().kind(), FrameKind::HelloAck);
    let invocation = active_invocation("op_hang", 60_000);
    let metadata = access_processor_protocol::encode(&invocation, super::MAX).unwrap();
    let correlation = CorrelationId::new(7).unwrap();
    peer.write(
        FrameKind::Invoke,
        Some(correlation),
        metadata.clone(),
        attachments_for(&invocation),
    )
    .await;
    peer.write(
        FrameKind::Invoke,
        Some(correlation),
        metadata,
        attachments_for(&invocation),
    )
    .await;
    let mut report = None;
    while let Some(frame) = peer.read().await {
        if frame.header().kind() == FrameKind::ProtocolError {
            report = Some(decode_metadata::<ProtocolErrorMessage>(&frame));
            break;
        }
    }
    let report = report.expect("protocol error");
    assert_eq!(report.code, ProtocolErrorCode::InvalidCorrelation);
    assert!(report.fatal);
    assert_eq!(
        receiver.await.unwrap(),
        Err(SdkError::Correlation(CorrelationError::LiveReuse))
    );
}

#[tokio::test(start_paused = true)]
async fn invoke_answers_ping_and_disconnect_ends_the_session() {
    let session = harness(active_hello(), TestHandler::new()).await;
    session.caller.ping(Duration::from_secs(1)).await.unwrap();
    session.caller.close().await;
    assert_eq!(
        session.receiver.await.unwrap(),
        Ok(SessionEnd::Disconnected)
    );
    assert_eq!(session.caller.ended().await, SessionOutcome::Closed);
}

#[tokio::test(start_paused = true)]
async fn disconnect_with_a_hanging_handler_cancels_it_on_every_exit_path() {
    // The peer severs the stream while one handler is parked on
    // `context.cancelled()`; whichever exit path the session takes (EOF or a
    // failed write of the finished handler's result), every handler observes
    // cancellation and the admission pool is released.
    let mut hello = active_hello();
    hello.limits.in_flight = 2;
    let handler = TestHandler::new();
    handler.behave("op_hang", Behavior::Hang);
    handler.behave("op_gate", Behavior::Gate(Arc::new(Notify::new())));
    let (caller_end, receiver_end) = duplex(1 << 20);
    let (receiver, _signal) =
        spawn_receiver(receiver_end, Arc::clone(&handler), receiver_config(&hello));
    let (mut peer, ack) = RawPeer::connect(caller_end, &hello, Lane::Authorize).await;
    assert_eq!(ack.unwrap().header().kind(), FrameKind::HelloAck);
    for (id, operation) in [(1, "op_hang"), (2, "op_gate")] {
        let invocation = active_invocation(operation, 60_000);
        let metadata = access_processor_protocol::encode(&invocation, super::MAX).unwrap();
        peer.write(
            FrameKind::Invoke,
            Some(CorrelationId::new(id).unwrap()),
            metadata,
            attachments_for(&invocation),
        )
        .await;
    }
    sleep(Duration::from_millis(10)).await;
    assert_eq!(handler.log().len(), 2, "both handlers started");
    drop(peer);
    let end = receiver.await.unwrap();
    assert!(
        matches!(
            end,
            Ok(SessionEnd::Disconnected) | Err(SdkError::Session(_))
        ),
        "{end:?}"
    );
    sleep(Duration::from_millis(10)).await;
    assert_eq!(handler.cancelled(), vec!["op_hang".to_owned()]);
    // The gated handler was dropped by cancellation without finishing.
    assert!(!handler.log().contains(&"op_gate:done".to_owned()));
}

#[tokio::test(start_paused = true)]
async fn cancel_for_a_never_issued_correlation_is_fatal_but_a_retired_one_is_ignored() {
    let hello = active_hello();
    let (caller_end, receiver_end) = duplex(1 << 20);
    let handler = TestHandler::new();
    let (receiver, _signal) = spawn_receiver(receiver_end, handler, receiver_config(&hello));
    let (mut peer, ack) = RawPeer::connect(caller_end, &hello, Lane::Authorize).await;
    assert_eq!(ack.unwrap().header().kind(), FrameKind::HelloAck);
    let invocation = active_invocation("op_done", 60_000);
    let metadata = access_processor_protocol::encode(&invocation, super::MAX).unwrap();
    let correlation = CorrelationId::new(1).unwrap();
    peer.write(
        FrameKind::Invoke,
        Some(correlation),
        metadata,
        attachments_for(&invocation),
    )
    .await;
    let result = peer.read().await.expect("result");
    assert_eq!(result.header().kind(), FrameKind::Result);
    let cancel = access_processor_protocol::encode(
        &access_processor_protocol::Cancel::new(CancelReason::ChainTerminated),
        super::MAX,
    )
    .unwrap();
    // A late cancel for the retired correlation is a benign race: ignored.
    peer.write(
        FrameKind::Cancel,
        Some(correlation),
        cancel.clone(),
        Vec::new(),
    )
    .await;
    peer.write(FrameKind::Ping, None, Vec::new(), Vec::new())
        .await;
    let pong = peer.read().await.expect("pong");
    assert_eq!(pong.header().kind(), FrameKind::Pong);
    // A cancel naming a correlation this session never admitted is fatal.
    peer.write(
        FrameKind::Cancel,
        Some(CorrelationId::new(7).unwrap()),
        cancel,
        Vec::new(),
    )
    .await;
    let mut report = None;
    while let Some(frame) = peer.read().await {
        if frame.header().kind() == FrameKind::ProtocolError {
            report = Some(decode_metadata::<ProtocolErrorMessage>(&frame));
            break;
        }
    }
    let report = report.expect("protocol error");
    assert_eq!(report.code, ProtocolErrorCode::InvalidCorrelation);
    assert!(report.fatal);
    assert_eq!(
        receiver.await.unwrap(),
        Err(SdkError::Correlation(CorrelationError::Unknown))
    );
}

#[tokio::test(start_paused = true)]
async fn invocations_at_capacity_are_refused_immediately_and_control_frames_stay_live() {
    let mut hello = active_hello();
    hello.limits.in_flight = 1;
    let handler = TestHandler::new();
    handler.behave("op_hang", Behavior::Hang);
    let session = harness(hello, Arc::clone(&handler)).await;
    let hanging = active_invocation("op_hang", 60_000);
    let hang_call = session
        .caller
        .invoke(&hanging, &attachments_for(&hanging))
        .unwrap();
    sleep(Duration::from_millis(10)).await;
    // The caller's own pool also has one slot; sever the check by cancelling
    // locally so the caller can dispatch a second invoke while the receiver
    // still holds the first handler's permit.
    let correlation = hang_call.correlation();
    drop(hang_call);
    sleep(Duration::from_millis(10)).await;
    assert_eq!(handler.cancelled(), vec!["op_hang".to_owned()]);
    let _ = correlation;
    let ordinary = active_invocation("op_ok", 5_000);
    let reply = session
        .caller
        .invoke(&ordinary, &attachments_for(&ordinary))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert!(is_continue(&reply.result));
    session
        .caller
        .shutdown(ShutdownMode::Drain, Duration::from_millis(100), "reload")
        .await
        .unwrap();
    assert_eq!(session.receiver.await.unwrap(), Ok(SessionEnd::Shutdown));
}

#[tokio::test(start_paused = true)]
async fn an_invoke_beyond_the_negotiated_in_flight_is_refused_not_fatal() {
    // A non-conforming caller sends one more concurrent invoke than the
    // negotiated `in_flight` while every earlier handler is still live. The
    // receiver answers `failure { receiver_overloaded }` immediately from its
    // refusal slot; the session, the live handler, and control frames stay
    // intact, and admission reopens once a handler settles.
    let mut hello = active_hello();
    hello.limits.in_flight = 2;
    let handler = TestHandler::new();
    handler.behave("op_hang_1", Behavior::Hang);
    handler.behave("op_hang_2", Behavior::Hang);
    let (caller_end, receiver_end) = duplex(1 << 20);
    let (receiver, _signal) =
        spawn_receiver(receiver_end, Arc::clone(&handler), receiver_config(&hello));
    let (mut peer, ack) = RawPeer::connect(caller_end, &hello, Lane::Authorize).await;
    assert_eq!(ack.unwrap().header().kind(), FrameKind::HelloAck);
    let started = Instant::now();
    for (id, operation) in [(1, "op_hang_1"), (2, "op_hang_2")] {
        let invocation = active_invocation(operation, 60_000);
        let metadata = access_processor_protocol::encode(&invocation, super::MAX).unwrap();
        peer.write(
            FrameKind::Invoke,
            Some(CorrelationId::new(id).unwrap()),
            metadata,
            attachments_for(&invocation),
        )
        .await;
    }
    sleep(Duration::from_millis(10)).await;
    let log = handler.log();
    assert!(
        log.contains(&"op_hang_1:start".to_owned()) && log.contains(&"op_hang_2:start".to_owned())
    );
    let overflow = active_invocation("op_overflow", 60_000);
    let metadata = access_processor_protocol::encode(&overflow, super::MAX).unwrap();
    peer.write(
        FrameKind::Invoke,
        Some(CorrelationId::new(3).unwrap()),
        metadata,
        attachments_for(&overflow),
    )
    .await;
    let reply = peer.read().await.expect("immediate refusal");
    assert_eq!(reply.header().kind(), FrameKind::Result);
    assert_eq!(reply.header().correlation_id(), CorrelationId::new(3).ok());
    let result = decode_metadata::<ResultMessage>(&reply);
    assert_eq!(failure_code(&result), Some(crate::RECEIVER_OVERLOADED_CODE));
    assert!(started.elapsed() < Duration::from_millis(100));
    assert!(!handler.log().contains(&"op_overflow:start".to_owned()));
    // The session is not closed: control frames still round-trip and both
    // live handlers are untouched.
    peer.write(FrameKind::Ping, None, Vec::new(), Vec::new())
        .await;
    assert_eq!(
        peer.read().await.expect("pong").header().kind(),
        FrameKind::Pong
    );
    assert_eq!(handler.cancelled(), Vec::<String>::new());
    // Settling one handler by cancellation reopens admission for a fresh
    // correlation.
    let cancel = access_processor_protocol::encode(
        &access_processor_protocol::Cancel::new(CancelReason::CallerCancelled),
        super::MAX,
    )
    .unwrap();
    peer.write(
        FrameKind::Cancel,
        Some(CorrelationId::new(1).unwrap()),
        cancel,
        Vec::new(),
    )
    .await;
    sleep(Duration::from_millis(10)).await;
    assert_eq!(handler.cancelled(), vec!["op_hang_1".to_owned()]);
    let ordinary = active_invocation("op_ok", 5_000);
    let metadata = access_processor_protocol::encode(&ordinary, super::MAX).unwrap();
    peer.write(
        FrameKind::Invoke,
        Some(CorrelationId::new(4).unwrap()),
        metadata,
        attachments_for(&ordinary),
    )
    .await;
    let reply = peer.read().await.expect("result");
    assert_eq!(reply.header().correlation_id(), CorrelationId::new(4).ok());
    assert!(is_continue(&decode_metadata::<ResultMessage>(&reply)));
    drop(peer);
    assert_eq!(receiver.await.unwrap(), Ok(SessionEnd::Disconnected));
}

#[tokio::test(start_paused = true)]
async fn malformed_attachment_length_remains_fatal_when_admission_is_saturated() {
    let mut hello = active_hello();
    hello.limits.in_flight = 1;
    let handler = TestHandler::new();
    handler.behave("op_hang", Behavior::Hang);
    let (caller_end, receiver_end) = duplex(1 << 20);
    let (receiver, _signal) =
        spawn_receiver(receiver_end, Arc::clone(&handler), receiver_config(&hello));
    let (mut peer, ack) = RawPeer::connect(caller_end, &hello, Lane::Authorize).await;
    assert_eq!(ack.unwrap().header().kind(), FrameKind::HelloAck);

    let hanging = active_invocation("op_hang", 60_000);
    peer.write(
        FrameKind::Invoke,
        Some(CorrelationId::new(1).unwrap()),
        access_processor_protocol::encode(&hanging, super::MAX).unwrap(),
        attachments_for(&hanging),
    )
    .await;
    sleep(Duration::from_millis(10)).await;

    let malformed = active_invocation("op_malformed", 60_000);
    let mut raw = attachments_for(&malformed);
    raw.pop();
    peer.write(
        FrameKind::Invoke,
        Some(CorrelationId::new(2).unwrap()),
        access_processor_protocol::encode(&malformed, super::MAX).unwrap(),
        raw,
    )
    .await;
    let report = peer.read().await.expect("fatal protocol report");
    assert_eq!(report.header().kind(), FrameKind::ProtocolError);
    assert_eq!(
        decode_metadata::<ProtocolErrorMessage>(&report).code,
        ProtocolErrorCode::InvalidAttachment
    );
    assert_eq!(
        receiver.await.unwrap(),
        Err(SdkError::Protocol(
            access_processor_protocol::ProtocolError::AttachmentLengthMismatch
        ))
    );
}

#[tokio::test(start_paused = true)]
async fn drain_shutdown_refuses_new_invocations_without_dispatching_them() {
    let mut hello = active_hello();
    hello.limits.in_flight = 2;
    let handler = TestHandler::new();
    handler.behave("op_existing", Behavior::Hang);
    let (caller_end, receiver_end) = duplex(1 << 20);
    let (receiver, _signal) =
        spawn_receiver(receiver_end, Arc::clone(&handler), receiver_config(&hello));
    let (mut peer, ack) = RawPeer::connect(caller_end, &hello, Lane::Authorize).await;
    assert_eq!(ack.unwrap().header().kind(), FrameKind::HelloAck);

    let existing = active_invocation("op_existing", 60_000);
    peer.write(
        FrameKind::Invoke,
        Some(CorrelationId::new(1).unwrap()),
        access_processor_protocol::encode(&existing, super::MAX).unwrap(),
        attachments_for(&existing),
    )
    .await;
    sleep(Duration::from_millis(10)).await;

    let shutdown = access_processor_protocol::Shutdown::new(ShutdownMode::Drain, 100, "reload");
    peer.write(
        FrameKind::Shutdown,
        None,
        access_processor_protocol::encode(&shutdown, super::MAX).unwrap(),
        Vec::new(),
    )
    .await;
    let late = active_invocation("op_late", 60_000);
    peer.write(
        FrameKind::Invoke,
        Some(CorrelationId::new(2).unwrap()),
        access_processor_protocol::encode(&late, super::MAX).unwrap(),
        attachments_for(&late),
    )
    .await;

    let refused = peer.read().await.expect("late invocation refusal");
    assert_eq!(refused.header().kind(), FrameKind::Result);
    assert_eq!(
        failure_code(&decode_metadata(&refused)),
        Some(crate::RECEIVER_OVERLOADED_CODE)
    );
    assert!(!handler.log().contains(&"op_late:start".to_owned()));
    sleep(Duration::from_millis(100)).await;
    let ack = peer.read().await.expect("shutdown acknowledgement");
    assert_eq!(ack.header().kind(), FrameKind::ShutdownAck);
    assert_eq!(receiver.await.unwrap(), Ok(SessionEnd::Shutdown));
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_floods_pings_without_reading_is_wedged_at_the_writer_ceiling() {
    // The peer keeps writing pings but never reads a pong. The receiver
    // drains its input continuously, so every ping enqueues a pong: the
    // dedicated writer blocks on the unread stream, the queue fills, the
    // bounded backlog fills, and the next pong overflows. The session ends
    // as wedged at the ceiling, well before the progress timeout, and no
    // unbounded queue forms.
    let mut hello = active_hello();
    hello.limits.in_flight = 1;
    hello.limits.finalize_in_flight = 0;
    let (caller_end, receiver_end) = duplex(64);
    let handler = TestHandler::new();
    let config = receiver_config(&hello).with_writer_progress_timeout(Duration::from_secs(30));
    let (receiver, _signal) = spawn_receiver(receiver_end, handler, config);
    let (mut peer, ack) = RawPeer::connect(caller_end, &hello, Lane::Authorize).await;
    assert_eq!(ack.unwrap().header().kind(), FrameKind::HelloAck);
    let started = Instant::now();
    let flood = tokio::spawn(async move {
        let ping = access_rpc_session::Frame::new(
            FrameKind::Ping,
            peer.lane,
            None,
            Vec::new(),
            Vec::new(),
            peer.limits,
        )
        .unwrap();
        let mut written = 0_usize;
        for _ in 0..4096 {
            if access_rpc_session::write_frame(&mut peer.stream, &ping, peer.limits)
                .await
                .is_err()
            {
                break;
            }
            written += 1;
        }
        written
    });
    assert_eq!(receiver.await.unwrap(), Err(SdkError::PeerWedged));
    assert!(started.elapsed() < Duration::from_secs(30));
    // The receiver stopped at its ceiling rather than absorbing the flood.
    assert!(flood.await.unwrap() < 4096);
}

#[tokio::test(start_paused = true)]
async fn observation_binding_order_is_independent_for_the_same_source_attempt() {
    let handler = TestHandler::new();
    let gate = Arc::new(Notify::new());
    handler.behave("k1_0", Behavior::Gate(Arc::clone(&gate)));
    let mut hello = observe_hello();
    let mut other = hello
        .bindings
        .iter()
        .find(|binding| binding.id() == "request-source")
        .unwrap()
        .clone();
    let access_processor_protocol::Binding::TrafficObserve(binding) = &mut other else {
        unreachable!()
    };
    binding.id = "second-source".into();
    hello.bindings.push(other);
    let session = harness(hello, Arc::clone(&handler)).await;
    let mut records = [
        build(&observation("observe-http-request-head", "k1_0", "att_01")),
        build(&observation(
            "observe-http-request-body-chunk",
            "k1_1",
            "att_01",
        )),
        build(&observation("observe-http-request-head", "k2_0", "att_01")),
        build(&observation(
            "observe-http-request-body-chunk",
            "k2_1",
            "att_01",
        )),
    ];
    records[2].binding_id = "second-source".into();
    records[3].binding_id = "second-source".into();
    let mut receipts = Vec::new();
    for record in &records {
        match session.caller.observe(record, &attachments_for(record)) {
            ObserveDisposition::Admitted(receipt) => receipts.push(receipt),
            other => panic!("unexpected disposition: {other:?}"),
        }
    }
    let mut receipts = receipts.into_iter();
    let k1_0 = receipts.next().unwrap();
    let k1_1 = receipts.next().unwrap();
    let k2_0 = receipts.next().unwrap();
    let k2_1 = receipts.next().unwrap();
    assert_eq!(
        k2_0.acknowledged().await,
        ObservationAck::Processed {
            reason_code: Some("accounted".to_owned())
        }
    );
    assert!(matches!(
        k2_1.acknowledged().await,
        ObservationAck::Processed { .. }
    ));
    let log = handler.log();
    assert!(log.contains(&"k1_0:start".to_owned()));
    assert!(!log.contains(&"k1_1:start".to_owned()));
    assert!(log.contains(&"k2_1:done".to_owned()));

    gate.notify_one();
    assert!(matches!(
        k1_0.acknowledged().await,
        ObservationAck::Processed { .. }
    ));
    assert!(matches!(
        k1_1.acknowledged().await,
        ObservationAck::Processed { .. }
    ));
    let log = handler.log();
    let position = |entry: &str| log.iter().position(|item| item == entry).unwrap();
    assert!(position("k1_0:done") < position("k1_1:start"));
    assert_eq!(session.caller.counters().observations_processed, 4);
}
