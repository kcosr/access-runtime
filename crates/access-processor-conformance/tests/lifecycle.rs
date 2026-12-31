//! Exerciser lifecycle and resource checks for cancel/result races, late
//! replies, reconnects, finalization, observation ordering and gaps, shutdown
//! and permit accounting.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use access_processor_conformance::{
    Action, Admission, Content, EffectOptions, FinalizeMode, FinalizePlan, Matcher, Rule, Scenario,
};
use access_processor_protocol::{
    AbortReason, CancelReason, CoverageStatus, Finalize, FinalizeState, Hello, Invocation,
    ProtocolError, ProtocolErrorCode, SessionLimits, ShutdownMode,
};
#[cfg(unix)]
use access_processor_protocol::{Direction, ObservationIntegrity, SequenceKey};
use access_processor_sdk::{CallerSession, FinalizeError, InvokeError, SdkError, SessionOutcome};
#[cfg(unix)]
use access_processor_sdk::{ObservationAck, ObserveDisposition};
use access_rpc_session::AdmissionDenied;
use serde_json::Value;
use tokio::task::JoinSet;
use tokio::time::Instant;

#[cfg(unix)]
use common::observe_hello_json;
use common::{
    Binding, Exerciser, active_hello_json, base_scenario, expect_value, filler_for, fresh_hello,
    reconnect_hello, unique, vector, within,
};

const HTTP: &str = "active-http-request-unit";
const HTTP_FINAL: &str = "active-http-request-unit-finalization";
const TEN: Duration = Duration::from_secs(10);

fn prefix_rule(prefix: &str, action: Action) -> Rule {
    Rule {
        matcher: Matcher {
            operation_id_prefix: Some(prefix.to_owned()),
            ..Matcher::default()
        },
        action,
    }
}

fn continue_options(
    delay_ms: u64,
    durable_ms: Option<u64>,
    prepared: Option<bool>,
) -> EffectOptions {
    EffectOptions {
        delay_ms,
        durable_ms,
        prepared,
        coverage: Some(CoverageStatus::Complete),
        reason_code: None,
    }
}

fn invocation_value(base: &str, prefix: &str, budget_ms: u64) -> Value {
    let mut value = vector("invoke", base)["metadata"].clone();
    value["operation_id"] = Value::from(format!("{prefix}_{}", unique("op")));
    value["event_id"] = Value::from(unique("ev"));
    value["remaining_budget_ms"] = Value::from(budget_ms);
    value
}

fn invocation(base: &str, prefix: &str, budget_ms: u64) -> Invocation {
    expect_value(&invocation_value(base, prefix, budget_ms))
}

fn byte_saturating_invocation(prefix: &str) -> Invocation {
    let mut value = invocation_value(HTTP, prefix, 60_000);
    let limits = common::corpus_limits();
    value["attachments"][0]["length"] =
        Value::from(limits.attachment_bytes_each / 2 + limits.metadata_bytes);
    expect_value(&value)
}

fn lifecycle_scenario() -> Scenario {
    let mut scenario = base_scenario();
    scenario.rules = vec![
        prefix_rule("cont", Action::Continue(continue_options(0, None, None))),
        prefix_rule("slow", Action::Continue(continue_options(50, None, None))),
        prefix_rule("never", Action::NeverRespond),
        prefix_rule("late", Action::LateResult { hold_ms: 300 }),
        prefix_rule("overload", Action::Overload),
        prefix_rule("disc", Action::Disconnect),
        prefix_rule(
            "durable",
            Action::Continue(continue_options(0, Some(400), Some(true))),
        ),
        prefix_rule(
            "preptrue",
            Action::Continue(continue_options(0, None, Some(true))),
        ),
        prefix_rule(
            "prepfalse",
            Action::Continue(continue_options(0, None, Some(false))),
        ),
        prefix_rule(
            "load",
            Action::Continue(continue_options(5, None, Some(true))),
        ),
        prefix_rule(
            "obsslow",
            Action::Processed {
                reason_code: None,
                delay_ms: 1_000,
            },
        ),
    ];
    scenario.finalize = FinalizePlan {
        mode: FinalizeMode::Strict,
        delay_ms: 0,
        expiry_ms: Some(200),
        overrides: Vec::new(),
    };
    scenario
}

async fn active_session(exerciser: &mut Exerciser, hello: Value) -> CallerSession {
    let hello: Hello = expect_value(&hello);
    exerciser
        .connect(hello, |config| {
            config
                .with_deadline_headroom(Duration::from_secs(2))
                .with_writer_progress_timeout(TEN)
        })
        .await
        .expect("active session")
}

async fn invoke_ok(
    session: &CallerSession,
    invocation: &Invocation,
) -> access_processor_protocol::ResultMessage {
    within(
        session
            .invoke(invocation, &filler_for(invocation))
            .expect("invoke admitted")
            .wait(),
    )
    .await
    .expect("result")
    .result
}

fn is_continue(result: &access_processor_protocol::ResultMessage) -> bool {
    matches!(
        result,
        access_processor_protocol::ResultMessage::Effects {
            flow: access_processor_protocol::Flow::Continue,
            ..
        }
    )
}

fn failure_code(result: &access_processor_protocol::ResultMessage) -> Option<String> {
    match result {
        access_processor_protocol::ResultMessage::Failure { error, .. } => Some(error.code.clone()),
        _ => None,
    }
}

// ---- cancel/result races and late results

#[tokio::test]
async fn cancel_result_race_ignores_and_counts_the_late_result() {
    for binding in Binding::ALL {
        let mut exerciser = Exerciser::start(binding, lifecycle_scenario()).await;
        let session = active_session(&mut exerciser, fresh_hello(active_hello_json())).await;
        // The result is already on its way (held on the wire) when the
        // caller cancels: the correlation is tombstoned and the late result
        // is ignored and counted rather than treated as a violation.
        let late = invocation(HTTP, "late", 60_000);
        let call = session
            .invoke(&late, &filler_for(&late))
            .expect("invoke admitted");
        tokio::time::sleep(Duration::from_millis(25)).await;
        within(session.cancel(call.correlation(), CancelReason::ChainTerminated)).await;
        assert_eq!(
            within(call.wait()).await.err(),
            Some(InvokeError::Cancelled)
        );
        within(session.ping(TEN)).await.expect("ping after cancel");
        // The independently delayed result no longer blocks the Pong. Allow
        // its timer to fire, then drive one more unrelated control exchange
        // before reading the late-result counter.
        tokio::time::sleep(Duration::from_millis(400)).await;
        within(session.ping(TEN))
            .await
            .expect("ping after held result matures");
        let counters = session.counters();
        assert_eq!(counters.cancels_sent, 1, "{binding:?}");
        assert_eq!(counters.late_results, 1, "{binding:?}");
        assert!(session.outcome().is_none(), "{binding:?}: session survives");
        // The session keeps working afterwards.
        let ordinary = invocation(HTTP, "cont", 5_000);
        assert!(is_continue(&invoke_ok(&session, &ordinary).await));
        // A never-answered call cancelled by the caller does not restart or
        // tear down anything either.
        let never = invocation(HTTP, "never", 60_000);
        let call = session
            .invoke(&never, &filler_for(&never))
            .expect("invoke admitted");
        within(session.cancel(call.correlation(), CancelReason::CallerCancelled)).await;
        assert_eq!(
            within(call.wait()).await.err(),
            Some(InvokeError::Cancelled)
        );
        let ack =
            within(session.shutdown(ShutdownMode::Drain, Duration::from_millis(500), "reload"))
                .await
                .expect("shutdown");
        assert_eq!(
            ack.operations.completed, 2,
            "{binding:?}: late result and ordinary"
        );
        assert_eq!(
            ack.operations.cancelled, 1,
            "{binding:?}: the never-answered call"
        );
        assert_eq!(ack.operations.pending, 0, "{binding:?}");
        exerciser.stop().await;
    }
}

// ---- reconnect

#[tokio::test]
async fn reconnect_reproduces_the_contract_and_refuses_a_narrowed_one() {
    for binding in Binding::ALL {
        let mut exerciser = Exerciser::start(binding, lifecycle_scenario()).await;
        let hello = fresh_hello(active_hello_json());
        let first = active_session(&mut exerciser, hello.clone()).await;
        let activated = first.contract().clone();

        if binding != Binding::Stdio {
            // A duplicate live class in the family is rejected while the
            // first session is live.
            let duplicate: Hello = expect_value(&reconnect_hello(hello.clone()));
            assert_eq!(
                exerciser.connect(duplicate, |config| config).await.err(),
                Some(SdkError::PeerProtocolError(
                    ProtocolErrorCode::InvalidHandshake
                )),
                "{binding:?}: duplicate live class"
            );
        }
        // Disconnect abruptly, then reconnect with a new physical id.
        let disc = invocation(HTTP, "disc", 5_000);
        let error = within(session_invoke(&first, &disc).wait()).await.err();
        assert_eq!(
            error,
            Some(InvokeError::Closed(SessionOutcome::Disconnected)),
            "{binding:?}: disconnect"
        );
        exerciser.expect_current_stdio_failure();
        let second: Hello = expect_value(&reconnect_hello(hello.clone()));
        let second = exerciser
            .connect_retry(second, |config| config.with_activated(activated.clone()))
            .await
            .expect("reconnect reproduces the contract");
        assert_eq!(second.contract().limits, activated.limits);
        assert_eq!(second.contract().bindings, activated.bindings);
        assert_ne!(
            second.contract().session.physical_id,
            activated.session.physical_id
        );
        assert!(is_continue(
            &invoke_ok(&second, &invocation(HTTP, "cont", 5_000)).await
        ));
        within(second.close()).await;
        within(second.ended()).await;

        // A narrowed contract (one binding fewer) does not reproduce the
        // activated contract: the receiver refuses it where it owns the
        // family, and the caller refuses it where the child is fresh.
        let mut narrowed = reconnect_hello(hello.clone());
        let bindings = narrowed["bindings"].as_array_mut().unwrap();
        bindings.pop();
        let bindings: Vec<access_processor_protocol::Binding> =
            serde_json::from_value(narrowed["bindings"].clone()).unwrap();
        let features = access_processor_protocol::derive_required_features(
            access_processor_protocol::SessionClass::Active,
            &bindings,
        );
        narrowed["required_features"] = serde_json::to_value(features).unwrap();
        let narrowed: Hello = expect_value(&narrowed);
        let refused = exerciser
            .connect_retry(narrowed, |config| config.with_activated(activated.clone()))
            .await
            .err();
        let expected = if binding == Binding::Stdio {
            SdkError::Protocol(ProtocolError::ContractMismatch)
        } else {
            SdkError::PeerProtocolError(ProtocolErrorCode::InvalidHandshake)
        };
        assert_eq!(refused, Some(expected), "{binding:?}: narrowed reconnect");
        exerciser.stop().await;
    }
}

fn session_invoke(
    session: &CallerSession,
    invocation: &Invocation,
) -> access_processor_sdk::PendingCall {
    session
        .invoke(invocation, &filler_for(invocation))
        .unwrap_or_else(|error| panic!("invoke {} admitted: {error:?}", invocation.operation_id))
}

#[cfg(unix)]
#[tokio::test]
async fn uds_pairs_active_and_observe_sessions_in_one_family() {
    let mut exerciser = Exerciser::start(Binding::Uds, lifecycle_scenario()).await;
    let active = fresh_hello(active_hello_json());
    let family = active["session"]["family_id"].clone();
    let mut observe = fresh_hello(observe_hello_json());
    observe["session"]["family_id"] = family;
    observe["caller"] = active["caller"].clone();
    let active_session = active_session(&mut exerciser, active).await;
    let observe_session = exerciser
        .connect(expect_value(&observe), |config| config)
        .await
        .expect("observe session in the same family");
    assert!(is_continue(
        &invoke_ok(&active_session, &invocation(HTTP, "cont", 5_000)).await
    ));
    let record: Invocation =
        expect_value(&vector("invoke", "observe-http-request-head")["metadata"]);
    let ObserveDisposition::Admitted(receipt) = observe_session.observe(&record, &[]) else {
        panic!("observation admitted");
    };
    assert!(matches!(
        within(receipt.acknowledged()).await,
        ObservationAck::Processed { .. }
    ));
    // A different caller identity may not join the family.
    let mut stranger = fresh_hello(observe_hello_json());
    stranger["session"]["family_id"] = observe["session"]["family_id"].clone();
    stranger["caller"] = observe["caller"].clone();
    stranger["caller"]["instance_id"] = Value::from("proxy-z");
    assert_eq!(
        exerciser
            .connect(expect_value(&stranger), |config| config)
            .await
            .err(),
        Some(SdkError::PeerProtocolError(ProtocolErrorCode::Other)),
        "pairing rejects a different caller identity"
    );
    within(active_session.close()).await;
    within(observe_session.close()).await;
    exerciser.stop().await;
}

// ---- shutdown

#[tokio::test]
async fn shutdown_ack_counts_are_identical_across_bindings() {
    let mut drains = BTreeMap::new();
    let mut cancels = BTreeMap::new();
    for binding in Binding::ALL {
        let mut exerciser = Exerciser::start(binding, lifecycle_scenario()).await;
        let session = active_session(&mut exerciser, fresh_hello(active_hello_json())).await;
        let slow = invocation(HTTP, "slow", 60_000);
        let never = invocation(HTTP, "never", 60_000);
        let slow_call = session_invoke(&session, &slow);
        let never_call = session_invoke(&session, &never);
        let ack = within(session.shutdown(ShutdownMode::Drain, Duration::from_secs(1), "reload"))
            .await
            .expect("drain ack");
        assert!(is_continue(
            &within(slow_call.wait()).await.expect("drained").result
        ));
        assert_eq!(
            within(never_call.wait()).await.err(),
            Some(InvokeError::Closed(SessionOutcome::Shutdown))
        );
        drains.insert(
            binding,
            format!("{:?} {:?}", ack.operations, ack.finalizations),
        );

        let session = active_session(&mut exerciser, fresh_hello(active_hello_json())).await;
        let a = invocation(HTTP, "never", 60_000);
        let b = invocation(HTTP, "never", 60_000);
        let _a = session_invoke(&session, &a);
        let _b = session_invoke(&session, &b);
        let started = Instant::now();
        let ack = within(session.shutdown(ShutdownMode::Cancel, TEN, "reload"))
            .await
            .expect("cancel ack");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{binding:?}: cancel is prompt"
        );
        cancels.insert(
            binding,
            format!("{:?} {:?}", ack.operations, ack.finalizations),
        );
        exerciser.stop().await;
    }
    let drain = &drains[&Binding::Embedded];
    assert!(
        drain.contains("completed: 1, cancelled: 1, pending: 0"),
        "{drain}"
    );
    let cancel = &cancels[&Binding::Embedded];
    assert!(
        cancel.contains("completed: 0, cancelled: 2, pending: 0"),
        "{cancel}"
    );
    for binding in Binding::ALL {
        assert_eq!(&drains[&binding], drain, "{binding:?}: drain counts");
        assert_eq!(&cancels[&binding], cancel, "{binding:?}: cancel counts");
    }
}

// ---- overload

/// Limits under which exactly one sample unit fits the byte budget.
fn byte_ceiling_limits(sample: &Invocation) -> SessionLimits {
    let mut limits = common::corpus_limits();
    let _ = sample;
    // Cover every binding's maximum legal result (one full replacement plus
    // the credential output) while ensuring two maximum-size request units
    // cannot occupy the aggregate byte pool together.
    limits.attachment_bytes_total = limits.attachment_bytes_each + 4_096;
    limits.in_flight_bytes = limits.metadata_bytes + limits.attachment_bytes_total;
    limits
}

fn count_ceiling_limits() -> SessionLimits {
    let mut limits = common::corpus_limits();
    limits.in_flight = 2;
    limits
}

async fn start_with_limits(binding: Binding, limits: SessionLimits) -> (Exerciser, CallerSession) {
    let mut scenario = lifecycle_scenario();
    scenario.admission = Admission {
        reject: false,
        accept: None,
        limits: Some(limits),
    };
    let mut exerciser = Exerciser::start(binding, scenario).await;
    let session = active_session(&mut exerciser, fresh_hello(active_hello_json())).await;
    assert_eq!(
        session.contract().limits,
        limits,
        "{binding:?}: reduced limits"
    );
    (exerciser, session)
}

#[tokio::test]
async fn overload_is_refused_at_the_in_flight_and_byte_ceilings() {
    for binding in Binding::ALL {
        // Count ceiling: a third concurrent invocation is refused locally
        // and admission recovers once the first two settle.
        let (exerciser, session) = start_with_limits(binding, count_ceiling_limits()).await;
        let first = invocation(HTTP, "never", 60_000);
        let second = invocation(HTTP, "never", 60_000);
        let third = invocation(HTTP, "never", 60_000);
        let first_call = session_invoke(&session, &first);
        let second_call = session_invoke(&session, &second);
        assert_eq!(
            session.invoke(&third, &filler_for(&third)).err(),
            Some(InvokeError::AtCapacity(AdmissionDenied::CountExhausted)),
            "{binding:?}: count ceiling"
        );
        for call in [first_call, second_call] {
            within(session.cancel(call.correlation(), CancelReason::ChainTerminated)).await;
            assert_eq!(
                within(call.wait()).await.err(),
                Some(InvokeError::Cancelled)
            );
        }
        let third_call = session_invoke(&session, &third);
        within(session.cancel(third_call.correlation(), CancelReason::ChainTerminated)).await;
        assert_eq!(
            within(third_call.wait()).await.err(),
            Some(InvokeError::Cancelled)
        );
        // Receiver-declared overload is an ordinary retryable failure.
        let overloaded = invocation(HTTP, "overload", 5_000);
        let result = invoke_ok(&session, &overloaded).await;
        assert_eq!(
            failure_code(&result).as_deref(),
            Some("receiver_overloaded")
        );
        within(session.close()).await;
        exerciser.stop().await;

        // Byte ceiling: one unit fits, a second concurrent unit does not,
        // and the budget is restored when the first settles.
        let sample = byte_saturating_invocation("never");
        let (exerciser, session) = start_with_limits(binding, byte_ceiling_limits(&sample)).await;
        let held = session_invoke(&session, &sample);
        let blocked = byte_saturating_invocation("never");
        assert_eq!(
            session.invoke(&blocked, &filler_for(&blocked)).err(),
            Some(InvokeError::AtCapacity(AdmissionDenied::BytesExhausted)),
            "{binding:?}: byte ceiling"
        );
        within(session.cancel(held.correlation(), CancelReason::ChainTerminated)).await;
        assert_eq!(
            within(held.wait()).await.err(),
            Some(InvokeError::Cancelled)
        );
        let recovered = invocation(HTTP, "never", 60_000);
        let admitted = session_invoke(&session, &recovered);
        within(session.cancel(admitted.correlation(), CancelReason::ChainTerminated)).await;
        assert_eq!(
            within(admitted.wait()).await.err(),
            Some(InvokeError::Cancelled)
        );
        within(session.close()).await;
        exerciser.stop().await;
    }
}

// ---- finalization

#[tokio::test]
async fn finalization_states_are_idempotent_and_conflicts_are_reported() {
    for binding in Binding::ALL {
        let mut exerciser = Exerciser::start(binding, lifecycle_scenario()).await;
        let session = active_session(&mut exerciser, fresh_hello(active_hello_json())).await;
        let commit = |operation: &str| {
            Finalize::commit(
                operation,
                "unit_01",
                2,
                "8cadf3662fd44afaa5c8d8402b73e167",
                access_processor_protocol::ForwardingOutcome::PublicationStarted,
            )
        };
        let finalize = |message: Finalize| {
            let session = session.clone();
            async move { within(session.finalize(&message, TEN)).await }
        };

        let prepared = invocation(HTTP_FINAL, "preptrue", 5_000);
        assert!(is_continue(&invoke_ok(&session, &prepared).await));
        let op = prepared.operation_id.clone();
        assert_eq!(finalize(commit(&op)).await, Ok(FinalizeState::Committed));
        assert_eq!(
            finalize(commit(&op)).await,
            Ok(FinalizeState::AlreadyCommitted)
        );
        assert_eq!(
            finalize(Finalize::abort(&op, AbortReason::Cancelled)).await,
            Ok(FinalizeState::Conflict)
        );

        let aborted = invocation(HTTP_FINAL, "preptrue", 5_000);
        assert!(is_continue(&invoke_ok(&session, &aborted).await));
        let op = aborted.operation_id.clone();
        assert_eq!(
            finalize(Finalize::abort(&op, AbortReason::NoResult)).await,
            Ok(FinalizeState::Aborted)
        );
        assert_eq!(
            finalize(Finalize::abort(&op, AbortReason::NoResult)).await,
            Ok(FinalizeState::AlreadyAborted)
        );
        assert_eq!(finalize(commit(&op)).await, Ok(FinalizeState::Conflict));

        let not_prepared = invocation(HTTP_FINAL, "prepfalse", 5_000);
        assert!(is_continue(&invoke_ok(&session, &not_prepared).await));
        assert_eq!(
            finalize(commit(&not_prepared.operation_id)).await,
            Ok(FinalizeState::NotPrepared)
        );
        assert_eq!(
            finalize(commit(&unique("op_unknown"))).await,
            Ok(FinalizeState::UnknownOperation)
        );

        let expiring = invocation(HTTP_FINAL, "preptrue", 5_000);
        assert!(is_continue(&invoke_ok(&session, &expiring).await));
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(
            finalize(commit(&expiring.operation_id)).await,
            Ok(FinalizeState::Expired),
            "{binding:?}: receiver-owned expiry"
        );

        let counters = session.counters();
        assert_eq!(counters.finalize_state(FinalizeState::Committed), 1);
        assert_eq!(counters.finalize_state(FinalizeState::AlreadyCommitted), 1);
        assert_eq!(counters.finalize_state(FinalizeState::Aborted), 1);
        assert_eq!(counters.finalize_state(FinalizeState::AlreadyAborted), 1);
        assert_eq!(counters.finalize_state(FinalizeState::Conflict), 2);
        assert_eq!(counters.finalize_state(FinalizeState::NotPrepared), 1);
        assert_eq!(counters.finalize_state(FinalizeState::UnknownOperation), 1);
        assert_eq!(counters.finalize_state(FinalizeState::Expired), 1);
        let ack = within(session.shutdown(ShutdownMode::Drain, TEN, "reload"))
            .await
            .expect("shutdown");
        assert_eq!(ack.finalizations.completed, 9, "{binding:?}");
        assert_eq!(ack.finalizations.pending, 0);
        exerciser.stop().await;
    }
}

#[tokio::test]
async fn finalization_state_is_scoped_to_the_session_family() {
    let mut exerciser = Exerciser::start(Binding::Embedded, lifecycle_scenario()).await;
    let first = active_session(&mut exerciser, fresh_hello(active_hello_json())).await;
    let second = active_session(&mut exerciser, fresh_hello(active_hello_json())).await;
    let operation = invocation(HTTP_FINAL, "preptrue", 5_000);

    assert!(is_continue(&invoke_ok(&first, &operation).await));
    assert!(is_continue(&invoke_ok(&second, &operation).await));

    let commit = Finalize::commit(
        operation.operation_id.as_str(),
        "unit_01",
        2,
        "8cadf3662fd44afaa5c8d8402b73e167",
        access_processor_protocol::ForwardingOutcome::PublicationStarted,
    );
    let abort = Finalize::abort(&operation.operation_id, AbortReason::Cancelled);
    assert_eq!(
        within(first.finalize(&commit, TEN)).await,
        Ok(FinalizeState::Committed)
    );
    assert_eq!(
        within(second.finalize(&abort, TEN)).await,
        Ok(FinalizeState::Aborted)
    );
    assert_eq!(
        within(first.finalize(&commit, TEN)).await,
        Ok(FinalizeState::AlreadyCommitted)
    );
    assert_eq!(
        within(second.finalize(&abort, TEN)).await,
        Ok(FinalizeState::AlreadyAborted)
    );

    within(first.close()).await;
    within(second.close()).await;
    exerciser.stop().await;
}

#[tokio::test]
async fn processor_matches_complete_content_and_revision() {
    let mut scenario = base_scenario();
    scenario.rules = vec![
        Rule {
            matcher: Matcher {
                revision_number: Some(2),
                content: Some(Content::Fill {
                    byte: b'a',
                    len: 1_842,
                }),
                ..Matcher::default()
            },
            action: Action::Deny(EffectOptions::default()),
        },
        Rule {
            matcher: Matcher::default(),
            action: Action::Continue(EffectOptions::default()),
        },
    ];
    let mut exerciser = Exerciser::start(Binding::Embedded, scenario).await;
    let session = active_session(&mut exerciser, fresh_hello(active_hello_json())).await;

    let matching = invocation(HTTP, "content_match", 5_000);
    assert!(matches!(
        invoke_ok(&session, &matching).await,
        access_processor_protocol::ResultMessage::Effects {
            flow: access_processor_protocol::Flow::Deny,
            ..
        }
    ));

    let mut wrong_revision = invocation(HTTP, "content_miss", 5_000);
    wrong_revision
        .current_revision
        .as_mut()
        .expect("content revision")
        .number = 3;
    assert!(is_continue(&invoke_ok(&session, &wrong_revision).await));

    within(session.close()).await;
    exerciser.stop().await;
}

#[tokio::test]
async fn prepared_state_expires_without_finalize_traffic() {
    // A prepared operation that never receives a finalize is released by the
    // receiver's own expiry sweep while the session is otherwise idle: the
    // provisional record becomes an explicit expiry tombstone (counted and
    // reported) and a late finalize learns `expired` (32 criterion 5).
    let mut exerciser = Exerciser::start(Binding::Embedded, lifecycle_scenario()).await;
    let processor = Arc::clone(exerciser.processor().expect("embedded processor"));
    let session = active_session(&mut exerciser, fresh_hello(active_hello_json())).await;
    let prepared = invocation(HTTP_FINAL, "preptrue", 5_000);
    assert!(is_continue(&invoke_ok(&session, &prepared).await));
    assert_eq!(processor.provisional_records(), 1);
    assert_eq!(processor.counters().provisional_expired, 0);
    // No finalize, no further invocations: only the proactive sweep runs.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(processor.provisional_records(), 0);
    assert_eq!(processor.counters().provisional_expired, 1);
    let late = Finalize::commit(
        prepared.operation_id.as_str(),
        "unit_01",
        2,
        "8cadf3662fd44afaa5c8d8402b73e167",
        access_processor_protocol::ForwardingOutcome::PublicationStarted,
    );
    assert_eq!(
        within(session.finalize(&late, TEN)).await,
        Ok(FinalizeState::Expired)
    );
    assert_eq!(processor.counters().provisional_expired, 1);
    // Past the tombstone retention window the entry itself is gone.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        within(session.finalize(&late, TEN)).await,
        Ok(FinalizeState::UnknownOperation)
    );
    let ack = within(session.shutdown(ShutdownMode::Drain, TEN, "reload"))
        .await
        .expect("shutdown");
    assert_eq!(ack.finalizations.pending, 0);
    exerciser.stop().await;
}

// ---- durable sections

#[tokio::test]
async fn durable_timeout_detaches_and_the_receiver_retains_its_permit() {
    for binding in Binding::ALL {
        let mut scenario = lifecycle_scenario();
        let mut limits = common::corpus_limits();
        limits.in_flight = 1;
        scenario.admission.limits = Some(limits);
        let mut exerciser = Exerciser::start(binding, scenario).await;
        let session = active_session(&mut exerciser, fresh_hello(active_hello_json())).await;

        // The durable section (400 ms) exceeds the granted ceiling (100 ms):
        // the receiver answers durable_timeout and keeps the handler and its
        // permit until it finishes. Meanwhile admission is immediate: the
        // next unit is refused with receiver_overloaded instead of waiting,
        // a liveness ping is answered promptly, and the retained permit
        // reopens admission once the detached work completes.
        let mut value = invocation_value(HTTP_FINAL, "durable", 5_000);
        value["allowed"]["finalization"]["required"]["max_durable_section_ms"] =
            Value::from(100_u64);
        let durable: Invocation = expect_value(&value);
        let started = Instant::now();
        let result = invoke_ok(&session, &durable).await;
        assert_eq!(
            failure_code(&result).as_deref(),
            Some("durable_timeout"),
            "{binding:?}"
        );
        assert!(started.elapsed() >= Duration::from_millis(100));
        let refused = invocation(HTTP, "cont", 5_000);
        let result = invoke_ok(&session, &refused).await;
        assert_eq!(
            failure_code(&result).as_deref(),
            Some("receiver_overloaded"),
            "{binding:?}: the retained permit refuses the next unit immediately"
        );
        within(session.ping(TEN))
            .await
            .expect("ping during the detached window");
        let next = invocation(HTTP, "cont", 5_000);
        let result = retry_until_continue(&session, &next).await;
        assert!(is_continue(&result), "{binding:?}");
        assert!(
            started.elapsed() >= Duration::from_millis(400),
            "{binding:?}: admission reopens only after the detached work"
        );

        // The invocation deadline (150 ms) inside a durable section answers
        // failure { deadline } while the handler keeps running.
        let deadline = invocation(HTTP_FINAL, "durable", 150);
        let started = Instant::now();
        let result = invoke_ok(&session, &deadline).await;
        assert_eq!(
            failure_code(&result).as_deref(),
            Some("deadline"),
            "{binding:?}"
        );
        let after = invocation(HTTP, "cont", 5_000);
        assert!(is_continue(&retry_until_continue(&session, &after).await));
        assert!(
            started.elapsed() >= Duration::from_millis(400),
            "{binding:?}"
        );
        let ack = within(session.shutdown(ShutdownMode::Drain, TEN, "reload"))
            .await
            .expect("shutdown");
        assert_eq!(
            ack.operations.pending, 0,
            "{binding:?}: detached handlers finished"
        );
        exerciser.stop().await;
    }
}

/// Re-sends `invocation` while the receiver refuses it at capacity, until
/// it continues; bounded by the step budget.
async fn retry_until_continue(
    session: &CallerSession,
    invocation: &Invocation,
) -> access_processor_protocol::ResultMessage {
    let started = Instant::now();
    loop {
        let result = invoke_ok(session, invocation).await;
        if failure_code(&result).as_deref() != Some("receiver_overloaded") {
            return result;
        }
        assert!(
            started.elapsed() < common::STEP,
            "receiver stayed at capacity for the whole step budget"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn abort_racing_a_durable_prepare_leaves_a_tombstone_that_subsumes_it() {
    for binding in Binding::ALL {
        let mut exerciser = Exerciser::start(binding, lifecycle_scenario()).await;
        let session = active_session(&mut exerciser, fresh_hello(active_hello_json())).await;
        let finalize = |message: Finalize| {
            let session = session.clone();
            async move { within(session.finalize(&message, TEN)).await }
        };
        // The handler is inside its 400 ms durable section (ceiling 5 s)
        // when the abort arrives: the exerciser records a durable abort
        // tombstone and acknowledges `aborted`; the prepare that follows is
        // subsumed, so a later commit conflicts and a repeated abort is
        // `already_aborted`.
        let durable = invocation(HTTP_FINAL, "durable", 5_000);
        let op = durable.operation_id.clone();
        let call = session_invoke(&session, &durable);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            finalize(Finalize::abort(&op, AbortReason::Cancelled)).await,
            Ok(FinalizeState::Aborted),
            "{binding:?}: abort before prepare"
        );
        let result = within(call.wait()).await.expect("result").result;
        assert!(is_continue(&result), "{binding:?}");
        assert_eq!(
            finalize(Finalize::commit(
                &op,
                "unit_01",
                2,
                "8cadf3662fd44afaa5c8d8402b73e167",
                access_processor_protocol::ForwardingOutcome::PublicationStarted,
            ))
            .await,
            Ok(FinalizeState::Conflict),
            "{binding:?}: the tombstone subsumes the later prepare"
        );
        assert_eq!(
            finalize(Finalize::abort(&op, AbortReason::Cancelled)).await,
            Ok(FinalizeState::AlreadyAborted),
            "{binding:?}"
        );

        // Commit before prepare is unreachable for a conforming caller; the
        // exerciser withholds the acknowledgement until the handler resolves
        // and then answers from the record.
        let durable = invocation(HTTP_FINAL, "durable", 5_000);
        let op = durable.operation_id.clone();
        let call = session_invoke(&session, &durable);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = Instant::now();
        assert_eq!(
            finalize(Finalize::commit(
                &op,
                "unit_01",
                2,
                "8cadf3662fd44afaa5c8d8402b73e167",
                access_processor_protocol::ForwardingOutcome::PublicationStarted,
            ))
            .await,
            Ok(FinalizeState::Committed),
            "{binding:?}: commit withheld until prepare"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(200),
            "{binding:?}: the commit waited for the durable section"
        );
        assert!(is_continue(
            &within(call.wait()).await.expect("result").result
        ));
        let counters = session.counters();
        assert_eq!(counters.finalize_state(FinalizeState::Aborted), 1);
        assert_eq!(counters.finalize_state(FinalizeState::Conflict), 1);
        assert_eq!(counters.finalize_state(FinalizeState::AlreadyAborted), 1);
        assert_eq!(counters.finalize_state(FinalizeState::Committed), 1);
        within(session.close()).await;
        exerciser.stop().await;
    }
}

// ---- observation ordering and gaps

#[cfg(unix)]
fn source_record(base: &str, prefix: &str, attempt: &str, sequence: u64) -> Invocation {
    let mut value = vector("invoke", base)["metadata"].clone();
    value["operation_id"] = Value::from(format!("{prefix}_{}", unique("op")));
    value["event_id"] = Value::from(unique("ev"));
    value["source_attempt_id"] = Value::from(attempt);
    value["sequence"] = Value::from(sequence);
    expect_value(&value)
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn observation_keys_stay_ordered_while_other_keys_proceed_and_gaps_taint() {
    for binding in [Binding::Embedded, Binding::Uds] {
        let mut exerciser = Exerciser::start(binding, lifecycle_scenario()).await;
        let session = exerciser
            .connect(expect_value(&fresh_hello(observe_hello_json())), |config| {
                config
            })
            .await
            .expect("observe session");
        let head = "observe-http-request-head";
        let chunk = "observe-http-request-body-chunk";
        let k1 = unique("att");
        let k2 = unique("att");
        let records = [
            source_record(head, "obsslow", &k1, 0),
            source_record(chunk, "obs", &k1, 1),
            source_record(head, "obs", &k2, 0),
            source_record(chunk, "obs", &k2, 1),
        ];
        let started = Instant::now();
        let mut tasks = JoinSet::new();
        for (index, record) in records.iter().enumerate() {
            let ObserveDisposition::Admitted(receipt) =
                session.observe(record, &filler_for(record))
            else {
                panic!("observation admitted");
            };
            tasks.spawn(async move {
                let ack = receipt.acknowledged().await;
                (index, ack, Instant::now())
            });
        }
        let mut acknowledged = BTreeMap::new();
        while let Some(joined) = tasks.join_next().await {
            let (index, ack, at) = joined.expect("task");
            assert!(
                matches!(ack, ObservationAck::Processed { .. }),
                "{binding:?}: {index}"
            );
            acknowledged.insert(index, at.duration_since(started));
        }
        assert!(
            acknowledged[&0] >= Duration::from_secs(1),
            "{binding:?}: slow head"
        );
        assert!(
            acknowledged[&1] >= acknowledged[&0],
            "{binding:?}: key one stays ordered"
        );
        assert!(
            acknowledged[&2] < acknowledged[&0],
            "{binding:?}: key two proceeds"
        );
        assert!(
            acknowledged[&3] < acknowledged[&0],
            "{binding:?}: key two proceeds"
        );

        // Saturating the binding's event budget drops a record, taints the
        // stream, and the terminal marker still gets its reserved attempt.
        within(session.close()).await;
        let mut hello = fresh_hello(observe_hello_json());
        for entry in hello["bindings"].as_array_mut().unwrap() {
            if entry["id"] == "request-source" {
                entry["limits"]["events"] = Value::from(2_u64);
            }
        }
        let session = exerciser
            .connect(expect_value(&hello), |config| config)
            .await
            .expect("observe session with a small event budget");
        let k3 = unique("att");
        let key = SequenceKey::Source {
            binding_id: "request-source".into(),
            exchange_id: "ex_01".to_owned(),
            source_attempt_id: k3.clone(),
            direction: Direction::Request,
        };
        let trailers_record = source_record("observe-http-request-trailers", "obs", &k3, 2);
        let mut complete =
            vector("invoke", "observe-http-request-source-complete")["metadata"].clone();
        complete["operation_id"] = Value::from(unique("obs"));
        complete["event_id"] = Value::from(unique("ev"));
        complete["source_attempt_id"] = Value::from(k3.clone());
        complete["sequence"] = Value::from(3_u64);
        complete["payload"]["observation_integrity"] = Value::from("gap");
        complete["payload"]["dropped_count"] = Value::from(1_u64);
        complete["payload"]["last_sequence"] = Value::from(1_u64);
        let complete: Invocation = expect_value(&complete);
        // Two slow records saturate the request-source budget of two.
        let slow_head = source_record(head, "obsslow", &k3, 0);
        let slow_chunk = source_record(chunk, "obsslow", &k3, 1);
        let ObserveDisposition::Admitted(first) = session.observe(&slow_head, &[]) else {
            panic!("admitted");
        };
        let ObserveDisposition::Admitted(second) =
            session.observe(&slow_chunk, &filler_for(&slow_chunk))
        else {
            panic!("admitted");
        };
        assert!(matches!(
            session.observe(&trailers_record, &[]),
            ObserveDisposition::Dropped(AdmissionDenied::CountExhausted)
        ));
        assert_eq!(session.stream_integrity(&key), ObservationIntegrity::Gap);
        let ObserveDisposition::Admitted(terminal) = session.observe(&complete, &[]) else {
            panic!("terminal marker uses the reserve");
        };
        let counters = session.counters();
        assert_eq!(counters.observation_gaps, 1, "{binding:?}");
        assert_eq!(counters.terminal_marker_drops, 0, "{binding:?}");
        for receipt in [first, second, terminal] {
            assert!(matches!(
                within(receipt.acknowledged()).await,
                ObservationAck::Processed { .. }
            ));
        }
        assert_eq!(
            session.stream_integrity(&key),
            ObservationIntegrity::Complete
        );
        within(session.close()).await;
        exerciser.stop().await;
    }
}

// ---- bounded load

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn bounded_load_leaks_no_correlation_byte_or_finalization_permits() {
    for binding in Binding::ALL {
        let mut scenario = lifecycle_scenario();
        let mut limits = common::corpus_limits();
        limits.in_flight = 16;
        limits.finalize_in_flight = 4;
        scenario.admission.limits = Some(limits);
        scenario.finalize.expiry_ms = None;
        let mut exerciser = Exerciser::start(binding, scenario).await;
        let session = active_session(&mut exerciser, fresh_hello(active_hello_json())).await;
        let waves: u64 = 12;
        let per_wave: u64 = 16;
        let per_wave_len = usize::try_from(per_wave).unwrap();
        let mut operations = Vec::new();
        for _ in 0..waves {
            let mut tasks = JoinSet::new();
            for _ in 0..per_wave {
                let load = invocation(HTTP_FINAL, "load", 5_000);
                operations.push(load.operation_id.clone());
                let session = session.clone();
                tasks.spawn(async move {
                    let call = session
                        .invoke(&load, &filler_for(&load))
                        .expect("wave admitted");
                    let reply = call.wait().await.expect("wave result");
                    assert!(is_continue(&reply.result));
                });
            }
            while let Some(joined) = tasks.join_next().await {
                joined.expect("wave task");
            }
        }
        let counters = session.counters();
        assert_eq!(counters.results_accepted, waves * per_wave, "{binding:?}");
        assert_eq!(counters.late_results, 0, "{binding:?}");
        assert_eq!(counters.cancels_sent, 0, "{binding:?}");

        // Count and correlation permits: the full in-flight budget is
        // available again, and one more is refused.
        let never: Vec<Invocation> = (0..=per_wave)
            .map(|_| invocation(HTTP, "never", 60_000))
            .collect();
        let mut held = Vec::new();
        for (index, invocation) in never.iter().enumerate() {
            match session.invoke(invocation, &filler_for(invocation)) {
                Ok(call) => held.push(call),
                Err(error) => {
                    assert_eq!(
                        index, per_wave_len,
                        "{binding:?}: exactly in_flight admitted"
                    );
                    assert_eq!(
                        error,
                        InvokeError::AtCapacity(AdmissionDenied::CountExhausted)
                    );
                }
            }
        }
        assert_eq!(held.len(), per_wave_len);
        for call in held.drain(..) {
            within(session.cancel(call.correlation(), CancelReason::ChainTerminated)).await;
            assert_eq!(
                within(call.wait()).await.err(),
                Some(InvokeError::Cancelled)
            );
        }
        // Byte permits: a unit close to the whole byte budget is admitted.
        let mut big = invocation_value(HTTP, "cont", 5_000);
        big["attachments"][0]["length"] = Value::from(200_000_u64);
        let big: Invocation = expect_value(&big);
        assert!(
            is_continue(&invoke_ok(&session, &big).await),
            "{binding:?}: byte budget restored"
        );
        // Finalization permits: every operation finalizes through the
        // dedicated budget, then a full burst is admitted again.
        let mut tasks = JoinSet::new();
        for operation in operations {
            let session = session.clone();
            tasks.spawn(async move {
                let commit = Finalize::commit(
                    operation,
                    "unit_01",
                    2,
                    "8cadf3662fd44afaa5c8d8402b73e167",
                    access_processor_protocol::ForwardingOutcome::PublicationStarted,
                );
                session.finalize(&commit, TEN).await
            });
        }
        let mut committed = 0;
        while let Some(joined) = tasks.join_next().await {
            assert_eq!(joined.expect("task"), Ok(FinalizeState::Committed));
            committed += 1;
        }
        assert_eq!(committed, waves * per_wave, "{binding:?}");
        let mut burst = JoinSet::new();
        for _ in 0..4 {
            let session = session.clone();
            burst.spawn(async move {
                let abort = Finalize::abort(unique("op_burst"), AbortReason::NoResult);
                session.finalize(&abort, TEN).await
            });
        }
        while let Some(joined) = burst.join_next().await {
            assert_eq!(joined.expect("task"), Ok(FinalizeState::UnknownOperation));
        }
        assert!(
            !matches!(
                within(session.finalize(
                    &Finalize::abort(unique("op_tail"), AbortReason::NoResult),
                    TEN
                ))
                .await,
                Err(FinalizeError::AtCapacity)
            ),
            "{binding:?}: finalize budget restored"
        );
        let ack = within(session.shutdown(ShutdownMode::Drain, TEN, "reload"))
            .await
            .expect("shutdown");
        assert_eq!(
            ack.operations.completed,
            waves * per_wave + 1,
            "{binding:?}"
        );
        assert_eq!(ack.operations.cancelled, per_wave, "{binding:?}");
        assert_eq!(
            ack.operations.pending, 0,
            "{binding:?}: no leaked operations"
        );
        assert_eq!(
            ack.finalizations.completed,
            waves * per_wave + 5,
            "{binding:?}"
        );
        assert_eq!(
            ack.finalizations.pending, 0,
            "{binding:?}: no leaked finalizations"
        );
        exerciser.stop().await;
    }
}

// ---- UDS listener guards

#[cfg(unix)]
#[tokio::test]
async fn uds_listener_guards_its_private_directory_and_peer_uid() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    use access_processor_conformance::uds::{SOCKET_NAME, UdsEndpoint};
    use access_processor_conformance::{
        ClassPolicy, Diagnostics, ScriptedProcessor, ShutdownSignal,
    };

    let dir = common::TempDir::new();
    // A world-readable directory is refused.
    let open = dir.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        UdsEndpoint::bind(&open, None).is_err(),
        "group/other access refused"
    );
    // A symlink in place of the directory is refused.
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&open, &link).unwrap();
    assert!(
        UdsEndpoint::bind(&link, None).is_err(),
        "symlinked directory refused"
    );
    // A stale non-socket file at the socket path is refused.
    let stale = dir.path().join("stale");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&stale)
        .unwrap();
    std::fs::write(stale.join(SOCKET_NAME), b"x").unwrap();
    assert!(
        UdsEndpoint::bind(&stale, None).is_err(),
        "regular file at socket path refused"
    );
    // A fresh private directory is created with mode 0700 and the socket
    // with 0600. A second bind never unlinks the live endpoint.
    let fresh = dir.path().join("fresh");
    let endpoint = UdsEndpoint::bind(&fresh, None).unwrap();
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&fresh), 0o700);
    assert_eq!(mode(endpoint.path()), 0o600);
    assert!(
        UdsEndpoint::bind(&fresh, None).is_err(),
        "live endpoint is never replaced"
    );

    // Drop removes only the exact socket inode this endpoint created. If a
    // same-UID process replaces the pathname, the stale owner leaves it alone.
    let socket_path = endpoint.path().to_path_buf();
    std::fs::remove_file(&socket_path).unwrap();
    let replacement = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
    drop(endpoint);
    assert!(
        socket_path.exists(),
        "replacement socket survives stale drop"
    );
    drop(replacement);
    std::fs::remove_file(&socket_path).unwrap();
    let endpoint = UdsEndpoint::bind(&fresh, Some(u32::MAX)).unwrap();

    // A peer with the wrong UID is dropped before any handshake.
    let processor = ScriptedProcessor::new(
        base_scenario(),
        ClassPolicy::Any,
        Arc::new(Diagnostics::disabled()),
    )
    .unwrap();
    let signal = ShutdownSignal::new();
    let path = endpoint.path().to_path_buf();
    let serving = {
        let signal = signal.clone();
        let processor = Arc::clone(&processor);
        tokio::spawn(async move { endpoint.serve_all(processor, signal).await })
    };
    let stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    let hello: Hello = expect_value(&fresh_hello(active_hello_json()));
    let config = access_processor_sdk::CallerConfig::new(hello).unwrap();
    assert!(
        matches!(
            within(access_processor_sdk::connect(stream, config)).await,
            Err(SdkError::HandshakeIo | SdkError::Session(_))
        ),
        "wrong peer uid is dropped before any handshake"
    );
    assert_eq!(processor.counters().sessions_admitted, 0);
    signal.cancel();
    within(serving).await.unwrap().unwrap();
    assert!(!path.exists(), "socket removed after serving");
}
