use std::sync::Arc;
use std::time::Duration;

use access_processor_protocol::{
    AttachmentDescriptor, AttachmentKind, Binding, Cancel, CancelReason, Coverage, CoverageStatus,
    Direction, Flow, ObservationIntegrity, ProtocolError, ProtocolErrorCode, ProtocolErrorMessage,
    Replacement, ReplacementTarget, Representation, ResultMessage, SequenceKey, ShutdownMode,
    derive_required_features, encode,
};
use access_rpc_session::{AdmissionDenied, FrameKind};
use serde_json::Value;
use tokio::io::duplex;
use tokio::sync::Notify;
use tokio::time::sleep;

use super::{
    Behavior, RawPeer, TestHandler, accept_all, active_hello, active_invocation, attachments_for,
    build, decode_metadata, fixture, harness, harness_with, invocation_json, observe_hello,
    receiver_config, screen_invocation,
};
use crate::{
    CallerConfig, FinalizeError, InvokeError, ObservationAck, ObserveDisposition, SessionOutcome,
    ShutdownError, connect,
};

fn effects_for(invocation: &access_processor_protocol::Invocation) -> ResultMessage {
    let mut result = crate::effects(invocation, Flow::Continue);
    if let ResultMessage::Effects { prepared, .. } = &mut result {
        *prepared = Some(false);
    }
    result
}

#[tokio::test(start_paused = true)]
async fn late_results_are_ignored_and_counted() {
    let hello = active_hello();
    let (caller_end, peer_end) = duplex(1 << 20);
    let invocation = active_invocation("op_late", 50);
    let expected = invocation.clone();
    let peer = tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, accept_all).await;
        let invoke = peer.read().await.expect("invoke");
        assert_eq!(invoke.header().kind(), FrameKind::Invoke);
        let correlation = invoke.header().correlation_id().unwrap();
        let cancel = peer.read().await.expect("cancel");
        assert_eq!(cancel.header().kind(), FrameKind::Cancel);
        assert_eq!(cancel.header().correlation_id(), Some(correlation));
        let cancel: Cancel = decode_metadata(&cancel);
        assert_eq!(cancel.reason_code, CancelReason::Deadline);
        let metadata = encode(&effects_for(&expected), super::MAX).unwrap();
        peer.write(FrameKind::Result, Some(correlation), metadata, Vec::new())
            .await;
        let ping = peer.read().await.expect("ping");
        assert_eq!(ping.header().kind(), FrameKind::Ping);
        peer.write(FrameKind::Pong, None, Vec::new(), Vec::new())
            .await;
        peer
    });
    let caller = connect(caller_end, CallerConfig::new(hello).unwrap())
        .await
        .unwrap();
    let error = caller
        .invoke(&invocation, &attachments_for(&invocation))
        .unwrap()
        .wait()
        .await
        .err();
    assert_eq!(error, Some(InvokeError::Deadline));
    assert_eq!(caller.counters().deadlines, 1);
    // The pong orders after the cancel command and the late result.
    caller.ping(Duration::from_secs(1)).await.unwrap();
    let counters = caller.counters();
    assert_eq!(counters.cancels_sent, 1);
    assert_eq!(counters.late_results, 1);
    assert!(caller.outcome().is_none());
    drop(peer.await.unwrap());
    assert_eq!(caller.ended().await, SessionOutcome::Disconnected);
}

#[tokio::test(start_paused = true)]
async fn retained_reply_does_not_consume_a_pending_invocation_slot() {
    let mut hello = active_hello();
    hello.limits.in_flight = 1;
    let (caller_end, peer_end) = duplex(1 << 20);
    let first = active_invocation("op_first", 5_000);
    let second = active_invocation("op_second", 5_000);
    let expected_first = first.clone();
    let expected_second = second.clone();
    let peer = tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, accept_all).await;
        for expected in [&expected_first, &expected_second] {
            let invoke = peer.read().await.expect("invoke");
            let correlation = invoke.header().correlation_id().unwrap();
            peer.write(
                FrameKind::Result,
                Some(correlation),
                encode(&effects_for(expected), super::MAX).unwrap(),
                Vec::new(),
            )
            .await;
        }
        let ping = peer.read().await.expect("ping");
        assert_eq!(ping.header().kind(), FrameKind::Ping);
        peer.write(FrameKind::Pong, None, Vec::new(), Vec::new())
            .await;
    });
    let caller = connect(caller_end, CallerConfig::new(hello).unwrap())
        .await
        .unwrap();
    let retained = caller
        .invoke(&first, &attachments_for(&first))
        .unwrap()
        .wait()
        .await
        .unwrap();
    let second_reply = caller
        .invoke(&second, &attachments_for(&second))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert!(matches!(retained.result, ResultMessage::Effects { .. }));
    assert!(matches!(second_reply.result, ResultMessage::Effects { .. }));
    assert!(caller.outcome().is_none());
    caller.ping(Duration::from_secs(1)).await.unwrap();
    peer.await.unwrap();
}

fn large_replacement_result(invocation: &access_processor_protocol::Invocation) -> ResultMessage {
    let mut result = crate::effects(invocation, Flow::Continue);
    let ResultMessage::Effects {
        replacement,
        coverage,
        attachments,
        ..
    } = &mut result
    else {
        unreachable!("effects constructor returns effects")
    };
    *replacement = Some(Replacement {
        target: ReplacementTarget::Content,
        attachment: "replacement".to_owned(),
        representation: Representation::CanonicalIdentity,
    });
    *coverage = Some(Coverage {
        status: CoverageStatus::Complete,
        profile: None,
    });
    attachments.push(AttachmentDescriptor {
        id: "replacement".to_owned(),
        kind: AttachmentKind::Content,
        length: 8_192,
    });
    result
}

#[tokio::test(start_paused = true)]
async fn retained_result_byte_pressure_is_per_invocation_and_session_survives() {
    let mut hello = active_hello();
    hello
        .bindings
        .retain(|binding| binding.id() == "http-screen");
    hello.required_features = derive_required_features(hello.session.class, &hello.bindings);
    let Binding::ContentProcess(binding) = &mut hello.bindings[0] else {
        panic!("http-screen is active")
    };
    binding.allowed.replacement.as_mut().unwrap().max_bytes = 8_192;
    hello.limits.metadata_bytes = 8_192;
    hello.limits.attachment_count = 4;
    hello.limits.attachment_bytes_each = 8_192;
    hello.limits.attachment_bytes_total = 8_192;
    hello.limits.in_flight = 2;
    hello.limits.finalize_in_flight = 0;
    hello.limits.in_flight_bytes = 16_384;

    let mut first = screen_invocation("large_first", 5_000);
    let mut second = screen_invocation("large_second", 5_000);
    let mut third = screen_invocation("large_third", 5_000);
    for invocation in [&mut first, &mut second, &mut third] {
        invocation
            .allowed
            .as_mut()
            .unwrap()
            .replacement
            .as_mut()
            .unwrap()
            .max_bytes = 8_192;
    }
    let expected = [first.clone(), second.clone(), third.clone()];
    let (caller_end, peer_end) = duplex(1 << 20);
    let peer = tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, accept_all).await;
        for invocation in expected {
            let invoke = peer.read().await.expect("invoke");
            peer.write(
                FrameKind::Result,
                invoke.header().correlation_id(),
                encode(&large_replacement_result(&invocation), super::MAX).unwrap(),
                vec![b'x'; 8_192],
            )
            .await;
        }
        let ping = peer.read().await.expect("ping");
        assert_eq!(ping.header().kind(), FrameKind::Ping);
        peer.write(FrameKind::Pong, None, Vec::new(), Vec::new())
            .await;
    });
    let caller = connect(caller_end, CallerConfig::new(hello).unwrap())
        .await
        .unwrap();
    let first_call = caller.invoke(&first, &attachments_for(&first)).unwrap();
    let second_call = caller.invoke(&second, &attachments_for(&second)).unwrap();
    let retained = first_call.wait().await.unwrap();
    assert!(matches!(
        second_call.wait().await,
        Err(InvokeError::AtCapacity(AdmissionDenied::BytesExhausted))
    ));
    assert!(caller.outcome().is_none());
    drop(retained);
    let third_reply = caller
        .invoke(&third, &attachments_for(&third))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert!(matches!(third_reply.result, ResultMessage::Effects { .. }));
    caller.ping(Duration::from_secs(1)).await.unwrap();
    peer.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn invalid_result_closes_the_session_with_a_sanitized_report() {
    let hello = active_hello();
    let (caller_end, peer_end) = duplex(1 << 20);
    let invocation = active_invocation("op_bad", 5_000);
    let mut wrong = invocation.clone();
    wrong.event_id = "ev_other".to_owned();
    let peer = tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, accept_all).await;
        let invoke = peer.read().await.expect("invoke");
        let correlation = invoke.header().correlation_id().unwrap();
        let metadata = encode(&effects_for(&wrong), super::MAX).unwrap();
        peer.write(FrameKind::Result, Some(correlation), metadata, Vec::new())
            .await;
        let report = peer.read().await.expect("protocol error");
        assert_eq!(report.header().kind(), FrameKind::ProtocolError);
        let report: ProtocolErrorMessage = decode_metadata(&report);
        assert_eq!(report.code, ProtocolErrorCode::ResultMismatch);
        assert!(report.fatal);
    });
    let caller = connect(caller_end, CallerConfig::new(hello).unwrap())
        .await
        .unwrap();
    let error = caller
        .invoke(&invocation, &attachments_for(&invocation))
        .unwrap()
        .wait()
        .await
        .err();
    assert_eq!(
        error,
        Some(InvokeError::Protocol(ProtocolError::IdentityMismatch))
    );
    assert_eq!(
        caller.ended().await,
        SessionOutcome::Protocol(ProtocolError::IdentityMismatch)
    );
    assert_eq!(caller.counters().protocol_errors_sent, 1);
    peer.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn peer_protocol_error_fails_pending_calls() {
    let hello = active_hello();
    let (caller_end, peer_end) = duplex(1 << 20);
    let invocation = active_invocation("op_pending", 5_000);
    tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, accept_all).await;
        let _invoke = peer.read().await.expect("invoke");
        let report = ProtocolErrorMessage::new(ProtocolErrorCode::CapabilityElevation, true);
        let metadata = encode(&report, super::MAX).unwrap();
        peer.write(FrameKind::ProtocolError, None, metadata, Vec::new())
            .await;
        sleep(Duration::from_secs(1)).await;
    });
    let caller = connect(caller_end, CallerConfig::new(hello).unwrap())
        .await
        .unwrap();
    let error = caller
        .invoke(&invocation, &attachments_for(&invocation))
        .unwrap()
        .wait()
        .await
        .err();
    let outcome = SessionOutcome::PeerProtocolError(ProtocolErrorCode::CapabilityElevation);
    assert_eq!(error, Some(InvokeError::Closed(outcome)));
    assert_eq!(caller.ended().await, outcome);
    assert_eq!(caller.counters().protocol_errors_received, 1);
    assert!(matches!(
        caller
            .invoke(&invocation, &attachments_for(&invocation))
            .err(),
        Some(InvokeError::Closed(_))
    ));
}

#[tokio::test(start_paused = true)]
async fn wedged_peer_is_detected_by_liveness_and_forcibly_closed() {
    let hello = active_hello();
    let (caller_end, peer_end) = duplex(1 << 20);
    tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, accept_all).await;
        let ping = peer.read().await.expect("ping");
        assert_eq!(ping.header().kind(), FrameKind::Ping);
        sleep(Duration::from_secs(10)).await;
    });
    let config = CallerConfig::new(hello)
        .unwrap()
        .with_liveness(Duration::from_millis(100), Duration::from_millis(50));
    let caller = connect(caller_end, config).await.unwrap();
    assert_eq!(caller.ended().await, SessionOutcome::PeerWedged);
    assert_eq!(caller.counters().forced_closures, 1);

    let (caller_end, peer_end) = duplex(1 << 20);
    tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, accept_all).await;
        let _ping = peer.read().await;
        sleep(Duration::from_secs(10)).await;
    });
    let caller = connect(caller_end, CallerConfig::new(active_hello()).unwrap())
        .await
        .unwrap();
    assert_eq!(
        caller.ping(Duration::from_millis(50)).await.err(),
        Some(crate::PingError::Timeout)
    );
    assert_eq!(caller.ended().await, SessionOutcome::PeerWedged);
}

#[tokio::test(start_paused = true)]
async fn manual_ping_reports_session_end_without_waiting_for_its_deadline() {
    let (caller_end, peer_end) = duplex(1 << 20);
    let peer = tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, accept_all).await;
        let ping = peer.read().await.expect("ping");
        assert_eq!(ping.header().kind(), FrameKind::Ping);
    });
    let caller = connect(caller_end, CallerConfig::new(active_hello()).unwrap())
        .await
        .unwrap();
    assert_eq!(
        caller.ping(Duration::from_secs(30)).await,
        Err(crate::PingError::Closed(SessionOutcome::Disconnected))
    );
    peer.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn shutdown_without_acknowledgement_forces_closure() {
    let hello = active_hello();
    let (caller_end, peer_end) = duplex(1 << 20);
    tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, accept_all).await;
        let shutdown = peer.read().await.expect("shutdown");
        assert_eq!(shutdown.header().kind(), FrameKind::Shutdown);
        sleep(Duration::from_secs(30)).await;
    });
    let caller = connect(caller_end, CallerConfig::new(hello).unwrap())
        .await
        .unwrap();
    let error = caller
        .shutdown(ShutdownMode::Drain, Duration::from_millis(100), "reload")
        .await
        .err();
    assert_eq!(error, Some(ShutdownError::Timeout));
    assert_eq!(caller.ended().await, SessionOutcome::PeerWedged);
}

#[tokio::test(start_paused = true)]
async fn dropping_a_pending_call_sends_a_best_effort_cancel() {
    let hello = active_hello();
    let (caller_end, peer_end) = duplex(1 << 20);
    let invocation = active_invocation("op_dropped", 5_000);
    let peer = tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, accept_all).await;
        let invoke = peer.read().await.expect("invoke");
        let cancel = peer.read().await.expect("cancel");
        assert_eq!(cancel.header().kind(), FrameKind::Cancel);
        assert_eq!(
            cancel.header().correlation_id(),
            invoke.header().correlation_id()
        );
        let cancel: Cancel = decode_metadata(&cancel);
        assert_eq!(cancel.reason_code, CancelReason::CallerCancelled);
    });
    let caller = connect(caller_end, CallerConfig::new(hello).unwrap())
        .await
        .unwrap();
    let call = caller
        .invoke(&invocation, &attachments_for(&invocation))
        .unwrap();
    drop(call);
    peer.await.unwrap();
    assert_eq!(caller.counters().cancels_sent, 1);
}

#[tokio::test(start_paused = true)]
async fn invoke_admission_is_immediate_and_charged_before_copying() {
    let mut hello = active_hello();
    hello.limits.in_flight = 1;
    let handler = TestHandler::new();
    handler.behave("op_hang", Behavior::Hang);
    let session = harness(hello, Arc::clone(&handler)).await;
    let hanging = active_invocation("op_hang", 60_000);
    let call = session
        .caller
        .invoke(&hanging, &attachments_for(&hanging))
        .unwrap();
    let blocked = active_invocation("op_blocked", 60_000);
    assert_eq!(
        session
            .caller
            .invoke(&blocked, &attachments_for(&blocked))
            .err(),
        Some(InvokeError::AtCapacity(AdmissionDenied::CountExhausted))
    );
    session
        .caller
        .cancel(call.correlation(), CancelReason::GenerationRetired)
        .await;
    assert_eq!(call.wait().await.err(), Some(InvokeError::Cancelled));
    let reply = session
        .caller
        .invoke(&blocked, &attachments_for(&blocked))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert!(matches!(reply.result, ResultMessage::Effects { .. }));

    let mismatched = active_invocation("op_short", 5_000);
    assert_eq!(
        session.caller.invoke(&mismatched, &[]).err(),
        Some(InvokeError::Invalid(
            ProtocolError::AttachmentLengthMismatch
        ))
    );
}

fn source_record(name: &str, operation: &str) -> Value {
    let mut value = invocation_json(name);
    value["operation_id"] = Value::from(operation);
    value["event_id"] = Value::from(format!("ev_{operation}"));
    value
}

fn source_key() -> SequenceKey {
    SequenceKey::Source {
        binding_id: "request-source".into(),
        exchange_id: "ex_01".to_owned(),
        source_attempt_id: "att_01".to_owned(),
        direction: Direction::Request,
    }
}

#[tokio::test(start_paused = true)]
async fn saturated_observation_admission_drops_and_marks_but_keeps_terminal_markers() {
    let mut hello = observe_hello();
    hello.limits.in_flight = 3;
    for binding in &mut hello.bindings {
        if let access_processor_protocol::Binding::TrafficObserve(observer) = binding
            && observer.id == "request-source"
        {
            observer.limits.events = 2;
        }
    }
    let handler = TestHandler::new();
    let gate = Arc::new(Notify::new());
    for operation in ["s0", "s1", "s2", "s3"] {
        handler.behave(operation, Behavior::Gate(Arc::clone(&gate)));
    }
    let config = receiver_config(&hello);
    let session = harness_with(hello, Arc::clone(&handler), config, |config| {
        config.with_terminal_reserve(1)
    })
    .await
    .map_err(|(error, _)| error)
    .unwrap();
    let head = build(&source_record("observe-http-request-head", "s0"));
    let chunk = build(&source_record("observe-http-request-body-chunk", "s1"));
    let trailers = build(&source_record("observe-http-request-trailers", "s2"));
    let complete = build(&source_record("observe-http-request-source-complete", "s3"));
    let ObserveDisposition::Admitted(first) = session.caller.observe(&head, &[]) else {
        panic!("admitted");
    };
    let ObserveDisposition::Admitted(second) =
        session.caller.observe(&chunk, &attachments_for(&chunk))
    else {
        panic!("admitted");
    };
    assert!(matches!(
        session.caller.observe(&trailers, &[]),
        ObserveDisposition::Dropped(AdmissionDenied::CountExhausted)
    ));
    assert_eq!(
        session.caller.stream_integrity(&source_key()),
        ObservationIntegrity::Gap
    );
    let ObserveDisposition::Admitted(terminal) = session.caller.observe(&complete, &[]) else {
        panic!("terminal marker uses the reserve");
    };
    let counters = session.caller.counters();
    assert_eq!(counters.observation_gaps, 1);
    assert_eq!(counters.terminal_marker_drops, 0);
    assert_eq!(counters.observations_delivered, 3);

    gate.notify_one();
    assert!(matches!(
        first.acknowledged().await,
        ObservationAck::Processed { .. }
    ));
    gate.notify_one();
    assert!(matches!(
        second.acknowledged().await,
        ObservationAck::Processed { .. }
    ));
    gate.notify_one();
    assert!(matches!(
        terminal.acknowledged().await,
        ObservationAck::Processed { .. }
    ));
    // The completed stream is released.
    assert_eq!(
        session.caller.stream_integrity(&source_key()),
        ObservationIntegrity::Complete
    );
}

#[tokio::test(start_paused = true)]
async fn terminal_markers_without_reserve_are_dropped_and_counted() {
    let mut hello = observe_hello();
    for binding in &mut hello.bindings {
        if let access_processor_protocol::Binding::TrafficObserve(observer) = binding
            && observer.id == "request-source"
        {
            observer.limits.events = 1;
        }
    }
    let handler = TestHandler::new();
    let gate = Arc::new(Notify::new());
    handler.behave("s0", Behavior::Gate(Arc::clone(&gate)));
    let config = receiver_config(&hello);
    let session = harness_with(hello, handler, config, |config| {
        config.with_terminal_reserve(0)
    })
    .await
    .map_err(|(error, _)| error)
    .unwrap();
    let head = build(&source_record("observe-http-request-head", "s0"));
    let complete = build(&source_record("observe-http-request-source-complete", "s3"));
    let ObserveDisposition::Admitted(_first) = session.caller.observe(&head, &[]) else {
        panic!("admitted");
    };
    assert!(matches!(
        session.caller.observe(&complete, &[]),
        ObserveDisposition::Dropped(_)
    ));
    let counters = session.caller.counters();
    assert_eq!(counters.observation_gaps, 1);
    assert_eq!(counters.terminal_marker_drops, 1);
}

#[tokio::test(start_paused = true)]
async fn observation_sequence_regression_and_completed_key_reuse_are_invalid() {
    let session = harness(observe_hello(), TestHandler::new()).await;
    for (name, operation) in [
        ("observe-http-request-head", "seq0"),
        ("observe-http-request-body-chunk", "seq1"),
        ("observe-http-request-trailers", "seq2"),
        ("observe-http-request-source-complete", "seq3"),
    ] {
        let invocation = build(&source_record(name, operation));
        let ObserveDisposition::Admitted(receipt) = session
            .caller
            .observe(&invocation, &attachments_for(&invocation))
        else {
            panic!("sequence record admitted");
        };
        assert!(matches!(
            receipt.acknowledged().await,
            ObservationAck::Processed { .. }
        ));
    }

    let repeated_complete = build(&source_record(
        "observe-http-request-source-complete",
        "seq3-repeated",
    ));
    assert!(matches!(
        session.caller.observe(&repeated_complete, &[]),
        ObserveDisposition::Invalid(ProtocolError::InvalidValue)
    ));

    let repeated_head = build(&source_record("observe-http-request-head", "seq0-repeated"));
    assert!(matches!(
        session.caller.observe(&repeated_head, &[]),
        ObserveDisposition::Invalid(ProtocolError::InvalidValue)
    ));
}

#[tokio::test(start_paused = true)]
async fn stream_view_completion_tracks_the_projection_not_its_source_attempt() {
    for fixture_name in [
        "invoke/observe-stream-view-complete-client-connect.json",
        "invoke/observe-stream-view-complete-server-connect.json",
    ] {
        let document = fixture(fixture_name);
        let hello = super::decode_value(&document["context"]["hello"]);
        let handler = TestHandler::new();
        let gate = Arc::new(Notify::new());
        handler.behave("op_obs_21", Behavior::Gate(Arc::clone(&gate)));
        let session = harness(hello, Arc::clone(&handler)).await;
        let first = build(&document["metadata"]);
        let mut second = first.clone();
        second.event_id = "ev_02".to_owned();
        second.operation_id = "op_obs_22".to_owned();
        second.observation_stream_id = Some("obs_04".to_owned());

        let ObserveDisposition::Admitted(first) = session.caller.observe(&first, &[]) else {
            panic!("first projection admitted");
        };
        let ObserveDisposition::Admitted(second) = session.caller.observe(&second, &[]) else {
            panic!("a second projection of the same source attempt is independently admitted");
        };
        sleep(Duration::from_millis(10)).await;
        let log = handler.log();
        assert!(log.contains(&"op_obs_21:start".to_owned()));
        assert!(
            log.contains(&"op_obs_22:start".to_owned()),
            "receiver ordering must use the projection stream, not the retained source-attempt link"
        );
        gate.notify_one();
        assert!(matches!(
            first.acknowledged().await,
            ObservationAck::Processed { .. }
        ));
        assert!(matches!(
            second.acknowledged().await,
            ObservationAck::Processed { .. }
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn observation_sequence_tracking_capacity_is_reported_before_enqueue() {
    let hello = observe_hello();
    let handler = TestHandler::new();
    let gate = Arc::new(Notify::new());
    handler.behave("first", Behavior::Gate(Arc::clone(&gate)));
    let session = harness_with(
        hello.clone(),
        Arc::clone(&handler),
        receiver_config(&hello),
        |config| config.with_max_tracked_streams(1).unwrap(),
    )
    .await
    .map_err(|(error, _)| error)
    .unwrap();
    let first = build(&source_record("observe-http-request-head", "first"));
    let ObserveDisposition::Admitted(receipt) = session.caller.observe(&first, &[]) else {
        panic!("first stream admitted");
    };
    let mut second = build(&source_record("observe-http-request-head", "second"));
    second.source_attempt_id = Some("att_02".to_owned());
    assert!(matches!(
        session.caller.observe(&second, &[]),
        ObserveDisposition::Invalid(ProtocolError::LimitExceeded)
    ));
    gate.notify_one();
    assert!(matches!(
        receipt.acknowledged().await,
        ObservationAck::Processed { .. }
    ));
    assert!(!handler.log().contains(&"second:start".to_owned()));
}

#[tokio::test(start_paused = true)]
async fn mismatched_acknowledgement_identity_closes_the_session() {
    let hello = observe_hello();
    let (caller_end, peer_end) = duplex(1 << 20);
    let head = build(&source_record("observe-http-request-head", "s0"));
    let peer = tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, accept_all).await;
        let invoke = peer.read().await.expect("invoke");
        let correlation = invoke.header().correlation_id().unwrap();
        let ack = ResultMessage::Processed {
            tag: access_processor_protocol::ResultTag::Result,
            processing_protocol_version: access_processor_protocol::PROCESSING_PROTOCOL_VERSION,
            event_id: "ev_s0".to_owned(),
            operation_id: "op_other".to_owned(),
            reason_code: access_processor_protocol::Nullable(None),
            attachments: Vec::new(),
        };
        let metadata = encode(&ack, super::MAX).unwrap();
        peer.write(FrameKind::Result, Some(correlation), metadata, Vec::new())
            .await;
        let report = peer.read().await.expect("protocol error");
        assert_eq!(report.header().kind(), FrameKind::ProtocolError);
        let report: ProtocolErrorMessage = decode_metadata(&report);
        assert_eq!(report.code, ProtocolErrorCode::ResultMismatch);
        assert!(report.fatal);
    });
    let caller = connect(caller_end, CallerConfig::new(hello).unwrap())
        .await
        .unwrap();
    let ObserveDisposition::Admitted(receipt) = caller.observe(&head, &[]) else {
        panic!("admitted");
    };
    assert_eq!(receipt.acknowledged().await, ObservationAck::Lost);
    assert_eq!(
        caller.ended().await,
        SessionOutcome::Protocol(ProtocolError::IdentityMismatch)
    );
    assert_eq!(caller.counters().observations_processed, 0);
    assert_eq!(caller.counters().protocol_errors_sent, 1);
    peer.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn acknowledgement_with_undeclared_attachment_bytes_is_fatal() {
    let hello = observe_hello();
    let (caller_end, peer_end) = duplex(1 << 20);
    let head = build(&source_record("observe-http-request-head", "s0"));
    let peer = tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, accept_all).await;
        let invoke = peer.read().await.expect("invoke");
        let ack = ResultMessage::Processed {
            tag: access_processor_protocol::ResultTag::Result,
            processing_protocol_version: access_processor_protocol::PROCESSING_PROTOCOL_VERSION,
            event_id: "ev_s0".to_owned(),
            operation_id: "s0".to_owned(),
            reason_code: access_processor_protocol::Nullable(None),
            attachments: Vec::new(),
        };
        peer.write(
            FrameKind::Result,
            invoke.header().correlation_id(),
            encode(&ack, super::MAX).unwrap(),
            vec![b'x'],
        )
        .await;
        let report = peer.read().await.expect("protocol error");
        assert_eq!(report.header().kind(), FrameKind::ProtocolError);
    });
    let caller = connect(caller_end, CallerConfig::new(hello).unwrap())
        .await
        .unwrap();
    let ObserveDisposition::Admitted(receipt) = caller.observe(&head, &[]) else {
        panic!("admitted");
    };
    assert_eq!(receipt.acknowledged().await, ObservationAck::Lost);
    assert_eq!(
        caller.ended().await,
        SessionOutcome::Protocol(ProtocolError::AttachmentLengthMismatch)
    );
    peer.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn unacknowledged_observations_release_admission_after_the_timeout() {
    let hello = observe_hello();
    let handler = TestHandler::new();
    handler.behave("s0", Behavior::Hang);
    let config = receiver_config(&hello);
    let session = harness_with(hello, Arc::clone(&handler), config, |config| {
        config.with_observation_ack_timeout(Duration::from_millis(100))
    })
    .await
    .map_err(|(error, _)| error)
    .unwrap();
    let head = build(&source_record("observe-http-request-head", "s0"));
    let ObserveDisposition::Admitted(receipt) = session.caller.observe(&head, &[]) else {
        panic!("admitted");
    };
    assert_eq!(receipt.acknowledged().await, ObservationAck::Lost);
    assert_eq!(session.caller.counters().observations_lost, 1);
    tokio::task::yield_now().await;
    assert_eq!(handler.cancelled(), vec!["s0".to_owned()]);
    let active = active_invocation("op_active", 5_000);
    assert!(matches!(
        session.caller.observe(&active, &attachments_for(&active)),
        ObserveDisposition::Invalid(_)
    ));
}

#[tokio::test(start_paused = true)]
async fn finalize_times_out_and_retries_on_a_fresh_correlation() {
    let mut hello = active_hello();
    hello.limits.finalize_in_flight = 1;
    let (caller_end, peer_end) = duplex(1 << 20);
    let peer = tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, accept_all).await;
        let first = peer.read().await.expect("finalize");
        assert_eq!(first.header().kind(), FrameKind::Finalize);
        let first_finalize: access_processor_protocol::Finalize = decode_metadata(&first);
        let second = peer.read().await.expect("retry");
        assert_eq!(second.header().kind(), FrameKind::Finalize);
        assert_ne!(
            first.header().correlation_id(),
            second.header().correlation_id()
        );
        let finalize: access_processor_protocol::Finalize = decode_metadata(&second);
        assert_eq!(first_finalize.operation_id(), finalize.operation_id());
        assert_eq!(first_finalize.action(), finalize.action());
        let ack = access_processor_protocol::FinalizeAck::new(
            finalize.operation_id(),
            finalize.action(),
            access_processor_protocol::FinalizeState::Aborted,
        );
        let metadata = encode(&ack, super::MAX).unwrap();
        peer.write(
            FrameKind::FinalizeAck,
            second.header().correlation_id(),
            metadata,
            Vec::new(),
        )
        .await;
        // The late acknowledgement of the first attempt is ignored.
        let metadata = encode(&ack, super::MAX).unwrap();
        peer.write(
            FrameKind::FinalizeAck,
            first.header().correlation_id(),
            metadata,
            Vec::new(),
        )
        .await;
        let ping = peer.read().await.expect("ping");
        assert_eq!(ping.header().kind(), FrameKind::Ping);
        peer.write(FrameKind::Pong, None, Vec::new(), Vec::new())
            .await;
        peer
    });
    let caller = connect(caller_end, CallerConfig::new(hello).unwrap())
        .await
        .unwrap();
    let abort = access_processor_protocol::Finalize::abort(
        "op_retry",
        access_processor_protocol::AbortReason::Disconnected,
    );
    assert_eq!(
        caller
            .finalize(&abort, Duration::from_millis(100))
            .await
            .err(),
        Some(FinalizeError::Timeout)
    );
    assert_eq!(
        caller
            .finalize(&abort, Duration::from_secs(1))
            .await
            .unwrap(),
        access_processor_protocol::FinalizeState::Aborted
    );
    caller.ping(Duration::from_secs(1)).await.unwrap();
    assert_eq!(caller.counters().late_finalize_acks, 1);
    drop(peer.await.unwrap());
}

#[tokio::test(start_paused = true)]
async fn concurrent_manual_pings_share_one_wire_probe() {
    let hello = active_hello();
    let (caller_end, peer_end) = duplex(1 << 20);
    let peer = tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, accept_all).await;
        let ping = peer.read().await.expect("one ping");
        assert_eq!(ping.header().kind(), FrameKind::Ping);
        sleep(Duration::from_millis(10)).await;
        peer.write(FrameKind::Pong, None, Vec::new(), Vec::new())
            .await;
        peer
    });
    let caller = connect(caller_end, CallerConfig::new(hello).unwrap())
        .await
        .unwrap();
    let (first, second) = tokio::join!(
        caller.ping(Duration::from_secs(1)),
        caller.ping(Duration::from_secs(1))
    );
    assert_eq!(first, Ok(()));
    assert_eq!(second, Ok(()));
    drop(peer.await.unwrap());
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_stops_reading_is_declared_wedged_by_writer_progress() {
    // The peer reads only the hello, so the caller's writes back up in a
    // tiny duplex buffer. The driver must keep serving its timers instead of
    // parking in a write, so the writer progress deadline closes the
    // session and every pending call resolves.
    let hello = active_hello();
    let (caller_end, peer_end) = duplex(64);
    let peer = tokio::spawn(async move {
        let (peer, _) = RawPeer::accept(peer_end, accept_all).await;
        sleep(Duration::from_secs(60)).await;
        drop(peer);
    });
    let config = CallerConfig::new(hello)
        .unwrap()
        .with_writer_progress_timeout(Duration::from_millis(200));
    let caller = connect(caller_end, config).await.unwrap();
    let first = active_invocation("op_first", 30_000);
    let second = active_invocation("op_second", 30_000);
    let first_call = caller.invoke(&first, &attachments_for(&first)).unwrap();
    let second_call = caller.invoke(&second, &attachments_for(&second)).unwrap();
    // A user-driven ping still resolves although the writer is blocked.
    assert_eq!(
        caller.ping(Duration::from_millis(50)).await.err(),
        Some(crate::PingError::Timeout)
    );
    assert_eq!(caller.ended().await, SessionOutcome::PeerWedged);
    assert!(matches!(
        first_call.wait().await.err(),
        Some(InvokeError::Closed(SessionOutcome::PeerWedged))
    ));
    assert!(matches!(
        second_call.wait().await.err(),
        Some(InvokeError::Closed(SessionOutcome::PeerWedged))
    ));
    assert!(caller.counters().forced_closures >= 1);
    peer.abort();
}

#[tokio::test(start_paused = true)]
async fn a_stalled_writer_is_detected_by_its_own_progress_deadline() {
    // Without any user ping the writer's progress deadline alone declares
    // the peer wedged.
    let hello = active_hello();
    let (caller_end, peer_end) = duplex(64);
    let peer = tokio::spawn(async move {
        let (peer, _) = RawPeer::accept(peer_end, accept_all).await;
        sleep(Duration::from_secs(60)).await;
        drop(peer);
    });
    let config = CallerConfig::new(hello)
        .unwrap()
        .with_writer_progress_timeout(Duration::from_millis(200));
    let caller = connect(caller_end, config).await.unwrap();
    let invocation = active_invocation("op_first", 30_000);
    let call = caller
        .invoke(&invocation, &attachments_for(&invocation))
        .unwrap();
    assert_eq!(caller.ended().await, SessionOutcome::PeerWedged);
    assert!(matches!(
        call.wait().await.err(),
        Some(InvokeError::Closed(SessionOutcome::PeerWedged))
    ));
    assert_eq!(caller.counters().forced_closures, 1);
    peer.abort();
}

#[tokio::test(start_paused = true)]
async fn dropping_a_pending_call_tombstones_before_the_cancel_is_queued() {
    let hello = active_hello();
    let (caller_end, peer_end) = duplex(1 << 20);
    let invocation = active_invocation("op_dropped", 5_000);
    let late = effects_for(&invocation);
    let peer = tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, accept_all).await;
        let invoke = peer.read().await.expect("invoke");
        let cancel = peer.read().await.expect("cancel");
        assert_eq!(cancel.header().kind(), FrameKind::Cancel);
        // A result racing the cancel is a late result for a tombstoned
        // correlation: ignored and counted, never fatal.
        let metadata = encode(&late, super::MAX).unwrap();
        peer.write(
            FrameKind::Result,
            invoke.header().correlation_id(),
            metadata,
            Vec::new(),
        )
        .await;
        peer
    });
    let caller = connect(caller_end, CallerConfig::new(hello).unwrap())
        .await
        .unwrap();
    let call = caller
        .invoke(&invocation, &attachments_for(&invocation))
        .unwrap();
    drop(call);
    let peer = peer.await.unwrap();
    sleep(Duration::from_millis(10)).await;
    assert!(caller.outcome().is_none(), "the late result is not fatal");
    assert_eq!(caller.counters().cancels_sent, 1);
    assert_eq!(caller.counters().late_results, 1);
    drop(peer);
}

#[tokio::test]
async fn observation_bindings_keep_independent_source_and_projection_sequences() {
    for projection in [false, true] {
        let mut hello = observe_hello();
        let mut first = hello
            .bindings
            .iter()
            .find(|binding| binding.id() == "request-source")
            .unwrap()
            .clone();
        let Binding::TrafficObserve(observer) = &mut first else {
            unreachable!()
        };
        if projection {
            observer.view = Some(access_processor_protocol::ObservationView::EffectiveUpstream);
            observer
                .events
                .push(access_processor_protocol::Event::HttpRequestViewComplete);
        }
        let mut second = first.clone();
        let Binding::TrafficObserve(observer) = &mut second else {
            unreachable!()
        };
        observer.id = "request-second".into();
        hello.bindings = vec![first, second];
        hello.required_features = derive_required_features(hello.session.class, &hello.bindings);
        let session = harness(hello, TestHandler::new()).await;
        for (binding, terminal, sequence) in [
            ("request-source", false, 0),
            ("request-second", false, 0),
            ("request-source", true, 1),
            ("request-second", false, 1),
            ("request-second", true, 2),
        ] {
            let fixture = if terminal {
                if projection {
                    "observe-http-request-view-complete"
                } else {
                    "observe-http-request-source-complete"
                }
            } else {
                "observe-http-request-head"
            };
            let mut record = source_record(fixture, &format!("op_{binding}_{sequence}"));
            record["binding_id"] = Value::from(binding);
            record["sequence"] = Value::from(sequence);
            if terminal && !projection {
                record["payload"]["last_sequence"] = Value::from(sequence - 1);
            }
            if projection {
                record["view"] = Value::from("effective_upstream");
                record["observation_stream_id"] = Value::from("shared_real_view");
                record["current_revision"] = serde_json::json!({"unit_id":"unit_01","number":3,"revision_token":"0f34b9a8160c481c8a07919fe75950df"});
            }
            let invocation = build(&record);
            let ObserveDisposition::Admitted(call) = session.caller.observe(&invocation, &[])
            else {
                panic!("{binding} sequence {sequence} projection {projection} must be admitted");
            };
            assert!(matches!(
                call.acknowledged().await,
                ObservationAck::Processed { .. }
            ));
        }
    }
}
