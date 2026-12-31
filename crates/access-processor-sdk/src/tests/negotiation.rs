use std::sync::Arc;
use std::time::Duration;

use access_processor_protocol::{
    Binding, Feature, ProtocolError, ProtocolErrorCode, ProtocolErrorMessage, ShutdownMode,
};
use access_rpc_session::{FrameKind, Lane};
use tokio::io::duplex;

use super::{
    AdmissionPlan, RawPeer, TestHandler, accept_all, active_hello, decode_metadata, harness,
    harness_with, observe_hello, receiver_config, spawn_receiver,
};
use crate::{FamilyRegistry, ReceiverConfig, SdkError, SessionEnd};

#[test]
fn receiver_rejects_limits_that_cannot_admit_one_maximum_invocation() {
    let mut limits = active_hello().limits;
    limits.in_flight_bytes = limits
        .metadata_bytes
        .saturating_add(limits.attachment_bytes_total)
        .saturating_sub(1);
    assert_eq!(
        ReceiverConfig::new("receiver-a", limits, Duration::from_secs(1)).err(),
        Some(SdkError::InvalidConfig)
    );
}

#[tokio::test(start_paused = true)]
async fn exact_negotiation_reproduces_the_offered_contract() {
    let hello = active_hello();
    let session = harness(hello.clone(), TestHandler::new()).await;
    let contract = session.caller.contract();
    assert_eq!(contract.limits, hello.limits);
    assert_eq!(contract.bindings, hello.bindings);
    assert_eq!(contract.features, hello.required_features);
    assert_eq!(contract.receiver_instance_id, "receiver-a");
    assert_eq!(contract.session, hello.session);
    let ack = session
        .caller
        .shutdown(ShutdownMode::Drain, Duration::from_millis(100), "reload")
        .await
        .unwrap();
    assert_eq!(ack.operations.completed, 0);
    assert_eq!(session.receiver.await.unwrap(), Ok(SessionEnd::Shutdown));
}

#[tokio::test(start_paused = true)]
async fn numeric_reduction_lowers_limits_and_keeps_every_binding() {
    let hello = active_hello();
    let mut limits = hello.limits;
    limits.in_flight = 8;
    limits.in_flight_bytes = limits.metadata_bytes + limits.attachment_bytes_total;
    limits.finalize_in_flight = 2;
    let config = ReceiverConfig::new("receiver-a", limits, Duration::from_secs(1)).unwrap();
    let session = harness_with(hello.clone(), TestHandler::new(), config, |config| config)
        .await
        .map_err(|(error, _)| error)
        .unwrap();
    let contract = session.caller.contract();
    assert_eq!(contract.limits.in_flight, 8);
    assert_eq!(
        contract.limits.in_flight_bytes,
        limits.metadata_bytes + limits.attachment_bytes_total
    );
    assert_eq!(contract.limits.finalize_in_flight, 2);
    assert_eq!(contract.limits.metadata_bytes, hello.limits.metadata_bytes);
    assert_eq!(contract.bindings.len(), hello.bindings.len());
}

#[tokio::test(start_paused = true)]
async fn reduction_that_no_longer_covers_a_binding_rejects_it() {
    let hello = active_hello();
    let mut limits = hello.limits;
    limits.attachment_bytes_each = 4096;
    let config = ReceiverConfig::new("receiver-a", limits, Duration::from_secs(1)).unwrap();
    let failure = harness_with(
        hello.clone(),
        TestHandler::new(),
        config.clone(),
        |config| config,
    )
    .await
    .err()
    .map(|(error, _)| error);
    assert_eq!(failure, Some(SdkError::MissingBinding));

    let session = harness_with(hello, TestHandler::new(), config, |config| {
        config.with_required_bindings(vec!["usage-policy".to_owned(), "connect-gate".to_owned()])
    })
    .await
    .map_err(|(error, _)| error)
    .unwrap();
    let ids: Vec<&str> = session
        .caller
        .contract()
        .bindings
        .iter()
        .map(Binding::id)
        .collect();
    assert_eq!(ids, ["connect-gate", "usage-policy"]);
    assert_eq!(session.caller.contract().limits.attachment_bytes_each, 4096);
}

#[tokio::test(start_paused = true)]
async fn application_binding_selection_can_fail_a_required_binding() {
    let hello = active_hello();
    let handler = TestHandler::new();
    handler.plan_admission(AdmissionPlan {
        accept: Some(vec!["usage-policy".to_owned()]),
        limits: None,
        reject: false,
        ..AdmissionPlan::default()
    });
    let config = receiver_config(&hello);
    let failure = harness_with(
        hello.clone(),
        Arc::clone(&handler),
        config.clone(),
        |config| config,
    )
    .await
    .err()
    .map(|(error, _)| error);
    assert_eq!(failure, Some(SdkError::MissingBinding));

    let session = harness_with(hello, handler, config, |config| {
        config.with_required_bindings(vec!["usage-policy".to_owned()])
    })
    .await
    .map_err(|(error, _)| error)
    .unwrap();
    assert_eq!(session.caller.contract().bindings.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn application_limit_reduction_is_applied() {
    let hello = active_hello();
    let handler = TestHandler::new();
    let mut reduced = hello.limits;
    reduced.in_flight = 3;
    handler.plan_admission(AdmissionPlan {
        accept: None,
        limits: Some(reduced),
        reject: false,
        ..AdmissionPlan::default()
    });
    let session = harness(hello, handler).await;
    assert_eq!(session.caller.contract().limits.in_flight, 3);
}

#[tokio::test(start_paused = true)]
async fn rejected_session_reports_a_sanitized_error_to_both_peers() {
    let hello = active_hello();
    let handler = TestHandler::new();
    handler.plan_admission(AdmissionPlan {
        accept: None,
        limits: None,
        reject: true,
        ..AdmissionPlan::default()
    });
    let config = receiver_config(&hello);
    let (error, receiver) = harness_with(hello, handler, config, |config| config)
        .await
        .err()
        .unwrap();
    assert_eq!(error, SdkError::PeerProtocolError(ProtocolErrorCode::Other));
    assert_eq!(receiver.await.unwrap(), Err(SdkError::SessionRejected));
}

#[tokio::test(start_paused = true)]
async fn missing_required_feature_echo_fails_activation() {
    let hello = active_hello();
    let (caller_end, peer_end) = duplex(1 << 20);
    let peer = tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, |hello| {
            let mut ack = accept_all(hello);
            ack.accepted_required_features
                .retain(|feature| *feature != Feature::OperationFinalization);
            ack
        })
        .await;
        let report = peer.read().await.expect("protocol error");
        assert_eq!(report.header().kind(), FrameKind::ProtocolError);
        let report: ProtocolErrorMessage = decode_metadata(&report);
        assert_eq!(report.code, ProtocolErrorCode::InvalidHandshake);
        assert!(report.fatal);
    });
    let error = super::connect(caller_end, super::CallerConfig::new(hello).unwrap())
        .await
        .err();
    assert_eq!(
        error,
        Some(SdkError::Protocol(ProtocolError::FeatureMismatch))
    );
    peer.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn capability_elevation_in_the_acknowledgement_fails_activation() {
    let hello = active_hello();
    let (caller_end, peer_end) = duplex(1 << 20);
    tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, |hello| {
            let mut ack = accept_all(hello);
            ack.limits.in_flight += 1;
            ack
        })
        .await;
        let _ = peer.read().await;
    });
    let error = super::connect(caller_end, super::CallerConfig::new(hello.clone()).unwrap())
        .await
        .err();
    assert_eq!(
        error,
        Some(SdkError::Protocol(ProtocolError::InvalidNegotiation))
    );

    let (caller_end, peer_end) = duplex(1 << 20);
    tokio::spawn(async move {
        let (mut peer, _) = RawPeer::accept(peer_end, |hello| {
            let mut ack = accept_all(hello);
            ack.accepted_bindings.push("unoffered".to_owned());
            ack
        })
        .await;
        let _ = peer.read().await;
    });
    let error = super::connect(caller_end, super::CallerConfig::new(hello).unwrap())
        .await
        .err();
    assert_eq!(
        error,
        Some(SdkError::Protocol(ProtocolError::InvalidNegotiation))
    );
}

#[tokio::test(start_paused = true)]
async fn wrong_service_class_for_the_lane_is_rejected() {
    let hello = observe_hello();
    let (caller_end, receiver_end) = duplex(1 << 20);
    let (receiver, _signal) =
        spawn_receiver(receiver_end, TestHandler::new(), receiver_config(&hello));
    let (_peer, reply) = RawPeer::connect(caller_end, &hello, Lane::Authorize).await;
    let reply = reply.expect("protocol error frame");
    assert_eq!(reply.header().kind(), FrameKind::ProtocolError);
    let report: ProtocolErrorMessage = decode_metadata(&reply);
    assert_eq!(report.code, ProtocolErrorCode::InvalidHandshake);
    assert_eq!(receiver.await.unwrap(), Err(SdkError::WrongLane));
}

#[tokio::test(start_paused = true)]
async fn reconnect_in_a_live_family_reproduces_the_activated_contract() {
    let hello = active_hello();
    let families = Arc::new(FamilyRegistry::new());
    let mut limits = hello.limits;
    limits.in_flight = 8;
    let config = ReceiverConfig::new("receiver-a", limits, Duration::from_secs(1))
        .unwrap()
        .with_family_registry(Arc::clone(&families));

    let first = harness_with(
        hello.clone(),
        TestHandler::new(),
        config.clone(),
        |config| config,
    )
    .await
    .map_err(|(error, _)| error)
    .unwrap();
    let activated = first.caller.contract().clone();
    assert_eq!(activated.limits.in_flight, 8);
    assert!(families.is_live(&hello.session.family_id, hello.session.class));

    // A second live session of the same class in the family is rejected.
    let mut duplicate = hello.clone();
    duplicate.session.physical_id = "sess_a2".to_owned();
    let (error, _) = harness_with(
        duplicate.clone(),
        TestHandler::new(),
        config.clone(),
        |config| config,
    )
    .await
    .err()
    .unwrap();
    assert_eq!(
        error,
        SdkError::PeerProtocolError(ProtocolErrorCode::InvalidHandshake)
    );

    first.caller.close().await;
    assert_eq!(first.receiver.await.unwrap(), Ok(SessionEnd::Disconnected));
    assert!(!families.is_live(&hello.session.family_id, hello.session.class));

    // A reconnect with a new physical identifier reproduces the contract even
    // though the receiver configuration could now offer more.
    let relaxed = ReceiverConfig::new("receiver-a", hello.limits, Duration::from_secs(1))
        .unwrap()
        .with_family_registry(Arc::clone(&families));
    let second = harness_with(duplicate, TestHandler::new(), relaxed.clone(), |config| {
        config.with_activated(activated.clone())
    })
    .await
    .map_err(|(error, _)| error)
    .unwrap();
    assert_eq!(second.caller.contract().limits, activated.limits);
    assert_eq!(second.caller.contract().bindings, activated.bindings);
    assert_eq!(second.caller.contract().session.physical_id, "sess_a2");
    second.caller.close().await;
    second.receiver.await.unwrap().unwrap();

    // A changed grant in the same family does not reproduce the contract.
    let mut changed = hello.clone();
    changed.session.physical_id = "sess_a3".to_owned();
    if let Some(Binding::ContentProcess(binding)) = changed.bindings.first_mut()
        && let Some(replacement) = binding.allowed.replacement.as_mut()
    {
        replacement.max_bytes = 1024;
    }
    let (error, receiver) = harness_with(changed, TestHandler::new(), relaxed.clone(), |config| {
        config.with_activated(activated.clone())
    })
    .await
    .err()
    .unwrap();
    assert_eq!(
        error,
        SdkError::PeerProtocolError(ProtocolErrorCode::InvalidHandshake)
    );
    assert_eq!(
        receiver.await.unwrap(),
        Err(SdkError::Protocol(ProtocolError::ContractMismatch))
    );

    // Reusing the physical identifier of the caller's own activated session
    // is not a reconnect either; the caller detects it before activation.
    let (error, _) = harness_with(hello, TestHandler::new(), relaxed, |config| {
        config.with_activated(activated)
    })
    .await
    .err()
    .unwrap();
    assert_eq!(error, SdkError::Protocol(ProtocolError::ContractMismatch));
}

#[tokio::test(start_paused = true)]
async fn reconnect_is_rejected_when_current_handler_declines_an_activated_binding() {
    let hello = active_hello();
    let families = Arc::new(FamilyRegistry::new());
    let config = receiver_config(&hello).with_family_registry(Arc::clone(&families));
    let first = harness_with(
        hello.clone(),
        TestHandler::new(),
        config.clone(),
        |config| config,
    )
    .await
    .map_err(|(error, _)| error)
    .unwrap();
    first.caller.close().await;
    first.receiver.await.unwrap().unwrap();

    let handler = TestHandler::new();
    handler.plan_admission(AdmissionPlan {
        accept: Some(Vec::new()),
        ..AdmissionPlan::default()
    });
    let mut reconnect = hello;
    reconnect.session.physical_id = "sess_reconnect_declined".to_owned();
    let (error, receiver) = harness_with(reconnect, handler, config, |config| config)
        .await
        .err()
        .unwrap();
    assert_eq!(
        error,
        SdkError::PeerProtocolError(ProtocolErrorCode::InvalidHandshake)
    );
    assert_eq!(receiver.await.unwrap(), Err(SdkError::SessionRejected));
}

#[tokio::test(start_paused = true)]
async fn active_and_observe_sessions_in_one_family_must_share_caller_identity() {
    let active = active_hello();
    let families = Arc::new(FamilyRegistry::new());
    let active_config = receiver_config(&active).with_family_registry(Arc::clone(&families));
    let active_session = harness_with(
        active.clone(),
        TestHandler::new(),
        active_config,
        |config| config,
    )
    .await
    .map_err(|(error, _)| error)
    .unwrap();

    let mut observe = observe_hello();
    observe.session.family_id = active.session.family_id.clone();
    observe.caller = active.caller.clone();
    observe.caller.instance_id = "different-caller".to_owned();
    let observe_config = receiver_config(&observe).with_family_registry(Arc::clone(&families));
    let (error, receiver) =
        harness_with(observe, TestHandler::new(), observe_config, |config| config)
            .await
            .err()
            .unwrap();
    assert_eq!(
        error,
        SdkError::PeerProtocolError(ProtocolErrorCode::InvalidHandshake)
    );
    assert_eq!(
        receiver.await.unwrap(),
        Err(SdkError::Protocol(ProtocolError::ContractMismatch))
    );

    assert!(!families.retire(&active.session.family_id, active.session.class));
    active_session.caller.close().await;
    active_session.receiver.await.unwrap().unwrap();
    assert!(families.retire(&active.session.family_id, active.session.class));
}

#[tokio::test(start_paused = true)]
async fn audit_requires_explicit_receiver_support_and_pins_mode() {
    use access_processor_protocol::{
        Enforcement, derive_required_features, negotiate, validate_reconnect,
    };
    let mut hello = active_hello();
    for binding in &mut hello.bindings {
        if let Binding::ContentProcess(binding) = binding {
            binding.enforcement = Enforcement::Audit;
        }
    }
    hello.required_features = derive_required_features(hello.session.class, &hello.bindings);
    assert!(hello.required_features.contains(&Feature::AuditEnforcement));
    let config = receiver_config(&hello);
    let (error, receiver) = harness_with(hello.clone(), TestHandler::new(), config.clone(), |c| c)
        .await
        .err()
        .unwrap();
    assert_eq!(
        error,
        SdkError::PeerProtocolError(ProtocolErrorCode::InvalidHandshake)
    );
    assert_eq!(receiver.await.unwrap(), Err(SdkError::SessionRejected));
    let handler = TestHandler::new();
    let session = harness_with(
        hello.clone(),
        Arc::clone(&handler),
        config.with_audit_enforcement_support(true),
        |c| c,
    )
    .await
    .map_err(|(e, _)| e)
    .unwrap();
    assert_eq!(
        session
            .caller
            .contract()
            .binding("usage-policy")
            .unwrap()
            .active()
            .unwrap()
            .enforcement,
        Enforcement::Audit
    );
    let invocation = super::active_invocation("audit-mode", 5_000);
    session
        .caller
        .invoke(&invocation, &super::attachments_for(&invocation))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(
        *handler.enforcement_modes.lock().unwrap(),
        [Enforcement::Audit]
    );
    let mut missing = accept_all(&hello);
    missing
        .accepted_required_features
        .retain(|f| *f != Feature::AuditEnforcement);
    assert_eq!(
        negotiate(&hello, &missing).err(),
        Some(ProtocolError::FeatureMismatch)
    );
    let mut changed = hello.clone();
    changed.session.physical_id = "audit-reconnect".to_owned();
    assert!(
        validate_reconnect(
            session.caller.contract(),
            &negotiate(&changed, &accept_all(&changed)).unwrap()
        )
        .is_ok()
    );
    for binding in &mut changed.bindings {
        if let Binding::ContentProcess(binding) = binding {
            binding.enforcement = Enforcement::Enforce;
        }
    }
    changed.required_features = derive_required_features(changed.session.class, &changed.bindings);
    assert!(
        validate_reconnect(
            session.caller.contract(),
            &negotiate(&changed, &accept_all(&changed)).unwrap()
        )
        .is_err()
    );
    session
        .caller
        .shutdown(ShutdownMode::Drain, Duration::from_millis(100), "reload")
        .await
        .unwrap();
    assert_eq!(session.receiver.await.unwrap(), Ok(SessionEnd::Shutdown));
}
