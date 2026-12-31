//! Scope negotiation and result construction stay tied to one admitted call.

use std::sync::Arc;
use std::time::Duration;

use access_processor_protocol::{
    AcceptedScopeContract, ActiveProfileSelection, ApplicabilityContext, ApplicabilityDecision,
    ApplicabilityScopeBinding, ApplicabilityUnitKind, Binding, Coverage, CoverageRequirement,
    CoverageStatus, Event, FinalizationGrant, Flow, Hello, HelloAck, Invocation, Message,
    NegotiatedSession, Payload, ProtocolError, Representation, ResultMessage, ScopeParserContract,
    ScopeTransportGrant, Stage, UnknownPolicy, derive_required_features, negotiate,
};

use super::{
    AdmissionPlan, Behavior, TestHandler, active_hello, active_invocation, attachments_for, build,
    harness_with, invocation_json, receiver_config,
};
use crate::control::{CancellationState, DurableState};
use crate::{InvocationContext, SdkError, SessionAdmission};

const SCOPE: &str = "provider-screen";
const PROFILE: &str = "test.request@1";

fn scoped_hello(unknown: UnknownPolicy) -> (Hello, AcceptedScopeContract) {
    let mut hello = active_hello();
    let mut target = hello
        .binding("http-screen")
        .unwrap()
        .active()
        .unwrap()
        .clone();
    target.profile_selection = ActiveProfileSelection::ReceiverScope {
        scope_binding_id: SCOPE.to_owned(),
    };
    target.allowed.flows = vec![Flow::Continue, Flow::Deny];
    target.allowed.synthetic = None;
    target.allowed.outputs = None;
    target.allowed.finalization = Some(FinalizationGrant::None);
    target.allowed.coverage = CoverageRequirement::WhenSupported;
    let mut classifier = hello
        .binding("connect-gate")
        .unwrap()
        .active()
        .unwrap()
        .clone();
    classifier.id = "classify".to_owned();
    classifier.stages = vec![Stage::OrdinaryHttp, Stage::HeldStreamHead];
    classifier.selected_headers = target.selected_headers.clone();
    classifier.allowed.flows = vec![Flow::Continue, Flow::Deny];
    classifier.allowed.synthetic = None;
    hello.bindings = vec![
        Binding::ContentProcess(classifier),
        Binding::ContentProcess(target),
    ];
    hello.applicability_scopes = vec![ApplicabilityScopeBinding {
        id: SCOPE.to_owned(),
        receiver_scope: "configured-provider-scope".to_owned(),
        context_binding_id: "classify".to_owned(),
        content_binding_ids: vec!["http-screen".to_owned()],
        transport: vec![ScopeTransportGrant {
            event: Event::HttpRequestUnit,
            representation: Representation::CanonicalIdentity,
            framing: None,
            message_type: None,
            message_coding: None,
            max_input_bytes: 8192,
            max_output_bytes: 8192,
        }],
    }];
    hello.required_features = derive_required_features(hello.session.class, &hello.bindings);
    let contract = AcceptedScopeContract {
        scope_binding_id: SCOPE.to_owned(),
        receiver_policy_generation: "receiver-policy-1".to_owned(),
        unknown,
        classification_max_bytes: 8192,
        parsers: vec![ScopeParserContract {
            profile: PROFILE.to_owned(),
            event: Event::HttpRequestUnit,
            representation: Representation::CanonicalIdentity,
            framing: None,
            message_type: None,
            message_coding: None,
            max_input_bytes: 8192,
            max_output_bytes: 8192,
            required_headers: vec!["content-type".to_owned()],
        }],
    };
    hello.validate().unwrap();
    contract.validate().unwrap();
    (hello, contract)
}

#[tokio::test(start_paused = true)]
async fn scoped_result_round_trips_without_manufacturing_coverage() {
    let (hello, contract) = scoped_hello(UnknownPolicy::Deny);
    let handler = TestHandler::new();
    handler.plan_admission(AdmissionPlan {
        scope_contracts: vec![contract],
        ..AdmissionPlan::default()
    });
    handler.behave("scoped-call", Behavior::OutsideScope);
    let connected = harness_with(hello.clone(), handler, receiver_config(&hello), |config| {
        config
    })
    .await
    .map_err(|(error, _)| error)
    .unwrap();
    let invocation = scoped_invocation(connected.caller.contract(), false);
    let reply = connected
        .caller
        .invoke(&invocation, &attachments_for(&invocation))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert!(matches!(
        reply.result,
        ResultMessage::Effects {
            applicability: Some(ApplicabilityDecision::OutsideScope { .. }),
            coverage: None,
            replacement: None,
            flow: Flow::Continue,
            ..
        }
    ));
    connected.caller.close().await;
    connected.receiver.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn reconnect_cannot_change_the_receiver_scope_policy_generation() {
    let (mut hello, contract) = scoped_hello(UnknownPolicy::Deny);
    let families = Arc::new(crate::FamilyRegistry::new());
    let config = receiver_config(&hello).with_family_registry(families);
    let handler = TestHandler::new();
    handler.plan_admission(AdmissionPlan {
        scope_contracts: vec![contract.clone()],
        ..AdmissionPlan::default()
    });
    let connected = harness_with(hello.clone(), handler, config.clone(), |config| config)
        .await
        .map_err(|(error, _)| error)
        .unwrap();
    let activated = connected.caller.contract().clone();
    connected.caller.close().await;
    connected.receiver.await.unwrap().unwrap();
    hello.session.physical_id = "replacement-physical-session".to_owned();
    let mut changed = contract;
    changed.receiver_policy_generation = "receiver-policy-2".to_owned();
    let handler = TestHandler::new();
    handler.plan_admission(AdmissionPlan {
        scope_contracts: vec![changed],
        ..AdmissionPlan::default()
    });
    let (_, receiver) = harness_with(hello, handler, config, |config| {
        config.with_activated(activated)
    })
    .await
    .err()
    .unwrap();
    assert_eq!(receiver.await.unwrap(), Err(SdkError::SessionRejected));
}

fn session(unknown: UnknownPolicy) -> Arc<NegotiatedSession> {
    let (hello, contract) = scoped_hello(unknown);
    let mut ack = HelloAck::accept_all(&hello, "receiver-1");
    ack.accepted_scope_contracts = vec![contract];
    Arc::new(negotiate(&hello, &ack).unwrap())
}

fn scoped_invocation(session: &NegotiatedSession, metadata: bool) -> Invocation {
    let mut invocation = if metadata {
        build(&invocation_json("active-access-request-context"))
    } else {
        active_invocation("scoped-call", 6500)
    };
    invocation.binding_id = if metadata { "classify" } else { "http-screen" }.to_owned();
    invocation.step_id = Some(invocation.binding_id.clone());
    invocation.stage = Stage::OrdinaryHttp;
    invocation.allowed = Some(
        session
            .binding(&invocation.binding_id)
            .unwrap()
            .active()
            .unwrap()
            .allowed
            .clone(),
    );
    invocation.applicability = Some(ApplicabilityContext {
        scope_binding_id: SCOPE.to_owned(),
        receiver_policy_generation: "receiver-policy-1".to_owned(),
        unit_kind: ApplicabilityUnitKind::HttpRequest,
    });
    if let Payload::HttpRequest(payload) = &mut invocation.payload {
        payload.content.payload_profile = None;
    }
    if let Payload::AccessContext(payload) = &mut invocation.payload {
        payload.headers = vec![("content-type".to_owned(), "application/json".to_owned())];
    }
    invocation.validate().unwrap();
    invocation
}

fn context(session: Arc<NegotiatedSession>, invocation: &Invocation) -> InvocationContext {
    InvocationContext::new(
        session,
        invocation,
        None,
        Arc::new(CancellationState::default()),
        Arc::new(DurableState::new(None)),
    )
}

fn coverage(status: CoverageStatus) -> Coverage {
    Coverage {
        status,
        profile: Some(PROFILE.to_owned()),
    }
}

#[test]
fn scoped_builders_require_phase_correct_coverage_and_admitted_parser() {
    let session = session(UnknownPolicy::Deny);
    for metadata in [true, false] {
        let invocation = scoped_invocation(&session, metadata);
        let context = context(session.clone(), &invocation);
        assert_eq!(
            context.scope_contract().unwrap().receiver_policy_generation,
            "receiver-policy-1"
        );
        let (scope, contract) = context.applicability_scope().unwrap();
        assert_eq!(
            scope.id,
            invocation.applicability.as_ref().unwrap().scope_binding_id
        );
        assert!(std::ptr::eq(contract, context.scope_contract().unwrap()));
        assert!(
            scope.context_binding_id == invocation.binding_id
                || scope.content_binding_ids.contains(&invocation.binding_id)
        );
        assert!(context.payload_profile().is_none());
        let required = (!metadata).then(|| coverage(CoverageStatus::Complete));
        let result =
            crate::supported(&context, &invocation, PROFILE, required, Flow::Continue).unwrap();
        assert!(matches!(
            result,
            ResultMessage::Effects {
                applicability: Some(ApplicabilityDecision::Supported { .. }),
                ..
            }
        ));
        assert!(
            crate::supported(
                &context,
                &invocation,
                "foreign-parser",
                None,
                Flow::Continue
            )
            .is_err()
        );
        let wrong_coverage = metadata.then(|| coverage(CoverageStatus::Complete));
        assert!(
            crate::supported(
                &context,
                &invocation,
                PROFILE,
                wrong_coverage,
                Flow::Continue
            )
            .is_err()
        );
        assert_eq!(
            crate::needs_content(&context, &invocation, "classification_pending").is_ok(),
            metadata
        );
        assert!(crate::outside_scope(&context, &invocation, "known_exclusion").is_ok());
    }
    let invocation = scoped_invocation(&session, false);
    let context = context(session, &invocation);
    assert!(
        crate::supported(
            &context,
            &invocation,
            PROFILE,
            Some(coverage(CoverageStatus::Unsupported)),
            Flow::Continue
        )
        .is_err()
    );
    assert!(
        crate::supported(
            &context,
            &invocation,
            PROFILE,
            Some(coverage(CoverageStatus::Unsupported)),
            Flow::Deny
        )
        .is_ok()
    );
}

#[test]
fn scoped_unknown_uses_receiver_policy_and_never_exempts_stream_head() {
    for policy in [UnknownPolicy::Deny, UnknownPolicy::Continue] {
        let session = session(policy);
        let mut invocation = scoped_invocation(&session, true);
        let current = context(session.clone(), &invocation);
        let result = crate::unknown(&current, &invocation, "unknown_operation").unwrap();
        let expected = if policy == UnknownPolicy::Deny {
            Flow::Deny
        } else {
            Flow::Continue
        };
        assert!(
            matches!(result, ResultMessage::Effects { flow, applicability: Some(ApplicabilityDecision::Unknown { action, .. }), coverage: None, .. } if flow == expected && action == policy)
        );
        invocation.stage = Stage::HeldStreamHead;
        invocation.applicability.as_mut().unwrap().unit_kind = ApplicabilityUnitKind::StreamHead;
        let current = context(session, &invocation);
        assert!(crate::needs_content(&current, &invocation, "classify_message").is_ok());
        assert!(crate::outside_scope(&current, &invocation, "known_exclusion").is_err());
        assert_eq!(
            crate::unknown(&current, &invocation, "unknown_operation").is_ok(),
            policy == UnknownPolicy::Deny
        );
    }
}

#[test]
fn scoped_builders_refuse_foreign_pending_calls_and_cancellation() {
    let session = session(UnknownPolicy::Continue);
    let invocation = scoped_invocation(&session, false);
    let current = context(session.clone(), &invocation);
    for mutation in 0..5 {
        let mut foreign = invocation.clone();
        match mutation {
            0 => foreign.exchange_id = "other-exchange".to_owned(),
            1 => foreign.operation_id = "other-operation".to_owned(),
            2 => foreign.current_revision.as_mut().unwrap().number += 1,
            3 => foreign.policy_generation += 1,
            _ => {
                foreign
                    .applicability
                    .as_mut()
                    .unwrap()
                    .receiver_policy_generation = "other-policy".to_owned();
            }
        }
        assert_eq!(
            crate::outside_scope(&current, &foreign, "known_exclusion").err(),
            Some(SdkError::Protocol(ProtocolError::IdentityMismatch))
        );
    }
    let cancellation = Arc::new(CancellationState::default());
    let cancelled = InvocationContext::new(
        session,
        &invocation,
        None,
        cancellation.clone(),
        Arc::new(DurableState::new(None)),
    );
    cancellation.cancel();
    assert_eq!(
        crate::unknown(&cancelled, &invocation, "unknown_operation").err(),
        Some(SdkError::Closed)
    );
}

#[test]
fn scope_admission_checks_duplicate_and_invalid_receiver_contracts() {
    let (_, contract) = scoped_hello(UnknownPolicy::Deny);
    assert!(
        SessionAdmission::accept_all()
            .with_scope_contracts(vec![contract.clone()])
            .is_ok()
    );
    assert!(
        SessionAdmission::accept_all()
            .with_scope_contracts(vec![contract.clone(), contract.clone()])
            .is_err()
    );
    let mut invalid = contract;
    invalid.classification_max_bytes = 0;
    assert!(
        SessionAdmission::accept_all()
            .with_scope_contracts(vec![invalid])
            .is_err()
    );
}

#[tokio::test(start_paused = true)]
async fn scope_handshake_requires_explicit_receiver_contract_and_rejects_pruned_target() {
    for with_contract in [false, true] {
        let (hello, contract) = scoped_hello(UnknownPolicy::Deny);
        let handler = TestHandler::new();
        handler.plan_admission(AdmissionPlan {
            scope_contracts: if with_contract {
                vec![contract]
            } else {
                Vec::new()
            },
            ..AdmissionPlan::default()
        });
        let result = harness_with(hello.clone(), handler, receiver_config(&hello), |config| {
            config
        })
        .await;
        if with_contract {
            let connected = result.map_err(|(error, _)| error).unwrap();
            assert_eq!(
                connected.caller.contract().accepted_scope_contracts.len(),
                1
            );
            connected
                .caller
                .shutdown(
                    access_processor_protocol::ShutdownMode::Drain,
                    Duration::from_millis(100),
                    "done",
                )
                .await
                .unwrap();
            connected.receiver.await.unwrap().unwrap();
        } else {
            let (_, receiver) = result.err().unwrap();
            assert!(receiver.await.unwrap().is_err());
        }
    }
    let (hello, contract) = scoped_hello(UnknownPolicy::Deny);
    let handler = TestHandler::new();
    handler.plan_admission(AdmissionPlan {
        accept: Some(vec!["classify".to_owned()]),
        scope_contracts: vec![contract],
        ..AdmissionPlan::default()
    });
    let (_, receiver) = harness_with(hello.clone(), handler, receiver_config(&hello), |config| {
        config
    })
    .await
    .err()
    .unwrap();
    assert!(receiver.await.unwrap().is_err());
}

#[tokio::test(start_paused = true)]
async fn scoped_finite_response_round_trips_with_original_request_context() {
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../fixtures/access-processor-protocol/applicability/invoke/scoped-response.json"
    ))
    .unwrap();
    let hello: Hello = serde_json::from_value(vector["context"]["hello"].clone()).unwrap();
    let ack: HelloAck = serde_json::from_value(vector["context"]["hello_ack"].clone()).unwrap();
    let invocation: Invocation = serde_json::from_value(vector["metadata"].clone()).unwrap();
    let handler = TestHandler::new();
    handler.plan_admission(AdmissionPlan {
        scope_contracts: ack.accepted_scope_contracts,
        ..AdmissionPlan::default()
    });
    handler.behave(&invocation.operation_id, Behavior::OutsideScope);
    let connected = harness_with(hello.clone(), handler, receiver_config(&hello), |config| {
        config
    })
    .await
    .map_err(|(error, _)| error)
    .unwrap();
    let reply = connected
        .caller
        .invoke(&invocation, &attachments_for(&invocation))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert!(matches!(
        reply.result,
        ResultMessage::Effects {
            applicability: Some(ApplicabilityDecision::OutsideScope { .. }),
            coverage: None,
            flow: Flow::Continue,
            ..
        }
    ));
    connected.caller.close().await;
    connected.receiver.await.unwrap().unwrap();
}
