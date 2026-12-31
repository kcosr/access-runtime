use crate::*;
use serde_json::{Value, json};

fn fixture(name: &str) -> Value {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = root
        .join("../../fixtures/access-processor-protocol/vectors/invoke")
        .join(format!("{name}.json"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn setup() -> (NegotiatedSession, Invocation) {
    let vector = fixture("active-http-request-unit");
    let mut hello: Hello = serde_json::from_value(vector["context"]["hello"].clone()).unwrap();
    let mut target = hello
        .binding("http-screen")
        .unwrap()
        .active()
        .unwrap()
        .clone();
    target.profile_selection = ActiveProfileSelection::ReceiverScope {
        scope_binding_id: "scope".into(),
    };
    target.allowed.flows = vec![Flow::Continue, Flow::Deny];
    target.allowed.synthetic = None;
    target.allowed.outputs = None;
    target.allowed.coverage = CoverageRequirement::WhenSupported;
    let mut classifier = hello
        .binding("connect-gate")
        .unwrap()
        .active()
        .unwrap()
        .clone();
    classifier.stages = vec![Stage::OrdinaryHttp, Stage::HeldStreamHead];
    classifier.selected_headers = target.selected_headers.clone();
    classifier.allowed.flows = vec![Flow::Continue, Flow::Deny];
    classifier.allowed.synthetic = None;
    hello.bindings = vec![
        Binding::ContentProcess(classifier),
        Binding::ContentProcess(target),
    ];
    hello.applicability_scopes = vec![ApplicabilityScopeBinding {
        id: "scope".into(),
        receiver_scope: "configured-scope".into(),
        context_binding_id: "connect-gate".into(),
        content_binding_ids: vec!["http-screen".into()],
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
    let mut ack = HelloAck::accept_all(&hello, "receiver");
    ack.accepted_scope_contracts = vec![AcceptedScopeContract {
        scope_binding_id: "scope".into(),
        receiver_policy_generation: "generation".into(),
        unknown: UnknownPolicy::Deny,
        classification_max_bytes: 8192,
        parsers: vec![ScopeParserContract {
            profile: "test.request@1".into(),
            event: Event::HttpRequestUnit,
            representation: Representation::CanonicalIdentity,
            framing: None,
            message_type: None,
            message_coding: None,
            max_input_bytes: 4096,
            max_output_bytes: 4096,
            required_headers: vec!["content-type".into()],
        }],
    }];
    let session = negotiate(&hello, &ack).unwrap();
    let mut invocation: Invocation = serde_json::from_value(vector["metadata"].clone()).unwrap();
    invocation.allowed = Some(
        session
            .binding("http-screen")
            .unwrap()
            .active()
            .unwrap()
            .allowed
            .clone(),
    );
    invocation.applicability = Some(ApplicabilityContext {
        scope_binding_id: "scope".into(),
        receiver_policy_generation: "generation".into(),
        unit_kind: ApplicabilityUnitKind::HttpRequest,
    });
    let Payload::HttpRequest(payload) = &mut invocation.payload else {
        unreachable!()
    };
    payload.content.payload_profile = None;
    validate_invocation(&invocation, &session, ProtocolLimits::CEILING).unwrap();
    (session, invocation)
}

fn result(invocation: &Invocation) -> ResultMessage {
    serde_json::from_value(json!({
        "type":"result", "processing_protocol_version":2, "outcome":"effects",
        "event_id": invocation.event_id, "operation_id": invocation.operation_id,
        "basis_revision":invocation.current_revision, "flow":"continue",
        "coverage":{"status":"complete", "profile":"test.request@1"},
        "applicability":{"kind":"supported", "profile":"test.request@1"}, "attachments":[]
    }))
    .unwrap()
}

fn accepts(session: &NegotiatedSession, invocation: &Invocation, result: &ResultMessage) -> bool {
    validate_invocation(invocation, session, ProtocolLimits::CEILING)
        .and_then(|pending| validate_result(result, pending, ProtocolLimits::CEILING).map(|_| ()))
        .is_ok()
}

#[test]
fn scoped_invocation_requires_exact_scope_generation_stage_and_complete_unit() {
    let (session, invocation) = setup();
    for case in 0..8 {
        let mut changed = invocation.clone();
        match case {
            0 => changed.applicability = None,
            1 => changed.applicability.as_mut().unwrap().scope_binding_id = "other".into(),
            2 => {
                changed
                    .applicability
                    .as_mut()
                    .unwrap()
                    .receiver_policy_generation = "other".into();
            }
            3 => {
                changed.applicability.as_mut().unwrap().unit_kind =
                    ApplicabilityUnitKind::StreamMessage;
            }
            4 => changed.stage = Stage::HeldStreamHead,
            5 => changed.attachments[0].length = 8193,
            6 => {
                changed.connection_context = Some(ConnectionContext {
                    method: "POST".into(),
                    destination: changed.destination.clone(),
                    headers: Vec::new(),
                });
            }
            _ => {
                if let Payload::HttpRequest(payload) = &mut changed.payload {
                    payload.content.payload_profile = Some("test.request@1".into());
                }
            }
        }
        assert!(
            validate_invocation(&changed, &session, ProtocolLimits::CEILING).is_err(),
            "case {case}"
        );
    }
}

#[test]
fn scoped_supported_requires_admitted_profile_headers_and_conditional_coverage() {
    let (session, invocation) = setup();
    let baseline = result(&invocation);
    assert!(accepts(&session, &invocation, &baseline));
    for case in 0..5 {
        let mut changed = baseline.clone();
        let ResultMessage::Effects {
            applicability,
            coverage,
            ..
        } = &mut changed
        else {
            unreachable!()
        };
        match case {
            0 => *applicability = None,
            1 => {
                *applicability = Some(ApplicabilityDecision::Supported {
                    profile: "foreign@1".into(),
                });
            }
            2 => *coverage = None,
            3 => coverage.as_mut().unwrap().profile = Some("foreign@1".into()),
            _ => coverage.as_mut().unwrap().status = CoverageStatus::Unsupported,
        }
        assert!(!accepts(&session, &invocation, &changed), "case {case}");
    }
    let mut oversized = invocation.clone();
    oversized.attachments[0].length = 4097;
    assert!(validate_invocation(&oversized, &session, ProtocolLimits::CEILING).is_ok());
    assert!(!accepts(&session, &oversized, &baseline));
    let mut missing_header = invocation.clone();
    if let Payload::HttpRequest(payload) = &mut missing_header.payload {
        payload.headers.clear();
    }
    assert!(!accepts(&session, &missing_header, &baseline));
}

#[test]
fn scoped_nonsupported_decisions_cannot_smuggle_coverage_or_change_unknown_policy() {
    let (session, invocation) = setup();
    for (decision, flow, valid) in [
        (
            ApplicabilityDecision::OutsideScope {
                reason: "known_exclusion".into(),
            },
            Flow::Continue,
            true,
        ),
        (
            ApplicabilityDecision::NeedsContent {
                reason: "incomplete".into(),
            },
            Flow::Continue,
            false,
        ),
        (
            ApplicabilityDecision::Unknown {
                reason: "unknown".into(),
                action: UnknownPolicy::Deny,
            },
            Flow::Deny,
            true,
        ),
        (
            ApplicabilityDecision::Unknown {
                reason: "unknown".into(),
                action: UnknownPolicy::Continue,
            },
            Flow::Continue,
            false,
        ),
    ] {
        let mut changed = result(&invocation);
        let ResultMessage::Effects {
            applicability,
            coverage,
            flow: actual,
            ..
        } = &mut changed
        else {
            unreachable!()
        };
        *applicability = Some(decision);
        *coverage = None;
        *actual = flow;
        assert_eq!(accepts(&session, &invocation, &changed), valid);
        if let ResultMessage::Effects { coverage, .. } = &mut changed {
            *coverage = Some(Coverage {
                status: CoverageStatus::Complete,
                profile: Some("test.request@1".into()),
            });
        }
        assert!(!accepts(&session, &invocation, &changed));
    }
}

fn stream_setup() -> (NegotiatedSession, Invocation) {
    let (mut session, _) = setup();
    let mut invocation: Invocation = serde_json::from_value(
        fixture("active-stream-message-client-websocket-text")["metadata"].clone(),
    )
    .unwrap();
    let Binding::ContentProcess(target) = &mut session.bindings[1] else {
        unreachable!()
    };
    target.events = vec![Event::StreamMessageClient];
    target.stages = vec![Stage::HeldStreamHead, Stage::EstablishedStream];
    target.id = invocation.binding_id.clone();
    target.allowed.replacement.as_mut().unwrap().representation = Representation::LogicalMessage;
    invocation.allowed = Some(target.allowed.clone());
    invocation.applicability = Some(ApplicabilityContext {
        scope_binding_id: "scope".into(),
        receiver_policy_generation: "generation".into(),
        unit_kind: ApplicabilityUnitKind::StreamMessage,
    });
    invocation.connection_context = Some(ConnectionContext {
        method: "GET".into(),
        destination: invocation.destination.clone(),
        headers: vec![("content-type".into(), "application/json".into())],
    });
    let Payload::LogicalMessage(message) = &mut invocation.payload else {
        unreachable!()
    };
    message.content.as_mut().unwrap().payload_profile = None;
    let offer = &mut session.applicability_scopes[0];
    offer.content_binding_ids = vec![invocation.binding_id.clone()];
    let grant = &mut offer.transport[0];
    grant.event = Event::StreamMessageClient;
    grant.representation = Representation::LogicalMessage;
    grant.framing = Some(message.framing.profile);
    grant.message_type = message.message_type;
    grant.message_coding = Some(message.framing.message_encoding.clone());
    let parser = &mut session.accepted_scope_contracts[0].parsers[0];
    parser.event = grant.event;
    parser.representation = grant.representation;
    parser.framing = grant.framing;
    parser.message_type = grant.message_type;
    parser.message_coding = grant.message_coding.clone();
    (session, invocation)
}

#[test]
fn scoped_stream_messages_require_bounded_connection_facts_and_matching_transport() {
    let (session, invocation) = stream_setup();
    let baseline = result(&invocation);
    assert!(accepts(&session, &invocation, &baseline));
    for case in 0..5 {
        let mut changed = invocation.clone();
        match case {
            0 => changed.connection_context = None,
            1 => {
                changed
                    .connection_context
                    .as_mut()
                    .unwrap()
                    .destination
                    .host = "other.invalid".into();
            }
            2 => changed
                .connection_context
                .as_mut()
                .unwrap()
                .headers
                .push(("authorization".into(), "secret".into())),
            3 => {
                changed.applicability.as_mut().unwrap().unit_kind =
                    ApplicabilityUnitKind::HttpRequest;
            }
            _ => {
                if let Payload::LogicalMessage(message) = &mut changed.payload {
                    message.framing.message_encoding = "gzip".into();
                }
            }
        }
        assert!(!accepts(&session, &changed, &baseline), "case {case}");
    }
}

#[test]
fn scoped_parser_output_bound_and_caller_replacement_grant_are_independent() {
    let (session, invocation) = setup();
    let baseline = result(&invocation);
    for bytes in [4096_u64, 4097] {
        let mut value = serde_json::to_value(&baseline).unwrap();
        value["replacement"] = json!({"target":"content", "attachment":"replacement", "representation":"canonical_identity"});
        value["attachments"] = json!([{"id":"replacement", "kind":"content", "length":bytes}]);
        let replaced: ResultMessage = serde_json::from_value(value).unwrap();
        assert_eq!(accepts(&session, &invocation, &replaced), bytes == 4096);
        let mut screen_only = invocation.clone();
        screen_only.allowed.as_mut().unwrap().replacement = None;
        assert!(!accepts(&session, &screen_only, &replaced));
    }
}

#[test]
fn scoped_profile_candidates_select_full_coding_tuple_and_keep_distinct_limits() {
    let (mut session, mut invocation) = stream_setup();
    let mut compressed = session.accepted_scope_contracts[0].parsers[0].clone();
    compressed.message_coding = Some("permessage-deflate".into());
    compressed.max_input_bytes = 128;
    session.accepted_scope_contracts[0].parsers.push(compressed);
    let mut grant = session.applicability_scopes[0].transport[0].clone();
    grant.message_coding = Some("permessage-deflate".into());
    session.applicability_scopes[0].transport.push(grant);
    let mut hello = Hello::new(
        session.session.clone(),
        session.caller.clone(),
        session.limits,
        session.bindings.clone(),
    );
    hello.applicability_scopes = session.applicability_scopes.clone();
    let mut ack = HelloAck::accept_all(&hello, "receiver");
    ack.accepted_scope_contracts = session.accepted_scope_contracts.clone();
    let mut admitted = negotiate(&hello, &ack).unwrap();
    if let Payload::LogicalMessage(message) = &mut invocation.payload {
        message.framing.message_encoding = "permessage-deflate".into();
    }
    invocation.attachments[0].length = 128;
    let baseline = result(&invocation);
    assert!(accepts(&admitted, &invocation, &baseline));
    admitted.accepted_scope_contracts[0].parsers.reverse();
    assert!(accepts(&admitted, &invocation, &baseline));
    invocation.attachments[0].length = 129;
    assert!(!accepts(&admitted, &invocation, &baseline));
    if let Payload::LogicalMessage(message) = &mut invocation.payload {
        message.framing.message_encoding = "identity".into();
    }
    assert!(accepts(&admitted, &invocation, &baseline));
    let mut duplicate = ack.accepted_scope_contracts[0].parsers[0].clone();
    duplicate.max_input_bytes = 200;
    ack.accepted_scope_contracts[0].parsers.push(duplicate);
    assert_eq!(
        negotiate(&hello, &ack).unwrap_err(),
        ProtocolError::DuplicateEntry
    );
}

#[test]
fn scoped_parser_identity_includes_event_representation_framing_type_and_coding() {
    let (session, _) = stream_setup();
    let mut contract = session.accepted_scope_contracts[0].clone();
    let base = contract.parsers[0].clone();
    let mut binary = base.clone();
    binary.message_type = Some(MessageType::Binary);
    let mut deflate = base.clone();
    deflate.message_coding = Some("permessage-deflate".into());
    let mut connect = base.clone();
    connect.framing = Some(FramingProfile::Connect);
    connect.message_type = None;
    connect.message_coding = Some("gzip".into());
    let mut http = base;
    http.event = Event::HttpRequestUnit;
    http.representation = Representation::CanonicalIdentity;
    http.framing = None;
    http.message_type = None;
    http.message_coding = None;
    let mut preserved_http = http.clone();
    preserved_http.representation = Representation::PreservedContentCoded;
    contract
        .parsers
        .extend([binary, deflate, connect, http, preserved_http]);
    contract.validate().unwrap();
    for parser in contract.parsers.clone() {
        let mut duplicate = contract.clone();
        duplicate.parsers.push(parser);
        assert_eq!(
            duplicate.validate().unwrap_err(),
            ProtocolError::DuplicateEntry
        );
    }
}

fn response_setup() -> (NegotiatedSession, Invocation) {
    let vector: Value = serde_json::from_str(include_str!(
        "../../../../../fixtures/access-processor-protocol/applicability/invoke/scoped-response.json"
    ))
    .unwrap();
    let hello = serde_json::from_value(vector["context"]["hello"].clone()).unwrap();
    let ack = serde_json::from_value(vector["context"]["hello_ack"].clone()).unwrap();
    let invocation = serde_json::from_value(vector["metadata"].clone()).unwrap();
    (negotiate(&hello, &ack).unwrap(), invocation)
}

#[test]
fn scoped_response_requires_original_request_context_and_unpublished_response() {
    let (session, invocation) = response_setup();
    validate_invocation(&invocation, &session, ProtocolLimits::CEILING).unwrap();
    for case in 0..7 {
        let mut changed = invocation.clone();
        match case {
            0 => changed.connection_context = None,
            1 => changed.connection_context.as_mut().unwrap().method = "bad method".into(),
            2 => {
                changed.connection_context.as_mut().unwrap().headers =
                    vec![("authorization".into(), "unselected".into())];
            }
            3 => {
                changed
                    .connection_context
                    .as_mut()
                    .unwrap()
                    .destination
                    .host = "other.invalid".into();
            }
            4 => {
                changed.applicability.as_mut().unwrap().unit_kind =
                    ApplicabilityUnitKind::HttpRequest;
            }
            5 => changed.stage = Stage::EstablishedStream,
            _ => {
                let Payload::HttpResponse(payload) = &mut changed.payload else {
                    unreachable!()
                };
                payload.publication_state = PublicationState::Published;
            }
        }
        assert!(
            validate_invocation(&changed, &session, ProtocolLimits::CEILING).is_err(),
            "case {case}"
        );
    }
}

#[test]
fn scoped_response_uses_response_headers_and_event_for_supported_parser() {
    let (session, invocation) = response_setup();
    let mut supported = result(&invocation);
    let profile = session.accepted_scope_contracts[0].parsers[0]
        .profile
        .clone();
    let ResultMessage::Effects {
        applicability,
        coverage,
        ..
    } = &mut supported
    else {
        unreachable!()
    };
    *applicability = Some(ApplicabilityDecision::Supported {
        profile: profile.clone(),
    });
    coverage.as_mut().unwrap().profile = Some(profile);
    assert!(accepts(&session, &invocation, &supported));
    let mut no_response_header = invocation.clone();
    let Payload::HttpResponse(payload) = &mut no_response_header.payload else {
        unreachable!()
    };
    payload.headers.clear();
    // Original request has Content-Type, but cannot satisfy response parser requirements.
    assert!(!accepts(&session, &no_response_header, &supported));
    let mut no_request_header = invocation;
    no_request_header
        .connection_context
        .as_mut()
        .unwrap()
        .headers
        .clear();
    assert!(accepts(&session, &no_request_header, &supported));
}
